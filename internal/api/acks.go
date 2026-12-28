package api

// Acknowledged issues (SPEC M17.3): GET lists them (the devices the user
// sees); POST acknowledges an item on one or more devices, with a reason,
// for 1-30 days or - the patch gap - until a newer release; DELETE brings
// it back at once. Operators and up; every change in the activity log.
// Nothing goes to a router.

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/updates"
)

func (s *Server) listAcks(w http.ResponseWriter, r *http.Request, u *auth.User) {
	list, err := s.acksFor(r.Context(), u)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

// acksFor: the acknowledgements u may see: the ones that name accounts on
// routers (queue 64) or rules of the reference configuration (67) are for admins.
func (s *Server) acksFor(ctx context.Context, u *auth.User) ([]fleet.Ack, error) {
	list, err := s.Store.Acks(ctx, u)
	if err == nil && !u.AtLeast("admin") {
		list = slices.DeleteFunc(list, func(a fleet.Ack) bool { return slices.Contains(fleet.AdminAckKinds, a.Kind) })
	}
	return list, err
}

type ackRequest struct {
	Kind         string  `json:"kind"`
	DeviceIDs    []int64 `json:"deviceIds"`
	Ref          string  `json:"ref"`
	Reason       string  `json:"reason"`
	Days         int     `json:"days"`
	UntilRelease bool    `json:"untilRelease"`
}

func (s *Server) addAck(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !u.AtLeast("operator") {
		writeError(w, http.StatusForbidden, "operators and up acknowledge issues")
		return
	}
	var in ackRequest
	if !readJSON(w, r, &in) {
		return
	}
	in.Reason = strings.TrimSpace(in.Reason)
	switch {
	case slices.Contains(fleet.AdminAckKinds, in.Kind) && !u.AtLeast("admin"):
		writeError(w, http.StatusForbidden, "only admins acknowledge this")
		return
	case !slices.Contains(fleet.AckKinds, in.Kind):
		writeError(w, http.StatusBadRequest, "kind: one of "+strings.Join(fleet.AckKinds, ", "))
		return
	case len(in.DeviceIDs) == 0 || len(in.DeviceIDs) > 1000:
		writeError(w, http.StatusBadRequest, "deviceIds: 1 to 1000 devices")
		return
	case in.Reason == "" || utf8.RuneCountInString(in.Reason) > 500:
		writeError(w, http.StatusBadRequest, "reason: why it is acknowledged, at most 500 characters")
		return
	case utf8.RuneCountInString(in.Ref) > 200 || strings.ContainsAny(in.Ref, "\x00\r\n"):
		writeError(w, http.StatusBadRequest, "ref: at most 200 characters on one line")
		return
	case slices.Contains(reflessKinds, in.Kind) && in.Ref != "":
		writeError(w, http.StatusBadRequest, "ref: none for "+in.Kind)
		return
	case !slices.Contains(reflessKinds, in.Kind) && in.Ref == "":
		writeError(w, http.StatusBadRequest, "ref: what on the device ("+refOf(in.Kind)+")")
		return
	case in.Kind == "status" && !fleet.NeedsAttention(in.Ref):
		writeError(w, http.StatusBadRequest, "ref: a status that needs attention ("+strings.Join(fleet.AttentionStatuses, ", ")+")")
		return
	case in.UntilRelease && !slices.Contains(fleet.UntilReleaseKinds, in.Kind):
		writeError(w, http.StatusBadRequest, "untilRelease: only for the patch gap and an upgrade")
		return
	case in.UntilRelease && in.Days != 0:
		writeError(w, http.StatusBadRequest, "days or untilRelease, not both")
		return
	case !in.UntilRelease && (in.Days < 1 || in.Days > 30):
		writeError(w, http.StatusBadRequest, "days: 1 to 30")
		return
	}
	ack := fleet.AckInput{Kind: in.Kind, Ref: in.Ref, Reason: in.Reason, By: u.Username}
	if !in.UntilRelease {
		until := time.Now().Add(time.Duration(in.Days) * 24 * time.Hour)
		ack.Until = &until
	}
	var names []string
	var sites []*int64
	cache := gapCache{}
	var latest map[string]string
	for _, id := range dedupe(in.DeviceIDs) {
		d, err := s.Store.GetDevice(r.Context(), u, id)
		if err != nil {
			s.fail(w, err)
			return
		}
		if in.Kind == "status" && d.Status != in.Ref {
			writeError(w, http.StatusConflict, d.Name+": its status is "+d.Status+", not "+in.Ref)
			return
		}
		if in.Kind == "upgrade" || in.UntilRelease {
			// what "a newer release" is: the latest of its channel (an upgrade, which
			// is acknowledged only when the router is behind) or the newest fix the
			// device misses now (the patch gap)
			var newest string
			if in.Kind == "upgrade" {
				if latest == nil {
					if latest, err = s.latestByChannel(r.Context()); err != nil {
						s.internal(w, err)
						return
					}
				}
				l, state := updates.DeviceState(str(d.RouterOS), fleet.ChannelOf(d), latest)
				if state != "behind" {
					writeError(w, http.StatusConflict, d.Name+": not behind the latest of its channel, no upgrade to acknowledge")
					return
				}
				newest = l
			} else {
				fixes, err := s.gap(r.Context(), cache, d.RouterOS)
				if err != nil {
					s.internal(w, err)
					return
				}
				if newest = newestFix(fixes); newest == "" {
					writeError(w, http.StatusConflict, d.Name+": no security fix is missing, nothing to acknowledge until a newer release")
					return
				}
			}
			if in.UntilRelease {
				if ack.Release != "" && ack.Release != newest {
					writeError(w, http.StatusBadRequest, "untilRelease: one device at a time when their releases differ")
					return
				}
				ack.Release = newest
			}
		}
		ack.DeviceIDs = append(ack.DeviceIDs, id)
		names = append(names, d.Name)
		sites = append(sites, d.SiteID)
	}
	if err := s.Store.AddAcks(r.Context(), ack); err != nil {
		s.fail(w, err)
		return
	}
	until := fmt.Sprintf("for %d day(s)", in.Days)
	if in.UntilRelease {
		until = "until a release newer than " + ack.Release
	}
	what := in.Kind
	if in.Ref != "" {
		what += " " + in.Ref
	}
	s.Store.LogAt(r.Context(), u, fleet.At(sites...), "issue-ack", strings.Join(names, ", "), fmt.Sprintf("%s %s: %s", what, until, in.Reason))
	list, err := s.acksFor(r.Context(), u)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) deleteAck(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !u.AtLeast("operator") {
		writeError(w, http.StatusForbidden, "operators and up acknowledge issues")
		return
	}
	var in struct {
		Kind     string `json:"kind"`
		DeviceID int64  `json:"deviceId"`
		Ref      string `json:"ref"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if slices.Contains(fleet.AdminAckKinds, in.Kind) && !u.AtLeast("admin") {
		writeError(w, http.StatusForbidden, "only admins acknowledge this")
		return
	}
	d, err := s.Store.GetDevice(r.Context(), u, in.DeviceID)
	if err != nil {
		s.fail(w, err)
		return
	}
	gone, err := s.Store.DeleteAck(r.Context(), in.Kind, in.DeviceID, in.Ref)
	if err != nil {
		s.internal(w, err)
		return
	}
	if !gone {
		writeError(w, http.StatusNotFound, "not acknowledged")
		return
	}
	what := in.Kind
	if in.Ref != "" {
		what += " " + in.Ref
	}
	s.Store.LogAt(r.Context(), u, fleet.At(d.SiteID), "issue-unack", d.Name, what)
	list, err := s.acksFor(r.Context(), u)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

// reflessKinds: the kinds that name the device itself (ref "").
var reflessKinds = []string{"flagged", "patch-gap", "upgrade"}

// latestByChannel: the latest RouterOS of each channel, as last checked.
func (s *Server) latestByChannel(ctx context.Context) (map[string]string, error) {
	releases, err := s.Store.Releases(ctx)
	if err != nil {
		return nil, err
	}
	latest := map[string]string{}
	for _, x := range releases {
		latest[x.Channel] = x.Version
	}
	return latest, nil
}

func refOf(kind string) string {
	switch kind {
	case "cve":
		return "the CVE id"
	case "open-service":
		return "the service name"
	case "certificate":
		return "the certificate name"
	case "alert":
		return "the metric"
	case "digest":
		return "the item of the log digest, kind:key"
	case "status":
		return "the status"
	case "log-silent":
		return "since when it is silent, as the log sources say it (ackRef)"
	case fleet.RouterAccountKind:
		return "the account and what is wrong with it, as the Security page says it (ackRef)"
	case fleet.HardeningKind:
		return "the id of the advice (GET /api/hardening)"
	case fleet.ConfigRuleKind:
		return "the name of the rule"
	case "uplink-speed":
		return "the uplink and its speed, e.g. ether1 at 100Mbps"
	}
	return "-"
}

func dedupe(ids []int64) []int64 {
	out := []int64{}
	for _, id := range ids {
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

// newestFix: the newest version among a patch gap's fixes (oldest first).
func newestFix(fixes []updates.Fix) string {
	if len(fixes) == 0 {
		return ""
	}
	return fixes[len(fixes)-1].Version
}

// highNotAcked: a High or Critical CVE of this version that is not
// acknowledged on the device (the dashboard's count, SPEC M9.1 / M17.3).
func (s *Server) highNotAcked(ctx context.Context, acks fleet.AckSet, deviceID int64, version string) bool {
	if !acks.AnyFor("cve", deviceID) {
		return true
	}
	list, err := s.CVEs.Matching(ctx, version)
	if err != nil {
		return true
	}
	for _, c := range list {
		if (c.Severity == "HIGH" || c.Severity == "CRITICAL") && !acks.Has("cve", deviceID, c.ID) {
			return true
		}
	}
	return false
}
