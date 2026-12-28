package api

// Changing a WireGuard client that is there (SPEC M4.7, queue 139): off, on,
// another name or address, deleted. A write like the others (ADR-0005), and one
// that can cut Mayak off: it may come through this very tunnel. The router says
// which way it answers Mayak. A peer that carries Mayak is not touched; where
// that cannot be told for sure, the change goes under an undo timer (ADR-0013).

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/ops"
	"mayak/internal/poller"
	"mayak/internal/routeros"
	"mayak/internal/wgclient"
)

const wgOwnWay = "Mayak itself reaches this router through this client's tunnel: changing it would cut the router off"

type wgEditInput struct {
	Interface string  `json:"interface"` // with publicKey: which peer
	PublicKey string  `json:"publicKey"`
	Action    string  `json:"action"`   // disable, enable, change, delete
	Name      *string `json:"name"`     // change; absent = as it is
	Address4  *string `json:"address4"` // change; "" = none, absent = as it is
	Address6  *string `json:"address6"`
	Confirm   bool    `json:"confirm"`
	RunAs     *runAs  `json:"runAs"`
}

var autoPeerName = regexp.MustCompile(`^peer\d+$`)

func wgKey(s string) bool {
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) == 32
}

func (in *wgEditInput) problem() string {
	in.Interface = strings.TrimSpace(in.Interface)
	switch {
	case in.Interface == "" || len(in.Interface) > 64 || strings.ContainsFunc(in.Interface, unicode.IsControl):
		return "interface: a WireGuard interface of the router"
	case !wgKey(in.PublicKey):
		return "publicKey: the public key of the client"
	case !slices.Contains([]string{"disable", "enable", "change", "delete"}, in.Action):
		return "action: disable, enable, change or delete"
	case in.Action != "change" && (in.Name != nil || in.Address4 != nil || in.Address6 != nil):
		return "name, address4 and address6 are for the action change"
	case in.Action == "change" && in.Name == nil && in.Address4 == nil && in.Address6 == nil:
		return "change: a name or an address"
	}
	if in.Name != nil {
		if *in.Name = strings.TrimSpace(*in.Name); *in.Name == "" || utf8.RuneCountInString(*in.Name) > 60 || strings.ContainsFunc(*in.Name, unicode.IsControl) {
			return "name: who or what the client is, one line of up to 60 characters"
		}
	}
	for i, s := range []*string{in.Address4, in.Address6} {
		if s == nil || strings.TrimSpace(*s) == "" {
			continue
		}
		a, err := netip.ParseAddr(strings.TrimSpace(*s))
		if err != nil || a.Zone() != "" || a.Is4() != (i == 0) || a.Is4In6() {
			return []string{"address4: an IPv4 address", "address6: an IPv6 address"}[i]
		}
	}
	return ""
}

// moved: the addresses the peer shall have, from those it has.
func (in *wgEditInput) moved(has []netip.Prefix) (want []netip.Prefix, problem string) {
	if in.Address4 == nil && in.Address6 == nil {
		return has, ""
	}
	for _, p := range has {
		if !p.IsSingleIP() { // a tunnel to other networks, not a client: more than its address hangs on it
			return nil, "networks behind this client are routed through it: change its addresses on the router itself"
		}
		if p.Addr().Is4() && in.Address4 == nil || !p.Addr().Is4() && in.Address6 == nil {
			want = append(want, p)
		}
	}
	for _, s := range []*string{in.Address4, in.Address6} {
		if s != nil && strings.TrimSpace(*s) != "" {
			a := netip.MustParseAddr(strings.TrimSpace(*s))
			want = append(want, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	if len(want) == 0 {
		return nil, "address4 or address6: the client needs an address"
	}
	return want, ""
}

// wgCarries: Mayak comes through one of these addresses of the interface.
func wgCarries(ways []routeros.WGWay, iface string, allowed []netip.Prefix) bool {
	return slices.ContainsFunc(ways, func(w routeros.WGWay) bool {
		return w.Out == iface && slices.ContainsFunc(allowed, func(p netip.Prefix) bool { return p.Contains(w.Remote) })
	})
}

// wgSurely: the router answers Mayak through a cable, a provider link or the
// air, or through a bridge or VLAN with no tunnel on the router that could lie
// under it: no WireGuard peer carries that.
func wgSurely(ways []routeros.WGWay, interfaces []fleet.Interface) bool {
	direct := []string{"ether", "wlan", "wifi", "lte", "pppoe-out"}
	under := append([]string{"bridge", "vlan", "bond", "loopback", "wg", "veth"}, direct...)
	kind, tunnels := map[string]string{}, false
	for _, i := range interfaces {
		k := "?"
		if i.Type != nil {
			k = *i.Type
		}
		kind[i.Name] = k
		tunnels = tunnels || !slices.Contains(under, k)
	}
	for _, w := range ways {
		k := kind[w.Out]
		if !w.Remote.IsValid() || !slices.Contains(direct, k) && (tunnels || !slices.Contains([]string{"bridge", "vlan", "bond"}, k)) {
			return false
		}
	}
	return len(ways) > 0
}

func (s *Server) editWGClient(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var in wgEditInput
	if !readJSON(w, r, &in) || !validRunAs(w, in.RunAs) {
		return
	}
	if why := in.problem(); why != "" {
		writeError(w, http.StatusBadRequest, why)
		return
	}
	d, done, ok := s.commandDevice(w, r, u)
	if !ok {
		return
	}
	defer done()
	if !in.Confirm {
		writeError(w, http.StatusBadRequest, "changing a client needs confirm: true")
		return
	}
	now, ok := s.loadConfig(w, r, u, &d.Device, "wg-client", true)
	if !ok {
		return
	}
	as, t := in.RunAs.cred(), fleet.TargetOf(&d.Device)
	exec := func(ctx context.Context, max time.Duration, script string) (string, error) {
		ctx, cancel := context.WithTimeout(ctx, max)
		defer cancel()
		return s.Exec.Exec(ctx, t, as, script)
	}
	out, err := exec(r.Context(), 45*time.Second, routeros.WGLook(in.Interface, in.PublicKey))
	if err != nil {
		s.commandFailed(w, err)
		return
	}
	peer, err := routeros.ParseWGLook(out)
	if err != nil {
		writeError(w, http.StatusBadGateway, "the router did not answer: "+err.Error())
		return
	}
	plan, status, why := wgPlan(&in, peer, now.Tables)
	if why != "" {
		writeError(w, status, why)
		return
	}

	about := fmt.Sprintf("%s on %s, %s", plan.name, in.Interface, in.Action)
	// finished even if the tab is closed, the undo timer's time included
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), ops.UndoTimeout(ops.UndoAfterMin)+time.Minute)
	defer cancel()
	end, ok := s.begin(w, r, u, d, "wireguard-client", about+asNote(as))
	if !ok {
		return
	}
	defer func() {
		for _, area := range []string{"wireguard", "wg-client"} {
			s.configCache.Delete(strconv.FormatInt(d.ID, 10) + "/" + area)
		}
	}()
	timer := plan.undo != "" && !wgSurely(peer.Ways, d.Interfaces)
	switch {
	case in.Action == "delete" && !timer: // the removal below is all
	case !timer:
		out, err = exec(ctx, time.Minute, plan.do)
	default: // a peer to be deleted is switched off first: that can be taken back, a deletion cannot
		out, err = ops.Guarded(ctx, s.Exec, t, as, ops.Change{Do: plan.do, Undo: plan.undo, After: ops.UndoAfterMin,
			Check: func(ctx context.Context, exec func(string) (string, error)) error {
				out, err := exec(routeros.WGLook(in.Interface, in.PublicKey))
				if err != nil {
					return err
				}
				p, err := routeros.ParseWGLook(out)
				if err == nil && !plan.done(p) {
					err = errors.New("the router does not show the change")
				}
				return err
			}})
	}
	if err == nil && in.Action == "delete" {
		out, err = exec(ctx, time.Minute, routeros.WGRemove(in.Interface, in.PublicKey))
		if err != nil && timer {
			end(about + ": switched off, but not deleted: " + err.Error() + asNote(as))
			writeError(w, http.StatusBadGateway, "the client is switched off, but could not be deleted: "+err.Error())
			return
		}
	}
	if err == nil && !routeros.WGDone(out) {
		err = errors.New("unexpected answer of the router: read the table again")
	}
	if err != nil {
		var ce *poller.CommandError
		if errors.As(err, &ce) {
			if word, of := routeros.WGProblem(ce.Line); wgRefusals[word] != "" {
				end(about + ": not done: " + wgRefusals[word] + of + asNote(as))
				writeError(w, http.StatusConflict, wgRefusals[word]+of)
				return
			}
		}
		end(about + ": failed: " + err.Error() + asNote(as))
		s.commandFailed(w, err)
		return
	}
	end(about + ": done" + asNote(as))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// wgChange: what is sent, what takes it back ("" = it can cut nothing off),
// and how to see that it is done.
type wgChange struct {
	name     string
	do, undo string
	done     func(routeros.WGPeerNow) bool
}

// wgPlan decides about an edit of the peer as the router has it now.
func wgPlan(in *wgEditInput, peer routeros.WGPeerNow, tables []poller.ConfigTable) (c wgChange, status int, problem string) {
	no := func(why string) (wgChange, int, string) { return c, http.StatusConflict, why }
	if !peer.Found {
		return no(wgRefusals["gone"])
	}
	c.name = peer.Name // as a person knows it: RouterOS calls one without a name "peer3"
	if !peer.HasName || autoPeerName.MatchString(peer.Name) && peer.Comment != "" {
		c.name = peer.Comment
	}
	carries := !peer.Disabled && wgCarries(peer.Ways, in.Interface, peer.Allowed)
	others := []poller.ConfigTable{} // the router without this peer
	for _, t := range tables {
		if t.Name == "Peers" && !t.Truncated && t.Total <= len(t.Rows) {
			t.Rows = slices.DeleteFunc(slices.Clone(t.Rows), func(r routeros.Record) bool {
				return r["public-key"] == in.PublicKey && r["interface"] == in.Interface
			})
			t.Total = min(t.Total, len(t.Rows))
		}
		others = append(others, t)
	}
	switch in.Action {
	case "disable", "delete":
		if carries {
			return no(wgOwnWay)
		}
		if peer.Disabled {
			if in.Action == "disable" {
				return no("the client is switched off already")
			}
			return c, 0, ""
		}
		c.do, c.undo = routeros.WGSetDisabled(in.Interface, in.PublicKey, true), routeros.WGSetDisabled(in.Interface, in.PublicKey, false)
		c.done = func(p routeros.WGPeerNow) bool { return p.Found && p.Disabled }
	case "enable":
		if !peer.Disabled {
			return no("the client is switched on already")
		}
		if wgCarries(peer.Ways, in.Interface, peer.Allowed) { // it would take the way over from the one that has it
			return no(wgOwnWay)
		}
		for _, t := range others {
			for _, r := range t.Rows {
				if t.Name != "Peers" || r["interface"] != in.Interface || r["disabled"] == "true" {
					continue
				}
				has, _ := wgclient.List(strings.ReplaceAll(r["allowed-address"], ";", ","), wgclient.Allowed)
				for _, p := range peer.Allowed {
					if slices.Contains(has, p) {
						return no(wgTaken["another client has this address"] + p.String())
					}
				}
			}
		}
		c.do, c.undo = routeros.WGSetDisabled(in.Interface, in.PublicKey, false), routeros.WGSetDisabled(in.Interface, in.PublicKey, true)
		c.done = func(p routeros.WGPeerNow) bool { return p.Found && !p.Disabled }
	case "change":
		want, why := in.moved(peer.Allowed)
		if why != "" {
			return no(why)
		}
		moves := !slices.Equal(want, peer.Allowed)
		f, bad := wgFactsOf(others)
		if bad != "" {
			return c, http.StatusBadGateway, "the router did not answer: " + bad
		}
		at := slices.IndexFunc(f.interfaces, func(i wgclient.Interface) bool { return i.Name == in.Interface })
		for _, p := range want {
			if slices.Contains(peer.Allowed, p) {
				continue
			}
			if at < 0 {
				return no(wgRefusals["no-interface"])
			}
			if why := f.interfaces[at].Taken(p.Addr()); why != "" {
				return no(wgTaken[why] + p.Addr().String())
			}
		}
		if moves && (carries || wgCarries(peer.Ways, in.Interface, want)) {
			return no(wgOwnWay)
		}
		name, comment := "", peer.Comment
		if in.Name != nil && *in.Name != c.name {
			if f.names[strings.ToLower(*in.Name)] {
				return no("a client with this name is there already")
			}
			if peer.HasName {
				name = *in.Name
			}
			if !peer.HasName || peer.Comment != "" && peer.Comment == c.name {
				comment = *in.Name // the comment was the name, too; one that says something else stays
			}
		}
		if !moves && name == "" && comment == peer.Comment {
			return no("nothing to change")
		}
		c.do = routeros.WGSet(in.Interface, in.PublicKey, name, comment, want)
		if moves { // a name cuts nobody off
			was := ""
			if name != "" {
				was = peer.Name
			}
			c.undo = routeros.WGSet(in.Interface, in.PublicKey, was, peer.Comment, peer.Allowed)
		}
		c.done = func(p routeros.WGPeerNow) bool {
			return p.Found && p.Comment == comment && (name == "" || p.Name == name) && len(p.Allowed) == len(want) && !slices.ContainsFunc(want, func(x netip.Prefix) bool { return !slices.Contains(p.Allowed, x) })
		}
	}
	return c, 0, ""
}
