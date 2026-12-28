package backup

// The reference configuration (SPEC M7.12): its rules compared with the
// newest complete backup of each device. No router is asked. What a rule
// finds in a backup is remembered (queue 70): the dashboard and the morning
// summary ask often, a backup changes rarely.

import (
	"context"
	"errors"
	"sync"

	"mayak/internal/auth"
	"mayak/internal/fleet"
)

// shownHits: the most commands shown of one device that must not be there.
const shownHits = 5

// Deviation: a device that differs from a rule.
type Deviation struct {
	fleet.ConfigDevice
	BackupID  int64       `json:"backupId"`
	CheckedAt int64       `json:"checkedAt"`
	Total     int         `json:"total"` // commands that must not be there; 0: the one that must be is missing
	Hits      []Statement `json:"hits"`  // the first shownHits
	Acked     bool        `json:"acked"`
}

// RuleReport: a rule and what differs from it.
type RuleReport struct {
	fleet.ConfigRule
	Checked    int         `json:"checked"` // devices it is about, with a backup
	Deviations []Deviation `json:"deviations"`
}

// Reference compares.
type Reference struct {
	Store *fleet.Store

	mu    sync.Mutex
	found map[int64]*foundIn // device id ->
}

type foundIn struct {
	backup int64
	by     map[string]match // the text of a pattern ->
}

type match struct {
	total int
	hits  []Statement
}

// keptPatterns of one device: more are tried and edited rules, forgotten.
const keptPatterns = 200

// Compare: each rule against the newest backup of the devices u sees; none:
// devices a rule is about, without a complete backup.
func (c *Reference) Compare(ctx context.Context, u *auth.User, rules []fleet.ConfigRule) (out []RuleReport, none []fleet.ConfigDevice, err error) {
	out, none = make([]RuleReport, len(rules)), []fleet.ConfigDevice{}
	patterns := make([]Pattern, len(rules))
	for i, r := range rules {
		out[i] = RuleReport{ConfigRule: r, Deviations: []Deviation{}}
		if patterns[i], err = ParsePattern(r.Pattern); err != nil {
			return nil, nil, err
		}
	}
	if len(rules) == 0 {
		return out, none, nil
	}
	devices, err := c.Store.ConfigDevices(ctx, u)
	if err != nil {
		return nil, nil, err
	}
	acks, err := c.Store.AckSetOf(ctx, u)
	if err != nil {
		return nil, nil, err
	}
	latest, err := c.Store.LatestIDs(ctx, u)
	if err != nil {
		return nil, nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.found == nil {
		c.found = map[int64]*foundIn{}
	}
	for _, d := range devices {
		b, ok := latest[d.ID]
		var commands []Statement // read when something is not known yet
		about := false
		for i, r := range rules {
			if !r.Covers(d) {
				continue
			}
			about = true
			if !ok {
				break
			}
			f := c.found[d.ID]
			if f == nil || f.backup != b.BackupID || len(f.by) >= keptPatterns {
				f = &foundIn{backup: b.BackupID, by: map[string]match{}}
				c.found[d.ID] = f
			}
			m, known := f.by[r.Pattern]
			if !known {
				if commands == nil {
					_, text, err := c.Store.GetBackup(ctx, b.BackupID)
					if errors.Is(err, fleet.ErrNotFound) { // removed this moment
						ok = false
						break
					}
					if err != nil {
						return nil, nil, err
					}
					commands = Statements(text)
				}
				m = find(patterns[i], commands)
				f.by[r.Pattern] = m
			}
			out[i].Checked++
			if r.Must == (m.total == 0) {
				out[i].Deviations = append(out[i].Deviations, Deviation{ConfigDevice: d, BackupID: b.BackupID, CheckedAt: b.CheckedAt,
					Total: m.total, Hits: m.hits, Acked: acks.Has(fleet.ConfigRuleKind, d.ID, r.Name)})
			}
		}
		if about && !ok {
			none = append(none, d)
		}
	}
	return out, none, nil
}

func find(p Pattern, commands []Statement) match {
	m := match{hits: []Statement{}}
	for _, st := range commands {
		if p.Match(st) {
			if m.total++; len(m.hits) < shownHits {
				m.hits = append(m.hits, st)
			}
		}
	}
	return m
}

// Differing: how many rules each device differs from, without what is
// acknowledged (the morning summary: a number, never the rule's name).
func (c *Reference) Differing(ctx context.Context) (map[int64]int, error) {
	all := &auth.User{Role: "superadmin"}
	rules, err := c.Store.ConfigRules(ctx, all)
	if err != nil {
		return nil, err
	}
	list, _, err := c.Compare(ctx, all, rules)
	if err != nil {
		return nil, err
	}
	out := map[int64]int{}
	for _, r := range list {
		for _, d := range r.Deviations {
			if !d.Acked {
				out[d.ID]++
			}
		}
	}
	return out, nil
}

// Preset: a ready-made rule. The page names it in its language; it is tried
// and saved as any other. The text is what RouterOS 7 exports when the
// setting is as wanted (test/chr/reference-presets.test.js).
type Preset struct {
	ID      string `json:"id"`
	Pattern string `json:"pattern"`
	Must    bool   `json:"must"`
}

// Presets: settings RouterOS has the other way round out of the box "must be
// there"; ones that are off out of the box "must not be there".
var Presets = []Preset{
	{"telnet-off", "/ip service set telnet disabled=yes", true},
	{"ftp-off", "/ip service set ftp disabled=yes", true},
	{"http-off", "/ip service set www disabled=yes", true},
	{"api-off", "/ip service set api disabled=yes", true},
	{"ntp-on", "/system ntp client set enabled=yes", true},
	{"bandwidth-test-off", "/tool bandwidth-server set enabled=no", true},
	{"mac-telnet-limited", "/tool mac-server set allowed-interface-list=*", true},
	{"ssh-strong-crypto", "/ip ssh set strong-crypto=yes", true},
	{"upnp-off", "/ip upnp set enabled=yes", false},
	{"socks-off", "/ip socks set enabled=yes", false},
	{"proxy-off", "/ip proxy set enabled=yes", false},
}
