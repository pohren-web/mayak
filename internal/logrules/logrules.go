// Package logrules fires on the routers' stored syslog (SPEC M17.4): a rule
// names a text or a regular expression, optionally a topic, a severity and
// a scope (a site, a tag, a device), and fires when N matching lines arrive
// within M minutes from one device. After firing, the rule is quiet for that
// device for its quiet period; across all rules at most CapPerMinute firings
// a minute are told (a storm must not become a storm of webhooks). A rule
// can be tried against the last 24 hours before it is saved. Nothing here
// reaches a router.
package logrules

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Rule: one log rule as stored.
type Rule struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Pattern  string `json:"pattern"`
	Regex    bool   `json:"regex"`
	Topic    string `json:"topic"`    // "" = any; a topic of the message ("account", "interface")
	Severity int    `json:"severity"` // the least urgent severity that counts (0 emergency .. 7 debug); 7 = any
	SiteID   *int64 `json:"siteId"`
	Tag      string `json:"tag"`
	DeviceID *int64 `json:"deviceId"`
	Count    int    `json:"count"`        // N lines
	Minutes  int    `json:"minutes"`      // within M minutes
	Quiet    int    `json:"quietMinutes"` // after firing, per device
	Enabled  bool   `json:"enabled"`
	By       string `json:"by"`
	Created  string `json:"created"`
}

// Line: a stored syslog line of a device, as the rules see it.
type Line struct {
	TS       int64 // epoch ms
	DeviceID int64
	SiteID   *int64
	Severity int
	Topics   string
	Message  string
}

// Check validates a rule (the text it would match, its numbers).
func Check(r *Rule) error {
	r.Name, r.Pattern, r.Topic, r.Tag = strings.TrimSpace(r.Name), strings.TrimSpace(r.Pattern), strings.TrimSpace(r.Topic), strings.TrimSpace(r.Tag)
	switch {
	case r.Name == "" || utf8.RuneCountInString(r.Name) > 100:
		return errors.New("name: 1 to 100 characters")
	case r.Pattern == "" || len(r.Pattern) > 500:
		return errors.New("pattern: the text to look for, 1 to 500 characters")
	case len(r.Topic) > 64 || strings.ContainsAny(r.Topic, " ,"):
		return errors.New("topic: one RouterOS topic, e.g. account or interface")
	case r.Severity < 0 || r.Severity > 7:
		return errors.New("severity: 0 (emergency) to 7 (debug, any)")
	case r.Count < 1 || r.Count > 10000:
		return errors.New("count: 1 to 10000 lines")
	case r.Minutes < 1 || r.Minutes > 1440:
		return errors.New("minutes: 1 to 1440")
	case r.Quiet < 0 || r.Quiet > 10080:
		return errors.New("quietMinutes: 0 to 10080 (a week)")
	case len(r.Tag) > 64:
		return errors.New("tag: at most 64 characters")
	}
	if _, err := compile(r); err != nil {
		return fmt.Errorf("pattern: %v", err)
	}
	return nil
}

type compiled struct {
	Rule
	match func(string) bool
}

func compile(r *Rule) (*compiled, error) {
	c := &compiled{Rule: *r}
	if r.Regex {
		re, err := regexp.Compile("(?i)" + r.Pattern)
		if err != nil {
			return nil, err
		}
		c.match = re.MatchString
	} else {
		p := strings.ToLower(r.Pattern)
		c.match = func(s string) bool { return strings.Contains(strings.ToLower(s), p) }
	}
	return c, nil
}

// matches: the line is the rule's (scope, severity, topic, text).
func (c *compiled) matches(l Line, tags func(int64) []string) bool {
	if c.DeviceID != nil && *c.DeviceID != l.DeviceID {
		return false
	}
	if c.SiteID != nil && (l.SiteID == nil || *l.SiteID != *c.SiteID) {
		return false
	}
	if c.Tag != "" && !slices.ContainsFunc(tags(l.DeviceID), func(t string) bool { return strings.EqualFold(t, c.Tag) }) {
		return false
	}
	if l.Severity > c.Severity {
		return false
	}
	if c.Topic != "" && !slices.ContainsFunc(strings.Split(l.Topics, ","), func(t string) bool { return strings.EqualFold(strings.TrimSpace(t), c.Topic) }) {
		return false
	}
	return c.match(l.Message)
}

// Fire: a rule that fired for a device.
type Fire struct {
	Rule     Rule
	DeviceID int64
	At       time.Time
	Lines    int      // lines within the window when it fired
	Sample   []string // the last few lines
}

// window: the matching lines of one rule and device within its window, and
// until when it is quiet after firing.
type window struct {
	times  []int64
	sample []string
	quiet  int64
}

type key struct{ rule, device int64 }

// engine: rules applied to lines in time order (live and when trying).
type engine struct {
	rules []*compiled
	win   map[key]*window
	tags  func(int64) []string
}

func newEngine(rules []Rule, tags func(int64) []string) *engine {
	e := &engine{win: map[key]*window{}, tags: tags}
	for i := range rules {
		if c, err := compile(&rules[i]); err == nil {
			e.rules = append(e.rules, c)
		}
	}
	return e
}

func (e *engine) feed(l Line) []Fire {
	var out []Fire
	for _, c := range e.rules {
		if !c.matches(l, e.tags) {
			continue
		}
		k := key{c.ID, l.DeviceID}
		w := e.win[k]
		if w == nil {
			w = &window{}
			e.win[k] = w
		}
		since := l.TS - int64(c.Minutes)*60000
		i := 0
		for i < len(w.times) && w.times[i] <= since {
			i++
		}
		w.times = append(w.times[i:], l.TS)
		w.sample = append(w.sample, l.Message)
		if len(w.sample) > 5 {
			w.sample = w.sample[len(w.sample)-5:]
		}
		if len(w.times) >= c.Count && l.TS >= w.quiet {
			out = append(out, Fire{Rule: c.Rule, DeviceID: l.DeviceID, At: time.UnixMilli(l.TS), Lines: len(w.times), Sample: slices.Clone(w.sample)})
			w.quiet = l.TS + int64(c.Quiet)*60000
			if c.Quiet == 0 { // fire again only after N new lines
				w.times = nil
			}
		}
	}
	return out
}

// Try applies one rule to stored lines (oldest first) as if it had been
// saved then: when it would have fired, per device.
func Try(r Rule, lines []Line, tags func(int64) []string) []Fire {
	r.ID = -1
	e := newEngine([]Rule{r}, tags)
	out := []Fire{}
	for _, l := range lines {
		out = append(out, e.feed(l)...)
	}
	return out
}

// CapPerMinute: the most firings told in a minute, across all rules.
const CapPerMinute = 30

// Store is what the service needs from the data layer.
type Store interface {
	LogRules(ctx context.Context) ([]Rule, error)
	DeviceTags(ctx context.Context) (map[int64][]string, error)
	RuleFired(ctx context.Context, ruleID, deviceID int64, at time.Time, lines int, sample string) error
}

// Service applies the enabled rules to every stored line of a device.
type Service struct {
	Store  Store
	OnFire func(Fire) // the webhooks; nil: only stored

	mu       sync.Mutex
	eng      *engine
	loaded   bool
	tags     map[int64][]string
	tagsAt   time.Time
	minute   int64 // the minute firings are counted in
	inMinute int
	capped   int // firings not told this minute
}

// Reload reads the rules again (after a change).
func (s *Service) Reload(ctx context.Context) {
	rules, err := s.Store.LogRules(ctx)
	if err != nil {
		slog.Warn("log rules: reading them", "err", err)
		return
	}
	var on []Rule
	for _, r := range rules {
		if r.Enabled {
			on = append(on, r)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.eng
	s.eng = newEngine(on, s.tagsOf)
	if old != nil { // windows and quiet periods of the rules that stay
		for k, w := range old.win {
			s.eng.win[k] = w
		}
	}
	s.loaded = true
}

func (s *Service) tagsOf(id int64) []string { return s.tags[id] } // under s.mu

// Observe takes the stored lines of devices, in order.
func (s *Service) Observe(ctx context.Context, lines []Line) {
	s.mu.Lock()
	loaded := s.loaded
	s.mu.Unlock()
	if !loaded {
		s.Reload(ctx)
	}
	for _, f := range s.apply(ctx, lines) {
		if err := s.Store.RuleFired(ctx, f.Rule.ID, f.DeviceID, f.At, f.Lines, strings.Join(f.Sample, "\n")); err != nil {
			slog.Warn("log rules: storing a firing", "err", err)
		}
		if s.OnFire != nil {
			s.OnFire(f)
		}
	}
}

// apply gives the lines to the rules: the firings to tell.
func (s *Service) apply(ctx context.Context, lines []Line) []Fire {
	s.mu.Lock()
	defer s.mu.Unlock()
	// no rules read yet: the database did not answer (audit D6). They are
	// read again with the next lines; these pass by
	if s.eng == nil || len(s.eng.rules) == 0 {
		return nil
	}
	if time.Since(s.tagsAt) > time.Minute {
		if tags, err := s.Store.DeviceTags(ctx); err == nil {
			s.tags, s.tagsAt = tags, time.Now()
		}
	}
	var fires []Fire
	for _, l := range lines {
		fires = append(fires, s.eng.feed(l)...)
	}
	var told []Fire
	for _, f := range fires {
		m := f.At.Unix() / 60
		if m != s.minute {
			if s.capped > 0 {
				slog.Warn("log rules: firings over the cap were not told", "minute", time.Unix(s.minute*60, 0).UTC(), "not told", s.capped)
			}
			s.minute, s.inMinute, s.capped = m, 0, 0
		}
		if s.inMinute >= CapPerMinute {
			s.capped++
			continue
		}
		s.inMinute++
		told = append(told, f)
	}
	return told
}
