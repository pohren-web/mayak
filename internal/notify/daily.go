package notify

// The morning summary (queue 54): the webhooks that take "summary.daily" get
// one message a day at the hour set (Settings, the server's clock), each
// about the routers of its own sites and tags: what is down, what needs
// attention, failed backups, new CVEs, slow uplinks, differences from the
// reference configuration. What is acknowledged
// (SPEC M17.3) or paused is left out. The day last told is kept in the
// database: a restart neither repeats nor loses a summary.

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"mayak/internal/auth"
	"mayak/internal/backup"
	"mayak/internal/fleet"
	"mayak/internal/guard"
)

const dailyKey = "summary.last_day"

// Daily runs until ctx ends; hour: 0 to 23 (a live setting).
func (s *Service) Daily(ctx context.Context, hour func() int) {
	s.init()
	select { // the first polls say what is down now, not before the stop
	case <-ctx.Done():
		return
	case <-time.After(s.RestoreGrace):
	}
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		if err := guard.Err("morning summary", func() error { return s.dailyCheck(ctx, time.Now(), hour()) }); err != nil && ctx.Err() == nil {
			slog.Warn("morning summary", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// dailyCheck tells the summary of now's day once its hour has come.
func (s *Service) dailyCheck(ctx context.Context, now time.Time, hour int) error {
	day := now.Format(time.DateOnly)
	last := s.Store.Setting(ctx, dailyKey)
	if last == "" { // the first look ever: an hour already past today is not made up for
		if last = "none"; now.Hour() >= hour {
			last = day
		}
		if err := s.Store.SetSetting(ctx, dailyKey, last); err != nil {
			return err
		}
	}
	if last == day || now.Hour() < hour {
		return nil
	}
	if err := s.Store.SetSetting(ctx, dailyKey, day); err != nil {
		return err
	}
	hooks, err := s.Store.Webhooks(ctx)
	if err != nil {
		return err
	}
	var f *fleetState
	for i := range hooks {
		h := &hooks[i]
		if !h.Enabled || !slices.Contains(h.Events, "summary.daily") {
			continue
		}
		if f == nil {
			if f, err = s.fleetState(ctx, now); err != nil {
				return err
			}
		}
		ev := dailyEvent(f.daily(h, now), now)
		ev.Summary = Text(h.Lang, ev, nil)
		s.deliver(ctx, h, ev, nil)
	}
	return nil
}

// daily: what one summary says.
type daily struct {
	Copy          string // the copies of the own database: "failed", "old", "" = fine
	Online, Total int
	Offline       []dailyItem // Note: for how long, "" = never seen
	Attention     []dailyItem // Note: what (a status, "flagged", a metric, "log-silent")
	Backups       []dailyItem
	CVEs          []dailyItem // Name: the CVE; N: routers
	Slow          []dailyItem // Name, Note: the uplink; Speed, Usual
	Changes       []dailyItem // important changes of settings nobody has seen; N: how many. Never what: as below
	Differs       []dailyItem // from the reference configuration; N: rules. Never which: a webhook may be a public service
}

type dailyItem struct {
	Name, Note, Speed, Usual string
	N                        int
}

// fleetState: what the summaries are made of, read once for all webhooks.
type fleetState struct {
	devices []fleet.Device
	down    map[int64]time.Time // since when
	acks    fleet.AckSet
	alerts  map[int64][]fleet.Alert
	backups map[int64]bool
	slow    map[int64][]fleet.PortSpeed
	cves    map[string][]string // version -> the new CVEs it has
	silent  map[int64]string    // stopped sending their log: what an acknowledgement names
	changes map[int64]int       // important changes no admin has seen (queue 165)
	differs map[int64]int       // from how many rules of the reference configuration
	copy    string
}

func (s *Service) fleetState(ctx context.Context, now time.Time) (*fleetState, error) {
	all := &auth.User{Role: "superadmin"}
	copyProblem := ""
	if s.CopyProblem != nil {
		copyProblem = s.CopyProblem(ctx)
	}
	f := &fleetState{copy: copyProblem, down: map[int64]time.Time{}, alerts: map[int64][]fleet.Alert{}, backups: map[int64]bool{}, slow: map[int64][]fleet.PortSpeed{}, cves: map[string][]string{}, silent: map[int64]string{}}
	var err error
	if f.devices, err = s.Store.ListDevices(ctx, all, fleet.DeviceQuery{}); err != nil {
		return nil, err
	}
	f.devices = slices.DeleteFunc(f.devices, func(d fleet.Device) bool { return !d.Enabled })
	down, err := s.Store.DownDevices(ctx)
	if err != nil {
		return nil, err
	}
	for _, d := range down {
		f.down[d.ID] = d.LastSeen
	}
	if f.acks, err = s.Store.AckSetOf(ctx, nil); err != nil {
		return nil, err
	}
	raised, err := s.Store.Alerts(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range raised {
		f.alerts[a.DeviceID] = append(f.alerts[a.DeviceID], a)
	}
	rows, err := s.Store.BackupRows(ctx, all)
	if err != nil {
		return nil, err
	}
	set, err := s.Store.ScheduleSet(ctx)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		sc, ok := set.For(r.DeviceID, r.SiteID)
		if !ok || sc.IntervalHours == 0 {
			continue // not backed up by a schedule: nothing was to happen
		}
		state := backup.Health(r, sc, true, now)
		failed := r.LastError != nil && *r.LastError != "" && state != "excluded"
		f.backups[r.DeviceID] = failed || state == "incomplete" || state == "overdue"
	}
	slow, err := s.Store.SlowUplinks(ctx, all)
	if err != nil {
		return nil, err
	}
	for _, p := range slow {
		f.slow[p.DeviceID] = append(f.slow[p.DeviceID], p)
	}
	silent, err := s.Store.SilentLogs(ctx, all, s.LogSilence)
	if err != nil {
		return nil, err
	}
	for _, x := range silent {
		f.silent[x.DeviceID] = x.AckRef
	}
	notable, err := s.Store.NotableChanges(ctx, all, false)
	if err != nil {
		return nil, err
	}
	f.changes = map[int64]int{}
	for _, c := range notable {
		f.changes[c.DeviceID] += len(c.Items)
	}
	if s.Differing != nil {
		if f.differs, err = s.Differing(ctx); err != nil {
			return nil, err
		}
	}
	fresh, err := s.Store.NewCVEs(ctx, now.Add(-24*time.Hour))
	if err != nil {
		return nil, err
	}
	if s.CVEs != nil && len(fresh) > 0 {
		for _, d := range f.devices {
			if d.RouterOS == nil {
				continue
			}
			if _, seen := f.cves[*d.RouterOS]; seen {
				continue
			}
			ids, err := s.CVEs(ctx, *d.RouterOS)
			if err != nil {
				return nil, err
			}
			f.cves[*d.RouterOS] = slices.DeleteFunc(ids, func(id string) bool { return !slices.Contains(fresh, id) })
		}
	}
	return f, nil
}

// daily of one webhook: only the routers it is for.
func (f *fleetState) daily(h *fleet.Webhook, now time.Time) daily {
	out := daily{Copy: f.copy}
	cves := map[string]int{}
	for i := range f.devices {
		d := &f.devices[i]
		if !Matches(h, &fleet.EventDevice{ID: d.ID, SiteID: d.SiteID, Tags: d.Tags}) {
			continue
		}
		out.Total++
		attention := func(note string) { out.Attention = append(out.Attention, dailyItem{Name: d.Name, Note: note}) }
		switch {
		case d.Status == "online":
			out.Online++
		case f.acks.Has("status", d.ID, d.Status):
		case d.Status == "offline":
			it := dailyItem{Name: d.Name}
			if since, ok := f.down[d.ID]; ok {
				it.Note = span(now.Sub(since))
			}
			out.Offline = append(out.Offline, it)
		case fleet.NeedsAttention(d.Status):
			attention(d.Status)
		}
		if d.DeviceFlagged != nil && *d.DeviceFlagged && !f.acks.AnyFor("flagged", d.ID) {
			attention("flagged")
		}
		for _, a := range f.alerts[d.ID] {
			if !f.acks.Has("alert", d.ID, a.Metric) {
				attention(a.Metric)
			}
		}
		if ref, ok := f.silent[d.ID]; ok && !f.acks.Has("log-silent", d.ID, ref) {
			attention("log-silent")
		}
		if f.backups[d.ID] {
			out.Backups = append(out.Backups, dailyItem{Name: d.Name})
		}
		for _, p := range f.slow[d.ID] {
			if !f.acks.Has("uplink-speed", d.ID, p.AckRef) {
				out.Slow = append(out.Slow, dailyItem{Name: d.Name, Note: p.Port, Speed: p.Speed, Usual: *p.Usual})
			}
		}
		if n := f.changes[d.ID]; n > 0 {
			out.Changes = append(out.Changes, dailyItem{Name: d.Name, N: n})
		}
		if n := f.differs[d.ID]; n > 0 {
			out.Differs = append(out.Differs, dailyItem{Name: d.Name, N: n})
		}
		if d.RouterOS != nil {
			for _, id := range f.cves[*d.RouterOS] {
				if !f.acks.Has("cve", d.ID, id) {
					cves[id]++
				}
			}
		}
	}
	for id, n := range cves {
		out.CVEs = append(out.CVEs, dailyItem{Name: id, N: n})
	}
	slices.SortFunc(out.CVEs, func(a, b dailyItem) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// dailyEvent: the lists as []any of maps, the only form the address filter
// (addresses.go) goes through.
func dailyEvent(d daily, now time.Time) Event {
	list := func(items []dailyItem, f func(it dailyItem) map[string]any) []any {
		out := []any{}
		for _, it := range items {
			out = append(out, f(it))
		}
		return out
	}
	return Event{Type: "summary.daily", At: now, Data: map[string]any{
		"date": now.Format(time.DateOnly), "online": d.Online, "devices": d.Total, "databaseCopy": d.Copy,
		"offline":       list(d.Offline, func(it dailyItem) map[string]any { return map[string]any{"name": it.Name, "for": it.Note} }),
		"attention":     list(d.Attention, func(it dailyItem) map[string]any { return map[string]any{"name": it.Name, "what": it.Note} }),
		"failedBackups": list(d.Backups, func(it dailyItem) map[string]any { return map[string]any{"name": it.Name} }),
		"newCves":       list(d.CVEs, func(it dailyItem) map[string]any { return map[string]any{"id": it.Name, "routers": it.N} }),
		"slowUplinks": list(d.Slow, func(it dailyItem) map[string]any {
			return map[string]any{"name": it.Name, "interface": it.Note, "speed": it.Speed, "usual": it.Usual}
		}),
		"importantChanges":     list(d.Changes, func(it dailyItem) map[string]any { return map[string]any{"name": it.Name, "changes": it.N} }),
		"differsFromReference": list(d.Differs, func(it dailyItem) map[string]any { return map[string]any{"name": it.Name, "rules": it.N} }),
	}}
}

// dailyShown: the names a line of the text lists; the data has them all.
const dailyShown = 10

func dailyText(lang string, data map[string]any) string {
	p := func(en, ru, uk string, args ...any) string { return say(lang, en, ru, uk, args...) }
	lines := []string{p("Mayak, %v: %v of %v routers online.", "Маяк, %v: на связи %v из %v.", "Маяк, %v: на зв'язку %v з %v.", data["date"], data["online"], data["devices"])}
	add := func(key, head string, item func(m map[string]any) string) {
		list, _ := data[key].([]any)
		if len(list) == 0 {
			return
		}
		var parts []string
		for i, v := range list {
			if i == dailyShown {
				parts = append(parts, p("%d more", "ещё %d", "ще %d", len(list)-i))
				break
			}
			m, _ := v.(map[string]any)
			parts = append(parts, item(m))
		}
		lines = append(lines, fmt.Sprintf("%s (%d): %s", head, len(list), strings.Join(parts, "; ")))
	}
	add("offline", p("Down", "Не в сети", "Не в мережі"), func(m map[string]any) string {
		if m["for"] == "" {
			return p("%v — never seen", "%v — ещё ни разу не отвечал", "%v — ще жодного разу не відповідав", m["name"])
		}
		return fmt.Sprintf("%v — %s", m["name"], units(lang, fmt.Sprint(m["for"])))
	})
	add("attention", p("Need attention", "Требует внимания", "Потребує уваги"), func(m map[string]any) string {
		return fmt.Sprintf("%v — %s", m["name"], whatText(lang, fmt.Sprint(m["what"])))
	})
	add("failedBackups", p("Backups failed", "Резервные копии не удались", "Резервні копії не вдалися"), func(m map[string]any) string { return fmt.Sprint(m["name"]) })
	add("newCves", p("New CVEs", "Новые уязвимости", "Нові вразливості"), func(m map[string]any) string {
		return p("%v (routers: %v)", "%v (роутеров: %v)", "%v (роутерів: %v)", m["id"], m["routers"])
	})
	add("slowUplinks", p("Slow uplinks", "Медленные каналы", "Повільні канали"), func(m map[string]any) string {
		return p("%v %v %v (usually %v)", "%v %v %v (обычно %v)", "%v %v %v (зазвичай %v)", m["name"], m["interface"], m["speed"], m["usual"])
	})
	add("importantChanges", p("Important changes of settings, not seen yet", "Важные изменения настроек, ещё не просмотрены", "Важливі зміни налаштувань, ще не переглянуті"), func(m map[string]any) string {
		return fmt.Sprintf("%v (%v)", m["name"], m["changes"])
	})
	add("differsFromReference", p("Differ from the reference settings", "Отличаются от эталона", "Відрізняються від еталона"), func(m map[string]any) string {
		return p("%v (rules: %v)", "%v (правил: %v)", "%v (правил: %v)", m["name"], m["rules"])
	})
	switch data["databaseCopy"] {
	case "failed":
		lines = append(lines, p("The copy of Mayak's own database failed.", "Копия базы самого Маяка не удалась.", "Копія бази самого Маяка не вдалася."))
	case "old":
		lines = append(lines, p("The copy of Mayak's own database is old.", "Копия базы самого Маяка устарела.", "Копія бази самого Маяка застаріла."))
	}
	if len(lines) == 1 {
		lines = append(lines, p("Nothing needs attention.", "Замечаний нет.", "Зауважень немає."))
	}
	return strings.Join(lines, "\n")
}

// whatText: why a router needs attention: a status, the flag, a metric.
func whatText(lang, what string) string {
	switch {
	case what == "flagged":
		return say(lang, "flagged by RouterOS", "помечен RouterOS", "позначений RouterOS")
	case what == "log-silent":
		return say(lang, "stopped sending its log", "перестал присылать журнал", "перестав надсилати журнал")
	case what == "second-address":
		return say(lang, "second address does not answer", "второй адрес не отвечает", "друга адреса не відповідає")
	case fleet.NeedsAttention(what):
		return statusText(lang, what)
	}
	if name, iface, ok := fleet.LinkMetric(what); ok { // queue 92
		switch name {
		case "uplink-loss":
			return say(lang, "uplink %s loses packets", "канал %s теряет пакеты", "канал %s втрачає пакети", iface)
		case "uplink-rtt":
			return say(lang, "uplink %s answers slowly", "канал %s отвечает медленно", "канал %s відповідає повільно", iface)
		}
		return say(lang, "uplink %s: uneven delay", "канал %s: задержка скачет", "канал %s: затримка стрибає", iface)
	}
	switch { // queue 63, 65
	case what == "storage":
		return say(lang, "little free storage", "мало свободной флеш-памяти", "мало вільної флеш-пам'яті")
	case what == "clock":
		return say(lang, "its clock is off", "часы идут неверно", "годинник іде неправильно")
	case strings.HasPrefix(what, fleet.PoolPrefix):
		return say(lang, "%s is nearly full", "%s почти заполнен", "%s майже заповнений", metricText(lang, what, nil))
	}
	return say(lang, "%s above the limit", "%s выше порога", "%s вище порога", metricText(lang, what, nil))
}

var sampleDaily = daily{Online: 27, Total: 30, Offline: []dailyItem{{Name: "example-gw", Note: "5 h"}}, Attention: []dailyItem{{Name: "example-ap", Note: "auth-failed"}},
	Backups: []dailyItem{{Name: "example-gw"}}, CVEs: []dailyItem{{Name: "CVE-2026-0001", N: 3}},
	Slow:    []dailyItem{{Name: "example-sw", Note: "ether1", Speed: "100Mbps", Usual: "1Gbps"}},
	Differs: []dailyItem{{Name: "example-ap", N: 2}}}
