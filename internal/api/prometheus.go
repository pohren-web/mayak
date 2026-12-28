package api

// Prometheus /metrics (SPEC M11): the fleet as the last polls left it, read
// from the database — a scrape never reaches a router. Off unless the
// setting integrations.prometheus is on; always behind authentication (an
// API key as a bearer token, or a session), and a key limited to some sites
// sees only their devices.

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"mayak/internal/auth"
	"mayak/internal/config"
	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

// promLabel escapes a label value for the text format.
func promLabel(v string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(v)
}

type promWriter struct {
	b    strings.Builder
	seen map[string]bool
}

// metric writes one sample, with HELP and TYPE before the first of its name.
func (p *promWriter) metric(name, help string, labels [][2]string, v float64) {
	if p.seen == nil {
		p.seen = map[string]bool{}
	}
	if !p.seen[name] {
		p.seen[name] = true
		fmt.Fprintf(&p.b, "# HELP %s %s\n# TYPE %s gauge\n", name, help, name)
	}
	p.b.WriteString(name)
	if len(labels) > 0 {
		p.b.WriteByte('{')
		for i, l := range labels {
			if i > 0 {
				p.b.WriteByte(',')
			}
			fmt.Fprintf(&p.b, `%s="%s"`, l[0], promLabel(l[1]))
		}
		p.b.WriteByte('}')
	}
	p.b.WriteByte(' ')
	p.b.WriteString(strconv.FormatFloat(v, 'g', -1, 64))
	p.b.WriteByte('\n')
}

func (s *Server) prometheus(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if s.Settings == nil || s.Settings.Str("integrations.prometheus") != "on" {
		writeError(w, http.StatusNotFound, "Prometheus metrics are off (Settings → Integrations)")
		return
	}
	if len(r.URL.Query()) > 0 {
		writeError(w, http.StatusBadRequest, "no query parameters")
		return
	}
	ctx := r.Context()
	devices, err := s.Store.ListDevices(ctx, u, fleet.DeviceQuery{})
	if err != nil {
		s.fail(w, err)
		return
	}
	sites, err := s.Store.ListSites(ctx, u)
	if err != nil {
		s.fail(w, err)
		return
	}
	ifaces, err := s.Store.VisibleInterfaces(ctx, u)
	if err != nil {
		s.fail(w, err)
		return
	}
	siteName := map[int64]string{}
	for _, x := range sites {
		siteName[x.ID] = x.Name
	}
	var p promWriter
	p.metric("mayak_build_info", "Mayak version.", [][2]string{{"version", config.Version}}, 1)
	labels := map[int64][][2]string{}
	// Names are not unique and one router may be added twice (over SSH and over
	// SNMP): two series with the same labels are a broken scrape. The device
	// added first keeps its labels, every later double also gets its id. Paused
	// devices count too, so a pause never renames another device's series.
	type identity struct{ name, host, site string }
	siteOf := func(d fleet.Device) string {
		if d.SiteID == nil {
			return ""
		}
		return siteName[*d.SiteID]
	}
	first := map[identity]int64{}
	online := map[int64]bool{} // the interfaces of the others are what a poll once saw, not now
	for _, d := range devices {
		k := identity{d.Name, d.Host, siteOf(d)}
		if id, ok := first[k]; !ok || d.ID < id {
			first[k] = d.ID
		}
	}
	b2f := func(b bool) float64 {
		if b {
			return 1
		}
		return 0
	}
	for _, d := range devices {
		if !d.Enabled {
			continue
		}
		site := siteOf(d)
		l := [][2]string{{"device", d.Name}, {"host", d.Host}, {"site", site}}
		if first[identity{d.Name, d.Host, site}] != d.ID {
			l = append(l, [2]string{"id", strconv.FormatInt(d.ID, 10)})
		}
		labels[d.ID] = l
		online[d.ID] = d.Status == "online"
		p.metric("mayak_device_up", "1 when the last poll found the device online.", l, b2f(d.Status == "online"))
	}
	opt := func(name, help string, pick func(fleet.Device) *float64) {
		for _, d := range devices {
			if v := pick(d); v != nil && labels[d.ID] != nil {
				p.metric(name, help, labels[d.ID], *v)
			}
		}
	}
	opt("mayak_device_cpu_percent", "CPU load, percent.", func(d fleet.Device) *float64 { return d.CPU })
	opt("mayak_device_memory_percent", "RAM used, percent.", func(d fleet.Device) *float64 { return d.Memory })
	opt("mayak_device_temperature_celsius", "Temperature, degrees Celsius.", func(d fleet.Device) *float64 { return d.Temperature })
	opt("mayak_device_voltage_volts", "Supply voltage, volts.", func(d fleet.Device) *float64 { return d.Voltage })
	opt("mayak_device_uptime_seconds", "Uptime as last polled, seconds.", func(d fleet.Device) *float64 {
		if d.Uptime == nil {
			return nil
		}
		dur, err := routeros.ParseDuration(strings.ReplaceAll(*d.Uptime, " ", "")) // the simulator writes "8d 1h 37m"
		if err != nil {
			return nil
		}
		v := dur.Seconds()
		return &v
	})
	ifl := func(i fleet.PromInterface) [][2]string {
		return append(append([][2]string{}, labels[i.DeviceID]...), [2]string{"interface", i.Name})
	}
	for _, i := range ifaces {
		if online[i.DeviceID] && !i.Disabled {
			p.metric("mayak_interface_running", "1 when the interface is running.", ifl(i), b2f(i.Running))
		}
	}
	each := func(name, help string, pick func(fleet.PromInterface) *float64) {
		for _, i := range ifaces {
			if v := pick(i); v != nil && online[i.DeviceID] && !i.Disabled {
				p.metric(name, help, ifl(i), *v)
			}
		}
	}
	each("mayak_interface_rx_bps", "Received, bits per second, between the last two polls.", func(i fleet.PromInterface) *float64 { return i.RxBps })
	each("mayak_interface_tx_bps", "Sent, bits per second, between the last two polls.", func(i fleet.PromInterface) *float64 { return i.TxBps })
	each("mayak_interface_poe_watts", "PoE power out, watts.", func(i fleet.PromInterface) *float64 { return i.PoeWatts })
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write([]byte(p.b.String()))
}
