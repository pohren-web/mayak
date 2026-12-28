package api

// The wizard for a new WireGuard client (SPEC M4.7, queue 128): what a router
// offers (its interfaces, the next free addresses, its networks), and adding
// the client. Mayak makes the key pair, sends the router the public key only
// and answers with the configuration once: the private key is not stored, not
// logged and not sent to anybody else. A write like the others (ADR-0005); no
// undo timer: one more peer cuts nobody off.

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"rsc.io/qr"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/poller"
	"mayak/internal/routeros"
	"mayak/internal/wgclient"
)

// wgTaken: what wgclient.Taken says, as the page translates it; the address follows.
var wgTaken = map[string]string{
	"this is an address of the router itself":                            "this is an address of the router itself: ",
	"the address is not in a network of this WireGuard interface":        "the address is not in a network of this WireGuard interface: ",
	"this is the address of the network itself or its broadcast address": "this is the address of the network itself or its broadcast address: ",
	"another client has this address":                                    "another client has this address: ",
}

var wgRefusals = map[string]string{
	"no-interface": "the router has no such WireGuard interface",
	"taken":        "another client has this address: ",
	"unconfirmed":  "the command was sent, but the router does not show the client: read the table again",
	"gone":         "the router no longer has this client: read the table again",
}

// wgFacts: what the router has now, from a fresh read of the area "wg-client".
type wgFacts struct {
	interfaces []wgclient.Interface
	networks   []netip.Prefix  // private networks the router is in
	names      map[string]bool // of peers, lower case
}

func wgFactsOf(tables []poller.ConfigTable) (f wgFacts, problem string) {
	rows := map[string][]routeros.Record{}
	for _, t := range tables {
		if t.Error != "" && t.Name != "IPv6" {
			return f, t.Name + ": " + t.Error
		}
		if t.Truncated || t.Total > len(t.Rows) { // an address of a peer left out would be offered again
			return f, t.Name + ": too many to read"
		}
		rows[t.Name] = t.Rows
	}
	f.names = map[string]bool{}
	for _, r := range rows["Interfaces"] {
		if r["disabled"] == "true" {
			continue
		}
		port, _ := strconv.Atoi(r["listen-port"])
		f.interfaces = append(f.interfaces, wgclient.Interface{Name: r["name"], Port: port, PublicKey: r["public-key"], Addresses: []netip.Prefix{}})
	}
	for _, r := range slices.Concat(rows["IPv4"], rows["IPv6"]) {
		p, err := netip.ParsePrefix(r["address"])
		if err != nil || r["disabled"] == "true" || p.Addr().IsLinkLocalUnicast() {
			continue
		}
		for i := range f.interfaces {
			if f.interfaces[i].Name == r["interface"] {
				f.interfaces[i].Addresses = append(f.interfaces[i].Addresses, p)
			}
		}
		if m := p.Masked(); p.Addr().IsPrivate() && !slices.Contains(f.networks, m) {
			f.networks = append(f.networks, m)
		}
	}
	for _, r := range rows["Peers"] {
		allowed, err := wgclient.List(strings.ReplaceAll(r["allowed-address"], ";", ","), wgclient.Allowed)
		if err != nil { // a peer whose addresses are not known could hold any
			return f, "Peers: unexpected address " + r["allowed-address"]
		}
		for i := range f.interfaces {
			if f.interfaces[i].Name == r["interface"] {
				f.interfaces[i].Peers = append(f.interfaces[i].Peers, allowed...)
			}
		}
		for _, n := range []string{r["name"], r["comment"]} {
			if n != "" {
				f.names[strings.ToLower(n)] = true
			}
		}
	}
	return f, ""
}

// wgEndpoint: where a client reaches the router from outside: a public address
// of an uplink, else the address Mayak itself uses. A proposal.
func wgEndpoint(d *fleet.DeviceDetail) string {
	for _, i := range d.Interfaces {
		if !i.Uplink {
			continue
		}
		for _, s := range i.Addresses {
			if p, err := netip.ParsePrefix(s); err == nil && p.Addr().IsGlobalUnicast() && !p.Addr().IsPrivate() {
				return p.Addr().String()
			}
		}
	}
	return strings.Trim(d.Host, "[]")
}

func (s *Server) wgOffer(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	if _, ok := query(w, r); !ok {
		return
	}
	d, err := s.Store.DeviceDetail(r.Context(), u, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	in, ok := s.loadConfig(w, r, u, &d.Device, "wg-client", true)
	if !ok {
		return
	}
	f, problem := wgFactsOf(in.Tables)
	if problem != "" {
		writeError(w, http.StatusBadGateway, "the router did not answer: "+problem)
		return
	}
	type offer struct {
		wgclient.Interface
		Address4 string `json:"address4"` // the next free; "" = no network of the kind, or full
		Address6 string `json:"address6"`
	}
	list := []offer{}
	for _, i := range f.interfaces {
		i.Peers = append(i.Peers, s.held(id, i.Name)...)
		o := offer{Interface: i}
		if a, ok := i.Free(true); ok {
			o.Address4 = a.String()
		}
		if a, ok := i.Free(false); ok {
			o.Address6 = a.String()
		}
		list = append(list, o)
	}
	if f.networks == nil {
		f.networks = []netip.Prefix{}
	}
	answer := map[string]any{"interfaces": list, "host": wgEndpoint(d), "networks": f.networks}
	if !slices.ContainsFunc(list, func(o offer) bool { return o.Address4 != "" || o.Address6 != "" }) { // queue 191: how to begin
		used, err := s.Store.Networks(r.Context())
		if err != nil {
			s.internal(w, err)
			return
		}
		if net, ok := wgclient.FreeNetwork(used); ok {
			port := wgclient.Port
			for slices.ContainsFunc(f.interfaces, func(i wgclient.Interface) bool { return i.Port == port }) {
				port++
			}
			answer["setup"] = map[string]any{"network": net.String(), "port": port, "command": wgclient.Setup(net, port)}
		}
	}
	writeJSON(w, http.StatusOK, answer)
}

type wgClientInput struct {
	Interface string `json:"interface"`
	Name      string `json:"name"`
	Address4  string `json:"address4"` // at least one of the two
	Address6  string `json:"address6"`
	Endpoint  string `json:"endpoint"` // host:port the client connects to
	DNS       string `json:"dns"`      // addresses; may be empty
	Networks  string `json:"networks"` // what the client sends through the tunnel
	Keepalive *int   `json:"keepalive"`
	Confirm   bool   `json:"confirm"`
	RunAs     *runAs `json:"runAs"`
}

// read turns the fields into a configuration, or says what is wrong.
func (in *wgClientInput) read() (c wgclient.Config, problem string) {
	in.Name, in.Interface = strings.TrimSpace(in.Name), strings.TrimSpace(in.Interface)
	switch {
	case in.Interface == "" || len(in.Interface) > 64 || strings.ContainsFunc(in.Interface, unicode.IsControl):
		return c, "interface: a WireGuard interface of the router"
	case in.Name == "" || utf8.RuneCountInString(in.Name) > 60 || strings.ContainsFunc(in.Name, unicode.IsControl):
		return c, "name: who or what the client is, one line of up to 60 characters"
	}
	for i, s := range []string{in.Address4, in.Address6} {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" || a.Is4() != (i == 0) || a.Is4In6() {
			return c, []string{"address4: an IPv4 address", "address6: an IPv6 address"}[i]
		}
		c.Addresses = append(c.Addresses, a)
	}
	if len(c.Addresses) == 0 {
		return c, "address4 or address6: the client needs an address"
	}
	if c.Endpoint = wgclient.Endpoint(in.Endpoint); c.Endpoint == "" {
		return c, "endpoint: where the client reaches the router, like vpn.example.com:13231"
	}
	var err error
	if c.DNS, err = wgclient.List(in.DNS, netip.ParseAddr); err != nil || len(c.DNS) > 4 || slices.ContainsFunc(c.DNS, func(a netip.Addr) bool { return a.Zone() != "" }) {
		return c, "dns: up to 4 addresses"
	}
	nets, err := wgclient.List(in.Networks, netip.ParsePrefix)
	if err != nil || len(nets) == 0 || len(nets) > 50 {
		return c, "networks: what goes through the tunnel, like 10.0.0.0/8 or 0.0.0.0/0"
	}
	for _, p := range nets {
		c.Networks = append(c.Networks, p.Masked())
	}
	c.Keepalive = 25
	if in.Keepalive != nil {
		c.Keepalive = *in.Keepalive
	}
	if c.Keepalive < 0 || c.Keepalive > 3600 {
		return c, "keepalive: 0 to 3600 seconds"
	}
	return c, ""
}

func (s *Server) addWGClient(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var in wgClientInput
	if !readJSON(w, r, &in) || !validRunAs(w, in.RunAs) {
		return
	}
	conf, problem := in.read()
	if problem != "" {
		writeError(w, http.StatusBadRequest, problem)
		return
	}
	d, done, ok := s.commandDevice(w, r, u)
	if !ok {
		return
	}
	defer done()
	if !in.Confirm {
		writeError(w, http.StatusBadRequest, "a new client needs confirm: true")
		return
	}
	peer, answer, ok := s.wgMake(w, r, u, d, in, conf)
	if !ok {
		return
	}
	as := in.RunAs.cred()
	about := fmt.Sprintf("%s on %s", in.Name, in.Interface)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), time.Minute)
	defer cancel()
	end, ok := s.begin(w, r, u, d, "wireguard-client", about+asNote(as))
	if !ok {
		return
	}
	out, err := s.Exec.Exec(ctx, fleet.TargetOf(&d.Device), as, routeros.AddWGPeer(peer))
	for _, area := range []string{"wireguard", "wg-client"} {
		s.configCache.Delete(strconv.FormatInt(d.ID, 10) + "/" + area)
	}
	if err == nil && !routeros.WGDone(out) {
		err = errors.New("unexpected answer of the router: read the table again")
	}
	if err != nil {
		var ce *poller.CommandError
		if errors.As(err, &ce) {
			if word, of := routeros.WGProblem(ce.Line); wgRefusals[word] != "" {
				did := "not done: "
				if word == "unconfirmed" {
					did = "not confirmed: "
				}
				end(about + ": " + did + wgRefusals[word] + of + asNote(as))
				writeError(w, http.StatusConflict, wgRefusals[word]+of)
				return
			}
		}
		end(about + ": failed: " + err.Error() + asNote(as))
		if errors.Is(err, poller.ErrLost) { // the key made for it is gone with this answer
			writeError(w, http.StatusBadGateway, "the router did not answer in time: if the client is in the table now, delete it and start again")
			return
		}
		s.commandFailed(w, err)
		return
	}
	end(about + ": added" + asNote(as))
	w.Header().Set("Cache-Control", "no-store") // the only copy of the private key
	writeJSON(w, http.StatusOK, answer)
}

// wgMake checks what is asked for against what the router has now, not what the
// page showed, and makes the keys, the configuration and its code. Nothing is
// sent to the router but questions; false: an error was written.
func (s *Server) wgMake(w http.ResponseWriter, r *http.Request, u *auth.User, d *fleet.DeviceDetail, in wgClientInput, conf wgclient.Config) (peer routeros.WGPeer, answer map[string]any, _ bool) {
	now, ok := s.loadConfig(w, r, u, &d.Device, "wg-client", true)
	if !ok {
		return peer, nil, false
	}
	f, problem := wgFactsOf(now.Tables)
	if problem != "" {
		writeError(w, http.StatusBadGateway, "the router did not answer: "+problem)
		return peer, nil, false
	}
	at := slices.IndexFunc(f.interfaces, func(i wgclient.Interface) bool { return i.Name == in.Interface })
	if at < 0 || f.interfaces[at].PublicKey == "" {
		writeError(w, http.StatusConflict, wgRefusals["no-interface"])
		return peer, nil, false
	}
	if f.names[strings.ToLower(in.Name)] {
		writeError(w, http.StatusConflict, "a client with this name is there already")
		return peer, nil, false
	}
	for _, a := range conf.Addresses {
		if why := f.interfaces[at].Taken(a); why != "" {
			writeError(w, http.StatusConflict, wgTaken[why]+a.String())
			return peer, nil, false
		}
	}
	peer = routeros.WGPeer{Interface: in.Interface, Name: in.Name, Addresses: conf.Addresses}
	var err error
	if conf.PrivateKey, peer.PublicKey, err = wgclient.NewKey(); err != nil {
		s.internal(w, errors.New("no key pair could be made")) // never the error itself: it might hold a part of the key
		return peer, nil, false
	}
	conf.ServerKey = f.interfaces[at].PublicKey
	text := conf.String()
	code, err := qr.Encode(text, qr.L)
	if err != nil { // too long for a picture: before anything is sent
		writeError(w, http.StatusBadRequest, "the configuration is too long for a QR code: fewer networks")
		return peer, nil, false
	}
	return peer, map[string]any{"name": in.Name, "publicKey": peer.PublicKey, "config": text, "fileName": wgclient.FileName(in.Name),
		"qr": "data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG())}, true
}

// wgHeld: how long an address given in a command to paste is not offered
// again: Mayak does not learn whether it was pasted before it looks.
const wgHeld = 24 * time.Hour

func wgHold(device int64, iface string) string { return strconv.FormatInt(device, 10) + "/" + iface }

// held: the addresses of an interface given out in commands lately.
func (s *Server) held(device int64, iface string) (out []netip.Prefix) {
	v, _ := s.wgGiven.Load(wgHold(device, iface))
	list, _ := v.([]wgGiven)
	for _, g := range list {
		if time.Since(g.at) < wgHeld {
			out = append(out, netip.PrefixFrom(g.addr, g.addr.BitLen()))
		}
	}
	return out
}

type wgGiven struct {
	addr netip.Addr
	at   time.Time
}

// commandWGClient (queue 190): the same client for a router Mayak does not
// change: the configuration, and the command an admin pastes into the router.
// Only reads; works on an installation that only reads.
func (s *Server) commandWGClient(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r, "id")
	if !ok || !sessionOnly(w, u) {
		return
	}
	if !u.AtLeast("operator") {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	var in wgClientInput
	if !readJSON(w, r, &in) {
		return
	}
	conf, problem := in.read()
	if problem == "" && in.RunAs != nil {
		problem = "runAs: nothing is sent to the router here"
	}
	if problem != "" {
		writeError(w, http.StatusBadRequest, problem)
		return
	}
	d, err := s.Store.DeviceDetail(r.Context(), u, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	peer, answer, ok := s.wgMake(w, r, u, d, in, conf)
	if !ok {
		return
	}
	s.wgMu.Lock()
	key := wgHold(id, in.Interface)
	v, _ := s.wgGiven.Load(key)
	list, _ := v.([]wgGiven)
	list = slices.DeleteFunc(slices.Clone(list), func(g wgGiven) bool { return time.Since(g.at) >= wgHeld })
	for _, a := range conf.Addresses {
		list = append(list, wgGiven{a, time.Now()})
	}
	s.wgGiven.Store(key, list)
	s.wgMu.Unlock()
	answer["command"] = routeros.WGPeerCommand(peer)
	s.Store.LogAt(r.Context(), u, fleet.At(d.SiteID), "wireguard-client", d.Name, fmt.Sprintf("%s on %s: a command to paste was made, nothing was sent to the router", in.Name, in.Interface))
	w.Header().Set("Cache-Control", "no-store") // the only copy of the private key
	writeJSON(w, http.StatusOK, answer)
}
