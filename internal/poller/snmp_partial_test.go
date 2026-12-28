package poller

import (
	"context"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"

	"mayak/internal/fleet"
	"mayak/internal/secret"
)

// snmpAgent answers like a router with n running Ethernet ports, over a real
// socket; drop loses the requests for an OID, refuse answers them with genErr.
type snmpAgent struct {
	pc   net.PacketConn
	oids []string
	vals map[string]gosnmp.SnmpPDU

	mu           sync.Mutex
	drop, refuse string
	hide         string // an OID left out: a tunnel gone since the names were read
}

func (a *snmpAgent) set(f func(*snmpAgent)) { a.mu.Lock(); defer a.mu.Unlock(); f(a) }

func newSNMPAgent(t *testing.T, ports int) *snmpAgent {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := &snmpAgent{pc: pc, vals: map[string]gosnmp.SnmpPDU{}}
	put := func(oid string, typ gosnmp.Asn1BER, v any) {
		a.vals[oid] = gosnmp.SnmpPDU{Name: oid, Type: typ, Value: v}
	}
	put(oidSysUpTime, gosnmp.TimeTicks, uint32(123456))
	put(oidSysName, gosnmp.OctetString, "gw")
	put(oidProcessorLoad+".1", gosnmp.Integer, 7)
	put(oidGaugeName+".17", gosnmp.OctetString, "cpu-temperature")
	put(oidGaugeValue+".17", gosnmp.Integer, 51)
	put(oidGaugeUnit+".17", gosnmp.Integer, gaugeCelsius)
	put(oidIPAdEntAddr+".10.0.0.1", gosnmp.IPAddress, "10.0.0.1")
	for i := 1; i <= ports; i++ {
		s := "." + strconv.Itoa(i)
		put(oidIfDescr+s, gosnmp.OctetString, "ether"+strconv.Itoa(i))
		put(oidIfType+s, gosnmp.Integer, 6)
		put(oidIfPhysAddress+s, gosnmp.OctetString, string([]byte{2, 0, 0, 0, 0, byte(i)}))
		put(oidIfAdminStatus+s, gosnmp.Integer, 1)
		put(oidIfOperStatus+s, gosnmp.Integer, 1)
		put(oidIfHCIn+s, gosnmp.Counter64, uint64(1000))
		put(oidIfHCOut+s, gosnmp.Counter64, uint64(1000))
		put(oidIfHighSpeed+s, gosnmp.Gauge32, uint32(1000))
	}
	for o := range a.vals {
		a.oids = append(a.oids, o)
	}
	sort.Slice(a.oids, func(i, j int) bool { return oidAfter(a.oids[j], a.oids[i]) })
	go a.serve()
	t.Cleanup(func() { pc.Close() })
	return a
}

func (a *snmpAgent) serve() {
	buf := make([]byte, 65535)
	dec := &gosnmp.GoSNMP{Version: gosnmp.Version2c, Community: "c"}
	for {
		n, from, err := a.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		req, err := dec.SnmpDecodePacket(buf[:n])
		if err != nil || len(req.Variables) == 0 {
			continue
		}
		if resp := a.answer(req); resp != nil {
			if b, err := resp.MarshalMsg(); err == nil {
				a.pc.WriteTo(b, from)
			}
		}
	}
}

func (a *snmpAgent) answer(req *gosnmp.SnmpPacket) *gosnmp.SnmpPacket {
	a.mu.Lock()
	defer a.mu.Unlock()
	first := req.Variables[0].Name
	if a.drop != "" && strings.HasPrefix(first, a.drop) {
		return nil
	}
	resp := &gosnmp.SnmpPacket{Version: gosnmp.Version2c, Community: "c", PDUType: gosnmp.GetResponse, RequestID: req.RequestID}
	switch {
	case a.refuse != "" && strings.HasPrefix(first, a.refuse):
		resp.Error, resp.Variables = gosnmp.GenErr, req.Variables
	case req.PDUType == gosnmp.GetRequest:
		for _, v := range req.Variables {
			if p, ok := a.vals[v.Name]; ok {
				resp.Variables = append(resp.Variables, p)
			} else {
				resp.Variables = append(resp.Variables, gosnmp.SnmpPDU{Name: v.Name, Type: gosnmp.NoSuchObject})
			}
		}
	default:
		for _, o := range a.oids {
			if oidAfter(o, first) && len(resp.Variables) < 10 && o != a.hide { // a column needs several answers
				resp.Variables = append(resp.Variables, a.vals[o])
			}
		}
		if len(resp.Variables) == 0 {
			resp.Variables = []gosnmp.SnmpPDU{{Name: first, Type: gosnmp.EndOfMibView}}
		}
	}
	return resp
}

func (a *snmpAgent) target(t *testing.T) (*Live, fleet.Target) {
	t.Helper()
	box, _ := secret.New(make([]byte, 32))
	enc, err := box.Encrypt("c")
	if err != nil {
		t.Fatal(err)
	}
	return &Live{Box: box, snmpWait: 300 * time.Millisecond}, fleet.Target{ID: 1, Name: "gw", Host: "127.0.0.1", Method: "snmp", SNMPPort: a.pc.LocalAddr().(*net.UDPAddr).Port, CommunityEnc: enc, Uplinks: []string{"ether1"}}
}

func running(ifaces []fleet.IfaceSnap) (up int) {
	for _, i := range ifaces {
		if i.Running {
			up++
		}
	}
	return up
}

// ifaceStore keeps the ports as the data layer does.
type ifaceStore struct {
	snapStore
	known map[string]fleet.IfaceSnap
}

func (s *ifaceStore) KnownInterfaces(context.Context, int64) (map[string]fleet.IfaceSnap, error) {
	return s.known, nil
}

func (s *ifaceStore) RecordPoll(ctx context.Context, t fleet.Target, snap fleet.Snapshot) (bool, error) {
	if snap.Interfaces != nil {
		s.known = map[string]fleet.IfaceSnap{}
		for _, i := range snap.Interfaces {
			s.known[i.Name] = i
		}
	}
	return s.snapStore.RecordPoll(ctx, t, snap)
}

type eventList struct {
	mu   sync.Mutex
	list []string
}

func (e *eventList) Publish(ev Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if ev.Payload["type"] == "uplink" {
		e.list = append(e.list, ev.Payload["interface"].(string)+" "+ev.Payload["state"].(string))
	}
}

// Audit D3: one request lost twice, or an answer that is an error, and the
// router was shown with every port down and "the uplink is down" was sent.
// What was not read stays as it was; the next whole answer counts again.
func TestSNMPAnswerThatBreaksOff(t *testing.T) {
	const ports = 24
	a := newSNMPAgent(t, ports)
	l, tg := a.target(t)
	st, ev := &ifaceStore{}, &eventList{}
	p := &Poller{Store: st, Provider: l, Pub: ev, ProbeTimeout: 30 * time.Second, Interval: time.Minute}
	poll := func() fleet.Snapshot {
		t.Helper()
		p.pollOne(context.Background(), tg)
		s, _ := st.get(1)
		if s.Status != "online" {
			t.Fatalf("status %q %q", s.Status, s.Error)
		}
		return s
	}
	if s := poll(); running(s.Interfaces) != ports || !slices.Equal(s.Addresses, []string{"10.0.0.1"}) || s.Error != "" || s.Temperature == nil || *s.Temperature != 51 {
		t.Fatalf("a whole answer: %d of %d ports run, %+v", running(s.Interfaces), len(s.Interfaces), s)
	}
	for _, c := range []struct {
		name string
		oid  string
		ok   func(s fleet.Snapshot) bool
	}{
		{"the state of the ports", oidIfOperStatus, func(s fleet.Snapshot) bool {
			return running(s.Interfaces) == ports && s.Interfaces[0].Speed == "1Gbps" && s.Interfaces[0].MAC == "02:00:00:00:00:01" && len(s.Addresses) == 1
		}},
		{"their types", oidIfType, func(s fleet.Snapshot) bool {
			return running(s.Interfaces) == ports && s.Interfaces[0].Type == "ether" && s.Interfaces[0].Speed == "1Gbps"
		}},
		{"their speeds", oidIfHighSpeed, func(s fleet.Snapshot) bool { return running(s.Interfaces) == ports && s.Interfaces[0].Speed == "1Gbps" }},
		{"their names", oidIfDescr, func(s fleet.Snapshot) bool { return s.Interfaces == nil && len(s.Addresses) == 1 }}, // nil: the stored rows stay
		{"the addresses", oidIPAdEntAddr, func(s fleet.Snapshot) bool { return s.Addresses == nil && running(s.Interfaces) == ports }},
		{"the sensors' names", oidGaugeName, func(s fleet.Snapshot) bool {
			return s.Temperature == nil && s.Health == nil && running(s.Interfaces) == ports
		}},
		{"the counters", oidIfHCIn, func(s fleet.Snapshot) bool { return running(s.Interfaces) == ports && s.Interfaces[0].RxBps == nil }},
	} {
		a.set(func(a *snmpAgent) { a.refuse = c.oid })
		if s := poll(); !c.ok(s) || s.Error == "" {
			t.Errorf("%s answered with an error: %d of %d ports run, %+v", c.name, running(s.Interfaces), len(s.Interfaces), s)
		}
		a.set(func(a *snmpAgent) { a.refuse = "" })
		if s := poll(); running(s.Interfaces) != ports || s.Error != "" {
			t.Errorf("whole again after %s: %d ports run, %q", c.name, running(s.Interfaces), s.Error)
		}
	}
	// both tries of one request lost
	a.set(func(a *snmpAgent) { a.drop = oidIfOperStatus })
	if s := poll(); running(s.Interfaces) != ports || s.Error == "" {
		t.Errorf("a request lost: %d of %d ports run, %q", running(s.Interfaces), len(s.Interfaces), s.Error)
	}
	a.set(func(a *snmpAgent) { a.drop = "" })

	// one row without a state is that row's matter only
	a.set(func(a *snmpAgent) { a.hide = oidIfOperStatus + ".3" })
	if s := poll(); running(s.Interfaces) != ports || s.Error != "" {
		t.Errorf("one row without a state: %d ports run, %q", running(s.Interfaces), s.Error)
	}
	delete(st.known, "ether3") // never seen before: not shown as down, left out
	if s := poll(); len(s.Interfaces) != ports-1 || running(s.Interfaces) != ports-1 {
		t.Errorf("a new row without a state: %d ports, %d run", len(s.Interfaces), running(s.Interfaces))
	}
	a.set(func(a *snmpAgent) { a.hide = "" })
	poll()
	if len(ev.list) != 0 {
		t.Errorf("events: %q", ev.list)
	}

	// a port that is down is told, also while the agent keeps failing on
	// something else: only what was not read stays as it was
	a.set(func(a *snmpAgent) {
		a.vals[oidIfOperStatus+".1"] = gosnmp.SnmpPDU{Name: oidIfOperStatus + ".1", Type: gosnmp.Integer, Value: 2}
		a.refuse = oidIfHighSpeed
	})
	if s := poll(); running(s.Interfaces) != ports-1 || s.Interfaces[0].Speed != "" || s.Interfaces[1].Speed != "1Gbps" || !slices.Equal(ev.list, []string{"ether1 down"}) {
		t.Errorf("ether1 went down: %d ports run, events %q, %+v", running(s.Interfaces), ev.list, s.Interfaces[:2])
	}
}

// A router that answers nothing but the first request: two columns are asked
// for, the rest would only use up the time of the poll.
func TestSNMPRouterThatStopsAnswering(t *testing.T) {
	a := newSNMPAgent(t, 2)
	l, tg := a.target(t)
	a.set(func(a *snmpAgent) { a.drop = ".1.3.6.1.2.1.25" }) // CPU and storage: five columns
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	at := time.Now()
	s := l.probeSNMP(ctx, tg)
	if took := time.Since(at); took > 5*time.Second { // two columns, each asked twice: 1.2 s
		t.Errorf("took %s", took)
	}
	if s.Status != "online" || s.CPU != nil || s.Interfaces != nil || s.Addresses != nil || s.Error == "" {
		t.Errorf("%+v", s)
	}
}

// SNMP first: an answer that broke off hands over to the full poll, with half
// the time left for it; a row without a state is completed from the store.
func TestSNMPFirstHandsOverWhenIncomplete(t *testing.T) {
	a := newSNMPAgent(t, 2)
	l, tg := a.target(t)
	tg.Method = "ssh"
	x := l.extrasOf(tg.ID)
	x.keepFull([]fleet.IfaceSnap{{Name: "ether1", Running: true}, {Name: "ether2", Running: true}})
	x.slowAt = time.Now()
	ctx := context.Background()
	if _, ok := l.probeSNMPFirst(ctx, tg); !ok {
		t.Fatal("a whole answer was not taken")
	}
	a.set(func(a *snmpAgent) { a.refuse = oidIfOperStatus })
	if s, ok := l.probeSNMPFirst(ctx, tg); ok {
		t.Fatalf("an answer without the ports' state was taken: %+v", s.Interfaces)
	}
	a.set(func(a *snmpAgent) { a.refuse, a.hide = "", oidIfOperStatus+".2" })
	s, ok := l.probeSNMPFirst(ctx, tg)
	if !ok || s.Interfaces[0].StateUnread || !s.Interfaces[1].StateUnread {
		t.Fatalf("a row without a state: %v %+v", ok, s.Interfaces)
	}
	a.set(func(a *snmpAgent) { a.hide, a.drop = "", oidIfDescr })
	l.snmpWait = 4 * time.Second
	short, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	at := time.Now()
	if _, ok := l.probeSNMPFirst(short, tg); ok || short.Err() != nil {
		t.Fatalf("a silent router held the poll for %s: no time left for the full one", time.Since(at))
	}
}

// An agent that always has a next row: the column is given up as not read,
// and does not fill the memory until the poll ends (queue 132).
func TestSNMPTableWithoutAnEnd(t *testing.T) {
	defer func(n int) { maxRows = n }(maxRows)
	maxRows = 30
	a := newSNMPAgent(t, 40)
	g := &gosnmp.GoSNMP{Target: "127.0.0.1", Port: uint16(a.pc.LocalAddr().(*net.UDPAddr).Port), Community: "x", Version: gosnmp.Version2c, Timeout: 5 * time.Second, MaxRepetitions: 25}
	if err := g.Connect(); err != nil {
		t.Fatal(err)
	}
	defer g.Conn.Close()
	rows := 0
	count := func(string, any) { rows++ }
	if err := walkColumn(g, oidIfType, count); err == nil || rows != 30 {
		t.Fatalf("%d rows taken, error %v", rows, err)
	}
	rows, maxRows = 0, 40
	if err := walkColumn(g, oidIfType, count); err != nil || rows != 40 {
		t.Fatalf("a whole table: %d rows, error %v", rows, err)
	}
}
