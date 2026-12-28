package syslog

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/guard"
	"mayak/internal/poller"
)

// Store is what the receiver needs from the data layer (*fleet.Store).
type Store interface {
	Senders(ctx context.Context) ([]fleet.Sender, error)
	InsertLogs(ctx context.Context, rows []fleet.LogRow) error
	PruneLogs(ctx context.Context, days, maxPerDevice int, between func(context.Context) error) (int64, error)
	TrimLogs(ctx context.Context, device *int64, keep int, between func(context.Context) error) (removed, left int64, err error)
	LogCounts(ctx context.Context) (map[int64]int64, error)
}

type Publisher interface{ Publish(poller.Event) }

// Receiver listens on UDP and TCP (the same port), recognises the sender,
// stores messages in batches and publishes them live.
type Receiver struct {
	Store     Store
	Pub       Publisher
	Addr      string                                                   // host:port
	Retention func() (days, maxPerDevice int)                          // read before every pruning
	Lookup    func(ctx context.Context, host string) ([]string, error) // DNS; default net.DefaultResolver
	// Watch reads every stored message of a known router (the login-attack
	// watch, SPEC M9.4); called on the receiver's goroutine, must be quick.
	// sure: the way it came cannot be forged from outside (REVIEW S3) - over
	// TCP (a forged source needs a handshake) from the router's management
	// address; UDP only when TrustUDP is set. Whether the message itself is
	// what it reads as is the watch's to judge, from e (ADR-0011).
	Watch func(ctx context.Context, device int64, at time.Time, e Entry, sure bool)
	// Rules reads every stored message of a known router that came from one
	// of its addresses (the log rules, SPEC M17.4); on the receiver's
	// goroutine, must be quick.
	Rules func(ctx context.Context, rows []fleet.LogRow)
	// TrustUDP: UDP messages from a router's management address count as
	// trusted too (IDS_TRUST_UDP) - a datagram's source can be forged
	TrustUDP bool
	// Strict: only what comes from an address of a device is stored (the
	// setting logs.senders = devices, the default); the rest is counted and
	// dropped before it takes a place in the queue (attack review A7). nil
	// or false: every sender is stored from, the unrecognised under one cap.
	Strict func() bool

	udpStatus, tcpStatus atomic.Value // string: "listening" or the error
	received, dropped    atomic.Int64
	refused, connRefused atomic.Int64 // messages of addresses of no device; connections over a limit
	changed              atomic.Bool  // devices were added, changed or deleted
	looking              atomic.Bool  // that change is being read right now (queue 194)
	endless              atomic.Int64 // when a stream without line breaks was last told (Unix ns)
	fresh                atomic.Int64 // last refresh of the sender maps (Unix ns)

	queue chan item
	kick  chan struct{} // look at the devices again now
	// counts: the rows each device has stored (0: the unrecognised senders),
	// kept as rows come in so the caps hold at once (loop goroutine only)
	counts map[int64]int64
	conns  connLimits
	strMu  sync.Mutex
	strs   map[string]*Stranger
	mu     sync.RWMutex
	byIP   map[string][]fleet.Sender
	byNm   map[string][]fleet.Sender
	mgmt   map[string]map[int64]bool // management address (devices.host) -> devices
	// devices: how many there are
	devices int
	// dns: what the host names of devices resolve to. Looked up beside the
	// loop: a slow DNS server must not hold up the messages (audit D51)
	dnsMu    sync.Mutex
	dns      map[string]dnsEntry
	dnsBusy  map[string]bool // being looked up right now
	dnsSlots chan struct{}
	// open: the TCP connections being read, reset when the receiver stops
	openMu sync.Mutex
	open   map[net.Conn]struct{}
}

type item struct {
	src string
	at  time.Time
	raw string
	tcp bool
}

type dnsEntry struct {
	addrs []string
	until time.Time
}

const (
	queueSize  = 20000
	flushEvery = 500 * time.Millisecond
	flushMax   = 1000
	// TCP connections at once (attack review A7: 256 for everybody let one
	// stranger take them all). Addresses of devices and addresses of no
	// device have shares of their own, and one address a few of its share.
	deviceConns     = 192 // for the addresses of devices together; more with a big fleet (4 a device)
	deviceAddrConns = 4   // one device address (times the devices managed at it)
	strangerConns   = 64  // for the addresses of no device together
	strangerAddr    = 2   // one such address
	// maxStrangers: how many refused addresses the status names
	maxStrangers = 20
	// deviceKeepAlive: TCP keep-alive of a device's connection - how a dead
	// router (rebooted, cable pulled) gives its place back, as a device's
	// connection is never cut for being quiet (see strangerIdle)
	deviceKeepAlive = 30 * time.Second
	// pruneYield: between two batches of the hourly pruning the receiver
	// stores what came in meanwhile, for this long
	pruneYield = 150 * time.Millisecond
)

// DevicesChanged: a device was added, changed or deleted — the receiver
// looks at the devices again.
func (r *Receiver) DevicesChanged() {
	if r != nil {
		r.changed.Store(true)
		r.again()
	}
}

// again asks the loop to look at the devices again (never blocks).
func (r *Receiver) again() {
	select {
	case r.kick <- struct{}{}:
	default:
	}
}

// Status for the Logs page.
type Status struct {
	Addr     string `json:"addr"`
	UDP      string `json:"udp"`
	TCP      string `json:"tcp"`
	Received int64  `json:"received"`
	Dropped  int64  `json:"dropped"`
	// Senders: "devices" - only addresses of devices are stored from - or "any"
	Senders string `json:"senders"`
	// Refused: messages of addresses of no device, counted and not stored
	Refused int64 `json:"refused"`
	// ConnectionsRefused: TCP connections closed at once, over a limit
	ConnectionsRefused int64 `json:"connectionsRefused"`
	// Strangers: the addresses refused lately (at most 20), newest first
	Strangers []Stranger `json:"strangers"`
}

// Stranger: an address of no device that sent messages which were refused.
type Stranger struct {
	Addr     string `json:"addr"`
	Messages int64  `json:"messages"`
	LastSeen int64  `json:"lastSeen"` // epoch ms
}

func (r *Receiver) Status() Status {
	s := Status{Addr: r.Addr, Received: r.received.Load(), Dropped: r.dropped.Load(), Senders: "any",
		Refused: r.refused.Load(), ConnectionsRefused: r.connRefused.Load(), Strangers: []Stranger{}}
	if r.strict() {
		s.Senders = "devices"
	}
	s.UDP, _ = r.udpStatus.Load().(string)
	s.TCP, _ = r.tcpStatus.Load().(string)
	r.strMu.Lock()
	for _, x := range r.strs {
		s.Strangers = append(s.Strangers, *x)
	}
	r.strMu.Unlock()
	slices.SortFunc(s.Strangers, func(a, b Stranger) int {
		if c := cmp.Compare(b.LastSeen, a.LastSeen); c != 0 {
			return c
		}
		return cmp.Compare(a.Addr, b.Addr)
	})
	return s
}

func (r *Receiver) strict() bool { return r.Strict != nil && r.Strict() }

// known: src is an address of a device (any interface address, or its host).
func (r *Receiver) known(src string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.byIP[src]) > 0
}

// refuse counts a message of an address of no device and remembers the
// address for the status - a router Mayak does not know the address of
// shows up there. Bounded: the address heard from longest ago gives way.
func (r *Receiver) refuse(src string) {
	r.refused.Add(1)
	now := time.Now().UnixMilli()
	r.strMu.Lock()
	defer r.strMu.Unlock()
	if x := r.strs[src]; x != nil {
		x.Messages++
		x.LastSeen = now
		return
	}
	if r.strs == nil {
		r.strs = map[string]*Stranger{}
	}
	if len(r.strs) >= maxStrangers {
		oldest := ""
		for a, x := range r.strs {
			if oldest == "" || x.LastSeen < r.strs[oldest].LastSeen {
				oldest = a
			}
		}
		delete(r.strs, oldest)
	}
	r.strs[src] = &Stranger{Addr: src, Messages: 1, LastSeen: now}
}

// Run receives until ctx ends. A port that cannot be opened is reported in
// the status and the log; the rest of the server keeps running.
func (r *Receiver) Run(ctx context.Context) {
	r.queue = make(chan item, queueSize)
	r.kick = make(chan struct{}, 1)
	if r.Lookup == nil {
		r.Lookup = net.DefaultResolver.LookupHost
	}
	r.dns, r.dnsBusy, r.dnsSlots = map[string]dnsEntry{}, map[string]bool{}, make(chan struct{}, 16)
	// each step by itself: an error in one ends neither the loop nor the
	// server (audit D6)
	refresh := func() { guard.Do("syslog: devices", func() { r.refresh(ctx) }) }
	prune := func() { guard.Do("syslog: pruning", func() { r.prune(ctx) }) }
	// a batch being stored when the receiver stops is stored to its end
	write := func(ctx context.Context, batch []item) {
		guard.Do("syslog: batch", func() { r.write(context.WithoutCancel(ctx), batch) })
	}
	r.resolveFirst(ctx) // before the first message: addresses not known yet are refused
	refresh()

	var wg sync.WaitGroup
	if pc, err := net.ListenPacket("udp", r.Addr); err != nil {
		r.udpStatus.Store("not listening: " + err.Error())
		slog.Warn("syslog UDP receiver not started", "addr", r.Addr, "err", err)
	} else {
		r.udpStatus.Store("listening")
		wg.Add(1)
		guard.Go("syslog over UDP", func() {
			defer wg.Done()
			guard.Loop(ctx, "syslog over UDP", func(ctx context.Context) { r.serveUDP(ctx, pc) })
		})
	}
	if ln, err := net.Listen("tcp", r.Addr); err != nil {
		r.tcpStatus.Store("not listening: " + err.Error())
		slog.Warn("syslog TCP receiver not started", "addr", r.Addr, "err", err)
	} else {
		r.tcpStatus.Store("listening")
		wg.Add(1)
		guard.Go("syslog over TCP", func() {
			defer wg.Done()
			guard.Loop(ctx, "syslog over TCP", func(ctx context.Context) { r.serveTCP(ctx, ln) })
		})
	}
	slog.Info("syslog receiver", "addr", r.Addr, "udp", r.udpStatus.Load(), "tcp", r.tcpStatus.Load())

	flush := time.NewTicker(flushEvery)
	senders := time.NewTicker(time.Minute)
	hourly := time.NewTicker(time.Hour)
	defer flush.Stop()
	defer senders.Stop()
	defer hourly.Stop()
	prune()
	var batch []item
	for {
		select {
		case <-ctx.Done():
			// what came in before the stop is stored, all of it (audit D51)
			wg.Wait()
			for {
				select {
				case it := <-r.queue:
					if batch = append(batch, it); len(batch) >= flushMax {
						write(context.Background(), batch)
						batch = batch[:0]
					}
					continue
				default:
				}
				break
			}
			write(context.Background(), batch)
			return
		case it := <-r.queue:
			batch = append(batch, it)
			if len(batch) >= flushMax {
				write(ctx, batch)
				batch = batch[:0]
			}
		case <-flush.C:
			if len(batch) > 0 {
				write(ctx, batch)
				batch = batch[:0]
			}
		case <-senders.C:
			refresh()
		case <-r.kick:
			if r.changed.Load() || r.stale() {
				refresh()
			}
		case <-hourly.C:
			if len(batch) > 0 {
				write(ctx, batch)
				batch = batch[:0]
			}
			prune()
		}
	}
}

// stale: the devices were last looked at more than 5 s ago.
func (r *Receiver) stale() bool {
	return time.Since(time.Unix(0, r.fresh.Load())) > 5*time.Second
}

func (r *Receiver) enqueue(src, raw string, tcp bool) {
	r.received.Add(1)
	// an address of no device: counted, and gone before it takes a place in
	// the queue from a router's message (attack review A7). While a change of
	// the devices is not read yet the batch decides, after reading it: a
	// device added a moment ago is stored from at once.
	unread := r.looking.Load() || r.changed.Load() // before known: what is read by then is in it
	if r.strict() && !unread && !r.known(src) {
		if r.stale() { // an address a router got since: read at most every 5 s
			r.again()
		}
		r.refuse(src)
		return
	}
	select {
	case r.queue <- item{src: src, at: time.Now(), raw: raw, tcp: tcp}:
	default:
		if r.dropped.Add(1)%1000 == 1 {
			slog.Warn("syslog flood: messages dropped", "dropped", r.dropped.Load())
		}
	}
}

func srcIP(a net.Addr) string {
	var ip net.IP
	switch x := a.(type) {
	case *net.UDPAddr:
		ip = x.IP
	case *net.TCPAddr:
		ip = x.IP
	}
	if p, ok := netip.AddrFromSlice(ip); ok {
		return p.Unmap().String()
	}
	return a.String()
}

func (r *Receiver) serveUDP(ctx context.Context, pc net.PacketConn) {
	go func() { <-ctx.Done(); pc.Close() }() // unguarded: it waits and closes
	buf := make([]byte, 64<<10)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue // e.g. an ICMP-induced error on Windows
		}
		// one datagram is one message, whatever is in it (attack review A6):
		// a line break inside - in the user name of a failed login, say -
		// starts no second message of the router
		if msg := oneLine(string(buf[:n])); msg != "" {
			r.enqueue(srcIP(from), msg, false)
		}
	}
}

// oneLine: a datagram as one line - line breaks inside become spaces.
func oneLine(s string) string {
	return strings.TrimSpace(lineBreaks.Replace(strings.TrimRight(s, "\r\n\x00 ")))
}

var lineBreaks = strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ")

// strangerIdle: a connection of an address of no device that sends nothing
// for this long is closed - it must not hold a place (attack review A7). A
// device's connection is not: RouterOS keeps its remote-log connection open
// between messages and does not notice it was closed, so a quiet switch lost
// the next messages - behind a firewall that drops instead of resetting, a
// quarter of an hour of them (seen on a real site 2026-11-21).
var strangerIdle = 10 * time.Minute

func (r *Receiver) serveTCP(ctx context.Context, ln net.Listener) {
	go func() { <-ctx.Done(); ln.Close() }() // unguarded: it waits and closes
	defer r.resetOpen()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		src := srcIP(c.RemoteAddr())
		// a place of its own share (attack review A7): an address of no
		// device never takes a router's, one address never a whole share
		r.mu.RLock()
		device, managed, devices := len(r.byIP[src]) > 0, len(r.mgmt[src]), r.devices
		r.mu.RUnlock()
		if !device && (r.changed.Load() || r.stale()) {
			r.again() // a router added a moment ago: known to its messages soon
		}
		perAddr, share := strangerAddr, strangerConns
		if device {
			perAddr, share = deviceAddrConns*max(managed, 1), max(deviceConns, deviceAddrConns*devices)
		}
		if !r.conns.take(src, device, perAddr, share) {
			r.connRefused.Add(1)
			c.Close()
			continue
		}
		r.track(c, true)
		guard.Go("syslog connection", func() {
			defer r.conns.free(src, device)
			defer r.track(c, false)
			defer c.Close()
			if tc, ok := c.(*net.TCPConn); ok && device {
				tc.SetKeepAlive(true)
				tc.SetKeepAlivePeriod(deviceKeepAlive)
			}
			sc := tcpScanner(c)
			for {
				if !device {
					c.SetReadDeadline(time.Now().Add(strangerIdle))
				}
				if !sc.Scan() {
					if errors.Is(sc.Err(), bufio.ErrTooLong) {
						r.noLineBreaks(src)
					}
					return
				}
				if line := tcpLine(sc.Text()); line != "" {
					r.enqueue(src, line, true)
				}
			}
		})
	}
}

// track adds or removes a connection being read.
func (r *Receiver) track(c net.Conn, on bool) {
	r.openMu.Lock()
	defer r.openMu.Unlock()
	if on {
		if r.open == nil {
			r.open = map[net.Conn]struct{}{}
		}
		r.open[c] = struct{}{}
	} else {
		delete(r.open, c)
	}
}

// resetOpen ends every connection still open with a reset (linger 0), not a
// FIN: RouterOS ignores a FIN and writes on into the connection, and after a
// restart behind a firewall that silently drops packets of an unknown
// connection it retransmitted for a quarter of an hour (owner's site,
// 2026-11-21). A reset ends it on the router at once; its next message
// opens a new connection.
func (r *Receiver) resetOpen() {
	r.openMu.Lock()
	defer r.openMu.Unlock()
	for c := range r.open {
		if tc, ok := c.(*net.TCPConn); ok {
			tc.SetLinger(0)
		}
		c.Close()
	}
	if n := len(r.open); n > 0 {
		slog.Info("syslog: connections reset at stop", "connections", n)
	}
	r.open = nil
}

// connLimits counts the open TCP connections: per source address, and for
// the addresses of devices and of no device apart.
type connLimits struct {
	mu      sync.Mutex
	perAddr map[string]int
	shares  [2]int // 0: addresses of no device, 1: of devices
}

// take: a place for one more connection of src, unless src holds perAddr
// already or its share is used up.
func (l *connLimits) take(src string, device bool, perAddr, share int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	i := 0
	if device {
		i = 1
	}
	if l.perAddr[src] >= perAddr || l.shares[i] >= share {
		return false
	}
	if l.perAddr == nil {
		l.perAddr = map[string]int{}
	}
	l.perAddr[src]++
	l.shares[i]++
	return true
}

func (l *connLimits) free(src string, device bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	i := 0
	if device {
		i = 1
	}
	l.shares[i]--
	if l.perAddr[src]--; l.perAddr[src] <= 0 {
		delete(l.perAddr, src)
	}
}

// tcpScanner reads a TCP stream message by message: the line break is the
// only boundary there is (a line of more than 64 KiB ends the reading).
func tcpScanner(r io.Reader) *bufio.Scanner {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), 64<<10)
	return sc
}

// tcpLine: a line of the stream as a message; "" for an empty one.
func tcpLine(line string) string {
	// RFC 6587 octet counting: "123 <PRI>..."
	if i := strings.IndexByte(line, ' '); i > 0 && i < 7 && strings.Trim(line[:i], "0123456789") == "" && strings.HasPrefix(line[i+1:], "<") {
		line = line[i+1:]
	}
	if strings.TrimSpace(line) == "" {
		return ""
	}
	return line
}

// noLineBreaks: 64 KiB over TCP without a line break. RouterOS 7.24.4 puts
// nothing between its messages over TCP in the formats "default" and
// "syslog" (seen on a CHR): only "cef" ends each with CR LF. Such a stream
// cannot be read; the log says why, at most every ten minutes (whoever
// reaches the port can send such a stream: nothing is kept per sender).
func (r *Receiver) noLineBreaks(src string) {
	r.dropped.Add(1)
	now := time.Now().UnixNano()
	if last := r.endless.Load(); now-last < int64(10*time.Minute) || !r.endless.CompareAndSwap(last, now) {
		return
	}
	slog.Warn("syslog over TCP without line breaks: nothing of it is stored. RouterOS separates messages over TCP only in the CEF format - set remote-log-format=cef on the router, or send over UDP",
		"from", src)
}

// refresh rebuilds the address and name maps (interface addresses change on
// every poll; host names are looked up every 10 minutes, beside the loop).
func (r *Receiver) refresh(ctx context.Context) {
	// a message that comes while the devices are read waits for them: it may be
	// the first of a device added a moment ago
	r.looking.Store(true)
	defer r.looking.Store(false)
	changed := r.changed.Swap(false)
	list, err := r.Store.Senders(ctx)
	if err != nil {
		if changed {
			r.changed.Store(true) // the next message or the next minute asks again
		}
		slog.Warn("syslog: devices not read", "err", err)
		return
	}
	byIP, byNm := map[string][]fleet.Sender{}, map[string][]fleet.Sender{}
	mgmt := map[string]map[int64]bool{}
	for _, d := range list {
		seen := map[string]bool{}
		addrs := append([]string(nil), d.Addrs...)
		host := strings.Trim(d.Host, "[]")
		var hostAddrs []string
		if _, err := netip.ParseAddr(host); err == nil {
			hostAddrs = []string{host}
		} else if host != "" {
			hostAddrs = r.resolve(ctx, host)
		}
		addrs = append(addrs, hostAddrs...)
		for _, a := range hostAddrs {
			if p, err := netip.ParseAddr(a); err == nil {
				k := p.Unmap().String()
				if mgmt[k] == nil {
					mgmt[k] = map[int64]bool{}
				}
				mgmt[k][d.ID] = true
			}
		}
		for _, a := range addrs {
			if p, err := netip.ParseAddr(a); err == nil && !seen[p.Unmap().String()] {
				k := p.Unmap().String()
				seen[k] = true
				byIP[k] = append(byIP[k], d)
			}
		}
		byNm[strings.ToLower(d.Name)] = append(byNm[strings.ToLower(d.Name)], d)
	}
	r.mu.Lock()
	r.byIP, r.byNm, r.mgmt, r.devices = byIP, byNm, mgmt, len(list)
	r.mu.Unlock()
	r.fresh.Store(time.Now().UnixNano())
}

// resolve: the addresses of a host name as last looked up, never waiting. An
// old or missing answer is looked up beside the loop, which then looks at the
// devices again.
func (r *Receiver) resolve(ctx context.Context, host string) []string {
	r.dnsMu.Lock()
	defer r.dnsMu.Unlock()
	e, ok := r.dns[host]
	if (!ok || !time.Now().Before(e.until)) && !r.dnsBusy[host] {
		r.dnsBusy[host] = true
		guard.Go("syslog: DNS", func() {
			if r.lookup(ctx, host) {
				r.changed.Store(true)
				r.again()
			}
		})
	}
	return e.addrs
}

// lookup asks the DNS for a host (dnsBusy is set); true: the answer differs
// from the one before. When the DNS does not answer the old one stays.
func (r *Receiver) lookup(ctx context.Context, host string) (changed bool) {
	var addrs []string
	err := errors.New("not looked up")
	defer func() {
		r.dnsMu.Lock()
		defer r.dnsMu.Unlock()
		delete(r.dnsBusy, host)
		old := r.dns[host].addrs
		if err != nil {
			r.dns[host] = dnsEntry{addrs: old, until: time.Now().Add(time.Minute)}
			return
		}
		slices.Sort(addrs)
		r.dns[host] = dnsEntry{addrs: addrs, until: time.Now().Add(10 * time.Minute)}
		changed = !slices.Equal(old, addrs)
	}()
	select {
	case r.dnsSlots <- struct{}{}:
		defer func() { <-r.dnsSlots }()
	case <-ctx.Done():
		return false
	}
	c, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	addrs, err = r.Lookup(c, host)
	return false // set above
}

// resolveFirst looks every host name up once, all at the same time, for 3 s at
// most.
func (r *Receiver) resolveFirst(ctx context.Context) {
	list, err := r.Store.Senders(ctx)
	if err != nil {
		return // refresh says so
	}
	var wg sync.WaitGroup
	seen := map[string]bool{}
	for _, d := range list {
		host := strings.Trim(d.Host, "[]")
		if _, err := netip.ParseAddr(host); err == nil || host == "" || seen[host] {
			continue
		}
		seen[host] = true
		r.dnsMu.Lock()
		r.dnsBusy[host] = true
		r.dnsMu.Unlock()
		wg.Add(1)
		guard.Go("syslog: DNS", func() { defer wg.Done(); r.lookup(ctx, host) })
	}
	done := make(chan struct{})
	guard.Go("syslog: DNS", func() { wg.Wait(); close(done) })
	select {
	case <-done:
	case <-time.After(3 * time.Second):
	case <-ctx.Done():
	}
}

// attribute: the one device that owns the source address; if several own
// it, the one of them named like the host in the message, or else the one
// Mayak reaches at that address; with no address match, the one device named like that host. Anything ambiguous recognises
// nobody (never guess). byAddr: the source address belongs to the device —
// a match by the host name alone is anybody's claim (REVIEW R1, R2).
func (r *Receiver) attribute(src, host string) (d *fleet.Sender, byAddr bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	byName := func(ds []fleet.Sender) *fleet.Sender {
		var hit *fleet.Sender
		for i := range ds {
			if host != "" && strings.EqualFold(ds[i].Name, host) {
				if hit != nil {
					return nil
				}
				hit = &ds[i]
			}
		}
		return hit
	}
	if ds := r.byIP[src]; len(ds) == 1 {
		return &ds[0], true
	} else if len(ds) > 1 {
		if d := byName(ds); d != nil {
			return d, true
		}
		// The same inside address on routers of different sites is common
		// (queue 203: a router added with the gateway's address on its bridge
		// took the gateway's log away for a month). Mayak itself reaches only
		// one of them at that address: that one sends from it.
		var hit *fleet.Sender
		for i := range ds {
			if r.mgmt[src][ds[i].ID] {
				if hit != nil {
					return nil, false
				}
				hit = &ds[i]
			}
		}
		return hit, hit != nil
	}
	return byName(r.byNm[strings.ToLower(host)]), false
}

func (r *Receiver) write(ctx context.Context, batch []item) {
	if len(batch) == 0 {
		return
	}
	// a sender not recognised may be a device added a moment ago: look at
	// the devices again (at most every 5 s)
	if r.changed.Load() {
		r.refresh(ctx)
	} else if r.stale() {
		for _, it := range batch {
			if d, _ := r.attribute(it.src, ""); d == nil {
				r.refresh(ctx)
				break
			}
		}
	}
	if r.strict() {
		// what waited for the devices to be read (enqueue): decided now
		kept := batch[:0:0]
		for _, it := range batch {
			if r.known(it.src) {
				kept = append(kept, it)
			} else {
				r.refuse(it.src)
			}
		}
		if batch = kept; len(batch) == 0 {
			return
		}
	}
	rows := make([]fleet.LogRow, 0, len(batch))
	entries := make([]Entry, len(batch))
	for i, it := range batch {
		// a message the parser fails on is stored as it came: it must not
		// take the others of its batch with it (audit D6)
		e := Entry{Facility: -1, Severity: 5, Message: it.raw[:min(len(it.raw), MaxMessage)]}
		guard.Do("syslog: message", func() { e = Parse(it.raw) })
		e.Message = hideScripts(e.Message)
		entries[i] = e
		row := fleet.LogRow{TS: it.at.UnixMilli(), Src: it.src, Severity: e.Severity, Message: e.Message}
		if e.Facility >= 0 {
			f := e.Facility
			row.Facility = &f
		}
		if e.Host != "" {
			h := e.Host
			row.Host = &h
		}
		if e.Topics != "" {
			t := e.Topics
			row.Topics = &t
		}
		if d, byAddr := r.attribute(it.src, e.Host); d != nil {
			id, name := d.ID, d.Name
			row.DeviceID, row.Device, row.SiteID, row.ByAddr, row.ByName = &id, &name, d.SiteID, byAddr, !byAddr
		}
		rows = append(rows, row)
	}
	if err := r.Store.InsertLogs(ctx, rows); err != nil {
		slog.Warn("syslog: batch not stored", "rows", len(rows), "err", err)
		return
	}
	r.holdCaps(ctx, rows)
	if r.Rules != nil {
		var mine []fleet.LogRow
		for _, row := range rows {
			if row.DeviceID != nil && row.ByAddr { // a name in a message is anybody's to write (REVIEW R1)
				mine = append(mine, row)
			}
		}
		if len(mine) > 0 { // the watch below sees the batch whatever the rules do
			guard.Do("log rules", func() { r.Rules(ctx, mine) })
		}
	}
	if r.Watch != nil {
		r.mu.RLock()
		mgmt := r.mgmt
		r.mu.RUnlock()
		for i, row := range rows { // one row per batch item, in order
			// only what came from the router's own address: anybody can
			// write a router's name into a message (REVIEW R1, R2)
			if row.DeviceID != nil && row.ByAddr {
				// a write on routers needs more (REVIEW S3): an interface
				// address is easy to forge from the LAN and a UDP source from
				// anywhere - TCP from the management address only. That makes
				// the sender sure, not the message: RouterOS itself cuts a
				// message at a line break inside a user name, and the watch
				// tells the pieces from a real one by the fields of the CEF
				// format (attack review A6, ADR-0011)
				sure := (batch[i].tcp || r.TrustUDP) && mgmt[row.Src][*row.DeviceID]
				guard.Do("login watch", func() { r.Watch(ctx, *row.DeviceID, time.UnixMilli(row.TS), entries[i], sure) })
			}
		}
	}
	if r.Pub == nil {
		return
	}
	// one live update per site and batch (unrecognised senders: site nil —
	// only those who see every device get them)
	bySite := map[int64][]fleet.LogRow{}
	var unknown []fleet.LogRow
	for _, row := range rows {
		switch {
		case row.DeviceID == nil:
			unknown = append(unknown, row)
		case row.SiteID == nil:
			bySite[0] = append(bySite[0], row)
		default:
			bySite[*row.SiteID] = append(bySite[*row.SiteID], row)
		}
	}
	for site, list := range bySite {
		var sid *int64
		if site != 0 {
			s := site
			sid = &s
		}
		r.Pub.Publish(poller.Event{SiteID: sid, Payload: map[string]any{"type": "logs", "rows": list}})
	}
	if len(unknown) > 0 {
		r.Pub.Publish(poller.Event{SiteID: nil, Unrecognised: true, Payload: map[string]any{"type": "logs", "rows": unknown}})
	}
}

// holdCaps holds the row caps while messages come in (attack review A7: the
// hourly pruning let a flood store 48 MB a second meanwhile). A device - or
// the unrecognised senders together - that went over its cap by a tenth (at
// least one batch) is cut back to the cap now, on this goroutine: nothing
// more is stored until it is done, so what a sender can make the table hold
// is its cap, the tenth and one batch.
func (r *Receiver) holdCaps(ctx context.Context, rows []fleet.LogRow) {
	if r.Retention == nil {
		return
	}
	if r.counts == nil {
		r.recount(ctx)
	}
	_, limit := r.Retention()
	over := int64(limit + max(limit/10, flushMax))
	var cut []int64
	for i := range rows {
		id := int64(0)
		if rows[i].DeviceID != nil {
			id = *rows[i].DeviceID
		}
		if r.counts[id]++; r.counts[id] == over+1 {
			cut = append(cut, id)
		}
	}
	for _, id := range cut {
		device := &id
		if id == 0 {
			device = nil
		}
		removed, left, err := r.Store.TrimLogs(ctx, device, limit, nil)
		if err != nil {
			slog.Warn("syslog: cap not applied", "device", id, "err", err)
			r.counts[id] = int64(limit) // tried again a tenth later
			continue
		}
		r.counts[id] = left
		slog.Info("syslog: over its cap, oldest messages removed", "device", id, "rows", removed)
	}
}

func (r *Receiver) recount(ctx context.Context) {
	counts, err := r.Store.LogCounts(ctx)
	if err != nil {
		slog.Warn("syslog: stored messages not counted", "err", err)
		counts = map[int64]int64{}
	}
	r.counts = counts
}

// prune: the hourly pruning by age and by the caps. It can take long (a
// lower cap or fewer days were set, or the table is from a version that
// stored a flood): between its batches the receiver goes on storing.
func (r *Receiver) prune(ctx context.Context) {
	if r.Retention == nil {
		return
	}
	days, limit := r.Retention()
	n, err := r.Store.PruneLogs(ctx, days, limit, func(ctx context.Context) error { return r.storeFor(ctx, pruneYield) })
	if err != nil {
		slog.Warn("syslog: pruning failed", "err", err)
	} else if n > 0 {
		slog.Info("syslog: old messages removed", "rows", n)
	}
	r.recount(ctx)
}

// storeFor stores what comes in for d (the pause between two batches of the
// pruning: other writers get the write lock in it too).
func (r *Receiver) storeFor(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	var batch []item
	for {
		select {
		case <-ctx.Done():
			r.write(context.Background(), batch)
			return ctx.Err()
		case it := <-r.queue:
			if batch = append(batch, it); len(batch) >= flushMax {
				r.write(context.WithoutCancel(ctx), batch)
				batch = batch[:0]
			}
		case <-t.C:
			r.write(context.WithoutCancel(ctx), batch)
			return nil
		}
	}
}
