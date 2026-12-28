package scan

import (
	"context"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/guard"
)

// Store: what a scan reads of the fleet.
type Store interface {
	Recognise(ctx context.Context, addrs []string, resolved map[string][]string) (map[string]fleet.Seen, error)
	DNSHosts(ctx context.Context) ([]string, error)
	DemoHosts(ctx context.Context) (map[string]bool, error)
}

// Result: one address that answered, was left out, or is a device here.
type Result struct {
	Address   string           `json:"address"`
	Services  []Service        `json:"services"`
	RouterOS  bool             `json:"routeros"`
	Skipped   string           `json:"skipped,omitempty"` // why it was not contacted
	Device    *fleet.Known     `json:"device,omitempty"`
	Neighbour *fleet.Candidate `json:"neighbour,omitempty"`
}

// Status of the last scan.
type Status struct {
	State    string   `json:"state"` // idle, running, done, cancelled
	Ranges   string   `json:"ranges,omitempty"`
	Ports    Ports    `json:"ports"`
	By       string   `json:"by,omitempty"`
	Started  string   `json:"started,omitempty"`
	Finished string   `json:"finished,omitempty"`
	Total    int      `json:"total"`
	Done     int      `json:"done"`
	Results  []Result `json:"results"`

	unmatched error // the devices here could not be read: Device is not set
}

// Runner runs one scan at a time and keeps the last one's results.
type Runner struct {
	Prober      Prober
	Store       Store
	Live        bool // the documentation and demo addresses are never contacted
	Concurrency int  // default 64

	mu       sync.Mutex
	job      *job
	resolved map[string][]string
}

type job struct {
	st      Status
	order   map[string]int
	results map[string]Result
	cancel  context.CancelFunc
	stopped bool // asked to stop: "cancelled" once the knocks under way end
	ended   chan struct{}
}

var docNets = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8::/32"),
}

// IsDocumentation: an RFC 5737 / RFC 3849 address.
func IsDocumentation(a netip.Addr) bool {
	for _, n := range docNets {
		if n.Contains(a) {
			return true
		}
	}
	return false
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05") }

// Start begins a scan of addrs (from Expand); errBusy while one runs.
func (r *Runner) Start(ctx context.Context, addrs []netip.Addr, ranges string, p Ports, by string) (Status, error) {
	j, err := r.start(ctx, addrs, ranges, p, by)
	if err != nil {
		return Status{}, err
	}
	return r.statusOf(ctx, j), nil
}

// Run scans and waits for the end; ctx ending stops it.
func (r *Runner) Run(ctx context.Context, addrs []netip.Addr, ranges string, p Ports, by string) (Status, error) {
	j, err := r.start(ctx, addrs, ranges, p, by)
	if err != nil {
		return Status{}, err
	}
	select {
	case <-j.ended:
	case <-ctx.Done():
		j.cancel()
		<-j.ended
	}
	return r.statusOf(ctx, j), nil
}

func (r *Runner) start(ctx context.Context, addrs []netip.Addr, ranges string, p Ports, by string) (*job, error) {
	demo, err := r.Store.DemoHosts(ctx)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	if r.job != nil && r.job.st.State == "running" {
		r.mu.Unlock()
		return nil, errBusy
	}
	jctx, cancel := context.WithCancel(context.Background())
	j := &job{st: Status{State: "running", Ranges: ranges, Ports: p, By: by, Started: stamp(time.Now()), Total: len(addrs)},
		order: map[string]int{}, results: map[string]Result{}, cancel: cancel, ended: make(chan struct{})}
	for i, a := range addrs {
		j.order[a.String()] = i
	}
	r.job = j
	r.mu.Unlock()

	guard.Go("network scan", func() { r.run(jctx, j, addrs, p, demo) })
	return j, nil
}

// ErrBusy: a scan is running.
func ErrBusy(err error) bool { return err == errBusy }

func (r *Runner) run(ctx context.Context, j *job, addrs []netip.Addr, p Ports, demo map[string]bool) {
	defer close(j.ended)
	defer j.cancel()
	if r.Live {
		guard.Do("network scan: names", func() { r.resolve(ctx) })
	}
	n := r.Concurrency
	if n <= 0 {
		n = 64
	}
	work := make(chan netip.Addr)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		guard.Go("network scan", func() {
			defer wg.Done()
			for a := range work {
				res := Result{Address: a.String(), Services: []Service{}}
				switch {
				case r.Live && IsDocumentation(a):
					res.Skipped = "a documentation address: never contacted"
				case r.Live && demo[a.String()]:
					res.Skipped = "the address of a demo device: never contacted"
				default:
					guard.Do("network scan: address", func() { res.Services = r.Prober.Probe(ctx, a, p) })
					if res.Services == nil {
						res.Services = []Service{}
					}
				}
				for _, s := range res.Services {
					res.RouterOS = res.RouterOS || s.RouterOS
				}
				r.mu.Lock()
				if ctx.Err() == nil || len(res.Services) > 0 {
					j.st.Done++
					if len(res.Services) > 0 || res.Skipped != "" {
						j.results[res.Address] = res
					}
				}
				r.mu.Unlock()
			}
		})
	}
feed:
	for _, a := range addrs {
		select {
		case work <- a:
		case <-ctx.Done():
			break feed
		}
	}
	close(work)
	wg.Wait()
	r.mu.Lock()
	j.st.Finished = stamp(time.Now())
	j.st.State = "done"
	if j.stopped {
		j.st.State = "cancelled"
	}
	r.mu.Unlock()
}

// resolve looks up the hosts here that are DNS names, so an address one of
// them points at counts as that device (SPEC M12: "by DNS name").
func (r *Runner) resolve(ctx context.Context) {
	names, err := r.Store.DNSHosts(ctx)
	if err != nil || len(names) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out := map[string][]string{}
	for _, n := range names {
		if list, err := net.DefaultResolver.LookupHost(ctx, n); err == nil {
			out[n] = list
		}
	}
	r.mu.Lock()
	for _, n := range names { // no answer now: what it was the last time
		if _, ok := out[n]; !ok && r.resolved[n] != nil {
			out[n] = r.resolved[n]
		}
	}
	r.resolved = out
	r.mu.Unlock()
}

// Cancel stops a running scan; false when none runs.
func (r *Runner) Cancel() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.job == nil || r.job.st.State != "running" || r.job.stopped {
		return false
	}
	r.job.stopped = true
	r.job.cancel()
	return true
}

// Status: the last scan, each address matched to what the fleet knows now
// (a device added since shows as one).
func (r *Runner) Status(ctx context.Context) Status {
	r.mu.Lock()
	j := r.job
	r.mu.Unlock()
	if j == nil {
		return Status{State: "idle", Ports: DefaultPorts, Results: []Result{}}
	}
	return r.statusOf(ctx, j)
}

func (r *Runner) statusOf(ctx context.Context, j *job) Status {
	r.mu.Lock()
	st := j.st
	order := j.order
	list := make([]Result, 0, len(j.results))
	for _, res := range j.results {
		list = append(list, res)
	}
	resolved := r.resolved
	r.mu.Unlock()
	sort.Slice(list, func(i, k int) bool { return order[list[i].Address] < order[list[k].Address] })
	addrs := make([]string, len(list))
	for i, res := range list {
		addrs[i] = res.Address
	}
	seen, err := r.Store.Recognise(ctx, addrs, resolved)
	if st.unmatched = err; err == nil {
		for i := range list {
			if s, ok := seen[list[i].Address]; ok {
				list[i].Device, list[i].Neighbour = s.Device, s.Neighbour
			}
		}
	}
	st.Results = list
	return st
}
