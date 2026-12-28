package ops

// Reboot confirmation (REVIEW R14): a reboot sent from the device page is
// only "sent" until the poller sees the router back with an uptime lower
// than before — its device-rebooted event. The watch sits in the poller's
// fan-out and writes the outcome to the activity log for the one who sent it.

import (
	"context"
	"fmt"
	"sync"
	"time"

	"mayak/internal/auth"
	"mayak/internal/fleet"
	"mayak/internal/guard"
	"mayak/internal/poller"
)

// RebootWait: how long a sent reboot waits for its confirmation by default.
const RebootWait = 10 * time.Minute

// RebootWatch confirms reboots by the next polls.
type RebootWatch struct {
	Store *fleet.Store
	Wait  time.Duration // 0: RebootWait

	mu      sync.Mutex
	pending map[int64]*rebootWait
}

type rebootWait struct {
	u     *auth.User
	name  string
	at    time.Time
	timer *time.Timer
}

// Expect: a reboot of the device was sent by u just now.
func (w *RebootWatch) Expect(u *auth.User, deviceID int64, name string) {
	if w == nil {
		return
	}
	wait := w.Wait
	if wait <= 0 {
		wait = RebootWait
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.pending == nil {
		w.pending = map[int64]*rebootWait{}
	}
	if old := w.pending[deviceID]; old != nil {
		old.timer.Stop()
	}
	p := &rebootWait{u: u, name: name, at: time.Now()}
	unconfirmed := func() {
		if w.take(deviceID, p) {
			ctx := context.Background()
			w.Store.LogAt(ctx, p.u, w.Store.SitesOfDevices(ctx, []int64{deviceID}), "device-reboot-unconfirmed", p.name,
				fmt.Sprintf("no restart seen within %s: the router may not have rebooted", wait))
		}
	}
	p.timer = time.AfterFunc(wait, func() { guard.Do("reboot watch", unconfirmed) })
	w.pending[deviceID] = p
}

// take removes p if it is still the reboot awaited on the device.
func (w *RebootWatch) take(deviceID int64, p *rebootWait) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.pending[deviceID] != p {
		return false
	}
	delete(w.pending, deviceID)
	p.timer.Stop()
	return true
}

// Publish takes the poller's events: a device-rebooted one confirms the
// reboot awaited on that device.
func (w *RebootWatch) Publish(ev poller.Event) {
	if w == nil || ev.Payload["type"] != "device-rebooted" {
		return
	}
	id, ok := ev.Payload["deviceId"].(int64)
	if !ok {
		return
	}
	w.mu.Lock()
	p := w.pending[id]
	w.mu.Unlock()
	if p == nil || !w.take(id, p) {
		return
	}
	uptime, _ := ev.Payload["uptime"].(string)
	detail := fmt.Sprintf("back %s after the reboot was sent, uptime %s", time.Since(p.at).Round(time.Second), uptime)
	guard.Go("reboot watch", func() {
		ctx := context.Background()
		w.Store.LogAt(ctx, p.u, w.Store.SitesOfDevices(ctx, []int64{id}), "device-reboot-confirmed", p.name, detail)
	})
}
