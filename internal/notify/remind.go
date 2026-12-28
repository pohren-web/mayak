package notify

// Reminders while a router stays down (device.still-offline): a webhook
// that takes the event is told again every RemindOfflineH hours after the
// router was last seen - at most one reminder a router per look, so a long
// stop of Mayak does not flood. The slot last told is kept in the database:
// a restart neither repeats nor loses one. A router still held back by the
// webhook's hold time gets no reminder yet.

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"mayak/internal/fleet"
)

func (s *Service) remind(ctx context.Context) {
	hooks, err := s.Store.Webhooks(ctx)
	if err != nil {
		return
	}
	var down []fleet.DownDevice
	for i := range hooks {
		h := &hooks[i]
		if !h.Enabled || !slices.Contains(h.Events, "device.still-offline") || h.RemindOfflineH <= 0 {
			continue
		}
		if down == nil {
			if down, err = s.Store.DownDevices(ctx); err != nil {
				slog.Warn("webhooks: reading the routers down", "err", err)
				return
			}
		}
		every := time.Duration(h.RemindOfflineH) * time.Hour
		for j := range down {
			d := &down[j]
			gone := time.Since(d.LastSeen)
			if gone < every || !Matches(h, &d.EventDevice) || s.Store.WebhookHolds(ctx, h.ID, d.ID) {
				continue
			}
			slot := d.LastSeen.Add(gone / every * every)
			if last, err := s.Store.WebhookReminded(ctx, h.ID, d.ID); err != nil || !last.Before(slot) {
				continue
			}
			if err := s.Store.SetWebhookReminded(ctx, h.ID, d.ID, slot); err != nil {
				continue
			}
			ev := Event{Type: "device.still-offline", At: time.Now(), DeviceID: d.ID, Data: map[string]any{
				"status": d.Status, "since": d.LastSeen.UTC().Format("2006-01-02 15:04"), "for": span(gone), "hours": int(gone.Hours()),
			}}
			ev.Summary = Text(h.Lang, ev, &d.EventDevice)
			s.deliver(ctx, h, ev, &d.EventDevice)
		}
	}
}

// span: 5 d 3 h, 26 h, 3 h 20 min.
func span(d time.Duration) string {
	h := int(d.Hours())
	switch {
	case h >= 48:
		return fmt.Sprintf("%d d %d h", h/24, h%24)
	case h >= 1:
		if m := int(d.Minutes()) % 60; m > 0 && h < 10 {
			return fmt.Sprintf("%d h %d min", h, m)
		}
		return fmt.Sprintf("%d h", h)
	}
	return fmt.Sprintf("%d min", int(d.Minutes()))
}
