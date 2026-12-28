package logrules

import (
	"context"
	"errors"
	"testing"
	"time"
)

// failingStore does not give the rules the first times it is asked.
type failingStore struct {
	fail  int
	fired int
}

func (f *failingStore) LogRules(context.Context) ([]Rule, error) {
	if f.fail > 0 {
		f.fail--
		return nil, errors.New("database is locked")
	}
	return []Rule{{ID: 1, Name: "x", Pattern: "link down", Severity: 7, Count: 1, Minutes: 1, Enabled: true}}, nil
}
func (f *failingStore) DeviceTags(context.Context) (map[int64][]string, error) { return nil, nil }
func (f *failingStore) RuleFired(context.Context, int64, int64, time.Time, int, string) error {
	f.fired++
	return nil
}

// Audit D6: the rules could not be read when the first lines came, and the
// service fell over a nil pointer - with the whole server. They are read
// again with the next lines.
func TestRulesNotReadAtFirst(t *testing.T) {
	st := &failingStore{fail: 2}
	s := &Service{Store: st}
	line := []Line{{TS: time.Now().UnixMilli(), DeviceID: 1, Severity: 6, Message: "ether1 link down"}}
	for range 2 {
		s.Observe(context.Background(), line)
	}
	if st.fired != 0 {
		t.Fatalf("fired %d times without rules", st.fired)
	}
	s.Observe(context.Background(), line)
	if st.fired != 1 {
		t.Fatalf("fired %d times once the rules were read, want 1", st.fired)
	}
}
