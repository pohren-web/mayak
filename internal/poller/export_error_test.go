package poller

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"testing"
)

// Queue 203: a router that is off is no slow export.
func TestExportErrorSaysWhatHappened(t *testing.T) {
	dial := func(err error) error {
		return fmt.Errorf("ssh: %w", &net.OpError{Op: "dial", Net: "tcp", Err: err})
	}
	for want, err := range map[string]error{
		"the router does not answer":                        dial(os.ErrDeadlineExceeded),
		"the router did not answer: ssh: dial tcp: refused": dial(errors.New("refused")),
		"the export did not finish in time":                 fmt.Errorf("/export: %w", context.DeadlineExceeded),
		"authentication failed":                             errors.New("ssh: unable to authenticate"),
	} {
		if got := classifyExport(err).Error(); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
	if got := classifyExport(dial(context.DeadlineExceeded)).Error(); got != "the router does not answer" {
		t.Error(got)
	}
}
