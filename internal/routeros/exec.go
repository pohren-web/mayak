package routeros

// Running commands that change a router (ADR-0005). RouterOS 7 reports most
// command errors as text with exit status 0 over SSH ("bad command name",
// "no such item", "invalid value for argument ...") and always with HTTP 200
// over REST /execute; the text ends with where it happened: "(line 1 column
// 2)" or "(/ip/address/add (address); line 1)". Verified on the CHR.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
)

var errorTail = regexp.MustCompile(`\((?:[^()]*(?:\([^()]*\))?[^()]*; )?line \d+(?: column \d+)?\)$`)

// CommandFailed reports whether RouterOS answered a command with an error,
// and the error line. Only the last non-empty line is looked at: a script
// stops at its first error, which is then the last thing it printed.
func CommandFailed(out string) (string, bool) {
	// a lone CR starts the line anew (progress of a command): not glued to it
	lines := strings.FieldsFunc(out, func(r rune) bool { return r == '\r' || r == '\n' })
	for i := len(lines) - 1; i >= 0; i-- {
		l := strings.TrimSpace(lines[i])
		if l == "" {
			continue
		}
		if errorTail.MatchString(l) {
			return l, true
		}
		return "", false
	}
	return "", false
}

// Execute runs a script with POST /rest/execute and returns what it printed.
func (r *REST) Execute(ctx context.Context, script string) (string, error) {
	body, _ := json.Marshal(map[string]string{"script": script, "as-string": ""})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.cfg.BaseURL+"/execute", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.SetBasicAuth(r.cfg.User, r.cfg.Password)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	release, err := holdLogin(ctx, r.host)
	if err != nil {
		return "", err
	}
	defer release()
	resp, err := r.http.Do(req)
	if err != nil {
		var changed *IdentityChangedError
		if errors.As(err, &changed) {
			return "", changed
		}
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return "", ErrAuthFailed
	}
	if redirected(resp) {
		return "", fmt.Errorf("%w: %w", ErrRejected, ErrRedirected)
	}
	NoteLogin(r.host, r.cfg.User) // authenticated: anything but 401
	var ans struct {
		Ret     string `json:"ret"`
		Message string `json:"message"`
		Detail  string `json:"detail"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&ans); err != nil && resp.StatusCode < 400 {
		return "", fmt.Errorf("unreadable answer: %w", err)
	}
	if resp.StatusCode >= 400 {
		msg := strings.TrimSpace(ans.Message + " " + ans.Detail)
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		if strings.Contains(ans.Detail, "too many concurrent logins") { // RouterOS 7.25: HTTP 500, but nobody was let in and nothing ran
			return "", fmt.Errorf("%w: %s", ErrRejected, msg)
		}
		if resp.StatusCode >= 500 || strings.Contains(ans.Detail, "Session closed") {
			return "", fmt.Errorf("%w (%s)", ErrUnfinished, msg)
		}
		return "", fmt.Errorf("%w: %s", ErrRejected, msg)
	}
	return ans.Ret, nil
}

// ErrUnfinished: RouterOS gave the request up while its command ran. Measured
// on CHRs (lab_writes_test.go, 2026-12-22): 60 seconds after a request came it
// is answered with HTTP 500 "action timed out" or HTTP 400 "Session closed".
// On 7.24.4 the command then goes on to its end; 7.25.3 stops it there, half
// done. So: neither a success nor a refusal.
var ErrUnfinished = errors.New("RouterOS answers a REST request for 60 seconds at most and gave this one up")

// ErrRejected: the router refused the request itself (HTTP 4xx/5xx).
var ErrRejected = errors.New("rejected by the router")

// UpdateCheck is the answer of /system package update check-for-updates
// (the router asks MikroTik's server; it needs the "policy" permission).
type UpdateCheck struct{ Channel, Installed, Latest, Status string }

// UpdateCheckFromText: the command prints the state while it waits and again
// at the end; the last value of each key wins.
func UpdateCheckFromText(text string) UpdateCheck {
	r := ParseKV(text)
	return UpdateCheck{Channel: r["channel"], Installed: r["installed-version"], Latest: r["latest-version"], Status: r["status"]}
}
