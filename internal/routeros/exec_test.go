package routeros

import "testing"

// Outputs recorded from RouterOS 7.24.4 (CHR) over SSH exec and REST /execute.
func TestCommandFailed(t *testing.T) {
	failed := map[string]string{
		"bad command name foo (line 1 column 2)\n":                                        "bad command name foo (line 1 column 2)",
		"invalid value for argument address (/ip/address/add (address); line 1)\n":        "invalid value for argument address (/ip/address/add (address); line 1)",
		"no such item (/ip/address/remove; line 1)\n":                                     "no such item (/ip/address/remove; line 1)",
		"not enough permissions (9) (/system/package/update/check-for-updates; line 1)\n": "not enough permissions (9) (/system/package/update/check-for-updates; line 1)",
		"custom (:error; line 1)":                                                         "custom (:error; line 1)",
		"expected command name (line 1 column 1)":                                         "expected command name (line 1 column 1)",
		"checking 10%\rno such item (line 1)":                                             "no such item (line 1)", // a line drawn over
		"probe3\r\nsyntax error (line 2 column 7)\r\n\r\n":                                "syntax error (line 2 column 7)",
	}
	for out, want := range failed {
		if got, ok := CommandFailed(out); !ok || got != want {
			t.Errorf("%q: %q %v, want %q", out, got, ok, want)
		}
	}
	for _, out := range []string{
		"",
		"probe1\r\n",
		"            channel: stable\r\n  installed-version: 7.24.4\r\n\r\n",
		"Flags: D - DYNAMIC\r\n#   ADDRESS       NETWORK   INTERFACE  VRF \r\n0 D 10.0.2.15/24  10.0.2.0  ether1     main",
		"error on line 3 of the config (see notes)\n", // not the RouterOS error form
	} {
		if got, ok := CommandFailed(out); ok {
			t.Errorf("%q taken for an error: %q", out, got)
		}
	}
}

// A multi-line command becomes one parsed script; one line stays as it is.
// On the CHR: without it, line 3 of ":put one / bad address / :put three"
// ran after line 2 failed, and "(line 1)" errors hid behind later output.
func TestAsScript(t *testing.T) {
	if got := AsScript("  /system identity print \n"); got != "/system identity print" {
		t.Errorf("one line: %q", got)
	}
	got := AsScript(":put \"one\"\n/ip address add address=bad interface=ether1\n:put \"$x?\"")
	want := `{ :local f [:parse ":put \"one\"\n/ip address add address=bad interface=ether1\n:put \"\$x\?\""]; $f }`
	if got != want {
		t.Errorf("several lines:\n got %s\nwant %s", got, want)
	}
	if q := Quote("ü\t\x01"); q != `"\C3\BC\t\01"` {
		t.Errorf("quote: %s", q)
	}
}

func TestUpdateCheckFromText(t *testing.T) {
	// CHR 7.24.4, run with an account that has the "policy" permission
	out := "            channel: stable                       \r\n               mode: https                        \r\n  check-certificate: yes                          \r\n" +
		"         ip-version: auto                         \r\n  installed-version: 7.24.4                       \r\n             status: finding out latest version...\r\n\r\n" +
		"            channel: stable                      \r\n               mode: https                       \r\n  check-certificate: yes                         \r\n" +
		"         ip-version: auto                        \r\n  installed-version: 7.24.4                      \r\n     latest-version: 7.24.4                      \r\n" +
		"             status: System is already up to date"
	got := UpdateCheckFromText(out)
	if got != (UpdateCheck{Channel: "stable", Installed: "7.24.4", Latest: "7.24.4", Status: "System is already up to date"}) {
		t.Fatalf("%+v", got)
	}
}
