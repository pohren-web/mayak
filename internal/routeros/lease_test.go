package routeros

import "testing"

func TestLeaseAnswers(t *testing.T) {
	l := Lease{Address: "10.0.0.5", MAC: "02:00:5E:10:00:05", Server: `lan "1"`, Comment: `a $b`}
	for _, s := range []string{LeaseAdd(l), LeasePin(l)} {
		if got := Literals(s)[:3]; got[0] != l.MAC || got[1] != l.Server || got[2] != l.Comment {
			t.Errorf("%q", got)
		}
	}
	for line, want := range map[string][2]string{
		"mayak-lease taken 02:AA:00:00:01:27 (:error; line 11)":                                   {"taken", "02:AA:00:00:01:27"},
		"mayak-lease client 10.0.0.9 (:error; line 8)":                                            {"client", "10.0.0.9"},
		"mayak-lease no-server (:error; line 7)":                                                  {"no-server", ""},
		"failure: already have static lease for this client (/ip/dhcp-server/lease/add; line 40)": {},
	} {
		if w, of := LeaseProblem(line); w != want[0] || of != want[1] {
			t.Errorf("%q: %q %q", line, w, of)
		}
	}
	if !LeaseDone("  SEQ HOST\r\n\r\nmayak-lease done\r\n") || LeaseDone("") {
		t.Error("done")
	}
}

func TestWGLookAnswer(t *testing.T) {
	p, err := ParseWGLook("peer {\"allowed\":[\"10.99.0.2/32\",\"fd99::2/128\"],\"comment\":\"a \\\"b\\\"\",\"disabled\":false}\r\nname {\"name\":\"anna\"}\r\n" +
		"way {\"out\":\"ether1\",\"remote\":\"10.0.2.2\"}\r\nway {\"out\":\"\",\"remote\":\"\"}\r\nend\r\n")
	if err != nil || !p.Found || p.Disabled || p.Name != "anna" || !p.HasName || p.Comment != `a "b"` || len(p.Allowed) != 2 || len(p.Ways) != 2 || p.Ways[1].Remote.IsValid() {
		t.Errorf("%+v %v", p, err)
	}
	if p, err := ParseWGLook("peer {\"allowed\":\"10.99.0.2\",\"comment\":\"\",\"disabled\":true}\r\nend\r\n"); err != nil || !p.Disabled || p.HasName || p.Allowed[0].String() != "10.99.0.2/32" {
		t.Errorf("%+v %v", p, err)
	}
	if p, err := ParseWGLook("end\r\n"); err != nil || p.Found {
		t.Errorf("%+v %v", p, err)
	}
	for _, bad := range []string{"", "peer {\"allowed\":[],\"comment\":\"\"}\r\n", "way x\r\nend"} {
		if _, err := ParseWGLook(bad); err == nil {
			t.Errorf("%q taken", bad)
		}
	}
}
