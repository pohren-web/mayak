package syslog

import (
	"fmt"
	"testing"
)

// Attack review A7: one address never holds more than its few connections,
// and the addresses of no device never take a place of the devices' share.
func TestConnLimits(t *testing.T) {
	var l connLimits
	stranger := func(i int) string { return fmt.Sprintf("198.51.100.%d", i) }
	for i := 0; i < strangerAddr; i++ {
		if !l.take(stranger(1), false, strangerAddr, strangerConns) {
			t.Fatalf("connection %d of one stranger refused", i+1)
		}
	}
	if l.take(stranger(1), false, strangerAddr, strangerConns) {
		t.Fatalf("one address of no device holds more than %d connections", strangerAddr)
	}
	taken := strangerAddr
	for i := 2; i < 200; i++ {
		for l.take(stranger(i), false, strangerAddr, strangerConns) {
			taken++
		}
	}
	if taken != strangerConns {
		t.Fatalf("addresses of no device hold %d connections together, want their share of %d", taken, strangerConns)
	}
	// every device still gets in
	for i := 0; i < deviceConns/deviceAddrConns; i++ {
		for n := 0; n < deviceAddrConns; n++ {
			if !l.take(fmt.Sprintf("203.0.113.%d", i), true, deviceAddrConns, deviceConns) {
				t.Fatalf("a device was refused while strangers hold their share (device %d, connection %d)", i, n+1)
			}
		}
	}
	if l.take("203.0.113.250", true, deviceAddrConns, deviceConns) {
		t.Fatal("the devices' share has no end")
	}
	// a connection that ends gives its place back - to its own share only
	l.free("203.0.113.0", true)
	if l.take(stranger(250), false, strangerAddr, strangerConns) {
		t.Fatal("a stranger took the place a device gave back")
	}
	if !l.take("203.0.113.250", true, deviceAddrConns, deviceConns) {
		t.Fatal("the place a device gave back was not given to a device")
	}
	l.free(stranger(1), false)
	l.free(stranger(1), false)
	if _, held := l.perAddr[stranger(1)]; held {
		t.Fatal("an address with no connection left is still kept")
	}
}

// The status names the addresses refused lately: at most maxStrangers of
// them, whoever sends (a flood from many addresses must not grow memory).
func TestRefusedAddressesAreBounded(t *testing.T) {
	r := &Receiver{}
	for i := 0; i < 5000; i++ {
		r.refuse(fmt.Sprintf("198.51.%d.%d", i/250, i%250))
	}
	r.refuse("198.51.100.200")
	r.refuse("198.51.100.200")
	st := r.Status()
	if len(st.Strangers) != maxStrangers {
		t.Fatalf("%d addresses kept, want %d", len(st.Strangers), maxStrangers)
	}
	if st.Refused != 5002 {
		t.Fatalf("refused %d, want 5002", st.Refused)
	}
	if st.Strangers[0].Addr != "198.51.100.200" || st.Strangers[0].Messages != 2 {
		t.Fatalf("the newest first with its count: got %+v", st.Strangers[0])
	}
}
