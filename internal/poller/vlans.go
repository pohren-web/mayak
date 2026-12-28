package poller

// What a router has of VLANs (queue 140): one fixed script that only reads
// (routeros.VLANRead), over the account of the polls. No way to write: it takes
// no script, and needs no mark for writing.

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	"mayak/internal/fleet"
	"mayak/internal/routeros"
)

// VLANReader reads them; the text is for vlan.Parse.
type VLANReader interface {
	ReadVLANs(ctx context.Context, t fleet.Target) (string, error)
}

// ReadVLANs reads a live router (not a demo device, not SNMP): over the polling
// session, or - polled over REST, which answers no script to an account that may
// only read - over a login by SSH of its own, like a backup.
func (l *Live) ReadVLANs(ctx context.Context, t fleet.Target) (string, error) {
	switch {
	case IsDemo(t):
		return "", errors.New("demo device: never contacted in live mode")
	case t.Method == "snmp":
		return "", errors.New("SNMP-only device: no commands")
	case unpinnedSecond(t):
		return "", errUnpinnedSecond
	}
	as, err := l.proofOf(t)
	if err != nil {
		return "", err
	}
	script := routeros.AsScript(routeros.VLANRead("ssh")) // both ways come by ssh
	var out string
	if t.Method == "rest" {
		if t.Username == "" || as.none() {
			return "", errors.New("no SSH user and password stored for this device")
		}
		id := t.ID
		c := routeros.New(routeros.Config{User: t.Username, Password: as.password, Key: as.key, PinnedKey: t.SSHHostKey, DialTimeout: 8 * time.Second, RetryRefused: true,
			Addr:       net.JoinHostPort(strings.Trim(t.Host, "[]"), strconv.Itoa(t.SSHPort)),
			OnFirstUse: func(fp string) { l.Store.PinHostKey(context.Background(), id, fp) }})
		defer c.Close()
		out, err = c.Run(ctx, script)
	} else {
		out, err = l.session(t, as).Run(ctx, script)
	}
	if line, bad := routeros.CommandFailed(out); bad {
		return "", errors.New(line)
	}
	if err != nil {
		return "", errors.New(classify(err).Error)
	}
	return out, nil
}

// ReadVLANs of the simulator: a bridge "bridge-local" with VLANs 10 and 20 on
// five ports, Mayak in VLAN 10 by ether2. sim-vlan-off: the bridge does not
// filter yet; sim-vlan-chip: the VLANs are in the switch chip; sim-vlan-none: no
// bridge at all.
func (m Mock) ReadVLANs(_ context.Context, t fleet.Target) (string, error) {
	if t.Method == "snmp" {
		return "", errors.New("SNMP-only device: no commands")
	}
	if mockCut(t.ID) {
		return "", errors.New("timeout")
	}
	b := []string{`kind *1 {"name":"ether1","type":"ether"}`, `kind *9 {"name":"bridge-local","type":"bridge"}`,
		`address *1 {"address":"198.51.100.2/30","interface":"ether1"}`}
	filtering, chip := !hasTag(t, "sim-vlan-off"), 0
	if hasTag(t, "sim-vlan-chip") {
		chip = 3
	}
	if !hasTag(t, "sim-vlan-none") {
		b = append(b, `bridge *9 {"disabled":false,"ether-type":33024,"frame-types":"admit-all","name":"bridge-local","pvid":1,"vlan-filtering":`+strconv.FormatBool(filtering)+`}`)
		for i, x := range []struct{ pvid, types string }{{"1", admitAllFrames}, {"10", admitAllFrames}, {"20", admitAllFrames}, {"1", "admit-only-vlan-tagged"}} {
			n := strconv.Itoa(i + 2)
			if !filtering {
				x.pvid, x.types = "1", admitAllFrames
			}
			b = append(b, `port *`+n+` {"bridge":"bridge-local","disabled":false,"dynamic":false,"frame-types":"`+x.types+`","ingress-filtering":true,"interface":"ether`+n+`","pvid":`+x.pvid+`,"tag-stacking":false}`)
		}
		if filtering {
			b = append(b, `row *1 {"bridge":"bridge-local","disabled":false,"tagged":["bridge-local","ether2","ether5"],"untagged":["ether3"],"vlan-ids":[10]}`,
				`row *2 {"bridge":"bridge-local","disabled":false,"tagged":["bridge-local","ether5"],"untagged":[],"vlan-ids":[20]}`,
				`iface *20 {"disabled":false,"interface":"bridge-local","name":"vlan10-mgmt","vlan-id":10}`, `iface *21 {"disabled":false,"interface":"bridge-local","name":"vlan20-cams","vlan-id":20}`,
				`address *2 {"address":"10.10.0.1/24","interface":"vlan10-mgmt"}`,
				`conn *1 {"interface":"vlan10-mgmt","local":"10.10.0.1","nexthop":"10.10.0.200","remote":"10.10.0.200"}`,
				`host *1 {"bridge":"bridge-local","mac-address":"02:00:00:00:02:00","on-interface":"ether2","vid":10}`)
		} else {
			b = append(b, `address *2 {"address":"10.10.0.1/24","interface":"bridge-local"}`,
				`conn *1 {"interface":"bridge-local","local":"10.10.0.1","nexthop":"10.10.0.200","remote":"10.10.0.200"}`,
				`host *1 {"bridge":"bridge-local","mac-address":"02:00:00:00:02:00","on-interface":"ether2","vid":0}`)
		}
		b = append(b, `arp *1 {"address":"10.10.0.200","mac-address":"02:00:00:00:02:00"}`)
	}
	b = append(b, `chip *1 {"type":"Marvell-98DX3236"}`, `chipvlans * {"n":`+strconv.Itoa(chip)+`}`, `end * {}`)
	return strings.Join(b, "\r\n") + "\r\n", nil
}

const admitAllFrames = "admit-all"
