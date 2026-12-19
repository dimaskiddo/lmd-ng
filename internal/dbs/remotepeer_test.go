package dbs

import (
	"net"
	"testing"
)

type addrConn struct {
	net.Conn
	addr net.Addr
}

func (c addrConn) RemoteAddr() net.Addr { return c.addr }

func TestRemotePeer(t *testing.T) {
	for name, tc := range map[string]struct {
		addr net.Addr
		want bool
	}{
		"other machine": {&net.TCPAddr{IP: net.ParseIP("10.0.0.9"), Port: 40000}, true},
		"loopback v4":   {&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 40000}, false},
		"loopback v6":   {&net.TCPAddr{IP: net.ParseIP("::1"), Port: 40000}, false},
		"unix socket":   {&net.UnixAddr{Name: "/run/lmd-ng.sock", Net: "unix"}, false},
	} {
		if got := remotePeer(addrConn{addr: tc.addr}); got != tc.want {
			t.Errorf("%s: remotePeer = %v, want %v", name, got, tc.want)
		}
	}
}
