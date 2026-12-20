package dbs

import (
	"crypto/x509"
	"errors"
	"net"
	"os"
	"testing"
)

type addrConn struct {
	net.Conn
	addr net.Addr
}

func (c addrConn) RemoteAddr() net.Addr { return c.addr }

// unixConn looks like the accepted end of a unix socket.
type unixConn struct{ net.Conn }

func (unixConn) LocalAddr() net.Addr  { return &net.UnixAddr{Name: "/run/lmd-ng.sock", Net: "unix"} }
func (unixConn) RemoteAddr() net.Addr { return &net.UnixAddr{Name: "", Net: "unix"} }

func TestTrustedPeers(t *testing.T) {
	euid := uint32(os.Geteuid())

	defer func(old func(net.Conn) (uint32, error)) { peerUID = old }(peerUID)

	for name, tc := range map[string]struct {
		conn  net.Conn
		uid   uint32
		err   error
		group string
		want  bool
	}{
		"other machine":               {conn: addrConn{addr: &net.TCPAddr{IP: net.ParseIP("10.0.0.9"), Port: 5}}, want: false},
		"loopback without a cert":     {conn: addrConn{addr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 5}}, want: false},
		"loopback v6 without a cert":  {conn: addrConn{addr: &net.TCPAddr{IP: net.ParseIP("::1"), Port: 5}}, want: false},
		"unix, root":                  {conn: unixConn{}, uid: 0, want: true},
		"unix, the server's own user": {conn: unixConn{}, uid: euid, want: true},
		"unix, another user":          {conn: unixConn{}, uid: euid + 1000, want: false},
		"unix, unknown, no group":     {conn: unixConn{}, err: errors.New("no credentials"), want: true},
		"unix, unknown, with group":   {conn: unixConn{}, err: errors.New("no credentials"), group: "www-data", want: false},
	} {
		peerUID = func(net.Conn) (uint32, error) { return tc.uid, tc.err }

		s := newTestServer()
		s.cfg.Server.SocketGroup = tc.group

		if got := s.trusted(tc.conn, nil); got != tc.want {
			t.Errorf("%s: trusted = %v, want %v", name, got, tc.want)
		}
	}
}

func TestLoopbackPeerIsTrustedOnlyWithTheHostsOwnCertificate(t *testing.T) {
	loopback := addrConn{addr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 5}}

	s := newTestServer()
	s.ownCert = []byte{1, 2, 3}

	if !s.trusted(loopback, &x509.Certificate{Raw: []byte{1, 2, 3}}) {
		t.Error("the host's own certificate on loopback should be trusted")
	}

	if s.trusted(loopback, &x509.Certificate{Raw: []byte{9, 9, 9}}) {
		t.Error("another certificate on loopback must not be trusted")
	}

	s.ownCert = nil

	if s.trusted(loopback, &x509.Certificate{}) {
		t.Error("without a known own certificate nothing on TCP is trusted")
	}
}
