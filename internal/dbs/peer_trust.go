package dbs

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"

	"github.com/dimaskiddo/lmd-ng/internal/util"
)

// peerUID is a variable so a test can stand in a user other than the server's.
var peerUID = util.PeerUID

// trusted reports whether conn belongs to whoever runs this server, as opposed
// to a client that is only allowed to have files scanned. Such a client is a
// web server user in socket_group, or a machine or hook holding a certificate
// from 'cert issue'. Only a trusted peer may reload the server or make it open
// files by path, which it does with its own rights. peer is the certificate the
// client presented, or nil. A connection is judged once, when it starts.
func (s *Server) trusted(conn net.Conn, peer *x509.Certificate) bool {
	if addr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		return addr.IP.IsLoopback() && peer != nil && len(s.ownCert) > 0 && bytes.Equal(peer.Raw, s.ownCert)
	}

	if conn.LocalAddr().Network() != "unix" {
		return true
	}

	uid, err := peerUID(conn)
	if err != nil {
		// Without credentials only the socket's owner may have connected, unless
		// a group was let in.
		return s.cfg.Server.SocketGroup == ""
	}

	return uid == 0 || int(uid) == os.Geteuid()
}

// peerCertificate is the certificate the client presented, or nil without TLS.
func peerCertificate(conn net.Conn) *x509.Certificate {
	tc, ok := conn.(*tls.Conn)
	if !ok {
		return nil
	}

	if certs := tc.ConnectionState().PeerCertificates; len(certs) > 0 {
		return certs[0]
	}

	return nil
}
