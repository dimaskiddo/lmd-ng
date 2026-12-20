package config

import (
	"runtime"
	"testing"
)

func TestDialEndpoint(t *testing.T) {
	for _, tc := range []struct {
		name         string
		s            ServerConfig
		wantNet, adr string
	}{
		{"remote wins", ServerConfig{Network: "unix", SocketPath: "/x.sock", RemoteAddress: "10.0.0.5:7890"}, "tcp", "10.0.0.5:7890"},
		{"unix is untouched", ServerConfig{Network: "unix", SocketPath: "/x.sock"}, "unix", "/x.sock"},
		{"listen-everywhere becomes loopback", ServerConfig{Network: "tcp", Address: "0.0.0.0:7890"}, "tcp", "127.0.0.1:7890"},
		{"empty host becomes loopback", ServerConfig{Network: "tcp", Address: ":7890"}, "tcp", "127.0.0.1:7890"},
		{"ipv6 any becomes loopback", ServerConfig{Network: "tcp", Address: "[::]:7890"}, "tcp", "[::1]:7890"},
		{"unix remote is the socket", ServerConfig{Network: "tcp", Address: "127.0.0.1:7890", RemoteAddress: "unix:/run/lmd-ng.sock"}, "unix", "/run/lmd-ng.sock"},
		{"named host is kept", ServerConfig{Network: "tcp", Address: "10.1.2.3:7890"}, "tcp", "10.1.2.3:7890"},
	} {
		network, address := tc.s.DialEndpoint()
		if network != tc.wantNet || address != tc.adr {
			t.Errorf("%s: got %s %s, want %s %s", tc.name, network, address, tc.wantNet, tc.adr)
		}
	}
}

func TestRemoteAddressValidation(t *testing.T) {
	for addr, wantErr := range map[string]bool{
		"":                 false,
		"10.0.0.5:7890":    false,
		"dbs.example:7890": false,
		"10.0.0.5":         true,
		":7890":            true,
		"10.0.0.5:0":       true,
		"10.0.0.5:99999":   true,
		"10.0.0.5:http":    true,
	} {
		if err := (ServerConfig{RemoteAddress: addr}).Validate(); (err != nil) != wantErr {
			t.Errorf("remote_address %q: err = %v, wantErr %v", addr, err, wantErr)
		}
	}
}

func TestUnixRemoteAddressNeedsAnAbsolutePath(t *testing.T) {
	for addr, wantErr := range map[string]bool{
		"unix:/run/lmd-ng.sock": runtime.GOOS == "windows",
		"unix:lmd-ng.sock":      true,
		"unix:":                 true,
	} {
		if err := (ServerConfig{RemoteAddress: addr}).Validate(); (err != nil) != wantErr {
			t.Errorf("remote_address %q: err = %v, wantErr %v", addr, err, wantErr)
		}
	}
}

func TestListenersFollowTheNetwork(t *testing.T) {
	base := ServerConfig{SocketPath: "/x.sock", Address: "127.0.0.1:7890"}

	tcp, unix, both := base, base, base
	tcp.Network, unix.Network, both.Network = "tcp", "unix", "both"

	if u, a := tcp.Listeners(); u != "" || a != base.Address {
		t.Errorf("tcp: got %q %q", u, a)
	}

	if u, a := unix.Listeners(); u != base.SocketPath || a != "" {
		t.Errorf("unix: got %q %q", u, a)
	}

	wantUnix, wantNet := base.SocketPath, "unix"
	if runtime.GOOS == "windows" {
		wantUnix, wantNet = "", "tcp"
	}

	if u, a := both.Listeners(); u != wantUnix || a != base.Address {
		t.Errorf("both: got %q %q", u, a)
	}

	if network, _ := both.Endpoint(); network != wantNet {
		t.Errorf("both endpoint = %s, want %s", network, wantNet)
	}
}

func TestSocketGroupNeedsAUnixSocket(t *testing.T) {
	for _, tc := range []struct {
		network string
		wantErr bool
	}{
		{"unix", false},
		{"both", runtime.GOOS == "windows"},
		{"tcp", true},
	} {
		s := ServerConfig{Network: tc.network, SocketGroup: "www-data", SocketPath: "/x.sock", Address: "127.0.0.1:7890"}
		if err := s.Validate(); (err != nil) != tc.wantErr {
			t.Errorf("network %s: err = %v, wantErr %v", tc.network, err, tc.wantErr)
		}
	}
}

func TestUnknownNetworkIsRefused(t *testing.T) {
	for network, wantErr := range map[string]bool{
		"":     false,
		"unix": false,
		"tcp":  false,
		"both": false,
		"Both": true,
		"udp":  true,
	} {
		if err := (ServerConfig{Network: network}).Validate(); (err != nil) != wantErr {
			t.Errorf("network %q: err = %v, wantErr %v", network, err, wantErr)
		}
	}
}

func TestClientOnlyHostIgnoresListenerSettings(t *testing.T) {
	s := ServerConfig{Network: "tcp", SocketGroup: "www-data", RemoteAddress: "10.0.0.5:7890"}
	if err := s.Validate(); err != nil {
		t.Errorf("a client-only host opens no listener, got %v", err)
	}
}
