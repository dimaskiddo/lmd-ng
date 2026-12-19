package config

import "testing"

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
