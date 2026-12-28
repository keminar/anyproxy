package nat

import (
	"net"
	"strings"
	"testing"
)

func TestDirectTargetLog(t *testing.T) {
	for _, result := range []string{"connected", "failed"} {
		line := directTargetLog("a@example\nforged", "vps@example\nforged", &net.UDPAddr{IP: net.ParseIP("203.0.113.1"), Port: 1234}, "rdp", "127.0.0.1:3389", result, "connection refused")
		for _, want := range []string{`email="a@example\nforged"`, `transport_ip="203.0.113.1"`, `tag="rdp"`, `port="3389"`, `target="127.0.0.1:3389"`, `result="` + result + `"`, `reason="connection refused"`, `vps_email="vps@example\nforged"`} {
			if !strings.Contains(line, want) {
				t.Fatalf("missing %s: %s", want, line)
			}
		}
		if strings.Contains(line, "\n") {
			t.Fatal("log injection")
		}
	}
}

func TestDirectTargetLogVPSAttribution(t *testing.T) {
	for _, tt := range []struct {
		name, vpsEmail, endpoint string
		port                     int
		want                     string
	}{
		{name: "matching session endpoint", vpsEmail: "vps@example.com", endpoint: "203.0.113.1:1234", port: 1234, want: "vps@example.com"},
		{name: "no VPS identity from broker", endpoint: "203.0.113.1:1234", port: 1234},
		{name: "same IP different port", vpsEmail: "vps@example.com", endpoint: "203.0.113.1:1234", port: 5678},
		{name: "different IP same port", vpsEmail: "vps@example.com", endpoint: "203.0.113.2:1234", port: 1234},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dc := directConn{email: "a@example.com", vpsEmail: tt.vpsEmail, vpsEndpoints: []directCandidate{{Addr: tt.endpoint}}}
			remote := &net.UDPAddr{IP: net.ParseIP("203.0.113.1"), Port: tt.port}
			line := directTargetLog(dc.email, dc.transportVPSEmail(remote), remote, "rdp", "", "failed", "no forward target")
			if !strings.Contains(line, ` vps_email="`+tt.want+`"`) {
				t.Fatalf("unexpected VPS attribution: %s", line)
			}
		})
	}
}
