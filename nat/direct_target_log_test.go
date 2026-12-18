package nat

import (
	"net"
	"strings"
	"testing"
)

func TestDirectTargetLog(t *testing.T) {
	for _, result := range []string{"connected", "failed"} {
		line := directTargetLog("a@example\nforged", &net.UDPAddr{IP: net.ParseIP("203.0.113.1"), Port: 1234}, "rdp", "127.0.0.1:3389", result, "connection refused")
		for _, want := range []string{`email="a@example\nforged"`, `transport_ip="203.0.113.1"`, `port="3389"`, `target="127.0.0.1:3389"`, `result="` + result + `"`, `reason="connection refused"`} {
			if !strings.Contains(line, want) {
				t.Fatalf("missing %s: %s", want, line)
			}
		}
		if strings.Contains(line, "\n") {
			t.Fatal("log injection")
		}
	}
}
