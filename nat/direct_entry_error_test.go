package nat

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestDirectEntryFailureReason(t *testing.T) {
	for _, tt := range []struct{ reason, want string }{
		{`no forward target for tag "secret-tag"`, "no forward target"},
		{"dial 10.0.0.1:3389 failed: secret-detail", "target service connection failed"},
		{"stream does not match the authorized tag, operation, or protocol", "authorized tag"},
		{"secret-uuid admission detail", "admission denied"},
	} {
		got := directEntryFailureReason(fmt.Errorf("wrapped: %w", &directRejectedError{reason: tt.reason}))
		if !strings.Contains(got, tt.want) || strings.Contains(got, "secret") || strings.Contains(got, "10.0.0.1") {
			t.Fatalf("unsafe or unhelpful reason: %s", got)
		}
	}
	// 非对端拒绝的失败（本机产生的信令/打洞/拨号错误）原样输出，不再藏进 debug。
	const local = "no candidate answered: 203.0.113.7:44300 (3 probes, all timed out)"
	if got := directEntryFailureReason(fmt.Errorf("quic dial %s: %w", "203.0.113.7:443", errors.New(local))); got == "" ||
		!strings.Contains(got, local) {
		t.Fatalf("local failure should be reported verbatim, got: %s", got)
	}
}
