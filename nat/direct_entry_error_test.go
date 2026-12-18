package nat

import (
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
}
