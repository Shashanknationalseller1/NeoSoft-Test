package response

import (
	"net/http"
	"testing"
)

func TestClassifyConflict(t *testing.T) {
	status, code, message := Classify(ErrConflict)
	if status != http.StatusConflict || code != "CONFLICT" || message == "" {
		t.Fatalf("unexpected conflict classification: %d %q %q", status, code, message)
	}
}

func TestParseSortAllowlist(t *testing.T) {
	got := Sort("-email", map[string]string{"email": "u.email"}, "created_at")
	if got != "u.email DESC" {
		t.Fatalf("unexpected sort: %s", got)
	}
	got = Sort("unsafe;drop", map[string]string{"email": "u.email"}, "created_at")
	if got != "created_at ASC" {
		t.Fatalf("unexpected fallback sort: %s", got)
	}
}

func TestOffset(t *testing.T) {
	if got := Offset(Pagination{Page: 3, Limit: 25}); got != 50 {
		t.Fatalf("unexpected offset: %d", got)
	}
}
