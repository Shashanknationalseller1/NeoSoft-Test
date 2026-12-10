package tenant

import (
	"context"
	"errors"
	"testing"

	"NeoSoft-Test/internal/response"
)

func TestNormalizeTenantCode(t *testing.T) {
	if got := normalize("  AcMe  "); got != "acme" {
		t.Fatalf("unexpected code: %q", got)
	}
}

func TestUpdateRejectsBlankNormalizedCode(t *testing.T) {
	service := NewService(nil)
	_, err := service.Update(context.Background(), "tenant-id", "actor-id", "tenant-id", UpdateRequest{
		Name: "Tenant Name",
		Code: "   ",
	})
	if !errors.Is(err, response.ErrInvalidInput) {
		t.Fatalf("expected invalid input, got %v", err)
	}
}
