package permission

import "testing"

func TestCacheKeyFormat(t *testing.T) {
	svc := NewService(nil, nil, 0)
	if svc.key("tenant", "user") != "rbac:tenant:user" {
		t.Fatal("unexpected cache key")
	}
}
