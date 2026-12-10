package auth

import (
	"testing"
	"time"
)

func TestJWTGenerateAndValidate(t *testing.T) {
	manager := NewJWTManager("test-secret-with-more-than-32-characters", "issuer", "aud", time.Minute)
	token, _, err := manager.GenerateAccessToken("user-id", "tenant-id")
	if err != nil {
		t.Fatalf("generate token: %v", err)
	}
	claims, err := manager.ValidateAccessToken(token)
	if err != nil {
		t.Fatalf("validate token: %v", err)
	}
	if claims.Subject != "user-id" || claims.TenantID != "tenant-id" {
		t.Fatalf("unexpected claims: %#v", claims)
	}
}

func TestJWTRejectsWrongAudience(t *testing.T) {
	manager := NewJWTManager("test-secret-with-more-than-32-characters", "issuer", "aud", time.Minute)
	token, _, err := manager.GenerateAccessToken("user-id", "tenant-id")
	if err != nil {
		t.Fatalf("generate token: %v", err)
	}
	other := NewJWTManager("test-secret-with-more-than-32-characters", "issuer", "other", time.Minute)
	if _, err := other.ValidateAccessToken(token); err == nil {
		t.Fatal("expected wrong audience to fail")
	}
}
