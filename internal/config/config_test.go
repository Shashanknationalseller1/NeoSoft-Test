package config

import (
	"os"
	"strings"
	"testing"
)

func TestLoadRequiresDatabaseURL(t *testing.T) {
	old, existed := os.LookupEnv("DATABASE_URL")
	_ = os.Unsetenv("DATABASE_URL")
	t.Cleanup(func() {
		if existed {
			_ = os.Setenv("DATABASE_URL", old)
		} else {
			_ = os.Unsetenv("DATABASE_URL")
		}
	})

	_, err := Load()
	if err == nil {
		t.Fatal("expected error when DATABASE_URL is missing")
	}
}

func TestProductionRequiresExplicitSecrets(t *testing.T) {
	t.Setenv("APP_ENV", "production")
	t.Setenv("DATABASE_URL", "postgres://app:pass@localhost/db")

	t.Setenv("JWT_SECRET", "")
	t.Setenv("PLATFORM_API_KEY", "")
	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "JWT_SECRET is required") {
		t.Fatalf("expected missing JWT_SECRET error, got %v", err)
	}

	t.Setenv("JWT_SECRET", "production-jwt-secret-with-at-least-32-characters")
	_, err = Load()
	if err == nil || !strings.Contains(err.Error(), "PLATFORM_API_KEY is required") {
		t.Fatalf("expected missing PLATFORM_API_KEY error, got %v", err)
	}

	t.Setenv("PLATFORM_API_KEY", "short")
	_, err = Load()
	if err == nil || !strings.Contains(err.Error(), "PLATFORM_API_KEY must be at least 32 characters") {
		t.Fatalf("expected short PLATFORM_API_KEY error, got %v", err)
	}

	t.Setenv("PLATFORM_API_KEY", "production-platform-key-with-at-least-32-characters")
	if _, err := Load(); err != nil {
		t.Fatalf("expected production config to load with explicit secrets: %v", err)
	}
}
