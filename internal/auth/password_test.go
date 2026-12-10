package auth

import "testing"

func TestHashAndVerifyPassword(t *testing.T) {
	hash, err := HashPassword("Password123!")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	if hash == "Password123!" {
		t.Fatal("password was not hashed")
	}
	if !VerifyPassword(hash, "Password123!") {
		t.Fatal("expected password to verify")
	}
	if VerifyPassword(hash, "wrong") {
		t.Fatal("expected wrong password to fail")
	}
}
