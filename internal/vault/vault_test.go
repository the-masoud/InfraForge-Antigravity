package vault

import (
	"os"
	"strings"
	"testing"
)

func TestEncryptRoundTrip(t *testing.T) {
	t.Setenv("INFRAFORGE_MASTER_KEY", strings.Repeat("k", 32))
	v, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := v.Encrypt("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if encrypted == "correct horse battery staple" || encrypted == "" {
		t.Fatalf("credential was not encrypted: %q", encrypted)
	}
	decrypted, err := v.Decrypt(encrypted)
	if err != nil {
		t.Fatal(err)
	}
	if decrypted != "correct horse battery staple" {
		t.Fatalf("got %q", decrypted)
	}
}

func TestRejectInvalidMasterKey(t *testing.T) {
	t.Setenv("INFRAFORGE_MASTER_KEY", "too-short")
	if _, err := Open(t.TempDir()); err == nil {
		t.Fatal("expected invalid key error")
	}
}

func TestValidationDoesNotGenerateDevelopmentKey(t *testing.T) {
	t.Setenv("INFRAFORGE_MASTER_KEY", "")
	dir := t.TempDir()
	if err := Validate(dir, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir + string(os.PathSeparator) + "master.key"); !os.IsNotExist(err) {
		t.Fatalf("validation created a key or returned an unexpected error: %v", err)
	}
	if err := Validate(dir, false); err == nil {
		t.Fatal("production validation accepted a missing key")
	}
}
