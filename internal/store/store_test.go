package store

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/vault"
)

func TestServerCRUDAndCredentialEncryption(t *testing.T) {
	ctx := context.Background()
	t.Setenv("INFRAFORGE_MASTER_KEY", strings.Repeat("s", 32))
	dir := t.TempDir()
	v, err := vault.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	repository, err := Open(ctx, dir, v)
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()

	enabled := true
	created, err := repository.CreateServer(ctx, domain.ServerInput{
		Name: "prod-api", Host: "10.0.0.7", Port: 22, Username: "deploy",
		AuthType: domain.AuthPassword, Password: "secret-value", Tags: "prod,api", Enabled: &enabled,
	})
	if err != nil {
		t.Fatal(err)
	}
	if created.Name != "prod-api" || created.HostFingerprint != "" {
		t.Fatalf("unexpected server: %+v", created)
	}
	secret, err := repository.GetServerSecret(ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if secret.Credential != "secret-value" {
		t.Fatalf("credential round trip failed: %q", secret.Credential)
	}
	var stored string
	if err := repository.db.QueryRowContext(ctx, `SELECT credential_ciphertext FROM servers WHERE id=?`, created.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored == "secret-value" || strings.Contains(stored, "secret-value") {
		t.Fatal("plaintext credential reached SQLite")
	}

	updated, err := repository.UpdateServer(ctx, created.ID, domain.ServerInput{
		Name: "prod-api", Host: "10.0.0.8", Port: 2222, Username: "ops",
		AuthType: domain.AuthPassword, Tags: "prod,api", Enabled: &enabled, KeepCredentials: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if updated.Host != "10.0.0.8" || updated.Port != 2222 {
		t.Fatalf("update failed: %+v", updated)
	}
	secret, err = repository.GetServerSecret(ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if secret.Credential != "secret-value" {
		t.Fatal("keeping credentials did not preserve password")
	}

	repository.AddAudit(ctx, &created.ID, "test_action", "success", "test summary")
	events, err := repository.ListAudit(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Action != "test_action" {
		t.Fatalf("unexpected audit events: %+v", events)
	}
	if err := repository.DeleteServer(ctx, created.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.GetServer(ctx, created.ID); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestServerNameAndRevisionGuards(t *testing.T) {
	ctx := context.Background()
	t.Setenv("INFRAFORGE_MASTER_KEY", strings.Repeat("r", 32))
	dir := t.TempDir()
	v, _ := vault.Open(dir)
	repository, err := Open(ctx, dir, v)
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	first, err := repository.CreateServer(ctx, domain.ServerInput{
		Name: "Production", Host: "127.0.0.1", Username: "root",
		AuthType: domain.AuthPassword, Password: "secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repository.CreateServer(ctx, domain.ServerInput{
		Name: "production", Host: "127.0.0.2", Username: "root",
		AuthType: domain.AuthPassword, Password: "secret",
	}); err == nil {
		t.Fatal("case-insensitive duplicate server name was accepted")
	}
	enabled := true
	input := domain.ServerInput{
		Name: first.Name, Host: first.Host, Username: first.Username, Port: first.Port,
		AuthType: first.AuthType, KeepCredentials: true, Enabled: &enabled,
		Revision: first.Revision,
	}
	updated, err := repository.UpdateServer(ctx, first.ID, input)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Revision != first.Revision+1 {
		t.Fatalf("revision did not increment: %+v", updated)
	}
	if _, err := repository.UpdateServer(ctx, first.ID, input); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale update returned %v, want ErrConflict", err)
	}
}

func TestPrivateKeyAndPassphraseAreEncryptedAtRest(t *testing.T) {
	ctx := context.Background()
	t.Setenv("INFRAFORGE_MASTER_KEY", strings.Repeat("q", 32))
	dir := t.TempDir()
	v, err := vault.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	repository, err := Open(ctx, dir, v)
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()

	const privateKey = "-----BEGIN OPENSSH PRIVATE KEY-----\nprivate-test-material\n-----END OPENSSH PRIVATE KEY-----"
	const passphrase = "private-key-passphrase"
	created, err := repository.CreateServer(ctx, domain.ServerInput{
		Name: "key-server", Host: "127.0.0.1", Port: 22, Username: "tester",
		AuthType: domain.AuthPrivateKey, PrivateKey: privateKey, KeyPassphrase: passphrase,
	})
	if err != nil {
		t.Fatal(err)
	}
	var credentialCipher, passphraseCipher string
	if err := repository.db.QueryRowContext(ctx, `
		SELECT credential_ciphertext, passphrase_ciphertext FROM servers WHERE id=?`, created.ID).
		Scan(&credentialCipher, &passphraseCipher); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(credentialCipher, privateKey) || strings.Contains(credentialCipher, "private-test-material") ||
		strings.Contains(passphraseCipher, passphrase) {
		t.Fatal("private key material or passphrase reached SQLite in plaintext")
	}
	secret, err := repository.GetServerSecret(ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if secret.Credential != privateKey || secret.KeyPassphrase != passphrase {
		t.Fatal("encrypted private key did not round trip")
	}
}
