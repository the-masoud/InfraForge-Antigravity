package store

import (
	"context"
	"strings"
	"testing"

	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/vault"
)

func TestRotateEncryptionReencryptsSecretsAtomically(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	oldVault, err := vault.OpenKeyMaterial(strings.Repeat("a", 32))
	if err != nil {
		t.Fatal(err)
	}
	replacement, err := vault.OpenKeyMaterial(strings.Repeat("b", 32))
	if err != nil {
		t.Fatal(err)
	}
	repository, err := Open(ctx, dir, oldVault)
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	enabled := true
	server, err := repository.CreateServer(ctx, domain.ServerInput{
		Name: "rotation-server", Host: "127.0.0.1", Username: "infra",
		AuthType: domain.AuthPassword, Password: "server-password", Enabled: &enabled,
	})
	if err != nil {
		t.Fatal(err)
	}
	profile, err := repository.CreateCredentialProfile(ctx, "rotation-profile", "", domain.AuthPassword, "profile-password", "")
	if err != nil {
		t.Fatal(err)
	}
	var oldServerCipher, oldProfileCipher string
	if err := repository.db.QueryRow(`SELECT credential_ciphertext FROM servers WHERE id=?`, server.ID).Scan(&oldServerCipher); err != nil {
		t.Fatal(err)
	}
	if err := repository.db.QueryRow(`SELECT credential_ciphertext FROM credential_profiles WHERE id=?`, profile.ID).Scan(&oldProfileCipher); err != nil {
		t.Fatal(err)
	}
	if err := repository.RotateEncryption(ctx, replacement); err != nil {
		t.Fatal(err)
	}
	secret, err := repository.GetServerSecret(ctx, server.ID)
	if err != nil || secret.Credential != "server-password" {
		t.Fatalf("rotated server secret=%q err=%v", secret.Credential, err)
	}
	var serverCipher, profileCipher string
	_ = repository.db.QueryRow(`SELECT credential_ciphertext FROM servers WHERE id=?`, server.ID).Scan(&serverCipher)
	_ = repository.db.QueryRow(`SELECT credential_ciphertext FROM credential_profiles WHERE id=?`, profile.ID).Scan(&profileCipher)
	if serverCipher == oldServerCipher || profileCipher == oldProfileCipher {
		t.Fatal("rotation left encrypted values unchanged")
	}
	if _, err := oldVault.Decrypt(serverCipher); err == nil {
		t.Fatal("old key decrypted rotated value")
	}
	if plain, err := replacement.Decrypt(profileCipher); err != nil || plain != "profile-password" {
		t.Fatalf("replacement key did not decrypt profile: plain=%q err=%v", plain, err)
	}
}

func TestRotateEncryptionRollsBackOnCorruptCiphertext(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	oldVault, _ := vault.OpenKeyMaterial(strings.Repeat("c", 32))
	replacement, _ := vault.OpenKeyMaterial(strings.Repeat("d", 32))
	repository, err := Open(ctx, dir, oldVault)
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	enabled := true
	server, err := repository.CreateServer(ctx, domain.ServerInput{
		Name: "rollback-server", Host: "127.0.0.1", Username: "infra",
		AuthType: domain.AuthPassword, Password: "preserved", Enabled: &enabled,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repository.CreateCredentialProfile(ctx, "corrupt-profile", "", domain.AuthPassword, "valid", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.db.Exec(`UPDATE credential_profiles SET credential_ciphertext='not-ciphertext' WHERE name='corrupt-profile'`); err != nil {
		t.Fatal(err)
	}
	var before string
	_ = repository.db.QueryRow(`SELECT credential_ciphertext FROM servers WHERE id=?`, server.ID).Scan(&before)
	if err := repository.RotateEncryption(ctx, replacement); err == nil {
		t.Fatal("rotation accepted corrupt ciphertext")
	}
	var after string
	_ = repository.db.QueryRow(`SELECT credential_ciphertext FROM servers WHERE id=?`, server.ID).Scan(&after)
	if after != before {
		t.Fatal("failed rotation changed an earlier encrypted row")
	}
	if plain, err := oldVault.Decrypt(after); err != nil || plain != "preserved" {
		t.Fatalf("old key/data were not preserved: plain=%q err=%v", plain, err)
	}
}
