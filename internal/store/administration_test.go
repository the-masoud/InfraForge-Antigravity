package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

func TestPhase4AdministrationAndCredentialProfiles(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repository, err := Open(ctx, dir, testVault(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	enabled := true
	server, err := repository.CreateServer(ctx, domain.ServerInput{Name: "phase4-server", Host: "10.0.0.8", Port: 22, Username: "infra", AuthType: domain.AuthPassword, Password: "server-secret", Enabled: &enabled})
	if err != nil {
		t.Fatal(err)
	}
	role, err := repository.CreateRole(ctx, "phase4-viewer", "bounded test role", []string{"servers.read", "jobs.read"})
	if err != nil {
		t.Fatal(err)
	}
	user, err := repository.CreateUser(ctx, "phase4-user", "Phase 4 User", "hash", role.Name, false)
	if err != nil {
		t.Fatal(err)
	}
	updated, err := repository.UpdateUser(ctx, user.ID, user.Revision, "Updated", false, []string{role.Name}, "new-hash")
	if err != nil || updated.Enabled || updated.Revision != user.Revision+1 {
		t.Fatalf("updated=%+v err=%v", updated, err)
	}
	group, err := repository.CreateServerGroup(ctx, "phase4-group", "group", []int64{server.ID})
	if err != nil || len(group.ServerIDs) != 1 {
		t.Fatalf("group=%+v err=%v", group, err)
	}
	if _, err := repository.UpdateServerGroup(ctx, group.ID, group.Revision, "phase4-group", "updated", []int64{server.ID}); err != nil {
		t.Fatal(err)
	}
	profile, err := repository.CreateCredentialProfile(ctx, "shared-infra", "profile", domain.AuthPassword, "profile-secret", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.AssignCredentialProfile(ctx, server.ID, profile.ID); err != nil {
		t.Fatal(err)
	}
	secret, err := repository.GetServerSecret(ctx, server.ID)
	if err != nil || secret.Credential != "profile-secret" {
		t.Fatalf("profile credential not resolved: credential=%q err=%v", secret.Credential, err)
	}
	var stored string
	if err := repository.db.QueryRowContext(ctx, `SELECT credential_ciphertext FROM credential_profiles WHERE id=?`, profile.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored == "profile-secret" {
		t.Fatal("credential profile stored plaintext")
	}
	if err := repository.DeleteCredentialProfile(ctx, profile.ID); err == nil {
		t.Fatal("assigned profile was deleted")
	}
	if err := repository.DeleteRole(ctx, role.ID); err == nil {
		t.Fatal("assigned role was deleted")
	}
}

func TestOAuthRefreshRotationIsSingleUse(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repository, err := Open(ctx, dir, testVault(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	user, err := repository.CreateUser(ctx, "oauth-user", "OAuth", "hash", "viewer", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.RegisterOAuthClient(ctx, "client", "Client", []string{"http://127.0.0.1/callback"}); err != nil {
		t.Fatal(err)
	}
	record := OAuthCodeRecord{ClientID: "client", UserID: user.ID, Scope: "servers.read"}
	if err := repository.CreateOAuthTokens(ctx, "access-one", "refresh-one", record, time.Now().Add(time.Hour), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	rotated, err := repository.RotateOAuthRefreshToken(ctx, "refresh-one", "client", "access-two", "refresh-two", time.Now().Add(time.Hour), time.Now().Add(time.Hour))
	if err != nil || rotated.UserID != user.ID {
		t.Fatalf("rotated=%+v err=%v", rotated, err)
	}
	if _, err := repository.RotateOAuthRefreshToken(ctx, "refresh-one", "client", "access-three", "refresh-three", time.Now().Add(time.Hour), time.Now().Add(time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("reused refresh token err=%v", err)
	}
	if _, err := repository.AuthenticateOAuthToken(ctx, "access-two"); err != nil {
		t.Fatal(err)
	}
	if err := repository.RevokeOAuthToken(ctx, "refresh-two"); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.AuthenticateOAuthToken(ctx, "access-two"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked family token remained valid: %v", err)
	}
}

func TestAlertRulesPageUsesStableDescendingCursor(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repository, err := Open(ctx, dir, testVault(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	for _, name := range []string{"first", "second", "third"} {
		if _, err := repository.CreateAlertRule(ctx, AlertRule{Name: name, Kind: "latency", FailureCount: 1}); err != nil {
			t.Fatal(err)
		}
	}
	first, more, err := repository.ListAlertRulesPage(ctx, 0, 2)
	if err != nil || !more || len(first) != 2 || first[0].ID <= first[1].ID {
		t.Fatalf("first page=%+v more=%t err=%v", first, more, err)
	}
	second, more, err := repository.ListAlertRulesPage(ctx, first[1].ID, 2)
	if err != nil || more || len(second) != 1 || second[0].ID >= first[1].ID {
		t.Fatalf("second page=%+v more=%t err=%v", second, more, err)
	}
}

func TestPhase4MigrationUpgradesVersion9(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path, _ := DatabasePath(dir)
	db, err := openSQLite(path, time.Second, true, false)
	if err != nil {
		t.Fatal(err)
	}
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range migrations[:9] {
		if err := applyOneMigration(ctx, db, migration, "phase3"); err != nil {
			t.Fatal(err)
		}
	}
	now := formatTime(time.Now().UTC())
	result, err := db.ExecContext(ctx, `INSERT INTO servers(name,host,port,username,auth_type,credential_ciphertext,created_at,updated_at) VALUES('phase3-preserved','127.0.0.1',22,'infra','password','cipher',?,?)`, now, now)
	if err != nil {
		t.Fatal(err)
	}
	serverID, _ := result.LastInsertId()
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	options := DefaultOpenOptions()
	options.DisableBackup = true
	repository, err := OpenWithOptions(ctx, dir, testVault(t, dir), options)
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	var name string
	if err := repository.db.QueryRowContext(ctx, `SELECT name FROM servers WHERE id=?`, serverID).Scan(&name); err != nil || name != "phase3-preserved" {
		t.Fatalf("name=%q err=%v", name, err)
	}
	var version int
	if err := repository.db.QueryRowContext(ctx, `SELECT max(version) FROM schema_migrations`).Scan(&version); err != nil || version != 12 {
		t.Fatalf("version=%d err=%v", version, err)
	}
	var integrity string
	if err := repository.db.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&integrity); err != nil || integrity != "ok" {
		t.Fatalf("integrity=%q err=%v", integrity, err)
	}
	var foreignKeyFailures int
	rows, err := repository.db.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		foreignKeyFailures++
	}
	rows.Close()
	if foreignKeyFailures != 0 {
		t.Fatalf("foreign key failures=%d", foreignKeyFailures)
	}
	for _, column := range []string{"last_observation_source", "source_ref", "certificate_ciphertext", "destination_type", "revision"} {
		var count int
		query := `SELECT count(*) FROM pragma_table_info(CASE WHEN ? IN ('source_ref','certificate_ciphertext') THEN 'credential_profiles' WHEN ? IN ('destination_type','revision') THEN 'webhook_endpoints' ELSE 'alert_instances' END) WHERE name=?`
		if err := repository.db.QueryRowContext(ctx, query, column, column, column).Scan(&count); err != nil || count != 1 {
			t.Fatalf("migration column %s count=%d err=%v", column, count, err)
		}
	}
}

func TestControlCollectionCursorPagination(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repository, err := Open(ctx, dir, testVault(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	for index := 0; index < 3; index++ {
		if _, err := repository.CreateServiceToken(ctx, fmt.Sprintf("token-%d", index), fmt.Sprintf("raw-secret-token-%d-with-sufficient-length", index), nil, []string{"servers.read"}, nil, nil, 1, time.Now().Add(time.Hour), false); err != nil {
			t.Fatal(err)
		}
	}
	first, more, err := repository.ListServiceTokensPage(ctx, 0, 2)
	if err != nil || len(first) != 2 || !more || first[0].ID <= first[1].ID {
		t.Fatalf("first=%+v more=%v err=%v", first, more, err)
	}
	second, more, err := repository.ListServiceTokensPage(ctx, first[len(first)-1].ID, 2)
	if err != nil || len(second) != 1 || more || second[0].ID >= first[1].ID {
		t.Fatalf("second=%+v more=%v err=%v", second, more, err)
	}
}

func TestExternalCredentialProfileSources(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repository, err := Open(ctx, dir, testVault(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	enabled := true
	server, err := repository.CreateServer(ctx, domain.ServerInput{Name: "external-secret", Host: "127.0.0.1", Username: "infra", AuthType: domain.AuthPassword, Password: "fallback", Enabled: &enabled})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("INFRAFORGE_SECRET_TEST_PROFILE", "environment-secret")
	profile, err := repository.CreateCredentialProfileWithSource(ctx, "env-profile", "", domain.AuthPassword, "environment", "INFRAFORGE_SECRET_TEST_PROFILE", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.AssignCredentialProfile(ctx, server.ID, profile.ID); err != nil {
		t.Fatal(err)
	}
	secret, err := repository.GetServerSecret(ctx, server.ID)
	if err != nil || secret.Credential != "environment-secret" {
		t.Fatalf("secret=%q err=%v", secret.Credential, err)
	}
	agentProfile, err := repository.CreateCredentialProfileWithSource(ctx, "agent-profile", "", domain.AuthSSHAgent, "ssh_agent", "", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.AssignCredentialProfile(ctx, server.ID, agentProfile.ID); err != nil {
		t.Fatal(err)
	}
	secret, err = repository.GetServerSecret(ctx, server.ID)
	if err != nil || secret.AuthType != domain.AuthSSHAgent || secret.Credential != "agent" {
		t.Fatalf("agent secret=%+v err=%v", secret, err)
	}
	if _, err := repository.CreateCredentialProfileWithSource(ctx, "unsafe-env", "", domain.AuthPassword, "environment", "PATH", "", "", ""); err == nil {
		t.Fatal("unrestricted environment variable reference accepted")
	}
}
