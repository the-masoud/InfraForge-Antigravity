package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/vault"
)

func testVault(t *testing.T, dir string) *vault.Vault {
	t.Helper()
	t.Setenv("INFRAFORGE_MASTER_KEY", strings.Repeat("m", 32))
	result, err := vault.OpenWithOptions(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestFreshDatabaseMigration(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repository, err := OpenWithOptions(ctx, dir, testVault(t, dir), DefaultOpenOptions())
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	status, err := InspectMigrations(ctx, repository.databasePath, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if status.CurrentVersion != 4 || status.LatestVersion != 4 || status.Fresh || len(status.Pending) != 0 {
		t.Fatalf("unexpected migration status: %+v", status)
	}
}

func TestAdoptPrototypeAndCreateBackup(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	databasePath, err := DatabasePath(dir)
	if err != nil {
		t.Fatal(err)
	}
	createLegacyDatabase(t, databasePath)

	options := DefaultOpenOptions()
	options.DataDir = dir
	options.AppVersion = "test"
	repository, err := OpenWithOptions(ctx, dir, testVault(t, dir), options)
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()

	var count int
	if err := repository.db.QueryRowContext(ctx, `SELECT count(*) FROM servers WHERE name='legacy'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatal("legacy data was not preserved")
	}
	backups, err := filepath.Glob(filepath.Join(dir, "backups", "pre-migration-*.db"))
	if err != nil {
		t.Fatal(err)
	}
	if len(backups) != 1 {
		t.Fatalf("got %d backups, want 1", len(backups))
	}
	if _, err := os.Stat(backups[0] + ".manifest.json"); err != nil {
		t.Fatal("backup manifest:", err)
	}
	manifestBytes, err := os.ReadFile(backups[0] + ".manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	var manifest backupManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		t.Fatal(err)
	}
	actualHash, err := hashFile(backups[0])
	if err != nil {
		t.Fatal(err)
	}
	if manifest.SHA256 != actualHash || manifest.FromVersion != 1 ||
		manifest.ToVersion != 4 || manifest.AppVersion != "test" {
		t.Fatalf("invalid backup manifest: %+v", manifest)
	}
	backupDB, err := openSQLite(backups[0], time.Second, false, true)
	if err != nil {
		t.Fatal(err)
	}
	defer backupDB.Close()
	if err := backupDB.QueryRowContext(ctx, `SELECT count(*) FROM servers WHERE name='legacy'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatal("backup did not preserve legacy data")
	}
}

func TestManualMigrationModeDoesNotMutate(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	options := DefaultOpenOptions()
	options.MigrationMode = MigrationModeManual
	_, err := OpenWithOptions(ctx, dir, testVault(t, dir), options)
	if !errors.Is(err, ErrMigrationRequired) {
		t.Fatalf("got %v, want ErrMigrationRequired", err)
	}
	databasePath, _ := DatabasePath(dir)
	status, err := InspectMigrations(ctx, databasePath, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !status.Fresh || status.CurrentVersion != 0 {
		t.Fatalf("manual check mutated database: %+v", status)
	}
}

func TestMigrationChecksumDriftAndFutureVersion(t *testing.T) {
	ctx := context.Background()
	for _, test := range []struct {
		name   string
		mutate string
		match  string
	}{
		{"checksum drift", `UPDATE schema_migrations SET checksum='changed' WHERE version=1`, "checksum"},
		{"future version", `INSERT INTO schema_migrations VALUES(5,'future','x','test','2026-01-01T00:00:00Z',0)`, "newer"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			repository, err := Open(ctx, dir, testVault(t, dir))
			if err != nil {
				t.Fatal(err)
			}
			defer repository.Close()
			if _, err := repository.db.ExecContext(ctx, test.mutate); err != nil {
				t.Fatal(err)
			}
			path := repository.databasePath
			if err := repository.Close(); err != nil {
				t.Fatal(err)
			}
			_, err = InspectMigrations(ctx, path, time.Second)
			if err == nil || !strings.Contains(err.Error(), test.match) {
				t.Fatalf("got %v, want %q", err, test.match)
			}
		})
	}
}

func TestUnknownPrototypeSchemaRejected(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path, _ := DatabasePath(dir)
	db, err := openSQLite(path, time.Second, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE unexpected(id INTEGER PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if _, err := InspectMigrations(ctx, path, time.Second); err == nil {
		t.Fatal("expected unknown schema error")
	}
}

func TestFailedSQLAndGoMigrationRollback(t *testing.T) {
	ctx := context.Background()
	for _, test := range []struct {
		name string
		item migration
	}{
		{
			name: "SQL",
			item: migration{
				MigrationInfo: MigrationInfo{Version: 2, Name: "broken_sql", Checksum: "test"},
				SQL:           `CREATE TABLE should_rollback(id INTEGER); THIS IS NOT SQL;`,
			},
		},
		{
			name: "Go",
			item: migration{
				MigrationInfo: MigrationInfo{Version: 2, Name: "broken_go", Checksum: "test"},
				SQL:           `CREATE TABLE should_rollback(id INTEGER);`,
				Run: func(context.Context, *sql.Conn) error {
					return errors.New("planned failure")
				},
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			repository, err := Open(ctx, dir, testVault(t, dir))
			if err != nil {
				t.Fatal(err)
			}
			defer repository.Close()
			if err := applyOneMigration(ctx, repository.db, test.item, "test"); err == nil {
				t.Fatal("expected migration failure")
			}
			var count int
			if err := repository.db.QueryRow(`
				SELECT count(*) FROM sqlite_master WHERE type='table' AND name='should_rollback'`).Scan(&count); err != nil {
				t.Fatal(err)
			}
			if count != 0 {
				t.Fatal("failed migration was not rolled back")
			}
		})
	}
}

func TestConcurrentPrototypeAdoption(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path, _ := DatabasePath(dir)
	createLegacyDatabase(t, path)
	options := DefaultOpenOptions()
	options.DataDir = dir
	credentialVault := testVault(t, dir)
	var wait sync.WaitGroup
	errorsChannel := make(chan error, 2)
	for range 2 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			repository, err := OpenWithOptions(ctx, dir, credentialVault, options)
			if err == nil {
				err = repository.Close()
			}
			errorsChannel <- err
		}()
	}
	wait.Wait()
	close(errorsChannel)
	for err := range errorsChannel {
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestBackupRetention(t *testing.T) {
	dir := t.TempDir()
	for index := 0; index < 7; index++ {
		path := filepath.Join(dir, "pre-migration-test-"+time.Now().Add(time.Duration(index)*time.Second).Format("150405.000000000")+".db")
		if err := os.WriteFile(path, []byte("db"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path+".manifest.json", []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		modified := time.Now().Add(time.Duration(index) * time.Second)
		if err := os.Chtimes(path, modified, modified); err != nil {
			t.Fatal(err)
		}
	}
	if err := pruneMigrationBackups(dir, 5); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.db"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 5 {
		t.Fatalf("got %d retained backups, want 5", len(files))
	}
}

func TestBackupWithWALActivity(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path, _ := DatabasePath(dir)
	db, err := openSQLite(path, time.Second, true, false)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`PRAGMA wal_autocheckpoint=0`); err != nil {
		t.Fatal(err)
	}
	fixture, err := os.ReadFile(filepath.Join("testdata", "prototype_v0_1_0.sql"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(string(fixture)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`
		INSERT INTO servers
		(name, host, port, username, auth_type, credential_ciphertext, created_at, updated_at)
		VALUES ('wal-server', '127.0.0.1', 22, 'root', 'password', 'ciphertext',
			'2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path + "-wal"); err != nil || info.Size() == 0 {
		t.Fatalf("expected active WAL before backup: info=%v err=%v", info, err)
	}
	options := DefaultOpenOptions()
	options.DataDir = dir
	backupPath, err := createMigrationBackup(ctx, db, path, 1, 1, options)
	if err != nil {
		t.Fatal(err)
	}
	backupDB, err := openSQLite(backupPath, time.Second, false, true)
	if err != nil {
		t.Fatal(err)
	}
	defer backupDB.Close()
	var count int
	if err := backupDB.QueryRow(`SELECT count(*) FROM servers WHERE name='wal-server'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatal("verified backup did not include WAL activity")
	}
}

func createLegacyDatabase(t *testing.T, path string) {
	t.Helper()
	fixture, err := os.ReadFile(filepath.Join("testdata", "prototype_v0_1_0.sql"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := openSQLite(path, time.Second, true, false)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(string(fixture)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`
		INSERT INTO servers
		(name, host, port, username, auth_type, credential_ciphertext, created_at, updated_at)
		VALUES ('legacy', '127.0.0.1', 22, 'root', 'password', 'ciphertext',
			'2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
}
