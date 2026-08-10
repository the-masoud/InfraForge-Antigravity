package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

func TestReasoningRunPersistenceAndIsolation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repository, err := Open(ctx, dir, testVault(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	one := createAlertTestServer(t, repository, "reason-one")
	two := createAlertTestServer(t, repository, "reason-two")
	now := time.Date(2026, 8, 10, 8, 0, 0, 0, time.UTC)
	digest := strings.Repeat("a", 64)
	run, err := repository.CreateReasoningRun(ctx, domain.ReasoningRun{ServerID: one.ID, Requester: "user:1", Objective: "diagnose", Provider: "test", Status: "running", ContextDigest: digest, StartedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	completed := now.Add(time.Second)
	run.Status = "succeeded"
	run.CompletedAt = &completed
	run.ResultJSON = `{"problemStatement":"safe"}`
	run.Evidence = []domain.EvidenceReference{{Kind: "fact", Reference: "fact:1", Summary: "OS"}}
	stored, err := repository.CompleteReasoningRun(ctx, run)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != "succeeded" || len(stored.Evidence) != 1 || stored.Evidence[0].Reference != "fact:1" {
		t.Fatalf("stored=%+v", stored)
	}
	if _, err := repository.CompleteReasoningRun(ctx, run); err == nil {
		t.Fatal("completed run updated twice")
	}
	items, err := repository.ListReasoningRuns(ctx, one.ID, 0, 10)
	if err != nil || len(items) != 1 {
		t.Fatalf("items=%+v err=%v", items, err)
	}
	other, err := repository.ListReasoningRuns(ctx, two.ID, 0, 10)
	if err != nil || len(other) != 0 {
		t.Fatalf("cross-server items=%+v err=%v", other, err)
	}
	var fk string
	rows, err := repository.db.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	if rows.Next() {
		t.Fatal("foreign key check failed")
	}
	if err := repository.db.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&fk); err != nil || fk != "ok" {
		t.Fatalf("integrity=%q err=%v", fk, err)
	}
}

func TestReasoningMigrationUpgradesVersion10(t *testing.T) {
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
	for _, migration := range migrations[:10] {
		if err := applyOneMigration(ctx, db, migration, "phase4"); err != nil {
			t.Fatal(err)
		}
	}
	now := formatTime(time.Now().UTC())
	if _, err := db.ExecContext(ctx, `INSERT INTO servers(name,host,port,username,auth_type,credential_ciphertext,created_at,updated_at) VALUES('preserved','127.0.0.1',22,'infra','password','cipher',?,?)`, now, now); err != nil {
		t.Fatal(err)
	}
	db.Close()
	options := DefaultOpenOptions()
	options.DisableBackup = true
	repository, err := OpenWithOptions(ctx, dir, testVault(t, dir), options)
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	var version int
	var count int
	if err := repository.db.QueryRow(`SELECT max(version) FROM schema_migrations`).Scan(&version); err != nil || version != 11 {
		t.Fatalf("version=%d err=%v", version, err)
	}
	if err := repository.db.QueryRow(`SELECT count(*) FROM servers WHERE name='preserved'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("count=%d err=%v", count, err)
	}
	for _, table := range []string{"reasoning_runs", "reasoning_run_evidence"} {
		var name string
		if err := repository.db.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&name); err != nil {
			t.Fatal(err)
		}
	}
	var check string
	if err := repository.db.QueryRow(`PRAGMA integrity_check`).Scan(&check); err != nil || check != "ok" {
		t.Fatalf("integrity=%q", check)
	}
}
