package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

func phase6Store(t *testing.T) (*Store, domain.Server) {
	t.Helper()
	dir := t.TempDir()
	repo, err := Open(context.Background(), dir, testVault(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { repo.Close() })
	enabled := true
	server, err := repo.CreateServer(context.Background(), domain.ServerInput{Name: "phase6", Host: "192.0.2.1", Port: 22, Username: "infra", AuthType: domain.AuthPassword, Password: "test-only", Enabled: &enabled})
	if err != nil {
		t.Fatal(err)
	}
	return repo, server
}
func relationship(serverID int64, target string, at time.Time) domain.InfrastructureRelationship {
	return domain.InfrastructureRelationship{ServerID: serverID, StableKey: domain.RelationshipStableKey(serverID, domain.RelationshipObserved, "server", fmtInt(serverID), "runs_service", "service", target, "test:services"), Class: domain.RelationshipObserved, SourceKind: "server", SourceIdentifier: fmtInt(serverID), Type: "runs_service", TargetKind: "service", TargetIdentifier: target, Producer: "test:services", Provenance: "linux_ssh", Evidence: []domain.EvidenceReference{{Kind: "inventory", Reference: "services:" + target, Summary: "authoritative inventory"}}, ObservedAt: at, State: domain.KnowledgeCurrent}
}
func fmtInt(v int64) string {
	if v == 1 {
		return "1"
	}
	return fmt.Sprintf("%d", v)
}

func TestPhase6PersistentEvidenceRelationshipAndSchedule(t *testing.T) {
	repo, server := phase6Store(t)
	ctx := context.Background()
	now := time.Date(2026, 8, 10, 8, 0, 0, 0, time.UTC)
	sig := sha256.Sum256([]byte("event"))
	log := domain.PersistentLogEvidence{ServerID: server.ID, Source: domain.LogSourceSystem, Signature: hex.EncodeToString(sig[:]), WindowStart: now, FirstObserved: now, LastObserved: now, OccurrenceCount: 1, Severity: domain.LogSeverityError, Message: "safe failure", Provenance: "verified_journal_v1", CollectedAt: now, State: domain.KnowledgeCurrent}
	if _, err := repo.UpsertLogEvidence(ctx, log); err != nil {
		t.Fatal(err)
	}
	log.OccurrenceCount = 2
	if got, err := repo.UpsertLogEvidence(ctx, log); err != nil || got.OccurrenceCount != 2 {
		t.Fatalf("dedup=%+v err=%v", got, err)
	}
	logs, more, err := repo.ListLogEvidence(ctx, server.ID, 0, 10)
	if err != nil || more || len(logs) != 1 {
		t.Fatalf("logs=%+v more=%v err=%v", logs, more, err)
	}
	a := relationship(server.ID, "a.service", now)
	b := relationship(server.ID, "b.service", now)
	if err := repo.ReconcileObservedRelationships(ctx, server.ID, "test:services", now, true, []domain.InfrastructureRelationship{a, b}); err != nil {
		t.Fatal(err)
	}
	if err := repo.ReconcileObservedRelationships(ctx, server.ID, "test:services", now.Add(time.Minute), false, nil); err != nil {
		t.Fatal(err)
	}
	items, _, _ := repo.ListRelationships(ctx, server.ID, 0, 10, false)
	if len(items) != 2 {
		t.Fatalf("partial refresh erased baseline: %d", len(items))
	}
	if err := repo.ReconcileObservedRelationships(ctx, server.ID, "test:services", now.Add(2*time.Minute), true, []domain.InfrastructureRelationship{a}); err != nil {
		t.Fatal(err)
	}
	items, _, _ = repo.ListRelationships(ctx, server.ID, 0, 10, false)
	if len(items) != 1 || items[0].TargetIdentifier != "a.service" {
		t.Fatalf("reconciled=%+v", items)
	}
	next := now.Add(time.Hour)
	saved, err := repo.SaveDiscoverySchedule(ctx, domain.DiscoverySchedule{ServerID: server.ID, Enabled: true, IntervalSeconds: 3600, NextRunAt: &next, State: "scheduled"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	updated, err := repo.SaveDiscoverySchedule(ctx, domain.DiscoverySchedule{ServerID: server.ID, Enabled: true, IntervalSeconds: 3600, NextRunAt: &next, State: "scheduled"}, saved.Revision)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = repo.SaveDiscoverySchedule(ctx, domain.DiscoverySchedule{ServerID: server.ID, Enabled: true, IntervalSeconds: 3600, NextRunAt: &next, State: "scheduled"}, saved.Revision); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale schedule err=%v", err)
	}
	claimed, err := repo.ClaimDueDiscovery(ctx, next)
	if err != nil || claimed.State != "running" {
		t.Fatalf("claim=%+v err=%v", claimed, err)
	}
	if err = repo.FinishScheduledDiscovery(ctx, server.ID, true, "", next.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	final, err := repo.GetDiscoverySchedule(ctx, server.ID)
	if err != nil || final.LastSuccessfulAt == nil || final.Revision <= updated.Revision {
		t.Fatalf("final=%+v err=%v", final, err)
	}
	if _, err = repo.db.ExecContext(ctx, `UPDATE discovery_schedules SET state='running',next_run_at=? WHERE server_id=?`, formatTime(now.Add(-time.Hour)), server.ID); err != nil {
		t.Fatal(err)
	}
	if err = repo.RecoverDiscoverySchedules(ctx, now); err != nil {
		t.Fatal(err)
	}
	recovered, err := repo.GetDiscoverySchedule(ctx, server.ID)
	if err != nil || recovered.State != "scheduled" || recovered.FailureCode != "interrupted" || recovered.NextRunAt == nil || !recovered.NextRunAt.Equal(now) {
		t.Fatalf("recovered=%+v err=%v", recovered, err)
	}
	var fk, integrity string
	if err = repo.db.QueryRow(`PRAGMA foreign_key_check`).Scan(&fk); err != sql.ErrNoRows {
		t.Fatalf("foreign_key_check=%q err=%v", fk, err)
	}
	if err = repo.db.QueryRow(`PRAGMA integrity_check`).Scan(&integrity); err != nil || integrity != "ok" {
		t.Fatalf("integrity=%q err=%v", integrity, err)
	}
}

func TestPhase6InferredRelationshipAndBoundedEvidenceIsolation(t *testing.T) {
	repo, server := phase6Store(t)
	ctx := context.Background()
	now := time.Date(2026, 8, 10, 8, 0, 0, 0, time.UTC)
	confidence := 0.75
	expires := now.Add(time.Hour)
	inferred := domain.InfrastructureRelationship{ServerID: server.ID, Class: domain.RelationshipInferred, SourceKind: "service", SourceIdentifier: "api.service", Type: "depends_on", TargetKind: "service", TargetIdentifier: "database.service", Producer: "approved_inference:test", Provenance: "bounded_test", Evidence: []domain.EvidenceReference{{Kind: "inventory", Reference: "services:api.service", Summary: "approved bounded evidence"}}, Confidence: &confidence, ObservedAt: now, ExpiresAt: &expires, State: domain.KnowledgeCurrent}
	inferred.StableKey = domain.RelationshipStableKey(inferred.ServerID, inferred.Class, inferred.SourceKind, inferred.SourceIdentifier, inferred.Type, inferred.TargetKind, inferred.TargetIdentifier, inferred.Producer)
	stored, err := repo.UpsertInferredRelationship(ctx, inferred)
	if err != nil || stored.Class != domain.RelationshipInferred || stored.Confidence == nil || *stored.Confidence != confidence {
		t.Fatalf("stored inferred relationship=%+v err=%v", stored, err)
	}
	storedAgain, err := repo.UpsertInferredRelationship(ctx, inferred)
	if err != nil || storedAgain.ID != stored.ID {
		t.Fatalf("stable inferred upsert=%+v err=%v", storedAgain, err)
	}
	items, more, err := repo.ListRelationships(ctx, server.ID, 0, 1, false)
	if err != nil || more || len(items) != 1 || items[0].Class != domain.RelationshipInferred {
		t.Fatalf("inferred list=%+v more=%v err=%v", items, more, err)
	}
	if _, err = repo.ExpireInferredRelationships(ctx, expires); err != nil {
		t.Fatal(err)
	}
	items, _, err = repo.ListRelationships(ctx, server.ID, 0, 10, false)
	if err != nil || len(items) != 0 {
		t.Fatalf("expired inferred relationship remained visible: %+v err=%v", items, err)
	}

	enabled := true
	other, err := repo.CreateServer(ctx, domain.ServerInput{Name: "phase6-other", Host: "192.0.2.2", Port: 22, Username: "infra", AuthType: domain.AuthPassword, Password: "test-only", Enabled: &enabled})
	if err != nil {
		t.Fatal(err)
	}
	for index, serverID := range []int64{server.ID, server.ID, other.ID} {
		sum := sha256.Sum256([]byte(fmt.Sprintf("event-%d", index)))
		item := domain.PersistentLogEvidence{ServerID: serverID, Source: domain.LogSourceSystem, Signature: hex.EncodeToString(sum[:]), WindowStart: now.Add(time.Duration(index) * time.Hour), FirstObserved: now, LastObserved: now, OccurrenceCount: 1, Severity: domain.LogSeverityInfo, Message: "safe", Provenance: "test", CollectedAt: now, State: domain.KnowledgeCurrent}
		if _, err = repo.UpsertLogEvidence(ctx, item); err != nil {
			t.Fatal(err)
		}
	}
	page, hasMore, err := repo.ListLogEvidence(ctx, server.ID, 0, 1)
	if err != nil || !hasMore || len(page) != 1 {
		t.Fatalf("first bounded page=%+v more=%v err=%v", page, hasMore, err)
	}
	next, hasMore, err := repo.ListLogEvidence(ctx, server.ID, page[0].ID, 1)
	if err != nil || hasMore || len(next) != 1 || next[0].ServerID != server.ID {
		t.Fatalf("second isolated page=%+v more=%v err=%v", next, hasMore, err)
	}
}

func TestPhase6MigrationUpgradesPhase5AndPreservesReasoning(t *testing.T) {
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
	for _, migration := range migrations[:11] {
		if err = applyOneMigration(ctx, db, migration, "phase5"); err != nil {
			t.Fatal(err)
		}
	}
	now := formatTime(time.Now().UTC())
	res, err := db.ExecContext(ctx, `INSERT INTO servers(name,host,port,username,auth_type,credential_ciphertext,created_at,updated_at) VALUES('phase5','127.0.0.1',22,'infra','password','cipher',?,?)`, now, now)
	if err != nil {
		t.Fatal(err)
	}
	serverID, _ := res.LastInsertId()
	if _, err = db.ExecContext(ctx, `INSERT INTO reasoning_runs(server_id,requester,objective,provider,status,context_digest,started_at,created_at) VALUES(?,?,?,?,?,?,?,?)`, serverID, "user:1", "preserved", "test", "running", "digest", now, now); err != nil {
		t.Fatal(err)
	}
	db.Close()
	options := DefaultOpenOptions()
	options.DisableBackup = true
	repo, err := OpenWithOptions(ctx, dir, testVault(t, dir), options)
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	var version, count int
	if err = repo.db.QueryRow(`SELECT max(version) FROM schema_migrations`).Scan(&version); err != nil || version != 12 {
		t.Fatalf("version=%d err=%v", version, err)
	}
	if err = repo.db.QueryRow(`SELECT count(*) FROM reasoning_runs WHERE objective='preserved'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("reasoning count=%d err=%v", count, err)
	}
	for _, table := range []string{"persistent_log_evidence", "infrastructure_relationships", "discovery_schedules"} {
		var name string
		if err = repo.db.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&name); err != nil {
			t.Fatalf("table %s: %v", table, err)
		}
	}
	if err = repo.db.QueryRow(`SELECT count(*) FROM discovery_schedules`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("existing servers were scheduled: %d err=%v", count, err)
	}
}
