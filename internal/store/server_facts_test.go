package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

func TestServerFactLifecycleAndQueries(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repository, err := Open(ctx, dir, testVault(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	server1 := createAlertTestServer(t, repository, "facts-one")
	server2 := createAlertTestServer(t, repository, "facts-two")
	collectedAt := time.Date(2026, 8, 8, 12, 0, 0, 100, time.UTC)

	osFact, err := repository.CreateOrUpdateFact(ctx, domain.ServerFact{
		ServerID: server1.ID, Category: " system ", Name: " os ", Value: "Ubuntu 24.04",
		ValueType: domain.FactValueString, Version: " 24.04 ", Source: " inventory-test ",
		Metadata: ` {"family":"debian"} `, CollectedAt: collectedAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	if osFact.ID < 1 || osFact.Category != "system" || osFact.Name != "os" ||
		osFact.Version != "24.04" || osFact.Source != "inventory-test" ||
		osFact.CreatedAt.IsZero() || osFact.UpdatedAt.IsZero() {
		t.Fatalf("created fact = %+v", osFact)
	}

	for _, fact := range []domain.ServerFact{
		{ServerID: server1.ID, Category: "hardware", Name: "cpu_count", Value: "8",
			ValueType: domain.FactValueNumber, CollectedAt: collectedAt},
		{ServerID: server1.ID, Category: "container", Name: "docker", Value: "true",
			ValueType: domain.FactValueBoolean, CollectedAt: collectedAt},
		{ServerID: server2.ID, Category: "system", Name: "os", Value: "Debian 13",
			ValueType: domain.FactValueString, CollectedAt: collectedAt},
	} {
		if _, err := repository.CreateOrUpdateFact(ctx, fact); err != nil {
			t.Fatal(err)
		}
	}

	newer := osFact
	newer.Value = "Ubuntu 26.04"
	newer.Version = "26.04"
	newer.CollectedAt = collectedAt.Add(time.Nanosecond)
	updated, err := repository.CreateOrUpdateFact(ctx, newer)
	if err != nil {
		t.Fatal(err)
	}
	if updated.ID != osFact.ID || updated.Value != "Ubuntu 26.04" ||
		!updated.CreatedAt.Equal(osFact.CreatedAt) || !updated.CollectedAt.Equal(newer.CollectedAt) {
		t.Fatalf("updated fact = %+v", updated)
	}

	for _, staleAt := range []time.Time{collectedAt, newer.CollectedAt} {
		stale := newer
		stale.Value = "stale"
		stale.CollectedAt = staleAt
		if _, err := repository.CreateOrUpdateFact(ctx, stale); !errors.Is(err, ErrStaleServerFact) {
			t.Fatalf("stale update at %s error=%v", staleAt, err)
		}
	}
	stored, err := repository.GetFact(ctx, server1.ID, "system", "os")
	if err != nil || stored.Value != "Ubuntu 26.04" {
		t.Fatalf("stored fact=%+v err=%v", stored, err)
	}

	facts1, err := repository.ListServerFacts(ctx, server1.ID)
	if err != nil || len(facts1) != 3 {
		t.Fatalf("server 1 facts=%+v err=%v", facts1, err)
	}
	facts2, err := repository.ListServerFacts(ctx, server2.ID)
	if err != nil || len(facts2) != 1 || facts2[0].Value != "Debian 13" {
		t.Fatalf("server 2 facts=%+v err=%v", facts2, err)
	}
	servers, err := repository.FindServersByFact(ctx, "system", "os", 100)
	if err != nil || len(servers) != 2 || servers[0] != server1.ID || servers[1] != server2.ID {
		t.Fatalf("servers with system.os=%v err=%v", servers, err)
	}
	if _, err := repository.GetFact(ctx, server1.ID, "service", "missing"); !errors.Is(err, ErrServerFactNotFound) {
		t.Fatalf("missing fact error=%v", err)
	}
	assertAlertTestDatabaseHealthy(t, repository)
}

func TestConcurrentServerFactUpdatesKeepNewestCollection(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repository, err := Open(ctx, dir, testVault(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	server := createAlertTestServer(t, repository, "facts-concurrent")
	base := time.Date(2026, 8, 8, 12, 0, 0, 0, time.UTC)

	for iteration := 0; iteration < 10; iteration++ {
		name := fmt.Sprintf("kernel_%d", iteration)
		older := domain.ServerFact{ServerID: server.ID, Category: "system", Name: name,
			Value: "older", ValueType: domain.FactValueString, CollectedAt: base.Add(time.Duration(iteration) * time.Minute)}
		newer := older
		newer.Value = "newer"
		newer.CollectedAt = older.CollectedAt.Add(time.Nanosecond)
		start := make(chan struct{})
		results := make(chan error, 2)
		for _, candidate := range []domain.ServerFact{older, newer} {
			candidate := candidate
			go func() {
				<-start
				_, err := repository.CreateOrUpdateFact(ctx, candidate)
				results <- err
			}()
		}
		close(start)
		for attempt := 0; attempt < 2; attempt++ {
			if err := <-results; err != nil && !errors.Is(err, ErrStaleServerFact) {
				t.Fatalf("iteration %d concurrent upsert: %v", iteration, err)
			}
		}
		stored, err := repository.GetFact(ctx, server.ID, "system", name)
		if err != nil || stored.Value != "newer" || !stored.CollectedAt.Equal(newer.CollectedAt) {
			t.Fatalf("iteration %d stored=%+v err=%v", iteration, stored, err)
		}
	}
	assertAlertTestDatabaseHealthy(t, repository)
}

func TestServerFactTransactionRollbackAndForeignKey(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repository, err := Open(ctx, dir, testVault(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	server := createAlertTestServer(t, repository, "facts-rollback")
	collectedAt := time.Date(2026, 8, 8, 13, 0, 0, 0, time.UTC)
	original, err := repository.CreateOrUpdateFact(ctx, domain.ServerFact{
		ServerID: server.ID, Category: "service", Name: "rollback", Value: "running",
		ValueType: domain.FactValueString, CollectedAt: collectedAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repository.db.ExecContext(ctx, `
		CREATE TRIGGER fail_server_fact_update BEFORE UPDATE ON server_facts
		BEGIN SELECT RAISE(ABORT, 'forced fact update failure'); END;`); err != nil {
		t.Fatal(err)
	}
	changed := original
	changed.Value = "failed"
	changed.CollectedAt = collectedAt.Add(time.Minute)
	if _, err := repository.CreateOrUpdateFact(ctx, changed); err == nil {
		t.Fatal("forced server fact update failure was ignored")
	}
	after, err := repository.GetFact(ctx, server.ID, original.Category, original.Name)
	if err != nil || after.Value != original.Value || !after.CollectedAt.Equal(original.CollectedAt) {
		t.Fatalf("rollback fact=%+v err=%v", after, err)
	}
	if _, err := repository.CreateOrUpdateFact(ctx, domain.ServerFact{
		ServerID: server.ID + 10000, Category: "system", Name: "os", Value: "none",
		ValueType: domain.FactValueString, CollectedAt: collectedAt,
	}); err == nil {
		t.Fatal("server fact without a parent server was accepted")
	}
	assertAlertTestDatabaseHealthy(t, repository)
}

func TestServerFactsMigrationFromVersion7(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path, err := DatabasePath(dir)
	if err != nil {
		t.Fatal(err)
	}
	db, err := openSQLite(path, time.Second, true, false)
	if err != nil {
		t.Fatal(err)
	}
	migrations, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range migrations[:7] {
		if err := applyOneMigration(ctx, db, migration, "version-7-facts-test"); err != nil {
			db.Close()
			t.Fatal(err)
		}
	}
	now := formatTime(time.Date(2026, 8, 8, 14, 0, 0, 0, time.UTC))
	serverResult, err := db.ExecContext(ctx, `INSERT INTO servers(
		name,host,port,username,auth_type,credential_ciphertext,created_at,updated_at
	) VALUES('v7-facts','127.0.0.1',22,'infra','password','cipher',?,?)`, now, now)
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	serverID, _ := serverResult.LastInsertId()
	if _, err := db.ExecContext(ctx, `INSERT INTO metrics_samples(server_id,timestamp,cpu_usage)
		VALUES(?,?,42.5)`, serverID, now); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO alert_rule_definitions(
		name,target_type,server_id,metric,operator,threshold,duration_seconds,
		recovery_duration_seconds,severity,enabled,created_at,updated_at
	) VALUES('v7 cpu','server',?,'cpu_usage_percent','greater_than',80,0,0,'warning',1,?,?)`,
		serverID, now, now); err != nil {
		db.Close()
		t.Fatal(err)
	}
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
	status, err := InspectMigrations(ctx, path, time.Second)
	if err != nil || status.CurrentVersion != 11 || status.LatestVersion != 11 {
		t.Fatalf("migration status=%+v err=%v", status, err)
	}
	var serverName, ruleName string
	var cpu float64
	if err := repository.db.QueryRowContext(ctx, `SELECT name FROM servers WHERE id=?`, serverID).Scan(&serverName); err != nil {
		t.Fatal(err)
	}
	if err := repository.db.QueryRowContext(ctx, `SELECT cpu_usage FROM metrics_samples WHERE server_id=?`, serverID).Scan(&cpu); err != nil {
		t.Fatal(err)
	}
	if err := repository.db.QueryRowContext(ctx, `SELECT name FROM alert_rule_definitions WHERE server_id=?`, serverID).Scan(&ruleName); err != nil {
		t.Fatal(err)
	}
	var factCount int
	if err := repository.db.QueryRowContext(ctx, `SELECT count(*) FROM server_facts`).Scan(&factCount); err != nil {
		t.Fatal(err)
	}
	if serverName != "v7-facts" || cpu != 42.5 || ruleName != "v7 cpu" || factCount != 0 {
		t.Fatalf("upgrade changed data: server=%q cpu=%v rule=%q facts=%d", serverName, cpu, ruleName, factCount)
	}
	assertAlertTestDatabaseHealthy(t, repository)
}
