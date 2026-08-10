package store

import (
	"context"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/inventory"
)

func inventorySnapshotForStore(t *testing.T, serverID int64, at time.Time, values map[string]string) inventory.Snapshot {
	t.Helper()
	producer, _ := inventory.NewProducer(domain.DiscoverySourceLinuxSSH)
	var items []inventory.Item
	for identity, state := range values {
		item, err := inventory.NewItem(identity, []inventory.Attribute{{Name: "unit_file_state", Value: state}})
		if err != nil {
			t.Fatal(err)
		}
		items = append(items, item)
	}
	snapshot, err := inventory.NewSnapshot(serverID, domain.DiscoveryCapabilityServices, producer, at, domain.DiscoveryStateAvailable, items)
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func TestInventoryReconciliationFreshnessReplayAndRollback(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repository, err := Open(ctx, dir, testVault(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	enabled := true
	server, err := repository.CreateServer(ctx, domain.ServerInput{Name: "inventory-server", Host: "127.0.0.1", Port: 22, Username: "infra", AuthType: domain.AuthPassword, Password: "test-only", Enabled: &enabled})
	if err != nil {
		t.Fatal(err)
	}
	serverID := server.ID
	at := time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC)
	first := inventorySnapshotForStore(t, serverID, at, map[string]string{"a.service": "enabled", "b.service": "disabled"})
	if _, err := repository.ApplyInventory(ctx, first); err != nil {
		t.Fatal(err)
	}
	replay, err := repository.ApplyInventory(ctx, first)
	if err != nil || !replay.IsReplay() {
		t.Fatalf("replay=%+v err=%v", replay, err)
	}
	if _, err := repository.ApplyInventory(ctx, inventorySnapshotForStore(t, serverID, at.Add(-time.Second), map[string]string{"c.service": "enabled"})); err != inventory.ErrStaleSnapshot {
		t.Fatalf("stale err=%v", err)
	}
	if _, err := repository.db.ExecContext(ctx, `CREATE TRIGGER fail_inventory_update BEFORE UPDATE ON discovery_inventory_items BEGIN SELECT RAISE(ABORT,'forced'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.ApplyInventory(ctx, inventorySnapshotForStore(t, serverID, at.Add(time.Second), map[string]string{"a.service": "static", "c.service": "enabled"})); err == nil {
		t.Fatal("forced failure succeeded")
	}
	items, _, err := repository.ListInventory(ctx, serverID, domain.DiscoveryCapabilityServices, 0, 10)
	if err != nil || len(items) != 2 || items[0].CollectedAt != at {
		t.Fatalf("rollback failed items=%+v err=%v", items, err)
	}
}

func TestDiscoveryMigrationUpgradesVersion8WithoutChangingExistingData(t *testing.T) {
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
	for _, migration := range migrations[:8] {
		if err := applyOneMigration(ctx, db, migration, "version-8-test"); err != nil {
			t.Fatal(err)
		}
	}
	now := formatTime(time.Now().UTC())
	result, err := db.ExecContext(ctx, `INSERT INTO servers(name,host,port,username,auth_type,credential_ciphertext,created_at,updated_at) VALUES('v8','127.0.0.1',22,'infra','password','cipher',?,?)`, now, now)
	if err != nil {
		t.Fatal(err)
	}
	serverID, _ := result.LastInsertId()
	if _, err := db.ExecContext(ctx, `INSERT INTO server_facts(server_id,category,name,value,value_type,collected_at,created_at,updated_at) VALUES(?,'system','os_name','Ubuntu','string',?,?,?)`, serverID, now, now, now); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	options := DefaultOpenOptions()
	options.DisableBackup = true
	repository, err := OpenWithOptions(ctx, dir, testVault(t, dir), options)
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	fact, err := repository.GetFact(ctx, serverID, "system", "os_name")
	if err != nil || fact.Value != "Ubuntu" {
		t.Fatalf("fact=%+v err=%v", fact, err)
	}
	status, err := InspectMigrations(ctx, path, time.Second)
	if err != nil || status.CurrentVersion != 10 {
		t.Fatalf("status=%+v err=%v", status, err)
	}
	var fk []struct{}
	rows, err := repository.db.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		fk = append(fk, struct{}{})
	}
	_ = rows.Close()
	if len(fk) != 0 {
		t.Fatal("foreign key check failed")
	}
	var integrity string
	if err := repository.db.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&integrity); err != nil || integrity != "ok" {
		t.Fatalf("integrity=%q err=%v", integrity, err)
	}
}
