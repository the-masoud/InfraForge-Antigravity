package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/config"
	"github.com/infraforge/infraforge/internal/store"
)

func cleanEnvironment(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		"INFRAFORGE_MODE", "INFRAFORGE_CONFIG", "INFRAFORGE_DATA_DIR",
		"INFRAFORGE_LISTEN", "INFRAFORGE_EXTERNAL_URL", "INFRAFORGE_LOG_LEVEL",
		"INFRAFORGE_LOG_FORMAT", "INFRAFORGE_TLS_CERT_FILE", "INFRAFORGE_TLS_KEY_FILE",
		"INFRAFORGE_DATABASE_BUSY_TIMEOUT", "INFRAFORGE_SHUTDOWN_TIMEOUT",
		"INFRAFORGE_MIGRATION_MODE", "INFRAFORGE_MASTER_KEY", "INFRAFORGE_API_TOKEN",
		"INFRAFORGE_ADMIN_TOKEN", "INFRAFORGE_MCP_TOKEN", "INFRAFORGE_ALLOWED_NETWORKS",
	} {
		value, present := os.LookupEnv(name)
		_ = os.Unsetenv(name)
		t.Cleanup(func() {
			if present {
				_ = os.Setenv(name, value)
			} else {
				_ = os.Unsetenv(name)
			}
		})
	}
}

func TestLiveProbePasswordUsesConfiguredOrSecurePrompt(t *testing.T) {
	called := false
	value, err := liveProbePassword("configured", func() ([]byte, error) { called = true; return []byte("prompted"), nil })
	if err != nil || string(value) != "configured" || called {
		t.Fatalf("value=%q called=%v err=%v", value, called, err)
	}
	clearBytes(value)
}

func TestReadLiveProbePasswordIsBoundedAndTrimsOnlyLineEnding(t *testing.T) {
	value, err := readLiveProbePassword(strings.NewReader("safe validation value\r\n"))
	if err != nil || string(value) != "safe validation value" {
		t.Fatalf("value=%q err=%v", value, err)
	}
	clearBytes(value)
	if _, err := readLiveProbePassword(strings.NewReader(strings.Repeat("x", 4097))); err == nil {
		t.Fatal("oversized password input accepted")
	}
}

func TestConfigCheckAndMigrationCommands(t *testing.T) {
	cleanEnvironment(t)
	dir := t.TempDir()
	t.Setenv("INFRAFORGE_MASTER_KEY", strings.Repeat("c", 32))
	if err := runConfigCommand([]string{"check", "--data-dir", dir}); err != nil {
		t.Fatal(err)
	}
	if err := runMigrationCommand([]string{"status", "--data-dir", dir}); err != nil {
		t.Fatal(err)
	}
	if err := runMigrationCommand([]string{"up", "--data-dir", dir}); err != nil {
		t.Fatal(err)
	}
	path, _ := store.DatabasePath(dir)
	status, err := store.InspectMigrations(context.Background(), path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if status.CurrentVersion != status.LatestVersion || status.CurrentVersion != 9 {
		t.Fatalf("unexpected migration status: %+v", status)
	}
}

func TestManualMigrationModeBlocksInitialization(t *testing.T) {
	cleanEnvironment(t)
	dir := t.TempDir()
	t.Setenv("INFRAFORGE_MASTER_KEY", strings.Repeat("c", 32))
	cfg, err := config.Load([]string{"--data-dir", dir, "--migration-mode", "manual"})
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, err = initialize(context.Background(), cfg)
	if !errors.Is(err, store.ErrMigrationRequired) {
		t.Fatalf("got %v, want ErrMigrationRequired", err)
	}
}
