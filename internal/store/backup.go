package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type BackupManifest = backupManifest

func CreateBackup(
	ctx context.Context,
	dataDir string,
	busyTimeout time.Duration,
	appVersion string,
) (BackupManifest, string, error) {
	databasePath, err := DatabasePath(dataDir)
	if err != nil {
		return BackupManifest{}, "", err
	}
	status, err := InspectMigrations(ctx, databasePath, busyTimeout)
	if err != nil {
		return BackupManifest{}, "", err
	}
	db, err := openSQLite(databasePath, busyTimeout, true, false)
	if err != nil {
		return BackupManifest{}, "", err
	}
	defer db.Close()
	options := DefaultOpenOptions()
	options.DataDir, options.BusyTimeout, options.AppVersion = dataDir, busyTimeout, appVersion
	path, err := createNamedBackup(ctx, db, status.CurrentVersion, options, "manual")
	if err != nil {
		return BackupManifest{}, "", err
	}
	manifest, err := ReadBackupManifest(path + ".manifest.json")
	return manifest, path, err
}

func createNamedBackup(
	ctx context.Context,
	db queryer,
	version int,
	options OpenOptions,
	kind string,
) (string, error) {
	backupDir := filepath.Join(options.DataDir, "backups")
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return "", err
	}
	now := time.Now().UTC()
	name := fmt.Sprintf("%s-v%d-%s.db", kind, version, now.Format("20060102T150405.000000000Z"))
	path := filepath.Join(backupDir, name)
	if _, err := db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return "", fmt.Errorf("checkpoint database: %w", err)
	}
	if _, err := db.ExecContext(ctx, `VACUUM INTO ?`, path); err != nil {
		return "", fmt.Errorf("create backup: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(path)
			_ = os.Remove(path + ".manifest.json")
		}
	}()
	backupDB, err := openSQLite(path, options.BusyTimeout, false, true)
	if err != nil {
		return "", err
	}
	if err := integrityCheck(ctx, backupDB); err != nil {
		backupDB.Close()
		return "", err
	}
	if err := backupDB.Close(); err != nil {
		return "", err
	}
	checksum, err := hashFile(path)
	if err != nil {
		return "", err
	}
	manifest := backupManifest{
		DatabaseFile: filepath.Base(path), SHA256: checksum,
		FromVersion: version, ToVersion: version, AppVersion: options.AppVersion,
		CreatedAt: now, IntegrityResult: "ok",
	}
	encoded, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(path+".manifest.json", append(encoded, '\n'), 0o600); err != nil {
		return "", err
	}
	cleanup = false
	return path, nil
}

func ListBackups(dataDir string) ([]BackupManifest, error) {
	files, err := filepath.Glob(filepath.Join(dataDir, "backups", "*.manifest.json"))
	if err != nil {
		return nil, err
	}
	sort.Sort(sort.Reverse(sort.StringSlice(files)))
	result := make([]BackupManifest, 0, len(files))
	for _, file := range files {
		item, err := ReadBackupManifest(file)
		if err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, nil
}

func ReadBackupManifest(path string) (BackupManifest, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return BackupManifest{}, err
	}
	var manifest BackupManifest
	if err := json.Unmarshal(content, &manifest); err != nil {
		return BackupManifest{}, err
	}
	return manifest, nil
}

func VerifyBackup(ctx context.Context, path string, busyTimeout time.Duration) (BackupManifest, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return BackupManifest{}, err
	}
	manifest, err := ReadBackupManifest(absolute + ".manifest.json")
	if err != nil {
		return BackupManifest{}, err
	}
	if manifest.DatabaseFile != filepath.Base(absolute) {
		return BackupManifest{}, errors.New("backup manifest refers to a different database file")
	}
	checksum, err := hashFile(absolute)
	if err != nil {
		return BackupManifest{}, err
	}
	if !strings.EqualFold(checksum, manifest.SHA256) {
		return BackupManifest{}, errors.New("backup checksum does not match its manifest")
	}
	db, err := openSQLite(absolute, busyTimeout, false, true)
	if err != nil {
		return BackupManifest{}, err
	}
	defer db.Close()
	if err := integrityCheck(ctx, db); err != nil {
		return BackupManifest{}, err
	}
	return manifest, nil
}

func RestoreBackupOffline(
	ctx context.Context,
	dataDir, backupPath string,
	busyTimeout time.Duration,
) (string, error) {
	manifest, err := VerifyBackup(ctx, backupPath, busyTimeout)
	if err != nil {
		return "", err
	}
	databasePath, err := DatabasePath(dataDir)
	if err != nil {
		return "", err
	}
	// Opening with a zero busy timeout and taking an exclusive lock makes the
	// offline requirement enforceable: restore fails while the service owns DB.
	db, err := openSQLite(databasePath, time.Millisecond, false, false)
	if err != nil {
		return "", fmt.Errorf("restore requires an offline database: %w", err)
	}
	if _, err := db.ExecContext(ctx, `BEGIN EXCLUSIVE`); err != nil {
		db.Close()
		return "", fmt.Errorf("restore requires InfraForge to be stopped: %w", err)
	}
	_, _ = db.ExecContext(ctx, `ROLLBACK`)
	if err := db.Close(); err != nil {
		return "", err
	}
	rollbackPath := databasePath + ".before-restore-" + time.Now().UTC().Format("20060102T150405Z")
	if err := os.Rename(databasePath, rollbackPath); err != nil {
		return "", err
	}
	restoreFailed := true
	defer func() {
		if restoreFailed {
			_ = os.Rename(rollbackPath, databasePath)
		}
	}()
	source, err := os.Open(backupPath)
	if err != nil {
		return "", err
	}
	defer source.Close()
	tempPath := databasePath + ".restoring"
	target, err := os.OpenFile(tempPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(target, source); err != nil {
		target.Close()
		_ = os.Remove(tempPath)
		return "", err
	}
	if err := target.Sync(); err != nil {
		target.Close()
		_ = os.Remove(tempPath)
		return "", err
	}
	if err := target.Close(); err != nil {
		_ = os.Remove(tempPath)
		return "", err
	}
	if err := os.Rename(tempPath, databasePath); err != nil {
		_ = os.Remove(tempPath)
		return "", err
	}
	if _, err := VerifyBackup(ctx, databasePath, busyTimeout); err != nil {
		// The restored database has no adjacent manifest. Verify it directly.
		db, openErr := openSQLite(databasePath, busyTimeout, false, true)
		if openErr != nil {
			return "", openErr
		}
		integrityErr := integrityCheck(ctx, db)
		db.Close()
		if integrityErr != nil {
			return "", integrityErr
		}
	}
	restoreFailed = false
	_ = manifest
	return rollbackPath, nil
}
