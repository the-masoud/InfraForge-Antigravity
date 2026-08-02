package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	MigrationModeAuto   = "auto"
	MigrationModeManual = "manual"
)

var ErrMigrationRequired = errors.New("database migration required")

//go:embed migrations/*.sql
var migrationFiles embed.FS

var migrationNamePattern = regexp.MustCompile(`^(\d{4})_([a-z0-9_]+)\.sql$`)

type OpenOptions struct {
	DataDir            string
	BusyTimeout        time.Duration
	AppVersion         string
	MigrationMode      string
	BackupRetention    int
	DisableBackup      bool
	SkipIntegrityCheck bool
}

type MigrationInfo struct {
	Version  int    `json:"version"`
	Name     string `json:"name"`
	Checksum string `json:"checksum"`
}

type MigrationStatus struct {
	CurrentVersion int             `json:"currentVersion"`
	LatestVersion  int             `json:"latestVersion"`
	Fresh          bool            `json:"fresh"`
	NeedsAdoption  bool            `json:"needsAdoption"`
	Pending        []MigrationInfo `json:"pending"`
}

type migration struct {
	MigrationInfo
	SQL string
	Run func(context.Context, *sql.Conn) error
}

type backupManifest struct {
	DatabaseFile    string    `json:"databaseFile"`
	SHA256          string    `json:"sha256"`
	FromVersion     int       `json:"fromVersion"`
	ToVersion       int       `json:"toVersion"`
	AppVersion      string    `json:"appVersion"`
	CreatedAt       time.Time `json:"createdAt"`
	IntegrityResult string    `json:"integrityResult,omitempty"`
}

var goMigrations = map[int]func(context.Context, *sql.Conn) error{}

func DefaultOpenOptions() OpenOptions {
	return OpenOptions{
		BusyTimeout:     5 * time.Second,
		AppVersion:      "dev",
		MigrationMode:   MigrationModeAuto,
		BackupRetention: 5,
	}
}

func InspectMigrations(ctx context.Context, databasePath string, busyTimeout time.Duration) (MigrationStatus, error) {
	migrations, err := loadMigrations()
	if err != nil {
		return MigrationStatus{}, err
	}
	if _, err := os.Stat(databasePath); errors.Is(err, os.ErrNotExist) {
		return statusForFresh(migrations), nil
	} else if err != nil {
		return MigrationStatus{}, fmt.Errorf("inspect database: %w", err)
	}
	db, err := openSQLite(databasePath, busyTimeout, false, true)
	if err != nil {
		return MigrationStatus{}, err
	}
	defer db.Close()
	return inspectDatabase(ctx, db, migrations)
}

func CheckDatabase(ctx context.Context, databasePath string, busyTimeout time.Duration) (MigrationStatus, error) {
	status, err := InspectMigrations(ctx, databasePath, busyTimeout)
	if err != nil {
		return MigrationStatus{}, err
	}
	if status.Fresh {
		return status, nil
	}
	db, err := openSQLite(databasePath, busyTimeout, false, true)
	if err != nil {
		return MigrationStatus{}, err
	}
	defer db.Close()
	if err := integrityCheck(ctx, db); err != nil {
		return MigrationStatus{}, err
	}
	return status, nil
}

func ApplyMigrations(ctx context.Context, db *sql.DB, databasePath string, options OpenOptions) (MigrationStatus, error) {
	migrations, err := loadMigrations()
	if err != nil {
		return MigrationStatus{}, err
	}
	status, err := inspectDatabase(ctx, db, migrations)
	if err != nil {
		return MigrationStatus{}, err
	}
	changesRequired := status.Fresh || status.NeedsAdoption || len(status.Pending) > 0
	if changesRequired && options.MigrationMode == MigrationModeManual {
		return status, fmt.Errorf("%w: current=%d latest=%d", ErrMigrationRequired, status.CurrentVersion, status.LatestVersion)
	}

	backupCreated := false
	if changesRequired && !status.Fresh && !options.DisableBackup {
		if _, err := createMigrationBackup(ctx, db, databasePath, status.CurrentVersion, status.LatestVersion, options); err != nil {
			return MigrationStatus{}, err
		}
		backupCreated = true
	}
	if status.NeedsAdoption {
		if err := adoptBaseline(ctx, db, migrations[0], options.AppVersion); err != nil {
			return MigrationStatus{}, err
		}
	}
	for _, info := range status.Pending {
		item := migrationByVersion(migrations, info.Version)
		if item == nil {
			return MigrationStatus{}, fmt.Errorf("migration %d is not embedded", info.Version)
		}
		if err := applyOneMigration(ctx, db, *item, options.AppVersion); err != nil {
			return MigrationStatus{}, err
		}
	}
	if !options.SkipIntegrityCheck {
		if err := integrityCheck(ctx, db); err != nil {
			return MigrationStatus{}, err
		}
	}
	if backupCreated {
		if err := pruneMigrationBackups(filepath.Join(options.DataDir, "backups"), options.BackupRetention); err != nil {
			return MigrationStatus{}, fmt.Errorf("prune migration backups: %w", err)
		}
	}
	return inspectDatabase(ctx, db, migrations)
}

func loadMigrations() ([]migration, error) {
	paths, err := fs.Glob(migrationFiles, "migrations/*.sql")
	if err != nil {
		return nil, fmt.Errorf("list embedded migrations: %w", err)
	}
	sort.Strings(paths)
	result := make([]migration, 0, len(paths))
	seen := make(map[int]bool)
	for _, path := range paths {
		base := filepath.Base(path)
		matches := migrationNamePattern.FindStringSubmatch(base)
		if matches == nil {
			return nil, fmt.Errorf("invalid migration filename %q", base)
		}
		version, _ := strconv.Atoi(matches[1])
		if seen[version] {
			return nil, fmt.Errorf("duplicate migration version %d", version)
		}
		seen[version] = true
		content, err := migrationFiles.ReadFile(path)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(content)
		result = append(result, migration{
			MigrationInfo: MigrationInfo{
				Version: version, Name: matches[2], Checksum: hex.EncodeToString(sum[:]),
			},
			SQL: string(content),
			Run: goMigrations[version],
		})
	}
	if len(result) == 0 || result[0].Version != 1 {
		return nil, errors.New("embedded migrations must start at version 1")
	}
	for index := 1; index < len(result); index++ {
		if result[index].Version != result[index-1].Version+1 {
			return nil, errors.New("embedded migration versions must be contiguous")
		}
	}
	return result, nil
}

func inspectDatabase(ctx context.Context, query queryer, migrations []migration) (MigrationStatus, error) {
	tables, err := applicationTables(ctx, query)
	if err != nil {
		return MigrationStatus{}, err
	}
	if len(tables) == 0 {
		return statusForFresh(migrations), nil
	}
	latest := migrations[len(migrations)-1].Version
	if !contains(tables, "schema_migrations") {
		if !equalStrings(tables, []string{"audit_events", "servers"}) {
			return MigrationStatus{}, fmt.Errorf("database has an unknown unmanaged schema: tables=%s", strings.Join(tables, ","))
		}
		if err := validateBaselineSchema(ctx, query, true); err != nil {
			return MigrationStatus{}, fmt.Errorf("prototype schema cannot be adopted: %w", err)
		}
		return MigrationStatus{
			CurrentVersion: 1, LatestVersion: latest, NeedsAdoption: true,
			Pending: pendingAfter(migrations, 1),
		}, nil
	}

	applied, err := appliedMigrations(ctx, query)
	if err != nil {
		return MigrationStatus{}, err
	}
	current := 0
	for _, record := range applied {
		if record.Version > latest {
			return MigrationStatus{}, fmt.Errorf("database schema version %d is newer than supported version %d", record.Version, latest)
		}
		expected := migrationByVersion(migrations, record.Version)
		if expected == nil {
			return MigrationStatus{}, fmt.Errorf("database references unknown migration %d", record.Version)
		}
		if expected.Name != record.Name || expected.Checksum != record.Checksum {
			return MigrationStatus{}, fmt.Errorf("migration %04d_%s checksum does not match the embedded migration", record.Version, record.Name)
		}
		if record.Version > current {
			current = record.Version
		}
	}
	for version := 1; version <= current; version++ {
		if !hasVersion(applied, version) {
			return MigrationStatus{}, fmt.Errorf("database migration history has a gap at version %d", version)
		}
	}
	if current >= 1 {
		if err := validateBaselineSchema(ctx, query, false); err != nil {
			return MigrationStatus{}, fmt.Errorf("managed baseline schema is invalid: %w", err)
		}
	}
	return MigrationStatus{
		CurrentVersion: current, LatestVersion: latest,
		Pending: pendingAfter(migrations, current),
	}, nil
}

type queryer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func statusForFresh(migrations []migration) MigrationStatus {
	return MigrationStatus{
		LatestVersion: migrations[len(migrations)-1].Version,
		Fresh:         true,
		Pending:       pendingAfter(migrations, 0),
	}
}

func pendingAfter(migrations []migration, current int) []MigrationInfo {
	pending := make([]MigrationInfo, 0)
	for _, item := range migrations {
		if item.Version > current {
			pending = append(pending, item.MigrationInfo)
		}
	}
	return pending
}

func adoptBaseline(ctx context.Context, db *sql.DB, baseline migration, appVersion string) (err error) {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err = conn.ExecContext(ctx, `BEGIN EXCLUSIVE`); err != nil {
		return fmt.Errorf("acquire migration lock: %w", err)
	}
	defer func() {
		if err != nil {
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
		}
	}()
	var existingName, existingChecksum string
	historyErr := conn.QueryRowContext(ctx, `
		SELECT name, checksum FROM schema_migrations WHERE version=?`, baseline.Version).
		Scan(&existingName, &existingChecksum)
	if historyErr == nil {
		if existingName != baseline.Name || existingChecksum != baseline.Checksum {
			return errors.New("baseline migration was concurrently recorded with different content")
		}
		_, err = conn.ExecContext(ctx, `COMMIT`)
		return err
	}
	if historyErr != nil && !errors.Is(historyErr, sql.ErrNoRows) &&
		!strings.Contains(strings.ToLower(historyErr.Error()), "no such table") {
		return historyErr
	}
	if err = validateBaselineSchema(ctx, conn, true); err != nil {
		return err
	}
	if _, err = conn.ExecContext(ctx, migrationTableSQL); err != nil {
		return fmt.Errorf("create migration history: %w", err)
	}
	if _, err = conn.ExecContext(ctx, `
		INSERT INTO schema_migrations(version, name, checksum, app_version, applied_at, duration_ms)
		VALUES (?, ?, ?, ?, ?, 0)`,
		baseline.Version, baseline.Name, baseline.Checksum, appVersion, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		return fmt.Errorf("record adopted baseline: %w", err)
	}
	if err = foreignKeyCheck(ctx, conn); err != nil {
		return err
	}
	if _, err = conn.ExecContext(ctx, `COMMIT`); err != nil {
		return fmt.Errorf("commit baseline adoption: %w", err)
	}
	return nil
}

func applyOneMigration(ctx context.Context, db *sql.DB, item migration, appVersion string) (err error) {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err = conn.ExecContext(ctx, `BEGIN EXCLUSIVE`); err != nil {
		return fmt.Errorf("acquire migration lock: %w", err)
	}
	defer func() {
		if err != nil {
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
		}
	}()
	if _, err = conn.ExecContext(ctx, migrationTableSQL); err != nil {
		return fmt.Errorf("create migration history: %w", err)
	}
	var existingName, existingChecksum string
	scanErr := conn.QueryRowContext(ctx, `SELECT name, checksum FROM schema_migrations WHERE version=?`, item.Version).
		Scan(&existingName, &existingChecksum)
	if scanErr == nil {
		if existingName != item.Name || existingChecksum != item.Checksum {
			return fmt.Errorf("migration version %d was already applied with different content", item.Version)
		}
		_, err = conn.ExecContext(ctx, `COMMIT`)
		return err
	}
	if !errors.Is(scanErr, sql.ErrNoRows) {
		return scanErr
	}
	started := time.Now()
	if strings.TrimSpace(item.SQL) != "" {
		if _, err = conn.ExecContext(ctx, item.SQL); err != nil {
			return fmt.Errorf("apply migration %04d_%s: %w", item.Version, item.Name, err)
		}
	}
	if item.Run != nil {
		if err = item.Run(ctx, conn); err != nil {
			return fmt.Errorf("run data migration %04d_%s: %w", item.Version, item.Name, err)
		}
	}
	if err = foreignKeyCheck(ctx, conn); err != nil {
		return err
	}
	if _, err = conn.ExecContext(ctx, `
		INSERT INTO schema_migrations(version, name, checksum, app_version, applied_at, duration_ms)
		VALUES (?, ?, ?, ?, ?, ?)`,
		item.Version, item.Name, item.Checksum, appVersion, time.Now().UTC().Format(time.RFC3339Nano),
		time.Since(started).Milliseconds()); err != nil {
		return fmt.Errorf("record migration %d: %w", item.Version, err)
	}
	if _, err = conn.ExecContext(ctx, `COMMIT`); err != nil {
		return fmt.Errorf("commit migration %d: %w", item.Version, err)
	}
	return nil
}

const migrationTableSQL = `
CREATE TABLE IF NOT EXISTS schema_migrations (
	version INTEGER PRIMARY KEY,
	name TEXT NOT NULL,
	checksum TEXT NOT NULL,
	app_version TEXT NOT NULL,
	applied_at TEXT NOT NULL,
	duration_ms INTEGER NOT NULL
)`

func applicationTables(ctx context.Context, query queryer) ([]string, error) {
	rows, err := query.QueryContext(ctx, `
		SELECT name FROM sqlite_master
		WHERE type='table' AND name NOT LIKE 'sqlite_%'
		ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		tables = append(tables, name)
	}
	return tables, rows.Err()
}

func validateBaselineSchema(ctx context.Context, query queryer, exactColumns bool) error {
	expectedServers := []string{
		"id", "name", "host", "port", "username", "auth_type", "credential_ciphertext",
		"passphrase_ciphertext", "tags", "notes", "enabled", "host_fingerprint",
		"created_at", "updated_at", "last_checked_at", "last_status", "last_error",
	}
	expectedAudit := []string{"id", "server_id", "action", "status", "summary", "created_at"}
	if err := validateColumns(ctx, query, "servers", expectedServers, exactColumns); err != nil {
		return err
	}
	if err := validateColumns(ctx, query, "audit_events", expectedAudit, exactColumns); err != nil {
		return err
	}
	var serverSQL, auditSQL string
	if err := query.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type='table' AND name='servers'`).Scan(&serverSQL); err != nil {
		return err
	}
	if err := query.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type='table' AND name='audit_events'`).Scan(&auditSQL); err != nil {
		return err
	}
	serverNormalized := normalizeSQL(serverSQL)
	auditNormalized := normalizeSQL(auditSQL)
	for _, fragment := range []string{
		"name text not null unique",
		"check(port between 1 and 65535)",
		"check(auth_type in ('password', 'private_key'))",
	} {
		if !strings.Contains(serverNormalized, fragment) {
			return fmt.Errorf("servers table is missing constraint %q", fragment)
		}
	}
	if !strings.Contains(auditNormalized, "foreign key(server_id) references servers(id) on delete set null") {
		return errors.New("audit_events table is missing its server foreign key")
	}
	for _, index := range []string{"idx_servers_name", "idx_audit_created"} {
		var count int
		if err := query.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='index' AND name=?`, index).Scan(&count); err != nil {
			return err
		}
		if count != 1 {
			return fmt.Errorf("required index %s is missing", index)
		}
	}
	return nil
}

func validateColumns(ctx context.Context, query queryer, table string, expected []string, exact bool) error {
	rows, err := query.QueryContext(ctx, `PRAGMA table_info(`+table+`)`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var columns []string
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			return err
		}
		columns = append(columns, name)
	}
	if exact {
		sort.Strings(columns)
		sortedExpected := append([]string(nil), expected...)
		sort.Strings(sortedExpected)
		if equalStrings(columns, sortedExpected) {
			return nil
		}
		return fmt.Errorf("%s columns do not match the supported schema", table)
	}
	present := make(map[string]struct{}, len(columns))
	for _, column := range columns {
		present[column] = struct{}{}
	}
	for _, required := range expected {
		if _, ok := present[required]; !ok {
			return fmt.Errorf("%s is missing required column %s", table, required)
		}
	}
	return nil
}

func appliedMigrations(ctx context.Context, query queryer) ([]MigrationInfo, error) {
	rows, err := query.QueryContext(ctx, `SELECT version, name, checksum FROM schema_migrations ORDER BY version`)
	if err != nil {
		return nil, fmt.Errorf("read migration history: %w", err)
	}
	defer rows.Close()
	var result []MigrationInfo
	for rows.Next() {
		var item MigrationInfo
		if err := rows.Scan(&item.Version, &item.Name, &item.Checksum); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func foreignKeyCheck(ctx context.Context, query queryer) error {
	rows, err := query.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		return err
	}
	defer rows.Close()
	if rows.Next() {
		return errors.New("foreign key check failed after migration")
	}
	return rows.Err()
}

func integrityCheck(ctx context.Context, query queryer) error {
	rows, err := query.QueryContext(ctx, `PRAGMA integrity_check`)
	if err != nil {
		return fmt.Errorf("database integrity check: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var result string
		if err := rows.Scan(&result); err != nil {
			return err
		}
		if result != "ok" {
			return fmt.Errorf("database integrity check failed: %s", result)
		}
	}
	return rows.Err()
}

func createMigrationBackup(
	ctx context.Context,
	db *sql.DB,
	databasePath string,
	fromVersion, toVersion int,
	options OpenOptions,
) (string, error) {
	backupDir := filepath.Join(options.DataDir, "backups")
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return "", fmt.Errorf("create migration backup directory: %w", err)
	}
	timestamp := time.Now().UTC()
	randomSuffix := make([]byte, 6)
	if _, err := rand.Read(randomSuffix); err != nil {
		return "", fmt.Errorf("generate migration backup name: %w", err)
	}
	base := fmt.Sprintf("pre-migration-v%d-to-v%d-%s-%s",
		fromVersion, toVersion, timestamp.Format("20060102T150405.000000000Z"), hex.EncodeToString(randomSuffix))
	backupPath := filepath.Join(backupDir, base+".db")
	if _, err := db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return "", fmt.Errorf("checkpoint database before migration backup: %w", err)
	}
	if _, err := db.ExecContext(ctx, `VACUUM INTO ?`, backupPath); err != nil {
		return "", fmt.Errorf("create migration backup: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(backupPath)
			_ = os.Remove(backupPath + ".manifest.json")
		}
	}()
	backupDB, err := openSQLite(backupPath, options.BusyTimeout, false, true)
	if err != nil {
		return "", fmt.Errorf("open migration backup: %w", err)
	}
	if err := integrityCheck(ctx, backupDB); err != nil {
		backupDB.Close()
		return "", fmt.Errorf("verify migration backup: %w", err)
	}
	if err := backupDB.Close(); err != nil {
		return "", err
	}
	hash, err := hashFile(backupPath)
	if err != nil {
		return "", err
	}
	manifest := backupManifest{
		DatabaseFile: filepath.Base(backupPath), SHA256: hash,
		FromVersion: fromVersion, ToVersion: toVersion,
		AppVersion: options.AppVersion, CreatedAt: timestamp,
		IntegrityResult: "ok",
	}
	encoded, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return "", err
	}
	encoded = append(encoded, '\n')
	if err := os.WriteFile(backupPath+".manifest.json", encoded, 0o600); err != nil {
		return "", fmt.Errorf("write migration backup manifest: %w", err)
	}
	cleanup = false
	return backupPath, nil
}

func pruneMigrationBackups(backupDir string, retention int) error {
	if retention < 1 {
		retention = 5
	}
	files, err := filepath.Glob(filepath.Join(backupDir, "pre-migration-*.db"))
	if err != nil {
		return err
	}
	sort.Slice(files, func(i, j int) bool {
		left, leftErr := os.Stat(files[i])
		right, rightErr := os.Stat(files[j])
		if leftErr != nil || rightErr != nil {
			return files[i] > files[j]
		}
		return left.ModTime().After(right.ModTime())
	})
	if len(files) <= retention {
		return nil
	}
	for _, path := range files[retention:] {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.Remove(path + ".manifest.json"); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func openSQLite(path string, busyTimeout time.Duration, wal, readOnly bool) (*sql.DB, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	databasePath := filepath.ToSlash(absolute)
	if !strings.HasPrefix(databasePath, "/") {
		databasePath = "/" + databasePath
	}
	values := url.Values{}
	values.Add("_pragma", fmt.Sprintf("busy_timeout(%d)", busyTimeout.Milliseconds()))
	values.Add("_pragma", "foreign_keys(1)")
	if wal {
		values.Add("_pragma", "journal_mode(WAL)")
	}
	if readOnly {
		values.Set("mode", "ro")
	}
	dsn := (&url.URL{Scheme: "file", Path: databasePath, RawQuery: values.Encode()}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func hashFile(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func normalizeSQL(value string) string {
	return strings.Join(strings.Fields(strings.ToLower(value)), " ")
}

func migrationByVersion(migrations []migration, version int) *migration {
	for index := range migrations {
		if migrations[index].Version == version {
			return &migrations[index]
		}
	}
	return nil
}

func hasVersion(items []MigrationInfo, version int) bool {
	for _, item := range items {
		if item.Version == version {
			return true
		}
	}
	return false
}

func contains(items []string, value string) bool {
	for _, item := range items {
		if item == value {
			return true
		}
	}
	return false
}

func equalStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}
