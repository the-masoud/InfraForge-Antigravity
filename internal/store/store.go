package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/vault"
	_ "modernc.org/sqlite"
)

var ErrNotFound = errors.New("server not found")
var ErrConflict = errors.New("server was changed by another request")

type Store struct {
	db           *sql.DB
	vault        *vault.Vault
	databasePath string
}

func Open(ctx context.Context, dataDir string, credentialVault *vault.Vault) (*Store, error) {
	return OpenWithOptions(ctx, dataDir, credentialVault, DefaultOpenOptions())
}

func OpenWithOptions(ctx context.Context, dataDir string, credentialVault *vault.Vault, options OpenOptions) (*Store, error) {
	if options.BusyTimeout <= 0 {
		options.BusyTimeout = 5 * time.Second
	}
	if options.AppVersion == "" {
		options.AppVersion = "dev"
	}
	if options.MigrationMode == "" {
		options.MigrationMode = MigrationModeAuto
	}
	if options.BackupRetention == 0 {
		options.BackupRetention = 5
	}
	absolute, err := DatabasePath(dataDir)
	if err != nil {
		return nil, err
	}
	db, err := openSQLite(absolute, options.BusyTimeout, true, false)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(4)
	options.DataDir = dataDir
	if _, err := ApplyMigrations(ctx, db, absolute, options); err != nil {
		db.Close()
		return nil, err
	}
	s := &Store{db: db, vault: credentialVault, databasePath: absolute}
	return s, nil
}

func (s *Store) Close() error {
	_, checkpointErr := s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	closeErr := s.db.Close()
	if checkpointErr != nil {
		return checkpointErr
	}
	return closeErr
}

func DatabasePath(dataDir string) (string, error) {
	absolute, err := filepath.Abs(filepath.Join(dataDir, "infraforge.db"))
	if err != nil {
		return "", fmt.Errorf("resolve database path: %w", err)
	}
	return absolute, nil
}

func normalizeInput(input domain.ServerInput, creating bool) (domain.ServerInput, error) {
	input.Name = strings.TrimSpace(input.Name)
	input.Host = strings.TrimSpace(input.Host)
	input.Username = strings.TrimSpace(input.Username)
	input.AuthType = strings.TrimSpace(input.AuthType)
	input.Tags = strings.TrimSpace(input.Tags)
	input.Notes = strings.TrimSpace(input.Notes)
	if input.Port == 0 {
		input.Port = 22
	}
	if input.AuthType == "" {
		input.AuthType = domain.AuthPassword
	}
	if input.Name == "" || input.Host == "" || input.Username == "" {
		return input, errors.New("name, host, and username are required")
	}
	if input.Port < 1 || input.Port > 65535 {
		return input, errors.New("port must be between 1 and 65535")
	}
	if input.AuthType != domain.AuthPassword && input.AuthType != domain.AuthPrivateKey {
		return input, errors.New("authType must be password or private_key")
	}
	if creating {
		if input.AuthType == domain.AuthPassword && input.Password == "" {
			return input, errors.New("password is required")
		}
		if input.AuthType == domain.AuthPrivateKey && input.PrivateKey == "" {
			return input, errors.New("private key is required")
		}
	}
	return input, nil
}

func (s *Store) CreateServer(ctx context.Context, input domain.ServerInput) (domain.Server, error) {
	input, err := normalizeInput(input, true)
	if err != nil {
		return domain.Server{}, err
	}
	credential := input.Password
	if input.AuthType == domain.AuthPrivateKey {
		credential = input.PrivateKey
	}
	credentialCipher, err := s.vault.Encrypt(credential)
	if err != nil {
		return domain.Server{}, err
	}
	passphraseCipher, err := s.vault.Encrypt(input.KeyPassphrase)
	if err != nil {
		return domain.Server{}, err
	}
	enabled := true
	if input.Enabled != nil {
		enabled = *input.Enabled
	}
	now := time.Now().UTC()
	result, err := s.db.ExecContext(ctx, `
		INSERT INTO servers
		(name, host, port, username, auth_type, credential_ciphertext, passphrase_ciphertext, tags, notes, enabled, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		input.Name, input.Host, input.Port, input.Username, input.AuthType, credentialCipher,
		passphraseCipher, input.Tags, input.Notes, enabled, formatTime(now), formatTime(now))
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return domain.Server{}, errors.New("a server with this name already exists")
		}
		return domain.Server{}, fmt.Errorf("create server: %w", err)
	}
	id, _ := result.LastInsertId()
	return s.GetServer(ctx, id)
}

func (s *Store) UpdateServer(ctx context.Context, id int64, input domain.ServerInput) (domain.Server, error) {
	input, err := normalizeInput(input, false)
	if err != nil {
		return domain.Server{}, err
	}
	current, err := s.getServerSecret(ctx, id)
	if err != nil {
		return domain.Server{}, err
	}

	credentialCipher := ""
	passphraseCipher := ""
	if input.KeepCredentials {
		row := s.db.QueryRowContext(ctx, `SELECT credential_ciphertext, passphrase_ciphertext FROM servers WHERE id = ?`, id)
		if err := row.Scan(&credentialCipher, &passphraseCipher); err != nil {
			return domain.Server{}, fmt.Errorf("load encrypted credentials: %w", err)
		}
		if current.AuthType != input.AuthType {
			return domain.Server{}, errors.New("new credentials are required when changing authentication type")
		}
	} else {
		credential := input.Password
		if input.AuthType == domain.AuthPrivateKey {
			credential = input.PrivateKey
		}
		if credential == "" {
			return domain.Server{}, errors.New("credential is required unless keepCredentials is true")
		}
		credentialCipher, err = s.vault.Encrypt(credential)
		if err != nil {
			return domain.Server{}, err
		}
		passphraseCipher, err = s.vault.Encrypt(input.KeyPassphrase)
		if err != nil {
			return domain.Server{}, err
		}
	}
	enabled := current.Enabled
	if input.Enabled != nil {
		enabled = *input.Enabled
	}
	fingerprint := current.HostFingerprint
	if input.ForgetHostKey || current.Host != input.Host || current.Port != input.Port {
		fingerprint = ""
	}
	expectedRevision := input.Revision
	if expectedRevision == 0 {
		expectedRevision = current.Revision
	}
	result, err := s.db.ExecContext(ctx, `
		UPDATE servers SET name=?, host=?, port=?, username=?, auth_type=?, credential_ciphertext=?,
			passphrase_ciphertext=?, tags=?, notes=?, enabled=?, host_fingerprint=?, updated_at=?,
			revision=revision+1
		WHERE id=? AND revision=?`,
		input.Name, input.Host, input.Port, input.Username, input.AuthType, credentialCipher,
		passphraseCipher, input.Tags, input.Notes, enabled, fingerprint, formatTime(time.Now().UTC()), id, expectedRevision)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return domain.Server{}, errors.New("a server with this name already exists")
		}
		return domain.Server{}, fmt.Errorf("update server: %w", err)
	}
	if affected, _ := result.RowsAffected(); affected == 0 {
		return domain.Server{}, ErrConflict
	}
	return s.GetServer(ctx, id)
}

func (s *Store) DeleteServer(ctx context.Context, id int64) error {
	result, err := s.db.ExecContext(ctx, `DELETE FROM servers WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete server: %w", err)
	}
	affected, _ := result.RowsAffected()
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

const serverColumns = `id, name, host, port, username, auth_type, tags, notes, enabled,
	host_fingerprint, created_at, updated_at, last_checked_at, last_status, last_error, revision, archived_at`

func (s *Store) ListServers(ctx context.Context) ([]domain.Server, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+serverColumns+` FROM servers WHERE archived_at IS NULL ORDER BY name COLLATE NOCASE`)
	if err != nil {
		return nil, fmt.Errorf("list servers: %w", err)
	}
	defer rows.Close()
	servers := make([]domain.Server, 0)
	for rows.Next() {
		server, err := scanServer(rows)
		if err != nil {
			return nil, err
		}
		servers = append(servers, server)
	}
	return servers, rows.Err()
}

func (s *Store) GetServer(ctx context.Context, id int64) (domain.Server, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+serverColumns+` FROM servers WHERE id = ? AND archived_at IS NULL`, id)
	server, err := scanServer(row)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Server{}, ErrNotFound
	}
	return server, err
}

func (s *Store) GetServerByName(ctx context.Context, name string) (domain.ServerSecret, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT `+serverColumns+`, credential_ciphertext, passphrase_ciphertext
		FROM servers WHERE name = ? COLLATE NOCASE AND archived_at IS NULL`, strings.TrimSpace(name))
	secret, err := s.scanSecret(row)
	if err != nil {
		return domain.ServerSecret{}, err
	}
	return s.applyCredentialProfile(ctx, secret)
}

func (s *Store) GetServerSecret(ctx context.Context, id int64) (domain.ServerSecret, error) {
	return s.getServerSecret(ctx, id)
}

func (s *Store) getServerSecret(ctx context.Context, id int64) (domain.ServerSecret, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT `+serverColumns+`, credential_ciphertext, passphrase_ciphertext
		FROM servers WHERE id = ? AND archived_at IS NULL`, id)
	secret, err := s.scanSecret(row)
	if err != nil {
		return domain.ServerSecret{}, err
	}
	return s.applyCredentialProfile(ctx, secret)
}

func (s *Store) applyCredentialProfile(ctx context.Context, secret domain.ServerSecret) (domain.ServerSecret, error) {
	authType, credential, passphrase, certificate, found, err := s.credentialProfileSecret(ctx, secret.ID)
	if err != nil {
		return domain.ServerSecret{}, err
	}
	if found {
		secret.AuthType, secret.Credential, secret.KeyPassphrase, secret.Certificate = authType, credential, passphrase, certificate
	}
	return secret, nil
}

func (s *Store) scanSecret(row interface{ Scan(...any) error }) (domain.ServerSecret, error) {
	var secret domain.ServerSecret
	var credentialCipher, passphraseCipher string
	if err := scanServerFields(row, &secret.Server, &credentialCipher, &passphraseCipher); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.ServerSecret{}, ErrNotFound
		}
		return domain.ServerSecret{}, err
	}
	var err error
	secret.Credential, err = s.vault.Decrypt(credentialCipher)
	if err != nil {
		return domain.ServerSecret{}, err
	}
	secret.KeyPassphrase, err = s.vault.Decrypt(passphraseCipher)
	if err != nil {
		return domain.ServerSecret{}, err
	}
	return secret, nil
}

type scanner interface {
	Scan(...any) error
}

func scanServer(row scanner) (domain.Server, error) {
	var server domain.Server
	if err := scanServerFields(row, &server); err != nil {
		return domain.Server{}, err
	}
	return server, nil
}

func scanServerFields(row scanner, server *domain.Server, extra ...*string) error {
	var created, updated string
	var lastChecked, archivedAt sql.NullString
	dest := []any{
		&server.ID, &server.Name, &server.Host, &server.Port, &server.Username, &server.AuthType,
		&server.Tags, &server.Notes, &server.Enabled, &server.HostFingerprint,
		&created, &updated, &lastChecked, &server.LastStatus, &server.LastError,
		&server.Revision, &archivedAt,
	}
	for _, value := range extra {
		dest = append(dest, value)
	}
	if err := row.Scan(dest...); err != nil {
		return err
	}
	server.CreatedAt = parseTime(created)
	server.UpdatedAt = parseTime(updated)
	if lastChecked.Valid {
		server.LastCheckedAt = parseTime(lastChecked.String)
	}
	if archivedAt.Valid {
		server.ArchivedAt = parseTime(archivedAt.String)
	}
	return nil
}

func (s *Store) ArchiveServer(ctx context.Context, id, revision int64) error {
	result, err := s.db.ExecContext(ctx, `
		UPDATE servers SET enabled=0, archived_at=?, updated_at=?, revision=revision+1
		WHERE id=? AND archived_at IS NULL AND revision=?`,
		formatTime(time.Now().UTC()), formatTime(time.Now().UTC()), id, revision)
	if err != nil {
		return fmt.Errorf("archive server: %w", err)
	}
	affected, _ := result.RowsAffected()
	if affected == 0 {
		if _, getErr := s.GetServer(ctx, id); errors.Is(getErr, ErrNotFound) {
			return ErrNotFound
		}
		return ErrConflict
	}
	return nil
}

func (s *Store) SaveCheck(ctx context.Context, id int64, result domain.CheckResult) error {
	status := "offline"
	lastError := result.Error
	if result.OK {
		status = "online"
		lastError = ""
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE servers SET last_checked_at=?, last_status=?, last_error=?,
			host_fingerprint=CASE WHEN host_fingerprint='' THEN ? ELSE host_fingerprint END,
			updated_at=updated_at
		WHERE id=?`,
		formatTime(time.Now().UTC()), status, truncate(lastError, 500), result.Fingerprint, id)
	return err
}

func (s *Store) PinHostKey(ctx context.Context, id int64, fingerprint string) error {
	result, err := s.db.ExecContext(ctx, `
		UPDATE servers SET host_fingerprint=?, updated_at=? WHERE id=? AND host_fingerprint=''`,
		fingerprint, formatTime(time.Now().UTC()), id)
	if err != nil {
		return fmt.Errorf("pin SSH host key: %w", err)
	}
	affected, _ := result.RowsAffected()
	if affected == 0 {
		current, getErr := s.GetServer(ctx, id)
		if getErr != nil {
			return getErr
		}
		if current.HostFingerprint != fingerprint {
			return errors.New("SSH host key changed while connecting")
		}
	}
	return nil
}

func (s *Store) AddAudit(ctx context.Context, serverID *int64, action, status, summary string) {
	_ = s.WriteAudit(ctx, domain.AuditEvent{
		ServerID: serverID, Action: action, Status: status, Summary: summary,
		ActorType: "system", Outcome: status,
	})
}

func (s *Store) WriteAudit(ctx context.Context, event domain.AuditEvent) error {
	if event.ActorType == "" {
		event.ActorType = "system"
	}
	if event.Outcome == "" {
		event.Outcome = event.Status
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO audit_events(
			server_id, action, status, summary, created_at, actor_type, actor_id,
			request_id, source_ip, policy_decision, approval_id, payload_digest, outcome
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		event.ServerID, truncate(event.Action, 100), truncate(event.Status, 30),
		truncate(event.Summary, 500), formatTime(time.Now().UTC()), truncate(event.ActorType, 30),
		event.ActorID, truncate(event.RequestID, 100), truncate(event.SourceIP, 100),
		truncate(event.PolicyDecision, 100), event.ApprovalID,
		truncate(event.PayloadDigest, 128), truncate(event.Outcome, 50))
	return err
}

func (s *Store) ListAudit(ctx context.Context, limit int) ([]domain.AuditEvent, error) {
	if limit < 1 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, server_id, action, status, summary, created_at, actor_type, actor_id,
			request_id, source_ip, policy_decision, approval_id, payload_digest, outcome
		FROM audit_events ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	events := make([]domain.AuditEvent, 0)
	for rows.Next() {
		var event domain.AuditEvent
		var serverID, actorID, approvalID sql.NullInt64
		var created string
		if err := rows.Scan(&event.ID, &serverID, &event.Action, &event.Status, &event.Summary, &created,
			&event.ActorType, &actorID, &event.RequestID, &event.SourceIP, &event.PolicyDecision,
			&approvalID, &event.PayloadDigest, &event.Outcome); err != nil {
			return nil, err
		}
		if serverID.Valid {
			value := serverID.Int64
			event.ServerID = &value
		}
		if actorID.Valid {
			value := actorID.Int64
			event.ActorID = &value
		}
		if approvalID.Valid {
			value := approvalID.Int64
			event.ApprovalID = &value
		}
		event.CreatedAt = parseTime(created)
		events = append(events, event)
	}
	return events, rows.Err()
}

func (s *Store) ListAuditPage(ctx context.Context, cursor int64, limit int) ([]domain.AuditEvent, bool, error) {
	ids, more, err := descendingPageIDs(ctx, s.db, "audit_events", "1=1", nil, cursor, limit)
	if err != nil {
		return nil, false, err
	}
	events := make([]domain.AuditEvent, 0, len(ids))
	for _, id := range ids {
		var event domain.AuditEvent
		var serverID, actorID, approvalID sql.NullInt64
		var created string
		err := s.db.QueryRowContext(ctx, `SELECT id,server_id,action,status,summary,created_at,actor_type,actor_id,request_id,source_ip,policy_decision,approval_id,payload_digest,outcome FROM audit_events WHERE id=?`, id).Scan(&event.ID, &serverID, &event.Action, &event.Status, &event.Summary, &created, &event.ActorType, &actorID, &event.RequestID, &event.SourceIP, &event.PolicyDecision, &approvalID, &event.PayloadDigest, &event.Outcome)
		if err != nil {
			return nil, false, err
		}
		if serverID.Valid {
			value := serverID.Int64
			event.ServerID = &value
		}
		if actorID.Valid {
			value := actorID.Int64
			event.ActorID = &value
		}
		if approvalID.Valid {
			value := approvalID.Int64
			event.ApprovalID = &value
		}
		event.CreatedAt = parseTime(created)
		events = append(events, event)
	}
	return events, more, nil
}

func formatTime(value time.Time) string {
	return value.UTC().Format(time.RFC3339Nano)
}

func parseTime(value string) time.Time {
	parsed, _ := time.Parse(time.RFC3339Nano, value)
	return parsed
}

func truncate(value string, length int) string {
	if len(value) <= length {
		return value
	}
	return value[:length]
}
