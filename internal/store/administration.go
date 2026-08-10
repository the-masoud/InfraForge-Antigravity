package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

const administrationPageLimit = 200

func boundedPageLimit(limit int) int {
	if limit < 1 {
		return 50
	}
	if limit > administrationPageLimit {
		return administrationPageLimit
	}
	return limit
}

func (s *Store) ListUsersPage(ctx context.Context, after int64, limit int) ([]domain.User, bool, error) {
	limit = boundedPageLimit(limit)
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM users WHERE id>? ORDER BY id LIMIT ?`, after, limit+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, false, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	more := len(ids) > limit
	if more {
		ids = ids[:limit]
	}
	items := make([]domain.User, 0, len(ids))
	for _, id := range ids {
		item, err := s.GetUser(ctx, id)
		if err != nil {
			return nil, false, err
		}
		items = append(items, item)
	}
	return items, more, nil
}

func (s *Store) UpdateUser(ctx context.Context, id, revision int64, displayName string, enabled bool, roles []string, passwordHash string) (domain.User, error) {
	if id < 1 || revision < 1 || len(roles) == 0 {
		return domain.User{}, errors.New("user ID, revision, and at least one role are required")
	}
	now := formatTime(time.Now().UTC())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.User{}, err
	}
	defer tx.Rollback()
	passwordClause, args := "", []any{strings.TrimSpace(displayName), enabled, now}
	if passwordHash != "" {
		passwordClause = ", password_hash=?"
		args = append(args, passwordHash)
	}
	args = append(args, id, revision)
	result, err := tx.ExecContext(ctx, `UPDATE users SET display_name=?, enabled=?, updated_at=?, revision=revision+1`+passwordClause+` WHERE id=? AND revision=?`, args...)
	if err != nil {
		return domain.User{}, err
	}
	if affected, _ := result.RowsAffected(); affected != 1 {
		return domain.User{}, ErrConflict
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_roles WHERE user_id=?`, id); err != nil {
		return domain.User{}, err
	}
	seen := map[string]bool{}
	for _, role := range roles {
		role = strings.TrimSpace(role)
		if role == "" || seen[strings.ToLower(role)] {
			continue
		}
		seen[strings.ToLower(role)] = true
		result, err := tx.ExecContext(ctx, `INSERT INTO user_roles(user_id,role_id) SELECT ?,id FROM roles WHERE name=? COLLATE NOCASE`, id, role)
		if err != nil {
			return domain.User{}, err
		}
		if affected, _ := result.RowsAffected(); affected != 1 {
			return domain.User{}, fmt.Errorf("role %q does not exist", role)
		}
	}
	if len(seen) == 0 {
		return domain.User{}, errors.New("at least one valid role is required")
	}
	if !enabled || passwordHash != "" {
		if _, err := tx.ExecContext(ctx, `UPDATE sessions SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL`, now, id); err != nil {
			return domain.User{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return domain.User{}, err
	}
	return s.GetUser(ctx, id)
}

func (s *Store) ListPermissions(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name FROM permissions ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []string
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			return nil, err
		}
		items = append(items, value)
	}
	return items, rows.Err()
}

func (s *Store) GetRole(ctx context.Context, id int64) (domain.Role, error) {
	var item domain.Role
	var builtin int
	var created string
	err := s.db.QueryRowContext(ctx, `SELECT id,name,description,builtin,created_at FROM roles WHERE id=?`, id).Scan(&item.ID, &item.Name, &item.Description, &builtin, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Role{}, ErrNotFound
	}
	if err != nil {
		return domain.Role{}, err
	}
	item.Builtin, item.CreatedAt = builtin != 0, parseTime(created)
	rows, err := s.db.QueryContext(ctx, `SELECT permission FROM role_permissions WHERE role_id=? ORDER BY permission`, id)
	if err != nil {
		return domain.Role{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return domain.Role{}, err
		}
		item.Permissions = append(item.Permissions, p)
	}
	return item, rows.Err()
}

func (s *Store) ListRolesPage(ctx context.Context, after int64, limit int) ([]domain.Role, bool, error) {
	limit = boundedPageLimit(limit)
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM roles WHERE id>? ORDER BY id LIMIT ?`, after, limit+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, false, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	more := len(ids) > limit
	if more {
		ids = ids[:limit]
	}
	items := make([]domain.Role, 0, len(ids))
	for _, id := range ids {
		item, err := s.GetRole(ctx, id)
		if err != nil {
			return nil, false, err
		}
		items = append(items, item)
	}
	return items, more, nil
}

func (s *Store) CreateRole(ctx context.Context, name, description string, permissions []string) (domain.Role, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return domain.Role{}, errors.New("role name is required")
	}
	now := formatTime(time.Now().UTC())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.Role{}, err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `INSERT INTO roles(name,description,builtin,created_at) VALUES(?,?,0,?)`, name, strings.TrimSpace(description), now)
	if err != nil {
		return domain.Role{}, err
	}
	id, _ := result.LastInsertId()
	if err := replaceRolePermissions(ctx, tx, id, permissions); err != nil {
		return domain.Role{}, err
	}
	if err := tx.Commit(); err != nil {
		return domain.Role{}, err
	}
	return s.GetRole(ctx, id)
}

func (s *Store) UpdateRole(ctx context.Context, id int64, name, description string, permissions []string) (domain.Role, error) {
	name = strings.TrimSpace(name)
	if id < 1 || name == "" {
		return domain.Role{}, errors.New("role ID and name are required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.Role{}, err
	}
	defer tx.Rollback()
	var builtin int
	if err := tx.QueryRowContext(ctx, `SELECT builtin FROM roles WHERE id=?`, id).Scan(&builtin); errors.Is(err, sql.ErrNoRows) {
		return domain.Role{}, ErrNotFound
	} else if err != nil {
		return domain.Role{}, err
	}
	if builtin != 0 {
		return domain.Role{}, errors.New("built-in roles cannot be modified")
	}
	if _, err := tx.ExecContext(ctx, `UPDATE roles SET name=?,description=? WHERE id=?`, name, strings.TrimSpace(description), id); err != nil {
		return domain.Role{}, err
	}
	if err := replaceRolePermissions(ctx, tx, id, permissions); err != nil {
		return domain.Role{}, err
	}
	if err := tx.Commit(); err != nil {
		return domain.Role{}, err
	}
	return s.GetRole(ctx, id)
}

func replaceRolePermissions(ctx context.Context, tx *sql.Tx, id int64, permissions []string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM role_permissions WHERE role_id=?`, id); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, p := range permissions {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		result, err := tx.ExecContext(ctx, `INSERT INTO role_permissions(role_id,permission) SELECT ?,name FROM permissions WHERE name=?`, id, p)
		if err != nil {
			return err
		}
		if n, _ := result.RowsAffected(); n != 1 {
			return fmt.Errorf("permission %q does not exist", p)
		}
	}
	return nil
}

func (s *Store) DeleteRole(ctx context.Context, id int64) error {
	result, err := s.db.ExecContext(ctx, `DELETE FROM roles WHERE id=? AND builtin=0 AND NOT EXISTS(SELECT 1 FROM user_roles WHERE role_id=roles.id)`, id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return errors.New("role does not exist, is built-in, or is assigned")
	}
	return nil
}

func (s *Store) GetServerGroup(ctx context.Context, id int64) (domain.ServerGroup, error) {
	var item domain.ServerGroup
	var created, updated string
	err := s.db.QueryRowContext(ctx, `SELECT id,name,description,created_at,updated_at,revision FROM server_groups WHERE id=?`, id).Scan(&item.ID, &item.Name, &item.Description, &created, &updated, &item.Revision)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.ServerGroup{}, ErrNotFound
	}
	if err != nil {
		return domain.ServerGroup{}, err
	}
	item.CreatedAt, item.UpdatedAt = parseTime(created), parseTime(updated)
	rows, err := s.db.QueryContext(ctx, `SELECT server_id FROM server_group_members WHERE group_id=? ORDER BY server_id`, id)
	if err != nil {
		return domain.ServerGroup{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var sid int64
		if err := rows.Scan(&sid); err != nil {
			return domain.ServerGroup{}, err
		}
		item.ServerIDs = append(item.ServerIDs, sid)
	}
	return item, rows.Err()
}

func (s *Store) ListServerGroupsPage(ctx context.Context, after int64, limit int) ([]domain.ServerGroup, bool, error) {
	limit = boundedPageLimit(limit)
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM server_groups WHERE id>? ORDER BY id LIMIT ?`, after, limit+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, false, err
		}
		ids = append(ids, id)
	}
	more := len(ids) > limit
	if more {
		ids = ids[:limit]
	}
	items := make([]domain.ServerGroup, 0, len(ids))
	for _, id := range ids {
		item, err := s.GetServerGroup(ctx, id)
		if err != nil {
			return nil, false, err
		}
		items = append(items, item)
	}
	return items, more, rows.Err()
}

func (s *Store) CreateServerGroup(ctx context.Context, name, description string, serverIDs []int64) (domain.ServerGroup, error) {
	now := formatTime(time.Now().UTC())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.ServerGroup{}, err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `INSERT INTO server_groups(name,description,created_at,updated_at) VALUES(?,?,?,?)`, strings.TrimSpace(name), strings.TrimSpace(description), now, now)
	if err != nil {
		return domain.ServerGroup{}, err
	}
	id, _ := result.LastInsertId()
	if err := replaceGroupMembers(ctx, tx, id, serverIDs); err != nil {
		return domain.ServerGroup{}, err
	}
	if err := tx.Commit(); err != nil {
		return domain.ServerGroup{}, err
	}
	return s.GetServerGroup(ctx, id)
}

func (s *Store) UpdateServerGroup(ctx context.Context, id, revision int64, name, description string, serverIDs []int64) (domain.ServerGroup, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.ServerGroup{}, err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `UPDATE server_groups SET name=?,description=?,updated_at=?,revision=revision+1 WHERE id=? AND revision=?`, strings.TrimSpace(name), strings.TrimSpace(description), formatTime(time.Now().UTC()), id, revision)
	if err != nil {
		return domain.ServerGroup{}, err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return domain.ServerGroup{}, ErrConflict
	}
	if err := replaceGroupMembers(ctx, tx, id, serverIDs); err != nil {
		return domain.ServerGroup{}, err
	}
	if err := tx.Commit(); err != nil {
		return domain.ServerGroup{}, err
	}
	return s.GetServerGroup(ctx, id)
}

func replaceGroupMembers(ctx context.Context, tx *sql.Tx, id int64, serverIDs []int64) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM server_group_members WHERE group_id=?`, id); err != nil {
		return err
	}
	sort.Slice(serverIDs, func(i, j int) bool { return serverIDs[i] < serverIDs[j] })
	var previous int64
	for _, sid := range serverIDs {
		if sid < 1 || sid == previous {
			continue
		}
		previous = sid
		result, err := tx.ExecContext(ctx, `INSERT INTO server_group_members(group_id,server_id) SELECT ?,id FROM servers WHERE id=? AND archived_at IS NULL`, id, sid)
		if err != nil {
			return err
		}
		if n, _ := result.RowsAffected(); n != 1 {
			return fmt.Errorf("server %d does not exist", sid)
		}
	}
	return nil
}

func (s *Store) DeleteServerGroup(ctx context.Context, id int64) error {
	result, err := s.db.ExecContext(ctx, `DELETE FROM server_groups WHERE id=? AND NOT EXISTS(SELECT 1 FROM jobs WHERE target_type='group' AND target_id=?) AND NOT EXISTS(SELECT 1 FROM monitors WHERE target_type='group' AND target_id=?)`, id, id, id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return errors.New("group does not exist or is in use")
	}
	return nil
}

func (s *Store) CreateCredentialProfile(ctx context.Context, name, description, authType, credential, passphrase string) (domain.CredentialProfile, error) {
	return s.CreateCredentialProfileWithSource(ctx, name, description, authType, "encrypted", "", credential, passphrase, "")
}

func (s *Store) CreateCredentialProfileWithSource(ctx context.Context, name, description, authType, sourceType, sourceRef, credential, passphrase, certificate string) (domain.CredentialProfile, error) {
	name, sourceRef = strings.TrimSpace(name), strings.TrimSpace(sourceRef)
	if name == "" {
		return domain.CredentialProfile{}, errors.New("profile name is required")
	}
	if authType != domain.AuthPassword && authType != domain.AuthPrivateKey && authType != domain.AuthSSHAgent && authType != domain.AuthSSHCert {
		return domain.CredentialProfile{}, errors.New("unsupported credential profile authentication type")
	}
	if sourceType == "" {
		sourceType = "encrypted"
	}
	if sourceType != "encrypted" && sourceType != "ssh_agent" && sourceType != "environment" && sourceType != "protected_file" {
		return domain.CredentialProfile{}, errors.New("unsupported credential source")
	}
	if authType == domain.AuthSSHAgent {
		if sourceType != "ssh_agent" || credential != "" || sourceRef != "" {
			return domain.CredentialProfile{}, errors.New("SSH agent profiles must use the ssh_agent source without stored material")
		}
	} else if sourceType == "encrypted" && credential == "" {
		return domain.CredentialProfile{}, errors.New("encrypted credential material is required")
	} else if sourceType == "environment" {
		if !strings.HasPrefix(sourceRef, "INFRAFORGE_SECRET_") || credential != "" {
			return domain.CredentialProfile{}, errors.New("environment sources require an INFRAFORGE_SECRET_ reference and no stored credential")
		}
	} else if sourceType == "protected_file" {
		absolute, err := filepath.Abs(sourceRef)
		if err != nil || absolute == "" || credential != "" {
			return domain.CredentialProfile{}, errors.New("protected-file sources require an absolute protected file reference and no stored credential")
		}
		sourceRef = absolute
	}
	if authType == domain.AuthSSHCert && (sourceType != "encrypted" || certificate == "") {
		return domain.CredentialProfile{}, errors.New("SSH certificate profiles require an encrypted private key and certificate")
	}
	cipher, err := s.vault.Encrypt(credential)
	if err != nil {
		return domain.CredentialProfile{}, err
	}
	passCipher, err := s.vault.Encrypt(passphrase)
	if err != nil {
		return domain.CredentialProfile{}, err
	}
	certificateCipher, err := s.vault.Encrypt(certificate)
	if err != nil {
		return domain.CredentialProfile{}, err
	}
	now := formatTime(time.Now().UTC())
	result, err := s.db.ExecContext(ctx, `INSERT INTO credential_profiles(name,description,auth_type,credential_ciphertext,passphrase_ciphertext,certificate_ciphertext,source_type,source_ref,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)`, name, strings.TrimSpace(description), authType, cipher, passCipher, certificateCipher, sourceType, sourceRef, now, now)
	if err != nil {
		return domain.CredentialProfile{}, err
	}
	id, _ := result.LastInsertId()
	return s.GetCredentialProfile(ctx, id)
}

func (s *Store) GetCredentialProfile(ctx context.Context, id int64) (domain.CredentialProfile, error) {
	var item domain.CredentialProfile
	var created, updated string
	err := s.db.QueryRowContext(ctx, `SELECT id,name,description,auth_type,source_type,source_ref,created_at,updated_at,revision FROM credential_profiles WHERE id=?`, id).Scan(&item.ID, &item.Name, &item.Description, &item.AuthType, &item.SourceType, &item.SourceRef, &created, &updated, &item.Revision)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.CredentialProfile{}, ErrNotFound
	}
	if err != nil {
		return domain.CredentialProfile{}, err
	}
	item.CreatedAt, item.UpdatedAt = parseTime(created), parseTime(updated)
	return item, nil
}

func (s *Store) ListCredentialProfiles(ctx context.Context, after int64, limit int) ([]domain.CredentialProfile, bool, error) {
	limit = boundedPageLimit(limit)
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM credential_profiles WHERE id>? ORDER BY id LIMIT ?`, after, limit+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, false, err
		}
		ids = append(ids, id)
	}
	more := len(ids) > limit
	if more {
		ids = ids[:limit]
	}
	items := make([]domain.CredentialProfile, 0, len(ids))
	for _, id := range ids {
		item, err := s.GetCredentialProfile(ctx, id)
		if err != nil {
			return nil, false, err
		}
		items = append(items, item)
	}
	return items, more, rows.Err()
}

func (s *Store) AssignCredentialProfile(ctx context.Context, serverID, profileID int64) error {
	result, err := s.db.ExecContext(ctx, `INSERT INTO server_credential_profiles(server_id,profile_id,assigned_at) SELECT ?,id,? FROM credential_profiles WHERE id=? ON CONFLICT(server_id) DO UPDATE SET profile_id=excluded.profile_id,assigned_at=excluded.assigned_at`, serverID, formatTime(time.Now().UTC()), profileID)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteCredentialProfile(ctx context.Context, id int64) error {
	result, err := s.db.ExecContext(ctx, `DELETE FROM credential_profiles WHERE id=? AND NOT EXISTS(SELECT 1 FROM server_credential_profiles WHERE profile_id=?)`, id, id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return errors.New("credential profile does not exist or is assigned")
	}
	return nil
}

func (s *Store) credentialProfileSecret(ctx context.Context, serverID int64) (authType, credential, passphrase, certificate string, found bool, err error) {
	var cipher, passCipher, certificateCipher, sourceType, sourceRef string
	err = s.db.QueryRowContext(ctx, `SELECT p.auth_type,p.credential_ciphertext,p.passphrase_ciphertext,p.certificate_ciphertext,p.source_type,p.source_ref FROM credential_profiles p JOIN server_credential_profiles a ON a.profile_id=p.id WHERE a.server_id=?`, serverID).Scan(&authType, &cipher, &passCipher, &certificateCipher, &sourceType, &sourceRef)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", "", "", false, nil
	}
	if err != nil {
		return "", "", "", "", false, err
	}
	switch sourceType {
	case "encrypted":
		credential, err = s.vault.Decrypt(cipher)
	case "ssh_agent":
		credential = "agent"
	case "environment":
		credential = os.Getenv(sourceRef)
		if credential == "" {
			err = errors.New("external credential environment reference is unavailable")
		}
	case "protected_file":
		credential, err = readProtectedCredentialFile(sourceRef)
	default:
		err = errors.New("unsupported credential source")
	}
	if err != nil {
		return "", "", "", "", false, err
	}
	if passCipher != "" {
		passphrase, err = s.vault.Decrypt(passCipher)
		if err != nil {
			return "", "", "", "", false, err
		}
	}
	if certificateCipher != "" {
		certificate, err = s.vault.Decrypt(certificateCipher)
		if err != nil {
			return "", "", "", "", false, err
		}
	}
	return authType, credential, passphrase, certificate, true, nil
}

func readProtectedCredentialFile(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", errors.New("protected credential file is unavailable")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return "", errors.New("protected credential file permissions are too broad")
	}
	value, err := os.ReadFile(path)
	if err != nil || len(value) == 0 || len(value) > 1024*1024 {
		return "", errors.New("protected credential file is invalid")
	}
	return strings.TrimSuffix(strings.TrimSuffix(string(value), "\n"), "\r"), nil
}
