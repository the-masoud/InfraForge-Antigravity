package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/infraforge/infraforge/internal/vault"
)

type encryptedColumn struct{ table, column string }

var encryptedColumns = []encryptedColumn{{"servers", "credential_ciphertext"}, {"servers", "passphrase_ciphertext"}, {"mfa_factors", "secret_ciphertext"}, {"approval_requests", "payload_ciphertext"}, {"job_runs", "stdout_ciphertext"}, {"job_runs", "stderr_ciphertext"}, {"webhook_endpoints", "secret_ciphertext"}, {"credential_profiles", "credential_ciphertext"}, {"credential_profiles", "passphrase_ciphertext"}, {"credential_profiles", "certificate_ciphertext"}}

// RotateEncryption re-encrypts every protected database value atomically. The
// caller must run this offline and retain a verified database backup plus the
// old key until the new key has been deployed and validated.
func (s *Store) RotateEncryption(ctx context.Context, replacement *vault.Vault) error {
	if replacement == nil {
		return errors.New("replacement vault is required")
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, target := range encryptedColumns {
		rows, err := tx.QueryContext(ctx, fmt.Sprintf(`SELECT id,%s FROM %s WHERE %s<>''`, target.column, target.table, target.column))
		if err != nil {
			return fmt.Errorf("read encrypted %s.%s: %w", target.table, target.column, err)
		}
		type rowValue struct {
			id    int64
			value string
		}
		var values []rowValue
		for rows.Next() {
			var value rowValue
			if err := rows.Scan(&value.id, &value.value); err != nil {
				rows.Close()
				return err
			}
			values = append(values, value)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, value := range values {
			plain, err := s.vault.Decrypt(value.value)
			if err != nil {
				return fmt.Errorf("decrypt %s.%s row %d: %w", target.table, target.column, value.id, err)
			}
			cipher, err := replacement.Encrypt(plain)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, fmt.Sprintf(`UPDATE %s SET %s=? WHERE id=?`, target.table, target.column), cipher, value.id); err != nil {
				return err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.vault = replacement
	return nil
}
