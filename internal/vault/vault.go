package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const keySize = 32

type Vault struct {
	aead cipher.AEAD
}

func Open(dataDir string) (*Vault, error) {
	return OpenWithOptions(dataDir, true)
}

func OpenWithOptions(dataDir string, allowGenerate bool) (*Vault, error) {
	key, err := loadKey(dataDir, allowGenerate)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("initialize credential cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("initialize credential encryption: %w", err)
	}
	return &Vault{aead: aead}, nil
}

// OpenKeyMaterial constructs a vault from operator-supplied key material
// without reading or modifying InfraForge's normal key sources.
func OpenKeyMaterial(value string) (*Vault, error) {
	key, err := parseKeyMaterial(strings.TrimSpace(value))
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("initialize credential cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("initialize credential encryption: %w", err)
	}
	return &Vault{aead: aead}, nil
}

func parseKeyMaterial(value string) ([]byte, error) {
	if decoded, err := base64.StdEncoding.DecodeString(value); err == nil && len(decoded) == keySize {
		return decoded, nil
	}
	if len(value) == keySize {
		return []byte(value), nil
	}
	return nil, errors.New("key material must be exactly 32 raw bytes or base64 for 32 bytes")
}

func Validate(dataDir string, allowGenerate bool) error {
	if strings.TrimSpace(os.Getenv("INFRAFORGE_MASTER_KEY")) != "" {
		_, err := loadKey(dataDir, false)
		return err
	}
	path := filepath.Join(dataDir, "master.key")
	if _, err := os.Stat(path); err == nil {
		_, err = loadKey(dataDir, false)
		return err
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read master key: %w", err)
	}
	if allowGenerate {
		return nil
	}
	return errors.New("no master key is configured")
}

func loadKey(dataDir string, allowGenerate bool) ([]byte, error) {
	if value := strings.TrimSpace(os.Getenv("INFRAFORGE_MASTER_KEY")); value != "" {
		key, err := parseKeyMaterial(value)
		if err != nil {
			return nil, errors.New("INFRAFORGE_MASTER_KEY must be exactly 32 raw bytes or base64 for 32 bytes")
		}
		return key, nil
	}

	path := filepath.Join(dataDir, "master.key")
	if raw, err := os.ReadFile(path); err == nil {
		decoded, decodeErr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if decodeErr != nil || len(decoded) != keySize {
			return nil, fmt.Errorf("%s is not a valid InfraForge key", path)
		}
		return decoded, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read master key: %w", err)
	}
	if !allowGenerate {
		return nil, errors.New("no master key is configured")
	}

	key := make([]byte, keySize)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate master key: %w", err)
	}
	encoded := []byte(base64.StdEncoding.EncodeToString(key) + "\n")
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		return nil, fmt.Errorf("write master key: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil && os.PathSeparator != '\\' {
		return nil, fmt.Errorf("secure master key permissions: %w", err)
	}
	return key, nil
}

func (v *Vault) Encrypt(plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	nonce := make([]byte, v.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generate credential nonce: %w", err)
	}
	sealed := v.aead.Seal(nil, nonce, []byte(plaintext), nil)
	payload := append(nonce, sealed...)
	return base64.RawStdEncoding.EncodeToString(payload), nil
}

func (v *Vault) Decrypt(encoded string) (string, error) {
	if encoded == "" {
		return "", nil
	}
	payload, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil {
		return "", errors.New("credential data is corrupt")
	}
	nonceSize := v.aead.NonceSize()
	if len(payload) < nonceSize {
		return "", errors.New("credential data is corrupt")
	}
	plain, err := v.aead.Open(nil, payload[:nonceSize], payload[nonceSize:], nil)
	if err != nil {
		return "", errors.New("credential cannot be decrypted with the configured master key")
	}
	return string(plain), nil
}
