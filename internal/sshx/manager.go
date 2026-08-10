package sshx

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const (
	defaultTimeout = 20 * time.Second
	maxOutputBytes = 1 << 20
	maxFileBytes   = 4 << 20
)

type hostKeyStore interface {
	PinHostKey(context.Context, int64, string) error
}

type Manager struct {
	hostKeys hostKeyStore
}

// HostKeyMismatchError contains only public host identity data. It allows a
// caller to diagnose a failed pin without weakening verification.
type HostKeyMismatchError struct {
	Algorithm string
	Expected  string
	Presented string
}

func (err *HostKeyMismatchError) Error() string {
	return fmt.Sprintf("SSH host key mismatch: algorithm %s, expected %s, received %s", err.Algorithm, err.Expected, err.Presented)
}

type CommandResult struct {
	ExitCode  int    `json:"exitCode"`
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
	Truncated bool   `json:"truncated"`
}

type FileResult struct {
	Path    string `json:"path"`
	Content string `json:"content"`
	Size    int64  `json:"size"`
	Mode    string `json:"mode"`
	SHA256  string `json:"sha256"`
}

type DirectoryEntry struct {
	Name    string    `json:"name"`
	Path    string    `json:"path"`
	Type    string    `json:"type"`
	Size    int64     `json:"size"`
	Mode    string    `json:"mode"`
	ModTime time.Time `json:"modTime"`
}

type WriteResult struct {
	Path   string `json:"path"`
	Bytes  int    `json:"bytes"`
	SHA256 string `json:"sha256"`
}

func New(hostKeys hostKeyStore) *Manager {
	return &Manager{hostKeys: hostKeys}
}

func (m *Manager) Connect(ctx context.Context, server domain.ServerSecret) (*ssh.Client, string, error) {
	return m.connect(ctx, server, false)
}

func (m *Manager) ConnectWithHostKeyApproval(
	ctx context.Context,
	server domain.ServerSecret,
	approveUnknown bool,
) (*ssh.Client, string, error) {
	return m.connect(ctx, server, approveUnknown)
}

func (m *Manager) connect(ctx context.Context, server domain.ServerSecret, approveUnknown bool) (*ssh.Client, string, error) {
	if !server.Enabled {
		return nil, "", errors.New("server is disabled")
	}
	auth, authCloser, err := authMethod(server)
	if err != nil {
		return nil, "", err
	}
	if authCloser != nil {
		defer authCloser.Close()
	}

	var observedFingerprint string
	var observedAlgorithm string
	var hostKeyMismatch bool
	hostKeyCallback := func(_ string, _ net.Addr, key ssh.PublicKey) error {
		observedFingerprint = ssh.FingerprintSHA256(key)
		observedAlgorithm = key.Type()
		if server.HostFingerprint != "" && server.HostFingerprint != observedFingerprint {
			hostKeyMismatch = true
			return errors.New("SSH host key mismatch")
		}
		if server.HostFingerprint == "" && !approveUnknown {
			return fmt.Errorf("SSH host key is unapproved: %s; explicitly approve this fingerprint before connecting", observedFingerprint)
		}
		return nil
	}
	config := &ssh.ClientConfig{
		User:            server.Username,
		Auth:            []ssh.AuthMethod{auth},
		HostKeyCallback: hostKeyCallback,
		Timeout:         defaultTimeout,
	}

	address := net.JoinHostPort(server.Host, strconv.Itoa(server.Port))
	dialer := &net.Dialer{Timeout: defaultTimeout, KeepAlive: 30 * time.Second}
	raw, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, "", fmt.Errorf("connect to %s: %w", address, err)
	}
	deadline := time.Now().Add(defaultTimeout)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	_ = raw.SetDeadline(deadline)
	connection, channels, requests, err := ssh.NewClientConn(raw, address, config)
	if err != nil {
		raw.Close()
		if hostKeyMismatch {
			return nil, observedFingerprint, &HostKeyMismatchError{
				Algorithm: observedAlgorithm,
				Expected:  server.HostFingerprint,
				Presented: observedFingerprint,
			}
		}
		return nil, observedFingerprint, fmt.Errorf("SSH handshake failed: %w", err)
	}
	_ = raw.SetDeadline(time.Time{})
	client := ssh.NewClient(connection, channels, requests)

	if server.HostFingerprint == "" && observedFingerprint != "" && m.hostKeys != nil {
		if err := m.hostKeys.PinHostKey(ctx, server.ID, observedFingerprint); err != nil {
			client.Close()
			return nil, observedFingerprint, err
		}
	}
	return client, observedFingerprint, nil
}

func authMethod(server domain.ServerSecret) (ssh.AuthMethod, io.Closer, error) {
	switch server.AuthType {
	case domain.AuthPassword:
		if server.Credential == "" {
			return nil, nil, errors.New("password is empty")
		}
		return ssh.Password(server.Credential), nil, nil
	case domain.AuthPrivateKey, domain.AuthSSHCert:
		var signer ssh.Signer
		var err error
		key := []byte(server.Credential)
		if server.KeyPassphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(key, []byte(server.KeyPassphrase))
		} else {
			signer, err = ssh.ParsePrivateKey(key)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("parse SSH private key: %w", err)
		}
		if server.AuthType == domain.AuthSSHCert {
			publicKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(server.Certificate))
			if err != nil {
				return nil, nil, errors.New("parse SSH user certificate failed")
			}
			certificate, ok := publicKey.(*ssh.Certificate)
			if !ok {
				return nil, nil, errors.New("configured SSH certificate is not an OpenSSH certificate")
			}
			signer, err = ssh.NewCertSigner(certificate, signer)
			if err != nil {
				return nil, nil, errors.New("SSH certificate does not match its private key")
			}
		}
		return ssh.PublicKeys(signer), nil, nil
	case domain.AuthSSHAgent:
		socket := strings.TrimSpace(os.Getenv("SSH_AUTH_SOCK"))
		if socket == "" {
			return nil, nil, errors.New("SSH agent socket is not configured")
		}
		connection, err := net.DialTimeout("unix", socket, defaultTimeout)
		if err != nil {
			return nil, nil, errors.New("connect to SSH agent failed")
		}
		return ssh.PublicKeysCallback(agent.NewClient(connection).Signers), connection, nil
	default:
		return nil, nil, fmt.Errorf("unsupported SSH authentication type %q", server.AuthType)
	}
}

func (m *Manager) Check(ctx context.Context, server domain.ServerSecret) domain.CheckResult {
	return m.CheckWithHostKeyApproval(ctx, server, false)
}

func (m *Manager) CheckWithHostKeyApproval(
	ctx context.Context,
	server domain.ServerSecret,
	approveUnknown bool,
) domain.CheckResult {
	started := time.Now()
	client, fingerprint, err := m.ConnectWithHostKeyApproval(ctx, server, approveUnknown)
	result := domain.CheckResult{Fingerprint: fingerprint}
	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer client.Close()
	result.OK = true
	result.Latency = time.Since(started)
	result.LatencyMS = result.Latency.Milliseconds()
	status, _ := collectStatus(ctx, client)
	status.LatencyMS = result.LatencyMS
	result.Status = &status
	result.Hostname = status.Hostname
	result.Kernel = status.Kernel
	result.OS = status.OS
	result.Uptime = status.Uptime
	if status.RootDisk != nil {
		result.Disk = fmt.Sprintf("%s %d %d %d %.1f%% %s",
			status.RootDisk.Filesystem, status.RootDisk.TotalBytes, status.RootDisk.UsedBytes,
			status.RootDisk.AvailableBytes, status.RootDisk.UsedPercent, status.RootDisk.Mountpoint)
	}
	return result
}

func (m *Manager) RunCommand(ctx context.Context, server domain.ServerSecret, command string) (CommandResult, error) {
	if strings.TrimSpace(command) == "" {
		return CommandResult{}, errors.New("command is required")
	}
	client, _, err := m.Connect(ctx, server)
	if err != nil {
		return CommandResult{}, err
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return CommandResult{}, fmt.Errorf("start SSH session: %w", err)
	}
	defer session.Close()

	stdout := &cappedBuffer{limit: maxOutputBytes}
	stderr := &cappedBuffer{limit: maxOutputBytes}
	session.Stdout = stdout
	session.Stderr = stderr
	if err := session.Start(command); err != nil {
		return CommandResult{}, fmt.Errorf("start command: %w", err)
	}
	wait := make(chan error, 1)
	go func() { wait <- session.Wait() }()
	var runErr error
	select {
	case runErr = <-wait:
	case <-ctx.Done():
		_ = session.Signal(ssh.SIGKILL)
		_ = session.Close()
		return CommandResult{}, fmt.Errorf("command canceled: %w", ctx.Err())
	}

	result := CommandResult{
		ExitCode:  exitCode(runErr),
		Stdout:    stdout.String(),
		Stderr:    stderr.String(),
		Truncated: stdout.truncated || stderr.truncated,
	}
	if runErr != nil {
		var exitErr *ssh.ExitError
		if !errors.As(runErr, &exitErr) {
			return result, fmt.Errorf("run command: %w", runErr)
		}
	}
	return result, nil
}

func (m *Manager) RunStructured(
	ctx context.Context,
	server domain.ServerSecret,
	executable string,
	arguments []string,
	workingDirectory string,
) (CommandResult, error) {
	executable = strings.TrimSpace(executable)
	if executable == "" || strings.ContainsAny(executable, "\x00\r\n") {
		return CommandResult{}, errors.New("a valid executable is required")
	}
	command := shellQuote(executable)
	for _, argument := range arguments {
		if strings.ContainsRune(argument, '\x00') {
			return CommandResult{}, errors.New("arguments cannot contain NUL bytes")
		}
		command += " " + shellQuote(argument)
	}
	if workingDirectory != "" {
		cleaned, err := validatePath(workingDirectory)
		if err != nil {
			return CommandResult{}, fmt.Errorf("working directory: %w", err)
		}
		command = "cd -- " + shellQuote(cleaned) + " && exec " + command
	} else {
		command = "exec " + command
	}
	return m.RunCommand(ctx, server, command)
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

func (m *Manager) ReadFile(ctx context.Context, server domain.ServerSecret, remotePath string) (FileResult, error) {
	remotePath, err := validatePath(remotePath)
	if err != nil {
		return FileResult{}, err
	}
	client, _, err := m.Connect(ctx, server)
	if err != nil {
		return FileResult{}, err
	}
	defer client.Close()
	fs, err := sftp.NewClient(client)
	if err != nil {
		return FileResult{}, fmt.Errorf("start SFTP: %w", err)
	}
	defer fs.Close()
	info, err := fs.Stat(remotePath)
	if err != nil {
		return FileResult{}, fmt.Errorf("stat %s: %w", remotePath, err)
	}
	if info.IsDir() {
		return FileResult{}, errors.New("path is a directory")
	}
	if info.Size() > maxFileBytes {
		return FileResult{}, fmt.Errorf("file is %d bytes; maximum readable size is %d bytes", info.Size(), maxFileBytes)
	}
	file, err := fs.Open(remotePath)
	if err != nil {
		return FileResult{}, fmt.Errorf("open %s: %w", remotePath, err)
	}
	defer file.Close()
	content, err := io.ReadAll(io.LimitReader(file, maxFileBytes+1))
	if err != nil {
		return FileResult{}, fmt.Errorf("read %s: %w", remotePath, err)
	}
	if len(content) > maxFileBytes {
		return FileResult{}, fmt.Errorf("file exceeds maximum readable size of %d bytes", maxFileBytes)
	}
	sum := sha256.Sum256(content)
	return FileResult{
		Path:    remotePath,
		Content: string(content),
		Size:    int64(len(content)),
		Mode:    info.Mode().String(),
		SHA256:  hex.EncodeToString(sum[:]),
	}, nil
}

func (m *Manager) ListDirectory(ctx context.Context, server domain.ServerSecret, remotePath string) ([]DirectoryEntry, error) {
	remotePath, err := validatePath(remotePath)
	if err != nil {
		return nil, err
	}
	client, _, err := m.Connect(ctx, server)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	fs, err := sftp.NewClient(client)
	if err != nil {
		return nil, fmt.Errorf("start SFTP: %w", err)
	}
	defer fs.Close()
	items, err := fs.ReadDir(remotePath)
	if err != nil {
		return nil, fmt.Errorf("list %s: %w", remotePath, err)
	}
	if len(items) > 500 {
		items = items[:500]
	}
	entries := make([]DirectoryEntry, 0, len(items))
	for _, item := range items {
		itemType := "file"
		if item.IsDir() {
			itemType = "directory"
		} else if item.Mode()&os.ModeSymlink != 0 {
			itemType = "symlink"
		}
		entries = append(entries, DirectoryEntry{
			Name: item.Name(), Path: path.Join(remotePath, item.Name()), Type: itemType,
			Size: item.Size(), Mode: item.Mode().String(), ModTime: item.ModTime(),
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Type == entries[j].Type {
			return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
		}
		return entries[i].Type == "directory"
	})
	return entries, nil
}

func (m *Manager) WriteFile(
	ctx context.Context,
	server domain.ServerSecret,
	remotePath string,
	content []byte,
	expectedSHA256 string,
	mode os.FileMode,
) (WriteResult, error) {
	remotePath, err := validatePath(remotePath)
	if err != nil {
		return WriteResult{}, err
	}
	if len(content) > maxFileBytes {
		return WriteResult{}, fmt.Errorf("content exceeds maximum writable size of %d bytes", maxFileBytes)
	}
	client, _, err := m.Connect(ctx, server)
	if err != nil {
		return WriteResult{}, err
	}
	defer client.Close()
	fs, err := sftp.NewClient(client)
	if err != nil {
		return WriteResult{}, fmt.Errorf("start SFTP: %w", err)
	}
	defer fs.Close()

	if expectedSHA256 != "" {
		currentHash, hashErr := hashRemoteFile(fs, remotePath)
		if hashErr != nil {
			return WriteResult{}, fmt.Errorf("verify existing file: %w", hashErr)
		}
		if !strings.EqualFold(currentHash, strings.TrimSpace(expectedSHA256)) {
			return WriteResult{}, fmt.Errorf("file changed: expected SHA-256 %s, current SHA-256 is %s", expectedSHA256, currentHash)
		}
	}

	random := make([]byte, 6)
	if _, err := rand.Read(random); err != nil {
		return WriteResult{}, err
	}
	tempPath := fmt.Sprintf("%s.infraforge-%s.tmp", remotePath, base64.RawURLEncoding.EncodeToString(random))
	file, err := fs.OpenFile(tempPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return WriteResult{}, fmt.Errorf("create temporary file: %w", err)
	}
	cleanup := true
	defer func() {
		file.Close()
		if cleanup {
			_ = fs.Remove(tempPath)
		}
	}()
	if _, err := file.Write(content); err != nil {
		return WriteResult{}, fmt.Errorf("write temporary file: %w", err)
	}
	if err := file.Chmod(mode); err != nil {
		return WriteResult{}, fmt.Errorf("set file permissions: %w", err)
	}
	if err := file.Close(); err != nil {
		return WriteResult{}, fmt.Errorf("close temporary file: %w", err)
	}
	if err := fs.PosixRename(tempPath, remotePath); err != nil {
		return WriteResult{}, fmt.Errorf("replace destination file: %w", err)
	}
	cleanup = false
	sum := sha256.Sum256(content)
	return WriteResult{Path: remotePath, Bytes: len(content), SHA256: hex.EncodeToString(sum[:])}, nil
}

func hashRemoteFile(fs *sftp.Client, remotePath string) (string, error) {
	file, err := fs.Open(remotePath)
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

func DecodeContent(content, encoding string) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "", "utf8", "utf-8", "text":
		return []byte(content), nil
	case "base64":
		decoded, err := base64.StdEncoding.DecodeString(content)
		if err != nil {
			return nil, fmt.Errorf("decode base64 content: %w", err)
		}
		return decoded, nil
	default:
		return nil, errors.New("encoding must be utf8 or base64")
	}
}

func ParseMode(value string) (os.FileMode, error) {
	if strings.TrimSpace(value) == "" {
		return 0o644, nil
	}
	parsed, err := strconv.ParseUint(strings.TrimPrefix(strings.TrimSpace(value), "0o"), 8, 32)
	if err != nil || parsed > 0o7777 {
		return 0, errors.New("mode must be an octal permission such as 0644")
	}
	return os.FileMode(parsed), nil
}

func validatePath(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", errors.New("path is required")
	}
	if !strings.HasPrefix(value, "/") {
		return "", errors.New("path must be absolute")
	}
	return path.Clean(value), nil
}

func runCombined(ctx context.Context, client *ssh.Client, command string, limit int) (string, error) {
	session, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer session.Close()
	buffer := &cappedBuffer{limit: limit}
	session.Stdout = buffer
	session.Stderr = buffer
	if err := session.Start(command); err != nil {
		return "", err
	}
	wait := make(chan error, 1)
	go func() { wait <- session.Wait() }()
	select {
	case err := <-wait:
		return buffer.String(), err
	case <-ctx.Done():
		_ = session.Close()
		return "", ctx.Err()
	}
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var exitErr *ssh.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitStatus()
	}
	return -1
}

type cappedBuffer struct {
	mu        sync.Mutex
	buffer    bytes.Buffer
	limit     int
	truncated bool
}

func (b *cappedBuffer) Write(data []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	originalLength := len(data)
	remaining := b.limit - b.buffer.Len()
	if remaining <= 0 {
		b.truncated = true
		return originalLength, nil
	}
	if len(data) > remaining {
		_, _ = b.buffer.Write(data[:remaining])
		b.truncated = true
		return originalLength, nil
	}
	_, _ = b.buffer.Write(data)
	return originalLength, nil
}

func (b *cappedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.String()
}
