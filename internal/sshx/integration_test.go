package sshx

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

type integrationHostKeys struct {
	mu          sync.Mutex
	fingerprint string
}

func (h *integrationHostKeys) PinHostKey(_ context.Context, _ int64, fingerprint string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.fingerprint != "" && h.fingerprint != fingerprint {
		return errors.New("test SSH host key changed")
	}
	h.fingerprint = fingerprint
	return nil
}

func (h *integrationHostKeys) get() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.fingerprint
}

func TestLinuxSSHIntegration(t *testing.T) {
	host := strings.TrimSpace(os.Getenv("INFRAFORGE_TEST_SSH_HOST"))
	if host == "" {
		t.Skip("set INFRAFORGE_TEST_SSH_HOST to run the Linux SSH integration test")
	}
	port, err := strconv.Atoi(os.Getenv("INFRAFORGE_TEST_SSH_PORT"))
	if err != nil || port < 1 || port > 65535 {
		t.Fatal("INFRAFORGE_TEST_SSH_PORT must be a valid port")
	}
	username := strings.TrimSpace(os.Getenv("INFRAFORGE_TEST_SSH_USER"))
	if username == "" {
		t.Fatal("INFRAFORGE_TEST_SSH_USER is required")
	}
	privateKeyPath := strings.TrimSpace(os.Getenv("INFRAFORGE_TEST_SSH_PRIVATE_KEY_FILE"))
	privateKey, err := os.ReadFile(privateKeyPath)
	if err != nil {
		t.Fatalf("read integration private key: %v", err)
	}
	server := domain.ServerSecret{
		Server: domain.Server{
			ID: 1, Name: "linux-integration", Host: host, Port: port,
			Username: username, AuthType: domain.AuthPrivateKey, Enabled: true,
		},
		Credential:    string(privateKey),
		KeyPassphrase: os.Getenv("INFRAFORGE_TEST_SSH_KEY_PASSPHRASE"),
	}
	hostKeys := &integrationHostKeys{}
	manager := New(hostKeys)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	unapproved := manager.Check(ctx, server)
	if unapproved.OK || !strings.Contains(unapproved.Error, "host key is unapproved") {
		t.Fatalf("unknown host key did not require explicit approval: %+v", unapproved)
	}
	check := manager.CheckWithHostKeyApproval(ctx, server, true)
	if !check.OK {
		t.Fatalf("Linux health check failed: %s", check.Error)
	}
	if check.Hostname == "" || check.OS == "" || check.Kernel == "" {
		t.Fatalf("health check omitted Linux details: %+v", check)
	}
	server.HostFingerprint = hostKeys.get()
	if server.HostFingerprint == "" {
		t.Fatal("first connection did not pin the SSH host key")
	}

	command, err := manager.RunCommand(ctx, server, `printf 'infraforge-ssh-ok'`)
	if err != nil {
		t.Fatal(err)
	}
	if command.ExitCode != 0 || command.Stdout != "infraforge-ssh-ok" {
		t.Fatalf("unexpected command result: %+v", command)
	}
	structured, err := manager.RunStructured(ctx, server, "/usr/bin/printf",
		[]string{"%s", "argument with spaces;$(false)"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if structured.Stdout != "argument with spaces;$(false)" {
		t.Fatalf("structured arguments were not preserved safely: %+v", structured)
	}
	cancelCtx, cancelRun := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancelRun()
	if _, err := manager.RunStructured(cancelCtx, server, "/usr/bin/sleep", []string{"30"}, ""); err == nil ||
		!strings.Contains(err.Error(), "canceled") {
		t.Fatalf("remote cancellation was not enforced: %v", err)
	}

	remotePath := "/tmp/infraforge-connection-test-" + strconv.FormatInt(time.Now().UnixNano(), 10) + ".txt"
	defer func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanupCancel()
		_, _ = manager.RunCommand(cleanupCtx, server, `rm -f -- '`+remotePath+`'`)
	}()
	firstContent := []byte("first secure payload\n")
	written, err := manager.WriteFile(ctx, server, remotePath, firstContent, "", 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if written.Bytes != len(firstContent) {
		t.Fatalf("write length mismatch: %+v", written)
	}
	read, err := manager.ReadFile(ctx, server, remotePath)
	if err != nil {
		t.Fatal(err)
	}
	if read.Content != string(firstContent) || read.SHA256 != written.SHA256 {
		t.Fatalf("read/write verification failed: read=%+v write=%+v", read, written)
	}
	entries, err := manager.ListDirectory(ctx, server, "/tmp")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, entry := range entries {
		if entry.Path == remotePath {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("written file was not returned by the SFTP directory listing")
	}

	secondContent := []byte("updated secure payload\n")
	updated, err := manager.WriteFile(ctx, server, remotePath, secondContent, written.SHA256, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if updated.SHA256 == written.SHA256 {
		t.Fatal("updated file hash did not change")
	}
	if _, err := manager.WriteFile(ctx, server, remotePath, firstContent, written.SHA256, 0o600); err == nil ||
		!strings.Contains(err.Error(), "file changed") {
		t.Fatalf("stale concurrency guard was not rejected: %v", err)
	}
}
