package store

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/vault"
)

func jobTestStore(t *testing.T) (*Store, string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("INFRAFORGE_MASTER_KEY", strings.Repeat("j", 32))
	credentialVault, err := vault.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	repository, err := Open(context.Background(), dir, credentialVault)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repository.Close() })
	return repository, dir
}

func TestDurableJobRunEncryptsOutput(t *testing.T) {
	ctx := context.Background()
	repository, _ := jobTestStore(t)
	server, err := repository.CreateServer(ctx, domain.ServerInput{
		Name: "job-target", Host: "127.0.0.1", Username: "tester",
		AuthType: domain.AuthPassword, Password: "credential",
	})
	if err != nil {
		t.Fatal(err)
	}
	actor := domain.Actor{Type: "token", ID: 42}
	job, run, err := repository.SubmitJob(ctx, actor, "inspect", "command", server.ID,
		domain.JobSpec{Executable: "/usr/bin/uptime", TimeoutSeconds: 10, Risk: "read"}, "manual")
	if err != nil || job.ID == 0 || run.Status != "queued" {
		t.Fatalf("submit: job=%+v run=%+v err=%v", job, run, err)
	}
	claimed, err := repository.ClaimJobRun(ctx, "test-worker", time.Minute)
	if err != nil || claimed.Run.ID != run.ID {
		t.Fatalf("claim: %+v err=%v", claimed, err)
	}
	const stdout = "sensitive retained output"
	if err := repository.FinishJobRun(ctx, run.ID, "succeeded", 0, stdout, "", false, "", ""); err != nil {
		t.Fatal(err)
	}
	var ciphertext string
	if err := repository.db.QueryRowContext(ctx, `SELECT stdout_ciphertext FROM job_runs WHERE id=?`, run.ID).
		Scan(&ciphertext); err != nil {
		t.Fatal(err)
	}
	if ciphertext == stdout || strings.Contains(ciphertext, stdout) {
		t.Fatal("job output was stored in plaintext")
	}
	actual, _, err := repository.JobRunOutput(ctx, run.ID)
	if err != nil || actual != stdout {
		t.Fatalf("decrypted output=%q err=%v", actual, err)
	}
}

func TestManualBackupCreateVerifyAndTamperDetection(t *testing.T) {
	ctx := context.Background()
	repository, dir := jobTestStore(t)
	if _, err := repository.CreateServer(ctx, domain.ServerInput{
		Name: "backup-target", Host: "127.0.0.1", Username: "tester",
		AuthType: domain.AuthPassword, Password: "credential",
	}); err != nil {
		t.Fatal(err)
	}
	manifest, path, err := CreateBackup(ctx, dir, time.Second, "test")
	if err != nil {
		t.Fatal(err)
	}
	if manifest.IntegrityResult != "ok" || manifest.SHA256 == "" {
		t.Fatalf("invalid manifest: %+v", manifest)
	}
	if _, err := VerifyBackup(ctx, path, time.Second); err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString("tamper"); err != nil {
		t.Fatal(err)
	}
	file.Close()
	if _, err := VerifyBackup(ctx, path, time.Second); err == nil {
		t.Fatal("tampered backup passed verification")
	}
}
