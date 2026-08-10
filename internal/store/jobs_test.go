package store

import (
	"context"
	"errors"
	"os"
	"strconv"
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

func TestGroupJobPlanUsesImmutableTargetsAndCanaryBatches(t *testing.T) {
	ctx := context.Background()
	repository, _ := jobTestStore(t)
	defer repository.Close()
	enabled := true
	first, err := repository.CreateServer(ctx, domain.ServerInput{Name: "plan-one", Host: "10.0.0.1", Port: 22, Username: "infra", AuthType: domain.AuthPassword, Password: "credential", Enabled: &enabled})
	if err != nil {
		t.Fatal(err)
	}
	second, err := repository.CreateServer(ctx, domain.ServerInput{Name: "plan-two", Host: "10.0.0.2", Port: 22, Username: "infra", AuthType: domain.AuthPassword, Password: "credential", Enabled: &enabled})
	if err != nil {
		t.Fatal(err)
	}
	group, err := repository.CreateServerGroup(ctx, "plan-group", "", []int64{first.ID, second.ID})
	if err != nil {
		t.Fatal(err)
	}
	job, runs, err := repository.SubmitJobPlan(ctx, domain.Actor{Type: "system"}, domain.JobPlan{Name: "group-health", JobType: "health_check", TargetType: "group", TargetID: group.ID, Spec: domain.JobSpec{Risk: "read", TimeoutSeconds: 30}, Controls: domain.JobVersionControls{CanaryCount: 1, BatchSize: 1, StopOnFailure: true}}, "manual")
	if err != nil || len(runs) != 2 || job.TargetType != "group" {
		t.Fatalf("job=%+v runs=%+v err=%v", job, runs, err)
	}
	if _, err := repository.UpdateServerGroup(ctx, group.ID, group.Revision, "plan-group", "", []int64{first.ID}); err != nil {
		t.Fatal(err)
	}
	var snapshots int
	if err := repository.db.QueryRowContext(ctx, `SELECT count(*) FROM job_version_targets WHERE job_id=?`, job.ID).Scan(&snapshots); err != nil || snapshots != 2 {
		t.Fatalf("snapshot count=%d err=%v", snapshots, err)
	}
	claimed, err := repository.ClaimJobRun(ctx, "worker", time.Minute)
	if err != nil || claimed.Run.ServerID != first.ID {
		t.Fatalf("first claim=%+v err=%v", claimed, err)
	}
	if err := repository.FinishJobRun(ctx, claimed.Run.ID, "succeeded", 0, "", "", false, "", ""); err != nil {
		t.Fatal(err)
	}
	claimed, err = repository.ClaimJobRun(ctx, "worker", time.Minute)
	if err != nil || claimed.Run.ServerID != second.ID {
		t.Fatalf("second claim=%+v err=%v", claimed, err)
	}
}

func TestGroupJobStopOnFailureAndUnsafeVersionRejected(t *testing.T) {
	ctx := context.Background()
	repository, _ := jobTestStore(t)
	enabled := true
	first, _ := repository.CreateServer(ctx, domain.ServerInput{Name: "stop-one", Host: "10.1.0.1", Username: "infra", AuthType: domain.AuthPassword, Password: "credential", Enabled: &enabled})
	second, _ := repository.CreateServer(ctx, domain.ServerInput{Name: "stop-two", Host: "10.1.0.2", Username: "infra", AuthType: domain.AuthPassword, Password: "credential", Enabled: &enabled})
	group, err := repository.CreateServerGroup(ctx, "stop-group", "", []int64{first.ID, second.ID})
	if err != nil {
		t.Fatal(err)
	}
	job, runs, err := repository.SubmitJobPlan(ctx, domain.Actor{Type: "system"}, domain.JobPlan{
		Name: "stop-health", JobType: "health_check", TargetType: "group", TargetID: group.ID,
		Spec:     domain.JobSpec{Risk: "read", TimeoutSeconds: 30},
		Controls: domain.JobVersionControls{CanaryCount: 1, BatchSize: 1, StopOnFailure: true},
	}, "manual")
	if err != nil || len(runs) != 2 {
		t.Fatalf("job=%+v runs=%+v err=%v", job, runs, err)
	}
	if _, err := repository.CreateJobVersion(ctx, job.ID, job.Revision, domain.JobSpec{Executable: "/usr/bin/systemctl", Arguments: []string{"restart", "nginx"}, TimeoutSeconds: 30, Risk: "change"}, domain.JobVersionControls{BatchSize: 1}, 0, ""); err == nil {
		t.Fatal("group job accepted a mutating version")
	}
	claimed, err := repository.ClaimJobRun(ctx, "worker", time.Minute)
	if err != nil || claimed.Run.ServerID != first.ID {
		t.Fatalf("claim=%+v err=%v", claimed, err)
	}
	if err := repository.FinishJobRun(ctx, claimed.Run.ID, "failed", 1, "", "failed", false, "remote_failed", "test failure"); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.ClaimJobRun(ctx, "worker", time.Minute); !errors.Is(err, ErrNotFound) {
		t.Fatalf("later batch was claimable after canary failure: %v", err)
	}
	remaining, err := repository.GetJobRun(ctx, runs[1].ID, false)
	if err != nil || remaining.Status != "cancelled" || remaining.ErrorCode != "batch_stopped" {
		t.Fatalf("remaining=%+v err=%v", remaining, err)
	}
}

func TestScheduledMutationBindsAndConsumesApprovedRun(t *testing.T) {
	ctx := context.Background()
	repository, _ := jobTestStore(t)
	requesterUser, _ := repository.CreateUser(ctx, "job-requester", "", "hash", "operator", true)
	approverUser, _ := repository.CreateUser(ctx, "job-approver", "", "hash", "administrator", true)
	actor := domain.Actor{Type: "user", ID: requesterUser.ID, MFAVerified: true}
	enabled := true
	server, err := repository.CreateServer(ctx, domain.ServerInput{Name: "scheduled-target", Host: "10.2.0.1", Username: "infra", AuthType: domain.AuthPassword, Password: "credential", Enabled: &enabled})
	if err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("d", 64)
	approval, err := repository.CreateApproval(ctx, actor, "server_run", strconv.FormatInt(server.ID, 10), digest, []byte(`{"approved":true}`), "change", "scheduled", 2, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	approver := domain.Actor{Type: "user", ID: approverUser.ID, MFAVerified: true, Permissions: map[string]bool{"operations.approve": true}}
	if _, err := repository.DecideApproval(ctx, approval.ID, approver, "approve", "reviewed"); err != nil {
		t.Fatal(err)
	}
	plan := domain.JobPlan{Name: "scheduled-change", JobType: "command", TargetType: "server", TargetID: server.ID, ScheduleKind: "interval", ScheduleValue: "1m", Timezone: "UTC", Spec: domain.JobSpec{Executable: "/usr/bin/systemctl", Arguments: []string{"restart", "api"}, TimeoutSeconds: 30, Risk: "change"}, Controls: domain.JobVersionControls{BatchSize: 1, StopOnFailure: true}, ApprovalID: approval.ID, ApprovalDigest: digest}
	job, _, err := repository.SubmitJobPlan(ctx, actor, plan, "manual")
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.EnqueueDueJob(ctx, job.NextRunAt.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	persisted, err := repository.GetApproval(ctx, approval.ID)
	if err != nil || persisted.UsedRuns != 1 || persisted.Status != "approved" {
		t.Fatalf("approval=%+v err=%v", persisted, err)
	}
	var approvedRuns int
	if err := repository.db.QueryRow(`SELECT approved_runs FROM job_versions WHERE job_id=? AND version=1`, job.ID).Scan(&approvedRuns); err != nil || approvedRuns != 1 {
		t.Fatalf("approvedRuns=%d err=%v", approvedRuns, err)
	}
	plan.Name = "wrong-digest"
	plan.ApprovalDigest = strings.Repeat("e", 64)
	if _, _, err := repository.SubmitJobPlan(ctx, actor, plan, "manual"); err == nil {
		t.Fatal("scheduled mutation accepted an approval bound to another payload")
	}
}
