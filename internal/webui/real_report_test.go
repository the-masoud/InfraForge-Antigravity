package webui

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/sshx"
	"github.com/infraforge/infraforge/internal/store"
	"github.com/infraforge/infraforge/internal/vault"
)

func TestRealServerExportReport(t *testing.T) {
	dataDir := strings.TrimSpace(os.Getenv("INFRAFORGE_REAL_REPORT_DATA_DIR"))
	if dataDir == "" {
		t.Skip("set INFRAFORGE_REAL_REPORT_DATA_DIR to run the real-server export validation")
	}
	credentialVault, err := vault.OpenWithOptions(dataDir, false)
	if err != nil {
		t.Fatal(err)
	}
	repository, err := store.Open(context.Background(), dataDir, credentialVault)
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	servers, err := repository.ListServers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var serverID int64
	for _, candidate := range servers {
		if candidate.Enabled {
			serverID = candidate.ID
			break
		}
	}
	if serverID == 0 {
		t.Fatal("no enabled real server is configured")
	}
	secret, err := repository.GetServerSecret(context.Background(), serverID)
	if err != nil {
		t.Fatal(err)
	}
	svc := &Server{store: repository, ssh: sshx.New(repository)}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	report, err := svc.collectServerReport(ctx, secret)
	if err != nil {
		t.Fatalf("collect real server report: %v", err)
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(encoded, &document); err != nil {
		t.Fatal(err)
	}
	for _, section := range []string{"overview", "hardware", "storage", "network", "services", "recentLogs", "security"} {
		if _, exists := document[section]; !exists {
			t.Errorf("export is missing %q section", section)
		}
	}
	serialized := string(encoded)
	for name, sensitive := range map[string]string{
		"SSH credential":     secret.Credential,
		"SSH key passphrase": secret.KeyPassphrase,
	} {
		if len(sensitive) >= 3 && strings.Contains(serialized, sensitive) {
			t.Errorf("export contains the stored %s", name)
		}
	}
	for _, marker := range []string{"-----BEGIN PRIVATE KEY-----", "-----BEGIN OPENSSH PRIVATE KEY-----"} {
		if strings.Contains(serialized, marker) {
			t.Errorf("export contains private-key material")
		}
	}
	if !report.Security.RedactionApplied || !report.Security.SafeMode ||
		!report.Security.AuthenticationLogsBlocked || !report.Security.HTTPAccessDumpsExcluded {
		t.Errorf("export does not declare enforced redaction controls: %+v", report.Security)
	}
	if report.RecentLogs.Count != len(report.RecentLogs.Entries) || report.RecentLogs.Scope != "system" {
		t.Errorf("logs metadata is inconsistent: %+v", report.RecentLogs)
	}
}
