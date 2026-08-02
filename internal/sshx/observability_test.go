package sshx

import (
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/infraforge/infraforge/internal/domain"
)

func TestObservabilityParsers(t *testing.T) {
	memory, swap := parseMemInfo(`
MemTotal:       1000000 kB
MemAvailable:    250000 kB
Cached:           100000 kB
SReclaimable:      25000 kB
SwapTotal:       200000 kB
SwapFree:         50000 kB
`)
	if memory.TotalBytes != 1_024_000_000 || memory.UsedPercent != 75 ||
		memory.CachedBytes != 128_000_000 ||
		swap.UsedBytes != 153_600_000 || swap.UsedPercent != 75 {
		t.Fatalf("unexpected memory parsing: memory=%+v swap=%+v", memory, swap)
	}

	filesystems := parseDF(`Filesystem Type 1-blocks Used Available Capacity Mounted on
/dev/sda2 ext4 1000000 600000 400000 60% /
`)
	if len(filesystems) != 1 || filesystems[0].Mountpoint != "/" ||
		filesystems[0].UsedPercent != 60 {
		t.Fatalf("unexpected filesystem parsing: %+v", filesystems)
	}

	services, err := parseSystemctlServices(`[
{"unit":"nginx.service","load":"loaded","active":"active","sub":"running","description":"nginx"},
{"unit":"dbus.socket","load":"loaded","active":"active","sub":"running","description":"socket"}
]`)
	mergeServiceEnablement(services, parseSystemctlUnitFiles(`[
{"unit_file":"nginx.service","state":"enabled"},
{"unit_file":"unused.service","state":"disabled"}
]`))
	if err != nil || len(services) != 1 || services[0].Name != "nginx.service" ||
		services[0].EnabledState != "enabled" {
		t.Fatalf("unexpected service parsing: services=%+v err=%v", services, err)
	}
}

func TestCPUParsers(t *testing.T) {
	cpu := parseLSCPU(`{"lscpu":[
{"field":"Architecture:","data":"x86_64"},
{"field":"Vendor ID:","data":"GenuineIntel"},
{"field":"Model name:","data":"Test CPU"},
{"field":"CPU(s):","data":"8"},
{"field":"Core(s) per socket:","data":"4"},
{"field":"Socket(s):","data":"1"}]}`)
	if cpu.Model != "Test CPU" || cpu.Vendor != "GenuineIntel" ||
		cpu.Architecture != "x86_64" || cpu.Cores != 4 || cpu.Threads != 8 {
		t.Fatalf("unexpected CPU details: %+v", cpu)
	}
	usage := parseCPUUsage("cpu 100 0 100 800 0 0 0 0", "cpu 150 0 150 900 0 0 0 0")
	if usage != 50 {
		t.Fatalf("CPU usage = %.1f, want 50.0", usage)
	}
	if invalid := parseCPUUsage("invalid", "cpu 1 2 3 4"); invalid != 0 {
		t.Fatalf("invalid CPU sample = %.1f, want 0", invalid)
	}
	temperature := parseCPUTemperature("42500")
	if temperature == nil || *temperature != 42.5 || parseCPUTemperature("not-available") != nil {
		t.Fatalf("unexpected CPU temperature parsing: %v", temperature)
	}
}

func TestProcessSummaryIsBoundedAndExcludesArguments(t *testing.T) {
	processes := parseProcesses(`1 root systemd 0.1 0.5 1000
2 app nginx 42.5 3.0 2000
3 db postgres 12.0 20.0 3000
4 app worker 9.0 4.0 4000
5 app worker2 8.0 5.0 5000
6 app worker3 7.0 6.0 6000`)
	if len(processes) != 6 || processes[1].Name != "nginx" {
		t.Fatalf("unexpected process parsing: %+v", processes)
	}
	if top := topProcesses(processes, true, 5); len(top) != 5 || top[0].Name != "nginx" {
		t.Fatalf("unexpected CPU process summary: %+v", top)
	}
	if top := topProcesses(processes, false, 5); len(top) != 5 || top[0].Name != "postgres" {
		t.Fatalf("unexpected memory process summary: %+v", top)
	}
}

func TestServiceFilteringIncludesFailedAndEnabled(t *testing.T) {
	services := []domain.ServiceStatus{
		{Name: "nginx.service", ActiveState: "active", EnabledState: "enabled", Category: "web"},
		{Name: "postgresql.service", ActiveState: "failed", EnabledState: "disabled", Category: "database"},
	}
	if got := filterServices(services, "", "failed", ""); len(got) != 1 || got[0].Name != "postgresql.service" {
		t.Fatalf("failed filter = %+v", got)
	}
	if got := filterServices(services, "", "enabled", ""); len(got) != 1 || got[0].Name != "nginx.service" {
		t.Fatalf("enabled filter = %+v", got)
	}
	if got := filterServices(services, "", "all", "database"); len(got) != 1 || got[0].Name != "postgresql.service" {
		t.Fatalf("database category filter = %+v", got)
	}
	for name, category := range map[string]string{
		"nginx.service": "web", "postgresql.service": "database", "docker.service": "docker",
		"systemd-timesyncd.service": "system", "custom-worker.service": "other",
	} {
		if got := serviceCategory(name); got != category {
			t.Fatalf("serviceCategory(%q) = %q, want %q", name, got, category)
		}
	}
}

func TestJournalSeverityFilteringAndDebugDefault(t *testing.T) {
	var lines []string
	for priority := 0; priority <= 7; priority++ {
		lines = append(lines, fmt.Sprintf(`{"__REALTIME_TIMESTAMP":"1700000000000000","_SYSTEMD_UNIT":"worker.service","PRIORITY":"%d","MESSAGE":"priority %d"}`, priority, priority))
	}
	journal := strings.Join(lines, "\n")
	if got := parseJournal(journal, 20, false, "info", false); len(got) != 7 {
		t.Fatalf("info without debug returned %d entries, want 7", len(got))
	}
	if got := parseJournal(journal, 20, false, "info", true); len(got) != 8 {
		t.Fatalf("info with debug returned %d entries, want 8", len(got))
	}
	if got := parseJournal(journal, 20, false, "warn", true); len(got) != 5 {
		t.Fatalf("warn returned %d entries, want 5", len(got))
	}
	if got := parseJournal(journal, 20, false, "error", false); len(got) != 4 {
		t.Fatalf("error returned %d entries, want 4", len(got))
	}
	if got := parseJournal(journal, 20, false, "critical", false); len(got) != 3 {
		t.Fatalf("critical returned %d entries, want 3", len(got))
	}
}

func TestJournalBoundsSensitiveSourcesAndSecretRedaction(t *testing.T) {
	var lines []string
	lines = append(lines,
		`{"__REALTIME_TIMESTAMP":"1700000000000000","_SYSTEMD_UNIT":"sshd.service","PRIORITY":"6","MESSAGE":"authentication accepted"}`,
		`{"__REALTIME_TIMESTAMP":"1700000001000000","_SYSTEMD_UNIT":"nginx.service","PRIORITY":"4","MESSAGE":"token=super-secret-value password: hunter2 Authorization: Bearer abc.def.ghi"}`,
	)
	for index := 0; index < 250; index++ {
		lines = append(lines, fmt.Sprintf(
			`{"__REALTIME_TIMESTAMP":"1700000002000000","_SYSTEMD_UNIT":"nginx.service","PRIORITY":"6","MESSAGE":"safe line %d"}`,
			index,
		))
	}
	entries := parseJournal(strings.Join(lines, "\n"), 200, true, "info", false)
	if len(entries) != 200 {
		t.Fatalf("journal result count = %d, want 200", len(entries))
	}
	joined := fmt.Sprintf("%+v", entries)
	for _, forbidden := range []string{"authentication accepted", "super-secret-value", "hunter2", "abc.def.ghi"} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("journal output leaked %q: %s", forbidden, joined)
		}
	}
	if !strings.Contains(joined, "[REDACTED]") {
		t.Fatalf("journal output did not mark redactions: %s", joined)
	}
}

func TestJournalRedactsEnvironmentAndSSHKeyMaterial(t *testing.T) {
	message := redactJournalMessage("Authorization: Bearer eyJsecret COOKIE=bad APP_TOKEN=hidden ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMadeUpKeyMaterial0123456789 user@host")
	for _, forbidden := range []string{"eyJsecret", "COOKIE=bad", "APP_TOKEN=hidden", "AAAAC3Nza"} {
		if strings.Contains(message, forbidden) {
			t.Fatalf("redaction leaked %q: %s", forbidden, message)
		}
	}
}

func TestStructuredHTTPLogsAreRecursivelySanitizedAndSafeModeDropsThem(t *testing.T) {
	message := `{"event":"request","request":{"headers":{"Authorization":"Bearer secret-token","User-Agent":"Chrome","Cookie":"session=secret"},"remote_ip":"192.168.1.10","host":"api.internal"},"response":{"headers":{"Set-Cookie":"session=next"}},"api_key":"hidden"}`
	sanitized, accessDump := sanitizeJournalMessage(message)
	if !accessDump {
		t.Fatal("structured HTTP request was not classified as an access dump")
	}
	for _, forbidden := range []string{"secret-token", "Chrome", "session=secret", "192.168.1.10", "api.internal", "session=next", "hidden"} {
		if strings.Contains(sanitized, forbidden) {
			t.Fatalf("structured sanitizer leaked %q: %s", forbidden, sanitized)
		}
	}
	if !strings.Contains(sanitized, "[REDACTED]") {
		t.Fatalf("structured sanitizer did not mark removed metadata: %s", sanitized)
	}
	journal := `{"__REALTIME_TIMESTAMP":"1700000000000000","_SYSTEMD_UNIT":"nginx.service","PRIORITY":"6","MESSAGE":` + strconv.Quote(message) + `}`
	if entries := parseJournal(journal, 10, false, "info", false); len(entries) != 0 {
		t.Fatalf("safe mode returned HTTP access dump: %+v", entries)
	}
	if entries := parseJournal(journal, 10, true, "info", false); len(entries) != 1 {
		t.Fatalf("application mode returned %d sanitized entries, want 1", len(entries))
	}
}

func TestPlainHTTPMetadataAndLargeMessagesAreSanitizedAndTruncated(t *testing.T) {
	message := "GET /private HTTP/1.1 Authorization: Bearer token123 Cookie=session123 User-Agent: Chrome Remote-IP=10.0.0.8 Host=internal"
	sanitized, accessDump := sanitizeJournalMessage(message)
	if !accessDump {
		t.Fatal("plain HTTP access message was not detected")
	}
	for _, forbidden := range []string{"token123", "session123", "Chrome", "10.0.0.8", "internal"} {
		if strings.Contains(sanitized, forbidden) {
			t.Fatalf("plain sanitizer leaked %q: %s", forbidden, sanitized)
		}
	}
	large := strings.Repeat("x", 5000)
	journal := `{"__REALTIME_TIMESTAMP":"1700000000000000","_SYSTEMD_UNIT":"worker.service","PRIORITY":"6","MESSAGE":` + strconv.Quote(large) + `}`
	entries := parseJournal(journal, 10, false, "info", false)
	if len(entries) != 1 || len(entries[0].Message) > 4100 {
		t.Fatalf("large message was not bounded: count=%d length=%d", len(entries), len(entries[0].Message))
	}
}

func TestServiceAndJournalInputBoundaries(t *testing.T) {
	for _, value := range []string{"nginx", "nginx.service", "my-app@blue.service"} {
		if !serviceNamePattern.MatchString(value) {
			t.Fatalf("safe service name rejected: %q", value)
		}
	}
	for _, value := range []string{"nginx;id", "../ssh", "nginx service"} {
		if serviceNamePattern.MatchString(value) {
			t.Fatalf("unsafe service name accepted: %q", value)
		}
	}
	if !sensitiveJournalUnit.MatchString("sshd.service") ||
		!sensitiveJournalUnit.MatchString("sudo.service") {
		t.Fatal("authentication log source denylist is incomplete")
	}
}
