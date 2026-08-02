package webui

import (
	"io/fs"
	"strings"
	"testing"
)

func TestEmbeddedUIProtectsHiddenAndSensitiveForms(t *testing.T) {
	stylesheet, err := fs.ReadFile(assets, "web/styles.css")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(stylesheet), "[hidden] { display: none !important; }") {
		t.Fatal("the UI must not allow component display rules to override the hidden attribute")
	}

	script, err := fs.ReadFile(assets, "web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		"clearLoginSecrets();",
		`dialog.addEventListener("close", clearServerSecrets);`,
		"openServerDetails(server, result.check);",
		"status.hostname",
		"status.kernel",
		"status.uptime",
		"status.rootDisk",
		"status.cpu?.vendor",
		"status.cpu?.architecture",
		"status.cpu?.usedPercent",
		"memory.cachedBytes",
		"usageBar(item.usedPercent)",
		"load-chart",
		"item.enabledState",
		"status.cpu?.temperatureC",
		"status.topCPUProcesses",
		"status.topMemoryProcesses",
		"failed-services-warning",
		"networkInterfaces",
		"/services?name=",
		"/logs?service=",
		"scope=${encodeURIComponent(selectedLogScope)}",
		"System/service logs only",
		"Application logs (sanitized)",
		"INFO and above",
		"WARN and above",
		"ERROR and above",
		"CRITICAL only",
		"Show debug logs",
		"includeDebug=${includeDebug}",
		"All categories",
		"data-services-failed-only",
		"item.category",
		"Safe mode excludes HTTP access-event dumps by default.",
		"/report",
		"data-show-failed-services",
		"Server report exported.",
	} {
		if !strings.Contains(string(script), required) {
			t.Fatalf("embedded UI is missing sensitive-data cleanup %q", required)
		}
	}
	for _, state := range []string{
		"loading-state", "No filesystem data returned.", "No network interfaces returned.",
		"No services match this filter.", "No safe journal entries matched this request.",
		"Permission denied", "SSH observability error", "SSH request timed out",
		"No safe process summary is available.", "No failed services detected.",
	} {
		if !strings.Contains(string(script), state) {
			t.Fatalf("embedded UI is missing rendering state %q", state)
		}
	}
	page, err := fs.ReadFile(assets, "web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(page), `type="button" data-dialog-close`) != 2 {
		t.Fatal("both dialog close controls must bypass form validation")
	}
	if !strings.Contains(string(page), "data-export-report") {
		t.Fatal("server details UI is missing the JSON export control")
	}
	for _, tab := range []string{
		"overview", "hardware", "storage", "network", "services", "logs", "history",
	} {
		if !strings.Contains(string(page), `data-details-tab="`+tab+`"`) {
			t.Fatalf("server details UI is missing %q tab", tab)
		}
	}
}
