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
		"/metrics?range=",
		"new AbortController()",
		`error.name === "AbortError"`,
		"details.historyRequest.abort()",
		"metrics-range",
		"metricChart(",
		"No monitoring history is available for this time range.",
		"history-table-toggle",
		"history-table-fallback",
		"getSeriesDataState(",
		"No monitoring data is available for this time range.",
		"Only one sample is available. At least two samples are required to display a trend.",
		"Network RX throughput",
		"Network TX throughput",
		"/discover",
		"/intelligence",
		"/inventory/",
		"Discovery has not run for this server.",
		"No authoritative",
		"No active infrastructure findings.",
		"/reasoning?limit=20",
		"Analyze bounded evidence",
		"advisory inference, not authoritative fact",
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
		"discovery", "service-inventory", "packages", "findings", "reasoning",
		"log-intelligence", "relationships", "discovery-schedule",
	} {
		if !strings.Contains(string(page), `data-details-tab="`+tab+`"`) {
			t.Fatalf("server details UI is missing %q tab", tab)
		}
	}
	if !strings.Contains(string(page), "data-discover-now") {
		t.Fatal("server details UI is missing Discover Now")
	}
}

func TestAdministrationAssetsIncludePhase4Workflows(t *testing.T) {
	page, err := fs.ReadFile(assets, "web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	script, err := fs.ReadFile(assets, "web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{`data-admin-tab="users"`, `data-admin-tab="oauth"`, `data-admin-tab="jobs"`} {
		if !strings.Contains(string(page), marker) {
			t.Fatalf("embedded administration page missing %s", marker)
		}
	}
	for _, marker := range []string{"/api/credential-profiles", "data-admin-more", "/runs?limit=100", "data-revoke-oauth"} {
		if !strings.Contains(string(script), marker) {
			t.Fatalf("embedded administration script missing %s", marker)
		}
	}
}

func TestServerDetailsLayoutKeepsTabsOutsideScrollableContent(t *testing.T) {
	stylesheet, err := fs.ReadFile(assets, "web/styles.css")
	if err != nil {
		t.Fatal(err)
	}
	css := string(stylesheet)
	for _, rule := range []string{
		".observability-modal {",
		"display: flex; flex-direction: column; width: 100%; height: 100%;",
		".observability-header, .observability-footer { flex: none; }",
		".observability-tabs {",
		"height: auto; min-height: 50px;",
		".observability-content {",
		"flex: 1 1 auto; min-width: 0; min-height: 0;",
		"overflow-x: auto; overflow-y: auto;",
	} {
		if !strings.Contains(css, rule) {
			t.Fatalf("server details layout is missing %q", rule)
		}
	}

	page, err := fs.ReadFile(assets, "web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)
	detailsStart := strings.Index(html, `id="server-details-dialog"`)
	if detailsStart < 0 {
		t.Fatal("server details dialog is missing")
	}
	html = html[detailsStart:]
	modal := strings.Index(html, `<div class="observability-modal">`)
	header := strings.Index(html, `<header class="dialog-header observability-header">`)
	tabs := strings.Index(html, `<nav class="observability-tabs"`)
	content := strings.Index(html, `<div class="observability-content"`)
	footer := strings.Index(html, `<footer class="dialog-footer observability-footer">`)
	if modal < 0 || header < modal || tabs < header || content < tabs || footer < content {
		t.Fatal("server details header, tabs, content, and footer must remain separate ordered layout regions")
	}
}
