package openaicompat

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/knowledge"
	"github.com/infraforge/infraforge/internal/reasoning"
)

func TestProviderConfigurationFailsClosed(t *testing.T) {
	base := Config{Endpoint: "https://api.example.com/v1/chat/completions", Model: "model", APIKey: "secret-value", Timeout: time.Second, MaxOutputBytes: 4096, MaxConcurrency: 1, MaxTokens: 256}
	for _, mutate := range []func(*Config){func(c *Config) { c.Endpoint = "http://api.example.com" }, func(c *Config) { c.Endpoint = "https://127.0.0.1/v1" }, func(c *Config) { c.APIKey = "" }, func(c *Config) { c.MaxOutputBytes = 100000 }} {
		candidate := base
		mutate(&candidate)
		if _, err := New(candidate); err == nil || strings.Contains(err.Error(), base.APIKey) {
			t.Fatalf("unsafe config accepted or leaked secret: %v", err)
		}
	}
	if _, err := New(base); err != nil {
		t.Fatal(err)
	}
}

func TestProviderResponseBoundsAndStructuredParsing(t *testing.T) {
	request := reasoning.AnalysisRequest{Context: knowledge.InfrastructureContext{Server: knowledge.ServerIdentity{ID: 1, Name: "api"}, SectionResults: []knowledge.ContextSectionResult{{Section: knowledge.ContextSectionIdentity, State: knowledge.ContextSectionAvailable}}, AssembledAt: time.Now().UTC()}, Objective: "diagnose", RequestedAt: time.Now().UTC()}
	validContent := `{"problemStatement":"issue","explanation":"safe explanation","probableCauses":[],"uncertainty":"","evidenceGaps":[],"recommendations":[],"confidence":0.5,"generatedAt":"2026-08-10T10:00:00Z"}`
	for _, test := range []struct {
		name    string
		status  int
		body    string
		wantErr bool
	}{{"valid", 200, fmt.Sprintf(`{"choices":[{"message":{"content":%q}}]}`, validContent), false}, {"malformed", 200, `{"choices":[]}`, true}, {"rate", 429, `{}`, true}, {"oversized", 200, strings.Repeat("x", 5000), true}} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(test.status)
				_, _ = w.Write([]byte(test.body))
			}))
			defer server.Close()
			client, err := New(Config{Endpoint: "https://api.example.com/v1/chat/completions", Model: "model", APIKey: "never-returned", Timeout: time.Second, MaxOutputBytes: 4096, MaxConcurrency: 1, MaxTokens: 256})
			if err != nil {
				t.Fatal(err)
			}
			client.endpoint = server.URL
			client.http = server.Client()
			_, err = client.Analyze(context.Background(), request)
			if (err != nil) != test.wantErr {
				t.Fatalf("err=%v", err)
			}
			if err != nil && strings.Contains(err.Error(), "never-returned") {
				t.Fatal("provider error exposed secret")
			}
		})
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	client, _ := New(Config{Endpoint: "https://api.example.com/v1/chat/completions", Model: "model", APIKey: "secret", Timeout: time.Second, MaxOutputBytes: 4096, MaxConcurrency: 1, MaxTokens: 256})
	if _, err := client.Analyze(cancelled, request); err == nil {
		t.Fatal("cancelled provider request succeeded")
	}
}
