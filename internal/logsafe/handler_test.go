package logsafe

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

func TestHandlerRedactsSecrets(t *testing.T) {
	var output bytes.Buffer
	logger := slog.New(NewHandler(slog.NewJSONHandler(&output, nil)))
	logger.Error(
		"request used Bearer top-secret-token",
		"password", "password-value",
		"nested", slog.GroupValue(
			slog.String("privateKey", "private-key-value"),
			slog.String("safe", "visible"),
		),
		"error", errors.New("authorization failed for Bearer another-secret"),
	)
	rendered := output.String()
	for _, secret := range []string{
		"top-secret-token", "password-value", "private-key-value", "another-secret",
	} {
		if strings.Contains(rendered, secret) {
			t.Fatalf("log exposed %q: %s", secret, rendered)
		}
	}
	if !strings.Contains(rendered, "visible") || !strings.Contains(rendered, "[REDACTED]") {
		t.Fatalf("log redaction removed safe data or omitted marker: %s", rendered)
	}
}

func TestHandlerRedactsPEMText(t *testing.T) {
	var output bytes.Buffer
	logger := slog.New(NewHandler(slog.NewTextHandler(&output, nil)))
	logger.Info("parse failed", "error", errors.New("-----BEGIN OPENSSH PRIVATE KEY-----\nsecret\n-----END OPENSSH PRIVATE KEY-----"))
	if strings.Contains(output.String(), "secret") || !strings.Contains(output.String(), "[REDACTED]") {
		t.Fatalf("private key was exposed: %s", output.String())
	}
}

func TestHandlerRedactsSecretAssignmentsInFreeText(t *testing.T) {
	var output bytes.Buffer
	logger := slog.New(NewHandler(slog.NewTextHandler(&output, nil)))
	logger.Error(`upstream rejected password=hunter2 access_token:"abc123"`)
	rendered := output.String()
	if strings.Contains(rendered, "hunter2") || strings.Contains(rendered, "abc123") {
		t.Fatalf("secret assignment was exposed: %s", rendered)
	}
}

func TestRedactTextCoversGenericTokenAndAPIKeyAssignments(t *testing.T) {
	for _, value := range []string{"token=hidden-value", "api_key: hidden-value"} {
		if output := RedactText(value); strings.Contains(output, "hidden-value") {
			t.Fatalf("secret assignment was not redacted: %q", output)
		}
	}
}
