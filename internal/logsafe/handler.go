package logsafe

import (
	"context"
	"log/slog"
	"regexp"
	"strings"
)

var bearerPattern = regexp.MustCompile(`(?i)\bBearer\s+[^\s,;]+`)
var secretAssignmentPattern = regexp.MustCompile(`(?i)(password|passwd|passphrase|private[_-]?key|credential|authorization|cookie|master[_-]?key|access[_-]?token|refresh[_-]?token|api[_-]?key|token|secret)(["']?\s*[:=]\s*["']?)[^"'\s,;}{]+`)

type Handler struct {
	next slog.Handler
}

func NewHandler(next slog.Handler) *Handler {
	return &Handler{next: next}
}

func (h *Handler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *Handler) Handle(ctx context.Context, record slog.Record) error {
	sanitized := slog.NewRecord(record.Time, record.Level, redactText(record.Message), record.PC)
	record.Attrs(func(attribute slog.Attr) bool {
		sanitized.AddAttrs(redactAttr(attribute))
		return true
	})
	return h.next.Handle(ctx, sanitized)
}

func (h *Handler) WithAttrs(attributes []slog.Attr) slog.Handler {
	sanitized := make([]slog.Attr, 0, len(attributes))
	for _, attribute := range attributes {
		sanitized = append(sanitized, redactAttr(attribute))
	}
	return &Handler{next: h.next.WithAttrs(sanitized)}
}

func (h *Handler) WithGroup(name string) slog.Handler {
	return &Handler{next: h.next.WithGroup(name)}
}

func redactAttr(attribute slog.Attr) slog.Attr {
	attribute.Value = attribute.Value.Resolve()
	if sensitiveKey(attribute.Key) {
		attribute.Value = slog.StringValue("[REDACTED]")
		return attribute
	}
	if attribute.Value.Kind() == slog.KindGroup {
		group := attribute.Value.Group()
		sanitized := make([]slog.Attr, 0, len(group))
		for _, child := range group {
			sanitized = append(sanitized, redactAttr(child))
		}
		attribute.Value = slog.GroupValue(sanitized...)
		return attribute
	}
	switch attribute.Value.Kind() {
	case slog.KindString:
		attribute.Value = slog.StringValue(redactText(attribute.Value.String()))
	case slog.KindAny:
		if err, ok := attribute.Value.Any().(error); ok {
			attribute.Value = slog.StringValue(redactText(err.Error()))
		}
	}
	return attribute
}

func sensitiveKey(key string) bool {
	key = strings.ToLower(strings.ReplaceAll(key, "-", "_"))
	for _, fragment := range []string{
		"password", "passwd", "passphrase", "private_key", "privatekey",
		"credential", "authorization", "cookie", "master_key", "token", "secret",
	} {
		if strings.Contains(key, fragment) {
			return true
		}
	}
	return false
}

func redactText(value string) string {
	if strings.Contains(strings.ToUpper(value), "PRIVATE KEY-----") {
		return "[REDACTED]"
	}
	value = bearerPattern.ReplaceAllString(value, "Bearer [REDACTED]")
	return secretAssignmentPattern.ReplaceAllString(value, `$1$2[REDACTED]`)
}

// RedactText applies the same bounded secret filtering used by structured logs
// to operator-safe persisted summaries. It must not be used as authorization.
func RedactText(value string) string { return redactText(value) }
