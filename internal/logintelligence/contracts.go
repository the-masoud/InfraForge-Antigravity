// Package logintelligence defines future read-only log understanding contracts.
// It contains no log collector, command execution, persistence, or runtime code.
package logintelligence

import (
	"context"

	"github.com/infraforge/infraforge/internal/domain"
)

type Analyzer interface {
	Analyze(context.Context, domain.LogAnalysisRequest) (domain.LogAnalysisResult, error)
}
