// Package discovery defines source-independent contracts for future
// infrastructure discovery providers. It contains no provider implementation.
package discovery

import (
	"context"

	"github.com/infraforge/infraforge/internal/domain"
)

// Provider describes one replaceable, read-only source of infrastructure
// observations. Implementations collect bounded source data but never normalize
// it into stored facts and never persist it.
type Provider interface {
	Source() domain.DiscoverySource
	Capabilities() []domain.DiscoveryCapability
	Discover(context.Context, domain.DiscoveryRequest) (domain.RawDiscoveryResult, error)
}

// Normalizer validates source observations and converts them into normalized
// fact candidates. It performs no collection, persistence, or AI interpretation.
type Normalizer interface {
	Normalize(context.Context, domain.DiscoveryRequest, domain.RawDiscoveryResult) (domain.DiscoveryResult, error)
}
