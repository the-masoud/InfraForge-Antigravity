// Package discovery defines source-independent contracts for future
// infrastructure discovery providers. It contains no provider implementation.
package discovery

import (
	"context"

	"github.com/infraforge/infraforge/internal/domain"
)

// Provider describes one replaceable, read-only source of infrastructure
// knowledge. Implementations collect and normalize facts but never persist them.
type Provider interface {
	Source() domain.DiscoverySource
	Capabilities() []domain.DiscoveryCapability
	Discover(context.Context, domain.DiscoveryRequest) (domain.DiscoveryResult, error)
}
