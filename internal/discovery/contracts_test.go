package discovery

import (
	"context"

	"github.com/infraforge/infraforge/internal/domain"
)

type contractProvider struct{}

func (contractProvider) Source() domain.DiscoverySource {
	return domain.DiscoverySource("contract_test")
}

func (contractProvider) Capabilities() []domain.DiscoveryCapability {
	return []domain.DiscoveryCapability{domain.DiscoveryCapabilitySystemInformation}
}

func (contractProvider) Discover(context.Context, domain.DiscoveryRequest) (domain.RawDiscoveryResult, error) {
	return domain.RawDiscoveryResult{}, nil
}

var _ Provider = contractProvider{}

type contractNormalizer struct{}

func (contractNormalizer) Normalize(context.Context, domain.DiscoveryRequest, domain.RawDiscoveryResult) (domain.DiscoveryResult, error) {
	return domain.DiscoveryResult{}, nil
}

var _ Normalizer = contractNormalizer{}
