package reasoning

import "errors"

var (
	ErrProviderNetwork     = errors.New("reasoning provider network failure")
	ErrProviderRateLimited = errors.New("reasoning provider rate limited")
	ErrProviderMalformed   = errors.New("reasoning provider malformed response")
	ErrProviderOversized   = errors.New("reasoning provider response oversized")
)
