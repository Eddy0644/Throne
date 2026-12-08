package tcpping

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"time"
)

func resolveTarget(ctx context.Context, address string, resolver Resolver) ([]netip.Addr, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Accept the bracketed IPv6 spelling used by some imported server entries.
	if strings.HasPrefix(address, "[") && strings.HasSuffix(address, "]") {
		address = address[1 : len(address)-1]
	}
	if ip, err := netip.ParseAddr(address); err == nil {
		if err := validateTarget(ip); err != nil {
			return nil, err
		}
		return []netip.Addr{ip.Unmap()}, nil
	}
	if resolver == nil {
		return nil, unavailable("DNS", errors.New("no configured resolver"))
	}
	// Leave at least half the remaining request budget for the actual handshake.
	// A resolver may return a usable A answer after an unsupported AAAA query
	// consumes this smaller budget; only cancellation of the request invalidates it.
	deadline, _ := ctx.Deadline()
	dnsCtx, cancel := context.WithTimeout(ctx, time.Until(deadline)/2)
	defer cancel()
	addresses, err := resolver(dnsCtx, address)
	if errors.Is(ctx.Err(), context.Canceled) {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, unavailable("DNS", err)
	}
	if len(addresses) == 0 {
		return nil, unavailable("DNS", errors.New("no usable addresses"))
	}
	// Check the whole answer before any connection: a real address alongside a
	// Fake-IP must not allow a later fallback to a locally intercepted handshake.
	for _, ip := range addresses {
		if err := validateTarget(ip); err != nil {
			return nil, err
		}
	}
	return addresses, nil
}
