//go:build !windows

package resolve

import (
	"context"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/dns/transport/local"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
)

// Only Windows automatic-local generation needs the stricter adapter selection.
func newPhysicalLocalTransport(ctx context.Context, logger log.ContextLogger, tag string, options option.LocalDNSServerOptions) (adapter.DNSTransport, error) {
	return local.NewTransport(ctx, logger, tag, options)
}
