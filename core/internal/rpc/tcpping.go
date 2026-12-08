package rpc

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"time"

	"ThroneCore/gen"
	"ThroneCore/internal/probe"
	"ThroneCore/internal/resolve"
	"ThroneCore/internal/tcpping"
)

// Keep the captured test generation: StopTest cancels it and immediately rearms another.
func tcpPingContext(ctx, testCtx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(testCtx, cancel)
	if testCtx.Err() != nil {
		cancel()
	}
	return ctx, func() {
		stop()
		cancel()
	}
}

func (s *server) TCPing(ctx context.Context, in *gen.TCPingRequest) (*gen.TCPingResponse, error) {
	ctx, cancel := tcpPingContext(ctx, probe.TestContext())
	defer cancel()
	latency, err := tcpping.Ping(ctx, in.GetAddress(), int(in.GetPort()),
		time.Duration(in.GetTimeoutMs())*time.Millisecond, autoRedirectMark.Load(),
		func(dnsCtx context.Context, domain string) ([]netip.Addr, error) {
			return resolveTCPingHost(dnsCtx, in.GetConfig(), domain)
		})
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	out := &gen.TCPingResponse{LatencyMs: To(int32(-1))}
	if err != nil {
		out.Error = To(err.Error())
		out.Inconclusive = To(tcpping.IsInconclusive(err))
	} else {
		out.LatencyMs = To(int32(latency.Milliseconds()))
	}
	return out, nil
}

func resolveTCPingHost(ctx context.Context, config, domain string) ([]netip.Addr, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(config) == "" {
		return nil, errors.New("DNS config is required for a hostname")
	}
	// Never borrow the running instance: its DNS settings may predate the edited
	// profile/group routing settings, and its cache may contain Fake-IP answers.
	env, err := prepareTestEnv(false, false, "", nil, config, nil, false, "")
	if err != nil {
		return nil, err
	}
	defer env.Close()
	return resolve.Direct(ctx, env.Box.Context(), domain)
}
