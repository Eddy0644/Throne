package rpc

import (
	"context"
	"time"

	"ThroneCore/gen"
	"ThroneCore/internal/probe"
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
		time.Duration(in.GetTimeoutMs())*time.Millisecond, autoRedirectMark.Load())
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
