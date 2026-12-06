package rpc

import (
	"context"
	"strings"
	"testing"
	"time"

	"ThroneCore/gen"
)

func TestTCPingCanceledResponse(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	response, err := globalServer.TCPing(ctx, &gen.TCPingRequest{Address: To("example.com"), Port: To(int32(443))})
	if err != nil || response.GetLatencyMs() != -1 || response.GetError() != context.Canceled.Error() || response.GetInconclusive() {
		t.Fatalf("cancellation response=%v err=%v", response, err)
	}
}

func TestTCPingFakeIPResponseIsInconclusive(t *testing.T) {
	response, err := globalServer.TCPing(context.Background(), &gen.TCPingRequest{Address: To("198.18.1.1"), Port: To(int32(443))})
	if err != nil || response.GetLatencyMs() != -1 || !response.GetInconclusive() || !strings.Contains(response.GetError(), "Fake-IP") {
		t.Fatalf("Fake-IP response=%v err=%v", response, err)
	}
}

func TestTCPingLinksBothCancellationSources(t *testing.T) {
	for _, source := range []string{"RPC", "StopTest", "already stopped test"} {
		t.Run(source, func(t *testing.T) {
			rpcCtx, cancelRPC := context.WithCancel(context.Background())
			defer cancelRPC()
			testCtx, cancelTest := context.WithCancel(context.Background())
			defer cancelTest()
			if source == "already stopped test" {
				cancelTest()
			}
			ctx, cancel := tcpPingContext(rpcCtx, testCtx)
			defer cancel()
			if source == "RPC" {
				cancelRPC()
			} else {
				cancelTest()
			}
			select {
			case <-ctx.Done():
				if ctx.Err() != context.Canceled {
					t.Fatalf("wrong cancellation: %v", ctx.Err())
				}
			case <-time.After(time.Second):
				t.Fatalf("%s did not cancel TCP Ping", source)
			}
		})
	}
}
