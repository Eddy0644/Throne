package tcpping

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestResolveTargetLiteralIPNeverUsesDNS(t *testing.T) {
	for _, address := range []string{"192.0.2.1", "2606:4700:4700::1111", "[2606:4700:4700::1111]", "::ffff:192.0.2.1"} {
		t.Run(address, func(t *testing.T) {
			addresses, err := resolveTarget(context.Background(), address, func(context.Context, string) ([]netip.Addr, error) {
				t.Fatal("literal IP used DNS")
				return nil, nil
			})
			if err != nil || len(addresses) != 1 || !addresses[0].IsValid() || addresses[0].Is4In6() {
				t.Fatalf("literal IP addresses=%v err=%v", addresses, err)
			}
		})
	}
}

func TestResolveTargetUsesConfiguredResolver(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	want := netip.MustParseAddr("192.0.2.1")
	addresses, err := resolveTarget(ctx, "node.example", func(dnsCtx context.Context, domain string) ([]netip.Addr, error) {
		if domain != "node.example" {
			t.Fatalf("resolved %q", domain)
		}
		deadline, ok := dnsCtx.Deadline()
		parentDeadline, _ := ctx.Deadline()
		if !ok || !deadline.Before(parentDeadline) {
			t.Fatal("DNS did not reserve time for TCP")
		}
		return []netip.Addr{want}, nil
	})
	if err != nil || len(addresses) != 1 || addresses[0] != want {
		t.Fatalf("addresses=%v err=%v", addresses, err)
	}
}

func TestResolveTargetRejectsFakeIPAmongRealAddresses(t *testing.T) {
	for _, fake := range []string{"198.18.0.1", "::ffff:198.19.255.255", "2001:db8::1"} {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_, err := resolveTarget(ctx, "node.example", func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:4860:4860::8888"), netip.MustParseAddr(fake)}, nil
		})
		cancel()
		if !IsInconclusive(err) || !strings.Contains(err.Error(), "Fake-IP") {
			t.Fatalf("Fake-IP accepted: %v", err)
		}
	}
}

func TestResolveTargetKeepsSuccessfulFamilyAtDNSDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	addresses, err := resolveTarget(ctx, "node.example", func(dnsCtx context.Context, _ string) ([]netip.Addr, error) {
		<-dnsCtx.Done()
		return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
	})
	if err != nil || len(addresses) != 1 || ctx.Err() != nil {
		t.Fatalf("usable A answer lost to blocked AAAA: addresses=%v err=%v request=%v", addresses, err, ctx.Err())
	}
}

func TestResolveTargetCancellationInterruptsDNS(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err := resolveTarget(ctx, "node.example", func(dnsCtx context.Context, _ string) ([]netip.Addr, error) {
		cancel()
		<-dnsCtx.Done()
		return nil, dnsCtx.Err()
	})
	if !errors.Is(err, context.Canceled) || IsInconclusive(err) {
		t.Fatalf("cancellation is not a path failure: %v", err)
	}
}

func TestResolveTargetDNSFailureIsInconclusive(t *testing.T) {
	for _, resolver := range []Resolver{
		nil,
		func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("configured DNS unavailable") },
		func(context.Context, string) ([]netip.Addr, error) { return nil, nil },
		func(ctx context.Context, _ string) ([]netip.Addr, error) { <-ctx.Done(); return nil, ctx.Err() },
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		_, err := resolveTarget(ctx, "node.example", resolver)
		cancel()
		if !IsInconclusive(err) {
			t.Fatalf("DNS failure must be inconclusive: %v", err)
		}
	}
}
