package resolve

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
)

func startRaceDNSServer(t *testing.T, handler mDNS.HandlerFunc) uint16 {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	done := make(chan error, 1)
	server := &mDNS.Server{PacketConn: conn, Handler: handler, NotifyStartedFunc: func() { close(ready) }}
	go func() { done <- server.ActivateAndServe() }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := server.ShutdownContext(ctx); err != nil {
			t.Errorf("close DNS: %v", err)
		}
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("DNS server: %v", err)
			}
		case <-ctx.Done():
			t.Error("DNS server did not stop")
		}
	})
	select {
	case <-ready:
	case <-time.After(time.Second):
		t.Fatal("DNS server did not start")
	}
	return uint16(conn.LocalAddr().(*net.UDPAddr).Port)
}

func raceDNSContext(t *testing.T, beforeStart bool, ports ...uint16) context.Context {
	t.Helper()
	ctx := service.ContextWithDefaultRegistry(context.Background())
	registry := dns.NewTransportRegistry()
	transport.RegisterUDP(registry)
	RegisterTransports(registry)
	manager := dns.NewTransportManager(registry, nil, DirectDNSTag)
	ctx = service.ContextWith[adapter.DNSTransportManager](ctx, manager)
	factory := log.NewNOPFactory()
	logger := factory.NewLogger("test")
	members := make([]string, 0, len(ports))
	for i, port := range ports {
		tag := fmt.Sprintf("member-%d", i)
		members = append(members, tag)
		err := manager.Create(ctx, logger, tag, C.DNSTypeUDP, &option.RemoteDNSServerOptions{
			DNSServerAddressOptions: option.DNSServerAddressOptions{Server: "127.0.0.1", ServerPort: port},
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := manager.Create(ctx, logger, DirectDNSTag, raceTransportType, &raceOptions{Servers: members}); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		// Generated configs instantiate automatic bootstrap DNS even when every
		// active resolver is an explicitly configured literal IP. Its availability
		// must not affect Check/Start or these local explicit-server lookups.
		if err := manager.Create(ctx, logger, "unused-auto-local", localTransportType, &option.LocalDNSServerOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	if err := manager.Initialize(func() (adapter.DNSTransport, error) {
		return nil, errors.New("test must not need an unconfigured DNS fallback")
	}); err != nil {
		t.Fatal(err)
	}
	router, err := dns.NewRouter(ctx, factory, option.DNSOptions{RawDNSOptions: option.RawDNSOptions{
		DNSClientOptions: option.DNSClientOptions{
			Strategy: option.DomainStrategy(C.DomainStrategyPreferIPv4), DisableCache: true,
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	ctx = service.ContextWith[adapter.DNSRouter](ctx, router)
	scope := adapter.NewScope(ctx, logger)
	start := func() error { return manager.Start(adapter.StartStateStart, scope) }
	if !beforeStart {
		if err := start(); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		// Bootstrap can exchange before Start; attach the native UDP cleanup then.
		if beforeStart {
			if err := start(); err != nil {
				t.Errorf("start DNS cleanup: %v", err)
			}
		}
		if err := scope.Close(); err != nil {
			t.Errorf("close DNS transports: %v", err)
		}
	})
	return ctx
}

func replyRaceDNS(w mDNS.ResponseWriter, request *mDNS.Msg) {
	response := new(mDNS.Msg)
	response.SetReply(request)
	question := request.Question[0]
	if question.Qtype == mDNS.TypeA {
		response.Answer = []mDNS.RR{&mDNS.A{
			Hdr: mDNS.RR_Header{Name: question.Name, Rrtype: mDNS.TypeA, Class: mDNS.ClassINET, Ttl: 60},
			A:   net.IPv4(192, 0, 2, 17),
		}}
	}
	w.WriteMsg(response)
}

func TestTCPingDNSRaceUsesWorkingMemberBeforeAndAfterStart(t *testing.T) {
	for _, beforeStart := range []bool{false, true} {
		for _, failure := range []string{"blocked", "SERVFAIL"} {
			t.Run(fmt.Sprintf("bootstrap=%v/%s", beforeStart, failure), func(t *testing.T) {
				badPort := startRaceDNSServer(t, func(w mDNS.ResponseWriter, request *mDNS.Msg) {
					if failure == "SERVFAIL" {
						response := new(mDNS.Msg)
						response.SetRcode(request, mDNS.RcodeServerFailure)
						w.WriteMsg(response)
					}
				})
				goodPort := startRaceDNSServer(t, replyRaceDNS)
				services := raceDNSContext(t, beforeStart, badPort, goodPort)
				ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
				defer cancel()
				addresses, err := Direct(ctx, services, "node.invalid")
				if err != nil || len(addresses) != 1 || addresses[0] != netip.MustParseAddr("192.0.2.17") || ctx.Err() != nil {
					t.Fatalf("configured DNS race failed: addresses=%v err=%v request=%v", addresses, err, ctx.Err())
				}
			})
		}
	}
}

func TestTCPingDNSRaceNXDOMAINIsTerminal(t *testing.T) {
	badPort := startRaceDNSServer(t, func(mDNS.ResponseWriter, *mDNS.Msg) {})
	goodPort := startRaceDNSServer(t, func(w mDNS.ResponseWriter, request *mDNS.Msg) {
		response := new(mDNS.Msg)
		response.SetRcode(request, mDNS.RcodeNameError)
		w.WriteMsg(response)
	})
	services := raceDNSContext(t, false, badPort, goodPort)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_, err := Direct(ctx, services, "absent.invalid")
	if !errors.Is(err, dns.RcodeNameError) || ctx.Err() != nil {
		t.Fatalf("NXDOMAIN waited for a blocked resolver: err=%v request=%v", err, ctx.Err())
	}
}

func TestTCPingDNSRaceCancellation(t *testing.T) {
	queried := make(chan struct{})
	var once sync.Once
	blocked := func(mDNS.ResponseWriter, *mDNS.Msg) { once.Do(func() { close(queried) }) }
	first := startRaceDNSServer(t, blocked)
	second := startRaceDNSServer(t, blocked)
	services := raceDNSContext(t, false, first, second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := Direct(ctx, services, "node.invalid")
		done <- err
	}()
	select {
	case <-queried:
	case <-time.After(time.Second):
		t.Fatal("configured DNS was not queried")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("DNS cancellation lost: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("DNS race did not cancel")
	}
}

func TestTCPingDNSRaceDeadline(t *testing.T) {
	blocked := func(mDNS.ResponseWriter, *mDNS.Msg) {}
	first := startRaceDNSServer(t, blocked)
	second := startRaceDNSServer(t, blocked)
	services := raceDNSContext(t, false, first, second)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, err := Direct(ctx, services, "node.invalid")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("configured DNS did not respect the request deadline: %v", err)
	}
}
