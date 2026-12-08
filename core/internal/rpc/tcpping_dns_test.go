package rpc

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ThroneCore/gen"
	"ThroneCore/internal/boxmain"
	"ThroneCore/internal/resolve"

	"github.com/miekg/dns"
)

func startTCPingDNSServer(t *testing.T, handler dns.HandlerFunc) int {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	done := make(chan error, 1)
	server := &dns.Server{
		PacketConn:        conn,
		Handler:           handler,
		NotifyStartedFunc: func() { close(ready) },
	}
	go func() { done <- server.ActivateAndServe() }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := server.ShutdownContext(ctx); err != nil {
			t.Errorf("close local DNS: %v", err)
		}
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("local DNS: %v", err)
			}
		case <-ctx.Done():
			t.Error("local DNS server did not stop")
		}
	})
	select {
	case <-ready:
	case <-time.After(time.Second):
		t.Fatal("local DNS server did not start")
	}
	return conn.LocalAddr().(*net.UDPAddr).Port
}

func tcpPingDNSConfig(ports ...int) string {
	servers := make([]string, 0, len(ports)+1)
	members := make([]string, 0, len(ports))
	for i, port := range ports {
		tag := "dns-direct"
		if len(ports) > 1 {
			tag = fmt.Sprintf("dns-direct-%d", i+1)
		}
		members = append(members, fmt.Sprintf("%q", tag))
		servers = append(servers, fmt.Sprintf(`{"type":"udp","tag":%q,"server":"127.0.0.1","server_port":%d}`, tag, port))
	}
	if len(ports) > 1 {
		servers = append(servers, fmt.Sprintf(`{"type":"throne-race","tag":"dns-direct","servers":[%s]}`, strings.Join(members, ",")))
	}
	return fmt.Sprintf(`{
		"log":{"disabled":true},
		"dns":{"servers":[%s],"strategy":"prefer_ipv4"},
		"route":{"default_domain_resolver":{"server":"dns-direct","strategy":"prefer_ipv4"}},
		"outbounds":[{"type":"direct","tag":"direct"}]
	}`, strings.Join(servers, ","))
}

func answerTCPingDNS(w dns.ResponseWriter, request *dns.Msg, address string) {
	response := new(dns.Msg)
	response.SetReply(request)
	question := request.Question[0]
	if question.Qtype == dns.TypeA {
		response.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP(address),
		}}
	}
	w.WriteMsg(response)
}

func TestTCPingConfiguredDNSUsesFreshRequestAndRejectsFakeIP(t *testing.T) {
	for _, address := range []string{"198.18.0.17", "198.19.0.29"} {
		var queries atomic.Int32
		port := startTCPingDNSServer(t, func(w dns.ResponseWriter, request *dns.Msg) {
			queries.Add(1)
			answerTCPingDNS(w, request, address)
		})
		response, err := globalServer.TCPing(context.Background(), &gen.TCPingRequest{
			Address: To("node.invalid"), Port: To(int32(443)), TimeoutMs: To(int32(1000)),
			Config: To(tcpPingDNSConfig(port)),
		})
		if err != nil || response.GetLatencyMs() != -1 || !response.GetInconclusive() ||
			!strings.Contains(response.GetError(), address+" is a Fake-IP") || queries.Load() == 0 {
			t.Fatalf("request DNS was not used safely: response=%v queries=%d err=%v", response, queries.Load(), err)
		}
	}
}

func TestTCPingHostnameRequiresValidDNSButLiteralIPDoesNot(t *testing.T) {
	for _, config := range []string{"", "not JSON"} {
		hostname, err := globalServer.TCPing(context.Background(), &gen.TCPingRequest{
			Address: To("node.invalid"), Port: To(int32(443)), Config: To(config),
		})
		if err != nil || hostname.GetLatencyMs() != -1 || !hostname.GetInconclusive() ||
			!strings.Contains(hostname.GetError(), "DNS") {
			t.Fatalf("hostname unexpectedly used a fallback: response=%v err=%v", hostname, err)
		}
		literal, err := globalServer.TCPing(context.Background(), &gen.TCPingRequest{
			Address: To("198.18.0.1"), Port: To(int32(443)), Config: To(config),
		})
		if err != nil || !literal.GetInconclusive() || !strings.Contains(literal.GetError(), "Fake-IP") ||
			strings.Contains(literal.GetError(), "DNS") {
			t.Fatalf("literal IP parsed DNS config: response=%v err=%v", literal, err)
		}
	}
}

func TestTCPingConfiguredResolverRaceSkipsBlockedFirstMember(t *testing.T) {
	blockedPort := startTCPingDNSServer(t, func(dns.ResponseWriter, *dns.Msg) {})
	goodPort := startTCPingDNSServer(t, func(w dns.ResponseWriter, request *dns.Msg) {
		answerTCPingDNS(w, request, "192.0.2.17")
	})
	config := tcpPingDNSConfig(blockedPort, goodPort)
	if err := boxmain.Check([]byte(config)); err != nil {
		t.Fatalf("native config validation rejected DNS aggregate: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	addresses, err := resolveTCPingHost(ctx, config, "node.invalid")
	if err != nil || len(addresses) != 1 || addresses[0] != netip.MustParseAddr("192.0.2.17") || ctx.Err() != nil {
		t.Fatalf("blocked first DNS member starved lookup: addresses=%v err=%v request=%v", addresses, err, ctx.Err())
	}
}

func TestTCPingConfiguredResolverRaceBeforeDNSRulesStart(t *testing.T) {
	blockedPort := startTCPingDNSServer(t, func(dns.ResponseWriter, *dns.Msg) {})
	goodPort := startTCPingDNSServer(t, func(w dns.ResponseWriter, request *dns.Msg) {
		answerTCPingDNS(w, request, "192.0.2.17")
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var addresses []netip.Addr
	var lookupErr error
	box, closeBox, err := boxmain.Create([]byte(tcpPingDNSConfig(blockedPort, goodPort)), func(services context.Context) {
		addresses, lookupErr = resolve.Direct(ctx, services, "bootstrap.invalid")
	})
	if err != nil {
		t.Fatal(err)
	}
	defer box.CloseWithTimeout(closeBox, time.Second, t.Log, true)
	if lookupErr != nil || len(addresses) != 1 || addresses[0] != netip.MustParseAddr("192.0.2.17") || ctx.Err() != nil {
		t.Fatalf("pre-start bootstrap could not race DNS members: addresses=%v err=%v request=%v", addresses, lookupErr, ctx.Err())
	}
}

func TestTCPingConfiguredResolverPreservesIPv4WhenAAAAFails(t *testing.T) {
	for _, blocked := range []bool{false, true} {
		t.Run(fmt.Sprintf("blocked=%v", blocked), func(t *testing.T) {
			port := startTCPingDNSServer(t, func(w dns.ResponseWriter, request *dns.Msg) {
				if request.Question[0].Qtype == dns.TypeAAAA {
					if !blocked {
						response := new(dns.Msg)
						response.SetRcode(request, dns.RcodeNotImplemented)
						w.WriteMsg(response)
					}
					return
				}
				answerTCPingDNS(w, request, "192.0.2.17")
			})
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			addresses, err := resolveTCPingHost(ctx, tcpPingDNSConfig(port), "node.invalid")
			if err != nil || len(addresses) != 1 || addresses[0] != netip.MustParseAddr("192.0.2.17") {
				t.Fatalf("usable IPv4 answer lost to AAAA: addresses=%v err=%v", addresses, err)
			}
		})
	}
}

func TestTCPingConfiguredDNSCancellation(t *testing.T) {
	for _, stopTest := range []bool{false, true} {
		t.Run(fmt.Sprintf("StopTest=%v", stopTest), func(t *testing.T) {
			queried := make(chan struct{})
			var once sync.Once
			port := startTCPingDNSServer(t, func(dns.ResponseWriter, *dns.Msg) {
				once.Do(func() { close(queried) })
			})
			otherPort := startTCPingDNSServer(t, func(dns.ResponseWriter, *dns.Msg) {})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan *gen.TCPingResponse, 1)
			go func() {
				response, err := globalServer.TCPing(ctx, &gen.TCPingRequest{
					Address: To("node.invalid"), Port: To(int32(443)), TimeoutMs: To(int32(2000)),
					Config: To(tcpPingDNSConfig(port, otherPort)),
				})
				if err != nil {
					t.Errorf("TCPing RPC: %v", err)
				}
				done <- response
			}()
			select {
			case <-queried:
			case <-time.After(time.Second):
				t.Fatal("configured DNS was not queried")
			}
			if stopTest {
				if _, err := globalServer.StopTest(context.Background(), &gen.EmptyReq{}); err != nil {
					t.Fatal(err)
				}
			} else {
				cancel()
			}
			select {
			case response := <-done:
				if response.GetLatencyMs() != -1 || response.GetError() != context.Canceled.Error() || response.GetInconclusive() {
					t.Fatalf("cancellation response=%v", response)
				}
			case <-time.After(time.Second):
				t.Fatal("cancellation did not interrupt configured DNS")
			}
		})
	}
}
