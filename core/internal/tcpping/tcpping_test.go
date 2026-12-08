package tcpping

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestValidateTarget(t *testing.T) {
	for _, text := range []string{"198.18.0.0", "198.19.255.255", "::ffff:198.18.1.2", "2001:db8::1", "127.0.0.1", "::1", "0.0.0.0", "::", "224.0.0.1", "ff02::1"} {
		t.Run(text, func(t *testing.T) {
			if err := validateTarget(netip.MustParseAddr(text)); !IsInconclusive(err) {
				t.Fatalf("unsafe target must be inconclusive: %v", err)
			}
		})
	}
	for _, text := range []string{"198.17.255.255", "198.20.0.0", "192.168.1.1", "10.0.0.1", "1.1.1.1", "2606:4700:4700::1111", "fe80::1%en0"} {
		if err := validateTarget(netip.MustParseAddr(text)); err != nil {
			t.Errorf("valid unicast %s: %v", text, err)
		}
	}
}

func TestPingCanceledBeforeDiscovery(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Ping(ctx, "example.com", 443, time.Second, 0, nil)
	if !errors.Is(err, context.Canceled) || IsInconclusive(err) {
		t.Fatalf("cancellation is not a path failure: %v", err)
	}
}

func TestPingRejectsInvalidRequestWithoutNetwork(t *testing.T) {
	for _, request := range []struct {
		address string
		port    int
		timeout time.Duration
	}{
		{"", 443, time.Second}, {"example.com", 0, time.Second},
		{"example.com", 65536, time.Second}, {"example.com", 443, 0},
		{"[::ffff:198.18.1.2]", 443, time.Second},
	} {
		_, err := Ping(context.Background(), request.address, request.port, request.timeout, 0, nil)
		if !IsInconclusive(err) {
			t.Errorf("%+v: %v", request, err)
		}
	}
}

func TestConnectMissingFamilyAndFakeIPAreInconclusive(t *testing.T) {
	iface := &net.Interface{Index: 1, Name: "en0", Flags: net.FlagUp}
	e := egress{ipv4: iface}
	for _, addresses := range [][]netip.Addr{
		{netip.MustParseAddr("2606:4700:4700::1111")},
		{netip.MustParseAddr("198.18.0.1")},
		nil,
	} {
		_, err := e.connect(context.Background(), addresses, 443, 0)
		if !IsInconclusive(err) {
			t.Errorf("%v: %v", addresses, err)
		}
	}
}

func TestIPv6ZoneCannotSelectTunnel(t *testing.T) {
	e := egress{ipv6: &net.Interface{Index: 7, Name: "en0"}}
	for _, zone := range []string{"en0", "7", ""} {
		if _, err := e.interfaceFor(netip.MustParseAddr("fe80::1").WithZone(zone)); err != nil {
			t.Errorf("physical zone %q: %v", zone, err)
		}
	}
	if _, err := e.interfaceFor(netip.MustParseAddr("fe80::1%utun9")); !IsInconclusive(err) {
		t.Fatalf("tunnel zone accepted: %v", err)
	}
}

func TestDialTCPExcludesBindingAndAlwaysCloses(t *testing.T) {
	for _, network := range []string{"tcp4", "tcp6"} {
		t.Run(network, func(t *testing.T) {
			address := "127.0.0.1:0"
			if network == "tcp6" {
				address = "[::1]:0"
			}
			listener, err := net.Listen(network, address)
			if err != nil {
				if network == "tcp6" {
					t.Skipf("IPv6 unavailable: %v", err)
				}
				t.Fatal(err)
			}
			defer listener.Close()
			closed := make(chan error, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					closed <- err
					return
				}
				defer conn.Close()
				conn.SetReadDeadline(time.Now().Add(time.Second))
				var data [1]byte
				_, err = conn.Read(data[:])
				closed <- err
			}()
			const setupTime = 25 * time.Millisecond
			var bound bool
			start := time.Now()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			latency, err := dialTCP(ctx, listener.Addr().(*net.TCPAddr).AddrPort(), func(gotNetwork, _ string, _ syscall.RawConn) error {
				if gotNetwork != network {
					t.Errorf("network = %s, want %s", gotNetwork, network)
				}
				bound = true
				time.Sleep(setupTime)
				return nil
			})
			if err != nil || !bound || latency < 0 {
				t.Fatalf("latency=%s bound=%v err=%v", latency, bound, err)
			}
			if time.Since(start)-latency < setupTime {
				t.Fatalf("binding setup counted in TCP RTT: %s", latency)
			}
			select {
			case err := <-closed:
				if !errors.Is(err, io.EOF) {
					t.Fatalf("connection not closed: %v", err)
				}
			case <-ctx.Done():
				t.Fatal("connected socket was not closed")
			}
		})
	}
}

func TestDialTCPBindFailureDoesNotFallBack(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_, err = dialTCP(context.Background(), listener.Addr().(*net.TCPAddr).AddrPort(), func(_, _ string, _ syscall.RawConn) error {
		return os.ErrPermission
	})
	if !IsInconclusive(err) || !errors.Is(err, os.ErrPermission) {
		t.Fatalf("binding failure must remain explicit: %v", err)
	}
	listener.(*net.TCPListener).SetDeadline(time.Now().Add(10 * time.Millisecond))
	conn, err := listener.Accept()
	if conn != nil {
		conn.Close()
		t.Fatal("binding failure fell back to an unbound connect")
	}
	if err == nil {
		t.Fatal("expected no connection")
	}
}

func TestDialTCPCancellationIsNotNodeFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := dialTCP(ctx, netip.MustParseAddrPort("192.0.2.1:443"), func(_, _ string, _ syscall.RawConn) error {
		t.Error("canceled connect reached binding")
		return nil
	})
	if !errors.Is(err, context.Canceled) || IsInconclusive(err) {
		t.Fatalf("canceled connect: %v", err)
	}
}

func TestDialTCPRefusalIsNodeFailure(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().(*net.TCPAddr).AddrPort()
	listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err = dialTCP(ctx, address, func(_, _ string, _ syscall.RawConn) error { return nil })
	if err == nil || IsInconclusive(err) || strings.Contains(err.Error(), "Fake-IP") {
		t.Fatalf("ordinary refusal was hidden: %v", err)
	}
}
