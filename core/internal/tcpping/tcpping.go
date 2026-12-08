// Package tcpping measures only a node server's TCP handshake, without any proxy
// outbound or changes to the machine's routes. Local bypass failures fail closed.
package tcpping

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"github.com/sagernet/sing/common/control"
)

var fakeIPRange = netip.MustParsePrefix("198.18.0.0/15")
var fakeIPv6Range = netip.MustParsePrefix("2001:db8::/32")

func validateTarget(addr netip.Addr) error {
	addr = addr.Unmap()
	if fakeIPRange.Contains(addr) || fakeIPv6Range.Contains(addr) {
		return unavailable("address", fmt.Errorf("%s is a Fake-IP address", addr))
	}
	// sing's binding primitive deliberately skips these addresses; they are not
	// physical server paths and must not become an unnoticed unbound connect.
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() {
		return unavailable("address", fmt.Errorf("%s is not a physical unicast destination", addr))
	}
	return nil
}

// Resolver uses the request's configured DNS engine, not the OS resolver or a
// persistent running box. It is never called for a literal IP address.
type Resolver func(context.Context, string) ([]netip.Addr, error)

// Ping includes discovery and DNS in timeout, but excludes both from latency.
// mark bypasses the running core's own Linux auto_redirect rules, when enabled.
func Ping(ctx context.Context, address string, port int, timeout time.Duration, mark uint32, resolver Resolver) (time.Duration, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	address = strings.TrimSpace(address)
	if port <= 0 || port > 65535 || timeout <= 0 || address == "" {
		return 0, unavailable("request", errors.New("address, port 1–65535 and a positive timeout are required"))
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	addresses, err := resolveTarget(ctx, address, resolver)
	if err != nil {
		return 0, err
	}
	egress, err := physicalEgress()
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	if err != nil {
		return 0, err
	}
	return egress.connect(ctx, addresses, uint16(port), mark)
}

func (e egress) connect(ctx context.Context, addresses []netip.Addr, port uint16, mark uint32) (time.Duration, error) {
	var usable []netip.Addr
	var localErr error
	for _, address := range addresses {
		address = address.Unmap()
		if err := validateTarget(address); err != nil {
			return 0, err
		}
		if _, err := e.interfaceFor(address); err != nil {
			localErr = err
			continue
		}
		usable = append(usable, address)
	}
	if len(usable) == 0 {
		if localErr == nil {
			localErr = unavailable("DNS", errors.New("no usable addresses"))
		}
		return 0, localErr
	}
	var connectErr error
	for index, address := range usable {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		iface, _ := e.interfaceFor(address)
		// A dead IPv6 route must not consume the IPv4 attempt's entire budget.
		deadline, _ := ctx.Deadline()
		attemptCtx, cancel := context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(usable)-index))
		latency, err := dialTCP(attemptCtx, netip.AddrPortFrom(address, port), physicalControl(iface, mark))
		cancel()
		if err == nil {
			return latency, nil
		}
		if IsInconclusive(err) {
			localErr = err
		} else {
			connectErr = err
		}
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if connectErr != nil {
		return 0, fmt.Errorf("TCP connect: %w", connectErr)
	}
	return 0, localErr
}

func dialTCP(ctx context.Context, target netip.AddrPort, bind control.Func) (time.Duration, error) {
	var started time.Time
	dialer := net.Dialer{Control: func(network, address string, conn syscall.RawConn) error {
		if err := bind(network, address, conn); err != nil {
			return unavailable("bind physical interface", err)
		}
		started = time.Now()
		return nil
	}}
	network := "tcp6"
	if target.Addr().Is4() {
		network = "tcp4"
	}
	conn, err := dialer.DialContext(ctx, network, target.String())
	elapsed := time.Since(started)
	if conn != nil {
		conn.Close()
	}
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	if err != nil {
		if errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.ENODEV) {
			return 0, unavailable("physical route", err)
		}
		return 0, err
	}
	if started.IsZero() {
		return 0, unavailable("bind physical interface", errors.New("socket was not bound"))
	}
	return elapsed, nil
}
