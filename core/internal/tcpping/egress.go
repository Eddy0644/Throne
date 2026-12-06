package tcpping

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"

	"github.com/sagernet/sing/common/control"
)

var errUnavailable = errors.New("cannot establish a direct path")

// IsInconclusive distinguishes local path failures from a server's failed TCP connect.
func IsInconclusive(err error) bool { return errors.Is(err, errUnavailable) }

func unavailable(stage string, err error) error {
	return fmt.Errorf("%w: %s: %w", errUnavailable, stage, err)
}

type routeCandidate struct {
	iface    net.Interface
	ipv6     bool
	metric   uint64
	physical bool
}

type egress struct {
	ipv4 *net.Interface
	ipv6 *net.Interface
}

// The monitor is not sufficient here: on Linux/macOS it can select a third-party TUN's
// default route. Inspect native route/interface types, then rank only physical defaults.
func selectEgress(routes []routeCandidate) (egress, error) {
	var result egress
	var metric4, metric6 uint64
	for _, route := range routes {
		iface := route.iface
		if !route.physical || iface.Index <= 0 || iface.Name == "" ||
			iface.Flags&net.FlagUp == 0 || iface.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 ||
			tunnelName(iface.Name) {
			continue
		}
		if route.ipv6 {
			if result.ipv6 == nil || route.metric < metric6 {
				result.ipv6, metric6 = &iface, route.metric
			}
		} else if result.ipv4 == nil || route.metric < metric4 {
			result.ipv4, metric4 = &iface, route.metric
		}
	}
	if result.ipv4 == nil && result.ipv6 == nil {
		return result, unavailable("interface", errors.New("no physical default route"))
	}
	return result, nil
}

// TAP drivers on macOS can report Ethernet rather than a tunnel interface type.
func tunnelName(name string) bool {
	name = strings.ToLower(name)
	for _, prefix := range []string{"tun", "utun", "tap", "wg", "tailscale", "zerotier"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func (e egress) interfaceFor(addr netip.Addr) (*net.Interface, error) {
	iface := e.ipv6
	if addr.Is4() {
		iface = e.ipv4
	}
	if iface == nil {
		return nil, unavailable("interface", fmt.Errorf("no physical default route for %s", addr))
	}
	if addr.Zone() != "" && addr.Zone() != iface.Name && addr.Zone() != fmt.Sprint(iface.Index) {
		return nil, unavailable("interface", errors.New("IPv6 zone is not the physical default interface"))
	}
	return iface, nil
}

func physicalControl(iface *net.Interface, mark uint32) control.Func {
	return func(network, address string, conn syscall.RawConn) error {
		// preferInterfaceName forces SO_BINDTODEVICE on Linux; the same primitive uses
		// IP[_V6]_UNICAST_IF on Windows and IP[_V6]_BOUND_IF on macOS.
		if err := control.BindToInterface0(nil, conn, network, address, iface.Name, iface.Index, true); err != nil {
			return err
		}
		if mark != 0 {
			return control.RoutingMark(mark)(network, address, conn)
		}
		return nil
	}
}
