package tcpping

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
)

// PhysicalDNSServer pairs an adapter's configured DNS address with the same
// native physical default interface a TCP Ping would have to bind.
type PhysicalDNSServer struct {
	Address        netip.Addr
	InterfaceName  string
	InterfaceIndex int
}

func dnsServersForEgress(e egress, interfaceDNS func(int) ([]netip.Addr, error)) ([]PhysicalDNSServer, error) {
	var servers []PhysicalDNSServer
	var failures []error
	for i, iface := range []*net.Interface{e.ipv4, e.ipv6} {
		if iface == nil || i == 1 && e.ipv4 != nil && iface.Index == e.ipv4.Index {
			continue
		}
		addresses, err := interfaceDNS(iface.Index)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		for _, address := range addresses {
			address = address.Unmap()
			if err := validateTarget(address); err != nil {
				continue
			}
			bound, err := e.interfaceFor(address)
			if err != nil || bound.Index != iface.Index {
				continue
			}
			if address.Is6() && address.IsLinkLocalUnicast() && address.Zone() == "" {
				address = address.WithZone(strconv.Itoa(iface.Index))
			}
			server := PhysicalDNSServer{address, iface.Name, iface.Index}
			if !slices.Contains(servers, server) {
				servers = append(servers, server)
			}
		}
	}
	if len(servers) == 0 {
		return nil, unavailable("DNS", errors.Join(append(failures, errors.New("no DNS servers on physical default interfaces"))...))
	}
	return servers, nil
}
