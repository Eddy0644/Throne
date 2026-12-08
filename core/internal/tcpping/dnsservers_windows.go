package tcpping

import (
	"net/netip"

	"ThroneCore/internal/winipcfg"
)

// PhysicalDNSServers never enumerates a TUN/TAP adapter's DNS configuration.
func PhysicalDNSServers() ([]PhysicalDNSServer, error) {
	e, err := physicalEgress()
	if err != nil {
		return nil, err
	}
	return dnsServersForEgress(e, func(index int) ([]netip.Addr, error) {
		luid, err := winipcfg.LUIDFromIndex(uint32(index))
		if err != nil {
			return nil, err
		}
		return luid.DNS()
	})
}
