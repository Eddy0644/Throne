package tcpping

import (
	"net"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

func physicalEgress() (egress, error) {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil {
		return egress{}, unavailable("default routes", err)
	}
	var candidates []routeCandidate
	for _, row := range rows {
		prefix := row.DestinationPrefix.Prefix()
		if !prefix.IsValid() || prefix.Bits() != 0 || row.Loopback {
			continue
		}
		link, err := row.InterfaceLUID.Interface()
		if err != nil || !physicalWindowsInterface(link) {
			continue
		}
		family := winipcfg.AddressFamily(windows.AF_INET)
		if prefix.Addr().Is6() {
			family = windows.AF_INET6
		}
		ipInterface, err := row.InterfaceLUID.IPInterface(family)
		if err != nil || !ipInterface.Connected || ipInterface.DisableDefaultRoutes {
			continue
		}
		candidates = append(candidates, routeCandidate{
			iface: net.Interface{Index: int(link.InterfaceIndex), Name: link.Alias(), Flags: net.FlagUp},
			ipv6: prefix.Addr().Is6(), metric: uint64(row.Metric) + uint64(ipInterface.Metric), physical: true,
		})
	}
	return selectEgress(candidates)
}

func physicalWindowsInterface(link *winipcfg.MibIfRow2) bool {
	return link.OperStatus == winipcfg.IfOperStatusUp &&
		link.InterfaceAndOperStatusFlags&winipcfg.IAOSFHardwareInterface != 0 &&
		link.Type != winipcfg.IfTypeTunnel && link.Type != winipcfg.IfTypePropVirtual &&
		link.Type != winipcfg.IfTypeSoftwareLoopback
}
