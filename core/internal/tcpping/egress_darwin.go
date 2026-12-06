package tcpping

import (
	"net"
	"syscall"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

func physicalEgress() (egress, error) {
	// syscall exposes if_data's native interface type, which x/net/route omits.
	interfaces, err := syscall.RouteRIB(syscall.NET_RT_IFLIST, 0)
	if err != nil {
		return egress{}, unavailable("interfaces", err)
	}
	interfaceMessages, err := syscall.ParseRoutingMessage(interfaces)
	if err != nil {
		return egress{}, unavailable("interfaces", err)
	}
	physical := make(map[int]bool)
	for _, message := range interfaceMessages {
		if message, ok := message.(*syscall.InterfaceMessage); ok {
			// IANA Ethernet, Fast Ethernet, Wi-Fi and Gigabit Ethernet. Unknown
			// and point-to-point types (including utun) are deliberately refused.
			switch message.Header.Data.Type {
			case 6, 62, 69, 71, 117:
				physical[int(message.Header.Index)] = true
			}
		}
	}
	data, err := route.FetchRIB(unix.AF_UNSPEC, route.RIBTypeRoute, 0)
	if err != nil {
		return egress{}, unavailable("default routes", err)
	}
	messages, err := route.ParseRIB(route.RIBTypeRoute, data)
	if err != nil {
		return egress{}, unavailable("default routes", err)
	}
	var candidates []routeCandidate
	for _, message := range messages {
		message, ok := message.(*route.RouteMessage)
		if !ok || !physical[message.Index] || len(message.Addrs) <= unix.RTAX_NETMASK ||
			message.Flags&unix.RTF_UP == 0 || message.Flags&unix.RTF_GATEWAY == 0 ||
			message.Flags&(unix.RTF_REJECT|unix.RTF_BLACKHOLE) != 0 {
			continue
		}
		ipv6, isDefault := darwinDefault(message.Addrs[unix.RTAX_DST], message.Addrs[unix.RTAX_NETMASK])
		if !isDefault {
			continue
		}
		iface, err := net.InterfaceByIndex(message.Index)
		if err != nil || len(iface.HardwareAddr) == 0 {
			continue
		}
		// Prefer the unscoped default, but retain the scoped underlying physical
		// default when a VPN has installed the unscoped one on utun.
		var metric uint64
		if message.Flags&unix.RTF_IFSCOPE != 0 {
			metric = 1
		}
		candidates = append(candidates, routeCandidate{iface: *iface, ipv6: ipv6, metric: metric, physical: true})
	}
	return selectEgress(candidates)
}

func darwinDefault(destination, mask route.Addr) (ipv6, isDefault bool) {
	switch destination := destination.(type) {
	case *route.Inet4Addr:
		if destination.IP != [4]byte{} {
			return false, false
		}
		if mask == nil {
			return false, true
		}
		mask, ok := mask.(*route.Inet4Addr)
		return false, ok && mask.IP == [4]byte{}
	case *route.Inet6Addr:
		if destination.IP != [16]byte{} {
			return true, false
		}
		if mask == nil {
			return true, true
		}
		mask, ok := mask.(*route.Inet6Addr)
		return true, ok && mask.IP == [16]byte{}
	}
	return false, false
}
