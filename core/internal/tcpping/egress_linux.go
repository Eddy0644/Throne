package tcpping

import (
	"net"

	"github.com/sagernet/netlink"
	"golang.org/x/sys/unix"
)

func physicalEgress() (egress, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return egress{}, unavailable("interfaces", err)
	}
	byIndex := make(map[int]netlink.Link, len(links))
	for _, link := range links {
		byIndex[link.Attrs().Index] = link
	}
	var candidates []routeCandidate
	err = netlink.RouteListFilteredIter(netlink.FAMILY_ALL, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE, func(route netlink.Route) bool {
		if route.Type != unix.RTN_UNICAST {
			return true
		}
		if route.Dst != nil {
			ones, _ := route.Dst.Mask.Size()
			if ones != 0 {
				return true
			}
		}
		add := func(index int) {
			link := byIndex[index]
			if link == nil {
				return
			}
			attrs := link.Attrs()
			candidates = append(candidates, routeCandidate{
				iface: net.Interface{Index: attrs.Index, Name: attrs.Name, Flags: attrs.Flags},
				ipv6: route.Family == unix.AF_INET6, metric: uint64(route.Priority),
				physical: physicalLinuxLink(link, byIndex, len(links)),
			})
		}
		if len(route.MultiPath) == 0 {
			add(route.LinkIndex)
		} else {
			for _, hop := range route.MultiPath {
				if hop.Flags&(unix.RTNH_F_DEAD|unix.RTNH_F_LINKDOWN) == 0 {
					add(hop.LinkIndex)
				}
			}
		}
		return true
	})
	if err != nil {
		return egress{}, unavailable("default routes", err)
	}
	return selectEgress(candidates)
}

// Resolve Ethernet VLANs/bonds/bridges to actual hardware, never to TAP, veth, or a
// userspace tunnel. The depth bound also refuses malformed/cyclic link hierarchies.
func physicalLinuxLink(link netlink.Link, links map[int]netlink.Link, remaining int) bool {
	if link == nil || remaining == 0 || link.Attrs().Flags&net.FlagUp == 0 {
		return false
	}
	switch link.Type() {
	case "device":
		return link.Attrs().EncapType == "ether" && len(link.Attrs().HardwareAddr) != 0
	case "vlan", "macvlan", "ipvlan":
		return physicalLinuxLink(links[link.Attrs().ParentIndex], links, remaining-1)
	case "bond", "bridge":
		foundPhysical := false
		for _, member := range links {
			if member.Attrs().MasterIndex != link.Attrs().Index || member.Attrs().Flags&net.FlagUp == 0 {
				continue
			}
			if !physicalLinuxLink(member, links, remaining-1) {
				return false
			}
			foundPhysical = true
		}
		return foundPhysical
	}
	return false
}
