package tcpping

import (
	"net"
	"testing"

	"github.com/sagernet/netlink"
)

func TestPhysicalLinuxLinkRejectsTunTapAndVirtualDefaults(t *testing.T) {
	attrs := func(index int) netlink.LinkAttrs {
		return netlink.LinkAttrs{Index: index, Name: "arbitrary-name", Flags: net.FlagUp,
			EncapType: "ether", HardwareAddr: net.HardwareAddr{0, 1, 2, 3, 4, 5}}
	}
	physical := &netlink.Device{LinkAttrs: attrs(1)}
	bridge := &netlink.Bridge{LinkAttrs: attrs(2)}
	tap := &netlink.Tuntap{LinkAttrs: attrs(3)}
	wireguard := &netlink.GenericLink{LinkAttrs: attrs(4), LinkType: "wireguard"}
	veth := &netlink.Veth{LinkAttrs: attrs(5)}
	vlan := &netlink.Vlan{LinkAttrs: attrs(6)}
	vlan.ParentIndex = physical.Index
	links := map[int]netlink.Link{1: physical, 2: bridge, 3: tap, 4: wireguard, 5: veth, 6: vlan}
	for _, link := range []netlink.Link{tap, wireguard, veth, bridge} {
		if physicalLinuxLink(link, links, len(links)) {
			t.Errorf("virtual interface %s was accepted as physical", link.Type())
		}
	}
	for _, link := range []netlink.Link{physical, vlan} {
		if !physicalLinuxLink(link, links, len(links)) {
			t.Errorf("physical interface %s rejected", link.Type())
		}
	}
	physical.MasterIndex = bridge.Index
	if !physicalLinuxLink(bridge, links, len(links)) {
		t.Error("bridge over physical NIC rejected")
	}
	tap.MasterIndex = bridge.Index
	if physicalLinuxLink(bridge, links, len(links)) {
		t.Error("bridge with an active TAP member accepted")
	}
	tap.MasterIndex = 0
	physical.Flags = 0
	if physicalLinuxLink(bridge, links, len(links)) {
		t.Error("bridge without active physical uplink accepted")
	}
	vlan.ParentIndex = vlan.Index
	if physicalLinuxLink(vlan, links, len(links)) {
		t.Error("cyclic hierarchy accepted")
	}
}
