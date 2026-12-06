package tcpping

import (
	"testing"

	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

func TestPhysicalWindowsInterfaceRejectsVirtualEthernetAndTun(t *testing.T) {
	link := winipcfg.MibIfRow2{
		Type: winipcfg.IfTypeEthernetCSMACD, OperStatus: winipcfg.IfOperStatusUp,
		InterfaceAndOperStatusFlags: winipcfg.IAOSFHardwareInterface,
	}
	if !physicalWindowsInterface(&link) {
		t.Fatal("hardware Ethernet rejected")
	}
	link.InterfaceAndOperStatusFlags = 0
	if physicalWindowsInterface(&link) {
		t.Error("software TAP reporting Ethernet accepted")
	}
	link.InterfaceAndOperStatusFlags = winipcfg.IAOSFHardwareInterface
	for _, kind := range []winipcfg.IfType{winipcfg.IfTypeTunnel, winipcfg.IfTypePropVirtual, winipcfg.IfTypeSoftwareLoopback} {
		link.Type = kind
		if physicalWindowsInterface(&link) {
			t.Errorf("virtual interface type %d accepted", kind)
		}
	}
	link.Type, link.OperStatus = winipcfg.IfTypeEthernetCSMACD, winipcfg.IfOperStatusDown
	if physicalWindowsInterface(&link) {
		t.Error("disconnected hardware accepted")
	}
}
