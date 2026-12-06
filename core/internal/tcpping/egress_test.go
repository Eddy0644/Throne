package tcpping

import (
	"net"
	"testing"
)

func TestSelectEgressIgnoresLowerMetricTunnel(t *testing.T) {
	physical := func(index int, name string) net.Interface {
		return net.Interface{Index: index, Name: name, Flags: net.FlagUp}
	}
	routes := []routeCandidate{
		{iface: physical(9, "third-party-proxy"), metric: 0, physical: false},
		{iface: physical(10, "utun5"), metric: 0, physical: true},
		{iface: physical(2, "Ethernet"), metric: 20, physical: true},
		{iface: physical(3, "Wi-Fi"), metric: 10, physical: true},
		{iface: physical(4, "en0"), ipv6: true, metric: 30, physical: true},
	}
	e, err := selectEgress(routes)
	if err != nil || e.ipv4 == nil || e.ipv4.Index != 3 || e.ipv6 == nil || e.ipv6.Index != 4 {
		t.Fatalf("physical family defaults not selected: %+v, %v", e, err)
	}
}

func TestSelectEgressFailsClosed(t *testing.T) {
	for _, iface := range []net.Interface{
		{Index: 9, Name: "lo", Flags: net.FlagUp | net.FlagLoopback},
		{Index: 9, Name: "renamed-tunnel", Flags: net.FlagUp | net.FlagPointToPoint},
		{Index: 9, Name: "eth0"},
		{Index: 9, Name: "tap9", Flags: net.FlagUp},
		{Index: 0, Name: "eth0", Flags: net.FlagUp},
	} {
		if _, err := selectEgress([]routeCandidate{{iface: iface, physical: true}}); !IsInconclusive(err) {
			t.Errorf("unsafe interface %+v accepted: %v", iface, err)
		}
	}
	if _, err := selectEgress(nil); !IsInconclusive(err) {
		t.Fatalf("missing interface must not produce unbound fallback: %v", err)
	}
}
