package tcpping

import (
	"errors"
	"net"
	"net/netip"
	"testing"
)

func TestPhysicalDNSServersUseOnlyFamilyPhysicalDefaults(t *testing.T) {
	e := egress{
		ipv4: &net.Interface{Index: 2, Name: "Ethernet"},
		ipv6: &net.Interface{Index: 3, Name: "Wi-Fi"},
	}
	servers, err := dnsServersForEgress(e, func(index int) ([]netip.Addr, error) {
		switch index {
		case 2:
			return []netip.Addr{netip.MustParseAddr("192.168.1.1"), netip.MustParseAddr("192.168.1.1"), netip.MustParseAddr("198.18.0.1"), netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("2001:4860:4860::8888")}, nil
		case 3:
			return []netip.Addr{netip.MustParseAddr("fe80::1"), netip.MustParseAddr("192.168.2.1")}, nil
		default:
			t.Fatalf("queried a non-physical-default adapter: %d", index)
			return nil, nil
		}
	})
	if err != nil || len(servers) != 2 {
		t.Fatalf("servers=%v err=%v", servers, err)
	}
	if servers[0] != (PhysicalDNSServer{netip.MustParseAddr("192.168.1.1"), "Ethernet", 2}) ||
		servers[1] != (PhysicalDNSServer{netip.MustParseAddr("fe80::1%3"), "Wi-Fi", 3}) {
		t.Fatalf("wrong DNS/interface pairing: %v", servers)
	}
}

func TestPhysicalDNSServersNeverFallBack(t *testing.T) {
	for _, read := range []func(int) ([]netip.Addr, error){
		func(int) ([]netip.Addr, error) { return nil, nil },
		func(int) ([]netip.Addr, error) { return nil, errors.New("adapter DNS unavailable") },
		func(int) ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("198.18.0.1")}, nil },
	} {
		servers, err := dnsServersForEgress(egress{ipv4: &net.Interface{Index: 2, Name: "Ethernet"}}, read)
		if len(servers) != 0 || !IsInconclusive(err) {
			t.Fatalf("physical DNS failure used fallback: servers=%v err=%v", servers, err)
		}
	}
}
