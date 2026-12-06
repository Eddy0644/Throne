package tcpping

import (
	"testing"

	"golang.org/x/net/route"
)

func TestDarwinDefaultRequiresZeroDestinationAndMask(t *testing.T) {
	for _, test := range []struct {
		destination route.Addr
		mask        route.Addr
		ipv6        bool
		want        bool
	}{
		{&route.Inet4Addr{}, &route.Inet4Addr{}, false, true},
		{&route.Inet6Addr{}, &route.Inet6Addr{}, true, true},
		{&route.Inet4Addr{}, nil, false, true},
		{&route.Inet6Addr{}, nil, true, true},
		{&route.Inet4Addr{}, &route.Inet4Addr{IP: [4]byte{128}}, false, false},
		{&route.Inet6Addr{}, &route.Inet6Addr{IP: [16]byte{128}}, true, false},
		{&route.Inet4Addr{IP: [4]byte{128}}, &route.Inet4Addr{}, false, false},
		{&route.Inet4Addr{}, &route.LinkAddr{}, false, false},
	} {
		ipv6, got := darwinDefault(test.destination, test.mask)
		if got != test.want || ipv6 != test.ipv6 {
			t.Errorf("destination=%+v mask=%+v: got (%v,%v), want (%v,%v)", test.destination, test.mask, ipv6, got, test.ipv6, test.want)
		}
	}
}
