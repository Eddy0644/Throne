package tcpping

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }

func dnsClientForTest(t *testing.T, answer func(dnsmessage.Question) []dnsmessage.Resource) *http.Client {
	t.Helper()
	return &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host != "cloudflare-dns.com" || request.Header.Get("Accept") != "application/dns-message" {
			t.Errorf("unexpected resolver request: %s", request.URL)
		}
		query, err := base64.RawURLEncoding.DecodeString(request.URL.Query().Get("dns"))
		if err != nil {
			return nil, err
		}
		var message dnsmessage.Message
		if err := message.Unpack(query); err != nil {
			return nil, err
		}
		if len(message.Questions) != 1 {
			return nil, errors.New("expected one question")
		}
		message.Header = dnsmessage.Header{Response: true}
		message.Answers = answer(message.Questions[0])
		body, err := message.Pack()
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body)), Header: make(http.Header)}, nil
	})}
}

func addressAnswer(question dnsmessage.Question, address netip.Addr) dnsmessage.Resource {
	header := dnsmessage.ResourceHeader{Name: question.Name, Type: question.Type, Class: dnsmessage.ClassINET}
	if address.Is4() {
		return dnsmessage.Resource{Header: header, Body: &dnsmessage.AResource{A: address.As4()}}
	}
	return dnsmessage.Resource{Header: header, Body: &dnsmessage.AAAAResource{AAAA: address.As16()}}
}

func TestResolveCNAMEAndBothFamilies(t *testing.T) {
	client := dnsClientForTest(t, func(question dnsmessage.Question) []dnsmessage.Resource {
		canonical := dnsmessage.MustNewName("server.example.")
		cname := dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET},
			Body:   &dnsmessage.CNAMEResource{CNAME: canonical},
		}
		question.Name = canonical
		address := netip.MustParseAddr("192.168.1.8")
		if question.Type == dnsmessage.TypeAAAA {
			address = netip.MustParseAddr("2001:db8::8")
		}
		return []dnsmessage.Resource{cname, addressAnswer(question, address)}
	})
	addresses, err := resolve(context.Background(), "Example.COM", client)
	if err != nil || len(addresses) != 2 {
		t.Fatalf("dual-stack CNAME: %v, %v", addresses, err)
	}
	seen := make(map[netip.Addr]bool)
	for _, address := range addresses {
		seen[address] = true
	}
	if !seen[netip.MustParseAddr("192.168.1.8")] || !seen[netip.MustParseAddr("2001:db8::8")] {
		t.Fatalf("wrong DNS addresses: %v", addresses)
	}
}

func TestResolveRejectsFakeIPEvenAlongsideRealIPv6(t *testing.T) {
	for _, fake := range []string{"198.18.0.1", "::ffff:198.19.255.1"} {
		t.Run(fake, func(t *testing.T) {
			client := dnsClientForTest(t, func(question dnsmessage.Question) []dnsmessage.Resource {
				address := netip.MustParseAddr("2001:db8::1")
				if question.Type == dnsmessage.TypeA && !strings.Contains(fake, ":") || question.Type == dnsmessage.TypeAAAA && strings.Contains(fake, ":") {
					address = netip.MustParseAddr(fake)
				} else if question.Type == dnsmessage.TypeA {
					address = netip.MustParseAddr("192.0.2.1")
				}
				return []dnsmessage.Resource{addressAnswer(question, address)}
			})
			_, err := resolve(context.Background(), "example.com", client)
			if !IsInconclusive(err) || !strings.Contains(err.Error(), "Fake-IP") {
				t.Fatalf("synthetic DNS must not become a node failure: %v", err)
			}
		})
	}
}

func TestResolveAllowsOneAddressFamilyToBeAbsent(t *testing.T) {
	client := dnsClientForTest(t, func(question dnsmessage.Question) []dnsmessage.Resource {
		if question.Type == dnsmessage.TypeAAAA {
			return nil
		}
		return []dnsmessage.Resource{addressAnswer(question, netip.MustParseAddr("192.168.1.1"))}
	})
	addresses, err := resolve(context.Background(), "example.com.", client)
	if err != nil || len(addresses) != 1 || !addresses[0].Is4() {
		t.Fatalf("IPv4-only host: %v, %v", addresses, err)
	}
}

func TestResolveDoesNotTrustUnrelatedAnswers(t *testing.T) {
	client := dnsClientForTest(t, func(question dnsmessage.Question) []dnsmessage.Resource {
		if question.Type == dnsmessage.TypeAAAA {
			return nil
		}
		question.Name = dnsmessage.MustNewName("not-the-server.example.")
		return []dnsmessage.Resource{addressAnswer(question, netip.MustParseAddr("192.0.2.1"))}
	})
	if addresses, err := resolve(context.Background(), "example.com", client); err == nil || len(addresses) != 0 {
		t.Fatalf("unrelated answer accepted: %v, %v", addresses, err)
	}
}

func TestResolveCancellationInterruptsDNS(t *testing.T) {
	started := make(chan struct{}, 2)
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		started <- struct{}{}
		<-request.Context().Done()
		return nil, request.Context().Err()
	})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	finished := make(chan error, 1)
	go func() {
		_, err := resolve(ctx, "example.com", client)
		finished <- err
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("DNS did not start")
	}
	cancel()
	select {
	case err := <-finished:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation lost: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("DNS ignored cancellation")
	}
}

type closingReader struct {
	io.Reader
	closed atomic.Bool
}

func (r *closingReader) Close() error { r.closed.Store(true); return nil }

func TestQueryDNSClosesMalformedResponse(t *testing.T) {
	body := &closingReader{Reader: strings.NewReader("not a DNS message")}
	client := &http.Client{Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: body}, nil
	})}
	_, err := queryDNS(context.Background(), client, dnsmessage.MustNewName("example.com."), dnsmessage.TypeA)
	if err == nil || !body.closed.Load() {
		t.Fatalf("malformed reply err=%v closed=%v", err, body.closed.Load())
	}
}

