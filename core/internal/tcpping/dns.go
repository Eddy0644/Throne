package tcpping

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

func (e egress) dnsClient(mark uint32) (*http.Client, func()) {
	// No OS resolver, proxy environment, fake-IP cache, or proxy outbound is used.
	// HTTPS also prevents a local port-53 interceptor from manufacturing answers.
	resolver := netip.MustParseAddr("1.1.1.1")
	if e.ipv4 == nil {
		resolver = netip.MustParseAddr("2606:4700:4700::1111")
	}
	iface, _ := e.interfaceFor(resolver)
	dialer := net.Dialer{Control: physicalControl(iface, mark)}
	network := "tcp4"
	if resolver.Is6() {
		network = "tcp6"
	}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, netip.AddrPortFrom(resolver, 443).String())
		},
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
	}
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("unexpected DNS redirect")
		},
	}
	return client, transport.CloseIdleConnections
}

func resolve(ctx context.Context, host string, client *http.Client) ([]netip.Addr, error) {
	name, err := dnsmessage.NewName(strings.TrimSuffix(host, ".") + ".")
	if err != nil {
		return nil, err
	}
	type result struct {
		addresses []netip.Addr
		err       error
	}
	results := make(chan result, 2)
	for _, kind := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		go func() {
			addresses, err := queryDNS(ctx, client, name, kind)
			results <- result{addresses, err}
		}()
	}
	var addresses []netip.Addr
	var firstErr error
	for range 2 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case result := <-results:
			addresses = append(addresses, result.addresses...)
			if firstErr == nil {
				firstErr = result.err
			}
		}
	}
	for _, address := range addresses {
		if err := validateTarget(address); err != nil {
			return nil, err
		}
	}
	if len(addresses) == 0 {
		if firstErr == nil {
			firstErr = errors.New("resolver returned no A or AAAA addresses")
		}
		return nil, firstErr
	}
	return addresses, nil
}

func queryDNS(ctx context.Context, client *http.Client, name dnsmessage.Name, kind dnsmessage.Type) ([]netip.Addr, error) {
	question := dnsmessage.Question{Name: name, Type: kind, Class: dnsmessage.ClassINET}
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{RecursionDesired: true})
	if err := builder.StartQuestions(); err != nil {
		return nil, err
	}
	if err := builder.Question(question); err != nil {
		return nil, err
	}
	query, err := builder.Finish()
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://cloudflare-dns.com/dns-query?dns="+base64.RawURLEncoding.EncodeToString(query), nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/dns-message")
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("resolver HTTP status %d", response.StatusCode)
	}
	const maxDNSMessage = 65535
	body, err := io.ReadAll(io.LimitReader(response.Body, maxDNSMessage+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxDNSMessage {
		return nil, errors.New("oversized DNS response")
	}
	var message dnsmessage.Message
	if err := message.Unpack(body); err != nil {
		return nil, err
	}
	if !message.Response || message.ID != 0 || message.Truncated || message.RCode != dnsmessage.RCodeSuccess ||
		len(message.Questions) != 1 || message.Questions[0].Type != question.Type ||
		message.Questions[0].Class != question.Class || !strings.EqualFold(message.Questions[0].Name.String(), question.Name.String()) {
		return nil, fmt.Errorf("unexpected DNS response (rcode %s)", message.RCode)
	}
	// Only addresses owned by the question or its CNAME chain count as answers.
	owner := name
	for range len(message.Answers) + 1 {
		var addresses []netip.Addr
		var canonical *dnsmessage.CNAMEResource
		for _, answer := range message.Answers {
			if answer.Header.Class != dnsmessage.ClassINET || !strings.EqualFold(answer.Header.Name.String(), owner.String()) {
				continue
			}
			switch body := answer.Body.(type) {
			case *dnsmessage.AResource:
				if kind == dnsmessage.TypeA {
					addresses = append(addresses, netip.AddrFrom4(body.A))
				}
			case *dnsmessage.AAAAResource:
				if kind == dnsmessage.TypeAAAA {
					addresses = append(addresses, netip.AddrFrom16(body.AAAA).Unmap())
				}
			case *dnsmessage.CNAMEResource:
				canonical = body
			}
		}
		if len(addresses) != 0 || canonical == nil {
			return addresses, nil
		}
		owner = canonical.CNAME
	}
	return nil, errors.New("cyclic DNS CNAME answer")
}
