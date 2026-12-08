package resolve

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
)

const (
	raceTransportType  = "throne-race"
	localTransportType = "throne-local"
)

type raceOptions struct {
	Servers []string `json:"servers"`
}

// RegisterTransports installs role races usable before DNS rules start and
// automatic-local DNS that excludes virtual Windows adapters. Both reuse native
// sing-box DNS transports, without an external or unconfigured fallback.
func RegisterTransports(registry *dns.TransportRegistry) {
	dns.RegisterTransport[raceOptions](registry, raceTransportType, newRaceTransport)
	dns.RegisterTransport[option.LocalDNSServerOptions](registry, localTransportType, newPhysicalLocalTransport)
}

type raceTransport struct {
	dns.TransportAdapter
	manager    adapter.DNSTransportManager
	initialize sync.Once
	servers    []adapter.DNSTransport
	initErr    error
}

func newRaceTransport(ctx context.Context, _ log.ContextLogger, tag string, options raceOptions) (adapter.DNSTransport, error) {
	if len(options.Servers) == 0 {
		return nil, errors.New("throne-race requires at least one DNS server")
	}
	manager := service.FromContext[adapter.DNSTransportManager](ctx)
	if manager == nil {
		return nil, errors.New("the sing-box DNS transport manager is not registered")
	}
	return &raceTransport{
		TransportAdapter: dns.NewTransportAdapter(raceTransportType, tag, options.Servers),
		manager:          manager,
	}, nil
}

func (*raceTransport) Start(adapter.StartStage, *adapter.Scope) error { return nil }

// The manager resets and closes each member itself.
func (*raceTransport) Reset() {}

func (t *raceTransport) members() ([]adapter.DNSTransport, error) {
	t.initialize.Do(func() {
		t.servers = make([]adapter.DNSTransport, 0, len(t.Dependencies()))
		for _, server := range t.Dependencies() {
			transport, loaded := t.manager.Transport(server)
			if !loaded {
				t.initErr = fmt.Errorf("DNS server not found: %s", server)
				return
			}
			t.servers = append(t.servers, transport)
		}
	})
	return t.servers, t.initErr
}

func (t *raceTransport) Environment() []string {
	servers, err := t.members()
	if err != nil {
		return nil
	}
	var environment, combined []string
	for _, server := range servers {
		if withEnvironment, ok := server.(adapter.DNSTransportWithEnvironment); ok {
			memberEnvironment := withEnvironment.Environment()
			if len(memberEnvironment) == 0 {
				continue
			}
			if len(environment) == 0 {
				environment = memberEnvironment
				continue
			}
			if combined == nil {
				combined = make([]string, 0, len(environment)+len(memberEnvironment))
				combined = append(combined, environment...)
			}
			combined = append(combined, memberEnvironment...)
		}
	}
	if combined != nil {
		return combined
	}
	return environment
}

type raceResult struct {
	response *mDNS.Msg
	err      error
}

func (t *raceTransport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	servers, err := t.members()
	if err != nil {
		return nil, err
	}
	return exchangeRace(ctx, message, servers)
}

func exchangeRace(ctx context.Context, message *mDNS.Msg, servers []adapter.DNSTransport) (*mDNS.Msg, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(servers) == 1 {
		return servers[0].Exchange(ctx, message)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Every member delivers once. A winner/cancellation can return immediately
	// without leaving losing callbacks blocked on a reader that has gone away.
	results := make(chan raceResult, len(servers))
	for _, transport := range servers {
		transport.ExchangeAsync(ctx, message.Copy(), func(response *mDNS.Msg, err error) {
			if err != nil {
				err = fmt.Errorf("%s: %w", transport.Tag(), err)
			}
			results <- raceResult{response: response, err: err}
		})
	}
	var lastResponse *mDNS.Msg
	var failures []error
	for range servers {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case result := <-results:
			if result.err != nil {
				failures = append(failures, result.err)
				continue
			}
			if result.response == nil {
				failures = append(failures, errors.New("DNS server returned no response"))
				continue
			}
			// Same terminal responses as generated DNS-rule races. SERVFAIL and
			// unsupported-query errors cannot starve another configured member.
			if result.response.Rcode == mDNS.RcodeSuccess || result.response.Rcode == mDNS.RcodeNameError {
				return result.response, nil
			}
			lastResponse = result.response
		}
	}
	if lastResponse != nil {
		return lastResponse, nil
	}
	return nil, errors.Join(failures...)
}

func (t *raceTransport) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(*mDNS.Msg, error)) {
	go func() { callback(t.Exchange(ctx, message)) }()
}
