package resolve

import (
	"context"
	"errors"
	"strconv"
	"sync"

	"ThroneCore/internal/tcpping"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"

	mDNS "github.com/miekg/dns"
)

type physicalServerSet struct {
	transports  []adapter.DNSTransport
	environment []string
	scope       *adapter.Scope
}

// Generated Windows automatic-local DNS must not learn its upstream from an
// Ethernet-advertising TAP adapter. Explicit user DNS transports remain native.
type physicalLocalTransport struct {
	dns.TransportAdapter
	ctx     context.Context
	logger  log.ContextLogger
	options option.LocalDNSServerOptions
	access  sync.Mutex
	servers *physicalServerSet
	closed  bool
}

func newPhysicalLocalTransport(ctx context.Context, logger log.ContextLogger, tag string, options option.LocalDNSServerOptions) (adapter.DNSTransport, error) {
	return &physicalLocalTransport{
		TransportAdapter: dns.NewTransportAdapter(localTransportType, tag, nil),
		ctx:              ctx,
		logger:           logger,
		options:          options,
	}, nil
}

func (t *physicalLocalTransport) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage == adapter.StartStateInitialize {
		scope.Add(func() error { return t.clear(true) })
	}
	return nil
}

func (t *physicalLocalTransport) clear(closed bool) error {
	t.access.Lock()
	servers := t.servers
	t.servers = nil
	t.closed = t.closed || closed
	t.access.Unlock()
	if servers != nil {
		return servers.scope.Close()
	}
	return nil
}

func (t *physicalLocalTransport) Reset() {
	t.clear(false)
}

func (t *physicalLocalTransport) serverSet() (*physicalServerSet, error) {
	t.access.Lock()
	defer t.access.Unlock()
	if t.closed {
		return nil, errors.New("physical DNS transport is closed")
	}
	if t.servers != nil {
		return t.servers, nil
	}
	endpoints, err := tcpping.PhysicalDNSServers()
	if err != nil {
		return nil, err
	}
	scope := adapter.NewScope(t.ctx, t.logger)
	servers := &physicalServerSet{
		transports:  make([]adapter.DNSTransport, 0, len(endpoints)),
		environment: make([]string, 0, len(endpoints)),
		scope:       scope,
	}
	for _, endpoint := range endpoints {
		address := endpoint.Address.String()
		options := option.RemoteDNSServerOptions{
			RawLocalDNSServerOptions: t.options.RawLocalDNSServerOptions,
			DNSServerAddressOptions: option.DNSServerAddressOptions{
				Server: address, ServerPort: 53,
			},
		}
		// A physical-local upstream is already a literal IP. Do not inherit a
		// proxy detour or bootstrap resolver; binding errors must fail closed.
		options.Detour = ""
		options.DomainResolver = nil
		options.BindInterface = endpoint.InterfaceName
		server, err := transport.NewUDP(t.ctx, t.logger, t.Tag()+"/"+address, options)
		if err == nil {
			err = server.Start(adapter.StartStateStart, scope)
		}
		if err != nil {
			scope.Close()
			return nil, err
		}
		servers.transports = append(servers.transports, server)
		servers.environment = append(servers.environment, strconv.Itoa(endpoint.InterfaceIndex)+"/"+address)
	}
	t.servers = servers
	return servers, nil
}

func (t *physicalLocalTransport) Environment() []string {
	servers, err := t.serverSet()
	if err != nil {
		return nil
	}
	return servers.environment
}

func (t *physicalLocalTransport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	servers, err := t.serverSet()
	if err != nil {
		return nil, err
	}
	return exchangeRace(ctx, message, servers.transports)
}

func (t *physicalLocalTransport) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(*mDNS.Msg, error)) {
	go func() { callback(t.Exchange(ctx, message)) }()
}
