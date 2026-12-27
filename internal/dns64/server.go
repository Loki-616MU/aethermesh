// Package dns64 answers DNS for the mesh's private zone: AAAA queries get a
// service's NAT64 address, A queries its synthetic CLAT address.
package dns64

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/Loki-616MU/aethermesh/internal/types"
)

const (
	// DefaultDomain is the mesh's private zone.
	DefaultDomain = "aethermesh.internal"
	// TTL is short so that clients follow service changes quickly.
	TTL            = 30
	forwardTimeout = 3 * time.Second
	maxForwards    = 256
)

// Config configures a Server.
type Config struct {
	Domain string // defaults to DefaultDomain
	// Upstreams (ip:port) answer names outside Domain. Without any, those
	// queries are refused.
	Upstreams []string
	Log       *slog.Logger
}

type record struct {
	v6 netip.Addr
	v4 netip.Addr // zero without CLAT
}

type zone struct {
	records map[string]record
	parents map[string]struct{} // names that exist only as part of longer ones
	serial  uint32
}

// Server is an authoritative server for the mesh zone. Update may be called
// while queries are being answered.
type Server struct {
	domain    string // fully qualified
	upstreams []string
	log       *slog.Logger
	zone      atomic.Pointer[zone]
	forwards  chan struct{}

	mu      sync.Mutex
	servers []*dns.Server
	closed  bool
}

// New returns a server with an empty zone.
func New(cfg Config) (*Server, error) {
	if cfg.Domain == "" {
		cfg.Domain = DefaultDomain
	}
	domain := dns.CanonicalName(cfg.Domain)
	if _, ok := dns.IsDomainName(domain); !ok || domain == "." {
		return nil, fmt.Errorf("dns64: invalid domain %q", cfg.Domain)
	}
	for _, u := range cfg.Upstreams {
		if _, err := netip.ParseAddrPort(u); err != nil {
			return nil, fmt.Errorf("dns64: upstream %q must be ip:port: %w", u, err)
		}
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	s := &Server{
		domain:    domain,
		upstreams: slices.Clone(cfg.Upstreams),
		log:       cfg.Log.With("component", "dns64"),
		forwards:  make(chan struct{}, maxForwards),
	}
	s.zone.Store(&zone{records: map[string]record{}})
	return s, nil
}

// ParseService checks a service record and returns its canonical name and
// addresses. clat is the zero Addr if the service has none.
func ParseService(domain string, svc types.ServiceRecord) (name string, nat64, clat netip.Addr, err error) {
	fail := func(format string, args ...any) (string, netip.Addr, netip.Addr, error) {
		return "", netip.Addr{}, netip.Addr{}, fmt.Errorf("dns64: service %q: "+format, append([]any{svc.FQDN}, args...)...)
	}
	name, zoneName := dns.CanonicalName(svc.FQDN), dns.CanonicalName(domain)
	if _, ok := dns.IsDomainName(name); !ok || strings.ContainsAny(name, " \t\r\n\\#*") {
		return fail("not a valid host name")
	}
	if name == zoneName || !dns.IsSubDomain(zoneName, name) {
		return fail("must be below %s", zoneName)
	}
	nat64, err = netip.ParseAddr(svc.NAT64IPv6)
	if err != nil || !nat64.Is6() || nat64.Is4In6() || nat64.Zone() != "" {
		return fail("invalid NAT64 address %q", svc.NAT64IPv6)
	}
	// The /96 must embed the service's own address, or clients would silently
	// reach a different host.
	if local, err := netip.ParseAddr(svc.LocalIPv4); err != nil || !local.Is4() {
		return fail("invalid local IPv4 %q", svc.LocalIPv4)
	} else if b := nat64.As16(); netip.AddrFrom4([4]byte(b[12:])) != local {
		return fail("NAT64 address %s does not embed %s", nat64, local)
	}
	if svc.CLATIPv4 != "" {
		if clat, err = netip.ParseAddr(svc.CLATIPv4); err != nil || !clat.Is4() {
			return fail("invalid CLAT address %q", svc.CLATIPv4)
		}
	}
	return name, nat64, clat, nil
}

// Update atomically replaces the zone. If any record is invalid the previous
// zone stays in place.
func (s *Server) Update(services []types.ServiceRecord) error {
	z := &zone{records: make(map[string]record, len(services)), parents: map[string]struct{}{}, serial: uint32(time.Now().Unix())}
	for _, svc := range services {
		name, v6, v4, err := ParseService(s.domain, svc)
		if err != nil {
			return err
		}
		if _, dup := z.records[name]; dup {
			return fmt.Errorf("dns64: duplicate service %s", name)
		}
		z.records[name] = record{v6: v6, v4: v4}
		for off, end := dns.NextLabel(name, 0); !end; off, end = dns.NextLabel(name, off) {
			if parent := name[off:]; dns.IsSubDomain(s.domain, parent) {
				z.parents[parent] = struct{}{}
			}
		}
	}
	s.zone.Store(z)
	return nil
}

// ServeDNS implements dns.Handler.
func (s *Server) ServeDNS(w dns.ResponseWriter, req *dns.Msg) {
	_, isUDP := w.RemoteAddr().(*net.UDPAddr)
	resp := s.answer(req, isUDP)
	if isUDP {
		size := dns.MinMsgSize
		if opt := req.IsEdns0(); opt != nil {
			size = max(size, int(opt.UDPSize()))
		}
		resp.Truncate(size)
	}
	if err := w.WriteMsg(resp); err != nil {
		s.log.Debug("write response", "err", err)
	}
}

func (s *Server) answer(req *dns.Msg, isUDP bool) *dns.Msg {
	resp := new(dns.Msg)
	if req.Opcode != dns.OpcodeQuery {
		return resp.SetRcode(req, dns.RcodeNotImplemented)
	}
	if len(req.Question) != 1 {
		return resp.SetRcode(req, dns.RcodeFormatError)
	}
	q := req.Question[0]
	name := dns.CanonicalName(q.Name)
	if !dns.IsSubDomain(s.domain, name) {
		return s.forward(req, isUDP)
	}
	resp.SetReply(req)
	resp.Authoritative = true
	resp.RecursionAvailable = len(s.upstreams) > 0
	if opt := req.IsEdns0(); opt != nil {
		resp.SetEdns0(1232, false)
	}
	if q.Qclass != dns.ClassINET && q.Qclass != dns.ClassANY {
		resp.Rcode = dns.RcodeRefused
		return resp
	}

	z := s.zone.Load()
	rec, exists := z.records[name]
	header := func(rrtype uint16) dns.RR_Header {
		return dns.RR_Header{Name: q.Name, Rrtype: rrtype, Class: dns.ClassINET, Ttl: TTL}
	}
	if exists && (q.Qtype == dns.TypeAAAA || q.Qtype == dns.TypeANY) {
		resp.Answer = append(resp.Answer, &dns.AAAA{Hdr: header(dns.TypeAAAA), AAAA: rec.v6.AsSlice()})
	}
	if exists && rec.v4.IsValid() && (q.Qtype == dns.TypeA || q.Qtype == dns.TypeANY) {
		resp.Answer = append(resp.Answer, &dns.A{Hdr: header(dns.TypeA), A: rec.v4.AsSlice()})
	}
	soa := s.soa(z.serial)
	if name == s.domain && (q.Qtype == dns.TypeSOA || q.Qtype == dns.TypeANY) {
		resp.Answer = append(resp.Answer, soa)
	}
	if len(resp.Answer) > 0 {
		return resp
	}
	// NXDOMAIN denies every type, so an A query for a service without CLAT
	// must get an empty NOERROR; otherwise resolvers would give up on its AAAA.
	if _, isParent := z.parents[name]; !exists && !isParent && name != s.domain {
		resp.Rcode = dns.RcodeNameError
	}
	resp.Ns = append(resp.Ns, soa)
	return resp
}

func (s *Server) soa(serial uint32) *dns.SOA {
	return &dns.SOA{
		Hdr: dns.RR_Header{Name: s.domain, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: TTL},
		Ns:  "ns." + s.domain, Mbox: "hostmaster." + s.domain,
		Serial: serial, Refresh: 3600, Retry: 600, Expire: 86400, Minttl: 5,
	}
}

func (s *Server) forward(req *dns.Msg, isUDP bool) *dns.Msg {
	refuse := func(rcode int) *dns.Msg { return new(dns.Msg).SetRcode(req, rcode) }
	if len(s.upstreams) == 0 {
		return refuse(dns.RcodeRefused)
	}
	select {
	case s.forwards <- struct{}{}:
		defer func() { <-s.forwards }()
	default:
		return refuse(dns.RcodeServerFailure)
	}
	ctx, cancel := context.WithTimeout(context.Background(), forwardTimeout)
	defer cancel()
	network := "tcp"
	if isUDP {
		network = "udp"
	}
	client := &dns.Client{Net: network, Timeout: forwardTimeout / 2, UDPSize: dns.MaxMsgSize}
	for _, upstream := range s.upstreams {
		resp, _, err := client.ExchangeContext(ctx, req.Copy(), upstream)
		if err == nil {
			resp.Id = req.Id
			return resp
		}
		s.log.Debug("upstream failed", "upstream", upstream, "err", err)
	}
	return refuse(dns.RcodeServerFailure)
}

// Serve starts answering on pc (UDP) and l (TCP), either of which may be nil.
// It returns once both are ready; Close stops them.
func (s *Server) Serve(pc net.PacketConn, l net.Listener) error {
	var servers []*dns.Server
	if pc != nil {
		servers = append(servers, &dns.Server{PacketConn: pc, Handler: s})
	}
	if l != nil {
		servers = append(servers, &dns.Server{Listener: l, Handler: s})
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("dns64: closed")
	}
	for _, srv := range servers {
		started := make(chan error, 1)
		srv.NotifyStartedFunc = func() { started <- nil }
		go func() {
			err := srv.ActivateAndServe()
			if err != nil {
				s.log.Debug("listener stopped", "err", err)
			}
			select {
			case started <- err:
			default:
			}
			// Forget it, or Close would report a server that stopped by itself.
			s.mu.Lock()
			defer s.mu.Unlock()
			s.servers = slices.DeleteFunc(s.servers, func(o *dns.Server) bool { return o == srv })
		}()
		if err := <-started; err != nil {
			return fmt.Errorf("dns64: start: %w", err)
		}
		s.servers = append(s.servers, srv)
	}
	return nil
}

// Listen starts answering on a host address, over UDP and TCP.
func (s *Server) Listen(address string) error {
	pc, err := net.ListenPacket("udp", address)
	if err != nil {
		return fmt.Errorf("dns64: %w", err)
	}
	// With port 0, TCP must use whichever port UDP got.
	l, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		pc.Close()
		return fmt.Errorf("dns64: %w", err)
	}
	if err := s.Serve(pc, l); err != nil {
		pc.Close()
		l.Close()
		return err
	}
	return nil
}

// Close stops every listener.
func (s *Server) Close() error {
	s.mu.Lock()
	servers := s.servers
	s.servers, s.closed = nil, true
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var errs []error
	for _, srv := range servers {
		if err := srv.ShutdownContext(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
