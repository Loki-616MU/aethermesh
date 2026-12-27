package nat64

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	nicID = 1
	// headroom is reserved before packets we write to the adapter; Linux needs
	// at least 10 bytes there for its virtio header.
	headroom       = 16
	queueLen       = 1024
	maxPendingTCP  = 1024
	maxUDPFlows    = 4096
	udpIdleTimeout = 2 * time.Minute
	dialTimeout    = 10 * time.Second
)

// Dialer opens IPv4 connections on the host's own network stack.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Options configures a Netstack.
type Options struct {
	Log *slog.Logger
	// Dialer defaults to net.Dialer.
	Dialer Dialer
	// KernelNAT64 leaves mesh traffic for the local /96 to the host kernel
	// (Jool). CLAT, DNS and probing stay in userspace.
	KernelNAT64 bool
}

// Netstack is a userspace TCP/IP stack placed between the host's adapter and
// WireGuard. WireGuard uses it as its tun.Device; each packet goes to
// WireGuard, the host, or the userspace stack depending on its destination.
//
//	host apps <-> adapter <-> Netstack <-> WireGuard <-> peers
//	                             |
//	                      NAT64, CLAT, DNS
type Netstack struct {
	inner  tun.Device
	mtu    int
	log    *slog.Logger
	dialer Dialer
	kernel bool

	ep       *channel.Endpoint
	stack    *stack.Stack
	state    atomic.Pointer[state]
	configMu sync.Mutex

	toMesh    chan []byte
	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
	closeErr  error
	wg        sync.WaitGroup
	udpFlows  chan struct{}
}

type state struct {
	cfg     Config
	service netip.Addr
}

var (
	_ tun.Device = (*Netstack)(nil)
	_ Backend    = (*Netstack)(nil)
)

// NewNetstack wraps inner, which it then owns. No packet passes until
// Configure is called.
func NewNetstack(inner tun.Device, opts Options) (*Netstack, error) {
	mtu, err := inner.MTU()
	if err != nil {
		return nil, fmt.Errorf("nat64: adapter MTU: %w", err)
	}
	if opts.Log == nil {
		opts.Log = slog.New(slog.DiscardHandler)
	}
	if opts.Dialer == nil {
		opts.Dialer = &net.Dialer{Timeout: dialTimeout}
	}
	n := &Netstack{
		inner:  inner,
		mtu:    mtu,
		log:    opts.Log.With("component", "nat64"),
		dialer: opts.Dialer,
		kernel: opts.KernelNAT64,
		ep:     channel.New(queueLen, uint32(mtu), ""),
		stack: stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol6},
		}),
		toMesh:   make(chan []byte, queueLen),
		udpFlows: make(chan struct{}, maxUDPFlows),
	}
	n.ctx, n.cancel = context.WithCancel(context.Background())
	if err := n.initStack(); err != nil {
		n.cancel()
		n.stack.Close()
		return nil, err
	}
	n.wg.Add(2)
	go n.pumpHost()
	go n.pumpStack()
	return n, nil
}

func (n *Netstack) initStack() error {
	sack := tcpip.TCPSACKEnabled(true)
	if err := n.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil {
		return fmt.Errorf("nat64: enable SACK: %s", err)
	}
	if err := n.stack.CreateNIC(nicID, n.ep); err != nil {
		return fmt.Errorf("nat64: create NIC: %s", err)
	}
	// Promiscuous: accept packets for every address in the /96 and CLAT range.
	// Spoofing: answer from those same addresses.
	if err := n.stack.SetPromiscuousMode(nicID, true); err != nil {
		return fmt.Errorf("nat64: promiscuous mode: %s", err)
	}
	if err := n.stack.SetSpoofing(nicID, true); err != nil {
		return fmt.Errorf("nat64: spoofing: %s", err)
	}
	n.stack.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})
	tcpFwd := tcp.NewForwarder(n.stack, 0, maxPendingTCP, n.handleTCP)
	n.stack.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)
	udpFwd := udp.NewForwarder(n.stack, n.handleUDP)
	n.stack.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)
	return nil
}

// BackendName implements Backend.
func (n *Netstack) BackendName() string { return "netstack" }

// Configure atomically replaces the translation state. Established
// connections are not interrupted.
func (n *Netstack) Configure(_ context.Context, cfg Config) error {
	if err := cfg.validate(); err != nil {
		return err
	}
	n.configMu.Lock()
	defer n.configMu.Unlock()
	next := &state{cfg: cfg, service: ServiceAddr(cfg.LocalULA)}
	old := n.state.Load()
	if old == nil || old.service != next.service {
		addr := tcpip.ProtocolAddress{Protocol: ipv6.ProtocolNumber, AddressWithPrefix: toTCPIP(next.service).WithPrefix()}
		if err := n.stack.AddProtocolAddress(nicID, addr, stack.AddressProperties{}); err != nil {
			return fmt.Errorf("nat64: add service address %s: %s", next.service, err)
		}
		if old != nil {
			n.stack.RemoveAddress(nicID, toTCPIP(old.service))
		}
	}
	n.state.Store(next)
	return nil
}

// Close stops translation, ends all relayed connections and closes the adapter.
func (n *Netstack) Close() error {
	n.closeOnce.Do(func() {
		n.cancel()
		n.closeErr = n.inner.Close()
		n.stack.Close()
		n.ep.Close()
		n.wg.Wait()
	})
	return n.closeErr
}

// Done is closed once the stack has stopped, whether by Close or because the
// adapter disappeared.
func (n *Netstack) Done() <-chan struct{} { return n.ctx.Done() }

// ---- packet steering ----

type verdict int

const (
	drop verdict = iota
	toHost
	toMesh
	toStack
)

const (
	protoICMP        = 1
	protoICMPv6      = 58
	icmpEcho         = 8
	icmpv6Echo       = 128
	ipv4MinLen       = 20
	ipv6HeaderLen    = 40
	ipv4DstOffset    = 16
	ipv6DstOffset    = 24
	ipv6NextHdrIndex = 6
	ipv4ProtoIndex   = 9
)

// destination returns the packet's destination and whether it is an echo
// request; ok is false if the packet is too short to tell.
func destination(pkt []byte) (dst netip.Addr, echo, ok bool) {
	if len(pkt) == 0 {
		return netip.Addr{}, false, false
	}
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < ipv4MinLen {
			return netip.Addr{}, false, false
		}
		ihl := int(pkt[0]&0xf) * 4
		echo = pkt[ipv4ProtoIndex] == protoICMP && len(pkt) > ihl && pkt[ihl] == icmpEcho
		return netip.AddrFrom4([4]byte(pkt[ipv4DstOffset:])), echo, true
	case 6:
		if len(pkt) < ipv6HeaderLen {
			return netip.Addr{}, false, false
		}
		echo = pkt[ipv6NextHdrIndex] == protoICMPv6 && len(pkt) > ipv6HeaderLen && pkt[ipv6HeaderLen] == icmpv6Echo
		return netip.AddrFrom16([16]byte(pkt[ipv6DstOffset:])), echo, true
	}
	return netip.Addr{}, false, false
}

// fromHost steers a packet the host sent into the adapter.
func (s *state) fromHost(pkt []byte) verdict {
	dst, echo, ok := destination(pkt)
	switch {
	case !ok:
		return drop
	case dst.Is4():
		if echo || !CLATRange.Contains(dst) {
			return drop
		}
		return toStack
	case dst == s.service:
		return toStack
	case s.cfg.LocalNAT64.Contains(dst):
		// The stack would answer pings for hosts that do not exist.
		if echo {
			return drop
		}
		return toStack
	case dst.IsPrivate() && !s.cfg.LocalULA.Contains(dst):
		return toMesh
	}
	return drop // multicast, link-local, or an unused local address
}

// fromMesh steers a packet WireGuard decrypted. Peers can only reach this
// site's own prefixes, never use the host as a router to elsewhere.
func (s *state) fromMesh(pkt []byte, kernelNAT64 bool) verdict {
	dst, echo, ok := destination(pkt)
	switch {
	case !ok || dst.Is4():
		return drop
	case dst == s.service:
		return toStack
	case dst == s.cfg.LocalULA.Addr() && echo:
		// Answered here because Windows' firewall blocks echo requests by
		// default, which would make healthy tunnels look down.
		return toStack
	case s.cfg.LocalULA.Contains(dst):
		return toHost
	case s.cfg.LocalNAT64.Contains(dst):
		if kernelNAT64 {
			return toHost
		}
		if echo {
			return drop
		}
		return toStack
	}
	return drop
}

// fromStack steers a packet the userspace stack produced.
func (s *state) fromStack(pkt []byte) verdict {
	dst, _, ok := destination(pkt)
	switch {
	case !ok:
		return drop
	case dst.Is4():
		if dst == HostCLATAddr {
			return toHost
		}
		return drop
	case s.cfg.LocalULA.Contains(dst):
		return toHost
	case dst.IsPrivate() && !s.cfg.LocalNAT64.Contains(dst):
		return toMesh
	}
	return drop
}

func (n *Netstack) inject(pkt []byte) {
	proto := tcpip.NetworkProtocolNumber(header.IPv6ProtocolNumber)
	if pkt[0]>>4 == 4 {
		proto = header.IPv4ProtocolNumber
	}
	pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(pkt)}) // copies
	n.ep.InjectInbound(proto, pkb)
	pkb.DecRef()
}

func (n *Netstack) sendToMesh(pkt []byte) {
	select {
	case n.toMesh <- bytes.Clone(pkt):
	case <-n.ctx.Done():
	}
}

// pumpHost moves packets from the adapter to WireGuard or the stack.
func (n *Netstack) pumpHost() {
	defer n.wg.Done()
	batch := n.inner.BatchSize()
	bufs, sizes := make([][]byte, batch), make([]int, batch)
	for i := range bufs {
		bufs[i] = make([]byte, headroom+65535)
	}
	for {
		count, err := n.inner.Read(bufs, sizes, headroom)
		if s := n.state.Load(); s != nil {
			for i := range count {
				pkt := bufs[i][headroom : headroom+sizes[i]]
				switch s.fromHost(pkt) {
				case toMesh:
					n.sendToMesh(pkt)
				case toStack:
					n.inject(pkt)
				}
			}
		}
		if err != nil && !errors.Is(err, tun.ErrTooManySegments) {
			if n.ctx.Err() == nil && !errors.Is(err, os.ErrClosed) {
				n.log.Error("reading from adapter failed; data plane stopped", "err", err)
			}
			n.cancel() // makes Read return os.ErrClosed, which stops WireGuard
			return
		}
	}
}

// pumpStack moves packets from the userspace stack to the host or WireGuard.
func (n *Netstack) pumpStack() {
	defer n.wg.Done()
	buf := make([]byte, headroom+65535)
	for {
		pkb := n.ep.ReadContext(n.ctx)
		if pkb == nil {
			return
		}
		view := pkb.ToView()
		pkb.DecRef()
		size := copy(buf[headroom:], view.AsSlice())
		view.Release()
		s := n.state.Load()
		if s == nil {
			continue
		}
		pkt := buf[headroom : headroom+size]
		switch s.fromStack(pkt) {
		case toHost:
			if _, err := n.inner.Write([][]byte{buf[:headroom+size]}, headroom); err != nil && n.ctx.Err() == nil {
				n.log.Debug("write to adapter failed", "err", err)
			}
		case toMesh:
			n.sendToMesh(pkt)
		}
	}
}

// Read implements tun.Device: WireGuard collects packets to encrypt.
func (n *Netstack) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	var pkt []byte
	select {
	case <-n.ctx.Done():
		return 0, os.ErrClosed
	case pkt = <-n.toMesh:
	}
	for i := 0; ; {
		sizes[i] = copy(bufs[i][offset:], pkt)
		i++
		if i == len(bufs) {
			return i, nil
		}
		select {
		case pkt = <-n.toMesh:
		default:
			return i, nil
		}
	}
}

// Write implements tun.Device: WireGuard delivers decrypted packets.
func (n *Netstack) Write(bufs [][]byte, offset int) (int, error) {
	if n.ctx.Err() != nil {
		return 0, os.ErrClosed
	}
	s := n.state.Load()
	if s == nil {
		return len(bufs), nil
	}
	host := make([][]byte, 0, len(bufs))
	for _, b := range bufs {
		if len(b) <= offset {
			continue
		}
		switch s.fromMesh(b[offset:], n.kernel) {
		case toHost:
			host = append(host, b)
		case toStack:
			n.inject(b[offset:])
		}
	}
	if len(host) > 0 {
		if _, err := n.inner.Write(host, offset); err != nil {
			return 0, err
		}
	}
	return len(bufs), nil
}

// File, MTU, Name, Events and BatchSize complete tun.Device.
func (n *Netstack) File() *os.File           { return n.inner.File() }
func (n *Netstack) MTU() (int, error)        { return n.mtu, nil }
func (n *Netstack) Name() (string, error)    { return n.inner.Name() }
func (n *Netstack) Events() <-chan tun.Event { return n.inner.Events() }
func (n *Netstack) BatchSize() int           { return n.inner.BatchSize() }

// ---- translation ----

// upstream returns how to reach the IPv4 host behind dst, which is either in
// the local /96 or a synthetic CLAT address.
func (n *Netstack) upstream(dst netip.Addr, port uint16) (func(ctx context.Context, network string) (net.Conn, error), error) {
	s := n.state.Load()
	if s == nil {
		return nil, errForbidden
	}
	if dst.Is4() {
		target, ok := s.cfg.CLAT[dst]
		if !ok {
			return nil, fmt.Errorf("nat64: no service at %s", dst)
		}
		if !s.cfg.LocalNAT64.Contains(target) {
			// Another site's /96: send it there over WireGuard.
			remote := netip.AddrPortFrom(target, port)
			return func(ctx context.Context, network string) (net.Conn, error) {
				return n.dialMesh(ctx, network, s.service, remote)
			}, nil
		}
		dst = target
	}
	v4, err := Extract(s.cfg.LocalNAT64, dst)
	if err != nil {
		return nil, err
	}
	if !permitted(v4, s.cfg.AllowedIPv4, s.cfg.Services) {
		return nil, fmt.Errorf("%w: %s", errForbidden, v4)
	}
	address := net.JoinHostPort(v4.String(), strconv.Itoa(int(port)))
	return func(ctx context.Context, network string) (net.Conn, error) {
		return n.dialer.DialContext(ctx, network+"4", address)
	}, nil
}

func (n *Netstack) dialMesh(ctx context.Context, network string, from netip.Addr, to netip.AddrPort) (net.Conn, error) {
	local := tcpip.FullAddress{NIC: nicID, Addr: toTCPIP(from)}
	remote := tcpip.FullAddress{NIC: nicID, Addr: toTCPIP(to.Addr()), Port: to.Port()}
	if network == "udp" {
		c, err := gonet.DialUDP(n.stack, &local, &remote, ipv6.ProtocolNumber)
		if err != nil {
			return nil, err // avoid a typed nil in net.Conn
		}
		return c, nil
	}
	c, err := gonet.DialTCPWithBind(ctx, n.stack, local, remote, ipv6.ProtocolNumber)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// handleTCP runs in its own goroutine for each new connection. The upstream
// is dialled first, so a refused connection is refused to the client as well.
func (n *Netstack) handleTCP(r *tcp.ForwarderRequest) {
	id := r.ID()
	dst := fromTCPIP(id.LocalAddress)
	dial, err := n.upstream(dst, id.LocalPort)
	if err != nil {
		n.log.Debug("tcp connection refused", "dst", dst, "port", id.LocalPort, "err", err)
		r.Complete(true)
		return
	}
	ctx, cancel := context.WithTimeout(n.ctx, dialTimeout)
	up, err := dial(ctx, "tcp")
	cancel()
	if err != nil {
		n.log.Debug("tcp dial failed", "dst", dst, "port", id.LocalPort, "err", err)
		r.Complete(true)
		return
	}
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	r.Complete(false)
	if terr != nil {
		n.log.Debug("tcp accept failed", "dst", dst, "err", terr)
		up.Close()
		return
	}
	ep.SocketOptions().SetKeepAlive(true)
	relayTCP(n.ctx, gonet.NewTCPConn(&wq, ep), up)
}

type closeWriter interface{ CloseWrite() error }

// relayTCP copies both ways, passing on half-closes, until both sides finish.
func relayTCP(ctx context.Context, a, b net.Conn) {
	defer a.Close()
	defer b.Close()
	stop := context.AfterFunc(ctx, func() { a.Close(); b.Close() })
	defer stop()
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		defer func() { done <- struct{}{} }()
		if _, err := io.Copy(dst, src); err != nil {
			a.Close()
			b.Close()
			return
		}
		if cw, ok := dst.(closeWriter); ok {
			cw.CloseWrite()
		} else {
			dst.Close()
		}
	}
	go pipe(a, b)
	go pipe(b, a)
	<-done
	<-done
}

// handleUDP is called inline for the first packet of a flow. The endpoint must
// exist before it returns, or the flow's next packet would start a second one.
func (n *Netstack) handleUDP(r *udp.ForwarderRequest) {
	id := r.ID()
	dst := fromTCPIP(id.LocalAddress)
	dial, err := n.upstream(dst, id.LocalPort)
	if err != nil {
		n.log.Debug("udp flow dropped", "dst", dst, "port", id.LocalPort, "err", err)
		return
	}
	select {
	case n.udpFlows <- struct{}{}:
	default:
		n.log.Warn("udp flow dropped: too many active flows", "limit", maxUDPFlows)
		return
	}
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		<-n.udpFlows
		return
	}
	client := gonet.NewUDPConn(&wq, ep)
	go func() {
		defer func() { <-n.udpFlows }()
		defer client.Close()
		ctx, cancel := context.WithTimeout(n.ctx, dialTimeout)
		up, err := dial(ctx, "udp")
		cancel()
		if err != nil {
			n.log.Debug("udp dial failed", "dst", dst, "err", err)
			return
		}
		relayUDP(n.ctx, client, up, udpIdleTimeout)
	}()
}

// relayUDP copies datagrams both ways until neither side has sent for idle.
func relayUDP(ctx context.Context, a, b net.Conn, idle time.Duration) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	timer := time.AfterFunc(idle, cancel)
	defer timer.Stop()
	stop := context.AfterFunc(ctx, func() { a.Close(); b.Close() })
	defer stop()
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		defer func() { cancel(); done <- struct{}{} }()
		buf := make([]byte, 65535)
		for {
			size, err := src.Read(buf)
			if err != nil {
				return
			}
			timer.Reset(idle)
			if _, err := dst.Write(buf[:size]); err != nil {
				return
			}
		}
	}
	go pipe(a, b)
	go pipe(b, a)
	<-done
	<-done
	a.Close()
	b.Close()
}

// ---- services on the userspace stack ----

// ServiceAddr returns the stack's own address, or the zero Addr before the
// first Configure.
func (n *Netstack) ServiceAddr() netip.Addr {
	if s := n.state.Load(); s != nil {
		return s.service
	}
	return netip.Addr{}
}

// ListenTCP listens on the service address inside the userspace stack.
func (n *Netstack) ListenTCP(port uint16) (net.Listener, error) {
	l, err := gonet.ListenTCP(n.stack, tcpip.FullAddress{NIC: nicID, Addr: toTCPIP(n.ServiceAddr()), Port: port}, ipv6.ProtocolNumber)
	if err != nil {
		return nil, fmt.Errorf("nat64: listen tcp %d: %w", port, err)
	}
	return l, nil
}

// ListenUDP listens on the service address inside the userspace stack.
func (n *Netstack) ListenUDP(port uint16) (net.PacketConn, error) {
	c, err := gonet.DialUDP(n.stack, &tcpip.FullAddress{NIC: nicID, Addr: toTCPIP(n.ServiceAddr()), Port: port}, nil, ipv6.ProtocolNumber)
	if err != nil {
		return nil, fmt.Errorf("nat64: listen udp %d: %w", port, err)
	}
	return c, nil
}

// Ping sends an ICMPv6 echo request over the mesh and waits for the answer. It
// needs no privilege on the host.
func (n *Netstack) Ping(ctx context.Context, dst netip.Addr) (time.Duration, error) {
	src := n.ServiceAddr()
	if !src.IsValid() {
		return 0, errors.New("nat64: not configured")
	}
	var wq waiter.Queue
	ep, terr := n.stack.NewEndpoint(icmp.ProtocolNumber6, ipv6.ProtocolNumber, &wq)
	if terr != nil {
		return 0, fmt.Errorf("nat64: ping endpoint: %s", terr)
	}
	defer ep.Close()
	if terr := ep.Bind(tcpip.FullAddress{NIC: nicID, Addr: toTCPIP(src)}); terr != nil {
		return 0, fmt.Errorf("nat64: ping bind: %s", terr)
	}
	if terr := ep.Connect(tcpip.FullAddress{NIC: nicID, Addr: toTCPIP(dst)}); terr != nil {
		return 0, fmt.Errorf("nat64: ping %s: %s", dst, terr)
	}
	entry, readable := waiter.NewChannelEntry(waiter.ReadableEvents)
	wq.EventRegister(&entry)
	defer wq.EventUnregister(&entry)

	// type, code, checksum(2), ident(2), sequence(2), payload; the stack fills
	// in checksum and ident.
	msg := make([]byte, 24)
	msg[0] = icmpv6Echo
	binary.BigEndian.PutUint16(msg[6:], 1)
	start := time.Now()
	if _, terr := ep.Write(bytes.NewReader(msg), tcpip.WriteOptions{}); terr != nil {
		return 0, fmt.Errorf("nat64: ping %s: %s", dst, terr)
	}
	for {
		_, terr := ep.Read(io.Discard, tcpip.ReadOptions{})
		if terr == nil {
			return time.Since(start), nil
		}
		if _, wait := terr.(*tcpip.ErrWouldBlock); !wait {
			return 0, fmt.Errorf("nat64: ping %s: %s", dst, terr)
		}
		select {
		case <-readable:
		case <-ctx.Done():
			return 0, fmt.Errorf("nat64: ping %s: %w", dst, ctx.Err())
		case <-n.ctx.Done():
			return 0, os.ErrClosed
		}
	}
}

// DialMesh opens a connection over the mesh from the service address. network
// is "tcp" or "udp".
func (n *Netstack) DialMesh(ctx context.Context, network string, to netip.AddrPort) (net.Conn, error) {
	src := n.ServiceAddr()
	if !src.IsValid() {
		return nil, errors.New("nat64: not configured")
	}
	return n.dialMesh(ctx, network, src, to)
}

func toTCPIP(a netip.Addr) tcpip.Address { return tcpip.AddrFromSlice(a.AsSlice()) }

func fromTCPIP(a tcpip.Address) netip.Addr {
	addr, _ := netip.AddrFromSlice(a.AsSlice())
	return addr
}
