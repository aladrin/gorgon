package l2switch

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// MaxWireFrameBytes bounds 32-bit length prefixes accepted on QEMU socket streams.
	MaxWireFrameBytes = 65536
	minEthernetBytes  = 14
	defaultFDBTTL     = 5 * time.Minute
	portQueueDepth    = 4096
	frameOverhead     = 38 // 14B Ethernet + up to two 4B VLAN tags + 16B headroom
)

// ChaosRule defines rootless userland L2 fault injection for a network or named endpoint.
type ChaosRule struct {
	DelayMs       int      `json:"delay_ms,omitempty"`
	JitterMs      int      `json:"jitter_ms,omitempty"`
	LossPct       float64  `json:"loss_pct,omitempty"`
	DropTCPPorts  []uint16 `json:"drop_tcp_ports,omitempty"`
	DropUDPPorts  []uint16 `json:"drop_udp_ports,omitempty"`
	DropMulticast bool     `json:"drop_multicast,omitempty"`
	LinkDown      bool     `json:"link_down,omitempty"`
}

// IsZero reports whether the rule performs no impairment.
func (r ChaosRule) IsZero() bool {
	return r.DelayMs <= 0 &&
		r.JitterMs <= 0 &&
		r.LossPct <= 0 &&
		len(r.DropTCPPorts) == 0 &&
		len(r.DropUDPPorts) == 0 &&
		!r.DropMulticast &&
		!r.LinkDown
}

// EndpointStats reports counters and connection status for a named or ad-hoc switch port.
type EndpointStats struct {
	Name            string        `json:"name"`
	ListenAddr      string        `json:"listen_addr,omitempty"`
	Connected       bool          `json:"connected"`
	FromGuestFrames uint64        `json:"from_guest_frames"`
	FromGuestBytes  uint64        `json:"from_guest_bytes"`
	ToGuestFrames   uint64        `json:"to_guest_frames"`
	ToGuestBytes    uint64        `json:"to_guest_bytes"`
	ChaosDrops      uint64        `json:"chaos_drops"`
	QueueDrops      uint64        `json:"queue_drops"`
	Proto           ProtoCounters `json:"proto"`
	Chaos           ChaosRule     `json:"chaos,omitempty"`
}

// FabricStats reports counters, learned MAC count, active PCAP file, and endpoints for one isolated L2 network.
type FabricStats struct {
	Network         string          `json:"network"`
	MTU             int             `json:"mtu"`
	SharedListen    string          `json:"shared_listen"`
	LearnedMACs     int             `json:"learned_macs"`
	PCAPPath        string          `json:"pcap_path,omitempty"`
	IngressFrames   uint64          `json:"ingress_frames"`
	IngressBytes    uint64          `json:"ingress_bytes"`
	ForwardedFrames uint64          `json:"forwarded_frames"`
	ForwardedBytes  uint64          `json:"forwarded_bytes"`
	BroadcastFrames uint64          `json:"broadcast_frames"`
	MulticastFrames uint64          `json:"multicast_frames"`
	OversizeDrops   uint64          `json:"oversize_drops"`
	ChaosDrops      uint64          `json:"chaos_drops"`
	Proto           ProtoCounters   `json:"proto"`
	Chaos           ChaosRule       `json:"chaos,omitempty"`
	Endpoints       []EndpointStats `json:"endpoints,omitempty"`
}

type fdbEntry struct {
	port      *switchPort
	updatedAt time.Time
}

type delayedFrame struct {
	deliverAt time.Time
	frame     []byte
}

// Switch manages one or more isolated L2 broadcast/MAC-learning networks inside a single rootless process.
type Switch struct {
	mu        sync.RWMutex
	fabrics   map[string]*Fabric
	startedAt time.Time
	closed    bool
}

// NewSwitch constructs a new multi-network userland L2 switch.
func NewSwitch() *Switch {
	return &Switch{
		fabrics:   make(map[string]*Fabric),
		startedAt: time.Now().UTC(),
	}
}

// EnsureNetwork creates or returns an isolated L2 fabric with the requested MTU (default 1500; supports 9000+ jumbo).
func (s *Switch) EnsureNetwork(name string, mtu int) (*Fabric, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("l2switch: network name is required")
	}
	if mtu <= 0 {
		mtu = 1500
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errors.New("l2switch: switch is closed")
	}
	if f, ok := s.fabrics[name]; ok {
		f.SetMTU(mtu)
		return f, nil
	}
	f, err := newFabric(name, mtu)
	if err != nil {
		return nil, err
	}
	s.fabrics[name] = f
	return f, nil
}

// GetNetwork looks up an existing L2 fabric by name.
func (s *Switch) GetNetwork(name string) (*Fabric, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	f, ok := s.fabrics[name]
	return f, ok
}

// Stats returns a snapshot of all (or one named) L2 fabrics, optionally zeroing counters after snapshot.
func (s *Switch) Stats(network string, reset bool) ([]FabricStats, error) {
	s.mu.RLock()
	var targets []*Fabric
	if strings.TrimSpace(network) != "" {
		f, ok := s.fabrics[network]
		if !ok {
			s.mu.RUnlock()
			return nil, fmt.Errorf("l2switch: unknown network %q", network)
		}
		targets = []*Fabric{f}
	} else {
		names := make([]string, 0, len(s.fabrics))
		for n := range s.fabrics {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			targets = append(targets, s.fabrics[n])
		}
	}
	s.mu.RUnlock()

	out := make([]FabricStats, 0, len(targets))
	for _, f := range targets {
		out = append(out, f.Stats(reset))
	}
	return out, nil
}

// ClearAllChaos removes all active chaos rules across every fabric and endpoint.
func (s *Switch) ClearAllChaos() {
	s.mu.RLock()
	targets := make([]*Fabric, 0, len(s.fabrics))
	for _, f := range s.fabrics {
		targets = append(targets, f)
	}
	s.mu.RUnlock()

	for _, f := range targets {
		f.ClearChaos("")
	}
}

// Close shuts down all fabrics, listeners, active QEMU port sockets, and PCAP writers.
func (s *Switch) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	targets := make([]*Fabric, 0, len(s.fabrics))
	for _, f := range s.fabrics {
		targets = append(targets, f)
	}
	s.mu.Unlock()

	var firstErr error
	for _, f := range targets {
		if err := f.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Fabric is one isolated virtual L2 Ethernet switch domain.
type Fabric struct {
	name       string
	sharedLn   net.Listener
	sharedAddr string

	mu          sync.Mutex
	mtu         int
	closed      bool
	adhocSeq    int
	rng         *rand.Rand
	fdb         map[[6]byte]fdbEntry
	namedSlots  map[string]*endpointSlot
	activePorts map[*switchPort]struct{}
	pcap        *PCAPWriter
	chaos       ChaosRule

	ingressFrames   uint64
	ingressBytes    uint64
	forwardedFrames uint64
	forwardedBytes  uint64
	broadcastFrames uint64
	multicastFrames uint64
	oversizeDrops   uint64
	chaosDrops      uint64
	proto           ProtoCounters

	wg sync.WaitGroup
}

type endpointSlot struct {
	name       string
	ln         net.Listener
	listenAddr string
	active     *switchPort
	chaos      ChaosRule

	fromGuestFrames uint64
	fromGuestBytes  uint64
	toGuestFrames   uint64
	toGuestBytes    uint64
	chaosDrops      uint64
	queueDrops      uint64
	proto           ProtoCounters
}

type switchPort struct {
	fabric  *Fabric
	slot    *endpointSlot
	name    string
	conn    net.Conn
	sendCh  chan []byte
	delayCh chan delayedFrame
	done    chan struct{}
	once    sync.Once
}

func newFabric(name string, mtu int) (*Fabric, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	f := &Fabric{
		name:        name,
		sharedLn:    ln,
		sharedAddr:  ln.Addr().String(),
		mtu:         mtu,
		rng:         rand.New(rand.NewSource(time.Now().UnixNano())),
		fdb:         make(map[[6]byte]fdbEntry),
		namedSlots:  make(map[string]*endpointSlot),
		activePorts: make(map[*switchPort]struct{}),
	}
	f.wg.Add(1)
	go f.acceptSharedLoop()
	return f, nil
}

// Name returns the L2 network identifier.
func (f *Fabric) Name() string { return f.name }

// SharedListenAddr returns the shared 127.0.0.1:port listener for QEMU `-netdev socket,connect=...`.
func (f *Fabric) SharedListenAddr() string { return f.sharedAddr }

// SetMTU updates the fabric's L2 payload MTU ceiling (taking the higher value if raised).
func (f *Fabric) SetMTU(mtu int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if mtu > 0 && mtu > f.mtu {
		f.mtu = mtu
	}
}

// EnsureEndpoint allocates or returns a dedicated 127.0.0.1:port listener bound to endpointName
// so `qemu-system-*` reconnects to the exact same named port across guest reloads and CARP failovers.
func (f *Fabric) EnsureEndpoint(endpointName string) (string, error) {
	endpointName = strings.TrimSpace(endpointName)
	if endpointName == "" {
		return "", errors.New("l2switch: endpoint name is required")
	}

	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return "", errors.New("l2switch: fabric closed")
	}
	if slot, ok := f.namedSlots[endpointName]; ok {
		addr := slot.listenAddr
		f.mu.Unlock()
		return addr, nil
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		f.mu.Unlock()
		return "", err
	}
	slot := &endpointSlot{
		name:       endpointName,
		ln:         ln,
		listenAddr: ln.Addr().String(),
	}
	f.namedSlots[endpointName] = slot
	f.wg.Add(1)
	f.mu.Unlock()

	go f.acceptDedicatedLoop(slot)
	return slot.listenAddr, nil
}

// SetChaos installs or replaces a chaos rule on the entire fabric (if endpoint=="") or on a named endpoint.
func (f *Fabric) SetChaos(endpoint string, rule ChaosRule) error {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint != "" {
		if _, err := f.EnsureEndpoint(endpoint); err != nil {
			return err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if endpoint == "" {
		f.chaos = cloneChaosRule(rule)
		return nil
	}
	slot := f.namedSlots[endpoint]
	slot.chaos = cloneChaosRule(rule)
	return nil
}

// ClearChaos clears chaos rules on a named endpoint, or on both the fabric and all endpoints if endpoint=="".
func (f *Fabric) ClearChaos(endpoint string) {
	endpoint = strings.TrimSpace(endpoint)
	f.mu.Lock()
	defer f.mu.Unlock()
	if endpoint != "" {
		if slot, ok := f.namedSlots[endpoint]; ok {
			slot.chaos = ChaosRule{}
		}
		return
	}
	f.chaos = ChaosRule{}
	for _, slot := range f.namedSlots {
		slot.chaos = ChaosRule{}
	}
}

// StartPCAP begins writing all switched frames on this fabric to a standard libpcap file at path.
func (f *Fabric) StartPCAP(path string) error {
	w, err := OpenPCAPWriter(path)
	if err != nil {
		return err
	}
	f.mu.Lock()
	old := f.pcap
	f.pcap = w
	f.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	return nil
}

// StopPCAP flushes and closes any active libpcap capture on this fabric.
func (f *Fabric) StopPCAP() error {
	f.mu.Lock()
	old := f.pcap
	f.pcap = nil
	f.mu.Unlock()
	if old != nil {
		return old.Close()
	}
	return nil
}

// Stats returns an atomic counter snapshot for this fabric and its endpoints.
func (f *Fabric) Stats(reset bool) FabricStats {
	f.mu.Lock()
	defer f.mu.Unlock()

	now := time.Now()
	liveMACs := 0
	for mac, ent := range f.fdb {
		if now.Sub(ent.updatedAt) > defaultFDBTTL {
			delete(f.fdb, mac)
			continue
		}
		if _, ok := f.activePorts[ent.port]; !ok {
			delete(f.fdb, mac)
			continue
		}
		liveMACs++
	}

	var pcapPath string
	if f.pcap != nil {
		pcapPath = f.pcap.Path()
		_ = f.pcap.Flush()
	}

	slotNames := make([]string, 0, len(f.namedSlots))
	for n := range f.namedSlots {
		slotNames = append(slotNames, n)
	}
	sort.Strings(slotNames)

	eps := make([]EndpointStats, 0, len(slotNames))
	for _, n := range slotNames {
		sl := f.namedSlots[n]
		eps = append(eps, EndpointStats{
			Name:            sl.name,
			ListenAddr:      sl.listenAddr,
			Connected:       sl.active != nil,
			FromGuestFrames: sl.fromGuestFrames,
			FromGuestBytes:  sl.fromGuestBytes,
			ToGuestFrames:   sl.toGuestFrames,
			ToGuestBytes:    sl.toGuestBytes,
			ChaosDrops:      sl.chaosDrops,
			QueueDrops:      sl.queueDrops,
			Proto:           sl.proto,
			Chaos:           cloneChaosRule(sl.chaos),
		})
		if reset {
			sl.fromGuestFrames = 0
			sl.fromGuestBytes = 0
			sl.toGuestFrames = 0
			sl.toGuestBytes = 0
			sl.chaosDrops = 0
			sl.queueDrops = 0
			sl.proto = ProtoCounters{}
		}
	}

	st := FabricStats{
		Network:         f.name,
		MTU:             f.mtu,
		SharedListen:    f.sharedAddr,
		LearnedMACs:     liveMACs,
		PCAPPath:        pcapPath,
		IngressFrames:   f.ingressFrames,
		IngressBytes:    f.ingressBytes,
		ForwardedFrames: f.forwardedFrames,
		ForwardedBytes:  f.forwardedBytes,
		BroadcastFrames: f.broadcastFrames,
		MulticastFrames: f.multicastFrames,
		OversizeDrops:   f.oversizeDrops,
		ChaosDrops:      f.chaosDrops,
		Proto:           f.proto,
		Chaos:           cloneChaosRule(f.chaos),
		Endpoints:       eps,
	}

	if reset {
		f.ingressFrames = 0
		f.ingressBytes = 0
		f.forwardedFrames = 0
		f.forwardedBytes = 0
		f.broadcastFrames = 0
		f.multicastFrames = 0
		f.oversizeDrops = 0
		f.chaosDrops = 0
		f.proto = ProtoCounters{}
	}
	return st
}

// Close shuts down the fabric's listeners, active connections, and PCAP sink.
func (f *Fabric) Close() error {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return nil
	}
	f.closed = true
	_ = f.sharedLn.Close()
	for _, sl := range f.namedSlots {
		if sl.ln != nil {
			_ = sl.ln.Close()
		}
	}
	ports := make([]*switchPort, 0, len(f.activePorts))
	for p := range f.activePorts {
		ports = append(ports, p)
	}
	pcapW := f.pcap
	f.pcap = nil
	f.mu.Unlock()

	for _, p := range ports {
		p.close()
	}
	f.wg.Wait()
	if pcapW != nil {
		return pcapW.Close()
	}
	return nil
}

func (f *Fabric) acceptSharedLoop() {
	defer f.wg.Done()
	for {
		conn, err := f.sharedLn.Accept()
		if err != nil {
			return
		}
		f.mu.Lock()
		if f.closed {
			f.mu.Unlock()
			_ = conn.Close()
			return
		}
		f.adhocSeq++
		name := fmt.Sprintf("adhoc-%d", f.adhocSeq)
		slot := &endpointSlot{name: name}
		f.namedSlots[name] = slot
		p := f.attachPortLocked(slot, conn)
		f.mu.Unlock()

		f.startPortWorkers(p)
	}
}

func (f *Fabric) acceptDedicatedLoop(slot *endpointSlot) {
	defer f.wg.Done()
	for {
		conn, err := slot.ln.Accept()
		if err != nil {
			return
		}
		f.mu.Lock()
		if f.closed {
			f.mu.Unlock()
			_ = conn.Close()
			return
		}
		prev := slot.active
		p := f.attachPortLocked(slot, conn)
		f.mu.Unlock()

		if prev != nil {
			prev.close()
		}
		f.startPortWorkers(p)
	}
}

func (f *Fabric) attachPortLocked(slot *endpointSlot, conn net.Conn) *switchPort {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	p := &switchPort{
		fabric:  f,
		slot:    slot,
		name:    slot.name,
		conn:    conn,
		sendCh:  make(chan []byte, portQueueDepth),
		delayCh: make(chan delayedFrame, portQueueDepth),
		done:    make(chan struct{}),
	}
	slot.active = p
	f.activePorts[p] = struct{}{}
	return p
}

func (f *Fabric) startPortWorkers(p *switchPort) {
	f.wg.Add(3)
	go func() {
		defer f.wg.Done()
		p.writeLoop()
	}()
	go func() {
		defer f.wg.Done()
		p.delayLoop()
	}()
	go func() {
		defer f.wg.Done()
		p.readLoop()
	}()
}

func (f *Fabric) detachPort(p *switchPort) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.activePorts, p)
	if p.slot != nil && p.slot.active == p {
		p.slot.active = nil
	}
	for mac, ent := range f.fdb {
		if ent.port == p {
			delete(f.fdb, mac)
		}
	}
}

type forwardDecision struct {
	target *switchPort
	delay  time.Duration
}

func (f *Fabric) handleIngress(src *switchPort, frame []byte) {
	now := time.Now()
	meta, ok := DissectFrame(frame)
	if !ok {
		return
	}

	f.mu.Lock()
	maxAllowed := f.mtu + frameOverhead
	if len(frame) > maxAllowed {
		f.oversizeDrops++
		f.mu.Unlock()
		return
	}

	f.ingressFrames++
	f.ingressBytes += uint64(len(frame))
	f.proto.record(meta, len(frame))
	if src.slot != nil {
		src.slot.fromGuestFrames++
		src.slot.fromGuestBytes += uint64(len(frame))
		src.slot.proto.record(meta, len(frame))
	}
	if meta.IsBroadcast {
		f.broadcastFrames++
	} else if meta.IsMulticast {
		f.multicastFrames++
	}

	// Update FDB immediately so OpenBSD CARP virtual MACs (00:00:5e:00:01:xx) migrate in 0 ms on failover.
	if isLearnableUnicastMAC(meta.SrcMAC) {
		f.fdb[meta.SrcMAC] = fdbEntry{port: src, updatedAt: now}
	}

	pcapW := f.pcap

	// Evaluate fabric-wide and ingress-endpoint chaos rules.
	var srcChaos ChaosRule
	if src.slot != nil {
		srcChaos = src.slot.chaos
	}
	dropIngress, ingressDelay := f.evalChaosLocked(f.chaos, meta)
	if !dropIngress && !srcChaos.IsZero() {
		d2, del2 := f.evalChaosLocked(srcChaos, meta)
		dropIngress = d2
		ingressDelay += del2
	}
	if dropIngress {
		f.chaosDrops++
		if src.slot != nil {
			src.slot.chaosDrops++
		}
		f.mu.Unlock()
		if pcapW != nil {
			_ = pcapW.WriteFrame(now, frame)
		}
		return
	}

	// Select destination port(s): unicast FDB hit or flood across other active ports.
	var candidates []*switchPort
	if !meta.IsBroadcast && !meta.IsMulticast {
		if ent, hit := f.fdb[meta.DstMAC]; hit && now.Sub(ent.updatedAt) <= defaultFDBTTL {
			if _, alive := f.activePorts[ent.port]; alive {
				if ent.port == src {
					f.mu.Unlock()
					if pcapW != nil {
						_ = pcapW.WriteFrame(now, frame)
					}
					return
				}
				candidates = []*switchPort{ent.port}
			} else {
				delete(f.fdb, meta.DstMAC)
			}
		}
	}
	if len(candidates) == 0 {
		candidates = make([]*switchPort, 0, len(f.activePorts))
		for p := range f.activePorts {
			if p != src {
				candidates = append(candidates, p)
			}
		}
	}

	decisions := make([]forwardDecision, 0, len(candidates))
	for _, dst := range candidates {
		var dstDelay time.Duration
		if dst.slot != nil && !dst.slot.chaos.IsZero() {
			dropEgress, egDelay := f.evalChaosLocked(dst.slot.chaos, meta)
			if dropEgress {
				f.chaosDrops++
				dst.slot.chaosDrops++
				continue
			}
			dstDelay = egDelay
		}
		f.forwardedFrames++
		f.forwardedBytes += uint64(len(frame))
		if dst.slot != nil {
			dst.slot.toGuestFrames++
			dst.slot.toGuestBytes += uint64(len(frame))
		}
		decisions = append(decisions, forwardDecision{
			target: dst,
			delay:  ingressDelay + dstDelay,
		})
	}
	f.mu.Unlock()

	if pcapW != nil {
		_ = pcapW.WriteFrame(now, frame)
	}

	for _, d := range decisions {
		if d.delay > 0 {
			d.target.enqueueDelayed(frame, now.Add(d.delay))
		} else {
			d.target.enqueue(frame)
		}
	}
}

func (f *Fabric) evalChaosLocked(rule ChaosRule, meta PacketMeta) (drop bool, delay time.Duration) {
	if rule.IsZero() {
		return false, 0
	}
	if rule.LinkDown {
		return true, 0
	}
	if rule.DropMulticast && meta.IsMulticast {
		return true, 0
	}
	if meta.IPProto == ipProtoTCP && len(rule.DropTCPPorts) > 0 {
		for _, pt := range rule.DropTCPPorts {
			if meta.SrcPort == pt || meta.DstPort == pt {
				return true, 0
			}
		}
	}
	if meta.IPProto == ipProtoUDP && len(rule.DropUDPPorts) > 0 {
		for _, pt := range rule.DropUDPPorts {
			if meta.SrcPort == pt || meta.DstPort == pt {
				return true, 0
			}
		}
	}
	if rule.LossPct > 0 {
		if rule.LossPct >= 100.0 || f.rng.Float64()*100.0 < rule.LossPct {
			return true, 0
		}
	}
	if rule.DelayMs > 0 {
		ms := rule.DelayMs
		if rule.JitterMs > 0 {
			ms += f.rng.Intn(2*rule.JitterMs+1) - rule.JitterMs
			if ms < 0 {
				ms = 0
			}
		}
		delay = time.Duration(ms) * time.Millisecond
	}
	return false, delay
}

func (p *switchPort) close() {
	p.once.Do(func() {
		close(p.done)
		_ = p.conn.Close()
		p.fabric.detachPort(p)
	})
}

func (p *switchPort) enqueue(frame []byte) {
	select {
	case <-p.done:
		return
	default:
	}
	select {
	case p.sendCh <- frame:
	case <-p.done:
	default:
		if p.slot != nil {
			p.fabric.mu.Lock()
			p.slot.queueDrops++
			p.fabric.mu.Unlock()
		}
	}
}

func (p *switchPort) enqueueDelayed(frame []byte, deliverAt time.Time) {
	select {
	case <-p.done:
		return
	default:
	}
	select {
	case p.delayCh <- delayedFrame{deliverAt: deliverAt, frame: frame}:
	case <-p.done:
	default:
		if p.slot != nil {
			p.fabric.mu.Lock()
			p.slot.queueDrops++
			p.fabric.mu.Unlock()
		}
	}
}

func (p *switchPort) delayLoop() {
	for {
		select {
		case <-p.done:
			return
		case item := <-p.delayCh:
			wait := time.Until(item.deliverAt)
			if wait > 0 {
				timer := time.NewTimer(wait)
				select {
				case <-p.done:
					timer.Stop()
					return
				case <-timer.C:
				}
			}
			p.enqueue(item.frame)
		}
	}
}

func (p *switchPort) writeLoop() {
	var hdr [4]byte
	for {
		select {
		case <-p.done:
			return
		case frame := <-p.sendCh:
			binary.BigEndian.PutUint32(hdr[:], uint32(len(frame)))
			if err := writeAll(p.conn, hdr[:]); err != nil {
				p.close()
				return
			}
			if err := writeAll(p.conn, frame); err != nil {
				p.close()
				return
			}
		}
	}
}

func (p *switchPort) readLoop() {
	defer p.close()
	var hdr [4]byte
	for {
		if _, err := io.ReadFull(p.conn, hdr[:]); err != nil {
			return
		}
		frameLen := binary.BigEndian.Uint32(hdr[:])
		if frameLen == 0 || frameLen > MaxWireFrameBytes {
			return
		}
		frame := make([]byte, int(frameLen))
		if _, err := io.ReadFull(p.conn, frame); err != nil {
			return
		}
		if len(frame) < minEthernetBytes {
			continue
		}
		p.fabric.handleIngress(p, frame)
	}
}

func writeAll(w io.Writer, buf []byte) error {
	for len(buf) > 0 {
		n, err := w.Write(buf)
		if err != nil {
			return err
		}
		buf = buf[n:]
	}
	return nil
}

func cloneChaosRule(r ChaosRule) ChaosRule {
	out := r
	if len(r.DropTCPPorts) > 0 {
		out.DropTCPPorts = append([]uint16(nil), r.DropTCPPorts...)
	}
	if len(r.DropUDPPorts) > 0 {
		out.DropUDPPorts = append([]uint16(nil), r.DropUDPPorts...)
	}
	return out
}
