package l2switch

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func buildTestIPv4Frame(dstMAC, srcMAC [6]byte, proto uint8, srcPort, dstPort uint16, payloadSize int) []byte {
	l4Hdr := 0
	switch proto {
	case ipProtoTCP:
		l4Hdr = 20
	case ipProtoUDP:
		l4Hdr = 8
	}
	ipTotal := 20 + l4Hdr + payloadSize
	frame := make([]byte, 14+ipTotal)
	copy(frame[0:6], dstMAC[:])
	copy(frame[6:12], srcMAC[:])
	binary.BigEndian.PutUint16(frame[12:14], etherTypeIPv4)

	ip := frame[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipTotal))
	ip[8] = 64
	ip[9] = proto
	copy(ip[12:16], []byte{10, 240, 101, 2})
	copy(ip[16:20], []byte{10, 240, 101, 5})

	if l4Hdr > 0 {
		l4 := ip[20:]
		binary.BigEndian.PutUint16(l4[0:2], srcPort)
		binary.BigEndian.PutUint16(l4[2:4], dstPort)
	}
	for i := 14 + 20 + l4Hdr; i < len(frame); i++ {
		frame[i] = byte(i & 0xff)
	}
	return frame
}

func buildTestARPFrame(dstMAC, srcMAC [6]byte) []byte {
	frame := make([]byte, 42)
	copy(frame[0:6], dstMAC[:])
	copy(frame[6:12], srcMAC[:])
	binary.BigEndian.PutUint16(frame[12:14], etherTypeARP)
	return frame
}

func sendQEMUFrame(t *testing.T, conn net.Conn, frame []byte) {
	t.Helper()
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(frame)))
	if err := writeAll(conn, hdr[:]); err != nil {
		t.Fatalf("sendQEMUFrame header: %v", err)
	}
	if err := writeAll(conn, frame); err != nil {
		t.Fatalf("sendQEMUFrame body: %v", err)
	}
}

func recvQEMUFrame(t *testing.T, conn net.Conn, timeout time.Duration) ([]byte, bool) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, false
	}
	n := binary.BigEndian.Uint32(hdr[:])
	buf := make([]byte, int(n))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("recvQEMUFrame truncated body: %v", err)
	}
	return buf, true
}

func TestL2SwitchMACLearningCARPFailoverJumboChaosAndPCAP(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "gorgon-l2-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })

	sockPath := filepath.Join(sockDir, "control.sock")
	pcapPath := filepath.Join(sockDir, "lab-lan.pcap")

	sw := NewSwitch()
	srv, err := StartControlServer(sw, sockPath)
	if err != nil {
		t.Fatalf("StartControlServer: %v", err)
	}
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cli := NewControlClient(sockPath)

	// Provision MTU 9000 jumbo network with 3 dedicated VM endpoints.
	addrCtrl, err := cli.EnsureEndpoint(ctx, "lab-lan", "ctrl-sim", 9000)
	if err != nil {
		t.Fatalf("EnsureEndpoint ctrl-sim: %v", err)
	}
	addrRtr1, err := cli.EnsureEndpoint(ctx, "lab-lan", "carp-rtr-01", 9000)
	if err != nil {
		t.Fatalf("EnsureEndpoint carp-rtr-01: %v", err)
	}
	addrRtr2, err := cli.EnsureEndpoint(ctx, "lab-lan", "carp-rtr-02", 9000)
	if err != nil {
		t.Fatalf("EnsureEndpoint carp-rtr-02: %v", err)
	}

	if err := cli.StartPCAP(ctx, "lab-lan", pcapPath); err != nil {
		t.Fatalf("StartPCAP: %v", err)
	}

	cCtrl, err := net.Dial("tcp", addrCtrl)
	if err != nil {
		t.Fatal(err)
	}
	defer cCtrl.Close()

	cRtr1, err := net.Dial("tcp", addrRtr1)
	if err != nil {
		t.Fatal(err)
	}
	defer cRtr1.Close()

	cRtr2, err := net.Dial("tcp", addrRtr2)
	if err != nil {
		t.Fatal(err)
	}
	defer cRtr2.Close()

	// Give accept loops a brief moment to register all 3 endpoints before flooding.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st, err := cli.Stats(ctx, "lab-lan", false)
		if err == nil && len(st) == 1 && len(st[0].Endpoints) == 3 &&
			st[0].Endpoints[0].Connected && st[0].Endpoints[1].Connected && st[0].Endpoints[2].Connected {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	macCtrl := [6]byte{0x52, 0x54, 0x00, 0x01, 0x00, 0x05}
	macRtr1 := [6]byte{0x52, 0x54, 0x00, 0x01, 0x00, 0x01}
	macRtr2 := [6]byte{0x52, 0x54, 0x00, 0x01, 0x00, 0x02}
	macCARPVIP := [6]byte{0x00, 0x00, 0x5e, 0x00, 0x01, 0x01}
	macCARPMcast := [6]byte{0x01, 0x00, 0x5e, 0x00, 0x00, 0x12}
	macBcast := [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

	// 1. Seed MAC learning for ctrl-sim and carp-rtr-01 (plus CARP virtual MAC on rtr-01).
	arpCtrl := buildTestARPFrame(macBcast, macCtrl)
	sendQEMUFrame(t, cCtrl, arpCtrl)
	if _, ok := recvQEMUFrame(t, cRtr1, time.Second); !ok {
		t.Fatalf("rtr1 missed ARP broadcast from ctrl")
	}
	if _, ok := recvQEMUFrame(t, cRtr2, time.Second); !ok {
		t.Fatalf("rtr2 missed ARP broadcast from ctrl")
	}

	carpAdv1 := buildTestIPv4Frame(macCARPMcast, macCARPVIP, ipProtoCARP, 0, 0, 36)
	sendQEMUFrame(t, cRtr1, carpAdv1)
	if _, ok := recvQEMUFrame(t, cCtrl, time.Second); !ok {
		t.Fatalf("ctrl missed CARP multicast from rtr1")
	}
	if _, ok := recvQEMUFrame(t, cRtr2, time.Second); !ok {
		t.Fatalf("rtr2 missed CARP multicast from rtr1")
	}

	// Unicast to CARP VIP must land ONLY on rtr1 (not leaked to rtr2).
	meshFrame := buildTestIPv4Frame(macCARPVIP, macCtrl, ipProtoTCP, 50123, 9944, 512)
	sendQEMUFrame(t, cCtrl, meshFrame)
	if got, ok := recvQEMUFrame(t, cRtr1, time.Second); !ok || !bytes.Equal(got, meshFrame) {
		t.Fatalf("rtr1 did not receive unicast mesh frame to CARP VIP")
	}
	if _, ok := recvQEMUFrame(t, cRtr2, 40*time.Millisecond); ok {
		t.Fatalf("unicast frame to learned CARP VIP leaked to rtr2")
	}

	// 2. Simulate CARP failover: rtr2 promotes to MASTER and emits advertisement from macCARPVIP.
	carpAdv2 := buildTestIPv4Frame(macCARPMcast, macCARPVIP, ipProtoCARP, 0, 0, 36)
	sendQEMUFrame(t, cRtr2, carpAdv2)
	_, _ = recvQEMUFrame(t, cCtrl, time.Second)
	_, _ = recvQEMUFrame(t, cRtr1, time.Second)

	// Immediately send another unicast frame to macCARPVIP -> must now arrive on rtr2 (0 ms FDB migration).
	sendQEMUFrame(t, cCtrl, meshFrame)
	if got, ok := recvQEMUFrame(t, cRtr2, time.Second); !ok || !bytes.Equal(got, meshFrame) {
		t.Fatalf("rtr2 did not receive unicast frame after CARP virtual MAC failover")
	}
	if _, ok := recvQEMUFrame(t, cRtr1, 40*time.Millisecond); ok {
		t.Fatalf("rtr1 received stale CARP VIP traffic after failover to rtr2")
	}

	// 3. Verify MTU 9000 jumbo RoCEv2 (UDP/4791) frame passes intact.
	sendQEMUFrame(t, cRtr1, buildTestARPFrame(macBcast, macRtr1))
	_, _ = recvQEMUFrame(t, cCtrl, time.Second)
	_, _ = recvQEMUFrame(t, cRtr2, time.Second)

	jumboRoCE := buildTestIPv4Frame(macRtr1, macCtrl, ipProtoUDP, 55000, 4791, 8800)
	sendQEMUFrame(t, cCtrl, jumboRoCE)
	if got, ok := recvQEMUFrame(t, cRtr1, time.Second); !ok || len(got) != len(jumboRoCE) {
		t.Fatalf("jumbo 8842B RoCEv2 frame failed: ok=%v len=%d", ok, len(got))
	}

	// 4. Chaos test: block TCP/9944 and non-broadcast multicast on rtr1, while keeping TCP/22 and ARP alive.
	if err := cli.SetChaos(ctx, "lab-lan", "carp-rtr-01", ChaosRule{
		DropTCPPorts:  []uint16{9944},
		DropMulticast: true,
	}); err != nil {
		t.Fatalf("SetChaos: %v", err)
	}

	blocked9944 := buildTestIPv4Frame(macRtr1, macCtrl, ipProtoTCP, 51000, 9944, 64)
	sendQEMUFrame(t, cCtrl, blocked9944)
	if _, ok := recvQEMUFrame(t, cRtr1, 50*time.Millisecond); ok {
		t.Fatalf("expected TCP/9944 frame to be dropped by chaos rule")
	}

	ssh22 := buildTestIPv4Frame(macRtr1, macCtrl, ipProtoTCP, 51001, 22, 64)
	sendQEMUFrame(t, cCtrl, ssh22)
	if _, ok := recvQEMUFrame(t, cRtr1, time.Second); !ok {
		t.Fatalf("expected TCP/22 SSH fallback frame to pass while TCP/9944 is dropped")
	}

	// Multicast from rtr1 must drop, whereas ARP broadcast from rtr1 must still pass.
	sendQEMUFrame(t, cRtr1, buildTestIPv4Frame(macCARPMcast, macRtr1, ipProtoCARP, 0, 0, 36))
	if _, ok := recvQEMUFrame(t, cCtrl, 50*time.Millisecond); ok {
		t.Fatalf("expected non-broadcast multicast from rtr1 to be dropped under DropMulticast")
	}
	sendQEMUFrame(t, cRtr1, buildTestARPFrame(macBcast, macRtr1))
	if _, ok := recvQEMUFrame(t, cCtrl, time.Second); !ok {
		t.Fatalf("expected ARP broadcast to pass even when DropMulticast=true")
	}
	_, _ = recvQEMUFrame(t, cRtr2, time.Second)

	// 5. Chaos latency isolation: 70ms delay on rtr2 must not delay frames to healthy rtr1.
	if err := cli.ClearChaos(ctx, "lab-lan", ""); err != nil {
		t.Fatal(err)
	}
	sendQEMUFrame(t, cRtr2, buildTestARPFrame(macBcast, macRtr2))
	_, _ = recvQEMUFrame(t, cCtrl, time.Second)
	_, _ = recvQEMUFrame(t, cRtr1, time.Second)

	if err := cli.SetChaos(ctx, "lab-lan", "carp-rtr-02", ChaosRule{DelayMs: 70}); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	sendQEMUFrame(t, cCtrl, buildTestIPv4Frame(macRtr2, macCtrl, ipProtoTCP, 40000, 9944, 64))
	sendQEMUFrame(t, cCtrl, buildTestIPv4Frame(macRtr1, macCtrl, ipProtoTCP, 40001, 9944, 64))

	if _, ok := recvQEMUFrame(t, cRtr1, time.Second); !ok {
		t.Fatalf("healthy rtr1 missed frame")
	}
	healthyElapsed := time.Since(t0)
	if healthyElapsed >= 50*time.Millisecond {
		t.Fatalf("healthy rtr1 was head-of-line blocked by rtr2 delay (%v)", healthyElapsed)
	}

	if _, ok := recvQEMUFrame(t, cRtr2, time.Second); !ok {
		t.Fatalf("delayed rtr2 missed frame")
	}
	delayedElapsed := time.Since(t0)
	if delayedElapsed < 60*time.Millisecond {
		t.Fatalf("expected rtr2 frame delayed >= 60ms, got %v", delayedElapsed)
	}

	// 6. Verify protocol counters and .pcap capture file.
	stats, err := cli.Stats(ctx, "lab-lan", false)
	if err != nil || len(stats) != 1 {
		t.Fatalf("Stats: %v", err)
	}
	st := stats[0]
	if st.Proto.CARPFrames < 2 || st.Proto.TCPPort22Frames != 1 || st.Proto.UDPPort4791Frames != 1 || st.Proto.TCPPort9944Frames < 3 {
		t.Fatalf("unexpected protocol counters: %+v", st.Proto)
	}
	if st.ChaosDrops != 2 {
		t.Fatalf("expected 2 chaos drops (1 TCP/9944 + 1 multicast), got %d", st.ChaosDrops)
	}

	if err := cli.StopPCAP(ctx, "lab-lan"); err != nil {
		t.Fatalf("StopPCAP: %v", err)
	}
	pkts, err := ReadPCAPFile(pcapPath)
	if err != nil || len(pkts) < 8 {
		t.Fatalf("ReadPCAPFile: len=%d err=%v", len(pkts), err)
	}

	if err := cli.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	<-srv.Done()
}
