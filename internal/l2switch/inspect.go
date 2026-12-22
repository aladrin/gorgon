package l2switch

import "encoding/binary"

const (
	etherTypeIPv4  = 0x0800
	etherTypeARP   = 0x0806
	etherType8021Q = 0x8100
	etherType8021A = 0x88a8
	etherTypeIPv6  = 0x86dd

	ipProtoICMP   = 1
	ipProtoTCP    = 6
	ipProtoUDP    = 17
	ipProtoICMPv6 = 58
	ipProtoCARP   = 112
)

// PacketMeta holds zero-allocation dissected header fields from a raw Ethernet frame.
type PacketMeta struct {
	DstMAC      [6]byte
	SrcMAC      [6]byte
	EtherType   uint16
	IsBroadcast bool
	IsMulticast bool
	IPProto     uint8
	SrcPort     uint16
	DstPort     uint16
}

// ProtoCounters tracks protocol-specific frame and byte totals for assertions in L3, L6, B1..B5, and R2/R4.
type ProtoCounters struct {
	ARPFrames         uint64 `json:"arp_frames"`
	CARPFrames        uint64 `json:"carp_frames"`
	ICMPFrames        uint64 `json:"icmp_frames"`
	TCPFrames         uint64 `json:"tcp_frames"`
	UDPFrames         uint64 `json:"udp_frames"`
	TCPPort22Frames   uint64 `json:"tcp_port_22_frames"`
	TCPPort22Bytes    uint64 `json:"tcp_port_22_bytes"`
	TCPPort9944Frames uint64 `json:"tcp_port_9944_frames"`
	TCPPort9944Bytes  uint64 `json:"tcp_port_9944_bytes"`
	UDPPort4791Frames uint64 `json:"udp_port_4791_frames"`
	UDPPort4791Bytes  uint64 `json:"udp_port_4791_bytes"`
}

func (c *ProtoCounters) record(meta PacketMeta, frameLen int) {
	n := uint64(frameLen)
	if meta.EtherType == etherTypeARP {
		c.ARPFrames++
		return
	}
	switch meta.IPProto {
	case ipProtoCARP:
		c.CARPFrames++
	case ipProtoICMP, ipProtoICMPv6:
		c.ICMPFrames++
	case ipProtoTCP:
		c.TCPFrames++
		if meta.SrcPort == 22 || meta.DstPort == 22 {
			c.TCPPort22Frames++
			c.TCPPort22Bytes += n
		}
		if meta.SrcPort == 9944 || meta.DstPort == 9944 {
			c.TCPPort9944Frames++
			c.TCPPort9944Bytes += n
		}
	case ipProtoUDP:
		c.UDPFrames++
		if meta.SrcPort == 4791 || meta.DstPort == 4791 {
			c.UDPPort4791Frames++
			c.UDPPort4791Bytes += n
		}
	}
}

// DissectFrame extracts L2 MACs, EtherType (unwrapping up to two 802.1Q tags), IP protocol, and L4 ports.
func DissectFrame(frame []byte) (PacketMeta, bool) {
	var m PacketMeta
	if len(frame) < 14 {
		return m, false
	}
	copy(m.DstMAC[:], frame[0:6])
	copy(m.SrcMAC[:], frame[6:12])
	m.IsBroadcast = isBroadcastMAC(m.DstMAC)
	m.IsMulticast = (m.DstMAC[0]&0x01) != 0 && !m.IsBroadcast

	off := 12
	et := binary.BigEndian.Uint16(frame[off : off+2])
	off += 2

	for tags := 0; tags < 2 && (et == etherType8021Q || et == etherType8021A); tags++ {
		if len(frame) < off+4 {
			m.EtherType = et
			return m, true
		}
		et = binary.BigEndian.Uint16(frame[off+2 : off+4])
		off += 4
	}
	m.EtherType = et

	switch et {
	case etherTypeIPv4:
		if len(frame) < off+20 {
			return m, true
		}
		ihl := int(frame[off]&0x0f) * 4
		if ihl < 20 || len(frame) < off+ihl {
			return m, true
		}
		m.IPProto = frame[off+9]
		fragOffset := binary.BigEndian.Uint16(frame[off+6:off+8]) & 0x1fff
		if fragOffset == 0 {
			l4 := frame[off+ihl:]
			if (m.IPProto == ipProtoTCP || m.IPProto == ipProtoUDP) && len(l4) >= 4 {
				m.SrcPort = binary.BigEndian.Uint16(l4[0:2])
				m.DstPort = binary.BigEndian.Uint16(l4[2:4])
			}
		}
	case etherTypeIPv6:
		if len(frame) < off+40 {
			return m, true
		}
		m.IPProto = frame[off+6]
		l4 := frame[off+40:]
		if (m.IPProto == ipProtoTCP || m.IPProto == ipProtoUDP) && len(l4) >= 4 {
			m.SrcPort = binary.BigEndian.Uint16(l4[0:2])
			m.DstPort = binary.BigEndian.Uint16(l4[2:4])
		}
	}
	return m, true
}

func isBroadcastMAC(mac [6]byte) bool {
	return mac[0] == 0xff && mac[1] == 0xff && mac[2] == 0xff &&
		mac[3] == 0xff && mac[4] == 0xff && mac[5] == 0xff
}

func isLearnableUnicastMAC(mac [6]byte) bool {
	if (mac[0] & 0x01) != 0 {
		return false
	}
	return mac[0]|mac[1]|mac[2]|mac[3]|mac[4]|mac[5] != 0
}
