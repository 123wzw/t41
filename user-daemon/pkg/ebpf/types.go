package ebpf

import (
	"encoding/binary"
	"fmt"
	"net"
	"time"
)

type PacketInfo struct {
	Saddr      uint32
	Daddr      uint32
	Protocol   uint8
	PayloadLen uint16
	Timestamp  uint64
	TCPFlags   uint8
}

type Event struct {
	Pkt PacketInfo
}

type FlowKey struct {
	Saddr    uint32
	Daddr    uint32
	Protocol uint8
}

type FlowStats struct {
	Packets  uint64
	Bytes    uint64
	LastSeen uint64
}

type AlertType uint32

const (
	AlertSynFlood AlertType = 1
)

type AttackAlert struct {
	Type      AlertType
	Saddr     uint32
	SynCount  uint64
	Timestamp uint64
}

type BannedIP struct {
	IP        string
	Reason    string
	BannedAt  time.Time
	ExpiresAt time.Time
	SynCount  uint64
}

func (f FlowKey) String() string {
	return fmtIPv4(f.Saddr) + " -> " + fmtIPv4(f.Daddr) + " (" + protoName(f.Protocol) + ")"
}

func fmtIPv4(ip uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d",
		byte(ip),
		byte(ip>>8),
		byte(ip>>16),
		byte(ip>>24),
	)
}

func IPv4ToString(ip uint32) string {
	return fmtIPv4(ip)
}

func IPv4ToUint32(ipStr string) (uint32, error) {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return 0, fmt.Errorf("invalid IP: %s", ipStr)
	}
	ip = ip.To4()
	if ip == nil {
		return 0, fmt.Errorf("not IPv4: %s", ipStr)
	}
	return uint32(ip[0]) | uint32(ip[1])<<8 | uint32(ip[2])<<16 | uint32(ip[3])<<24, nil
}

func protoName(proto uint8) string {
	switch proto {
	case 1:
		return "ICMP"
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	default:
		return fmt.Sprintf("Unknown(%d)", proto)
	}
}

func ParseEvent(data []byte) (*Event, error) {
	if len(data) < 23 {
		return nil, fmt.Errorf("data too short: %d", len(data))
	}

	evt := &Event{
		Pkt: PacketInfo{
			Saddr:      binary.LittleEndian.Uint32(data[0:4]),
			Daddr:      binary.LittleEndian.Uint32(data[4:8]),
			Protocol:   data[8],
			PayloadLen: binary.LittleEndian.Uint16(data[10:12]),
			Timestamp:  binary.LittleEndian.Uint64(data[12:20]),
			TCPFlags:   data[20],
		},
	}

	return evt, nil
}

func ParseAlert(data []byte) (*AttackAlert, error) {
	if len(data) < 24 {
		return nil, fmt.Errorf("alert data too short: %d", len(data))
	}

	alert := &AttackAlert{
		Type:      AlertType(binary.LittleEndian.Uint32(data[0:4])),
		Saddr:     binary.LittleEndian.Uint32(data[4:8]),
		SynCount:  binary.LittleEndian.Uint64(data[8:16]),
		Timestamp: binary.LittleEndian.Uint64(data[16:24]),
	}

	return alert, nil
}
