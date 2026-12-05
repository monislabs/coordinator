// Package stun implements a zero-dependency RFC 5389 UDP STUN Binding responder
// for direct peer-to-peer server-reflexive (srflx) ICE candidate discovery.
// Allocate requests (0x0003) are immediately rejected with 403 Forbidden so
// WebRTC ICE never stalls waiting on media relay allocation.
package stun

import (
	"context"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"net"
	"net/netip"
	"sync/atomic"
	"time"
)

const (
	magicCookie uint32 = 0x2112A442
	headerBytes        = 20

	methodBindingRequest  uint16 = 0x0001
	methodBindingResponse uint16 = 0x0101
	methodAllocateRequest uint16 = 0x0003
	methodAllocateError   uint16 = 0x0113

	attrXorMappedAddress uint16 = 0x0020
	attrErrorCode        uint16 = 0x0009
	attrFingerprint      uint16 = 0x8028

	fingerprintXOR uint32 = 0x5354554e
)

// PacketOutcome classifies how HandlePacket processed an inbound UDP datagram.
type PacketOutcome int

const (
	// PacketInvalid indicates a malformed or unsupported UDP packet that should be dropped.
	PacketInvalid PacketOutcome = iota
	// PacketBinding indicates a valid RFC 5389 Binding Request answered with 0x0101.
	PacketBinding
	// PacketAllocateRejected indicates an 0x0003 Allocate Request rejected with 0x0113 (403).
	PacketAllocateRejected
)

// Counters records aggregate RFC 5389 STUN responder activity without logging peer IPs.
type Counters struct {
	BindingRequests  uint64 `json:"stun_binding_requests"`
	BindingResponses uint64 `json:"stun_binding_responses"`
	AllocateRejected uint64 `json:"stun_allocate_rejected"`
	MalformedDropped uint64 `json:"stun_malformed_dropped"`
}

// Responder serves RFC 5389 UDP STUN Binding responses over a net.PacketConn.
type Responder struct {
	conn             net.PacketConn
	bindingRequests  atomic.Uint64
	bindingResponses atomic.Uint64
	allocateRejected atomic.Uint64
	malformedDropped atomic.Uint64
}

// Listen binds a UDP socket on address and returns a ready Responder.
func Listen(address string) (*Responder, error) {
	conn, err := net.ListenPacket("udp", address)
	if err != nil {
		return nil, err
	}
	return &Responder{conn: conn}, nil
}

// Addr returns the local bound UDP address.
func (s *Responder) Addr() net.Addr {
	return s.conn.LocalAddr()
}

// Close closes the underlying UDP socket.
func (s *Responder) Close() error {
	return s.conn.Close()
}

// Snapshot returns current aggregate STUN counters.
func (s *Responder) Snapshot() Counters {
	return Counters{
		BindingRequests:  s.bindingRequests.Load(),
		BindingResponses: s.bindingResponses.Load(),
		AllocateRejected: s.allocateRejected.Load(),
		MalformedDropped: s.malformedDropped.Load(),
	}
}

// Serve processes UDP STUN packets until ctx is canceled or Close is called.
func (s *Responder) Serve(ctx context.Context) {
	stopDone := make(chan struct{})
	defer close(stopDone)
	go func() {
		select {
		case <-ctx.Done():
			_ = s.conn.Close()
		case <-stopDone:
		}
	}()
	buf := make([]byte, 2048)
	for {
		n, raddr, err := s.conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		udpAddr, ok := raddr.(*net.UDPAddr)
		if !ok || udpAddr == nil {
			continue
		}
		resp, outcome := HandlePacket(buf[:n], udpAddr.AddrPort())
		switch outcome {
		case PacketBinding:
			s.bindingRequests.Add(1)
			_ = s.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
			if _, werr := s.conn.WriteTo(resp, raddr); werr == nil {
				s.bindingResponses.Add(1)
			}
		case PacketAllocateRejected:
			s.allocateRejected.Add(1)
			_ = s.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
			_, _ = s.conn.WriteTo(resp, raddr)
		default:
			s.malformedDropped.Add(1)
		}
	}
}

// HandlePacket parses an RFC 5389 STUN packet and builds either a Binding Success
// Response (0x0101) with XOR-MAPPED-ADDRESS + FINGERPRINT or an immediate Allocate
// Error Response (0x0113, 403 Forbidden).
func HandlePacket(pkt []byte, peer netip.AddrPort) ([]byte, PacketOutcome) {
	if len(pkt) < headerBytes || len(pkt) > 1500 {
		return nil, PacketInvalid
	}
	msgType := binary.BigEndian.Uint16(pkt[0:2])
	msgLen := binary.BigEndian.Uint16(pkt[2:4])
	cookie := binary.BigEndian.Uint32(pkt[4:8])
	if (msgType&0xC000) != 0 || cookie != magicCookie {
		return nil, PacketInvalid
	}
	if (msgLen&0x0003) != 0 || int(msgLen)+headerBytes != len(pkt) {
		return nil, PacketInvalid
	}
	txID := pkt[8:20]

	switch msgType {
	case methodBindingRequest:
		return buildBindingResponse(txID, peer), PacketBinding
	case methodAllocateRequest:
		return buildAllocateErrorResponse(txID), PacketAllocateRejected
	default:
		return nil, PacketInvalid
	}
}

func buildBindingResponse(txID []byte, peer netip.AddrPort) []byte {
	addr := peer.Addr().Unmap()
	port := peer.Port()
	var xorAttr []byte
	if addr.Is4() {
		ip4 := addr.As4()
		xorAttr = make([]byte, 12)
		binary.BigEndian.PutUint16(xorAttr[0:2], attrXorMappedAddress)
		binary.BigEndian.PutUint16(xorAttr[2:4], 8)
		xorAttr[4] = 0x00
		xorAttr[5] = 0x01 // IPv4 family
		binary.BigEndian.PutUint16(xorAttr[6:8], port^uint16(magicCookie>>16))
		cookieBytes := [4]byte{0x21, 0x12, 0xA4, 0x42}
		for i := 0; i < 4; i++ {
			xorAttr[8+i] = ip4[i] ^ cookieBytes[i]
		}
	} else {
		ip16 := addr.As16()
		xorAttr = make([]byte, 24)
		binary.BigEndian.PutUint16(xorAttr[0:2], attrXorMappedAddress)
		binary.BigEndian.PutUint16(xorAttr[2:4], 20)
		xorAttr[4] = 0x00
		xorAttr[5] = 0x02 // IPv6 family
		binary.BigEndian.PutUint16(xorAttr[6:8], port^uint16(magicCookie>>16))
		var mask [16]byte
		binary.BigEndian.PutUint32(mask[0:4], magicCookie)
		copy(mask[4:16], txID)
		for i := 0; i < 16; i++ {
			xorAttr[8+i] = ip16[i] ^ mask[i]
		}
	}
	return appendFingerprint(methodBindingResponse, txID, xorAttr)
}

func buildAllocateErrorResponse(txID []byte) []byte {
	reason := []byte("Media relay not enabled")
	paddedLen := (len(reason) + 3) & ^3
	errAttr := make([]byte, 4+4+paddedLen)
	binary.BigEndian.PutUint16(errAttr[0:2], attrErrorCode)
	binary.BigEndian.PutUint16(errAttr[2:4], uint16(4+len(reason)))
	errAttr[4] = 0
	errAttr[5] = 0
	errAttr[6] = 4 // class 4xx
	errAttr[7] = 3 // number 03 -> 403 Forbidden
	copy(errAttr[8:], reason)
	return appendFingerprint(methodAllocateError, txID, errAttr)
}

func appendFingerprint(msgType uint16, txID []byte, attrs []byte) []byte {
	totalAttrLen := len(attrs) + 8
	out := make([]byte, headerBytes+totalAttrLen)
	binary.BigEndian.PutUint16(out[0:2], msgType)
	binary.BigEndian.PutUint16(out[2:4], uint16(totalAttrLen))
	binary.BigEndian.PutUint32(out[4:8], magicCookie)
	copy(out[8:20], txID)
	copy(out[20:20+len(attrs)], attrs)

	fpOffset := 20 + len(attrs)
	crc := crc32.ChecksumIEEE(out[:fpOffset]) ^ fingerprintXOR
	binary.BigEndian.PutUint16(out[fpOffset:fpOffset+2], attrFingerprint)
	binary.BigEndian.PutUint16(out[fpOffset+2:fpOffset+4], 4)
	binary.BigEndian.PutUint32(out[fpOffset+4:fpOffset+8], crc)
	return out
}
