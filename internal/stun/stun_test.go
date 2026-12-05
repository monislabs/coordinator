package stun_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"hash/crc32"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/monislabs/coordinator/internal/stun"
)

func buildSTUNRequest(msgType uint16, txID [12]byte) []byte {
	pkt := make([]byte, 20)
	binary.BigEndian.PutUint16(pkt[0:2], msgType)
	binary.BigEndian.PutUint16(pkt[2:4], 0)
	binary.BigEndian.PutUint32(pkt[4:8], 0x2112A442)
	copy(pkt[8:20], txID[:])
	return pkt
}

func TestSTUNBindingIPv4IPv6AndAllocateRejection(t *testing.T) {
	srv, err := stun.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.Serve(ctx)
	defer srv.Close()

	client, err := net.DialUDP("udp4", nil, srv.Addr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))

	txID := [12]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	if _, err := client.Write(buildSTUNRequest(0x0001, txID)); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 512)
	n, err := client.Read(resp)
	if err != nil {
		t.Fatal(err)
	}
	resp = resp[:n]
	if binary.BigEndian.Uint16(resp[0:2]) != 0x0101 {
		t.Fatalf("expected 0x0101 Binding Success Response, got 0x%04x", binary.BigEndian.Uint16(resp[0:2]))
	}
	// Verify FINGERPRINT attribute at tail.
	fpOffset := len(resp) - 8
	if binary.BigEndian.Uint16(resp[fpOffset:fpOffset+2]) != 0x8028 {
		t.Fatal("missing STUN FINGERPRINT attribute")
	}
	wantCRC := crc32.ChecksumIEEE(resp[:fpOffset]) ^ 0x5354554e
	gotCRC := binary.BigEndian.Uint32(resp[fpOffset+4 : fpOffset+8])
	if gotCRC != wantCRC {
		t.Fatalf("STUN FINGERPRINT mismatch: got 0x%08x want 0x%08x", gotCRC, wantCRC)
	}
	// Verify XOR-MAPPED-ADDRESS port matches local UDP client port.
	localPort := uint16(client.LocalAddr().(*net.UDPAddr).Port)
	unmaskedPort := binary.BigEndian.Uint16(resp[26:28]) ^ 0x2112
	if unmaskedPort != localPort {
		t.Fatalf("XOR-MAPPED-ADDRESS port mismatch: got %d want %d", unmaskedPort, localPort)
	}

	// Verify 0x0003 Allocate Request is immediately rejected with 0x0113 (403 Forbidden).
	if _, err := client.Write(buildSTUNRequest(0x0003, txID)); err != nil {
		t.Fatal(err)
	}
	n, err = client.Read(resp)
	if err != nil {
		t.Fatal(err)
	}
	allocResp := resp[:n]
	if binary.BigEndian.Uint16(allocResp[0:2]) != 0x0113 {
		t.Fatalf("expected 0x0113 Allocate Error Response, got 0x%04x", binary.BigEndian.Uint16(allocResp[0:2]))
	}
	if allocResp[26] != 4 || allocResp[27] != 3 {
		t.Fatalf("expected error code 403, got %d%02d", allocResp[26], allocResp[27])
	}

	// Verify IPv6 XOR-MAPPED-ADDRESS calculation directly via HandlePacket.
	peerV6 := netip.MustParseAddrPort("[2606:4700:4700::1111]:54321")
	v6Resp, outcome := stun.HandlePacket(buildSTUNRequest(0x0001, txID), peerV6)
	if outcome != stun.PacketBinding || binary.BigEndian.Uint16(v6Resp[0:2]) != 0x0101 {
		t.Fatal("IPv6 STUN Binding response failed")
	}
	var mask [16]byte
	binary.BigEndian.PutUint32(mask[0:4], 0x2112A442)
	copy(mask[4:16], txID[:])
	var gotIP16 [16]byte
	for i := 0; i < 16; i++ {
		gotIP16[i] = v6Resp[28+i] ^ mask[i]
	}
	wantIP16 := peerV6.Addr().As16()
	if !bytes.Equal(gotIP16[:], wantIP16[:]) {
		t.Fatalf("IPv6 XOR-MAPPED-ADDRESS mismatch: got %x want %x", gotIP16, wantIP16)
	}

	stats := srv.Snapshot()
	if stats.BindingResponses != 1 || stats.AllocateRejected != 1 {
		t.Fatalf("unexpected STUN counters: %+v", stats)
	}
}
