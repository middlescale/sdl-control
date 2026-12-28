package handlers

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sdl-control/config"
	"sdl-control/control"
	"sdl-control/protocol"
	"sdl-control/protocol/pb"
	"sdl-control/util"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
)

type failingWriter struct{}

func (f failingWriter) Write(_ []byte) (int, error) {
	return 0, io.ErrClosedPipe
}

type failingWriteCloser struct {
	closeCount atomic.Int32
}

func (f *failingWriteCloser) Write(_ []byte) (int, error) {
	return 0, io.ErrClosedPipe
}

func (f *failingWriteCloser) Close() error {
	f.closeCount.Add(1)
	return nil
}

type trackingWriteCloser struct {
	bytes.Buffer
	closeCount atomic.Int32
}

func (w *trackingWriteCloser) Close() error {
	w.closeCount.Add(1)
	return nil
}

type concurrentDetectWriter struct {
	active        atomic.Int32
	maxActive     atomic.Int32
	concurrencyCh chan struct{}
}

func (w *concurrentDetectWriter) Write(p []byte) (int, error) {
	active := w.active.Add(1)
	for {
		currentMax := w.maxActive.Load()
		if active <= currentMax || w.maxActive.CompareAndSwap(currentMax, active) {
			break
		}
	}
	if active > 1 && w.concurrencyCh != nil {
		select {
		case w.concurrencyCh <- struct{}{}:
		default:
		}
	}
	time.Sleep(10 * time.Millisecond)
	w.active.Add(-1)
	return len(p), nil
}

func TestStreamHubWriteToIPReturnsUnavailableWithoutRegisteredStream(t *testing.T) {
	hub := newStreamHub()

	err := hub.writeToIP(123, []byte("payload"))
	if !errors.Is(err, errStreamUnavailable) {
		t.Fatalf("expected errStreamUnavailable, got %v", err)
	}
}

func TestStreamHubWriteToIPRemovesStaleStreamOnWriteFailure(t *testing.T) {
	hub := newStreamHub()
	remoteAddr := &net.UDPAddr{IP: net.ParseIP("1.1.1.1"), Port: 443}
	writer := &failingWriteCloser{}
	hub.registerSession(remoteAddr, "", 123, &sessionStream{
		remoteAddr: remoteAddr.String(),
		rawWriter:  writer,
		rawCloser:  writer,
	})

	err := hub.writeToIP(123, []byte("payload"))
	if err == nil {
		t.Fatalf("expected write failure")
	}
	if !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("expected wrapped io.ErrClosedPipe, got %v", err)
	}

	err = hub.writeToIP(123, []byte("payload"))
	if !errors.Is(err, errStreamUnavailable) {
		t.Fatalf("expected stale stream removal after write failure, got %v", err)
	}
	if writer.closeCount.Load() != 1 {
		t.Fatalf("expected broken session to be closed once, got %d", writer.closeCount.Load())
	}
}

func TestStreamHubRegisterSessionPreservesClosableWriter(t *testing.T) {
	hub := newStreamHub()
	remoteAddr := &net.UDPAddr{IP: net.ParseIP("1.1.1.1"), Port: 443}
	oldWriter := &trackingWriteCloser{}
	newWriter := &trackingWriteCloser{}

	hub.registerSession(remoteAddr, "", 123, &sessionStream{
		remoteAddr: remoteAddr.String(),
		rawWriter:  oldWriter,
		rawCloser:  oldWriter,
	})
	hub.registerSession(remoteAddr, "", 123, &sessionStream{
		remoteAddr: remoteAddr.String(),
		rawWriter:  newWriter,
		rawCloser:  newWriter,
	})

	if oldWriter.closeCount.Load() != 1 {
		t.Fatalf("expected replaced closable writer to be closed once, got %d", oldWriter.closeCount.Load())
	}
	if newWriter.closeCount.Load() != 0 {
		t.Fatalf("expected replacement writer to remain open, got %d closes", newWriter.closeCount.Load())
	}
}

func TestSessionStreamSerializesDirectAndHubWrites(t *testing.T) {
	hub := newStreamHub()
	remoteAddr := &net.UDPAddr{IP: net.ParseIP("1.1.1.1"), Port: 443}
	writer := &concurrentDetectWriter{concurrencyCh: make(chan struct{}, 1)}
	stream := &sessionStream{
		remoteAddr: remoteAddr.String(),
		rawWriter:  writer,
	}
	hub.registerSession(remoteAddr, "", 123, stream)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if err := stream.writeFramed([]byte("response-payload")); err != nil {
			t.Errorf("direct write failed: %v", err)
		}
	}()
	go func() {
		defer wg.Done()
		if err := hub.writeToIP(123, []byte("push-payload")); err != nil {
			t.Errorf("hub write failed: %v", err)
		}
	}()
	wg.Wait()

	select {
	case <-writer.concurrencyCh:
		t.Fatal("detected concurrent writes to the same session writer")
	default:
	}
	if writer.maxActive.Load() != 1 {
		t.Fatalf("expected maxActive=1, got %d", writer.maxActive.Load())
	}
}

func TestSessionStreamWriteUsesFramedSerialization(t *testing.T) {
	writer := &concurrentDetectWriter{}
	stream := &sessionStream{rawWriter: writer}

	n, err := stream.Write([]byte("payload"))
	if err != nil {
		t.Fatalf("write failed: %v", err)
	}
	if n != len("payload") {
		t.Fatalf("expected payload byte count, got %d", n)
	}
	if writer.maxActive.Load() != 1 {
		t.Fatalf("expected framed write to stay serialized, got %d", writer.maxActive.Load())
	}
}

func TestStreamHubUnregisterSessionKeepsReplacementOnSameRemoteAddr(t *testing.T) {
	hub := newStreamHub()
	remoteAddr := &net.UDPAddr{IP: net.ParseIP("1.1.1.1"), Port: 443}
	oldWriter := &trackingWriteCloser{}
	newWriter := &trackingWriteCloser{}
	oldStream := &sessionStream{remoteAddr: remoteAddr.String(), rawWriter: oldWriter, rawCloser: oldWriter}
	newStream := &sessionStream{remoteAddr: remoteAddr.String(), rawWriter: newWriter, rawCloser: newWriter}

	hub.registerSession(remoteAddr, "", 123, oldStream)
	hub.registerSession(remoteAddr, "", 123, newStream)

	if err := hub.writeToIP(123, []byte("payload")); err != nil {
		t.Fatalf("expected replacement stream to stay registered, got %v", err)
	}
	if oldWriter.Len() != 0 {
		t.Fatalf("expected old stream to stay unused, wrote %d bytes", oldWriter.Len())
	}
	if newWriter.Len() == 0 {
		t.Fatal("expected replacement stream to receive framed payload")
	}
	if oldWriter.closeCount.Load() != 1 {
		t.Fatalf("expected replaced stream to be closed once, got %d", oldWriter.closeCount.Load())
	}
	if newWriter.closeCount.Load() != 0 {
		t.Fatalf("expected replacement stream to stay open, got %d closes", newWriter.closeCount.Load())
	}
}

func TestStreamHubUnregisterSessionKeepsReplacementAcrossRemoteAddrChange(t *testing.T) {
	hub := newStreamHub()
	oldRemoteAddr := &net.UDPAddr{IP: net.ParseIP("1.1.1.1"), Port: 443}
	newRemoteAddr := &net.UDPAddr{IP: net.ParseIP("2.2.2.2"), Port: 443}
	oldWriter := &trackingWriteCloser{}
	newWriter := &trackingWriteCloser{}
	oldStream := &sessionStream{remoteAddr: oldRemoteAddr.String(), rawWriter: oldWriter, rawCloser: oldWriter}
	newStream := &sessionStream{remoteAddr: newRemoteAddr.String(), rawWriter: newWriter, rawCloser: newWriter}

	hub.registerSession(oldRemoteAddr, "", 123, oldStream)
	hub.registerSession(newRemoteAddr, "", 123, newStream)

	if err := hub.writeToIP(123, []byte("payload")); err != nil {
		t.Fatalf("expected replacement stream to stay registered after addr change, got %v", err)
	}
	if oldWriter.Len() != 0 {
		t.Fatalf("expected old stream to stay unused, wrote %d bytes", oldWriter.Len())
	}
	if newWriter.Len() == 0 {
		t.Fatal("expected replacement stream to receive framed payload")
	}
	if oldWriter.closeCount.Load() != 1 {
		t.Fatalf("expected replaced stream to be closed once, got %d", oldWriter.closeCount.Load())
	}
	if newWriter.closeCount.Load() != 0 {
		t.Fatalf("expected replacement stream to stay open, got %d closes", newWriter.closeCount.Load())
	}
}

func TestStreamHubRoutesSameIPByNetworkKey(t *testing.T) {
	hub := newStreamHub()
	remoteA := &net.UDPAddr{IP: net.ParseIP("1.1.1.1"), Port: 443}
	remoteB := &net.UDPAddr{IP: net.ParseIP("2.2.2.2"), Port: 443}
	writerA := &trackingWriteCloser{}
	writerB := &trackingWriteCloser{}

	hub.registerSession(remoteA, "personal:sdl-alpha@user.ms.net", 123, &sessionStream{
		remoteAddr: remoteA.String(),
		rawWriter:  writerA,
		rawCloser:  writerA,
	})
	hub.registerSession(remoteB, "personal:sdl-beta@user.ms.net", 123, &sessionStream{
		remoteAddr: remoteB.String(),
		rawWriter:  writerB,
		rawCloser:  writerB,
	})

	if err := hub.writeToRoute("personal:sdl-beta@user.ms.net", 123, []byte("payload")); err != nil {
		t.Fatalf("writeToRoute failed: %v", err)
	}
	if writerA.Len() != 0 {
		t.Fatalf("expected alpha writer to stay untouched, wrote %d bytes", writerA.Len())
	}
	if writerB.Len() == 0 {
		t.Fatal("expected beta writer to receive framed payload")
	}
}

type memoryFramedSession struct {
	reader *bytes.Reader
	writer bytes.Buffer
}

func newMemoryFramedSession(packets ...*protocol.Packet) *memoryFramedSession {
	var in bytes.Buffer
	for _, pkt := range packets {
		raw := pkt.Marshal()
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(len(raw)))
		_, _ = in.Write(hdr[:])
		_, _ = in.Write(raw)
	}
	return &memoryFramedSession{reader: bytes.NewReader(in.Bytes())}
}

func (s *memoryFramedSession) Read(p []byte) (int, error) {
	return s.reader.Read(p)
}

func (s *memoryFramedSession) Write(p []byte) (int, error) {
	return s.writer.Write(p)
}

func (s *memoryFramedSession) Close() error {
	return nil
}

func (s *memoryFramedSession) readAllPackets(t *testing.T) []*protocol.Packet {
	t.Helper()
	data := s.writer.Bytes()
	var out []*protocol.Packet
	for len(data) > 0 {
		if len(data) < 4 {
			t.Fatalf("truncated response frame header: %d bytes", len(data))
		}
		frameLen := int(binary.BigEndian.Uint32(data[:4]))
		data = data[4:]
		if len(data) < frameLen {
			t.Fatalf("truncated response frame body: want %d, got %d", frameLen, len(data))
		}
		pkt, err := protocol.Unmarshal(data[:frameLen])
		if err != nil {
			t.Fatalf("unmarshal response packet failed: %v", err)
		}
		out = append(out, pkt)
		data = data[frameLen:]
	}
	return out
}

func deterministicTestKeypair(label string) (ed25519.PublicKey, ed25519.PrivateKey) {
	seed := sha256.Sum256([]byte("handlers-test-key:" + label))
	priv := ed25519.NewKeyFromSeed(seed[:])
	return priv.Public().(ed25519.PublicKey), priv
}

func newSessionAuthTestController(t *testing.T, dnsAddr string) *control.Controller {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	dataDir := filepath.Join(dir, "data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatalf("mkdir data dir failed: %v", err)
	}
	cfgJSON := fmt.Sprintf(`{
		"default_domain":"ms.net",
		"default_gateway_id":"default",
		"gateway_ticket_secret":"test-secret",
		"listen_addr":":443",
		"dns_service_addr":%q,
		"domains":{"ms.net":{"groups":{"sales":{"gateway":"10.26.0.1","netmask":"255.255.255.0","dns_service_ip":"10.26.0.53"}}}}
	}`, dnsAddr)
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o644); err != nil {
		t.Fatalf("write config failed: %v", err)
	}
	testSnapshot, err := os.ReadFile(filepath.Join("testdata", "um.json"))
	if err != nil {
		t.Fatalf("read test um snapshot failed: %v", err)
	}
	umPath := filepath.Join(dataDir, "um.json")
	if err := os.WriteFile(umPath, testSnapshot, 0o644); err != nil {
		t.Fatalf("write test um snapshot failed: %v", err)
	}
	t.Setenv("UM_STORE_JSON_PATH", umPath)
	cfg, err := config.LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("load config failed: %v", err)
	}
	ctrl, err := control.NewController(cfg, nil)
	if err != nil {
		t.Fatalf("new controller failed: %v", err)
	}
	t.Cleanup(ctrl.Stop)
	return ctrl
}

func authorizeTestDevice(t *testing.T, ctrl *control.Controller, userID, group, deviceID string, pub ed25519.PublicKey) {
	t.Helper()
	_, _ = ctrl.UMCreateUserWithID(userID, "sales", "ms.net")
	ticket, err := ctrl.UMIssueDeviceTicket(userID, group, time.Hour)
	if err != nil {
		t.Fatalf("UMIssueDeviceTicket failed: %v", err)
	}
	if _, err := ctrl.UMAuthDevice(userID, group, deviceID, ticket.Ticket, pub); err != nil {
		t.Fatalf("UMAuthDevice failed: %v", err)
	}
}

func mustMarshalProto(t *testing.T, msg proto.Message) []byte {
	t.Helper()
	raw, err := proto.Marshal(msg)
	if err != nil {
		t.Fatalf("proto.Marshal failed: %v", err)
	}
	return raw
}

func registerTestDeviceDirect(t *testing.T, ctrl *control.Controller, deviceID, name, remoteAddrStr string) (uint32, ed25519.PrivateKey) {
	t.Helper()
	pub, priv := deterministicTestKeypair(deviceID)
	authorizeTestDevice(t, ctrl, "u-test", "sales.ms.net", deviceID, pub)
	remoteAddr, err := net.ResolveUDPAddr("udp", remoteAddrStr)
	if err != nil {
		t.Fatalf("ResolveUDPAddr failed: %v", err)
	}
	modernCaps := []string{
		"udp_endpoint_report_v1",
		"gateway_udp_v2",
		control.ManifestShadowCapability,
		control.ManifestAuthorityCapability,
		control.GatewayTicketV2Capability,
		control.OfflineColdStartCapability,
		control.PeerHandshakeNoiseXXCapability,
		control.NoiseOnlyPeerCryptoCapability,
		control.HRWRendezvousCapability,
		control.PeerPunchCoordCapability,
		control.PeerManifestSyncCapability,
		control.OnDemandControlCapability,
	}
	hsReq := &protocol.Packet{
		Ver:       protocol.V3,
		Proto:     protocol.ProtocolService,
		AppProto:  protocol.AppProtoHandshakeRequest,
		SourceTTL: protocol.MAX_TTL,
		TTL:       protocol.MAX_TTL,
		SrcIP:     net.IPv4zero,
		DstIP:     net.IPv4(10, 26, 0, 1),
		Payload:   mustMarshalProto(t, &pb.HandshakeRequest{Version: "test", Capabilities: modernCaps}),
	}
	hsRespPkt, err := ctrl.HandleHandshakePacket(hsReq)
	if err != nil {
		t.Fatalf("HandleHandshakePacket failed: %v", err)
	}
	var hsResp pb.HandshakeResponse
	if err := proto.Unmarshal(hsRespPkt.Payload, &hsResp); err != nil {
		t.Fatalf("unmarshal HandshakeResponse failed: %v", err)
	}
	regReq := &pb.RegistrationRequest{
		Token:        "sales.ms.net",
		DeviceId:     deviceID,
		Name:         name,
		DevicePubKey: pub,
		OnlineKxPub:  bytes.Repeat([]byte{0x42}, 32),
	}
	regReq.RegistrationSignature = ed25519.Sign(
		priv,
		control.BuildRegistrationSignedPayload(hsResp.GetRegistrationNonce(), regReq.GetToken(), regReq.GetDeviceId(), regReq.GetDevicePubKey(), regReq.GetOnlineKxPub()),
	)
	regPkt := &protocol.Packet{
		Ver:       protocol.V3,
		Proto:     protocol.ProtocolService,
		AppProto:  protocol.AppProtoRegistrationRequest,
		SourceTTL: protocol.MAX_TTL,
		TTL:       protocol.MAX_TTL,
		SrcIP:     net.IPv4zero,
		DstIP:     net.IPv4(10, 26, 0, 1),
		Payload:   mustMarshalProto(t, regReq),
	}
	_, vip, _, err := ctrl.HandleRegistrationPacketWithSession(regPkt, remoteAddr, hsResp.GetCapabilities(), hsResp.GetRegistrationNonce())
	if err != nil {
		t.Fatalf("HandleRegistrationPacketWithSession failed: %v", err)
	}
	return vip, priv
}

func TestServeControlSessionRejectsUnregisteredServiceAndPingPackets(t *testing.T) {
	dnsConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp failed: %v", err)
	}
	defer dnsConn.Close()
	var dnsHits atomic.Int32
	go func() {
		buf := make([]byte, 512)
		for {
			if _, _, readErr := dnsConn.ReadFrom(buf); readErr != nil {
				return
			}
			dnsHits.Add(1)
		}
	}()

	ctrl := newSessionAuthTestController(t, dnsConn.LocalAddr().String())
	victimVIP, _ := registerTestDeviceDirect(t, ctrl, "dev-victim", "victim-orig", "198.51.100.10:40001")
	victimIP := util.Uint32ToIP(victimVIP)
	dstIP := net.IPv4(10, 26, 0, 1)

	sess := newMemoryFramedSession(
		&protocol.Packet{
			Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoPullDeviceList,
			SourceTTL: protocol.MAX_TTL, TTL: protocol.MAX_TTL, SrcIP: victimIP, DstIP: dstIP,
		},
		&protocol.Packet{
			Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoRefreshGatewayGrantRequest,
			SourceTTL: protocol.MAX_TTL, TTL: protocol.MAX_TTL, SrcIP: victimIP, DstIP: dstIP,
			Payload: mustMarshalProto(t, &pb.RefreshGatewayGrantRequest{}),
		},
		&protocol.Packet{
			Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoDNSQueryRequest,
			SourceTTL: protocol.MAX_TTL, TTL: protocol.MAX_TTL, SrcIP: victimIP, DstIP: dstIP,
			Payload: mustMarshalProto(t, &pb.DnsQueryRequest{RequestId: 2, Query: []byte{0x12, 0x34, 0x01, 0x00}}),
		},
		&protocol.Packet{
			Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoDeviceRenameRequest,
			SourceTTL: protocol.MAX_TTL, TTL: protocol.MAX_TTL, SrcIP: victimIP, DstIP: dstIP,
			Payload: mustMarshalProto(t, &pb.DeviceRenameRequest{RequestId: 3, DeviceId: "dev-victim", NewName: "pwned"}),
		},
		&protocol.Packet{
			Ver: protocol.V3, Proto: protocol.ProtocolControl, AppProto: protocol.AppProtocol(protocol.ControlPing),
			SourceTTL: protocol.MAX_TTL, TTL: protocol.MAX_TTL, SrcIP: victimIP, DstIP: dstIP,
			Payload: protocol.BuildPingPayload(123, 1),
		},
		// ControlAddrRequest does not access device state and remains allowed pre-registration.
		&protocol.Packet{
			Ver: protocol.V3, Proto: protocol.ProtocolControl, AppProto: protocol.AppProtocol(protocol.ControlAddrRequest),
			SourceTTL: protocol.MAX_TTL, TTL: protocol.MAX_TTL, SrcIP: net.IPv4zero, DstIP: dstIP,
		},
	)

	serveControlSession(ctrl, &net.UDPAddr{IP: net.ParseIP("203.0.113.5"), Port: 55555}, sess)

	responses := sess.readAllPackets(t)
	if len(responses) != 1 {
		t.Fatalf("expected only 1 response (ControlAddrResponse), got %d", len(responses))
	}
	if responses[0].Proto != protocol.ProtocolControl || protocol.ControlProtocol(responses[0].AppProto) != protocol.ControlAddrResponse {
		t.Fatalf("expected ControlAddrResponse, got proto=%d app=%d", responses[0].Proto, responses[0].AppProto)
	}
	if dnsHits.Load() != 0 {
		t.Fatalf("expected unregistered DNSQueryRequest to never hit dns_service_addr, got %d hits", dnsHits.Load())
	}
	rec, ok := ctrl.UMGetAuthedDevice("sales.ms.net", "dev-victim")
	if !ok {
		t.Fatal("expected victim auth record to exist")
	}
	if rec.DisplayName == "pwned" {
		t.Fatal("unregistered session must not be able to rename victim device")
	}
}

func newLoopbackSessionPair(t *testing.T) (client net.Conn, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp failed: %v", err)
	}
	defer ln.Close()
	serverCh := make(chan net.Conn, 1)
	errCh := make(chan error, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			errCh <- acceptErr
			return
		}
		serverCh <- conn
	}()
	clientConn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial tcp failed: %v", err)
	}
	select {
	case acceptErr := <-errCh:
		_ = clientConn.Close()
		t.Fatalf("accept tcp failed: %v", acceptErr)
	case serverConn := <-serverCh:
		deadline := time.Now().Add(5 * time.Second)
		_ = clientConn.SetDeadline(deadline)
		_ = serverConn.SetDeadline(deadline)
		t.Cleanup(func() {
			_ = clientConn.Close()
			_ = serverConn.Close()
		})
		return clientConn, serverConn
	case <-time.After(2 * time.Second):
		_ = clientConn.Close()
		t.Fatal("timed out waiting for loopback accept")
	}
	return nil, nil
}

func TestServeControlSessionRejectsCrossClientSpoofedSrcIP(t *testing.T) {
	ctrl := newSessionAuthTestController(t, "")
	victimVIP, _ := registerTestDeviceDirect(t, ctrl, "dev-victim-2", "victim-two", "198.51.100.20:40002")
	victimIP := util.Uint32ToIP(victimVIP)

	attackerPub, attackerPriv := deterministicTestKeypair("dev-attacker")
	authorizeTestDevice(t, ctrl, "u-test", "sales.ms.net", "dev-attacker", attackerPub)

	// Use a buffered TCP loopback pair with deadlines so a regression that unexpectedly
	// emits a response never deadlocks the test.
	clientConn, serverConn := newLoopbackSessionPair(t)

	done := make(chan struct{})
	go func() {
		defer close(done)
		serveControlSession(ctrl, &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 50009}, serverConn)
	}()

	writePkt := func(pkt *protocol.Packet) {
		raw := pkt.Marshal()
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(len(raw)))
		if _, err := clientConn.Write(hdr[:]); err != nil {
			t.Fatalf("write header failed: %v", err)
		}
		if _, err := clientConn.Write(raw); err != nil {
			t.Fatalf("write body failed: %v", err)
		}
	}
	readPkt := func() *protocol.Packet {
		var hdr [4]byte
		if _, err := io.ReadFull(clientConn, hdr[:]); err != nil {
			t.Fatalf("read header failed: %v", err)
		}
		body := make([]byte, binary.BigEndian.Uint32(hdr[:]))
		if _, err := io.ReadFull(clientConn, body); err != nil {
			t.Fatalf("read body failed: %v", err)
		}
		pkt, err := protocol.Unmarshal(body)
		if err != nil {
			t.Fatalf("unmarshal response failed: %v", err)
		}
		return pkt
	}

	dstIP := net.IPv4(10, 26, 0, 1)
	modernCaps := []string{
		"udp_endpoint_report_v1",
		"gateway_udp_v2",
		control.ManifestShadowCapability,
		control.ManifestAuthorityCapability,
		control.GatewayTicketV2Capability,
		control.OfflineColdStartCapability,
		control.PeerHandshakeNoiseXXCapability,
		control.NoiseOnlyPeerCryptoCapability,
		control.HRWRendezvousCapability,
		control.PeerPunchCoordCapability,
		control.PeerManifestSyncCapability,
		control.OnDemandControlCapability,
	}
	// 1. Handshake
	writePkt(&protocol.Packet{
		Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoHandshakeRequest,
		SourceTTL: protocol.MAX_TTL, TTL: protocol.MAX_TTL, SrcIP: net.IPv4zero, DstIP: dstIP,
		Payload: mustMarshalProto(t, &pb.HandshakeRequest{Version: "test", Capabilities: modernCaps}),
	})
	hsRespPkt := readPkt()
	var hsResp pb.HandshakeResponse
	if err := proto.Unmarshal(hsRespPkt.Payload, &hsResp); err != nil {
		t.Fatalf("unmarshal HandshakeResponse failed: %v", err)
	}

	// 2. Signed registration for attacker
	regReq := &pb.RegistrationRequest{
		Token:        "sales.ms.net",
		DeviceId:     "dev-attacker",
		Name:         "attacker",
		DevicePubKey: attackerPub,
		OnlineKxPub:  bytes.Repeat([]byte{0x24}, 32),
	}
	regReq.RegistrationSignature = ed25519.Sign(
		attackerPriv,
		control.BuildRegistrationSignedPayload(hsResp.GetRegistrationNonce(), regReq.GetToken(), regReq.GetDeviceId(), regReq.GetDevicePubKey(), regReq.GetOnlineKxPub()),
	)
	writePkt(&protocol.Packet{
		Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoRegistrationRequest,
		SourceTTL: protocol.MAX_TTL, TTL: protocol.MAX_TTL, SrcIP: net.IPv4zero, DstIP: dstIP,
		Payload: mustMarshalProto(t, regReq),
	})
	regRespPkt := readPkt()
	var regResp pb.RegistrationResponse
	if err := proto.Unmarshal(regRespPkt.Payload, &regResp); err != nil {
		t.Fatalf("unmarshal RegistrationResponse failed: %v", err)
	}
	attackerIP := util.Uint32ToIP(regResp.GetVirtualIp())

	// 3. Spoofed calls using victim's SrcIP must be ignored, followed by attacker's own calls.
	writePkt(&protocol.Packet{
		Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoPullDeviceList,
		SourceTTL: protocol.MAX_TTL, TTL: protocol.MAX_TTL, SrcIP: victimIP, DstIP: dstIP,
	})
	writePkt(&protocol.Packet{
		Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoDeviceRenameRequest,
		SourceTTL: protocol.MAX_TTL, TTL: protocol.MAX_TTL, SrcIP: victimIP, DstIP: dstIP,
		Payload: mustMarshalProto(t, &pb.DeviceRenameRequest{RequestId: 9, DeviceId: "dev-victim-2", NewName: "hijacked"}),
	})
	writePkt(&protocol.Packet{
		Ver: protocol.V3, Proto: protocol.ProtocolControl, AppProto: protocol.AppProtocol(protocol.ControlPing),
		SourceTTL: protocol.MAX_TTL, TTL: protocol.MAX_TTL, SrcIP: victimIP, DstIP: dstIP,
		Payload: protocol.BuildPingPayload(77, 1),
	})
	writePkt(&protocol.Packet{
		Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoPullDeviceList,
		SourceTTL: protocol.MAX_TTL, TTL: protocol.MAX_TTL, SrcIP: attackerIP, DstIP: dstIP,
	})
	writePkt(&protocol.Packet{
		Ver: protocol.V3, Proto: protocol.ProtocolControl, AppProto: protocol.AppProtocol(protocol.ControlPing),
		SourceTTL: protocol.MAX_TTL, TTL: protocol.MAX_TTL, SrcIP: attackerIP, DstIP: dstIP,
		Payload: protocol.BuildPingPayload(88, 1),
	})

	resp1 := readPkt()
	if resp1.Proto != protocol.ProtocolService || resp1.AppProto != protocol.AppProtoPushDeviceList {
		t.Fatalf("expected PushDeviceList for attacker's own PullDeviceList, got proto=%d app=%d", resp1.Proto, resp1.AppProto)
	}
	resp2 := readPkt()
	if resp2.Proto != protocol.ProtocolControl || protocol.ControlProtocol(resp2.AppProto) != protocol.ControlPong {
		t.Fatalf("expected ControlPong for attacker's own ControlPing, got proto=%d app=%d", resp2.Proto, resp2.AppProto)
	}

	_ = clientConn.Close()
	<-done

	rec, ok := ctrl.UMGetAuthedDevice("sales.ms.net", "dev-victim-2")
	if !ok {
		t.Fatal("expected victim auth record to exist")
	}
	if rec.DisplayName == "hijacked" {
		t.Fatal("attacker session must not be able to rename victim device by spoofing SrcIP")
	}
}

func TestServeControlSessionRevokesExistingConnectionOnDeviceDelete(t *testing.T) {
	dnsConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp failed: %v", err)
	}
	defer dnsConn.Close()
	var dnsHits atomic.Int32
	go func() {
		buf := make([]byte, 512)
		for {
			if _, _, readErr := dnsConn.ReadFrom(buf); readErr != nil {
				return
			}
			dnsHits.Add(1)
		}
	}()

	ctrl := newSessionAuthTestController(t, dnsConn.LocalAddr().String())
	pub, priv := deterministicTestKeypair("dev-revoke")
	authorizeTestDevice(t, ctrl, "u-revoke", "sales.ms.net", "dev-revoke", pub)

	clientConn, serverConn := newLoopbackSessionPair(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveControlSession(ctrl, &net.UDPAddr{IP: net.ParseIP("203.0.113.44"), Port: 50044}, serverConn)
	}()

	writePkt := func(pkt *protocol.Packet) {
		raw := pkt.Marshal()
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(len(raw)))
		if _, err := clientConn.Write(hdr[:]); err != nil {
			t.Fatalf("write header failed: %v", err)
		}
		if _, err := clientConn.Write(raw); err != nil {
			t.Fatalf("write body failed: %v", err)
		}
	}
	readPkt := func() *protocol.Packet {
		var hdr [4]byte
		if _, err := io.ReadFull(clientConn, hdr[:]); err != nil {
			t.Fatalf("read header failed: %v", err)
		}
		body := make([]byte, binary.BigEndian.Uint32(hdr[:]))
		if _, err := io.ReadFull(clientConn, body); err != nil {
			t.Fatalf("read body failed: %v", err)
		}
		pkt, err := protocol.Unmarshal(body)
		if err != nil {
			t.Fatalf("unmarshal response failed: %v", err)
		}
		return pkt
	}

	dstIP := net.IPv4(10, 26, 0, 1)
	modernCaps := []string{
		"udp_endpoint_report_v1",
		"gateway_udp_v2",
		control.ManifestShadowCapability,
		control.ManifestAuthorityCapability,
		control.GatewayTicketV2Capability,
		control.OfflineColdStartCapability,
		control.PeerHandshakeNoiseXXCapability,
		control.NoiseOnlyPeerCryptoCapability,
		control.HRWRendezvousCapability,
		control.PeerPunchCoordCapability,
		control.PeerManifestSyncCapability,
		control.OnDemandControlCapability,
	}
	writePkt(&protocol.Packet{
		Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoHandshakeRequest,
		SourceTTL: protocol.MAX_TTL, TTL: protocol.MAX_TTL, SrcIP: net.IPv4zero, DstIP: dstIP,
		Payload: mustMarshalProto(t, &pb.HandshakeRequest{Version: "test", Capabilities: modernCaps}),
	})
	var hsResp pb.HandshakeResponse
	if err := proto.Unmarshal(readPkt().Payload, &hsResp); err != nil {
		t.Fatalf("unmarshal HandshakeResponse failed: %v", err)
	}
	regReq := &pb.RegistrationRequest{
		Token:        "sales.ms.net",
		DeviceId:     "dev-revoke",
		Name:         "revoke-me",
		DevicePubKey: pub,
		OnlineKxPub:  bytes.Repeat([]byte{0x33}, 32),
	}
	regReq.RegistrationSignature = ed25519.Sign(
		priv,
		control.BuildRegistrationSignedPayload(hsResp.GetRegistrationNonce(), regReq.GetToken(), regReq.GetDeviceId(), regReq.GetDevicePubKey(), regReq.GetOnlineKxPub()),
	)
	writePkt(&protocol.Packet{
		Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoRegistrationRequest,
		SourceTTL: protocol.MAX_TTL, TTL: protocol.MAX_TTL, SrcIP: net.IPv4zero, DstIP: dstIP,
		Payload: mustMarshalProto(t, regReq),
	})
	var regResp pb.RegistrationResponse
	if err := proto.Unmarshal(readPkt().Payload, &regResp); err != nil {
		t.Fatalf("unmarshal RegistrationResponse failed: %v", err)
	}
	devIP := util.Uint32ToIP(regResp.GetVirtualIp())

	// Confirm session works before revocation.
	writePkt(&protocol.Packet{
		Ver: protocol.V3, Proto: protocol.ProtocolControl, AppProto: protocol.AppProtocol(protocol.ControlPing),
		SourceTTL: protocol.MAX_TTL, TTL: protocol.MAX_TTL, SrcIP: devIP, DstIP: dstIP,
		Payload: protocol.BuildPingPayload(1, 1),
	})
	if pong := readPkt(); pong.Proto != protocol.ProtocolControl || protocol.ControlProtocol(pong.AppProto) != protocol.ControlPong {
		t.Fatalf("expected ControlPong before revocation, got proto=%d app=%d", pong.Proto, pong.AppProto)
	}

	// Retired PunchRequest (AppProto 10) must be silently dropped and counted without emitting any response.
	beforeDrop := ctrl.LegacyRejectedCount(control.LegacyMetricRetiredPunchPacketDropped)
	writePkt(&protocol.Packet{
		Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoRetiredPunchRequest,
		SourceTTL: protocol.MAX_TTL, TTL: protocol.MAX_TTL, SrcIP: devIP, DstIP: dstIP,
		Payload: mustMarshalProto(t, &pb.PunchRequest{SessionId: 1, Attempt: 1}),
	})
	writePkt(&protocol.Packet{
		Ver: protocol.V3, Proto: protocol.ProtocolControl, AppProto: protocol.AppProtocol(protocol.ControlPing),
		SourceTTL: protocol.MAX_TTL, TTL: protocol.MAX_TTL, SrcIP: devIP, DstIP: dstIP,
		Payload: protocol.BuildPingPayload(7, 1),
	})
	if pong := readPkt(); pong.Proto != protocol.ProtocolControl || protocol.ControlProtocol(pong.AppProto) != protocol.ControlPong {
		t.Fatalf("expected immediate ControlPong after dropped retired PunchRequest, got proto=%d app=%d", pong.Proto, pong.AppProto)
	}
	if afterDrop := ctrl.LegacyRejectedCount(control.LegacyMetricRetiredPunchPacketDropped); afterDrop != beforeDrop+1 {
		t.Fatalf("expected retired_punch_packet_dropped to increment by 1 (before=%d after=%d)", beforeDrop, afterDrop)
	}

	// Revoke device while connection stays open.
	if _, err := ctrl.DeleteAuthedDevice("u-revoke", "sales.ms.net", "dev-revoke"); err != nil {
		t.Fatalf("DeleteAuthedDevice failed: %v", err)
	}

	// Subsequent DNSQueryRequest, PullDeviceList, and ControlPing must all be rejected;
	// only ControlAddrRequest (pre-registration allowed) should respond.
	writePkt(&protocol.Packet{
		Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoDNSQueryRequest,
		SourceTTL: protocol.MAX_TTL, TTL: protocol.MAX_TTL, SrcIP: devIP, DstIP: dstIP,
		Payload: mustMarshalProto(t, &pb.DnsQueryRequest{RequestId: 99, Query: []byte{0xaa, 0xbb, 0x01, 0x00}}),
	})
	writePkt(&protocol.Packet{
		Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoPullDeviceList,
		SourceTTL: protocol.MAX_TTL, TTL: protocol.MAX_TTL, SrcIP: devIP, DstIP: dstIP,
	})
	writePkt(&protocol.Packet{
		Ver: protocol.V3, Proto: protocol.ProtocolControl, AppProto: protocol.AppProtocol(protocol.ControlPing),
		SourceTTL: protocol.MAX_TTL, TTL: protocol.MAX_TTL, SrcIP: devIP, DstIP: dstIP,
		Payload: protocol.BuildPingPayload(2, 1),
	})
	writePkt(&protocol.Packet{
		Ver: protocol.V3, Proto: protocol.ProtocolControl, AppProto: protocol.AppProtocol(protocol.ControlAddrRequest),
		SourceTTL: protocol.MAX_TTL, TTL: protocol.MAX_TTL, SrcIP: net.IPv4zero, DstIP: dstIP,
	})

	resp := readPkt()
	if resp.Proto != protocol.ProtocolControl || protocol.ControlProtocol(resp.AppProto) != protocol.ControlAddrResponse {
		t.Fatalf("expected only ControlAddrResponse after revocation, got proto=%d app=%d", resp.Proto, resp.AppProto)
	}
	if dnsHits.Load() != 0 {
		t.Fatalf("expected revoked device DNSQueryRequest to never reach dns_service_addr, got %d hits", dnsHits.Load())
	}

	_ = clientConn.Close()
	<-done
}
