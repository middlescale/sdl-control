package handlers

import (
	"bytes"
	"encoding/json"
	"net"
	"testing"

	"sdl-control/protocol"
	"sdl-control/protocol/pb"
)

func TestControlTrafficFramedHandshake(t *testing.T) {
	ctrl := newSessionAuthTestController(t, "127.0.0.1:5353")
	req := &protocol.Packet{
		Ver: protocol.V3, Proto: protocol.ProtocolService, AppProto: protocol.AppProtoHandshakeRequest,
		SourceTTL: protocol.MAX_TTL, TTL: protocol.MAX_TTL,
		Payload: mustMarshalProto(t, &pb.HandshakeRequest{Version: "test"}),
	}
	read := func(outcome string, subtype protocol.AppProtocol) trafficCount {
		for _, r := range controlTraffic.snapshot().Counts {
			if r.Outcome == outcome && r.Protocol == "service" && r.Subtype == int(subtype) {
				return r.trafficCount
			}
		}
		return trafficCount{}
	}
	up := read("received", req.AppProto)
	down := read("written", protocol.AppProtoHandshakeResponse)
	stream := newMemoryFramedSession(req, req)
	serveControlSession(ctrl, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 5), Port: 5555}, stream)
	responses := stream.readAllPackets(t)
	if len(responses) != 2 {
		t.Fatalf("got %d responses", len(responses))
	}
	up.Frames += 2
	up.Bytes += uint64(2 * len(req.Marshal()))
	for _, resp := range responses {
		down.Frames++
		down.Bytes += uint64(len(resp.Marshal()))
	}
	if read("received", req.AppProto) != up || read("written", protocol.AppProtoHandshakeResponse) != down {
		t.Fatal("SDL frame counts must exclude the stream length prefix")
	}
}

func TestTrafficClassification(t *testing.T) {
	m := newTrafficMeter()
	p := &protocol.Packet{Proto: protocol.ProtocolService, AppProto: protocol.AppProtoClientStatusInfo,
		Payload: mustMarshalProto(t, &pb.ClientStatusInfo{PunchTriggerReason: pb.PunchTriggerReason_StatusReportOnly})}
	frame := p.Marshal()
	m.record("received", frame)
	m.record("received", frame)
	s := m.snapshot()
	if len(s.Counts) != 1 || s.Counts[0].Reason != "StatusReportOnly" || s.Counts[0].Frames != 2 || s.Counts[0].Bytes != uint64(2*len(frame)) {
		t.Fatalf("bad status count: %+v", s)
	}
	frame[2] = 254
	m.record("received", frame)
	frame[2] = 255
	m.record("received", frame)
	frame[2] = byte(protocol.AppProtoRetiredGatewayReportRequest)
	m.record("received", frame)
	rows := m.snapshot().Counts
	if len(rows) != 3 || rows[0].Protocol != "gateway_report" || rows[1].Code != nil || rows[1].Frames != 2 {
		t.Fatalf("bad buckets: %+v", rows)
	}
}

func TestControlTrafficWriteAccounting(t *testing.T) {
	p := &protocol.Packet{Proto: protocol.ProtocolService, AppProto: protocol.AppProtoPushDeviceList, Payload: []byte{1, 2, 3}}
	frame := p.Marshal()
	snapshot := func() map[string]trafficCount {
		resp := executeAdminRequest(nil, "", adminRequest{Action: "control_traffic"})
		raw, err := json.Marshal(resp)
		if err != nil || !bytes.Contains(raw, []byte(`"control_traffic"`)) {
			t.Fatalf("snapshot: %s %v", raw, err)
		}
		out := map[string]trafficCount{}
		for _, r := range resp.ControlTraffic.Counts {
			if r.Protocol == "service" && r.Subtype == int(p.AppProto) {
				out[r.Outcome] = r.trafficCount
			}
		}
		return out
	}
	before := snapshot()
	hub := newStreamHub()
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}
	s := &sessionStream{rawWriter: &bytes.Buffer{}, remoteAddr: addr.String()}
	hub.registerSession(addr, "", 123, s)
	if err := s.writeFramed(frame); err != nil {
		t.Fatal(err)
	}
	if err := hub.writeToIP(123, frame); err != nil {
		t.Fatal(err)
	}
	broken := &sessionStream{rawWriter: trafficFailWriter{}}
	if err := broken.writeFramed(frame); err == nil {
		t.Fatal("expected failure")
	}
	after := snapshot()
	for outcome, n := range map[string]uint64{"written": 2, "write_failed": 1} {
		if after[outcome].Frames-before[outcome].Frames != n || after[outcome].Bytes-before[outcome].Bytes != n*uint64(len(frame)) {
			t.Fatalf("before=%v after=%v", before, after)
		}
	}
}

type trafficFailWriter struct{}

func (trafficFailWriter) Write([]byte) (int, error) { return 0, net.ErrClosed }

func TestServeControlSessionTrafficAccounting(t *testing.T) {
	ctrl := newSessionAuthTestController(t, "")

	key := func(outcome, proto string, subtype int) [3]any {
		return [3]any{outcome, proto, subtype}
	}
	snapshotMap := func() map[[3]any]trafficCount {
		s := controlTraffic.snapshot()
		out := make(map[[3]any]trafficCount, len(s.Counts))
		for _, r := range s.Counts {
			k := key(r.Outcome, r.Protocol, r.Subtype)
			cur := out[k]
			cur.Frames += r.Frames
			cur.Bytes += r.Bytes
			out[k] = cur
		}
		return out
	}

	handshakeReq := &protocol.Packet{
		Ver:       protocol.V3,
		Proto:     protocol.ProtocolService,
		AppProto:  protocol.AppProtoHandshakeRequest,
		SourceTTL: protocol.MAX_TTL,
		TTL:       protocol.MAX_TTL,
		SrcIP:     net.IPv4zero,
		DstIP:     net.IPv4(0, 0, 0, 1),
		Payload:   mustMarshalProto(t, &pb.HandshakeRequest{Version: "0.9.1"}),
	}
	addrReq := &protocol.Packet{
		Ver:       protocol.V3,
		Proto:     protocol.ProtocolControl,
		AppProto:  protocol.AppProtocol(protocol.ControlAddrRequest),
		SourceTTL: protocol.MAX_TTL,
		TTL:       protocol.MAX_TTL,
		SrcIP:     net.IPv4zero,
		DstIP:     net.IPv4(0, 0, 0, 1),
	}
	unregisteredPing := &protocol.Packet{
		Ver:       protocol.V3,
		Proto:     protocol.ProtocolControl,
		AppProto:  protocol.AppProtocol(protocol.ControlPing),
		SourceTTL: protocol.MAX_TTL,
		TTL:       protocol.MAX_TTL,
		SrcIP:     net.IPv4(10, 26, 0, 9),
		DstIP:     net.IPv4(0, 0, 0, 1),
		Payload:   protocol.BuildPingPayload(7, 1),
	}

	before := snapshotMap()
	sess := newMemoryFramedSession(handshakeReq, addrReq, unregisteredPing)
	serveControlSession(ctrl, &net.UDPAddr{IP: net.ParseIP("203.0.113.10"), Port: 44444}, sess)
	responses := sess.readAllPackets(t)
	if len(responses) != 2 {
		t.Fatalf("expected 2 responses (HandshakeResponse + ControlAddrResponse), got %d", len(responses))
	}
	after := snapshotMap()

	checkDelta := func(outcome, proto string, subtype int, wantFrames, wantBytes uint64) {
		t.Helper()
		k := key(outcome, proto, subtype)
		gotFrames := after[k].Frames - before[k].Frames
		gotBytes := after[k].Bytes - before[k].Bytes
		if gotFrames != wantFrames || gotBytes != wantBytes {
			t.Fatalf("%s/%s/%d: got (%d frames, %d bytes), want (%d frames, %d bytes)",
				outcome, proto, subtype, gotFrames, gotBytes, wantFrames, wantBytes)
		}
	}

	checkDelta("received", "service", int(protocol.AppProtoHandshakeRequest), 1, uint64(len(handshakeReq.Marshal())))
	checkDelta("received", "control", int(protocol.ControlAddrRequest), 1, uint64(len(addrReq.Marshal())))
	checkDelta("received", "control", int(protocol.ControlPing), 1, uint64(len(unregisteredPing.Marshal())))
	checkDelta("written", "service", int(protocol.AppProtoHandshakeResponse), 1, uint64(len(responses[0].Marshal())))
	checkDelta("written", "control", int(protocol.ControlAddrResponse), 1, uint64(len(responses[1].Marshal())))
	checkDelta("written", "control", int(protocol.ControlPong), 0, 0)
}
