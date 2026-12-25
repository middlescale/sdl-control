package handlers

import (
	"crypto/rand"
	"sort"
	"sync"
	"time"

	"sdl-control/protocol"
	"sdl-control/protocol/pb"

	"google.golang.org/protobuf/encoding/protowire"
)

// Process-wide counters. No network, session or device identifiers.
var controlTraffic = newTrafficMeter()

type trafficClass struct {
	Outcome  string `json:"outcome"`
	Protocol string `json:"protocol"`
	Subtype  int    `json:"-"`
	Reason   string `json:"reason,omitempty"`
}

type trafficCount struct {
	Frames uint64 `json:"frames"`
	Bytes  uint64 `json:"bytes"`
}

type trafficRow struct {
	trafficClass
	Code *int `json:"subtype"`
	trafficCount
}

type trafficSnapshot struct {
	Generation string       `json:"generation"`
	SampledAt  int64        `json:"sampled_at_unix_ms"`
	Counts     []trafficRow `json:"counts"`
}

type trafficMeter struct {
	mu         sync.Mutex
	generation string
	counts     map[trafficClass]trafficCount
}

func newTrafficMeter() *trafficMeter {
	return &trafficMeter{generation: rand.Text(), counts: make(map[trafficClass]trafficCount)}
}

// Read only ClientStatusInfo.punch_trigger_reason (field 11), without
// allocating another copy of the peer and endpoint lists.
func statusReason(payload []byte) string {
	var value uint64
	for len(payload) > 0 {
		num, typ, n := protowire.ConsumeField(payload)
		if n < 0 {
			return "other"
		}
		if num == 11 && typ == protowire.VarintType {
			_, _, offset := protowire.ConsumeTag(payload)
			value, _ = protowire.ConsumeVarint(payload[offset:])
		}
		payload = payload[n:]
	}
	if value <= 1<<31-1 {
		if name, ok := pb.PunchTriggerReason_name[int32(value)]; ok {
			return name
		}
	}
	return "other"
}

func (m *trafficMeter) record(outcome string, frame []byte) {
	if len(frame) < protocol.PacketHeaderSize {
		return
	}
	c := trafficClass{Outcome: outcome, Protocol: "other", Subtype: -1}
	code := frame[2]
	switch protocol.ProtocolFromUint8(frame[1]) {
	case protocol.ProtocolService:
		c.Protocol = "service"
		app := protocol.AppProtocolFromUint8(code)
		if app == protocol.AppProtoGatewayReportRequest || app == protocol.AppProtoGatewayReportAck {
			c.Protocol = "gateway_report"
		} else if app >= protocol.AppProtoGatewayMgmtHello && app <= protocol.AppProtoGatewayMgmtManifestHintBatch {
			c.Protocol = "gateway_mgmt"
		}
		// SDL also reserves service code 14 for PunchCancel.
		if app != protocol.AppProtoUnknown || code == 14 {
			c.Subtype = int(code)
		}
		if app == protocol.AppProtoClientStatusInfo {
			c.Reason = statusReason(frame[protocol.PacketHeaderSize:])
		}
	case protocol.ProtocolControl, protocol.ProtocolError:
		c.Protocol = "control"
		if frame[1] == byte(protocol.ProtocolError) {
			c.Protocol = "error"
		}
		if code >= 1 && code <= 6 {
			c.Subtype = int(code)
		}
	}
	m.mu.Lock()
	v := m.counts[c]
	v.Frames++
	v.Bytes += uint64(len(frame))
	m.counts[c] = v
	m.mu.Unlock()
}

func (m *trafficMeter) snapshot() *trafficSnapshot {
	m.mu.Lock()
	s := &trafficSnapshot{Generation: m.generation, SampledAt: time.Now().UnixMilli(), Counts: make([]trafficRow, 0, len(m.counts))}
	for c, v := range m.counts {
		r := trafficRow{trafficClass: c, trafficCount: v}
		if c.Subtype >= 0 {
			r.Code = &r.Subtype
		}
		s.Counts = append(s.Counts, r)
	}
	m.mu.Unlock()
	sort.Slice(s.Counts, func(i, j int) bool {
		a, b := s.Counts[i], s.Counts[j]
		if a.Outcome != b.Outcome {
			return a.Outcome < b.Outcome
		}
		if a.Protocol != b.Protocol {
			return a.Protocol < b.Protocol
		}
		if a.Subtype != b.Subtype {
			return a.Subtype < b.Subtype
		}
		return a.Reason < b.Reason
	})
	return s
}
