package control

import (
	"encoding/json"
	"fmt"
	"net"
	"sdl-control/protocol"
	"sdl-control/protocol/pb"
	"sdl-control/util"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
	"google.golang.org/protobuf/proto"
)

type DebugWatchStartResult struct {
	RequestID       uint64
	WatchID         uint64
	UserID          string
	Group           string
	Name            string
	DeviceID        string
	VirtualIP       string
	StartedAtUnixMs int64
	ExpireAtUnixMs  int64
	SavedPath       string
}

type DebugWatchStopResult struct {
	RequestID       uint64
	WatchID         uint64
	UserID          string
	Group           string
	Name            string
	DeviceID        string
	VirtualIP       string
	StoppedAtUnixMs int64
	SavedPath       string
}

func (c *Controller) PrepareDebugWatchStartByName(
	name, userID, group string,
	sections []string,
	duration time.Duration,
) (*protocol.Packet, uint32, uint64, error) {
	match, ip, networkKey, err := c.findOnlineDeviceByName(name, userID, group)
	if err != nil {
		return nil, 0, 0, err
	}
	target := debugPendingTarget{
		NetworkKey: strings.TrimSpace(networkKey),
		DeviceID:   strings.TrimSpace(match.DeviceID),
		VirtualIP:  util.Uint32ToIP(ip).String(),
	}
	requestID, waiter := c.newDebugWatchStartWaiter(target)
	durationSec := uint32(duration / time.Second)
	if durationSec == 0 {
		durationSec = 300
	}
	req := &pb.DebugWatchStartRequest{
		RequestId:   requestID,
		Sections:    normalizeDebugSections(sections),
		DurationSec: durationSec,
		Reason:      "admin start_debug_watch",
	}
	payload, err := proto.Marshal(req)
	if err != nil {
		c.finishDebugWatchStartWaiter(requestID, waiter)
		return nil, 0, 0, err
	}
	packet := &protocol.Packet{
		Ver:             protocol.V3,
		Proto:           protocol.ProtocolService,
		AppProto:        protocol.AppProtoDebugWatchStartRequest,
		SourceTTL:       protocol.MAX_TTL,
		TTL:             protocol.MAX_TTL,
		SrcIP:           net.ParseIP("0.0.0.1"),
		DstIP:           util.Uint32ToIP(ip),
		Payload:         payload,
		RouteNetworkKey: networkKey,
	}
	return packet, ip, requestID, nil
}

func (c *Controller) AwaitDebugWatchStart(requestID uint64, timeout time.Duration) (DebugWatchStartResult, error) {
	c.debugMu.Lock()
	entry, ok := c.pendingDebugWatchStart[requestID]
	c.debugMu.Unlock()
	if !ok {
		return DebugWatchStartResult{}, fmt.Errorf("debug watch start request %d not found", requestID)
	}
	defer c.cancelDebugWatchStart(requestID)
	select {
	case result := <-entry.ch:
		if result.WatchID == 0 {
			return DebugWatchStartResult{}, fmt.Errorf("debug watch returned empty watch id")
		}
		return result, nil
	case <-time.After(timeout):
		return DebugWatchStartResult{}, fmt.Errorf("debug watch start timed out")
	}
}

func (c *Controller) PrepareDebugWatchStopByName(name, userID, group string) (*protocol.Packet, uint32, uint64, error) {
	match, ip, networkKey, err := c.findOnlineDeviceByName(name, userID, group)
	if err != nil {
		return nil, 0, 0, err
	}
	target := debugPendingTarget{
		NetworkKey: strings.TrimSpace(networkKey),
		DeviceID:   strings.TrimSpace(match.DeviceID),
		VirtualIP:  util.Uint32ToIP(ip).String(),
	}
	watchID := c.activeDebugWatchIDForDevice(match.DeviceID)
	requestID, waiter := c.newDebugWatchStopWaiter(target, watchID)
	req := &pb.DebugWatchStopRequest{
		RequestId: requestID,
		WatchId:   watchID,
		Reason:    "admin stop_debug_watch",
	}
	payload, err := proto.Marshal(req)
	if err != nil {
		c.finishDebugWatchStopWaiter(requestID, waiter)
		return nil, 0, 0, err
	}
	packet := &protocol.Packet{
		Ver:             protocol.V3,
		Proto:           protocol.ProtocolService,
		AppProto:        protocol.AppProtoDebugWatchStopRequest,
		SourceTTL:       protocol.MAX_TTL,
		TTL:             protocol.MAX_TTL,
		SrcIP:           net.ParseIP("0.0.0.1"),
		DstIP:           util.Uint32ToIP(ip),
		Payload:         payload,
		RouteNetworkKey: networkKey,
	}
	return packet, ip, requestID, nil
}

func (c *Controller) AwaitDebugWatchStop(requestID uint64, timeout time.Duration) (DebugWatchStopResult, error) {
	c.debugMu.Lock()
	entry, ok := c.pendingDebugWatchStop[requestID]
	c.debugMu.Unlock()
	if !ok {
		return DebugWatchStopResult{}, fmt.Errorf("debug watch stop request %d not found", requestID)
	}
	defer c.cancelDebugWatchStop(requestID)
	select {
	case result := <-entry.ch:
		return result, nil
	case <-time.After(timeout):
		return DebugWatchStopResult{}, fmt.Errorf("debug watch stop timed out")
	}
}

func (c *Controller) HandleDebugWatchStartResponse(packet *protocol.Packet) error {
	var resp pb.DebugWatchStartResponse
	if err := proto.Unmarshal(packet.Payload, &resp); err != nil {
		return err
	}
	result := c.decorateDebugWatchStartResult(packet, &resp)
	c.debugMu.Lock()
	entry, ok := c.pendingDebugWatchStart[result.RequestID]
	if !ok || entry.claimed {
		c.debugMu.Unlock()
		return fmt.Errorf("unexpected debug watch start response for request_id=%d", result.RequestID)
	}
	if !entry.target.matches(packet.RouteNetworkKey, result.DeviceID, result.VirtualIP) {
		c.debugMu.Unlock()
		return fmt.Errorf(
			"debug watch start response target mismatch for request_id=%d: expected=(net=%q,dev=%q,ip=%q) got=(net=%q,dev=%q,ip=%q)",
			result.RequestID,
			entry.target.NetworkKey,
			entry.target.DeviceID,
			entry.target.VirtualIP,
			strings.TrimSpace(packet.RouteNetworkKey),
			result.DeviceID,
			result.VirtualIP,
		)
	}
	if resp.GetOk() && (result.WatchID == 0 || result.WatchID != result.RequestID) {
		c.debugMu.Unlock()
		return fmt.Errorf("debug watch start response watch_id mismatch: request_id=%d watch_id=%d", result.RequestID, result.WatchID)
	}
	entry.claimed = true
	c.debugMu.Unlock()

	if resp.GetOk() {
		networkKey := strings.TrimSpace(packet.RouteNetworkKey)
		if networkKey == "" {
			networkKey = entry.target.NetworkKey
		}
		session := DebugWatchSession{
			WatchID:         result.WatchID,
			NetworkKey:      networkKey,
			UserID:          result.UserID,
			Group:           result.Group,
			Name:            result.Name,
			DeviceID:        result.DeviceID,
			VirtualIP:       result.VirtualIP,
			StartedAtUnixMs: result.StartedAtUnixMs,
			ExpireAtUnixMs:  result.ExpireAtUnixMs,
		}
		if c.debugStore != nil {
			stored, err := c.debugStore.StartWatch(session)
			if err != nil {
				log.Warnf("persist debug watch start failed watch_id=%d err=%v", session.WatchID, err)
			} else {
				session = stored
				result.SavedPath = stored.SessionDir
			}
		}
		c.debugMu.Lock()
		if previousWatchID, ok := c.activeDebugWatchByDevice[session.DeviceID]; ok {
			delete(c.activeDebugWatches, previousWatchID)
		}
		c.activeDebugWatches[session.WatchID] = session
		if session.DeviceID != "" {
			c.activeDebugWatchByDevice[session.DeviceID] = session.WatchID
		}
		c.debugMu.Unlock()
		entry.ch <- result
		return nil
	}
	entry.ch <- result
	return nil
}

func (c *Controller) HandleDebugWatchStopResponse(packet *protocol.Packet) error {
	var resp pb.DebugWatchStopResponse
	if err := proto.Unmarshal(packet.Payload, &resp); err != nil {
		return err
	}
	result := c.decorateDebugWatchStopResult(packet, &resp)
	packetNet := strings.TrimSpace(packet.RouteNetworkKey)
	var session DebugWatchSession
	var okSession bool
	var entry *pendingDebugWatchStopEntry
	var hasPending bool
	c.debugMu.Lock()
	if result.RequestID != 0 {
		entry, hasPending = c.pendingDebugWatchStop[result.RequestID]
		if hasPending {
			if entry.claimed {
				c.debugMu.Unlock()
				return fmt.Errorf("duplicate debug watch stop response for request_id=%d", result.RequestID)
			}
			if !entry.target.matches(packetNet, result.DeviceID, result.VirtualIP) {
				c.debugMu.Unlock()
				return fmt.Errorf(
					"debug watch stop response target mismatch for request_id=%d: expected=(net=%q,dev=%q,ip=%q) got=(net=%q,dev=%q,ip=%q)",
					result.RequestID,
					entry.target.NetworkKey,
					entry.target.DeviceID,
					entry.target.VirtualIP,
					packetNet,
					result.DeviceID,
					result.VirtualIP,
				)
			}
			if entry.watchID != 0 && result.WatchID != entry.watchID {
				c.debugMu.Unlock()
				return fmt.Errorf(
					"debug watch stop response watch_id mismatch for request_id=%d: expected=%d got=%d",
					result.RequestID,
					entry.watchID,
					result.WatchID,
				)
			}
		}
	}
	session, okSession = c.activeDebugWatches[result.WatchID]
	if okSession {
		if (session.NetworkKey != "" && packetNet != session.NetworkKey) ||
			(session.VirtualIP != "" && result.VirtualIP != "" && session.VirtualIP != result.VirtualIP) ||
			(session.DeviceID != "" && result.DeviceID != "" && session.DeviceID != result.DeviceID) {
			c.debugMu.Unlock()
			return fmt.Errorf(
				"debug watch stop source mismatch: watch_id=%d expected=(net=%q,dev=%q,ip=%q) got=(net=%q,dev=%q,ip=%q)",
				result.WatchID,
				session.NetworkKey,
				session.DeviceID,
				session.VirtualIP,
				packetNet,
				result.DeviceID,
				result.VirtualIP,
			)
		}
		delete(c.activeDebugWatches, result.WatchID)
		if session.DeviceID != "" {
			delete(c.activeDebugWatchByDevice, session.DeviceID)
		}
	}
	if hasPending {
		entry.claimed = true
	}
	c.debugMu.Unlock()
	if !okSession && !hasPending {
		return fmt.Errorf("unexpected debug watch stop response: request_id=%d watch_id=%d", result.RequestID, result.WatchID)
	}
	if okSession && c.debugStore != nil {
		if err := c.debugStore.FinishWatch(session, result.StoppedAtUnixMs); err != nil {
			log.Warnf("persist debug watch stop failed watch_id=%d err=%v", result.WatchID, err)
		}
		result.SavedPath = session.SessionDir
	}
	if hasPending {
		entry.ch <- result
	}
	return nil
}

func (c *Controller) HandleDebugWatchEvent(packet *protocol.Packet) error {
	var event pb.DebugWatchEvent
	if err := proto.Unmarshal(packet.Payload, &event); err != nil {
		return err
	}
	c.debugMu.Lock()
	session, ok := c.activeDebugWatches[event.GetWatchId()]
	c.debugMu.Unlock()
	if !ok {
		log.Debugf("drop debug watch event for unknown watch_id=%d", event.GetWatchId())
		return nil
	}
	packetNet := strings.TrimSpace(packet.RouteNetworkKey)
	if session.NetworkKey != "" && packetNet != session.NetworkKey {
		return fmt.Errorf("debug watch event network mismatch: watch_id=%d expected=%q got=%q", event.GetWatchId(), session.NetworkKey, packetNet)
	}
	if session.VirtualIP != "" && packet.SrcIP != nil && packet.SrcIP.String() != session.VirtualIP {
		return fmt.Errorf("debug watch event source mismatch: watch_id=%d expected=%s got=%s", event.GetWatchId(), session.VirtualIP, packet.SrcIP.String())
	}
	payload := json.RawMessage(event.GetPayloadJson())
	line := map[string]any{
		"watch_id":      event.GetWatchId(),
		"event_unix_ms": event.GetEventUnixMs(),
		"section":       event.GetSection(),
		"event_type":    event.GetEventType(),
	}
	if json.Valid(payload) {
		line["payload"] = payload
	} else {
		line["payload_raw"] = event.GetPayloadJson()
	}
	encoded, err := json.Marshal(line)
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	if c.debugStore != nil {
		return c.debugStore.AppendWatchEvent(session, encoded)
	}
	return nil
}

func (c *Controller) decorateDebugWatchStartResult(packet *protocol.Packet, resp *pb.DebugWatchStartResponse) DebugWatchStartResult {
	result := DebugWatchStartResult{
		RequestID:       resp.GetRequestId(),
		WatchID:         resp.GetWatchId(),
		StartedAtUnixMs: resp.GetStartedAtUnixMs(),
		ExpireAtUnixMs:  resp.GetExpireAtUnixMs(),
		VirtualIP:       packet.SrcIP.String(),
	}
	return c.decorateDebugWatchIdentity(result, packet)
}

func (c *Controller) decorateDebugWatchStopResult(packet *protocol.Packet, resp *pb.DebugWatchStopResponse) DebugWatchStopResult {
	result := DebugWatchStopResult{
		RequestID:       resp.GetRequestId(),
		WatchID:         resp.GetWatchId(),
		StoppedAtUnixMs: resp.GetStoppedAtUnixMs(),
		VirtualIP:       packet.SrcIP.String(),
	}
	identity := c.decorateDebugWatchIdentity(DebugWatchStartResult{VirtualIP: result.VirtualIP}, packet)
	result.UserID = identity.UserID
	result.Group = identity.Group
	result.Name = identity.Name
	result.DeviceID = identity.DeviceID
	result.VirtualIP = identity.VirtualIP
	return result
}

func (c *Controller) decorateDebugWatchIdentity(result DebugWatchStartResult, packet *protocol.Packet) DebugWatchStartResult {
	ip := util.IpToUint32(packet.SrcIP)
	c.nc.forEachVirtualNetworkRead(packet.RouteNetworkKey, func(_ string, network *NetworkInfo) bool {
		client, ok := network.Clients[ip]
		if !ok {
			return true
		}
		authGroup := clientAuthGroup(client, network.Group)
		result.Group = authGroup
		result.Name = client.Name
		result.DeviceID = client.DeviceId
		result.VirtualIP = util.Uint32ToIP(ip).String()
		if userID := strings.TrimSpace(client.UserID); userID != "" {
			result.UserID = userID
		} else if userID, ok := c.userIDForAuthedDevice(authGroup, client.DeviceId); ok {
			result.UserID = userID
		}
		return false
	})
	return result
}

func (c *Controller) newDebugWatchStartWaiter(target debugPendingTarget) (uint64, chan DebugWatchStartResult) {
	c.debugMu.Lock()
	defer c.debugMu.Unlock()
	c.debugWatchSeq++
	requestID := c.debugWatchSeq
	waiter := make(chan DebugWatchStartResult, 1)
	c.pendingDebugWatchStart[requestID] = &pendingDebugWatchStartEntry{
		target: target,
		ch:     waiter,
	}
	return requestID, waiter
}

func (c *Controller) finishDebugWatchStartWaiter(requestID uint64, waiter chan DebugWatchStartResult) {
	c.debugMu.Lock()
	defer c.debugMu.Unlock()
	if current, ok := c.pendingDebugWatchStart[requestID]; ok && current.ch == waiter {
		delete(c.pendingDebugWatchStart, requestID)
	}
}

func (c *Controller) cancelDebugWatchStart(requestID uint64) {
	c.debugMu.Lock()
	delete(c.pendingDebugWatchStart, requestID)
	c.debugMu.Unlock()
}

func (c *Controller) CancelDebugWatchStart(requestID uint64) {
	c.cancelDebugWatchStart(requestID)
}

func (c *Controller) newDebugWatchStopWaiter(target debugPendingTarget, watchID uint64) (uint64, chan DebugWatchStopResult) {
	c.debugMu.Lock()
	defer c.debugMu.Unlock()
	c.debugWatchSeq++
	requestID := c.debugWatchSeq
	waiter := make(chan DebugWatchStopResult, 1)
	c.pendingDebugWatchStop[requestID] = &pendingDebugWatchStopEntry{
		target:  target,
		watchID: watchID,
		ch:      waiter,
	}
	return requestID, waiter
}

func (c *Controller) finishDebugWatchStopWaiter(requestID uint64, waiter chan DebugWatchStopResult) {
	c.debugMu.Lock()
	defer c.debugMu.Unlock()
	if current, ok := c.pendingDebugWatchStop[requestID]; ok && current.ch == waiter {
		delete(c.pendingDebugWatchStop, requestID)
	}
}

func (c *Controller) cancelDebugWatchStop(requestID uint64) {
	c.debugMu.Lock()
	delete(c.pendingDebugWatchStop, requestID)
	c.debugMu.Unlock()
}

func (c *Controller) CancelDebugWatchStop(requestID uint64) {
	c.cancelDebugWatchStop(requestID)
}

func (c *Controller) activeDebugWatchIDForDevice(deviceID string) uint64 {
	c.debugMu.Lock()
	defer c.debugMu.Unlock()
	return c.activeDebugWatchByDevice[strings.TrimSpace(deviceID)]
}
