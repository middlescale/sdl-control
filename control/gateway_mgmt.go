package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"google.golang.org/protobuf/proto"
	"sdl-control/control/store"
	"sdl-control/protocol"
	"sdl-control/protocol/pb"
)

const (
	defaultGatewayAuthTTL          = 7 * 24 * time.Hour
	defaultGatewayMgmtHeartbeat    = 10 * time.Second
	gatewayMgmtAuthFreshnessWindow = 2 * time.Minute
	gatewayMgmtMaxHintQueueEntries = 4096
	gatewayMgmtHintBatchMaxItems   = 256
)

type GatewayMgmtWriteFunc func(pkt *protocol.Packet) error

type gatewayMgmtSession struct {
	gatewayID     string
	gatewayPubKey []byte
	capabilities  []string
	channel       *pb.GatewayChannel
	version       string
	writeFn       GatewayMgmtWriteFunc
	writeMu       sync.Mutex
	connectedAt   time.Time

	// Priority queues: high-priority packets (revocations, heartbeat acks) are
	// strictly drained before low-priority manifest hints or hint batches.
	highCh        chan *protocol.Packet
	lowBatchCh    chan *protocol.Packet
	hintMu        sync.Mutex
	pendingHints  map[string]*pb.GatewayManifestHint
	hintOrder     []string
	hintWakeCh    chan struct{}
	stopCh        chan struct{}
	stopOnce      sync.Once
	awaitingRevAck bool
}

func newGatewayMgmtSession(
	gatewayID string,
	pubKey []byte,
	caps []string,
	ch *pb.GatewayChannel,
	version string,
	writeFn GatewayMgmtWriteFunc,
	connectedAt time.Time,
	awaitingRevAck bool,
) *gatewayMgmtSession {
	s := &gatewayMgmtSession{
		gatewayID:      gatewayID,
		gatewayPubKey:  append([]byte(nil), pubKey...),
		capabilities:   append([]string(nil), caps...),
		channel:        cloneGatewayChannel(ch),
		version:        version,
		writeFn:        writeFn,
		connectedAt:    connectedAt,
		highCh:         make(chan *protocol.Packet, 256),
		lowBatchCh:     make(chan *protocol.Packet, 64),
		pendingHints:   make(map[string]*pb.GatewayManifestHint),
		hintWakeCh:     make(chan struct{}, 1),
		stopCh:         make(chan struct{}),
		awaitingRevAck: awaitingRevAck,
	}
	go s.runWriterLoop()
	return s
}

func (s *gatewayMgmtSession) close() {
	if s == nil {
		return
	}
	s.stopOnce.Do(func() {
		close(s.stopCh)
	})
}

func (s *gatewayMgmtSession) writePacketDirect(pkt *protocol.Packet) error {
	if s == nil || s.writeFn == nil || pkt == nil {
		return nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return s.writeFn(pkt)
}

func (s *gatewayMgmtSession) send(appProto protocol.AppProtocol, payload []byte) error {
	pkt := &protocol.Packet{
		Ver:       protocol.V3,
		Proto:     protocol.ProtocolService,
		AppProto:  appProto,
		SourceTTL: protocol.MAX_TTL,
		TTL:       protocol.MAX_TTL,
		SrcIP:     []byte{0, 0, 0, 1},
		DstIP:     []byte{0, 0, 0, 2},
		Payload:   payload,
	}
	return s.writePacketDirect(pkt)
}

func (s *gatewayMgmtSession) enqueueHighPriority(appProto protocol.AppProtocol, payload []byte) bool {
	if s == nil {
		return false
	}
	pkt := &protocol.Packet{
		Ver:       protocol.V3,
		Proto:     protocol.ProtocolService,
		AppProto:  appProto,
		SourceTTL: protocol.MAX_TTL,
		TTL:       protocol.MAX_TTL,
		SrcIP:     []byte{0, 0, 0, 1},
		DstIP:     []byte{0, 0, 0, 2},
		Payload:   payload,
	}
	select {
	case <-s.stopCh:
		return false
	case s.highCh <- pkt:
		return true
	default:
		// Never silently drop a revocation: fall back to direct serialized write.
		go func() {
			if err := s.writePacketDirect(pkt); err != nil {
				log.Warnf("gateway mgmt high-priority fallback write failed gateway=%s app=%d err=%v", s.gatewayID, appProto, err)
			}
		}()
		return true
	}
}

func (s *gatewayMgmtSession) enqueueLowBatch(pkt *protocol.Packet) {
	if s == nil || pkt == nil {
		return
	}
	select {
	case <-s.stopCh:
		return
	case s.lowBatchCh <- pkt:
	default:
		// Low-priority batch queue full: drop silently rather than blocking revocations.
	}
}

func gatewayHintCoalesceKey(h *pb.GatewayManifestHint) string {
	return h.GetIssuer() + "\x00" + hex.EncodeToString(h.GetNetworkInstanceId())
}

func mergeMinimalManifestHint(dst, src *pb.GatewayManifestHint) *pb.GatewayManifestHint {
	if dst == nil {
		return proto.Clone(src).(*pb.GatewayManifestHint)
	}
	merged := proto.Clone(dst).(*pb.GatewayManifestHint)
	if src.GetRevision() > merged.GetRevision() ||
		(src.GetRevision() == merged.GetRevision() && src.GetIssuanceSeq() > merged.GetIssuanceSeq()) {
		merged.Revision = src.GetRevision()
		merged.IssuanceSeq = src.GetIssuanceSeq()
	}
	if src.GetPolicyEpoch() > merged.GetPolicyEpoch() {
		merged.PolicyEpoch = src.GetPolicyEpoch()
	}
	return merged
}

func (s *gatewayMgmtSession) enqueueMinimalHint(hint *pb.GatewayManifestHint) {
	if s == nil || hint == nil || hint.GetIssuer() == "" || len(hint.GetNetworkInstanceId()) != 16 {
		return
	}
	if !hasCapability(s.capabilities, ManifestNotifyCapability) {
		return
	}
	key := gatewayHintCoalesceKey(hint)
	s.hintMu.Lock()
	if existing, ok := s.pendingHints[key]; ok {
		s.pendingHints[key] = mergeMinimalManifestHint(existing, hint)
	} else {
		if len(s.pendingHints) >= gatewayMgmtMaxHintQueueEntries && len(s.hintOrder) > 0 {
			oldest := s.hintOrder[0]
			s.hintOrder = s.hintOrder[1:]
			delete(s.pendingHints, oldest)
		}
		s.pendingHints[key] = proto.Clone(hint).(*pb.GatewayManifestHint)
		s.hintOrder = append(s.hintOrder, key)
	}
	s.hintMu.Unlock()
	select {
	case s.hintWakeCh <- struct{}{}:
	default:
	}
}

func (s *gatewayMgmtSession) popNextHint() *pb.GatewayManifestHint {
	s.hintMu.Lock()
	defer s.hintMu.Unlock()
	for len(s.hintOrder) > 0 {
		key := s.hintOrder[0]
		s.hintOrder = s.hintOrder[1:]
		if h, ok := s.pendingHints[key]; ok {
			delete(s.pendingHints, key)
			return h
		}
	}
	return nil
}

func (s *gatewayMgmtSession) drainHighPriority() bool {
	for {
		select {
		case <-s.stopCh:
			return false
		case pkt := <-s.highCh:
			if err := s.writePacketDirect(pkt); err != nil {
				log.Warnf("gateway mgmt high-priority write failed gateway=%s app=%d err=%v", s.gatewayID, pkt.AppProto, err)
			}
		default:
			return true
		}
	}
}

func (s *gatewayMgmtSession) runWriterLoop() {
	for {
		// Always drain ALL high-priority packets (revocations) before touching
		// any low-priority hint or hint batch.
		if !s.drainHighPriority() {
			return
		}

		// Try low-priority batch or hint if available, prioritizing highCh on wakeup.
		select {
		case <-s.stopCh:
			return
		case pkt := <-s.highCh:
			if err := s.writePacketDirect(pkt); err != nil {
				log.Warnf("gateway mgmt high-priority write failed gateway=%s app=%d err=%v", s.gatewayID, pkt.AppProto, err)
			}
			continue
		default:
		}

		if hint := s.popNextHint(); hint != nil {
			payload, err := proto.Marshal(&pb.GatewayMgmtManifestHint{
				MinimalHint: hint,
			})
			if err == nil {
				_ = s.send(protocol.AppProtoGatewayMgmtManifestHint, payload)
			}
			continue
		}

		select {
		case <-s.stopCh:
			return
		case pkt := <-s.highCh:
			if err := s.writePacketDirect(pkt); err != nil {
				log.Warnf("gateway mgmt high-priority write failed gateway=%s app=%d err=%v", s.gatewayID, pkt.AppProto, err)
			}
		case batchPkt := <-s.lowBatchCh:
			if !s.drainHighPriority() {
				return
			}
			_ = s.writePacketDirect(batchPkt)
		case <-s.hintWakeCh:
		}
	}
}

type gatewayMgmtPendingChallenge struct {
	gatewayID         string
	gatewayPubKey     []byte
	capabilities      []string
	channel           *pb.GatewayChannel
	version           string
	clientNonce       []byte
	serverNonce       []byte
	ackedRevSeq       uint64
	ackedBaselineSeq  uint64
	instanceCursors   map[string]uint64
	createdAt         time.Time
}

type gatewayMgmtManager struct {
	mu       sync.RWMutex
	sessions map[string]*gatewayMgmtSession // gateway_id -> active stream session
	pending  map[string]*gatewayMgmtPendingChallenge
	authTTL  time.Duration
	hbSecs   uint32
}

func newGatewayMgmtManager() *gatewayMgmtManager {
	authTTL := durationFromEnvSeconds("SDL_GATEWAY_AUTH_TTL_SECONDS", defaultGatewayAuthTTL)
	hbDur := durationFromEnvSeconds("SDL_GATEWAY_MGMT_HEARTBEAT_SECONDS", defaultGatewayMgmtHeartbeat)
	hbSecs := uint32(hbDur / time.Second)
	if hbSecs == 0 {
		hbSecs = 10
	}
	return &gatewayMgmtManager{
		sessions: make(map[string]*gatewayMgmtSession),
		pending:  make(map[string]*gatewayMgmtPendingChallenge),
		authTTL:  authTTL,
		hbSecs:   hbSecs,
	}
}

func (m *gatewayMgmtManager) unregisterSession(gatewayID string, sess *gatewayMgmtSession) {
	if m == nil || gatewayID == "" {
		return
	}
	m.mu.Lock()
	if cur, ok := m.sessions[gatewayID]; ok && (sess == nil || cur == sess) {
		delete(m.sessions, gatewayID)
		cur.close()
	} else if sess != nil {
		sess.close()
	}
	m.mu.Unlock()
}

func (m *gatewayMgmtManager) connectedSessionsSnapshot() []*gatewayMgmtSession {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*gatewayMgmtSession, 0, len(m.sessions))
	for _, s := range m.sessions {
		out = append(out, s)
	}
	return out
}

func (m *gatewayMgmtManager) isConnected(gatewayID string) bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.sessions[gatewayID]
	return ok
}

// GatewayMgmtConnState holds per-QUIC-stream state for a gateway management session.
type GatewayMgmtConnState struct {
	StreamKey string
	GatewayID string
	Session   *gatewayMgmtSession
}

func (c *Controller) CloseGatewayMgmtStream(state *GatewayMgmtConnState) {
	if c == nil || c.gatewayMgmt == nil || state == nil {
		return
	}
	if state.StreamKey != "" {
		c.gatewayMgmt.mu.Lock()
		delete(c.gatewayMgmt.pending, state.StreamKey)
		c.gatewayMgmt.mu.Unlock()
	}
	if state.GatewayID != "" && state.Session != nil {
		c.gatewayMgmt.unregisterSession(state.GatewayID, state.Session)
	}
}

func (c *Controller) HandleGatewayMgmtHelloPacket(
	pkt *protocol.Packet,
	state *GatewayMgmtConnState,
) (*protocol.Packet, error) {
	if c.gatewayMgmt == nil {
		return nil, errors.New("gateway management stream not initialized")
	}
	var req pb.GatewayMgmtHello
	if err := proto.Unmarshal(pkt.Payload, &req); err != nil {
		return nil, err
	}
	gwID := strings.TrimSpace(req.GetGatewayId())
	if gwID == "" {
		return nil, errors.New("gateway_id is required")
	}
	if len(req.GetGatewayPubKey()) != ed25519.PublicKeySize {
		return nil, errors.New("gateway_pub_key must be 32 bytes")
	}
	if len(req.GetClientNonce()) < 8 || len(req.GetClientNonce()) > 64 {
		return nil, errors.New("client_nonce must be 8..64 bytes")
	}
	channels, endpoint, err := c.validateGatewayReportedChannels(gwID, req.GetGatewayChannel())
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if req.GetClientTimeUnixMs() <= 0 || absDuration(now.Sub(time.UnixMilli(req.GetClientTimeUnixMs()))) > gatewayMgmtAuthFreshnessWindow {
		return nil, errors.New("gateway mgmt hello timestamp outside freshness window")
	}
	caps := normalizeCapabilities(req.GetCapabilities())
	if hasGatewayChannelKind(channels, pb.GatewayChannelKind_GATEWAY_CHANNEL_UDP) && !hasCapability(caps, capabilityGatewayUDPV2) {
		return nil, errors.New("udp gateway must advertise gateway_udp_v2")
	}
	if !hasGatewayChannelKind(channels, pb.GatewayChannelKind_GATEWAY_CHANNEL_UDP) {
		caps = removeCapability(caps, capabilityGatewayUDPV2)
	}

	// Record gateway seen (for admin approval discovery during online bootstrap).
	c.recordGatewaySeen(GatewayNodeInfo{
		GatewayID:     gwID,
		Endpoint:      endpoint,
		Version:       strings.TrimSpace(req.GetGatewayVersion()),
		Capabilities:  caps,
		Channels:      channels,
		GatewayPubKey: append([]byte(nil), req.GetGatewayPubKey()...),
		UpdatedAt:     now,
	})

	serverNonce := make([]byte, 24)
	if _, err := rand.Read(serverNonce); err != nil {
		return nil, err
	}
	issuer := c.effectiveAuthorityIssuer()
	approved, reason := c.checkGatewayIdentityApproval(gwID, endpoint, req.GetGatewayPubKey())

	instCursors := make(map[string]uint64, len(req.GetInstanceCursors()))
	for _, cur := range req.GetInstanceCursors() {
		if len(cur.GetNetworkInstanceId()) == 16 {
			if idStr, err := formatUUIDBytes(cur.GetNetworkInstanceId()); err == nil {
				instCursors[idStr] = cur.GetAckedSeq()
			}
		}
	}

	c.gatewayMgmt.mu.Lock()
	c.gatewayMgmt.pending[state.StreamKey] = &gatewayMgmtPendingChallenge{
		gatewayID:        gwID,
		gatewayPubKey:    append([]byte(nil), req.GetGatewayPubKey()...),
		capabilities:     caps,
		channel:          cloneGatewayChannel(channels[0]),
		version:          strings.TrimSpace(req.GetGatewayVersion()),
		clientNonce:      append([]byte(nil), req.GetClientNonce()...),
		serverNonce:      serverNonce,
		ackedRevSeq:      req.GetAckedRevocationSeq(),
		ackedBaselineSeq: req.GetAckedBaselineSeq(),
		instanceCursors:  instCursors,
		createdAt:        now,
	}
	c.gatewayMgmt.mu.Unlock()

	chal := &pb.GatewayMgmtChallenge{
		ServerNonce:      serverNonce,
		Issuer:           issuer,
		ServerTimeUnixMs: now.UnixMilli(),
		Approved:         approved,
		Reason:           reason,
	}
	payload, err := proto.Marshal(chal)
	if err != nil {
		return nil, err
	}
	return &protocol.Packet{
		Ver:       protocol.V3,
		Proto:     protocol.ProtocolService,
		AppProto:  protocol.AppProtoGatewayMgmtChallenge,
		SourceTTL: protocol.MAX_TTL,
		TTL:       protocol.MAX_TTL,
		SrcIP:     pkt.DstIP,
		DstIP:     pkt.SrcIP,
		Payload:   payload,
	}, nil
}

func (c *Controller) HandleGatewayMgmtAuthPacket(
	pkt *protocol.Packet,
	state *GatewayMgmtConnState,
	writeFn GatewayMgmtWriteFunc,
) (*protocol.Packet, []*protocol.Packet, error) {
	if c.gatewayMgmt == nil {
		return nil, nil, errors.New("gateway management stream not initialized")
	}
	var req pb.GatewayMgmtAuth
	if err := proto.Unmarshal(pkt.Payload, &req); err != nil {
		return nil, nil, err
	}
	c.gatewayMgmt.mu.Lock()
	pending, ok := c.gatewayMgmt.pending[state.StreamKey]
	if ok {
		delete(c.gatewayMgmt.pending, state.StreamKey)
	}
	c.gatewayMgmt.mu.Unlock()
	if !ok || pending == nil {
		return nil, nil, errors.New("no pending gateway mgmt challenge for stream")
	}
	now := time.Now()
	if now.Sub(pending.createdAt) > gatewayMgmtAuthFreshnessWindow {
		return nil, nil, errors.New("gateway mgmt challenge expired")
	}
	if req.GetAuthUnixMs() <= 0 || absDuration(now.Sub(time.UnixMilli(req.GetAuthUnixMs()))) > gatewayMgmtAuthFreshnessWindow {
		return nil, nil, errors.New("gateway mgmt auth timestamp outside freshness window")
	}
	if c.isLegacyRejectionRateLimited(LegacyMetricCapabilityRejected, nil, pending.gatewayID) {
		// Pre-auth short-circuit: avoid unbounded audit keys for unverified gateway_id.
		c.recordAndCheckLegacyRejection(legacyAuditUnknownGatewayKey, LegacyMetricCapabilityRejected, nil, pending.gatewayID, "rate_limited")
		return c.buildGatewayMgmtWelcomePacket(pkt, &pb.GatewayMgmtWelcome{
			Ok:        false,
			Reason:    "gateway_upgrade_required: rate limited repeated rejected auth attempts",
			GatewayId: pending.gatewayID,
		}), nil, nil
	}

	proof := &pb.GatewayMgmtAuthProof{
		GatewayId:      pending.gatewayID,
		GatewayPubKey:  pending.gatewayPubKey,
		ServerNonce:    pending.serverNonce,
		ClientNonce:    pending.clientNonce,
		AuthUnixMs:     req.GetAuthUnixMs(),
		Capabilities:   pending.capabilities,
		GatewayChannel: pending.channel,
		GatewayVersion: pending.version,
	}
	if err := VerifyGatewayMgmtAuth(ed25519.PublicKey(pending.gatewayPubKey), proof, req.GetSignature()); err != nil {
		return c.buildGatewayMgmtWelcomePacket(pkt, &pb.GatewayMgmtWelcome{
			Ok:        false,
			Reason:    "gateway_auth_signature_invalid",
			GatewayId: pending.gatewayID,
		}), nil, nil
	}

	endpoint := primaryGatewayEndpoint([]*pb.GatewayChannel{pending.channel})
	approved, reason := c.checkGatewayIdentityApproval(pending.gatewayID, endpoint, pending.gatewayPubKey)
	if !approved {
		return c.buildGatewayMgmtWelcomePacket(pkt, &pb.GatewayMgmtWelcome{
			Ok:        false,
			Reason:    reason,
			GatewayId: pending.gatewayID,
		}), nil, nil
	}

	if missing := missingGatewayCapabilitiesForChannel(pending.capabilities, pending.channel); len(missing) > 0 {
		rejectReason := fmt.Sprintf("gateway_upgrade_required: missing capabilities [%s]", strings.Join(missing, ", "))
		c.recordAndCheckLegacyRejection("__gateway__:"+pending.gatewayID, LegacyMetricCapabilityRejected, nil, pending.gatewayID, rejectReason)
		return c.buildGatewayMgmtWelcomePacket(pkt, &pb.GatewayMgmtWelcome{
			Ok:        false,
			Reason:    rejectReason,
			GatewayId: pending.gatewayID,
		}), nil, nil
	}

	issuer := c.effectiveAuthorityIssuer()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	signedAuth, authSeq, err := c.ensureSignedGatewayAuthorization(ctx, issuer, pending.gatewayID, endpoint, pending.gatewayPubKey, pending.channel, pending.capabilities, now)
	if err != nil {
		if errors.Is(err, errGatewayAuthorizationStateChanged) {
			return c.buildGatewayMgmtWelcomePacket(pkt, &pb.GatewayMgmtWelcome{
				Ok:        false,
				Reason:    "gateway_revoked",
				GatewayId: pending.gatewayID,
			}), nil, nil
		}
		log.Warnf("gateway mgmt auth signing failed gateway=%s err=%v", pending.gatewayID, err)
	}

	c.clearLegacyRejectionLimit(LegacyMetricCapabilityRejected, nil, pending.gatewayID)
	// Register gateway node alive with its verified long-term pubkey and auth_seq,
	// without resurrecting a gateway that was concurrently delisted.
	if !c.registerApprovedGatewayNodeWithIdentity(
		pending.gatewayID,
		endpoint,
		pending.version,
		pending.capabilities,
		[]*pb.GatewayChannel{cloneGatewayChannel(pending.channel)},
		pending.gatewayPubKey,
		authSeq,
	) {
		return c.buildGatewayMgmtWelcomePacket(pkt, &pb.GatewayMgmtWelcome{
			Ok:        false,
			Reason:    "gateway_revoked",
			GatewayId: pending.gatewayID,
		}), nil, nil
	}

	var minRetained, latestSeq uint64
	if c.pgStore != nil && issuer != "" {
		minRetained, latestSeq, _ = c.pgStore.GetRevocationBounds(ctx, issuer)
		// If gateway already persisted a higher/matching cursor across restart,
		// record it only if it is consistent with DB (do not jump past latestSeq).
		if pending.ackedRevSeq > 0 && pending.ackedRevSeq <= latestSeq &&
			(minRetained <= 1 || pending.ackedRevSeq+1 >= minRetained || pending.ackedBaselineSeq >= minRetained) {
			_, _ = c.pgStore.UpdateGatewayRevocationCursor(ctx, issuer, pending.gatewayID, pending.ackedRevSeq, pending.ackedBaselineSeq, pending.instanceCursors)
		}
	}

	welcome := &pb.GatewayMgmtWelcome{
		Ok:                    true,
		Reason:                "ok",
		GatewayId:             pending.gatewayID,
		Issuer:                issuer,
		SignedGatewayAuth:     signedAuth,
		RevocationBaselineSeq: minRetained,
		LatestRevocationSeq:   latestSeq,
		HeartbeatIntervalSecs: c.gatewayMgmt.hbSecs,
		Capabilities:          []string{GatewayMgmtStreamCapability, GatewayInstanceIsolationCapability, GatewayOfflineAuthCapability, ManifestNotifyCapability},
	}

	var followups []*protocol.Packet
	needRevocationSync := false
	if c.pgStore != nil && issuer != "" {
		if batchPkt, err := c.buildGatewayRevocationSyncPacket(ctx, issuer, pending.ackedRevSeq, pending.ackedBaselineSeq, pkt.DstIP, pkt.SrcIP); err != nil {
			log.Warnf("gateway revocation initial sync failed gateway=%s err=%v", pending.gatewayID, err)
		} else if batchPkt != nil {
			followups = append(followups, batchPkt)
			needRevocationSync = true
		}
	}

	sess := newGatewayMgmtSession(
		pending.gatewayID,
		pending.gatewayPubKey,
		pending.capabilities,
		pending.channel,
		pending.version,
		writeFn,
		now,
		needRevocationSync,
	)
	c.gatewayMgmt.mu.Lock()
	if prev, ok := c.gatewayMgmt.sessions[pending.gatewayID]; ok && prev != nil {
		prev.close()
	}
	c.gatewayMgmt.sessions[pending.gatewayID] = sess
	c.gatewayMgmt.mu.Unlock()
	state.GatewayID = pending.gatewayID
	state.Session = sess

	// Only attach initial manifest hint batches immediately if no revocation
	// baseline/delta is pending; otherwise defer until GatewayMgmtRevocationAck
	// confirms revocations are persisted (revocation strictly before hints).
	if !needRevocationSync && hasCapability(pending.capabilities, ManifestNotifyCapability) {
		hintBatches := c.buildGatewayInitialHintBatchPackets(ctx, issuer, pkt.DstIP, pkt.SrcIP)
		followups = append(followups, hintBatches...)
	}

	return c.buildGatewayMgmtWelcomePacket(pkt, welcome), followups, nil
}

func (c *Controller) HandleGatewayMgmtHeartbeatPacket(
	pkt *protocol.Packet,
	state *GatewayMgmtConnState,
) (*protocol.Packet, []*protocol.Packet, error) {
	if state == nil || state.GatewayID == "" || state.Session == nil {
		return nil, nil, errors.New("unauthenticated gateway mgmt heartbeat")
	}
	var req pb.GatewayMgmtHeartbeat
	if err := proto.Unmarshal(pkt.Payload, &req); err != nil {
		return nil, nil, err
	}
	if strings.TrimSpace(req.GetGatewayId()) != state.GatewayID {
		return nil, nil, errors.New("gateway_id mismatch on mgmt heartbeat")
	}
	now := time.Now()
	channels, endpoint, err := c.validateGatewayReportedChannels(state.GatewayID, req.GetGatewayChannel())
	if err != nil {
		return nil, nil, err
	}
	caps := normalizeCapabilities(req.GetCapabilities())
	if !hasGatewayChannelKind(channels, pb.GatewayChannelKind_GATEWAY_CHANNEL_UDP) {
		caps = removeCapability(caps, capabilityGatewayUDPV2)
	}
	rejectHeartbeat := func(rejectReason string) (*protocol.Packet, []*protocol.Packet, error) {
		if rejectReason == "gateway_revoked" {
			c.gatewayMgmt.unregisterSession(state.GatewayID, state.Session)
		}
		ackPayload, _ := proto.Marshal(&pb.GatewayMgmtHeartbeatAck{
			Ok:               false,
			Reason:           rejectReason,
			ServerTimeUnixMs: now.UnixMilli(),
		})
		return &protocol.Packet{
			Ver:       protocol.V3,
			Proto:     protocol.ProtocolService,
			AppProto:  protocol.AppProtoGatewayMgmtHeartbeatAck,
			SourceTTL: protocol.MAX_TTL,
			TTL:       protocol.MAX_TTL,
			SrcIP:     pkt.DstIP,
			DstIP:     pkt.SrcIP,
			Payload:   ackPayload,
		}, nil, nil
	}
	approved, reason := c.checkGatewayIdentityApproval(state.GatewayID, endpoint, state.Session.gatewayPubKey)
	if !approved {
		return rejectHeartbeat(reason)
	}

	issuer := c.effectiveAuthorityIssuer()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	var authSeq uint64
	var renewedAuth []byte
	if c.pgStore != nil && issuer != "" {
		if rec, err := c.pgStore.GetGatewayAuthorization(ctx, issuer, state.GatewayID); err == nil {
			if !rec.Approved || rec.RevokedAt != nil {
				return rejectHeartbeat("gateway_revoked")
			}
			authSeq = rec.AuthSeq
			if len(rec.SignedGatewayAuth) > 0 {
				if payload, vErr := VerifyGatewayAuthorization(rec.SignedGatewayAuth, c.authorityKeys.gwAuth.trustedKeys, issuer, state.GatewayID, state.Session.gatewayPubKey, now.UnixMilli()); vErr != nil ||
					payload.ExpiresAtUnixMs-now.UnixMilli() < int64(c.gatewayMgmt.authTTL/2/time.Millisecond) {
					sa, seq, sErr := c.ensureSignedGatewayAuthorization(ctx, issuer, state.GatewayID, endpoint, state.Session.gatewayPubKey, channels[0], caps, now)
					if sErr != nil {
						if errors.Is(sErr, errGatewayAuthorizationStateChanged) {
							return rejectHeartbeat("gateway_revoked")
						}
						log.Warnf("gateway mgmt heartbeat renewal failed gateway=%s err=%v", state.GatewayID, sErr)
					} else {
						renewedAuth = sa
						authSeq = seq
					}
				}
			}
		}
	}

	if !c.registerApprovedGatewayNodeWithIdentity(state.GatewayID, endpoint, strings.TrimSpace(req.GetGatewayVersion()), caps, channels, state.Session.gatewayPubKey, authSeq) {
		return rejectHeartbeat("gateway_revoked")
	}

	var latestSeq uint64
	var followups []*protocol.Packet
	gwRunID := strings.TrimSpace(req.GetGatewayRunId())
	// P5-03 30-day rollback wire compatibility: keep GatewayMgmtHeartbeat fields
	// 8..12 and GatewayMgmtHeartbeatAck fields 6..7 wire-compatible (echoing
	// gateway_run_id + final_report_acked=true on final_report), while tracking
	// Gateway legacy HMAC ticket rejections in-process only without writing new
	// migration audit DB rows.
	if gwRunID != "" && req.GetLegacyHmacTicketsRejectedTotal() > 0 {
		c.recordGatewayLegacyRejectedInMemory(state.GatewayID, gwRunID, int64(req.GetLegacyHmacTicketsRejectedTotal()))
	}
	finalReportAcked := req.GetFinalReport() && gwRunID != ""
	if c.pgStore != nil && issuer != "" {
		_, latestSeq, _ = c.pgStore.GetRevocationBounds(ctx, issuer)
		if req.GetAckedRevocationSeq() < latestSeq {
			cur, _ := c.pgStore.GetGatewayRevocationCursor(ctx, issuer, state.GatewayID)
			if batchPkt, bErr := c.buildGatewayRevocationSyncPacket(ctx, issuer, req.GetAckedRevocationSeq(), cur.AckedBaselineSeq, pkt.DstIP, pkt.SrcIP); bErr == nil && batchPkt != nil {
				followups = append(followups, batchPkt)
			}
		}
	}

	ackPayload, err := proto.Marshal(&pb.GatewayMgmtHeartbeatAck{
		Ok:                  true,
		Reason:              "ok",
		ServerTimeUnixMs:    now.UnixMilli(),
		LatestRevocationSeq: latestSeq,
		SignedGatewayAuth:   renewedAuth,
		GatewayRunId:        gwRunID,
		FinalReportAcked:    finalReportAcked,
	})
	if err != nil {
		return nil, nil, err
	}
	return &protocol.Packet{
		Ver:       protocol.V3,
		Proto:     protocol.ProtocolService,
		AppProto:  protocol.AppProtoGatewayMgmtHeartbeatAck,
		SourceTTL: protocol.MAX_TTL,
		TTL:       protocol.MAX_TTL,
		SrcIP:     pkt.DstIP,
		DstIP:     pkt.SrcIP,
		Payload:   ackPayload,
	}, followups, nil
}

func (c *Controller) HandleGatewayMgmtRevocationAckPacket(
	pkt *protocol.Packet,
	state *GatewayMgmtConnState,
) error {
	if state == nil || state.GatewayID == "" || state.Session == nil {
		return errors.New("unauthenticated gateway revocation ack")
	}
	var ack pb.GatewayMgmtRevocationAck
	if err := proto.Unmarshal(pkt.Payload, &ack); err != nil {
		return err
	}
	if strings.TrimSpace(ack.GetGatewayId()) != state.GatewayID {
		return errors.New("gateway_id mismatch on revocation ack")
	}
	if !ack.GetAppliedOk() {
		log.Warnf("gateway revocation apply failed gateway=%s seq=%d err=%s", state.GatewayID, ack.GetAckedSeq(), ack.GetError())
		return nil
	}
	issuer := c.effectiveAuthorityIssuer()
	if c.pgStore == nil || issuer == "" {
		return nil
	}
	instCursors := make(map[string]uint64, len(ack.GetInstanceCursors()))
	for _, cur := range ack.GetInstanceCursors() {
		if len(cur.GetNetworkInstanceId()) == 16 {
			if idStr, err := formatUUIDBytes(cur.GetNetworkInstanceId()); err == nil {
				instCursors[idStr] = cur.GetAckedSeq()
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := c.pgStore.UpdateGatewayRevocationCursor(ctx, issuer, state.GatewayID, ack.GetAckedSeq(), ack.GetBaselineSeq(), instCursors)
	if err != nil {
		return err
	}
	// Clear cached grants for devices involved in active VIP rebinds so new grants
	// immediately pick up the newly confirmed gateway.
	c.gatewayMu.Lock()
	c.gatewayGrantCache = make(map[string]cachedGatewayGrant)
	c.gatewayMu.Unlock()

	// If this gateway reconnected with pending revocation sync, now that
	// revocations are acknowledged we can safely enqueue active manifest hint
	// batches onto the low-priority queue.
	if state.Session != nil && hasCapability(state.Session.capabilities, ManifestNotifyCapability) {
		state.Session.hintMu.Lock()
		sendInitial := state.Session.awaitingRevAck
		state.Session.awaitingRevAck = false
		state.Session.hintMu.Unlock()
		if sendInitial {
			for _, batchPkt := range c.buildGatewayInitialHintBatchPackets(ctx, issuer, pkt.DstIP, pkt.SrcIP) {
				state.Session.enqueueLowBatch(batchPkt)
			}
		}
	}
	return nil
}

func (c *Controller) buildGatewayInitialHintBatchPackets(
	ctx context.Context,
	issuer string,
	srcIP, dstIP []byte,
) []*protocol.Packet {
	if c == nil || c.pgStore == nil || issuer == "" {
		return nil
	}
	rows, err := c.pgStore.ListActivePublishedManifestHints(ctx, issuer)
	if err != nil || len(rows) == 0 {
		return nil
	}
	hints := make([]*pb.GatewayManifestHint, 0, len(rows))
	for _, r := range rows {
		idBytes, err := decodeInstanceUUIDBytes(r.NetworkInstanceID)
		if err != nil {
			continue
		}
		hints = append(hints, &pb.GatewayManifestHint{
			Issuer:            r.Issuer,
			NetworkInstanceId: idBytes,
			Revision:          r.Revision,
			IssuanceSeq:       r.IssuanceSeq,
			PolicyEpoch:       r.SyncPolicyEpoch,
		})
	}
	if len(hints) == 0 {
		return nil
	}
	var out []*protocol.Packet
	for start := 0; start < len(hints); start += gatewayMgmtHintBatchMaxItems {
		end := start + gatewayMgmtHintBatchMaxItems
		if end > len(hints) {
			end = len(hints)
		}
		payload, err := proto.Marshal(&pb.GatewayMgmtManifestHintBatch{
			Hints: hints[start:end],
		})
		if err != nil {
			continue
		}
		out = append(out, &protocol.Packet{
			Ver:       protocol.V3,
			Proto:     protocol.ProtocolService,
			AppProto:  protocol.AppProtoGatewayMgmtManifestHintBatch,
			SourceTTL: protocol.MAX_TTL,
			TTL:       protocol.MAX_TTL,
			SrcIP:     srcIP,
			DstIP:     dstIP,
			Payload:   payload,
		})
	}
	return out
}

func (c *Controller) buildGatewayMgmtWelcomePacket(reqPkt *protocol.Packet, welcome *pb.GatewayMgmtWelcome) *protocol.Packet {
	payload, _ := proto.Marshal(welcome)
	return &protocol.Packet{
		Ver:       protocol.V3,
		Proto:     protocol.ProtocolService,
		AppProto:  protocol.AppProtoGatewayMgmtWelcome,
		SourceTTL: protocol.MAX_TTL,
		TTL:       protocol.MAX_TTL,
		SrcIP:     reqPkt.DstIP,
		DstIP:     reqPkt.SrcIP,
		Payload:   payload,
	}
}

func (c *Controller) buildGatewayRevocationSyncPacket(
	ctx context.Context,
	issuer string,
	ackedSeq uint64,
	ackedBaselineSeq uint64,
	srcIP, dstIP []byte,
) (*protocol.Packet, error) {
	if c.pgStore == nil || issuer == "" {
		return nil, nil
	}
	minRetained, latestSeq, err := c.pgStore.GetRevocationBounds(ctx, issuer)
	if err != nil {
		return nil, err
	}
	if latestSeq == 0 && minRetained <= 1 {
		return nil, nil
	}

	needFullBaseline := minRetained > 1 && ackedSeq+1 < minRetained && ackedBaselineSeq < minRetained
	var batch *pb.GatewayMgmtRevocationBatch
	if needFullBaseline {
		recs, baseLatest, err := c.pgStore.ListActiveRevocationBaseline(ctx, issuer, time.Now())
		if err != nil {
			return nil, err
		}
		signedList := make([]*pb.SignedGatewayRevocation, 0, len(recs))
		for _, r := range recs {
			var s pb.SignedGatewayRevocation
			if proto.Unmarshal(r.SignedRecord, &s) == nil {
				signedList = append(signedList, &s)
			}
		}
		baselineWatermark := baseLatest
		if minRetained > baselineWatermark {
			baselineWatermark = minRetained
		}
		batch = &pb.GatewayMgmtRevocationBatch{
			Issuer:       issuer,
			FullBaseline: true,
			BaselineSeq:  baselineWatermark,
			FromSeq:      minRetained,
			ToSeq:        baseLatest,
			Records:      signedList,
		}
	} else if ackedSeq < latestSeq {
		recs, err := c.pgStore.ListRevocationsSince(ctx, issuer, ackedSeq, 500)
		if err != nil {
			return nil, err
		}
		if len(recs) == 0 {
			return nil, nil
		}
		signedList := make([]*pb.SignedGatewayRevocation, 0, len(recs))
		var fromSeq, toSeq uint64
		for i, r := range recs {
			var s pb.SignedGatewayRevocation
			if proto.Unmarshal(r.SignedRecord, &s) == nil {
				signedList = append(signedList, &s)
			}
			if i == 0 {
				fromSeq = r.RevocationSeq
			}
			toSeq = r.RevocationSeq
		}
		batch = &pb.GatewayMgmtRevocationBatch{
			Issuer:       issuer,
			FullBaseline: false,
			BaselineSeq:  minRetained,
			FromSeq:      fromSeq,
			ToSeq:        toSeq,
			Records:      signedList,
		}
	} else {
		return nil, nil
	}
	payload, err := proto.Marshal(batch)
	if err != nil {
		return nil, err
	}
	return &protocol.Packet{
		Ver:       protocol.V3,
		Proto:     protocol.ProtocolService,
		AppProto:  protocol.AppProtoGatewayMgmtRevocationBatch,
		SourceTTL: protocol.MAX_TTL,
		TTL:       protocol.MAX_TTL,
		SrcIP:     srcIP,
		DstIP:     dstIP,
		Payload:   payload,
	}, nil
}

func (c *Controller) PushRevocationToConnectedGateways(rec store.PersistedRevocationRecord) {
	if c == nil || c.gatewayMgmt == nil || len(rec.SignedRecord) == 0 {
		return
	}
	var signed pb.SignedGatewayRevocation
	if err := proto.Unmarshal(rec.SignedRecord, &signed); err != nil {
		return
	}
	batch := &pb.GatewayMgmtRevocationBatch{
		Issuer:       rec.Issuer,
		FullBaseline: false,
		BaselineSeq:  1,
		FromSeq:      rec.RevocationSeq,
		ToSeq:        rec.RevocationSeq,
		Records:      []*pb.SignedGatewayRevocation{&signed},
	}
	payload, err := proto.Marshal(batch)
	if err != nil {
		return
	}
	for _, sess := range c.gatewayMgmt.connectedSessionsSnapshot() {
		sess.enqueueHighPriority(protocol.AppProtoGatewayMgmtRevocationBatch, payload)
	}
}

func (c *Controller) PushMinimalManifestHintToConnectedGateways(hint *pb.GatewayManifestHint) {
	if c == nil || c.gatewayMgmt == nil || hint == nil || hint.GetIssuer() == "" || len(hint.GetNetworkInstanceId()) != 16 {
		return
	}
	for _, sess := range c.gatewayMgmt.connectedSessionsSnapshot() {
		sess.enqueueMinimalHint(hint)
	}
}

func (c *Controller) PushManifestHintToConnectedGateways(hint *pb.ManifestShadowHint) {
	if c == nil || c.gatewayMgmt == nil || hint == nil {
		return
	}
	policy := c.GetNetworkOnDemandPolicy(hint.GetNetworkKey())
	minimal := &pb.GatewayManifestHint{
		Issuer:            hint.GetIssuer(),
		NetworkInstanceId: append([]byte(nil), hint.GetNetworkInstanceId()...),
		Revision:          hint.GetRevision(),
		IssuanceSeq:       hint.GetIssuanceSeq(),
		PolicyEpoch:       policy.SyncPolicyEpoch,
	}
	c.PushMinimalManifestHintToConnectedGateways(minimal)
}

func (c *Controller) checkGatewayIdentityApproval(gatewayID, endpoint string, pubKey []byte) (bool, string) {
	if !c.isGatewayAllowed(gatewayID, endpoint) {
		return false, "gateway_pending_approval"
	}
	issuer := c.effectiveAuthorityIssuer()
	if c.pgStore != nil && issuer != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		rec, err := c.pgStore.GetGatewayAuthorization(ctx, issuer, gatewayID)
		if err == nil {
			if rec.RevokedAt != nil || !rec.Approved {
				return false, "gateway_revoked"
			}
			if len(rec.GatewayPubKey) == ed25519.PublicKeySize && !bytes.Equal(rec.GatewayPubKey, pubKey) {
				return false, "gateway_pub_key_mismatch"
			}
		}
	}
	return true, "ok"
}

var errGatewayAuthorizationStateChanged = errors.New("gateway authorization revoked or changed concurrently")

func (c *Controller) ensureSignedGatewayAuthorization(
	ctx context.Context,
	issuer, gatewayID, endpoint string,
	gatewayPubKey []byte,
	ch *pb.GatewayChannel,
	caps []string,
	now time.Time,
) ([]byte, uint64, error) {
	if c.authorityKeys == nil || !c.authorityKeys.gwAuth.ready() || issuer == "" {
		return nil, 0, errors.New("gateway_auth signing key not configured")
	}
	desiredChannels := persistedChannelsFromProto([]*pb.GatewayChannel{ch})
	var authSeq uint64 = 1
	var existing *store.GatewayAuthorizationRecord
	if c.pgStore != nil {
		rec, err := c.pgStore.GetGatewayAuthorization(ctx, issuer, gatewayID)
		if err == nil {
			existing = &rec
			if !rec.Approved || rec.RevokedAt != nil {
				return nil, 0, errGatewayAuthorizationStateChanged
			}
			if rec.AuthSeq > 0 {
				authSeq = rec.AuthSeq
			}
			if len(rec.SignedGatewayAuth) > 0 && bytes.Equal(rec.GatewayPubKey, gatewayPubKey) &&
				rec.Endpoint == endpoint && bytes.Equal(rec.UDPPublicKey, ch.GetUdpPublicKey()) &&
				rec.UDPKeyID == ch.GetUdpKeyId() && stringSlicesEqual(rec.Capabilities, caps) {
				if payload, err := VerifyGatewayAuthorization(rec.SignedGatewayAuth, c.authorityKeys.gwAuth.trustedKeys, issuer, gatewayID, gatewayPubKey, now.UnixMilli()); err == nil &&
					payload.ExpiresAtUnixMs-now.UnixMilli() > int64(c.gatewayMgmt.authTTL/2/time.Millisecond) {
					if len(desiredChannels) > 0 && !persistedChannelsEqual(rec.Channels, desiredChannels) {
						updated, err := c.pgStore.UpdateGatewayAuthorizationChannels(ctx, issuer, gatewayID, rec.AuthSeq, desiredChannels)
						if err != nil {
							return nil, 0, err
						}
						if !updated {
							return nil, 0, errGatewayAuthorizationStateChanged
						}
					}
					return rec.SignedGatewayAuth, rec.AuthSeq, nil
				}
			}
			authSeq = rec.AuthSeq + 1
		} else if !errors.Is(err, sql.ErrNoRows) {
			return nil, 0, err
		}
	}
	nowUTC := now.UTC().Truncate(time.Millisecond)
	payload := &pb.GatewayAuthorizationPayload{
		SchemaVersion:   1,
		Issuer:          issuer,
		GatewayId:       gatewayID,
		GatewayPubKey:   append([]byte(nil), gatewayPubKey...),
		UdpPublicKey:    append([]byte(nil), ch.GetUdpPublicKey()...),
		UdpKeyId:        ch.GetUdpKeyId(),
		Capabilities:    append([]string(nil), caps...),
		AuthSeq:         authSeq,
		IssuedAtUnixMs:  nowUTC.UnixMilli(),
		NotBeforeUnixMs: nowUTC.Add(-5 * time.Second).UnixMilli(),
		ExpiresAtUnixMs: nowUTC.Add(c.gatewayMgmt.authTTL).UnixMilli(),
	}
	signed, err := SignGatewayAuthorization(c.authorityKeys.gwAuth.keyID, c.authorityKeys.gwAuth.privateKey, payload)
	if err != nil {
		return nil, 0, err
	}
	if c.pgStore != nil {
		rec := store.GatewayAuthorizationRecord{
			Issuer:            issuer,
			GatewayID:         gatewayID,
			Endpoint:          endpoint,
			GatewayPubKey:     gatewayPubKey,
			UDPPublicKey:      ch.GetUdpPublicKey(),
			UDPKeyID:          ch.GetUdpKeyId(),
			Capabilities:      caps,
			Channels:          desiredChannels,
			AuthSeq:           authSeq,
			SignedGatewayAuth: signed,
			Approved:          true,
		}
		var updated bool
		if existing != nil {
			updated, err = c.pgStore.RenewGatewayAuthorization(ctx, rec, existing.AuthSeq)
		} else {
			updated, err = c.pgStore.InsertGatewayAuthorizationIfAbsent(ctx, rec)
		}
		if err != nil {
			return nil, 0, err
		}
		if !updated {
			return nil, 0, errGatewayAuthorizationStateChanged
		}
	}
	return signed, authSeq, nil
}

func formatUUIDBytes(raw []byte) (string, error) {
	if len(raw) != 16 {
		return "", errors.New("uuid must be 16 bytes")
	}
	h := hex.EncodeToString(raw)
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32]), nil
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (c *Controller) validateGatewayReportedChannels(gatewayID string, ch *pb.GatewayChannel) ([]*pb.GatewayChannel, string, error) {
	if ch == nil {
		return nil, "", errors.New("gateway_channel is required")
	}
	normalized := cloneGatewayChannels([]*pb.GatewayChannel{ch})
	endpoint := primaryGatewayEndpoint(normalized)
	if endpoint == "" || len(normalized) == 0 {
		return nil, "", errors.New("gateway_channel must include a valid addr")
	}
	first := normalized[0]
	if first.GetKind() == pb.GatewayChannelKind_GATEWAY_CHANNEL_UDP &&
		(len(first.GetUdpPublicKey()) != 32 || strings.TrimSpace(first.GetUdpKeyId()) == "") {
		return nil, "", errors.New("UDP gateway_channel requires a 32-byte udp_public_key and udp_key_id")
	}
	if strings.TrimSpace(gatewayID) == strings.TrimSpace(c.cfg.DefaultGatewayID) &&
		gatewayServerName(endpoint) != defaultGatewayHost {
		return nil, "", fmt.Errorf("default gateway host must be %s", defaultGatewayHost)
	}
	return normalized, endpoint, nil
}

func absDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

func normalizeCapabilities(caps []string) []string {
	seen := make(map[string]struct{}, len(caps))
	out := make([]string, 0, len(caps))
	for _, capName := range caps {
		s := strings.TrimSpace(capName)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func hasGatewayChannelKind(channels []*pb.GatewayChannel, kind pb.GatewayChannelKind) bool {
	for _, ch := range channels {
		if ch != nil && ch.GetKind() == kind {
			return true
		}
	}
	return false
}

func removeCapability(caps []string, target string) []string {
	out := make([]string, 0, len(caps))
	for _, c := range caps {
		if c != target {
			out = append(out, c)
		}
	}
	return out
}
