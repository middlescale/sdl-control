package control

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
	"google.golang.org/protobuf/proto"
	"sdl-control/config"
	"sdl-control/control/store"
	"sdl-control/protocol"
	"sdl-control/protocol/pb"
	"sdl-control/util"
)

// HandleGatewayReportPacket permanently rejects retired HTTP/3 GatewayReportRequest
// (AppProto 17) packets in P5-03 without touching attacker-controlled gateway_id
// audit keys. Gateways must connect via the persistent Ed25519 management stream.
func (c *Controller) HandleGatewayReportPacket(packet *protocol.Packet) (*protocol.Packet, error) {
	var req pb.GatewayReportRequest
	_ = proto.Unmarshal(packet.Payload, &req)
	gwID := strings.TrimSpace(req.GetGatewayId())
	c.recordAndCheckLegacyRejection(legacyAuditUnknownGatewayKey, LegacyMetricGatewayReportRejected, nil, legacyAuditUnknownGatewayKey, "legacy_gateway_report_retired")
	return c.buildGatewayReportAck(packet, &pb.GatewayReportAck{
		Ok:           false,
		Reason:       "legacy_gateway_report_retired: upgrade gateway to gateway_mgmt_stream_v1",
		GatewayId:    gwID,
		ExpireUnixMs: time.Now().Add(2 * time.Minute).UnixMilli(),
	})
}

func (c *Controller) buildGatewayReportAck(packet *protocol.Packet, ack *pb.GatewayReportAck) (*protocol.Packet, error) {
	payload, err := proto.Marshal(ack)
	if err != nil {
		return nil, err
	}
	return &protocol.Packet{
		Ver:       protocol.V3,
		Proto:     protocol.ProtocolService,
		AppProto:  protocol.AppProtoRetiredGatewayReportAck,
		SourceTTL: protocol.MAX_TTL,
		TTL:       protocol.MAX_TTL,
		SrcIP:     packet.DstIP,
		DstIP:     packet.SrcIP,
		Payload:   payload,
	}, nil
}

func (c *Controller) ApproveGatewayNode(gatewayID, endpoint string) {
	c.gatewayMu.Lock()
	prev, existed := c.gatewayAllow[gatewayID]
	changed := !existed || prev != endpoint
	c.gatewayAllow[gatewayID] = endpoint
	c.persistGatewayApprovalLocked()
	if changed {
		c.invalidateGatewayShadowAuthorityLocked()
	}
	c.gatewayMu.Unlock()
}

func (c *Controller) ApproveGatewayNodeByID(gatewayID string) error {
	c.gatewayMu.Lock()
	defer c.gatewayMu.Unlock()
	gatewayID = strings.TrimSpace(gatewayID)
	if gatewayID == "" {
		return fmt.Errorf("gateway_id is required")
	}
	if gatewayID == strings.TrimSpace(c.cfg.DefaultGatewayID) {
		return nil
	}
	if endpoint, ok := c.gatewayAllow[gatewayID]; ok && strings.TrimSpace(endpoint) != "" {
		return nil
	}
	seen, ok := c.gatewaySeen[gatewayID]
	if !ok || strings.TrimSpace(seen.Endpoint) == "" {
		return fmt.Errorf("gateway %s has no pending report", gatewayID)
	}
	c.gatewayAllow[gatewayID] = seen.Endpoint
	c.gatewayNodes[gatewayID] = seen
	c.persistGatewayApprovalLocked()
	c.invalidateGatewayShadowAuthorityLocked()
	return nil
}

func (c *Controller) DelistGatewayNodeByID(gatewayID string) error {
	c.gatewayMu.Lock()
	gatewayID = strings.TrimSpace(gatewayID)
	if gatewayID == "" {
		c.gatewayMu.Unlock()
		return fmt.Errorf("gateway_id is required")
	}
	if gatewayID == strings.TrimSpace(c.cfg.DefaultGatewayID) {
		c.gatewayMu.Unlock()
		return fmt.Errorf("default gateway %s cannot be delisted", gatewayID)
	}
	_, allowed := c.gatewayAllow[gatewayID]
	node, active := c.gatewayNodes[gatewayID]
	_, seen := c.gatewaySeen[gatewayID]
	if !allowed && !active && !seen {
		c.gatewayMu.Unlock()
		return fmt.Errorf("gateway %s not found", gatewayID)
	}
	if active {
		c.gatewaySeen[gatewayID] = node
	}
	delete(c.gatewayAllow, gatewayID)
	delete(c.gatewayNodes, gatewayID)
	c.deleteGatewayGrantCacheForGatewayLocked(gatewayID)
	c.persistGatewayApprovalLocked()
	if allowed {
		c.invalidateGatewayShadowAuthorityLocked()
	}
	pgStore := c.pgStore
	issuer := c.effectiveAuthorityIssuer()
	c.gatewayMu.Unlock()
	if pgStore != nil && issuer != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		now := time.Now().UTC()
		if rec, err := pgStore.GetGatewayAuthorization(ctx, issuer, gatewayID); err == nil {
			rec.Approved = false
			rec.RevokedAt = &now
			_, _ = pgStore.UpsertGatewayAuthorization(ctx, rec)
		}
		_, _ = c.RecordGatewayRevocation(ctx, gatewayID)
		cancel()
	}
	if c.gatewayMgmt != nil {
		c.gatewayMgmt.unregisterSession(gatewayID, nil)
	}
	return nil
}

func (c *Controller) ListGateways() []GatewayAdminView {
	c.gatewayMu.RLock()
	defer c.gatewayMu.RUnlock()
	now := time.Now()
	byID := map[string]GatewayAdminView{}
	defaultID := strings.TrimSpace(c.cfg.DefaultGatewayID)
	for gatewayID, endpoint := range c.gatewayAllow {
		item := byID[gatewayID]
		item.GatewayID = gatewayID
		item.Endpoint = endpoint
		item.Approved = true
		if gatewayID == defaultID {
			item.Default = true
		}
		byID[gatewayID] = item
	}
	for gatewayID, seen := range c.gatewaySeen {
		item, ok := byID[gatewayID]
		if !ok {
			item = GatewayAdminView{
				GatewayID: gatewayID,
				Endpoint:  seen.Endpoint,
			}
		}
		if strings.TrimSpace(item.Endpoint) == "" {
			item.Endpoint = seen.Endpoint
		}
		item.Reported = true
		item.Alive = now.Sub(seen.UpdatedAt) <= gatewayNodeLease
		item.Version = seen.Version
		item.Capabilities = append([]string{}, seen.Capabilities...)
		item.UpdatedAtUnix = seen.UpdatedAt.Unix()
		byID[gatewayID] = item
	}
	for gatewayID, item := range byID {
		if node, ok := c.gatewayNodes[gatewayID]; ok && (strings.TrimSpace(item.Endpoint) == "" || strings.TrimSpace(node.Endpoint) == strings.TrimSpace(item.Endpoint)) {
			item.Endpoint = node.Endpoint
			item.Reported = true
			item.Alive = now.Sub(node.UpdatedAt) <= gatewayNodeLease
			item.Version = node.Version
			item.Capabilities = append([]string{}, node.Capabilities...)
			item.UpdatedAtUnix = node.UpdatedAt.Unix()
			byID[gatewayID] = item
		}
	}
	result := make([]GatewayAdminView, 0, len(byID))
	var cursors map[string]store.GatewayRevocationCursorRecord
	if c.pgStore != nil && c.effectiveAuthorityIssuer() != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		cursors, _ = c.pgStore.ListGatewayRevocationCursors(ctx, c.effectiveAuthorityIssuer())
		cancel()
	}
	for _, item := range byID {
		if node, ok := c.gatewayNodes[item.GatewayID]; ok {
			if len(node.GatewayPubKey) > 0 {
				item.GatewayPubKeyHex = hex.EncodeToString(node.GatewayPubKey)
			}
			item.AuthSeq = node.AuthSeq
		} else if seen, ok := c.gatewaySeen[item.GatewayID]; ok && len(seen.GatewayPubKey) > 0 {
			item.GatewayPubKeyHex = hex.EncodeToString(seen.GatewayPubKey)
		}
		if c.gatewayMgmt != nil {
			item.MgmtStreamConnected = c.gatewayMgmt.isConnected(item.GatewayID)
		}
		if cur, ok := cursors[item.GatewayID]; ok {
			item.AckedRevocationSeq = cur.AckedRevocationSeq
		}
		result = append(result, item)
	}
	return result
}

func (c *Controller) isGatewayAllowed(gatewayID, endpoint string) bool {
	c.gatewayMu.RLock()
	defer c.gatewayMu.RUnlock()
	if strings.TrimSpace(gatewayID) == strings.TrimSpace(c.cfg.DefaultGatewayID) {
		return true
	}
	allowedEndpoint, ok := c.gatewayAllow[gatewayID]
	return ok && strings.TrimSpace(allowedEndpoint) == strings.TrimSpace(endpoint)
}

func (c *Controller) RegisterGatewayNode(gatewayID, endpoint string, capabilities []string, _ string, _ []byte) {
	c.RegisterGatewayNodeWithTransport(
		gatewayID,
		capabilities,
		[]*pb.GatewayChannel{{
			Kind:       pb.GatewayChannelKind_GATEWAY_CHANNEL_QUIC,
			Addr:       "quic://" + strings.TrimSpace(endpoint),
			ServerName: gatewayServerName(endpoint),
		}},
	)
}

func (c *Controller) RegisterGatewayNodeWithTransport(
	gatewayID string,
	capabilities []string,
	channels []*pb.GatewayChannel,
) {
	c.RegisterGatewayNodeWithTransportVersion(gatewayID, "", capabilities, channels)
}

func (c *Controller) RegisterGatewayNodeWithTransportVersion(
	gatewayID, version string,
	capabilities []string,
	channels []*pb.GatewayChannel,
) {
	c.RegisterGatewayNodeWithIdentity(gatewayID, "", version, capabilities, channels, nil, 0)
}

func (c *Controller) RegisterGatewayNodeWithIdentity(
	gatewayID, explicitEndpoint, version string,
	capabilities []string,
	channels []*pb.GatewayChannel,
	gatewayPubKey []byte,
	authSeq uint64,
) {
	c.gatewayMu.Lock()
	normalizedChannels := cloneGatewayChannels(channels)
	endpoint := primaryGatewayEndpoint(normalizedChannels)
	if endpoint == "" {
		endpoint = strings.TrimSpace(explicitEndpoint)
	}
	if endpoint == "" || len(normalizedChannels) == 0 {
		c.gatewayMu.Unlock()
		log.Warnf("skip gateway registration with no valid channels: gateway_id=%s", strings.TrimSpace(gatewayID))
		return
	}
	prevEndpoint, existed := c.gatewayAllow[gatewayID]
	allowChanged := !existed || prevEndpoint != endpoint
	prevNode := c.gatewayNodes[gatewayID]
	pubCopy := append([]byte(nil), gatewayPubKey...)
	if len(pubCopy) == 0 && len(prevNode.GatewayPubKey) > 0 {
		pubCopy = append([]byte(nil), prevNode.GatewayPubKey...)
	}
	if authSeq == 0 {
		authSeq = prevNode.AuthSeq
	}
	c.gatewayAllow[gatewayID] = endpoint
	c.gatewayNodes[gatewayID] = GatewayNodeInfo{
		GatewayID:     gatewayID,
		Endpoint:      endpoint,
		Version:       strings.TrimSpace(version),
		Capabilities:  append([]string{}, capabilities...),
		Channels:      normalizedChannels,
		GatewayPubKey: pubCopy,
		AuthSeq:       authSeq,
		UpdatedAt:     time.Now(),
	}
	delete(c.gatewaySeen, gatewayID)
	c.persistGatewayApprovalLocked()
	if allowChanged {
		c.invalidateGatewayShadowAuthorityLocked()
	}
	c.gatewayMu.Unlock()
	if allowChanged {
		c.NotifyShadowAuthorityChanged()
	}
}

func (c *Controller) recordGatewaySeen(info GatewayNodeInfo) {
	c.gatewayMu.Lock()
	c.gatewaySeen[info.GatewayID] = info
	c.gatewayMu.Unlock()
}

func (c *Controller) buildGatewayAccessGrant(networkKey string, virtualIP uint32, deviceID string) *pb.GatewayAccessGrant {
	return selectPrimaryGatewayGrant(c.buildGatewayAccessGrants(networkKey, virtualIP, deviceID))
}

func (c *Controller) buildGatewayAccessGrants(networkKey string, virtualIP uint32, deviceID string) []*pb.GatewayAccessGrant {
	grants, _ := c.buildGatewayAccessGrantsWithPolicyRev(networkKey, virtualIP, deviceID)
	return grants
}

func (c *Controller) buildGatewayAccessGrantsWithPolicyRev(networkKey string, virtualIP uint32, deviceID string) ([]*pb.GatewayAccessGrant, uint64) {
	grants, policyRev, _ := c.buildGatewayAccessGrantsLocked(networkKey, virtualIP, deviceID, gatewayGrantBuildOptions{})
	return grants, policyRev
}

func (c *Controller) buildGatewayAccessGrantsForExistingClient(networkKey string, virtualIP uint32, deviceID string, clientCapabilities []string) ([]*pb.GatewayAccessGrant, uint64) {
	grants, policyRev, _ := c.buildGatewayAccessGrantsLocked(networkKey, virtualIP, deviceID, gatewayGrantBuildOptions{
		retainExisting:     true,
		clientCapabilities: clientCapabilities,
	})
	return filterCompatibleGatewayGrants(grants, clientCapabilities), policyRev
}

func (c *Controller) buildGatewayAccessGrantsForRefresh(
	networkKey string,
	virtualIP uint32,
	deviceID string,
	lastSessionID uint64,
	forceReissue bool,
	clientCapabilities []string,
) ([]*pb.GatewayAccessGrant, uint64, bool) {
	grants, policyRev, changed := c.buildGatewayAccessGrantsLocked(networkKey, virtualIP, deviceID, gatewayGrantBuildOptions{
		lastSessionID:      lastSessionID,
		forceReissue:       forceReissue,
		refresh:            true,
		retainExisting:     true,
		clientCapabilities: clientCapabilities,
	})
	return filterCompatibleGatewayGrants(grants, clientCapabilities), policyRev, changed
}

// Filter both live and retained grants at delivery, without modifying cached grants.
func filterCompatibleGatewayGrants(grants []*pb.GatewayAccessGrant, clientCapabilities []string) []*pb.GatewayAccessGrant {
	clientUDPV2 := hasCapability(clientCapabilities, capabilityGatewayUDPV2)
	kept := grants[:0]
	for _, grant := range grants {
		if grant.GetGatewayChannel().GetKind() == pb.GatewayChannelKind_GATEWAY_CHANNEL_UDP &&
			(!clientUDPV2 || !hasCapability(grant.GetGatewayCapabilities(), capabilityGatewayUDPV2)) {
			continue
		}
		kept = append(kept, grant)
	}
	return kept
}

type gatewayGrantAuthorityContext struct {
	issuer                 string
	instanceIDBytes        []byte
	authorityEnabled       bool
	lookupErr              error
	hasBinding             bool
	devicePubKey           []byte
	bindingRevision        uint64
	bindingAuthorizedUntil time.Time
	rebindRequiredRevSeq   uint64
	gatewayAckedSeq        map[string]uint64
}

func (c *Controller) loadGatewayGrantAuthorityContext(networkKey, deviceID string, now time.Time) gatewayGrantAuthorityContext {
	var out gatewayGrantAuthorityContext
	if c == nil || c.pgStore == nil || c.manifestShadow == nil {
		return out
	}
	issuer := c.effectiveAuthorityIssuer()
	if issuer == "" {
		return out
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	st, err := c.pgStore.GetNetworkAuthorityState(ctx, issuer, networkKey)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return out
		}
		log.Warnf("loadGatewayGrantAuthorityContext failed network=%s device=%s: %v (fail-closed)", networkKey, deviceID, err)
		return gatewayGrantAuthorityContext{lookupErr: err}
	}
	idBytes, err := decodeInstanceUUIDBytes(st.NetworkInstanceID)
	if err != nil {
		log.Warnf("loadGatewayGrantAuthorityContext invalid instance id network=%s id=%q: %v (fail-closed)", networkKey, st.NetworkInstanceID, err)
		return gatewayGrantAuthorityContext{lookupErr: err}
	}
	out.issuer = issuer
	out.instanceIDBytes = idBytes
	out.authorityEnabled = st.AuthorityEnabled

	binding, err := c.pgStore.GetMemberBindingByDevice(ctx, issuer, st.NetworkInstanceID, deviceID)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			log.Warnf("loadGatewayGrantAuthorityContext binding lookup failed network=%s device=%s: %v (fail-closed)", networkKey, deviceID, err)
			return gatewayGrantAuthorityContext{lookupErr: err}
		}
	} else {
		out.hasBinding = true
		out.devicePubKey = binding.DevicePubKey
		out.bindingRevision = binding.BindingRevision
		out.bindingAuthorizedUntil = binding.AuthorizedUntil
	}
	rebind, err := c.pgStore.GetActiveVIPRebindForDevice(ctx, issuer, st.NetworkInstanceID, deviceID, now)
	if err != nil {
		log.Warnf("loadGatewayGrantAuthorityContext rebind lookup failed network=%s device=%s: %v (fail-closed)", networkKey, deviceID, err)
		return gatewayGrantAuthorityContext{lookupErr: err}
	}
	if rebind != nil {
		out.rebindRequiredRevSeq = rebind.RevocationSeq
		cursors, cErr := c.pgStore.ListGatewayRevocationCursors(ctx, issuer)
		if cErr != nil {
			log.Warnf("loadGatewayGrantAuthorityContext revocation cursor lookup failed network=%s device=%s: %v (fail-closed)", networkKey, deviceID, cErr)
			return gatewayGrantAuthorityContext{lookupErr: cErr}
		}
		out.gatewayAckedSeq = make(map[string]uint64, len(cursors))
		for gwID, cur := range cursors {
			out.gatewayAckedSeq[gwID] = cur.AckedRevocationSeq
		}
	}
	return out
}

func (c *Controller) buildGatewayAccessGrantsLocked(
	networkKey string,
	virtualIP uint32,
	deviceID string,
	opts gatewayGrantBuildOptions,
) ([]*pb.GatewayAccessGrant, uint64, bool) {
	now := time.Now()
	authCtx := c.loadGatewayGrantAuthorityContext(networkKey, deviceID, now)

	c.gatewayMu.Lock()
	defer c.gatewayMu.Unlock()
	nodes := c.approvedAliveGatewayNodesLocked(now)
	policyRev, _ := c.syncGatewayGrantPolicyLocked(nodes)
	c.pruneGatewayGrantCacheLocked(now)
	if authCtx.lookupErr != nil {
		return nil, policyRev, false
	}
	if len(nodes) == 0 && !opts.retainExisting {
		return nil, policyRev, false
	}
	if opts.refresh && opts.lastSessionID != 0 {
		opts.lastSessionIDValid = c.gatewayGrantSessionKnownLocked(networkKey, virtualIP, deviceID, opts.lastSessionID)
	}
	grantTTL := gatewayGrantHardTTL
	softLead := gatewayGrantSoftRefreshLead
	odEnabled := c.GetNetworkOnDemandPolicy(networkKey).OnDemandControlEnabled
	if odEnabled && strings.TrimSpace(os.Getenv("GATEWAY_GRANT_HARD_TTL_SECONDS")) == "" {
		grantTTL = durationFromEnvSeconds("GATEWAY_GRANT_ONDEMAND_HARD_TTL_SECONDS", 72*time.Hour)
		softLead = grantTTL / 2
	}
	hardExpire := now.Add(grantTTL)
	if authCtx.hasBinding && !authCtx.bindingAuthorizedUntil.IsZero() && authCtx.bindingAuthorizedUntil.Before(hardExpire) {
		hardExpire = authCtx.bindingAuthorizedUntil
	}
	if !hardExpire.After(now) {
		return nil, policyRev, false
	}
	softRefreshAfter := hardExpire.Add(-softLead)
	halfWindow := now.Add(hardExpire.Sub(now) / 2)
	if softRefreshAfter.Before(now) || (odEnabled && softRefreshAfter.After(halfWindow)) {
		softRefreshAfter = halfWindow
	}
	leaseSecs := uint32(gatewayGrantLease / time.Second)
	graceSecs := uint32(gatewayGrantGrace / time.Second)
	grants := make([]*pb.GatewayAccessGrant, 0, len(nodes))
	changed := false
	for index, node := range nodes {
		// Fixed VIP rebind gate: during the risk window, omit Gateways that
		// have not confirmed revocation_seq >= rebind.RevocationSeq.
		if authCtx.rebindRequiredRevSeq > 0 {
			if authCtx.gatewayAckedSeq[node.GatewayID] < authCtx.rebindRequiredRevSeq {
				continue
			}
		}
		grant, grantChanged := c.gatewayAccessGrantForNodeLocked(
			networkKey,
			virtualIP,
			deviceID,
			node,
			uint64(index),
			hardExpire.UnixMilli(),
			softRefreshAfter.UnixMilli(),
			leaseSecs,
			graceSecs,
			policyRev,
			opts,
			authCtx,
			now,
		)
		if grant != nil {
			grants = append(grants, grant)
			changed = changed || grantChanged
		}
	}
	sortGatewayAccessGrants(grants, strings.TrimSpace(c.cfg.DefaultGatewayID))
	return grants, policyRev, changed
}

func (c *Controller) gatewayAccessGrantForNodeLocked(
	networkKey string,
	virtualIP uint32,
	deviceID string,
	node GatewayNodeInfo,
	sessionSalt uint64,
	expireUnixMs int64,
	refreshAfterUnixMs int64,
	leaseSecs uint32,
	graceSecs uint32,
	policyRev uint64,
	opts gatewayGrantBuildOptions,
	authCtx gatewayGrantAuthorityContext,
	now time.Time,
) (*pb.GatewayAccessGrant, bool) {
	if !c.shouldIssueGatewayTicketV2(node, opts.clientCapabilities, authCtx) {
		return nil, false
	}
	ticketMode := fmt.Sprintf("v2:%d", authCtx.bindingRevision)
	cacheKey := gatewayGrantCacheKey(networkKey, virtualIP, deviceID, node.GatewayID) + "|" + ticketMode
	nodeFingerprint := gatewayGrantNodeFingerprint(node) + "|" + ticketMode
	cached, ok := c.gatewayGrantCache[cacheKey]
	if opts.refresh {
		if !opts.forceReissue && ok &&
			cached.nodeFingerprint == nodeFingerprint &&
			cached.grant != nil &&
			cached.expireUnixMs > now.Add(30*time.Second).UnixMilli() {
			if opts.lastSessionID == 0 || opts.lastSessionIDValid {
				grant := cloneGatewayAccessGrant(cached.grant)
				grant.PolicyRev = policyRev
				return grant, false
			}
		}
	} else if ok &&
		cached.nodeFingerprint == nodeFingerprint &&
		cached.grant != nil &&
		cached.expireUnixMs > now.Add(30*time.Second).UnixMilli() {
		grant := cloneGatewayAccessGrant(cached.grant)
		grant.PolicyRev = policyRev
		return grant, false
	}

	sessionID := uint64(now.UnixNano()) + sessionSalt
	if opts.refresh && !opts.forceReissue && opts.lastSessionID != 0 && ok &&
		cached.grant != nil &&
		cached.grant.GetSessionId() == opts.lastSessionID {
		sessionID = opts.lastSessionID
	}
	grant := c.buildGatewayAccessGrantForNode(
		networkKey,
		virtualIP,
		deviceID,
		node,
		sessionID,
		expireUnixMs,
		refreshAfterUnixMs,
		leaseSecs,
		graceSecs,
		policyRev,
		authCtx,
	)
	if grant == nil {
		delete(c.gatewayGrantCache, cacheKey)
		return nil, false
	}
	c.gatewayGrantCache[cacheKey] = cachedGatewayGrant{
		gatewayID:       node.GatewayID,
		nodeFingerprint: nodeFingerprint,
		expireUnixMs:    grant.GetTicketExpireUnixMs(),
		grant:           cloneGatewayAccessGrant(grant),
	}
	return grant, true
}

func (c *Controller) shouldIssueGatewayTicketV2(
	node GatewayNodeInfo,
	clientCaps []string,
	authCtx gatewayGrantAuthorityContext,
) bool {
	if c.authorityKeys == nil || !c.authorityKeys.ticket.ready() {
		return false
	}
	if !authCtx.authorityEnabled || !authCtx.hasBinding || len(authCtx.instanceIDBytes) != 16 || len(authCtx.devicePubKey) != 32 || authCtx.bindingRevision == 0 {
		return false
	}
	if !hasCapability(node.Capabilities, GatewayInstanceIsolationCapability) {
		return false
	}
	return hasCapability(clientCaps, GatewayTicketV2Capability)
}

func (c *Controller) gatewayGrantSessionKnownLocked(networkKey string, virtualIP uint32, deviceID string, sessionID uint64) bool {
	prefix := gatewayGrantCachePrefix(networkKey, virtualIP, deviceID)
	for key, cacheItem := range c.gatewayGrantCache {
		if strings.HasPrefix(key, prefix) && cacheItem.grant != nil && cacheItem.grant.GetSessionId() == sessionID {
			return true
		}
	}
	return false
}

func (c *Controller) pruneGatewayGrantCacheLocked(now time.Time) {
	expireThreshold := now.Add(30 * time.Second).UnixMilli()
	for key, cached := range c.gatewayGrantCache {
		node, ok := c.gatewayNodes[cached.gatewayID]
		baseFP := gatewayGrantNodeFingerprint(node)
		if !ok ||
			!c.gatewayNodeApprovedLocked(node) ||
			cached.grant == nil ||
			cached.expireUnixMs <= expireThreshold ||
			!strings.HasPrefix(cached.nodeFingerprint, baseFP+"|") {
			delete(c.gatewayGrantCache, key)
		}
	}
}

func (c *Controller) deleteGatewayGrantCacheForGatewayLocked(gatewayID string) {
	for key, cached := range c.gatewayGrantCache {
		if cached.gatewayID == gatewayID {
			delete(c.gatewayGrantCache, key)
		}
	}
}

func (c *Controller) buildGatewayAccessGrantForNode(
	networkKey string,
	virtualIP uint32,
	deviceID string,
	node GatewayNodeInfo,
	sessionID uint64,
	expireUnixMs int64,
	refreshAfterUnixMs int64,
	leaseSecs uint32,
	graceSecs uint32,
	policyRev uint64,
	authCtx gatewayGrantAuthorityContext,
) *pb.GatewayAccessGrant {
	authGroup := networkKey
	if strings.HasPrefix(networkKey, personalNetworkPrefix) {
		if separator := strings.LastIndexByte(networkKey, '@'); separator >= 0 {
			authGroup = networkKey[separator+1:]
		}
	}
	gateway, _, err := c.resolveGroupNetworkConfig(authGroup)
	if err != nil || gateway.To4() == nil || gateway.IsUnspecified() {
		log.Warnf("skip gateway grant: no configured IPv4 gateway for group %q: %v", authGroup, err)
		return nil
	}
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		log.Warnf("generate ticket id failed for %s: %v", node.GatewayID, err)
		return nil
	}
	nowMs := time.Now().UnixMilli()
	claims := &pb.GatewayTicketClaims{
		TicketId:          fmt.Sprintf("%x", buf),
		NetworkKey:        networkKey,
		DeviceId:          deviceID,
		VirtualIp:         virtualIP,
		VirtualGateway:    util.IpToUint32(gateway),
		SessionId:         sessionID,
		PolicyRevision:    policyRev,
		GatewayIds:        []string{node.GatewayID},
		IssuedAtUnixMs:    nowMs,
		NotBeforeUnixMs:   nowMs - 5_000,
		ExpireUnixMs:      expireUnixMs,
		LeaseCapSecs:      leaseSecs,
		GraceCapSecs:      graceSecs,
		Issuer:            authCtx.issuer,
		NetworkInstanceId: append([]byte(nil), authCtx.instanceIDBytes...),
		DevicePubKey:      append([]byte(nil), authCtx.devicePubKey...),
		BindingRevision:   authCtx.bindingRevision,
		Permissions:       []string{"relay"},
	}
	ticket, err := SignGatewayTicketV2(c.authorityKeys.ticket.keyID, c.authorityKeys.ticket.privateKey, claims)
	if err != nil {
		log.Warnf("build gateway ticket failed for %s: %v", node.GatewayID, err)
		return nil
	}
	grantChannels := cloneGatewayChannels(node.Channels)
	if len(grantChannels) == 0 {
		log.Warnf("skip gateway grant with no valid channels: gateway_id=%s", node.GatewayID)
		return nil
	}
	return &pb.GatewayAccessGrant{
		Ticket:                 ticket,
		TicketExpireUnixMs:     expireUnixMs,
		SessionId:              sessionID,
		PolicyRev:              policyRev,
		GatewayCapabilities:    append([]string{}, node.Capabilities...),
		LeaseSecs:              leaseSecs,
		GraceSecs:              graceSecs,
		GatewayChannel:         cloneGatewayChannel(grantChannels[0]),
		GatewayId:              node.GatewayID,
		SoftRefreshAfterUnixMs: refreshAfterUnixMs,
		HardExpireUnixMs:       expireUnixMs,
	}
}

func (c *Controller) approvedAliveGatewayNodesLocked(now time.Time) []GatewayNodeInfo {
	defaultID := strings.TrimSpace(c.cfg.DefaultGatewayID)
	nodes := make([]GatewayNodeInfo, 0, len(c.gatewayNodes))
	for _, node := range c.gatewayNodes {
		if now.Sub(node.UpdatedAt) > gatewayNodeLease {
			continue
		}
		if !c.gatewayNodeApprovedLocked(node) {
			continue
		}
		nodes = append(nodes, node)
	}
	sort.Slice(nodes, func(i, j int) bool {
		leftDefault := nodes[i].GatewayID == defaultID
		rightDefault := nodes[j].GatewayID == defaultID
		if leftDefault != rightDefault {
			return leftDefault
		}
		if nodes[i].GatewayID != nodes[j].GatewayID {
			return nodes[i].GatewayID < nodes[j].GatewayID
		}
		return nodes[i].Endpoint < nodes[j].Endpoint
	})
	return nodes
}

func (c *Controller) gatewayNodeApprovedLocked(node GatewayNodeInfo) bool {
	if strings.TrimSpace(node.Endpoint) == "" {
		return false
	}
	approvedEndpoint, approved := c.gatewayAllow[node.GatewayID]
	if node.GatewayID == strings.TrimSpace(c.cfg.DefaultGatewayID) {
		approved = true
	}
	if !approved {
		return false
	}
	return strings.TrimSpace(approvedEndpoint) == "" ||
		strings.TrimSpace(approvedEndpoint) == strings.TrimSpace(node.Endpoint)
}

func gatewayGrantFingerprint(nodes []GatewayNodeInfo) string {
	parts := make([]string, 0, len(nodes))
	for _, node := range nodes {
		parts = append(parts, gatewayGrantNodeFingerprint(node))
	}
	return strings.Join(parts, ",")
}
func (c *Controller) syncGatewayGrantPolicyLocked(nodes []GatewayNodeInfo) (uint64, bool) {
	fingerprint := gatewayGrantFingerprint(nodes)
	if fingerprint == c.gatewayGrantFingerprint {
		if c.gatewayGrantPolicyRev == 0 {
			c.gatewayGrantPolicyRev = 1
		}
		return c.gatewayGrantPolicyRev, false
	}
	c.gatewayGrantFingerprint = fingerprint
	c.gatewayGrantPolicyRev++
	if c.gatewayGrantPolicyRev == 0 {
		c.gatewayGrantPolicyRev = 1
	}
	return c.gatewayGrantPolicyRev, true
}

func selectPrimaryGatewayGrant(grants []*pb.GatewayAccessGrant) *pb.GatewayAccessGrant {
	if len(grants) == 0 {
		return nil
	}
	return cloneGatewayAccessGrant(grants[0])
}

func sortGatewayAccessGrants(grants []*pb.GatewayAccessGrant, defaultGatewayID string) {
	sort.Slice(grants, func(i, j int) bool {
		leftDefault := grants[i].GetGatewayId() == defaultGatewayID
		rightDefault := grants[j].GetGatewayId() == defaultGatewayID
		if leftDefault != rightDefault {
			return leftDefault
		}
		return grants[i].GetGatewayId() < grants[j].GetGatewayId()
	})
}

func cloneGatewayAccessGrant(grant *pb.GatewayAccessGrant) *pb.GatewayAccessGrant {
	if grant == nil {
		return nil
	}
	cloned, _ := proto.Clone(grant).(*pb.GatewayAccessGrant)
	return cloned
}

func gatewayGrantCachePrefix(networkKey string, virtualIP uint32, deviceID string) string {
	return fmt.Sprintf("%s|%d|%s|", strings.TrimSpace(networkKey), virtualIP, deviceID)
}

func gatewayGrantCacheKey(networkKey string, virtualIP uint32, deviceID, gatewayID string) string {
	return gatewayGrantCachePrefix(networkKey, virtualIP, deviceID) + gatewayID
}

func gatewayGrantNodeFingerprint(node GatewayNodeInfo) string {
	parts := []string{
		node.GatewayID,
		node.Endpoint,
		strings.Join(node.Capabilities, ","),
	}
	for _, channel := range node.Channels {
		if channel == nil {
			continue
		}
		parts = append(parts, fmt.Sprintf(
			"%d|%s|%s|%s|%x",
			channel.GetKind(),
			channel.GetAddr(),
			channel.GetServerName(),
			channel.GetUdpKeyId(),
			channel.GetUdpPublicKey(),
		))
	}
	return strings.Join(parts, ";")
}

func cloneGatewayChannels(channels []*pb.GatewayChannel) []*pb.GatewayChannel {
	if len(channels) == 0 {
		return nil
	}
	cloned := make([]*pb.GatewayChannel, 0, len(channels))
	for _, channel := range channels {
		if channel == nil {
			continue
		}
		kind := normalizeGatewayChannelKind(channel.GetKind())
		addr := normalizeGatewayChannelAddr(kind, channel.GetAddr())
		if addr == "" {
			continue
		}
		clonedChannel := &pb.GatewayChannel{
			Kind:       kind,
			Addr:       addr,
			ServerName: strings.TrimSpace(channel.GetServerName()),
		}
		if kind == pb.GatewayChannelKind_GATEWAY_CHANNEL_UDP {
			clonedChannel.UdpPublicKey = append([]byte(nil), channel.GetUdpPublicKey()...)
			clonedChannel.UdpKeyId = strings.TrimSpace(channel.GetUdpKeyId())
		}
		cloned = append(cloned, clonedChannel)
	}
	return cloned
}

func cloneGatewayChannel(channel *pb.GatewayChannel) *pb.GatewayChannel {
	channels := cloneGatewayChannels([]*pb.GatewayChannel{channel})
	if len(channels) == 0 {
		return nil
	}
	return channels[0]
}

func normalizeGatewayChannelAddr(kind pb.GatewayChannelKind, raw string) string {
	addr := strings.TrimSpace(raw)
	if addr == "" {
		return ""
	}
	if kind != pb.GatewayChannelKind_GATEWAY_CHANNEL_HTTPS {
		return addr
	}
	if !strings.HasPrefix(addr, "https://") {
		return ""
	}
	uri, err := url.Parse(addr)
	if err != nil || strings.TrimSpace(uri.Host) == "" {
		return ""
	}
	switch path := uri.EscapedPath(); path {
	case "", "/":
		uri.Path = "/gateway"
		uri.RawPath = ""
	case "/gateway":
		uri.Path = "/gateway"
		uri.RawPath = ""
	default:
		return ""
	}
	uri.RawQuery = ""
	uri.Fragment = ""
	return uri.String()
}

func normalizeGatewayChannelKind(kind pb.GatewayChannelKind) pb.GatewayChannelKind {
	switch kind {
	case pb.GatewayChannelKind_GATEWAY_CHANNEL_UDP,
		pb.GatewayChannelKind_GATEWAY_CHANNEL_QUIC,
		pb.GatewayChannelKind_GATEWAY_CHANNEL_HTTPS:
		return kind
	default:
		return pb.GatewayChannelKind_GATEWAY_CHANNEL_UNKNOWN
	}
}

func primaryGatewayEndpoint(channels []*pb.GatewayChannel) string {
	for _, channel := range channels {
		if channel == nil {
			continue
		}
		kind := normalizeGatewayChannelKind(channel.GetKind())
		addr := normalizeGatewayChannelAddr(kind, channel.GetAddr())
		if addr == "" {
			continue
		}
		switch kind {
		case pb.GatewayChannelKind_GATEWAY_CHANNEL_UDP:
			if strings.HasPrefix(addr, "udp://") {
				endpoint := strings.TrimPrefix(addr, "udp://")
				if endpoint != "" {
					return endpoint
				}
			}
		case pb.GatewayChannelKind_GATEWAY_CHANNEL_QUIC:
			if strings.HasPrefix(addr, "quic://") {
				endpoint := strings.TrimPrefix(addr, "quic://")
				if endpoint != "" {
					return endpoint
				}
			}
		case pb.GatewayChannelKind_GATEWAY_CHANNEL_HTTPS:
			if strings.HasPrefix(addr, "https://") {
				if uri, err := url.Parse(addr); err == nil && uri.Host != "" {
					return uri.Host
				}
			}
		}
	}
	return ""
}

func gatewayServerName(endpoint string) string {
	host := endpoint
	if h, _, err := net.SplitHostPort(endpoint); err == nil {
		host = h
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return defaultGatewayHost
	}
	return host
}

func matchDomainAndGroup(token string, domains map[string]config.DomainConfig) (string, string, bool) {
	bestDomain := ""
	for domain := range domains {
		suffix := "." + domain
		if strings.HasSuffix(token, suffix) && len(domain) > len(bestDomain) {
			bestDomain = domain
		}
	}
	if bestDomain == "" {
		return "", "", false
	}
	group := strings.TrimSuffix(token, "."+bestDomain)
	group = strings.TrimSpace(group)
	if group == "" {
		return "", "", false
	}
	return bestDomain, group, true
}

func validateRegistrationRequest(reg *pb.RegistrationRequest) error {
	if reg.GetToken() == "" || len(reg.GetToken()) > 128 {
		return fmt.Errorf("token length error")
	}
	if reg.GetDeviceId() == "" || len(reg.GetDeviceId()) > 128 {
		return fmt.Errorf("device_id length error")
	}
	if reg.GetName() == "" || len(reg.GetName()) > 128 {
		return fmt.Errorf("name length error")
	}
	if len(reg.GetDevicePubKey()) == 0 {
		return fmt.Errorf("device_pub_key is empty")
	}
	if len(reg.GetOnlineKxPub()) != 32 {
		return fmt.Errorf("online_kx_pub length error")
	}
	return nil
}
func (c *Controller) persistGatewayApprovalLocked() {
	snapshot := GatewayStoreSnapshot{
		Approved: make(map[string]string, len(c.gatewayAllow)),
	}
	for gatewayID, endpoint := range c.gatewayAllow {
		gatewayID = strings.TrimSpace(gatewayID)
		endpoint = strings.TrimSpace(endpoint)
		if gatewayID == "" || endpoint == "" {
			continue
		}
		snapshot.Approved[gatewayID] = endpoint
	}
	if c.gs != nil {
		if err := c.gs.Save(snapshot); err != nil {
			log.Warnf("persist gateway approval store (json) failed: %v", err)
		}
	}
}
