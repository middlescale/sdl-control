package control

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/binary"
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
	gatewayID = strings.TrimSpace(gatewayID)
	if gatewayID == "" {
		return fmt.Errorf("gateway_id is required")
	}
	c.gatewayMu.RLock()
	endpoint, alreadyAllowed := c.gatewayAllow[gatewayID]
	_, revokedInMem := c.gatewayRevoked[gatewayID]
	pgStore := c.pgStore
	issuer := c.effectiveAuthorityIssuer()
	c.gatewayMu.RUnlock()
	if revokedInMem {
		return fmt.Errorf("gateway %s was revoked and cannot be re-enlisted; deploy with a new gateway_id", gatewayID)
	}
	if pgStore != nil && issuer != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		rec, err := pgStore.GetGatewayAuthorization(ctx, issuer, gatewayID)
		cancel()
		if err == nil {
			if !rec.Approved || rec.RevokedAt != nil {
				c.gatewayMu.Lock()
				c.gatewayRevoked[gatewayID] = struct{}{}
				delete(c.gatewayAllow, gatewayID)
				delete(c.gatewayNodes, gatewayID)
				c.persistGatewayApprovalLocked()
				c.gatewayMu.Unlock()
				return fmt.Errorf("gateway %s was revoked and cannot be re-enlisted; deploy with a new gateway_id", gatewayID)
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("check gateway authorization state: %w", err)
		}
	}
	if gatewayID == strings.TrimSpace(c.cfg.DefaultGatewayID) {
		return nil
	}
	if alreadyAllowed && strings.TrimSpace(endpoint) != "" {
		return nil
	}

	c.gatewayMu.Lock()
	defer c.gatewayMu.Unlock()
	if _, revoked := c.gatewayRevoked[gatewayID]; revoked {
		return fmt.Errorf("gateway %s was revoked and cannot be re-enlisted; deploy with a new gateway_id", gatewayID)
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
	gatewayID = strings.TrimSpace(gatewayID)
	if gatewayID == "" {
		return fmt.Errorf("gateway_id is required")
	}
	if gatewayID == strings.TrimSpace(c.cfg.DefaultGatewayID) {
		return fmt.Errorf("default gateway %s cannot be delisted", gatewayID)
	}
	c.gatewayMu.RLock()
	allowedEp, allowed := c.gatewayAllow[gatewayID]
	nodeInfo, active := c.gatewayNodes[gatewayID]
	seenInfo, seen := c.gatewaySeen[gatewayID]
	pgStore := c.pgStore
	issuer := c.effectiveAuthorityIssuer()
	c.gatewayMu.RUnlock()
	if !allowed && !active && !seen {
		return fmt.Errorf("gateway %s not found", gatewayID)
	}
	fallbackEndpoint := strings.TrimSpace(allowedEp)
	if fallbackEndpoint == "" {
		fallbackEndpoint = strings.TrimSpace(nodeInfo.Endpoint)
	}
	if fallbackEndpoint == "" {
		fallbackEndpoint = strings.TrimSpace(seenInfo.Endpoint)
	}
	var committedRev *store.PersistedRevocationRecord
	if pgStore != nil && issuer != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		now := time.Now().UTC()
		effectiveUntil, signFn := c.gatewayRevocationSigner(issuer, gatewayID, now)
		revRec, err := pgStore.RevokeGatewayAndRecordRevocation(
			ctx,
			issuer,
			gatewayID,
			fallbackEndpoint,
			now,
			uint32(pb.GatewayRevocationKind_GATEWAY_REVOCATION_KIND_GATEWAY_REVOKE),
			effectiveUntil,
			signFn,
		)
		cancel()
		if err != nil {
			return fmt.Errorf("persist gateway revocation: %w", err)
		}
		committedRev = revRec
	}

	c.gatewayMu.Lock()
	_, allowed = c.gatewayAllow[gatewayID]
	node, active := c.gatewayNodes[gatewayID]
	if active {
		c.gatewaySeen[gatewayID] = node
	}
	c.gatewayRevoked[gatewayID] = struct{}{}
	delete(c.gatewayAllow, gatewayID)
	delete(c.gatewayNodes, gatewayID)
	c.deleteGatewayGrantCacheForGatewayLocked(gatewayID)
	c.persistGatewayApprovalLocked()
	if allowed {
		c.invalidateGatewayShadowAuthorityLocked()
	}
	c.gatewayMu.Unlock()
	if allowed {
		c.NotifyShadowAuthorityChanged()
	}
	if c.gatewayMgmt != nil {
		c.gatewayMgmt.unregisterSession(gatewayID, nil)
	}
	if committedRev != nil {
		c.PushRevocationToConnectedGateways(*committedRev)
	}
	return nil
}

func (c *Controller) ListGateways() []GatewayAdminView {
	result := func() []GatewayAdminView {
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
		out := make([]GatewayAdminView, 0, len(byID))
		for _, item := range byID {
			if node, ok := c.gatewayNodes[item.GatewayID]; ok {
				if len(node.GatewayPubKey) > 0 {
					item.GatewayPubKeyHex = hex.EncodeToString(node.GatewayPubKey)
				}
				item.AuthSeq = node.AuthSeq
			} else if seen, ok := c.gatewaySeen[item.GatewayID]; ok && len(seen.GatewayPubKey) > 0 {
				item.GatewayPubKeyHex = hex.EncodeToString(seen.GatewayPubKey)
			}
			out = append(out, item)
		}
		return out
	}()
	var cursors map[string]store.GatewayRevocationCursorRecord
	if c.pgStore != nil && c.effectiveAuthorityIssuer() != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		cursors, _ = c.pgStore.ListGatewayRevocationCursors(ctx, c.effectiveAuthorityIssuer())
		cancel()
	}
	for i := range result {
		item := &result[i]
		if c.gatewayMgmt != nil {
			item.MgmtStreamConnected = c.gatewayMgmt.isConnected(item.GatewayID)
		}
		if cur, ok := cursors[item.GatewayID]; ok {
			item.AckedRevocationSeq = cur.AckedRevocationSeq
		}
	}
	return result
}

func (c *Controller) isGatewayAllowed(gatewayID, endpoint string) bool {
	c.gatewayMu.RLock()
	defer c.gatewayMu.RUnlock()
	gatewayID = strings.TrimSpace(gatewayID)
	if _, revoked := c.gatewayRevoked[gatewayID]; revoked {
		return false
	}
	if gatewayID == strings.TrimSpace(c.cfg.DefaultGatewayID) {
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

// registerApprovedGatewayNodeWithIdentity updates an already-approved Gateway's
// live node state without resurrecting a Gateway that was concurrently delisted
// from gatewayAllow. Returns false if the Gateway is no longer approved.
func (c *Controller) registerApprovedGatewayNodeWithIdentity(
	gatewayID, explicitEndpoint, version string,
	capabilities []string,
	channels []*pb.GatewayChannel,
	gatewayPubKey []byte,
	authSeq uint64,
) bool {
	c.gatewayMu.Lock()
	normalizedChannels := cloneGatewayChannels(channels)
	endpoint := primaryGatewayEndpoint(normalizedChannels)
	if endpoint == "" {
		endpoint = strings.TrimSpace(explicitEndpoint)
	}
	if endpoint == "" || len(normalizedChannels) == 0 {
		c.gatewayMu.Unlock()
		log.Warnf("skip gateway registration with no valid channels: gateway_id=%s", strings.TrimSpace(gatewayID))
		return false
	}
	gatewayID = strings.TrimSpace(gatewayID)
	if _, revoked := c.gatewayRevoked[gatewayID]; revoked {
		c.gatewayMu.Unlock()
		return false
	}
	isDefault := gatewayID == strings.TrimSpace(c.cfg.DefaultGatewayID)
	allowedEndpoint, existed := c.gatewayAllow[gatewayID]
	if !isDefault && (!existed || strings.TrimSpace(allowedEndpoint) != endpoint) {
		c.gatewayMu.Unlock()
		return false
	}
	allowChanged := !existed || allowedEndpoint != endpoint
	prevNode := c.gatewayNodes[gatewayID]
	pubCopy := append([]byte(nil), gatewayPubKey...)
	if len(pubCopy) == 0 && len(prevNode.GatewayPubKey) > 0 {
		pubCopy = append([]byte(nil), prevNode.GatewayPubKey...)
	}
	if authSeq == 0 {
		authSeq = prevNode.AuthSeq
	}
	if isDefault {
		c.gatewayAllow[gatewayID] = endpoint
	}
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
	if allowChanged {
		c.persistGatewayApprovalLocked()
		c.invalidateGatewayShadowAuthorityLocked()
	}
	c.gatewayMu.Unlock()
	if allowChanged {
		c.NotifyShadowAuthorityChanged()
	}
	return true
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

func (c *Controller) buildGatewayAccessGrantsForExistingClientWithPubKey(
	networkKey string,
	virtualIP uint32,
	deviceID string,
	expectedPubKey []byte,
	clientCapabilities []string,
) ([]*pb.GatewayAccessGrant, uint64) {
	grants, policyRev, _ := c.buildGatewayAccessGrantsLocked(networkKey, virtualIP, deviceID, gatewayGrantBuildOptions{
		retainExisting:       true,
		clientCapabilities:   clientCapabilities,
		expectedDevicePubKey: expectedPubKey,
		verifyRuntimeBinding: true,
	})
	return filterCompatibleGatewayGrants(grants, clientCapabilities), policyRev
}

func (c *Controller) buildGatewayAccessGrantsForRegistration(
	networkKey string,
	virtualIP uint32,
	deviceID string,
	expectedPubKey []byte,
	clientCapabilities []string,
	requirePersistentBinding bool,
) ([]*pb.GatewayAccessGrant, uint64) {
	grants, policyRev, _ := c.buildGatewayAccessGrantsLocked(networkKey, virtualIP, deviceID, gatewayGrantBuildOptions{
		retainExisting:           true,
		clientCapabilities:       clientCapabilities,
		expectedDevicePubKey:     expectedPubKey,
		requirePersistentBinding: requirePersistentBinding,
		verifyRuntimeBinding:     true,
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
	return c.buildGatewayAccessGrantsForRefreshWithPubKey(
		networkKey,
		virtualIP,
		deviceID,
		nil,
		lastSessionID,
		forceReissue,
		clientCapabilities,
		false,
	)
}

func (c *Controller) buildGatewayAccessGrantsForRefreshWithPubKey(
	networkKey string,
	virtualIP uint32,
	deviceID string,
	expectedPubKey []byte,
	lastSessionID uint64,
	forceReissue bool,
	clientCapabilities []string,
	verifyRuntimeBinding bool,
) ([]*pb.GatewayAccessGrant, uint64, bool) {
	grants, policyRev, changed := c.buildGatewayAccessGrantsLocked(networkKey, virtualIP, deviceID, gatewayGrantBuildOptions{
		lastSessionID:        lastSessionID,
		forceReissue:         forceReissue,
		refresh:              true,
		retainExisting:       true,
		clientCapabilities:   clientCapabilities,
		expectedDevicePubKey: expectedPubKey,
		verifyRuntimeBinding: verifyRuntimeBinding,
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
	bindingVirtualIP       uint32
	devicePubKey           []byte
	bindingRevision        uint64
	bindingAuthorizedUntil time.Time
	rebindRequiredRevSeq   uint64
	gatewayAckedSeq        map[string]uint64
}

func (c *Controller) loadGatewayGrantAuthorityContext(networkKey, deviceID string, now time.Time) gatewayGrantAuthorityContext {
	if c != nil && c.loadGatewayGrantAuthorityContextHook != nil {
		if ctxVal, ok := c.loadGatewayGrantAuthorityContextHook(networkKey, deviceID, now); ok {
			return ctxVal
		}
	}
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
		if binding.VirtualIP.Is4() {
			out.bindingVirtualIP = binary.BigEndian.Uint32(binding.VirtualIP.AsSlice())
		}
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

func validateGatewayGrantBindingConsistency(
	authCtx gatewayGrantAuthorityContext,
	virtualIP uint32,
	opts gatewayGrantBuildOptions,
) error {
	if authCtx.hasBinding {
		if authCtx.bindingVirtualIP == 0 || authCtx.bindingVirtualIP != virtualIP {
			return fmt.Errorf(
				"persisted binding virtual_ip mismatch: binding=%s requested=%s",
				util.Uint32ToIP(authCtx.bindingVirtualIP),
				util.Uint32ToIP(virtualIP),
			)
		}
		if len(opts.expectedDevicePubKey) > 0 && !bytes.Equal(authCtx.devicePubKey, opts.expectedDevicePubKey) {
			return errors.New("persisted binding device_pub_key mismatch")
		}
	} else if opts.requirePersistentBinding {
		return errors.New("persisted binding missing")
	}
	return nil
}

func (c *Controller) verifyRuntimeClientBinding(
	networkKey string,
	virtualIP uint32,
	deviceID string,
	expectedPubKey []byte,
) bool {
	if c == nil || virtualIP == 0 || strings.TrimSpace(deviceID) == "" {
		return false
	}
	matched := false
	c.nc.forEachVirtualNetworkRead(networkKey, func(_ string, network *NetworkInfo) bool {
		client, ok := network.Clients[virtualIP]
		if !ok {
			return false
		}
		if client.DeviceId != deviceID {
			return false
		}
		if len(expectedPubKey) > 0 && !bytes.Equal(client.DevicePubKey, expectedPubKey) {
			return false
		}
		matched = true
		return false
	})
	return matched
}

func (c *Controller) buildGatewayAccessGrantsLocked(
	networkKey string,
	virtualIP uint32,
	deviceID string,
	opts gatewayGrantBuildOptions,
) ([]*pb.GatewayAccessGrant, uint64, bool) {
	now := time.Now()
	authCtx := c.loadGatewayGrantAuthorityContext(networkKey, deviceID, now)
	odEnabled := c.GetNetworkOnDemandPolicy(networkKey).OnDemandControlEnabled
	bindingErr := validateGatewayGrantBindingConsistency(authCtx, virtualIP, opts)
	runtimeMismatch := opts.verifyRuntimeBinding && !c.verifyRuntimeClientBinding(networkKey, virtualIP, deviceID, opts.expectedDevicePubKey)

	c.gatewayMu.Lock()
	defer c.gatewayMu.Unlock()
	nodes := c.approvedAliveGatewayNodesLocked(now)
	policyRev, _ := c.syncGatewayGrantPolicyLocked(nodes)
	c.pruneGatewayGrantCacheLocked(now)
	if authCtx.lookupErr != nil {
		return nil, policyRev, false
	}
	if bindingErr != nil {
		log.Warnf("refusing gateway grant issuance due to persisted binding drift network=%s device=%s vip=%s: %v", networkKey, deviceID, util.Uint32ToIP(virtualIP), bindingErr)
		return nil, policyRev, false
	}
	if runtimeMismatch {
		log.Warnf("refusing gateway grant issuance because runtime client binding changed network=%s device=%s vip=%s", networkKey, deviceID, util.Uint32ToIP(virtualIP))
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
	if opts.retainExisting &&
		authCtx.rebindRequiredRevSeq == 0 &&
		authCtx.authorityEnabled &&
		authCtx.hasBinding &&
		authCtx.bindingRevision > 0 {
		ticketMode := fmt.Sprintf("v2:%d", authCtx.bindingRevision)
		retained := c.retainedGatewayAccessGrantsLocked(
			networkKey,
			virtualIP,
			deviceID,
			ticketMode,
			nodes,
			policyRev,
			now,
		)
		grants = append(grants, retained...)
		covered := make(map[string]struct{}, len(nodes)+len(retained))
		for _, node := range nodes {
			covered[node.GatewayID] = struct{}{}
		}
		for _, g := range retained {
			covered[g.GetGatewayId()] = struct{}{}
		}
		restoredIDs := make([]string, 0)
		for gwID, node := range c.gatewayNodes {
			if _, ok := covered[gwID]; ok {
				continue
			}
			if !c.gatewayNodeApprovedLocked(node) || len(node.GatewayPubKey) == 0 || len(node.Channels) == 0 {
				continue
			}
			restoredIDs = append(restoredIDs, gwID)
		}
		sort.Strings(restoredIDs)
		for i, gwID := range restoredIDs {
			node := c.gatewayNodes[gwID]
			grant, grantChanged := c.gatewayAccessGrantForNodeLocked(
				networkKey,
				virtualIP,
				deviceID,
				node,
				uint64(len(nodes)+i),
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
	}
	sortGatewayAccessGrants(grants, strings.TrimSpace(c.cfg.DefaultGatewayID))
	return grants, policyRev, changed
}

func persistedChannelsEqual(a, b []store.PersistedGatewayChannel) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if strings.ToLower(strings.TrimSpace(a[i].Kind)) != strings.ToLower(strings.TrimSpace(b[i].Kind)) ||
			strings.TrimSpace(a[i].Addr) != strings.TrimSpace(b[i].Addr) ||
			strings.TrimSpace(a[i].ServerName) != strings.TrimSpace(b[i].ServerName) ||
			strings.TrimSpace(a[i].UDPKeyID) != strings.TrimSpace(b[i].UDPKeyID) ||
			!bytes.Equal(a[i].UDPPublicKey, b[i].UDPPublicKey) {
			return false
		}
	}
	return true
}

func persistedChannelsFromProto(channels []*pb.GatewayChannel) []store.PersistedGatewayChannel {
	normalized := cloneGatewayChannels(channels)
	if len(normalized) == 0 {
		return nil
	}
	out := make([]store.PersistedGatewayChannel, 0, len(normalized))
	for _, ch := range normalized {
		if ch == nil {
			continue
		}
		var kind string
		switch normalizeGatewayChannelKind(ch.GetKind()) {
		case pb.GatewayChannelKind_GATEWAY_CHANNEL_UDP:
			kind = "udp"
		case pb.GatewayChannelKind_GATEWAY_CHANNEL_HTTPS:
			kind = "https"
		case pb.GatewayChannelKind_GATEWAY_CHANNEL_QUIC:
			kind = "quic"
		default:
			continue
		}
		addr := normalizeGatewayChannelAddr(ch.GetKind(), ch.GetAddr())
		if addr == "" {
			continue
		}
		out = append(out, store.PersistedGatewayChannel{
			Kind:         kind,
			Addr:         addr,
			ServerName:   strings.TrimSpace(ch.GetServerName()),
			UDPPublicKey: append([]byte(nil), ch.GetUdpPublicKey()...),
			UDPKeyID:     strings.TrimSpace(ch.GetUdpKeyId()),
		})
	}
	return out
}

func restoredChannelsFromAuthorization(rec store.GatewayAuthorizationRecord) []*pb.GatewayChannel {
	if len(rec.Channels) > 0 {
		restored := make([]*pb.GatewayChannel, 0, len(rec.Channels))
		for _, ch := range rec.Channels {
			var kind pb.GatewayChannelKind
			switch strings.ToLower(strings.TrimSpace(ch.Kind)) {
			case "udp":
				kind = pb.GatewayChannelKind_GATEWAY_CHANNEL_UDP
			case "https":
				kind = pb.GatewayChannelKind_GATEWAY_CHANNEL_HTTPS
			case "quic":
				kind = pb.GatewayChannelKind_GATEWAY_CHANNEL_QUIC
			default:
				continue
			}
			addr := normalizeGatewayChannelAddr(kind, ch.Addr)
			if addr == "" {
				continue
			}
			pbCh := &pb.GatewayChannel{
				Kind:         kind,
				Addr:         addr,
				ServerName:   strings.TrimSpace(ch.ServerName),
				UdpPublicKey: append([]byte(nil), ch.UDPPublicKey...),
				UdpKeyId:     strings.TrimSpace(ch.UDPKeyID),
			}
			if kind == pb.GatewayChannelKind_GATEWAY_CHANNEL_UDP {
				if len(pbCh.UdpPublicKey) == 0 && len(rec.UDPPublicKey) > 0 {
					pbCh.UdpPublicKey = append([]byte(nil), rec.UDPPublicKey...)
				}
				if pbCh.UdpKeyId == "" {
					pbCh.UdpKeyId = strings.TrimSpace(rec.UDPKeyID)
				}
			}
			if (kind == pb.GatewayChannelKind_GATEWAY_CHANNEL_HTTPS || kind == pb.GatewayChannelKind_GATEWAY_CHANNEL_QUIC) && pbCh.ServerName == "" {
				pbCh.ServerName = gatewayServerName(primaryGatewayEndpoint([]*pb.GatewayChannel{pbCh}))
			}
			restored = append(restored, pbCh)
		}
		if len(restored) > 0 {
			return cloneGatewayChannels(restored)
		}
	}
	// Legacy fallback for rows written before migration 0012_control_gateway_channels.
	ep := strings.TrimSpace(rec.Endpoint)
	if ep == "" {
		return nil
	}
	lower := strings.ToLower(ep)
	switch {
	case strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "http://"):
		return []*pb.GatewayChannel{{
			Kind:       pb.GatewayChannelKind_GATEWAY_CHANNEL_HTTPS,
			Addr:       ep,
			ServerName: gatewayServerName(ep),
		}}
	case strings.HasPrefix(lower, "udp://") || len(rec.UDPPublicKey) > 0 || hasCapability(rec.Capabilities, capabilityGatewayUDPV2):
		addr := ep
		if !strings.HasPrefix(lower, "udp://") {
			addr = "udp://" + ep
		}
		return []*pb.GatewayChannel{{
			Kind:         pb.GatewayChannelKind_GATEWAY_CHANNEL_UDP,
			Addr:         addr,
			UdpPublicKey: append([]byte(nil), rec.UDPPublicKey...),
			UdpKeyId:     strings.TrimSpace(rec.UDPKeyID),
		}}
	default:
		addr := ep
		if !strings.HasPrefix(lower, "quic://") {
			addr = "quic://" + ep
		}
		return []*pb.GatewayChannel{{
			Kind:       pb.GatewayChannelKind_GATEWAY_CHANNEL_QUIC,
			Addr:       addr,
			ServerName: gatewayServerName(ep),
		}}
	}
}

// ReconcileGatewayRevocationsFromStore ensures PostgreSQL revocation state is
// authoritative over any stale entries loaded from gateways.json on startup.
func (c *Controller) ReconcileGatewayRevocationsFromStore(ctx context.Context) error {
	if c == nil || c.pgStore == nil {
		return nil
	}
	issuer := c.effectiveAuthorityIssuer()
	if issuer == "" {
		return nil
	}
	recs, err := c.pgStore.ListGatewayAuthorizations(ctx, issuer)
	if err != nil {
		return err
	}
	c.gatewayMu.Lock()
	defer c.gatewayMu.Unlock()
	pruned := false
	for _, rec := range recs {
		gwID := strings.TrimSpace(rec.GatewayID)
		if gwID == "" {
			continue
		}
		if !rec.Approved || rec.RevokedAt != nil {
			c.gatewayRevoked[gwID] = struct{}{}
			if _, ok := c.gatewayAllow[gwID]; ok {
				delete(c.gatewayAllow, gwID)
				pruned = true
			}
			delete(c.gatewayNodes, gwID)
		}
	}
	if pruned {
		c.persistGatewayApprovalLocked()
	}
	defaultID := strings.TrimSpace(c.cfg.DefaultGatewayID)
	if defaultID != "" {
		if _, revoked := c.gatewayRevoked[defaultID]; revoked {
			return fmt.Errorf("configured default_gateway_id %q was revoked; configure a new default_gateway_id", defaultID)
		}
	}
	return nil
}

// RestorePersistentGatewayAuthorizations hydrates approved, non-revoked
// Gateway authorizations from PostgreSQL on Control startup so temporarily
// unreachable (not delisted) Gateways remain eligible for V2 grant retention
// across Control restarts while still reporting Alive=false until their mgmt
// stream reconnects.
func (c *Controller) RestorePersistentGatewayAuthorizations(ctx context.Context) {
	if c == nil || c.pgStore == nil || c.manifestShadow == nil {
		return
	}
	issuer := c.effectiveAuthorityIssuer()
	if issuer == "" {
		return
	}
	recs, err := c.pgStore.ListGatewayAuthorizations(ctx, issuer)
	if err != nil {
		log.Warnf("restore persistent gateway authorizations failed: %v", err)
		return
	}
	c.gatewayMu.Lock()
	defer c.gatewayMu.Unlock()
	for _, rec := range recs {
		gwID := strings.TrimSpace(rec.GatewayID)
		ep := strings.TrimSpace(rec.Endpoint)
		if gwID == "" {
			continue
		}
		if !rec.Approved || rec.RevokedAt != nil {
			c.gatewayRevoked[gwID] = struct{}{}
			delete(c.gatewayAllow, gwID)
			delete(c.gatewayNodes, gwID)
			continue
		}
		if ep == "" {
			continue
		}
		channels := restoredChannelsFromAuthorization(rec)
		if len(channels) == 0 {
			continue
		}
		if _, exists := c.gatewayAllow[gwID]; !exists {
			c.gatewayAllow[gwID] = ep
		}
		if _, exists := c.gatewayNodes[gwID]; !exists {
			c.gatewayNodes[gwID] = GatewayNodeInfo{
				GatewayID:     gwID,
				Endpoint:      ep,
				Capabilities:  append([]string{}, rec.Capabilities...),
				Channels:      channels,
				GatewayPubKey: append([]byte(nil), rec.GatewayPubKey...),
				AuthSeq:       rec.AuthSeq,
				UpdatedAt:     time.Time{},
			}
		}
	}
}

func (c *Controller) retainedGatewayAccessGrantsLocked(
	networkKey string,
	virtualIP uint32,
	deviceID string,
	ticketMode string,
	aliveNodes []GatewayNodeInfo,
	policyRev uint64,
	now time.Time,
) []*pb.GatewayAccessGrant {
	alive := make(map[string]struct{}, len(aliveNodes))
	for _, node := range aliveNodes {
		alive[node.GatewayID] = struct{}{}
	}
	prefix := gatewayGrantCachePrefix(networkKey, virtualIP, deviceID)
	suffix := "|" + ticketMode
	expireThreshold := now.Add(30 * time.Second).UnixMilli()
	grants := make([]*pb.GatewayAccessGrant, 0)
	for key, cached := range c.gatewayGrantCache {
		if !strings.HasPrefix(key, prefix) || !strings.HasSuffix(key, suffix) {
			continue
		}
		if _, ok := alive[cached.gatewayID]; ok {
			continue
		}
		node, ok := c.gatewayNodes[cached.gatewayID]
		if !ok ||
			!c.gatewayNodeApprovedLocked(node) ||
			cached.grant == nil ||
			cached.expireUnixMs <= expireThreshold ||
			cached.nodeFingerprint != gatewayGrantNodeFingerprint(node)+suffix {
			continue
		}
		grant := cloneGatewayAccessGrant(cached.grant)
		grant.PolicyRev = policyRev
		grants = append(grants, grant)
	}
	return grants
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
	if _, revoked := c.gatewayRevoked[strings.TrimSpace(node.GatewayID)]; revoked {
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
