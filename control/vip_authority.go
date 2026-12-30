package control

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
	"sdl-control/control/store"
	"sdl-control/protocol/pb"
	"sdl-control/util"
)

const revocationClockSkewTolerance = 5 * time.Minute

func (c *Controller) effectiveAuthorityIssuer() string {
	if c == nil || c.manifestShadow == nil {
		return ""
	}
	return c.manifestShadow.Issuer()
}

// RestorePersistentAddressPools pre-populates in-memory NetworkInfo structures
// from persisted um_network_members so Control restarts never forget occupied
// bindings even before clients reconnect.
func (c *Controller) RestorePersistentAddressPools(ctx context.Context) {
	if c == nil || c.pgStore == nil || c.manifestShadow == nil {
		return
	}
	issuer := c.effectiveAuthorityIssuer()
	if issuer == "" {
		return
	}
	instances, err := c.pgStore.ListActiveNetworkInstances(ctx, issuer)
	if err != nil {
		log.Warnf("restore persistent address pools failed: %v", err)
		return
	}
	now := time.Now()
	for _, inst := range instances {
		snap, err := c.pgStore.RehearseAddressPoolRestore(ctx, issuer, inst.NetworkInstanceID, now)
		if err != nil {
			log.Warnf("restore address pool failed network=%s err=%v", inst.NetworkKey, err)
			continue
		}
		authGroup := authGroupFromNetworkKey(inst.NetworkKey)
		gw, mask, err := c.resolveGroupNetworkConfig(authGroup)
		if err != nil {
			continue
		}
		capsByDevice := make(map[string][]string, len(snap.ActiveBindings))
		if members, mErr := c.pgStore.ListMemberCheckinsForInstance(ctx, issuer, inst.NetworkInstanceID, now); mErr == nil {
			for _, m := range members {
				if caps := parseCapabilitiesCSV(m.LastCapabilities); len(caps) > 0 {
					capsByDevice[m.DeviceID] = caps
				}
			}
		}
		c.nc.VirtualNetwork.mutex.Lock()
		netInfo, exists := c.nc.VirtualNetwork.data[inst.NetworkKey]
		if !exists {
			netInfo = NewNetworkInfo(inst.NetworkKey, mask, net.IP(gw), c.reservedServiceIPs(authGroup))
			c.nc.VirtualNetwork.data[inst.NetworkKey] = netInfo
		}
		for devID, addr := range snap.ActiveBindings {
			if !addr.Is4() {
				continue
			}
			vip := binary.BigEndian.Uint32(addr.AsSlice())
			if existing, ok := netInfo.Clients[vip]; !ok || existing.DeviceId == "" {
				netInfo.UpsertClient(vip, ClientInfo{
					DeviceId:      devID,
					NetworkKey:    inst.NetworkKey,
					AuthGroup:     authGroup,
					VirtualIp:     vip,
					Capabilities:  capsByDevice[devID],
					ControlOnline: false,
				})
			}
		}
		c.nc.VirtualNetwork.mutex.Unlock()
	}
}

func authGroupFromNetworkKey(networkKey string) string {
	if strings.HasPrefix(networkKey, personalNetworkPrefix) {
		if sep := strings.LastIndexByte(networkKey, '@'); sep >= 0 {
			return networkKey[sep+1:]
		}
	}
	return networkKey
}

func buildSubnetCandidateIPs(gateway net.IP, netmask net.IPMask, reserved map[uint32]string) []netip.Addr {
	gwU32 := util.IpToUint32(gateway)
	maskU32 := util.MaskToUint32(netmask)
	netIP := gwU32 & maskU32
	bcast := netIP | (^maskU32)
	if bcast <= netIP+1 {
		return nil
	}
	out := make([]netip.Addr, 0, int(bcast-netIP-1))
	for ip := netIP + 1; ip < bcast; ip++ {
		if ip == gwU32 {
			continue
		}
		if _, isRes := reserved[ip]; isRes {
			continue
		}
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], ip)
		out = append(out, netip.AddrFrom4(b))
	}
	return out
}

// allocatePersistentVIPIfProvisioned allocates (or restores) a device's stable
// VIP from PostgreSQL um_network_members & um_network_retired_bindings when an
// active network instance is provisioned. Returns (vip, bindingRev, usedPG, err).
func (c *Controller) allocatePersistentVIPIfProvisioned(
	ctx context.Context,
	networkKey string,
	authGroup string,
	gateway net.IP,
	netmask net.IPMask,
	deviceID string,
	pubKey []byte,
	authorizedUntil time.Time,
	requestedIP uint32,
	allowIPChange bool,
) (uint32, uint64, bool, error) {
	if c == nil || c.pgStore == nil || c.manifestShadow == nil || len(pubKey) != ed25519.PublicKeySize {
		return 0, 0, false, nil
	}
	issuer := c.effectiveAuthorityIssuer()
	if issuer == "" {
		return 0, 0, false, nil
	}
	instID, err := c.pgStore.ActiveNetworkInstanceID(ctx, issuer, networkKey)
	if err != nil {
		// Instance not provisioned yet -> fall back to legacy in-memory allocation.
		return 0, 0, false, nil
	}

	reserved := c.reservedServiceIPs(authGroup)
	var reqAddr netip.Addr
	if requestedIP != 0 {
		if err := validateRequestedIP(requestedIP, gateway, netmask); err != nil {
			return 0, 0, true, err
		}
		if _, isRes := reserved[requestedIP]; isRes {
			return 0, 0, true, fmt.Errorf("virtual ip %s is reserved", util.Uint32ToIP(requestedIP).String())
		}
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], requestedIP)
		reqAddr = netip.AddrFrom4(b)
	}
	candidates := buildSubnetCandidateIPs(gateway, netmask, reserved)
	binding, _, err := c.pgStore.AllocatePersistentVIP(
		ctx, issuer, instID, deviceID, pubKey, authorizedUntil,
		reqAddr, allowIPChange, candidates, time.Now(),
	)
	if err != nil {
		return 0, 0, true, err
	}
	vip := binary.BigEndian.Uint32(binding.VirtualIP.AsSlice())
	return vip, binding.BindingRevision, true, nil
}

func (c *Controller) SetNetworkAuthorityMode(ctx context.Context, networkKey string, authorityEnabled, legacyTicketsAllowed bool) (store.NetworkAuthorityState, error) {
	if c == nil || c.pgStore == nil || c.manifestShadow == nil {
		return store.NetworkAuthorityState{}, errors.New("postgres and manifest shadow manager are required")
	}
	issuer := c.effectiveAuthorityIssuer()
	if issuer == "" {
		return store.NetworkAuthorityState{}, errors.New("manifest issuer is not configured")
	}
	networkKey = strings.TrimSpace(networkKey)
	if networkKey == "" {
		return store.NetworkAuthorityState{}, errors.New("network_key is required")
	}
	if !authorityEnabled || legacyTicketsAllowed {
		gateMu := c.retirementGateLock(networkKey)
		gateMu.Lock()
		defer gateMu.Unlock()
		curMode, modeErr := c.ResolveNetworkRetirementMode(ctx, networkKey)
		if modeErr != nil {
			return store.NetworkAuthorityState{}, fmt.Errorf("verify network retirement_mode failed: %w", modeErr)
		}
		if curMode == store.RetirementModeRequireModern || curMode == store.RetirementModeModernOnly {
			if !authorityEnabled {
				return store.NetworkAuthorityState{}, fmt.Errorf("cannot disable authority_enabled while retirement_mode=%s", curMode)
			}
			if legacyTicketsAllowed {
				return store.NetworkAuthorityState{}, fmt.Errorf("cannot re-enable legacy_tickets_allowed while retirement_mode=%s", curMode)
			}
		}
	}
	if authorityEnabled {
		if c.authorityKeys == nil || !c.authorityKeys.ticket.ready() || !c.authorityKeys.gwAuth.ready() || !c.authorityKeys.revocation.ready() {
			return store.NetworkAuthorityState{}, errors.New("phase 1b authority signing keys (ticket, gw_auth, revocation) must all be configured")
		}
		instID, err := c.pgStore.ActiveNetworkInstanceID(ctx, issuer, networkKey)
		if err != nil {
			return store.NetworkAuthorityState{}, fmt.Errorf("network instance not provisioned: %w", err)
		}
		summary, err := c.pgStore.GetNetworkInstanceSummary(ctx, issuer, instID)
		if err != nil {
			return store.NetworkAuthorityState{}, err
		}
		if summary.ConflictBlocked || summary.IssuanceSeq == 0 {
			return store.NetworkAuthorityState{}, errors.New("network must have a valid non-conflicted published manifest before enabling authority mode")
		}
		if !legacyTicketsAllowed {
			// Verify all currently approved alive gateways support gateway_instance_isolation_v1.
			c.gatewayMu.RLock()
			alive := c.approvedAliveGatewayNodesLocked(time.Now())
			c.gatewayMu.RUnlock()
			for _, gw := range alive {
				if !hasCapability(gw.Capabilities, GatewayInstanceIsolationCapability) {
					return store.NetworkAuthorityState{}, fmt.Errorf("approved gateway %s does not advertise %s; cannot disable legacy tickets", gw.GatewayID, GatewayInstanceIsolationCapability)
				}
			}
		}
	}
	st, err := c.pgStore.SetNetworkAuthorityMode(ctx, issuer, networkKey, authorityEnabled, legacyTicketsAllowed)
	if err != nil {
		return st, err
	}
	c.gatewayMu.Lock()
	for k := range c.gatewayGrantCache {
		if strings.HasPrefix(k, networkKey+"|") {
			delete(c.gatewayGrantCache, k)
		}
	}
	c.gatewayMu.Unlock()
	if c.manifestShadow != nil {
		c.manifestShadow.setCachedHint(networkKey, nil)
		_, _ = c.PublishShadowManifest(ctx, networkKey, false)
	}
	return st, nil
}

func (c *Controller) GetNetworkAuthorityState(ctx context.Context, networkKey string) (store.NetworkAuthorityState, bool) {
	if c == nil || c.pgStore == nil || c.manifestShadow == nil {
		return store.NetworkAuthorityState{}, false
	}
	issuer := c.effectiveAuthorityIssuer()
	if issuer == "" {
		return store.NetworkAuthorityState{}, false
	}
	st, err := c.pgStore.GetNetworkAuthorityState(ctx, issuer, networkKey)
	if err != nil {
		return store.NetworkAuthorityState{}, false
	}
	return st, true
}

func (c *Controller) RecordDeviceRevocation(ctx context.Context, networkKey, deviceID string, pubKey []byte, virtualIP string, effectiveUntil time.Time) (*store.PersistedRevocationRecord, error) {
	if c == nil || c.pgStore == nil || c.authorityKeys == nil || !c.authorityKeys.revocation.ready() {
		return nil, nil
	}
	issuer := c.effectiveAuthorityIssuer()
	if issuer == "" {
		return nil, nil
	}
	instID, err := c.pgStore.ActiveNetworkInstanceID(ctx, issuer, networkKey)
	if err != nil {
		return nil, nil
	}
	idBytes, err := decodeInstanceUUIDBytes(instID)
	if err != nil {
		return nil, err
	}
	if effectiveUntil.IsZero() {
		effectiveUntil = time.Now().Add(gatewayGrantHardTTL)
	}
	effectiveUntil = effectiveUntil.Add(revocationClockSkewTolerance).UTC().Truncate(time.Millisecond)
	var vipU32 uint32
	if a, parseErr := netip.ParseAddr(virtualIP); parseErr == nil && a.Is4() {
		vipU32 = binary.BigEndian.Uint32(a.AsSlice())
	}
	nowMs := time.Now().UTC().UnixMilli()
	rec, err := c.pgStore.AllocateAndInsertRevocation(
		ctx, issuer, instID,
		uint32(pb.GatewayRevocationKind_GATEWAY_REVOCATION_KIND_DEVICE_REVOKE),
		deviceID, pubKey, virtualIP, 0, "", effectiveUntil,
		func(seq uint64) ([]byte, error) {
			_, wire, err := SignGatewayRevocation(c.authorityKeys.revocation.keyID, c.authorityKeys.revocation.privateKey, &pb.GatewayRevocationRecord{
				SchemaVersion:        1,
				Issuer:               issuer,
				RevocationSeq:        seq,
				NetworkInstanceId:    idBytes,
				Kind:                 pb.GatewayRevocationKind_GATEWAY_REVOCATION_KIND_DEVICE_REVOKE,
				DeviceId:             deviceID,
				DevicePubKey:         append([]byte(nil), pubKey...),
				VirtualIp:            vipU32,
				EffectiveUntilUnixMs: effectiveUntil.UnixMilli(),
				CreatedAtUnixMs:      nowMs,
			})
			return wire, err
		},
	)
	if err != nil {
		return nil, err
	}
	c.PushRevocationToConnectedGateways(rec)
	return &rec, nil
}

func (c *Controller) RecordNetworkRetirementRevocation(ctx context.Context, instID string) (*store.PersistedRevocationRecord, error) {
	if c == nil || c.pgStore == nil || c.authorityKeys == nil || !c.authorityKeys.revocation.ready() {
		return nil, nil
	}
	issuer := c.effectiveAuthorityIssuer()
	if issuer == "" || instID == "" {
		return nil, nil
	}
	idBytes, err := decodeInstanceUUIDBytes(instID)
	if err != nil {
		return nil, err
	}
	effectiveUntil := time.Now().Add(c.manifestShadow.ttl + revocationClockSkewTolerance).UTC().Truncate(time.Millisecond)
	nowMs := time.Now().UTC().UnixMilli()
	rec, err := c.pgStore.AllocateAndInsertRevocation(
		ctx, issuer, instID,
		uint32(pb.GatewayRevocationKind_GATEWAY_REVOCATION_KIND_NETWORK_RETIRE),
		"", nil, "", 0, "", effectiveUntil,
		func(seq uint64) ([]byte, error) {
			_, wire, err := SignGatewayRevocation(c.authorityKeys.revocation.keyID, c.authorityKeys.revocation.privateKey, &pb.GatewayRevocationRecord{
				SchemaVersion:        1,
				Issuer:               issuer,
				RevocationSeq:        seq,
				NetworkInstanceId:    idBytes,
				Kind:                 pb.GatewayRevocationKind_GATEWAY_REVOCATION_KIND_NETWORK_RETIRE,
				EffectiveUntilUnixMs: effectiveUntil.UnixMilli(),
				CreatedAtUnixMs:      nowMs,
			})
			return wire, err
		},
	)
	if err != nil {
		return nil, err
	}
	c.PushRevocationToConnectedGateways(rec)
	return &rec, nil
}

func (c *Controller) gatewayRevocationSigner(issuer, gatewayID string, now time.Time) (time.Time, func(uint64) ([]byte, error)) {
	if c == nil || c.authorityKeys == nil || !c.authorityKeys.revocation.ready() || strings.TrimSpace(issuer) == "" || strings.TrimSpace(gatewayID) == "" {
		return time.Time{}, nil
	}
	effectiveUntil := now.Add(c.gatewayMgmt.authTTL + revocationClockSkewTolerance).UTC().Truncate(time.Millisecond)
	nowMs := now.UTC().UnixMilli()
	return effectiveUntil, func(seq uint64) ([]byte, error) {
		_, wire, err := SignGatewayRevocation(c.authorityKeys.revocation.keyID, c.authorityKeys.revocation.privateKey, &pb.GatewayRevocationRecord{
			SchemaVersion:        1,
			Issuer:               issuer,
			RevocationSeq:        seq,
			Kind:                 pb.GatewayRevocationKind_GATEWAY_REVOCATION_KIND_GATEWAY_REVOKE,
			GatewayId:            gatewayID,
			EffectiveUntilUnixMs: effectiveUntil.UnixMilli(),
			CreatedAtUnixMs:      nowMs,
		})
		return wire, err
	}
}

func (c *Controller) RecordGatewayRevocation(ctx context.Context, gatewayID string) (*store.PersistedRevocationRecord, error) {
	if c == nil || c.pgStore == nil {
		return nil, nil
	}
	issuer := c.effectiveAuthorityIssuer()
	effectiveUntil, signFn := c.gatewayRevocationSigner(issuer, gatewayID, time.Now())
	if signFn == nil {
		return nil, nil
	}
	rec, err := c.pgStore.AllocateAndInsertRevocation(
		ctx, issuer, "",
		uint32(pb.GatewayRevocationKind_GATEWAY_REVOCATION_KIND_GATEWAY_REVOKE),
		"", nil, "", 0, gatewayID, effectiveUntil,
		signFn,
	)
	if err != nil {
		return nil, err
	}
	c.PushRevocationToConnectedGateways(rec)
	return &rec, nil
}

// RebindFixedVIP executes an explicit administrator-approved fast fixed-VIP
// rebind from the existing owner to newDeviceID.
func (c *Controller) RebindFixedVIP(
	ctx context.Context,
	networkKey, virtualIPStr, newDeviceID, newPubKeyHex string,
	riskTTL time.Duration,
) (store.VIPRebindOperationRecord, error) {
	if c == nil || c.pgStore == nil || c.manifestShadow == nil || c.authorityKeys == nil || !c.authorityKeys.revocation.ready() {
		return store.VIPRebindOperationRecord{}, errors.New("postgres and phase 1b revocation signing key are required")
	}
	issuer := c.effectiveAuthorityIssuer()
	if issuer == "" {
		return store.VIPRebindOperationRecord{}, errors.New("manifest issuer is not configured")
	}
	networkKey = strings.TrimSpace(networkKey)
	newDeviceID = strings.TrimSpace(newDeviceID)
	vipAddr, err := netip.ParseAddr(strings.TrimSpace(virtualIPStr))
	if err != nil || !vipAddr.Is4() {
		return store.VIPRebindOperationRecord{}, fmt.Errorf("invalid IPv4 virtual_ip %q", virtualIPStr)
	}
	newPubKey, err := hex.DecodeString(strings.TrimSpace(newPubKeyHex))
	if err != nil || len(newPubKey) != ed25519.PublicKeySize {
		return store.VIPRebindOperationRecord{}, errors.New("device_pub_key must be 64 hex chars (32-byte Ed25519)")
	}
	authGroup := authGroupFromNetworkKey(networkKey)
	authRec, ok := c.UMGetAuthedDevice(authGroup, newDeviceID)
	if !ok {
		return store.VIPRebindOperationRecord{}, fmt.Errorf("target device %s is not authorized in %s", newDeviceID, authGroup)
	}
	if NewNetworkIdentity(authRec.GroupName, authRec.UserID).Key() != networkKey {
		return store.VIPRebindOperationRecord{}, fmt.Errorf("target device %s does not belong to network %s", newDeviceID, networkKey)
	}
	if authRec.PubKeyHex != toPubKeyHex(newPubKey, "ed25519") {
		return store.VIPRebindOperationRecord{}, errors.New("device_pub_key does not match certified device fingerprint")
	}
	instID, err := c.pgStore.ActiveNetworkInstanceID(ctx, issuer, networkKey)
	if err != nil {
		return store.VIPRebindOperationRecord{}, err
	}
	idBytes, err := decodeInstanceUUIDBytes(instID)
	if err != nil {
		return store.VIPRebindOperationRecord{}, err
	}
	if riskTTL <= 0 {
		riskTTL = c.manifestShadow.ttl + revocationClockSkewTolerance
	}
	now := time.Now().UTC()
	riskUntil := now.Add(riskTTL).Truncate(time.Millisecond)
	vipU32 := binary.BigEndian.Uint32(vipAddr.Unmap().AsSlice())

	mu := c.manifestShadow.networkLock(networkKey)
	mu.Lock()
	defer mu.Unlock()

	op, revRec, err := c.pgStore.ExecuteFixedVIPRebind(
		ctx, issuer, instID, vipAddr.Unmap(), newDeviceID, newPubKey, authRec.AuthExpireAt, riskUntil,
		func(seq uint64, oldDeviceID string, oldPubKey []byte, targetRev uint64) ([]byte, error) {
			_, wire, err := SignGatewayRevocation(c.authorityKeys.revocation.keyID, c.authorityKeys.revocation.privateKey, &pb.GatewayRevocationRecord{
				SchemaVersion:        1,
				Issuer:               issuer,
				RevocationSeq:        seq,
				NetworkInstanceId:    idBytes,
				Kind:                 pb.GatewayRevocationKind_GATEWAY_REVOCATION_KIND_VIP_REBIND,
				DeviceId:             oldDeviceID,
				DevicePubKey:         append([]byte(nil), oldPubKey...),
				VirtualIp:            vipU32,
				MinBindingRevision:   targetRev,
				EffectiveUntilUnixMs: riskUntil.UnixMilli(),
				CreatedAtUnixMs:      now.UnixMilli(),
			})
			return wire, err
		},
	)
	if err != nil {
		return store.VIPRebindOperationRecord{}, err
	}

	// Evict old binding from in-memory VirtualNetwork & grant caches immediately.
	c.nc.VirtualNetwork.mutex.Lock()
	if netInfo, ok := c.nc.VirtualNetwork.data[networkKey]; ok {
		if cur, exists := netInfo.Clients[vipU32]; exists && cur.DeviceId == op.OldDeviceID {
			netInfo.DeleteClient(vipU32)
			netInfo.Epoch++
		}
	}
	c.nc.VirtualNetwork.mutex.Unlock()
	c.gatewayMu.Lock()
	for k := range c.gatewayGrantCache {
		if strings.HasPrefix(k, networkKey+"|") {
			delete(c.gatewayGrantCache, k)
		}
	}
	c.gatewayMu.Unlock()

	// Push revocation to connected Gateways before publishing new manifest.
	c.PushRevocationToConnectedGateways(revRec)
	c.manifestShadow.setCachedHint(networkKey, nil)
	_, _ = c.reconcileAndPublishShadowLocked(ctx, networkKey, false)
	return op, nil
}

type RevocationStatusView struct {
	Issuer         string                                      `json:"issuer"`
	MinRetainedSeq uint64                                      `json:"min_retained_seq"`
	LatestSeq      uint64                                      `json:"latest_seq"`
	Gateways       map[string]store.GatewayRevocationCursorRecord `json:"gateways"`
}

func (c *Controller) SetRevocationRetentionFloor(ctx context.Context, minRetainedSeq uint64) error {
	if c == nil || c.pgStore == nil || c.effectiveAuthorityIssuer() == "" {
		return errors.New("postgres and issuer are required")
	}
	return c.pgStore.SetRevocationRetentionFloor(ctx, c.effectiveAuthorityIssuer(), minRetainedSeq)
}

func (c *Controller) GetRevocationStatus(ctx context.Context) (RevocationStatusView, error) {
	if c == nil || c.pgStore == nil || c.effectiveAuthorityIssuer() == "" {
		return RevocationStatusView{}, errors.New("postgres and issuer are required")
	}
	issuer := c.effectiveAuthorityIssuer()
	minSeq, latestSeq, err := c.pgStore.GetRevocationBounds(ctx, issuer)
	if err != nil {
		return RevocationStatusView{}, err
	}
	cursors, err := c.pgStore.ListGatewayRevocationCursors(ctx, issuer)
	if err != nil {
		return RevocationStatusView{}, err
	}
	return RevocationStatusView{
		Issuer:         issuer,
		MinRetainedSeq: minSeq,
		LatestSeq:      latestSeq,
		Gateways:       cursors,
	}, nil
}
