package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
	"google.golang.org/protobuf/proto"
	"sdl-control/control/store"
	"sdl-control/protocol"
	"sdl-control/protocol/pb"
	"sdl-control/util"
)

const (
	registrationProofDomain = "sdl-registration-proof-v1"
	registrationNonceLen    = 32
)

func BuildRegistrationSignedPayload(nonce []byte, group, deviceID string, devicePubKey, onlineKxPub []byte) []byte {
	buf := make([]byte, 0, len(registrationProofDomain)+len(nonce)+len(group)+len(deviceID)+len(devicePubKey)+len(onlineKxPub)+24)
	appendLenPrefixed(&buf, []byte(registrationProofDomain))
	appendLenPrefixed(&buf, nonce)
	appendLenPrefixed(&buf, []byte(group))
	appendLenPrefixed(&buf, []byte(deviceID))
	appendLenPrefixed(&buf, devicePubKey)
	appendLenPrefixed(&buf, onlineKxPub)
	return buf
}

func (c *Controller) HandleHandshakePacket(reqPacket *protocol.Packet) (*protocol.Packet, error) {
	log.Debugf("收到客户端 HandshakeRequest Packet: %s", reqPacket.DebugString())
	var req pb.HandshakeRequest
	if err := proto.Unmarshal(reqPacket.Payload, &req); err != nil {
		log.Errorf("HandshakeRequest unmarshal error: %v", err)
		return nil, err
	}
	negotiatedCapabilities := negotiateHandshakeCapabilities(req.GetCapabilities())
	if !c.ManifestShadowEnabled() {
		negotiatedCapabilities = slices.DeleteFunc(negotiatedCapabilities, func(capability string) bool {
			return capability == ManifestShadowCapability ||
				capability == ManifestAuthorityCapability ||
				capability == OfflineColdStartCapability ||
				capability == PeerHandshakeNoiseXXCapability ||
				capability == NoiseOnlyPeerCryptoCapability
		})
	}
	if c.authorityKeys == nil || !c.authorityKeys.ticket.ready() {
		negotiatedCapabilities = slices.DeleteFunc(negotiatedCapabilities, func(capability string) bool {
			return capability == GatewayTicketV2Capability
		})
	}
	registrationNonce := make([]byte, registrationNonceLen)
	if _, err := rand.Read(registrationNonce); err != nil {
		return nil, fmt.Errorf("generate registration nonce failed: %w", err)
	}
	manifestIssuer, manifestPublicKeys := c.ManifestTrustRootAdvertisement()
	rsp := &pb.HandshakeResponse{
		Version:            "goversion-1.0.0",
		Capabilities:       negotiatedCapabilities,
		RegistrationNonce:  registrationNonce,
		ServerTimeUnixMs:   time.Now().UnixMilli(),
		ManifestIssuer:     manifestIssuer,
		ManifestPublicKeys: manifestPublicKeys,
	}
	playload, err := proto.Marshal(rsp)
	if err != nil {
		log.Errorf("HandshakeResponse marshal error: %v", err)
		return nil, err
	}

	rspPacket := &protocol.Packet{
		Ver:       protocol.V3,
		Proto:     protocol.ProtocolService,
		AppProto:  protocol.AppProtoHandshakeResponse,
		SourceTTL: protocol.MAX_TTL,
		TTL:       protocol.MAX_TTL,
		SrcIP:     reqPacket.DstIP,
		DstIP:     reqPacket.SrcIP,
		Payload:   playload,
	}

	// 目前不处理 handshake的加密算法

	return rspPacket, nil
}

func (c *Controller) HandleRegistrationPacketWithSession(
	request *protocol.Packet,
	remoteAddr net.Addr,
	negotiatedCapabilities []string,
	registrationNonce []byte,
) (*protocol.Packet, uint32, NetworkIdentity, error) {
	log.Debugf("收到客户端 RegistrationRequest Packet: %s", request.DebugString())
	var registration pb.RegistrationRequest
	if err := proto.Unmarshal(request.Payload, &registration); err != nil {
		log.Errorf("RegistrationRequest unmarshal error: %v", err)
		return nil, 0, NetworkIdentity{}, err
	}
	if err := validateRegistrationRequest(&registration); err != nil {
		log.Errorf("RegistrationRequest validate error: %v", err)
		return nil, 0, NetworkIdentity{}, err
	}

	// Early rate-limit short-circuit: drop flooded repeated rejected registration
	// attempts BEFORE group resolution, crypto verification, or DB queries.
	if c.isLegacyRejectionRateLimited(LegacyMetricCapabilityRejected, remoteAddr, registration.GetDeviceId()) {
		c.recordAndCheckLegacyRejection(registration.GetToken(), LegacyMetricCapabilityRejected, remoteAddr, registration.GetDeviceId(), "rate limited repeated rejected registration")
		return nil, 0, NetworkIdentity{}, errors.New("registration rate limited: too many rejected legacy attempts; upgrade client and retry later")
	}
	if len(registration.GetRegistrationSignature()) > 0 &&
		c.isProofRejectionRateLimited(remoteAddr, registration.GetDeviceId()) {
		c.recordAndCheckProofRejection(registration.GetToken(), remoteAddr, registration.GetDeviceId(), registrationNonce, "rate limited repeated invalid registration signatures")
		return nil, 0, NetworkIdentity{}, errors.New("registration rate limited: too many invalid registration signatures; retry later")
	}

	authGroup := registration.GetToken()
	gateway, netmask, err := c.resolveGroupNetworkConfig(authGroup)
	if err != nil {
		return nil, 0, NetworkIdentity{}, err
	}

	// Derive the target network identity via read-only lookup so we can enforce
	// per-network RetirementMode (including mandatory signed registration proof
	// for RequireModern/ModernOnly) BEFORE any session/auth mutation or VIP
	// allocation, and serialize against concurrent SetNetworkRetirementMode.
	preAuthRec, hasPreAuthRec := c.UMGetAuthedDevice(authGroup, registration.GetDeviceId())
	preNetworkIdentity := NewNetworkIdentity(authGroup, "")
	if hasPreAuthRec {
		preNetworkIdentity = NewNetworkIdentity(authGroup, preAuthRec.UserID)
	}

	gateMu := c.retirementGateLock(preNetworkIdentity.Key())
	gateMu.RLock()
	defer gateMu.RUnlock()

	var effectiveRetirementMode string
	needAutoProvisionModern := false
	if c.pgStore != nil && c.manifestShadow != nil && c.manifestShadow.IsEnabled() {
		issuer := c.effectiveAuthorityIssuer()
		if issuer == "" {
			return nil, 0, NetworkIdentity{}, errors.New("temporary error: manifest issuer not configured while authority is enabled")
		}
		rmCtx, rmCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		st, rmErr := c.pgStore.GetNetworkRetirementState(rmCtx, issuer, preNetworkIdentity.Key())
		rmCancel()
		if rmErr == nil {
			mode, valid := normalizeRetirementMode(st.RetirementMode)
			if !valid {
				return nil, 0, NetworkIdentity{}, fmt.Errorf("temporary error: invalid retirement_mode %q for network %s", st.RetirementMode, preNetworkIdentity.Key())
			}
			if c.RequireAllNetworksAuthorityEnabled() && !st.AuthorityEnabled {
				c.recordAndCheckLegacyRejection(preNetworkIdentity.Key(), LegacyMetricCapabilityRejected, remoteAddr, registration.GetDeviceId(), "authority_enabled=false under strict gate")
				return nil, 0, NetworkIdentity{}, fmt.Errorf("network %s requires manifest authority enabled", preNetworkIdentity.Key())
			}
			c.cacheNetworkRetirementState(st)
			effectiveRetirementMode = mode
		} else if errors.Is(rmErr, sql.ErrNoRows) {
			if c.NewNetworksModernOnlyEnabled() {
				effectiveRetirementMode = store.RetirementModeModernOnly
				needAutoProvisionModern = true
			} else if c.RequireAllNetworksAuthorityEnabled() {
				c.recordAndCheckLegacyRejection(preNetworkIdentity.Key(), LegacyMetricCapabilityRejected, remoteAddr, registration.GetDeviceId(), "unprovisioned network under strict authority gate")
				return nil, 0, NetworkIdentity{}, fmt.Errorf("network %s requires manifest authority provisioned", preNetworkIdentity.Key())
			} else {
				effectiveRetirementMode = store.RetirementModeCompatible
			}
		} else {
			// Fail closed: NEVER downgrade an unknown or DB-errored retirement state
			// to Compatible; return a retryable error instead.
			return nil, 0, NetworkIdentity{}, fmt.Errorf("temporary error: failed to query network retirement_mode for %s: %w", preNetworkIdentity.Key(), rmErr)
		}
	} else if c.pgStore != nil {
		rmCtx, rmCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		mode, rmErr := c.ResolveNetworkRetirementMode(rmCtx, preNetworkIdentity.Key())
		rmCancel()
		if rmErr != nil {
			return nil, 0, NetworkIdentity{}, fmt.Errorf("temporary error: failed to resolve network retirement_mode for %s: %w", preNetworkIdentity.Key(), rmErr)
		}
		effectiveRetirementMode = mode
	} else {
		mode, rmErr := c.ResolveNetworkRetirementMode(context.Background(), preNetworkIdentity.Key())
		if rmErr != nil {
			return nil, 0, NetworkIdentity{}, fmt.Errorf("temporary error: failed to resolve network retirement_mode for %s: %w", preNetworkIdentity.Key(), rmErr)
		}
		effectiveRetirementMode = mode
	}

	// Unsigned registration is ONLY permitted when the network is explicitly
	// verified to be in Compatible mode AND global strict proof/authority/modern
	// flags are all disabled. RequireModern and ModernOnly ALWAYS require
	// cryptographic registration proof regardless of REQUIRE_REGISTRATION_PROOF.
	allowUnsigned := len(registration.GetRegistrationSignature()) == 0 &&
		effectiveRetirementMode == store.RetirementModeCompatible &&
		!c.cfg.EffectiveRequireRegistrationProof() &&
		!c.RequireAllNetworksAuthorityEnabled() &&
		!c.NewNetworksModernOnlyEnabled()
	if !allowUnsigned {
		if err := verifyRegistrationProof(&registration, registrationNonce); err != nil {
			if len(registration.GetRegistrationSignature()) == 0 {
				c.recordAndCheckLegacyRejection(preNetworkIdentity.Key(), LegacyMetricCapabilityRejected, remoteAddr, registration.GetDeviceId(), err.Error())
			} else {
				c.recordAndCheckProofRejection(preNetworkIdentity.Key(), remoteAddr, registration.GetDeviceId(), registrationNonce, err.Error())
			}
			return nil, 0, NetworkIdentity{}, err
		}
	}

	if effectiveRetirementMode == store.RetirementModeRequireModern || effectiveRetirementMode == store.RetirementModeModernOnly {
		if missing := missingCapabilities(negotiatedCapabilities, requiredModernClientCapabilities); len(missing) > 0 {
			detail := fmt.Sprintf("client upgrade required: missing required capabilities [%s]", strings.Join(missing, ", "))
			c.recordAndCheckLegacyRejection(preNetworkIdentity.Key(), LegacyMetricCapabilityRejected, remoteAddr, registration.GetDeviceId(), detail)
			return nil, 0, NetworkIdentity{}, errors.New(detail)
		}
	}

	if err := c.UMCheckAuthedDevice(authGroup, registration.GetDeviceId(), registration.GetDevicePubKey()); err != nil {
		// Never evict an online device when a different key attempts to claim its device_id.
		if !strings.Contains(err.Error(), "device_key_mismatch") {
			c.clearStaleClientStateByDeviceID(authGroup, registration.GetDeviceId())
		}
		return nil, 0, NetworkIdentity{}, fmt.Errorf("device %s auth check failed for group %s: %w", registration.GetDeviceId(), authGroup, err)
	}
	if allowUnsigned {
		c.RecordLegacyUsage(authGroup, LegacyMetricUnsignedRegistration, store.LegacyDispositionUsed, 1)
		log.Warnf(
			"allowing legacy unsigned registration for device=%s group=%s (retirement_mode=compatible, require_registration_proof=false)",
			registration.GetDeviceId(),
			authGroup,
		)
	}
	displayName := strings.TrimSpace(registration.GetName())
	authRecord, ok := c.UMGetAuthedDevice(authGroup, registration.GetDeviceId())
	if !ok {
		return nil, 0, NetworkIdentity{}, fmt.Errorf("device %s auth record missing for group %s", registration.GetDeviceId(), authGroup)
	}
	if strings.TrimSpace(authRecord.DisplayName) == "" {
		assignedRecord, err := c.UMAssignAuthedDeviceDisplayName(authGroup, registration.GetDeviceId(), displayName)
		if err != nil {
			return nil, 0, NetworkIdentity{}, err
		}
		authRecord = assignedRecord
	}
	if persisted := strings.TrimSpace(authRecord.DisplayName); persisted != "" {
		displayName = persisted
	}
	networkIdentity := NewNetworkIdentity(authGroup, authRecord.UserID)

	if needAutoProvisionModern {
		provCtx, provCancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, _, provErr := c.ProvisionShadowNetworkInstance(provCtx, networkIdentity.Key(), "")
		provCancel()
		if provErr != nil {
			return nil, 0, NetworkIdentity{}, fmt.Errorf("auto-provision modern network %s failed: %w", networkIdentity.Key(), provErr)
		}
	}

	if !hasCapability(negotiatedCapabilities, capabilityUDPEndpointReportV1) {
		log.Warnf(
			"client %s missing handshake capability %q; allowing registration with relay-only compatibility",
			remoteAddr.String(),
			capabilityUDPEndpointReportV1,
		)
	}

	raddrStr := remoteAddr.String()
	host, portStr, err := net.SplitHostPort(raddrStr)
	if err != nil {
		return nil, 0, NetworkIdentity{}, fmt.Errorf("Failed to parse remote address: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, 0, NetworkIdentity{}, fmt.Errorf("invalid remote port: %q", portStr)
	}
	pubPort := uint32(port)

	registrationResp := &pb.RegistrationResponse{
		PublicPort: pubPort,
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			registrationResp.PublicIp = util.IpToUint32(ip4)
		} else {
			registrationResp.PublicIpv6 = ip.To16()
		}
	}
	registrationResp.VirtualGateway = util.IpToUint32(gateway)
	registrationResp.VirtualNetmask = util.MaskToUint32(netmask)
	registrationResp.DnsProfile = c.BuildClientDNSProfile(authGroup)

	var persistentVIP uint32
	var usedPersistentVIP bool
	if len(registration.GetRegistrationSignature()) != 0 && c.pgStore != nil && c.manifestShadow != nil && c.manifestShadow.IsEnabled() {
		allocCtx, allocCancel := context.WithTimeout(context.Background(), 2*time.Second)
		pvip, _, usedPG, allocErr := c.allocatePersistentVIPIfProvisioned(
			allocCtx,
			networkIdentity.Key(),
			authGroup,
			gateway,
			netmask,
			registration.GetDeviceId(),
			registration.GetDevicePubKey(),
			authRecord.AuthExpireAt,
			registration.GetVirtualIp(),
			registration.GetAllowIpChange(),
		)
		allocCancel()
		if usedPG {
			if allocErr != nil {
				return nil, 0, NetworkIdentity{}, allocErr
			}
			persistentVIP = pvip
			usedPersistentVIP = true
		}
	}

	// Preload punch policy before taking VirtualNetwork.mutex so a cache miss
	// querying PostgreSQL cannot block unrelated networks under the write lock.
	punchPolicy := c.GetNetworkPunchPolicy(networkIdentity.Key())

	c.nc.VirtualNetwork.mutex.Lock()
	locked := true
	defer func() {
		if locked {
			c.nc.VirtualNetwork.mutex.Unlock()
		}
	}()

	netInfo, netInfoExist := c.nc.VirtualNetwork.data[networkIdentity.Key()]
	if !netInfoExist {
		netInfo = NewNetworkInfo(networkIdentity.Key(), netmask, net.IP(gateway), c.reservedServiceIPs(authGroup))
		c.nc.VirtualNetwork.data[networkIdentity.Key()] = netInfo
	}
	var virtualIP, oldIP uint32
	if usedPersistentVIP {
		virtualIP = persistentVIP
		oldIP = netInfo.FindClientIPByDeviceID(registration.GetDeviceId())
	} else {
		virtualIP, oldIP, err = c.nc.generateIP(
			netInfo,
			registration.GetVirtualIp(),
			registration.GetDeviceId(),
			registration.GetAllowIpChange(),
		)
		if err != nil {
			return nil, 0, NetworkIdentity{}, err
		}
	}
	if oldIP != 0 && oldIP != virtualIP {
		netInfo.DeleteClient(oldIP)
		c.nc.IPSessions.Delete(NewIpSessionKey(networkIdentity.Key(), util.Uint32ToIP(oldIP)))
	}
	clientInfo := netInfo.Clients[virtualIP]
	now := time.Now().Unix()
	clientInfo.DeviceId = registration.GetDeviceId()
	clientInfo.Name = displayName
	clientInfo.UserID = authRecord.UserID
	clientInfo.NetworkKey = networkIdentity.Key()
	clientInfo.AuthGroup = authGroup
	clientInfo.NetworkScope = networkIdentity.Scope()
	clientInfo.Version = registration.GetVersion()
	clientInfo.Capabilities = negotiatedCapabilities
	clientInfo.ControlOnline = true
	clientInfo.ControlLastSeen = now
	clientInfo.DataPlaneReachable = false
	clientInfo.DataPlaneLastSeen = 0
	clientInfo.PreferredChannelMode = pb.ChannelMode_CHANNEL_MODE_AUTO
	clientInfo.VirtualIp = virtualIP
	clientInfo.Address = remoteAddr
	clientInfo.DevicePubKey = append(clientInfo.DevicePubKey[:0], registration.GetDevicePubKey()...)
	clientInfo.OnlineKxPub = append(clientInfo.OnlineKxPub[:0], registration.GetOnlineKxPub()...)
	clientInfo.LastJoin = now
	netInfo.UpsertClient(virtualIP, clientInfo)
	c.nc.IPSessions.Delete(NewIpSessionKey(networkIdentity.Key(), util.Uint32ToIP(virtualIP)))
	c.nc.TouchCipherSession(remoteAddr)
	netInfo.Epoch++
	registrationResp.VirtualIp = virtualIP
	registrationResp.Epoch = uint32(netInfo.Epoch)
	omitOnlineKxPub := effectiveRetirementMode == store.RetirementModeModernOnly
	registrationResp.DeviceInfoList = buildDeviceInfoListWithOptions(netInfo.Clients, virtualIP, omitOnlineKxPub)
	c.enrichDeviceInfoListExitNodesFromClients(registrationResp.DeviceInfoList, netInfo.Clients)
	annotateDeviceInfoListPunchCoordinator(punchPolicy, clientInfo, netInfo.Clients, registrationResp.DeviceInfoList)
	registrationResp.PunchPolicyEpoch = punchPolicy.PunchPolicyEpoch
	registrationResp.PunchScheduleSeq = c.resetClientPunchScheduleSeq(networkIdentity.Key(), virtualIP)
	registrationResp.DefaultPunchCoordinator = resolveDefaultPunchCoordinator(punchPolicy, clientInfo)

	c.nc.VirtualNetwork.mutex.Unlock()
	locked = false
	if c.beforeRegistrationGrantHook != nil {
		c.beforeRegistrationGrantHook(networkIdentity.Key(), registration.GetDeviceId(), virtualIP)
	}
	// Grant generation queries PostgreSQL and takes gatewayMu. Do not block
	// unrelated networks while waiting for either; binding consistency with
	// both runtime state and persisted DB binding is re-verified before signing.
	gatewayGrants, gatewayPolicyRev := c.buildGatewayAccessGrantsForRegistration(
		networkIdentity.Key(),
		virtualIP,
		registration.GetDeviceId(),
		registration.GetDevicePubKey(),
		negotiatedCapabilities,
		usedPersistentVIP,
	)
	registrationResp.GatewayAccessGrant = selectPrimaryGatewayGrant(gatewayGrants)
	registrationResp.GatewayAccessGrants = gatewayGrants
	registrationResp.GatewayPolicyRev = gatewayPolicyRev
	if len(registration.GetRegistrationSignature()) != 0 {
		if c.verifyRuntimeClientBinding(networkIdentity.Key(), virtualIP, registration.GetDeviceId(), registration.GetDevicePubKey()) {
			if hint := c.captureShadowRegistration(networkIdentity.Key(), registration.GetDeviceId(),
				virtualIP, registration.GetDevicePubKey(), authRecord.AuthExpireAt); hint != nil &&
				hasCapability(negotiatedCapabilities, ManifestShadowCapability) {
				registrationResp.ManifestShadowHint = hint
			}
		}
		if c.pgStore != nil && c.manifestShadow != nil && c.manifestShadow.IsEnabled() {
			issuer := c.effectiveAuthorityIssuer()
			if issuer != "" {
				authCtx, authCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
				st, err := c.pgStore.GetNetworkAuthorityState(authCtx, issuer, networkIdentity.Key())
				authCancel()
				if err != nil && !errors.Is(err, sql.ErrNoRows) {
					return nil, 0, NetworkIdentity{}, fmt.Errorf("read network authority state failed: %w", err)
				}
				if err == nil && st.AuthorityEnabled {
					if hasCapability(negotiatedCapabilities, ManifestAuthorityCapability) {
						idBytes, err := decodeInstanceUUIDBytes(st.NetworkInstanceID)
						if err != nil {
							return nil, 0, NetworkIdentity{}, fmt.Errorf("decode network_instance_id failed: %w", err)
						}
						registrationResp.ManifestAuthorityEnabled = true
						registrationResp.ManifestIssuer = st.Issuer
						registrationResp.NetworkInstanceId = idBytes
						if registrationResp.ManifestShadowHint != nil {
							registrationResp.ManifestShadowHint.AuthorityEnabled = true
						}
					}
				}
			}
		}
		// Ensure half-life pure renewal runs on Check-in before computing the
		// returned ManifestShadowHint so clients see the renewed issuance_seq.
		renewCtx, renewCancel := context.WithTimeout(context.Background(), manifestShadowDBTimeout)
		if renewed, rErr := c.EnsureManifestRenewedIfHalfLife(renewCtx, networkIdentity.Key()); rErr == nil && renewed {
			if refreshedHint := c.ManifestShadowHintForNetwork(networkIdentity.Key(), negotiatedCapabilities); refreshedHint != nil {
				if registrationResp.ManifestAuthorityEnabled {
					refreshedHint.AuthorityEnabled = true
				}
				registrationResp.ManifestShadowHint = refreshedHint
			}
		}
		renewCancel()
	}

	// Persist member capability set & check-in timestamp, then evaluate
	// OnDemand dynamic eligibility (auto-downgrading + waking Dormant peers
	// if a legacy/downgraded client joined).
	c.RecordClientRegistrationCapabilities(networkIdentity.Key(), registration.GetDeviceId(), negotiatedCapabilities, time.Now())
	if !registrationResp.ManifestAuthorityEnabled {
		c.RecordLegacyUsage(networkIdentity.Key(), LegacyMetricShadowOnlyRegistration, store.LegacyDispositionUsed, 1)
	}
	for _, item := range registrationResp.DeviceInfoList {
		if len(item.GetOnlineKxPub()) > 0 {
			c.RecordLegacyUsage(networkIdentity.Key(), LegacyMetricDynamicKxServed, store.LegacyDispositionObserved, 1)
			break
		}
	}
	effectiveOnDemand, odPolicy, _ := c.ReconcileOnDemandEligibilityOnRegistration(networkIdentity.Key())
	registrationResp.OndemandControlEffective = effectiveOnDemand
	registrationResp.SyncPolicyEpoch = odPolicy.SyncPolicyEpoch
	registrationResp.SyncMinIntervalSecs = odPolicy.ControlSyncMinSecs
	registrationResp.SyncMaxIntervalSecs = odPolicy.ControlSyncMaxSecs
	registrationResp.IdleDisconnectGraceSecs = defaultOnDemandIdleDisconnectGraceSecs
	registrationResp.ServerTimeUnixMs = time.Now().UnixMilli()

	respBytes, err := proto.Marshal(registrationResp)
	if err != nil {
		return nil, 0, NetworkIdentity{}, fmt.Errorf("RegistrationResponse marshal error: %v", err)
	}

	c.clearLegacyRejectionLimit(LegacyMetricCapabilityRejected, remoteAddr, registration.GetDeviceId())
	c.clearProofRejectionLimit(remoteAddr, registration.GetDeviceId())

	respPacket := &protocol.Packet{
		Ver:       protocol.V3,
		Proto:     protocol.ProtocolService,
		AppProto:  protocol.AppProtoRegistrationResponse,
		SourceTTL: protocol.MAX_TTL,
		TTL:       protocol.MAX_TTL,
		SrcIP:     request.DstIP,
		DstIP:     request.SrcIP,
		Payload:   respBytes,
	}

	return respPacket, virtualIP, networkIdentity, nil
}

func (c *Controller) HandleDeviceRenamePacket(request *protocol.Packet) (*protocol.Packet, uint32, error) {
	var req pb.DeviceRenameRequest
	if err := proto.Unmarshal(request.Payload, &req); err != nil {
		return nil, 0, err
	}
	deviceID := strings.TrimSpace(req.GetDeviceId())
	newName, err := normalizeRenameName(req.GetNewName())
	if err != nil {
		resp, packetErr := c.buildServicePacket(request, protocol.AppProtoDeviceRenameResponse, &pb.DeviceRenameResponse{
			RequestId: req.GetRequestId(),
			Ok:        false,
			Reason:    err.Error(),
		})
		return resp, 0, packetErr
	}
	if deviceID == "" {
		resp, err := c.buildServicePacket(request, protocol.AppProtoDeviceRenameResponse, &pb.DeviceRenameResponse{
			RequestId: req.GetRequestId(),
			Ok:        false,
			Reason:    "device_id is empty",
		})
		return resp, 0, err
	}
	srcIP := util.IpToUint32(request.SrcIP)
	groupName := ""
	renameReason := ""
	c.nc.forEachVirtualNetworkRead(request.RouteNetworkKey, func(_ string, network *NetworkInfo) bool {
		client, ok := network.Clients[srcIP]
		if !ok {
			return true
		}
		if client.DeviceId != deviceID {
			renameReason = "device mismatch"
			return false
		}
		if c.networkHasDuplicateDeviceNameLocked(network, deviceID, newName) {
			renameReason = "device name already exists"
			return false
		}
		groupName = clientAuthGroup(client, network.Group)
		return false
	})
	if renameReason != "" {
		resp, err := c.buildServicePacket(request, protocol.AppProtoDeviceRenameResponse, &pb.DeviceRenameResponse{
			RequestId: req.GetRequestId(),
			Ok:        false,
			Reason:    renameReason,
		})
		return resp, 0, err
	}
	if groupName == "" {
		resp, err := c.buildServicePacket(request, protocol.AppProtoDeviceRenameResponse, &pb.DeviceRenameResponse{
			RequestId: req.GetRequestId(),
			Ok:        false,
			Reason:    "device not registered",
		})
		return resp, 0, err
	}
	if err := c.UMSetAuthedDeviceDisplayName(groupName, deviceID, newName); err != nil {
		resp, packetErr := c.buildServicePacket(request, protocol.AppProtoDeviceRenameResponse, &pb.DeviceRenameResponse{
			RequestId: req.GetRequestId(),
			Ok:        false,
			Reason:    err.Error(),
		})
		return resp, 0, packetErr
	}
	if rec, ok := c.UMGetAuthedDevice(groupName, deviceID); ok {
		c.NotifyShadowAuthorityChanged(NewNetworkIdentity(rec.GroupName, rec.UserID).Key())
	}
	resp, err := c.buildServicePacket(request, protocol.AppProtoDeviceRenameResponse, &pb.DeviceRenameResponse{
		RequestId:   req.GetRequestId(),
		Ok:          true,
		Reason:      "restart required to apply rename",
		AppliedName: newName,
	})
	return resp, 0, err
}

func (c *Controller) networkHasDuplicateDeviceNameLocked(network *NetworkInfo, deviceID string, newName string) bool {
	newName = strings.TrimSpace(newName)
	if network == nil || newName == "" {
		return false
	}
	for _, client := range network.Clients {
		if client.DeviceId == deviceID {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(client.Name), newName) {
			return true
		}
	}
	return false
}

func normalizeRenameName(newName string) (string, error) {
	newName = strings.TrimSpace(newName)
	if newName == "" {
		return "", fmt.Errorf("name is empty")
	}
	if len(newName) > 128 {
		return "", fmt.Errorf("name too long")
	}
	return newName, nil
}

func (c *Controller) clearStaleClientStateByDeviceID(authGroup, deviceID string) {
	c.nc.VirtualNetwork.mutex.Lock()
	defer c.nc.VirtualNetwork.mutex.Unlock()

	now := time.Now().Unix()
	for _, netInfo := range c.nc.VirtualNetwork.data {
		networkChanged := false
		for virtualIP, clientInfo := range netInfo.Clients {
			if clientInfo.DeviceId != deviceID || clientAuthGroup(clientInfo, netInfo.Group) != authGroup {
				continue
			}
			if !clientInfo.ControlOnline && clientInfo.ClientStatus == nil && !clientInfo.DataPlaneReachable {
				continue
			}
			clientInfo.ControlOnline = false
			clientInfo.ControlLastSeen = now
			clientInfo.DataPlaneReachable = false
			clientInfo.DataPlaneLastSeen = 0
			clientInfo.ClientStatus = nil
			clientInfo.PreferredChannelMode = pb.ChannelMode_CHANNEL_MODE_AUTO
			netInfo.UpsertClient(virtualIP, clientInfo)
			c.nc.IPSessions.Set(NewIpSessionKey(netInfo.Group, util.Uint32ToIP(virtualIP)), clientInfo.Address)
			networkChanged = true
		}
		if networkChanged {
			netInfo.Epoch++
		}
	}
}

func (c *Controller) IsActiveRegisteredSession(networkKey string, virtualIP uint32, deviceID string) bool {
	if virtualIP == 0 {
		return false
	}
	trimmedDeviceID := strings.TrimSpace(deviceID)
	active := false
	c.nc.forEachVirtualNetworkRead(networkKey, func(_ string, network *NetworkInfo) bool {
		client, ok := network.Clients[virtualIP]
		if !ok {
			return true
		}
		if trimmedDeviceID != "" && client.DeviceId != trimmedDeviceID {
			return false
		}
		active = true
		return false
	})
	return active
}

func (c *Controller) removeAuthedDeviceRuntimeState(records []UMAuthDevice) {
	if len(records) == 0 {
		return
	}
	remove := make(map[string]struct{}, len(records))
	for _, record := range records {
		remove[authedDeviceKey(record.GroupName, record.DeviceID)] = struct{}{}
	}

	c.nc.VirtualNetwork.mutex.Lock()
	defer c.nc.VirtualNetwork.mutex.Unlock()
	for networkKey, netInfo := range c.nc.VirtualNetwork.data {
		networkChanged := false
		for virtualIP, clientInfo := range netInfo.Clients {
			authGroup := clientAuthGroup(clientInfo, netInfo.Group)
			if _, ok := remove[authedDeviceKey(authGroup, clientInfo.DeviceId)]; !ok {
				continue
			}
			netInfo.DeleteClient(virtualIP)
			c.nc.IPSessions.Delete(NewIpSessionKey(networkKey, util.Uint32ToIP(virtualIP)))
			networkChanged = true
		}
		if networkChanged {
			netInfo.Epoch++
		}
	}
}

func (c *Controller) updateAuthedDeviceRuntimeName(record UMAuthDevice) {
	displayName := strings.TrimSpace(record.DisplayName)
	if displayName == "" {
		return
	}
	c.nc.VirtualNetwork.mutex.Lock()
	defer c.nc.VirtualNetwork.mutex.Unlock()
	for _, netInfo := range c.nc.VirtualNetwork.data {
		networkChanged := false
		for virtualIP, clientInfo := range netInfo.Clients {
			authGroup := clientAuthGroup(clientInfo, netInfo.Group)
			if authGroup != record.GroupName || clientInfo.DeviceId != record.DeviceID {
				continue
			}
			if clientInfo.Name == displayName {
				continue
			}
			clientInfo.Name = displayName
			netInfo.UpsertClient(virtualIP, clientInfo)
			networkChanged = true
		}
		if networkChanged {
			netInfo.Epoch++
		}
	}
}

func (c *Controller) BuildRegistrationErrorPacket(request *protocol.Packet, err error) (*protocol.Packet, error) {
	code, errorReason, reason := classifyRegistrationError(err)
	resp := &pb.RegistrationResponse{
		ErrorCode:    code,
		ErrorMessage: reason,
		ErrorReason:  errorReason,
	}
	payload, marshalErr := proto.Marshal(resp)
	if marshalErr != nil {
		return nil, fmt.Errorf("RegistrationResponse(error) marshal error: %v", marshalErr)
	}
	return &protocol.Packet{
		Ver:       protocol.V3,
		Proto:     protocol.ProtocolService,
		AppProto:  protocol.AppProtoRegistrationResponse,
		SourceTTL: protocol.MAX_TTL,
		TTL:       protocol.MAX_TTL,
		SrcIP:     request.DstIP,
		DstIP:     request.SrcIP,
		Payload:   payload,
	}, nil
}

func classifyRegistrationError(err error) (uint32, pb.RegistrationErrorReason, string) {
	code := uint32(1)
	errorReason := pb.RegistrationErrorReason_REGISTRATION_ERROR_REASON_INTERNAL
	reason := "registration failed"
	if err == nil {
		return code, errorReason, reason
	}
	reason = err.Error()
	switch {
	case strings.Contains(reason, "expect <group>.<domain>"),
		strings.Contains(reason, "not configured in domains"):
		code = 1001
		errorReason = pb.RegistrationErrorReason_REGISTRATION_ERROR_REASON_INVALID_GROUP_DOMAIN
	case strings.Contains(reason, "not authed"):
		code = 1002
		errorReason = pb.RegistrationErrorReason_REGISTRATION_ERROR_REASON_NOT_AUTHED
	case strings.Contains(reason, "unmarshal"),
		strings.Contains(reason, "validate"),
		strings.Contains(reason, "invalid registration signature"):
		code = 1003
		errorReason = pb.RegistrationErrorReason_REGISTRATION_ERROR_REASON_INVALID_REQUEST
	case strings.Contains(reason, "client upgrade required: missing required capabilities"):
		code = 426
		errorReason = pb.RegistrationErrorReason_REGISTRATION_ERROR_REASON_MISSING_HANDSHAKE_CAPABILITY
	case strings.Contains(reason, "registration rate limited"):
		code = 429
		errorReason = pb.RegistrationErrorReason_REGISTRATION_ERROR_REASON_INTERNAL
	case strings.Contains(reason, "missing required handshake capability"),
		strings.Contains(reason, "missing registration handshake nonce"):
		code = 1004
		errorReason = pb.RegistrationErrorReason_REGISTRATION_ERROR_REASON_MISSING_HANDSHAKE_CAPABILITY
	default:
		code = 1999
		errorReason = pb.RegistrationErrorReason_REGISTRATION_ERROR_REASON_INTERNAL
	}
	return code, errorReason, reason
}

func (c *Controller) HandlePullDeviceListPacket(request *protocol.Packet) (*protocol.Packet, error) {
	return c.HandlePullDeviceListPacketInNetwork(request, request.RouteNetworkKey)
}

func (c *Controller) HandlePullDeviceListPacketInNetwork(request *protocol.Packet, networkKey string) (*protocol.Packet, error) {
	selfIP := util.IpToUint32(request.SrcIP)
	var deviceList *pb.DeviceList
	var selfClient ClientInfo
	var routeNetworkKey string
	c.nc.forEachVirtualNetworkRead(networkKey, func(_ string, network *NetworkInfo) bool {
		client, ok := network.Clients[selfIP]
		if !ok {
			return true
		}
		selfClient = client
		routeNetworkKey = networkKey
		if strings.TrimSpace(routeNetworkKey) == "" {
			routeNetworkKey = clientNetworkKey(client, network.Group)
		}
		deviceInfoList := buildDeviceInfoListWithOptions(
			network.Clients,
			selfIP,
			c.GetNetworkRetirementMode(routeNetworkKey) == store.RetirementModeModernOnly,
		)
		c.enrichDeviceInfoListExitNodesFromClients(deviceInfoList, network.Clients)
		policy := c.GetNetworkPunchPolicy(routeNetworkKey)
		annotateDeviceInfoListPunchCoordinator(policy, client, network.Clients, deviceInfoList)
		deviceList = &pb.DeviceList{
			Epoch:                   uint32(network.Epoch),
			DeviceInfoList:          deviceInfoList,
			PunchPolicyEpoch:        policy.PunchPolicyEpoch,
			PunchScheduleSeq:        c.nextClientPunchScheduleSeq(routeNetworkKey, selfIP),
			DefaultPunchCoordinator: resolveDefaultPunchCoordinator(policy, client),
		}
		return false
	})
	if deviceList == nil {
		return c.buildDisconnectPacket(request), nil
	}
	effectiveOnDemand, odPolicy, _ := c.EvaluateEffectiveOnDemand(routeNetworkKey)
	deviceList.OndemandControlEffective = effectiveOnDemand
	deviceList.SyncPolicyEpoch = odPolicy.SyncPolicyEpoch
	deviceList.SyncMinIntervalSecs = odPolicy.ControlSyncMinSecs
	deviceList.SyncMaxIntervalSecs = odPolicy.ControlSyncMaxSecs
	deviceList.IdleDisconnectGraceSecs = defaultOnDemandIdleDisconnectGraceSecs
	deviceList.GatewayAccessGrants, deviceList.GatewayPolicyRev = c.buildGatewayAccessGrantsForExistingClientWithPubKey(routeNetworkKey, selfIP, selfClient.DeviceId, selfClient.DevicePubKey, selfClient.Capabilities)
	deviceList.ManifestShadowHint = c.ManifestShadowHintForNetwork(routeNetworkKey, selfClient.Capabilities)
	deviceList.ServerTimeUnixMs = time.Now().UnixMilli()
	payload, err := proto.Marshal(deviceList)
	if err != nil {
		return nil, fmt.Errorf("DeviceList marshal error: %v", err)
	}
	return &protocol.Packet{
		Ver:       protocol.V3,
		Proto:     protocol.ProtocolService,
		AppProto:  protocol.AppProtoPushDeviceList,
		SourceTTL: protocol.MAX_TTL,
		TTL:       protocol.MAX_TTL,
		SrcIP:     request.DstIP,
		DstIP:     request.SrcIP,
		Payload:   payload,
	}, nil
}

func (c *Controller) BuildPushDeviceListPacketsForPeerChange(changedIP uint32) ([]*protocol.Packet, error) {
	return c.BuildPushDeviceListPacketsForPeerChangeInNetwork("", changedIP)
}

func (c *Controller) BuildPushDeviceListPacketsForAuthedDeviceChange(userID, deviceID string) ([]*protocol.Packet, error) {
	userID = strings.TrimSpace(userID)
	deviceID = strings.TrimSpace(deviceID)
	if userID == "" || deviceID == "" {
		return nil, nil
	}
	type matchedTarget struct {
		networkKey string
		virtualIP  uint32
	}
	var matches []matchedTarget
	c.nc.forEachVirtualNetworkRead("", func(networkKey string, network *NetworkInfo) bool {
		for _, client := range network.Clients {
			if client.UserID != userID || client.DeviceId != deviceID || !client.ControlOnline {
				continue
			}
			matches = append(matches, matchedTarget{
				networkKey: networkKey,
				virtualIP:  client.VirtualIp,
			})
		}
		return true
	})
	if len(matches) == 0 {
		return nil, nil
	}
	packets := make([]*protocol.Packet, 0, len(matches))
	for _, match := range matches {
		batch, err := c.BuildPushDeviceListPacketsForPeerChangeInNetworkWithOptions(match.networkKey, match.virtualIP, true)
		if err != nil {
			return nil, err
		}
		packets = append(packets, batch...)
	}
	return packets, nil
}

func (c *Controller) BuildPushDeviceListPacketsForPeerChangeInNetwork(networkKey string, changedIP uint32) ([]*protocol.Packet, error) {
	return c.BuildPushDeviceListPacketsForPeerChangeInNetworkWithOptions(networkKey, changedIP, false)
}

type pushDeviceListSnapshot struct {
	targetNetworkKey        string
	targetIP                uint32
	targetDeviceID          string
	targetDevicePubKey      []byte
	targetCapabilities      []string
	epoch                   uint32
	deviceInfoList          []*pb.DeviceInfo
	punchPolicyEpoch        uint64
	punchScheduleSeq        uint64
	defaultPunchCoordinator pb.PunchCoordinatorMode
}

func (c *Controller) buildPushDeviceListPacketsFromSnapshots(snapshots []pushDeviceListSnapshot) ([]*protocol.Packet, error) {
	if len(snapshots) == 0 {
		return nil, nil
	}
	packets := make([]*protocol.Packet, 0, len(snapshots))
	for _, snap := range snapshots {
		gatewayGrants, gatewayPolicyRev := c.buildGatewayAccessGrantsForExistingClientWithPubKey(
			snap.targetNetworkKey,
			snap.targetIP,
			snap.targetDeviceID,
			snap.targetDevicePubKey,
			snap.targetCapabilities,
		)
		packet, err := c.buildPushDeviceListPacket(
			snap.targetNetworkKey,
			snap.targetIP,
			snap.epoch,
			snap.deviceInfoList,
			gatewayGrants,
			gatewayPolicyRev,
			c.ManifestShadowHintForNetwork(snap.targetNetworkKey, snap.targetCapabilities),
			snap.punchPolicyEpoch,
			snap.punchScheduleSeq,
			snap.defaultPunchCoordinator,
		)
		if err != nil {
			return nil, err
		}
		packets = append(packets, packet)
	}
	return packets, nil
}

func (c *Controller) BuildPushDeviceListPacketsForPeerChangeInNetworkWithOptions(networkKey string, changedIP uint32, bypassOnDemandSuppression bool) ([]*protocol.Packet, error) {
	var snapshots []pushDeviceListSnapshot
	var changedNetworkKey string
	found := false
	c.nc.forEachVirtualNetworkRead(networkKey, func(_ string, network *NetworkInfo) bool {
		changedClient, ok := network.Clients[changedIP]
		if !ok {
			return true
		}
		found = true
		if !changedClient.ControlOnline {
			return false
		}
		changedNetworkKey = clientNetworkKey(changedClient, network.Group)
		changedScope := clientNetworkScope(changedClient, network.Group)
		snapshots = make([]pushDeviceListSnapshot, 0, len(network.Clients))
		for targetIP, targetClient := range network.Clients {
			if targetIP == changedIP || !targetClient.ControlOnline {
				continue
			}
			if clientNetworkScope(targetClient, network.Group) != changedScope {
				continue
			}
			targetNetworkKey := clientNetworkKey(targetClient, network.Group)
			deviceInfoList := buildDeviceInfoListWithOptions(
				network.Clients,
				targetIP,
				c.GetNetworkRetirementMode(targetNetworkKey) == store.RetirementModeModernOnly,
			)
			c.enrichDeviceInfoListExitNodesFromClients(deviceInfoList, network.Clients)
			policy := c.GetNetworkPunchPolicy(targetNetworkKey)
			annotateDeviceInfoListPunchCoordinator(policy, targetClient, network.Clients, deviceInfoList)
			snapshots = append(snapshots, pushDeviceListSnapshot{
				targetNetworkKey:        targetNetworkKey,
				targetIP:                targetIP,
				targetDeviceID:          targetClient.DeviceId,
				targetDevicePubKey:      append([]byte(nil), targetClient.DevicePubKey...),
				targetCapabilities:      append([]string(nil), targetClient.Capabilities...),
				epoch:                   uint32(network.Epoch),
				deviceInfoList:          deviceInfoList,
				punchPolicyEpoch:        policy.PunchPolicyEpoch,
				punchScheduleSeq:        c.nextClientPunchScheduleSeq(targetNetworkKey, targetIP),
				defaultPunchCoordinator: resolveDefaultPunchCoordinator(policy, targetClient),
			})
		}
		return false
	})
	if !found || len(snapshots) == 0 {
		return nil, nil
	}
	// Evaluate OnDemand suppression and DB-backed grants/hints OUTSIDE VirtualNetwork.mutex
	// to avoid recursive RLock() deadlocks when concurrent writers call VirtualNetwork.mutex.Lock().
	if !bypassOnDemandSuppression && !c.ShouldBroadcastDeviceListOnPeerChange(changedNetworkKey) {
		return nil, nil
	}
	return c.buildPushDeviceListPacketsFromSnapshots(snapshots)
}

func (c *Controller) BuildPushDeviceListPacketsForGatewayChange() ([]*protocol.Packet, error) {
	var snapshots []pushDeviceListSnapshot
	c.nc.forEachVirtualNetworkRead("", func(_ string, network *NetworkInfo) bool {
		for targetIP, targetClient := range network.Clients {
			if !targetClient.ControlOnline {
				continue
			}
			targetNetworkKey := clientNetworkKey(targetClient, network.Group)
			deviceInfoList := buildDeviceInfoListWithOptions(
				network.Clients,
				targetIP,
				c.GetNetworkRetirementMode(targetNetworkKey) == store.RetirementModeModernOnly,
			)
			c.enrichDeviceInfoListExitNodesFromClients(deviceInfoList, network.Clients)
			policy := c.GetNetworkPunchPolicy(targetNetworkKey)
			annotateDeviceInfoListPunchCoordinator(policy, targetClient, network.Clients, deviceInfoList)
			snapshots = append(snapshots, pushDeviceListSnapshot{
				targetNetworkKey:        targetNetworkKey,
				targetIP:                targetIP,
				targetDeviceID:          targetClient.DeviceId,
				targetDevicePubKey:      append([]byte(nil), targetClient.DevicePubKey...),
				targetCapabilities:      append([]string(nil), targetClient.Capabilities...),
				epoch:                   uint32(network.Epoch),
				deviceInfoList:          deviceInfoList,
				punchPolicyEpoch:        policy.PunchPolicyEpoch,
				punchScheduleSeq:        c.nextClientPunchScheduleSeq(targetNetworkKey, targetIP),
				defaultPunchCoordinator: resolveDefaultPunchCoordinator(policy, targetClient),
			})
		}
		return true
	})
	return c.buildPushDeviceListPacketsFromSnapshots(snapshots)
}

func (c *Controller) BuildPushDeviceListPacketsForGatewayChangeIfNeeded() ([]*protocol.Packet, error) {
	c.gatewayMu.Lock()
	_, changed := c.syncGatewayGrantPolicyLocked(c.approvedAliveGatewayNodesLocked(time.Now()))
	c.gatewayMu.Unlock()
	if !changed {
		return nil, nil
	}
	return c.BuildPushDeviceListPacketsForGatewayChange()
}

func (c *Controller) buildPushDeviceListPacket(
	networkKey string,
	targetIP uint32,
	epoch uint32,
	deviceInfoList []*pb.DeviceInfo,
	gatewayGrants []*pb.GatewayAccessGrant,
	gatewayPolicyRev uint64,
	manifestHint *pb.ManifestShadowHint,
	punchPolicyEpoch uint64,
	punchScheduleSeq uint64,
	defaultPunchCoordinator pb.PunchCoordinatorMode,
) (*protocol.Packet, error) {
	effectiveOnDemand, odPolicy, _ := c.EvaluateEffectiveOnDemand(networkKey)
	push := &pb.DeviceList{
		Epoch:                    epoch,
		DeviceInfoList:           deviceInfoList,
		GatewayAccessGrants:      gatewayGrants,
		GatewayPolicyRev:         gatewayPolicyRev,
		ManifestShadowHint:       manifestHint,
		PunchPolicyEpoch:         punchPolicyEpoch,
		PunchScheduleSeq:         punchScheduleSeq,
		DefaultPunchCoordinator:  defaultPunchCoordinator,
		OndemandControlEffective: effectiveOnDemand,
		SyncPolicyEpoch:          odPolicy.SyncPolicyEpoch,
		SyncMinIntervalSecs:      odPolicy.ControlSyncMinSecs,
		SyncMaxIntervalSecs:      odPolicy.ControlSyncMaxSecs,
		IdleDisconnectGraceSecs:  defaultOnDemandIdleDisconnectGraceSecs,
	}
	payload, err := proto.Marshal(push)
	if err != nil {
		return nil, fmt.Errorf("DeviceList marshal error: %v", err)
	}
	return &protocol.Packet{
		Ver:             protocol.V3,
		Proto:           protocol.ProtocolService,
		AppProto:        protocol.AppProtoPushDeviceList,
		SourceTTL:       protocol.MAX_TTL,
		TTL:             protocol.MAX_TTL,
		SrcIP:           net.ParseIP("0.0.0.1"),
		DstIP:           util.Uint32ToIP(targetIP),
		Payload:         payload,
		RouteNetworkKey: networkKey,
	}, nil
}

func (c *Controller) buildDisconnectPacket(request *protocol.Packet) *protocol.Packet {
	return &protocol.Packet{
		Ver:       protocol.V3,
		Proto:     protocol.ProtocolError,
		AppProto:  protocol.AppProtocol(2),
		SourceTTL: protocol.MAX_TTL,
		TTL:       protocol.MAX_TTL,
		SrcIP:     request.DstIP,
		DstIP:     request.SrcIP,
	}
}

func (c *Controller) HandleDeviceAuthPacket(request *protocol.Packet) (*protocol.Packet, error) {
	var req pb.DeviceAuthRequest
	if err := proto.Unmarshal(request.Payload, &req); err != nil {
		return nil, err
	}
	groupName, err := c.UMValidateDeviceAuth(req.GetUserId(), req.GetGroup(), req.GetDeviceId(), req.GetTicket())
	if err != nil {
		ack := &pb.DeviceAuthAck{
			Ok:       false,
			Reason:   err.Error(),
			UserId:   req.GetUserId(),
			Group:    req.GetGroup(),
			DeviceId: req.GetDeviceId(),
		}
		return c.buildServicePacket(request, protocol.AppProtoDeviceAuthAck, ack)
	}
	if len(req.GetDevicePubKey()) == 0 {
		ack := &pb.DeviceAuthAck{
			Ok:       false,
			Reason:   "device public key is empty",
			UserId:   req.GetUserId(),
			Group:    req.GetGroup(),
			DeviceId: req.GetDeviceId(),
		}
		return c.buildServicePacket(request, protocol.AppProtoDeviceAuthAck, ack)
	}
	reauthRequired := false
	if existing, ok := c.UMGetAuthedDevice(groupName, req.GetDeviceId()); ok {
		if existing.PubKeyHex != toPubKeyHex(req.GetDevicePubKey(), "ed25519") {
			reauthRequired = true
		}
	}
	challenge, err := c.newDeviceAuthChallenge(req.GetUserId(), groupName, req.GetDeviceId(), req.GetTicket(), req.GetDevicePubKey(), reauthRequired)
	if err != nil {
		return nil, err
	}
	return c.buildServicePacket(request, protocol.AppProtoDeviceAuthChallenge, challenge)
}

func (c *Controller) HandleDeviceAuthProofPacket(request *protocol.Packet) (*protocol.Packet, error) {
	var req pb.DeviceAuthProof
	if err := proto.Unmarshal(request.Payload, &req); err != nil {
		return nil, err
	}
	challenge, ok := c.consumeDeviceAuthChallenge(req.GetChallengeId())
	if !ok || time.Now().After(challenge.ExpireAt) {
		ack := &pb.DeviceAuthAck{
			Ok:          false,
			Reason:      "challenge_expired",
			DeviceId:    req.GetDeviceId(),
			ErrorReason: pb.DeviceAuthErrorReason_DEVICE_AUTH_ERROR_REASON_CHALLENGE_EXPIRED,
		}
		return c.buildServicePacket(request, protocol.AppProtoDeviceAuthAck, ack)
	}
	if challenge.DeviceID != req.GetDeviceId() || !bytes.Equal(challenge.DevicePubKey, req.GetDevicePubKey()) {
		ack := &pb.DeviceAuthAck{
			Ok:             false,
			Reason:         "device_key_mismatch",
			DeviceId:       req.GetDeviceId(),
			ReauthRequired: challenge.ReauthRequired,
			ErrorReason:    pb.DeviceAuthErrorReason_DEVICE_AUTH_ERROR_REASON_DEVICE_KEY_MISMATCH,
		}
		return c.buildServicePacket(request, protocol.AppProtoDeviceAuthAck, ack)
	}
	if !ed25519.Verify(ed25519.PublicKey(req.GetDevicePubKey()), buildDeviceAuthSignedPayload(req.GetChallengeId(), challenge.Nonce, req.GetDeviceId(), req.GetDevicePubKey()), req.GetSignature()) {
		ack := &pb.DeviceAuthAck{
			Ok:             false,
			Reason:         "invalid_signature",
			DeviceId:       req.GetDeviceId(),
			ReauthRequired: challenge.ReauthRequired,
			ErrorReason:    pb.DeviceAuthErrorReason_DEVICE_AUTH_ERROR_REASON_INVALID_SIGNATURE,
		}
		return c.buildServicePacket(request, protocol.AppProtoDeviceAuthAck, ack)
	}
	record, err := c.UMAuthDevice(challenge.UserID, challenge.GroupName, challenge.DeviceID, challenge.Ticket, challenge.DevicePubKey)
	if err != nil {
		ack := &pb.DeviceAuthAck{
			Ok:             false,
			Reason:         err.Error(),
			UserId:         challenge.UserID,
			Group:          challenge.GroupName,
			DeviceId:       challenge.DeviceID,
			ReauthRequired: challenge.ReauthRequired,
			ErrorReason:    pb.DeviceAuthErrorReason_DEVICE_AUTH_ERROR_REASON_AUTH_CHECK_FAILED,
		}
		return c.buildServicePacket(request, protocol.AppProtoDeviceAuthAck, ack)
	}
	ack := &pb.DeviceAuthAck{
		Ok:               true,
		UserId:           record.UserID,
		Group:            record.GroupName,
		DeviceId:         record.DeviceID,
		AuthExpireUnixMs: record.AuthExpireAt.UnixMilli(),
		ReauthRequired:   challenge.ReauthRequired,
	}
	return c.buildServicePacket(request, protocol.AppProtoDeviceAuthAck, ack)
}

func (c *Controller) HandleRefreshGatewayGrantPacket(request *protocol.Packet) (*protocol.Packet, error) {
	return c.HandleRefreshGatewayGrantPacketInNetwork(request, request.RouteNetworkKey)
}

func (c *Controller) HandleRefreshGatewayGrantPacketInNetwork(request *protocol.Packet, networkKey string) (*protocol.Packet, error) {
	if strings.TrimSpace(networkKey) == "" {
		return nil, fmt.Errorf("refresh gateway grant requires an authenticated network")
	}
	var req pb.RefreshGatewayGrantRequest
	if err := proto.Unmarshal(request.Payload, &req); err != nil {
		return nil, err
	}
	if req.GetVirtualIp() == 0 {
		return nil, fmt.Errorf("refresh gateway grant virtual_ip is empty")
	}
	if req.GetDeviceId() == "" {
		return nil, fmt.Errorf("refresh gateway grant device_id is empty")
	}
	if srcIP := request.SrcIP.To4(); srcIP == nil || util.IpToUint32(srcIP) != req.GetVirtualIp() {
		return nil, fmt.Errorf("refresh gateway grant source mismatch")
	}
	client, ok := c.nc.FindClientByVirtualIPInNetwork(networkKey, req.GetVirtualIp())
	if !ok || client.DeviceId != req.GetDeviceId() {
		return nil, fmt.Errorf("refresh gateway grant device mismatch")
	}

	resp := &pb.RefreshGatewayGrantResponse{
		HasUpdate: true,
		Reason:    "refreshed",
		Result:    pb.RefreshGatewayGrantResult_REFRESH_GATEWAY_GRANT_RESULT_UPDATED,
	}
	grants, gatewayPolicyRev, changed := c.buildGatewayAccessGrantsForRefreshWithPubKey(
		networkKey,
		req.GetVirtualIp(),
		req.GetDeviceId(),
		client.DevicePubKey,
		req.GetLastSessionId(),
		req.GetForceReissue(),
		client.Capabilities,
		true,
	)
	if len(grants) > 0 {
		resp.GatewayPolicyRev = gatewayPolicyRev
		if !req.GetForceReissue() &&
			req.GetLastSessionId() != 0 &&
			req.GetLastPolicyRev() == gatewayPolicyRev &&
			!changed {
			resp.HasUpdate = false
			resp.Reason = "gateway grant unchanged"
			resp.Result = pb.RefreshGatewayGrantResult_REFRESH_GATEWAY_GRANT_RESULT_NO_CHANGE
		} else {
			resp.GatewayAccessGrant = selectPrimaryGatewayGrant(grants)
			resp.GatewayAccessGrants = grants
		}
	} else if req.GetLastPolicyRev() < gatewayPolicyRev {
		resp.Reason = "gateway policy cleared"
		resp.GatewayPolicyRev = gatewayPolicyRev
		resp.Result = pb.RefreshGatewayGrantResult_REFRESH_GATEWAY_GRANT_RESULT_REVOKED
	} else {
		resp.HasUpdate = false
		resp.Reason = "no gateway available"
		resp.GatewayPolicyRev = gatewayPolicyRev
		resp.Result = pb.RefreshGatewayGrantResult_REFRESH_GATEWAY_GRANT_RESULT_TEMPORARILY_UNAVAILABLE
	}
	resp.ServerTimeUnixMs = time.Now().UnixMilli()
	payload, err := proto.Marshal(resp)
	if err != nil {
		return nil, err
	}
	return &protocol.Packet{
		Ver:       protocol.V3,
		Proto:     protocol.ProtocolService,
		AppProto:  protocol.AppProtoRefreshGatewayGrantResponse,
		SourceTTL: protocol.MAX_TTL,
		TTL:       protocol.MAX_TTL,
		SrcIP:     request.DstIP,
		DstIP:     request.SrcIP,
		Payload:   payload,
	}, nil
}

func registrationRemoteHost(remoteAddr net.Addr) string {
	if remoteAddr == nil {
		return ""
	}
	if h, _, err := net.SplitHostPort(remoteAddr.String()); err == nil {
		return h
	}
	return remoteAddr.String()
}

func registrationNoncePrefixHex(nonce []byte) string {
	if len(nonce) == 0 {
		return "none"
	}
	n := 4
	if len(nonce) < n {
		n = len(nonce)
	}
	return fmt.Sprintf("%x", nonce[:n])
}

func verifyRegistrationProof(registration *pb.RegistrationRequest, registrationNonce []byte) error {
	if len(registrationNonce) != registrationNonceLen {
		return fmt.Errorf("missing registration handshake nonce")
	}
	pubKey := registration.GetDevicePubKey()
	sig := registration.GetRegistrationSignature()
	if len(pubKey) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("invalid registration signature")
	}
	payload := BuildRegistrationSignedPayload(
		registrationNonce,
		registration.GetToken(),
		registration.GetDeviceId(),
		pubKey,
		registration.GetOnlineKxPub(),
	)
	if !ed25519.Verify(ed25519.PublicKey(pubKey), payload, sig) {
		return fmt.Errorf("invalid registration signature")
	}
	return nil
}

func hasCapability(capabilities []string, capability string) bool {
	for _, item := range capabilities {
		if item == capability {
			return true
		}
	}
	return false
}

func (c *Controller) resolveGroupNetworkConfig(group string) (net.IP, net.IPMask, error) {
	if len(c.cfg.Domains) > 0 {
		domainName, groupName, ok := matchDomainAndGroup(group, c.cfg.Domains)
		if !ok {
			return nil, nil, fmt.Errorf("group %s not configured in domains (expect <group>.<domain>)", group)
		}
		dc := c.cfg.Domains[domainName]
		gc, ok := dc.Groups[groupName]
		if !ok {
			return nil, nil, fmt.Errorf("group %s not configured under domain %s", groupName, domainName)
		}
		mask, err := parseNetmask(gc.Netmask)
		if err != nil {
			return nil, nil, err
		}
		return gc.Gateway, mask, nil
	}
	if len(c.cfg.Groups) > 0 {
		gc, ok := c.cfg.Groups[group]
		if !ok {
			return nil, nil, fmt.Errorf("group %s not configured", group)
		}
		mask, err := parseNetmask(gc.Netmask)
		if err != nil {
			return nil, nil, err
		}
		return gc.Gateway, mask, nil
	}
	if c.cfg.Domain != "" && group != c.cfg.Domain {
		return nil, nil, fmt.Errorf("RegistrationRequest domain %s mismatch config domain %s", group, c.cfg.Domain)
	}
	mask, err := parseNetmask(c.cfg.Netmask)
	if err != nil {
		return nil, nil, err
	}
	return c.cfg.Gateway, mask, nil
}
