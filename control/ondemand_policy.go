package control

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
	"sdl-control/control/store"
	"sdl-control/protocol/pb"
)

const (
	ManifestNotifyCapability   = "manifest_notify_v1"
	PeerManifestSyncCapability = "peer_manifest_sync_v1"
	OnDemandControlCapability  = "ondemand_control_v1"

	defaultOnDemandIdleDisconnectGraceSecs = uint32(5)
	defaultOnDemandSyncMinSecs             = uint32(21600) // 6h
	defaultOnDemandSyncMaxSecs             = uint32(43200) // 12h
	defaultOnDemandManifestTTLSecs         = int64(604800) // 7d
)

type OnDemandPolicyStatus struct {
	store.NetworkOnDemandPolicy
	EffectiveOnDemandAllowed bool     `json:"effective_ondemand_allowed"`
	MissingCapabilityDevices []string `json:"missing_capability_devices,omitempty"`
	IdleDisconnectGraceSecs  uint32   `json:"idle_disconnect_grace_secs"`
}

func defaultNetworkOnDemandPolicy(networkKey string) store.NetworkOnDemandPolicy {
	return store.NetworkOnDemandPolicy{
		NetworkKey:             strings.TrimSpace(networkKey),
		OnDemandControlEnabled: false,
		SyncPolicyEpoch:        1,
		ManifestTTLSeconds:     defaultOnDemandManifestTTLSecs,
		ControlSyncMinSecs:     defaultOnDemandSyncMinSecs,
		ControlSyncMaxSecs:     defaultOnDemandSyncMaxSecs,
	}
}

func (c *Controller) WarmupNetworkOnDemandPolicies(ctx context.Context) {
	if c == nil || c.pgStore == nil {
		return
	}
	issuer := c.effectiveAuthorityIssuer()
	if issuer == "" {
		return
	}
	policies, err := c.pgStore.ListNetworkOnDemandPolicies(ctx, issuer)
	if err != nil {
		log.Warnf("warmup network ondemand policies failed: %v", err)
		return
	}
	c.ondemandPolicyMu.Lock()
	defer c.ondemandPolicyMu.Unlock()
	if c.ondemandPolicies == nil {
		c.ondemandPolicies = make(map[string]store.NetworkOnDemandPolicy, len(policies))
	}
	for _, p := range policies {
		normalizeOnDemandPolicyDefaults(&p)
		c.ondemandPolicies[strings.TrimSpace(p.NetworkKey)] = p
	}
}

func normalizeOnDemandPolicyDefaults(p *store.NetworkOnDemandPolicy) {
	if p == nil {
		return
	}
	if p.SyncPolicyEpoch == 0 {
		p.SyncPolicyEpoch = 1
	}
	if p.ManifestTTLSeconds <= 0 {
		p.ManifestTTLSeconds = defaultOnDemandManifestTTLSecs
	}
	if p.ControlSyncMinSecs == 0 {
		p.ControlSyncMinSecs = defaultOnDemandSyncMinSecs
	}
	if p.ControlSyncMaxSecs < p.ControlSyncMinSecs {
		p.ControlSyncMaxSecs = p.ControlSyncMinSecs
	}
}

func (c *Controller) GetNetworkOnDemandPolicy(networkKey string) store.NetworkOnDemandPolicy {
	networkKey = strings.TrimSpace(networkKey)
	if c == nil || networkKey == "" {
		return defaultNetworkOnDemandPolicy(networkKey)
	}
	c.ondemandPolicyMu.RLock()
	cached, ok := c.ondemandPolicies[networkKey]
	c.ondemandPolicyMu.RUnlock()
	if ok {
		normalizeOnDemandPolicyDefaults(&cached)
		return cached
	}
	if c.pgStore != nil {
		issuer := c.effectiveAuthorityIssuer()
		if issuer != "" {
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			p, err := c.pgStore.GetNetworkOnDemandPolicy(ctx, issuer, networkKey)
			cancel()
			if err == nil {
				normalizeOnDemandPolicyDefaults(&p)
				c.ondemandPolicyMu.Lock()
				if c.ondemandPolicies == nil {
					c.ondemandPolicies = make(map[string]store.NetworkOnDemandPolicy)
				}
				c.ondemandPolicies[networkKey] = p
				c.ondemandPolicyMu.Unlock()
				return p
			}
			if !errors.Is(err, sql.ErrNoRows) {
				log.Warnf("read network ondemand policy failed network=%s err=%v", networkKey, err)
			}
		}
	}
	return defaultNetworkOnDemandPolicy(networkKey)
}

func (c *Controller) GetNetworkOnDemandPolicyStatus(networkKey string) OnDemandPolicyStatus {
	effective, policy, missing := c.EvaluateEffectiveOnDemand(networkKey)
	return OnDemandPolicyStatus{
		NetworkOnDemandPolicy:    policy,
		EffectiveOnDemandAllowed: effective,
		MissingCapabilityDevices: missing,
		IdleDisconnectGraceSecs:  defaultOnDemandIdleDisconnectGraceSecs,
	}
}

func (c *Controller) SetNetworkOnDemandControl(
	ctx context.Context,
	networkKey string,
	enabled bool,
	minSecs, maxSecs uint32,
	manifestTTLSecs int64,
) (OnDemandPolicyStatus, error) {
	networkKey = strings.TrimSpace(networkKey)
	if networkKey == "" {
		return OnDemandPolicyStatus{}, errors.New("network_key is required")
	}
	if maxSecs > 0 && minSecs > 0 && maxSecs < minSecs {
		return OnDemandPolicyStatus{}, errors.New("sync_max_interval_secs must be >= sync_min_interval_secs")
	}

	if enabled {
		if c.pgStore != nil {
			issuer := c.effectiveAuthorityIssuer()
			if issuer == "" {
				return OnDemandPolicyStatus{}, errors.New("manifest issuer is not configured")
			}
			st, err := c.pgStore.GetNetworkAuthorityState(ctx, issuer, networkKey)
			if err != nil {
				return OnDemandPolicyStatus{}, fmt.Errorf("read network authority state failed: %w", err)
			}
			if !st.AuthorityEnabled {
				return OnDemandPolicyStatus{}, errors.New("ondemand control requires manifest authority enabled first")
			}
			if !st.AutonomousPunchEnabled {
				return OnDemandPolicyStatus{}, errors.New("ondemand control requires autonomous punch enabled first")
			}
		} else {
			punchPolicy := c.GetNetworkPunchPolicy(networkKey)
			if !punchPolicy.AutonomousPunchEnabled {
				return OnDemandPolicyStatus{}, errors.New("ondemand control requires autonomous punch enabled first")
			}
		}
	}

	var updated store.NetworkOnDemandPolicy
	if c.pgStore != nil {
		issuer := c.effectiveAuthorityIssuer()
		if issuer == "" {
			return OnDemandPolicyStatus{}, errors.New("manifest issuer is not configured")
		}
		p, err := c.pgStore.SetNetworkOnDemandPolicy(ctx, issuer, networkKey, enabled, minSecs, maxSecs, manifestTTLSecs)
		if err != nil {
			return OnDemandPolicyStatus{}, fmt.Errorf("persist ondemand control policy failed: %w", err)
		}
		normalizeOnDemandPolicyDefaults(&p)
		updated = p
		c.ondemandPolicyMu.Lock()
		if c.ondemandPolicies == nil {
			c.ondemandPolicies = make(map[string]store.NetworkOnDemandPolicy)
		}
		c.ondemandPolicies[networkKey] = p
		c.ondemandPolicyMu.Unlock()
	} else {
		c.ondemandPolicyMu.Lock()
		if c.ondemandPolicies == nil {
			c.ondemandPolicies = make(map[string]store.NetworkOnDemandPolicy)
		}
		cur, ok := c.ondemandPolicies[networkKey]
		if !ok {
			cur = defaultNetworkOnDemandPolicy(networkKey)
		}
		cur.OnDemandControlEnabled = enabled
		cur.SyncPolicyEpoch++
		if minSecs > 0 {
			cur.ControlSyncMinSecs = minSecs
		}
		if maxSecs > 0 {
			cur.ControlSyncMaxSecs = maxSecs
		}
		if manifestTTLSecs > 0 {
			cur.ManifestTTLSeconds = manifestTTLSecs
		}
		normalizeOnDemandPolicyDefaults(&cur)
		c.ondemandPolicies[networkKey] = cur
		updated = cur
		c.ondemandPolicyMu.Unlock()
	}

	effective, _, missing := c.EvaluateEffectiveOnDemand(networkKey)
	c.ondemandPolicyMu.Lock()
	if c.ondemandEffectivePrev == nil {
		c.ondemandEffectivePrev = make(map[string]bool)
	}
	c.ondemandEffectivePrev[networkKey] = effective
	c.ondemandPolicyMu.Unlock()

	// Immediately notify connected Gateways so Dormant clients wake up even
	// when Manifest (revision, issuance_seq) has not changed.
	c.PushPolicyWakeupHintToConnectedGateways(networkKey, updated)

	return OnDemandPolicyStatus{
		NetworkOnDemandPolicy:    updated,
		EffectiveOnDemandAllowed: effective,
		MissingCapabilityDevices: missing,
		IdleDisconnectGraceSecs:  defaultOnDemandIdleDisconnectGraceSecs,
	}, nil
}

func (c *Controller) RecordClientRegistrationCapabilities(
	networkKey, deviceID string,
	capabilities []string,
	checkinAt time.Time,
) {
	networkKey = strings.TrimSpace(networkKey)
	deviceID = strings.TrimSpace(deviceID)
	if networkKey == "" || deviceID == "" {
		return
	}
	caps := normalizeCapabilities(capabilities)
	capsCSV := strings.Join(caps, ",")

	c.ondemandPolicyMu.Lock()
	if c.memberCapsByNet == nil {
		c.memberCapsByNet = make(map[string]map[string][]string)
	}
	if c.memberCapsByNet[networkKey] == nil {
		c.memberCapsByNet[networkKey] = make(map[string][]string)
	}
	c.memberCapsByNet[networkKey][deviceID] = caps
	if c.memberCheckinByNet == nil {
		c.memberCheckinByNet = make(map[string]map[string]int64)
	}
	if c.memberCheckinByNet[networkKey] == nil {
		c.memberCheckinByNet[networkKey] = make(map[string]int64)
	}
	c.memberCheckinByNet[networkKey][deviceID] = checkinAt.Unix()
	c.ondemandPolicyMu.Unlock()

	if c.pgStore != nil && c.manifestShadow != nil {
		issuer := c.effectiveAuthorityIssuer()
		if issuer != "" {
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			if instID, err := c.pgStore.ActiveNetworkInstanceID(ctx, issuer, networkKey); err == nil {
				if err := c.pgStore.RecordMemberRegistrationMetadata(ctx, issuer, instID, deviceID, capsCSV, checkinAt); err != nil {
					log.Debugf("record member registration metadata failed network=%s device=%s err=%v", networkKey, deviceID, err)
				}
			}
			cancel()
		}
	}
}

func parseCapabilitiesCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		s := strings.TrimSpace(p)
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func hasAllOnDemandCapabilities(caps []string) bool {
	return hasCapability(caps, PeerPunchCoordCapability) && hasCapability(caps, OnDemandControlCapability)
}

// EvaluateEffectiveOnDemand checks whether a network satisfies ALL prerequisites
// for OnDemand low-frequency mode:
// 1. ondemand_control_enabled == true
// 2. manifest authority enabled (when DB-backed) AND autonomous_punch_enabled == true
// 3. every active authorized member possesses both peer_punch_coord_v1 and ondemand_control_v1.
func (c *Controller) EvaluateEffectiveOnDemand(networkKey string) (bool, store.NetworkOnDemandPolicy, []string) {
	networkKey = strings.TrimSpace(networkKey)
	policy := c.GetNetworkOnDemandPolicy(networkKey)
	if !policy.OnDemandControlEnabled {
		return false, policy, nil
	}
	punchPolicy := c.GetNetworkPunchPolicy(networkKey)
	if !punchPolicy.AutonomousPunchEnabled {
		return false, policy, nil
	}

	missingSet := make(map[string]struct{})
	memberCount := 0

	if c.pgStore != nil {
		issuer := c.effectiveAuthorityIssuer()
		if issuer == "" {
			return false, policy, nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		st, err := c.pgStore.GetNetworkAuthorityState(ctx, issuer, networkKey)
		if err != nil || !st.AuthorityEnabled || !st.AutonomousPunchEnabled {
			cancel()
			return false, policy, nil
		}
		policy.AuthorityEnabled = st.AuthorityEnabled
		policy.AutonomousPunchEnabled = st.AutonomousPunchEnabled
		policy.NetworkInstanceID = st.NetworkInstanceID
		members, mErr := c.pgStore.ListMemberCheckinsForInstance(ctx, issuer, st.NetworkInstanceID, time.Now())
		cancel()
		if mErr != nil {
			// Fail closed: do not allow Dormant if member capabilities cannot be verified.
			return false, policy, nil
		}
		for _, m := range members {
			memberCount++
			caps := parseCapabilitiesCSV(m.LastCapabilities)
			if !hasAllOnDemandCapabilities(caps) {
				missingSet[m.DeviceID] = struct{}{}
			}
		}
	}

	// Also inspect live registered clients and in-memory capability records so
	// newly registered or downgraded clients are reflected immediately even
	// before DB capture finishes (or in memory-only unit tests). Skip offline
	// DB-restored VIP placeholders that have never registered in this Control
	// process: Postgres is already the authoritative capability source above.
	c.nc.forEachVirtualNetworkRead(networkKey, func(_ string, network *NetworkInfo) bool {
		for _, client := range network.Clients {
			if client.DeviceId == "" {
				continue
			}
			if !client.ControlOnline && client.LastJoin == 0 && len(client.Capabilities) == 0 && c.pgStore != nil {
				continue
			}
			memberCount++
			if !hasAllOnDemandCapabilities(client.Capabilities) {
				missingSet[client.DeviceId] = struct{}{}
			}
		}
		return false
	})

	if c.pgStore == nil {
		c.ondemandPolicyMu.RLock()
		for devID, caps := range c.memberCapsByNet[networkKey] {
			memberCount++
			if !hasAllOnDemandCapabilities(caps) {
				missingSet[devID] = struct{}{}
			}
		}
		c.ondemandPolicyMu.RUnlock()
	}

	if memberCount == 0 {
		// No active members yet; safe to keep policy ready.
		return true, policy, nil
	}
	if len(missingSet) > 0 {
		missing := make([]string, 0, len(missingSet))
		for dev := range missingSet {
			missing = append(missing, dev)
		}
		sort.Strings(missing)
		return false, policy, missing
	}
	return true, policy, nil
}

// ReconcileOnDemandEligibilityOnRegistration checks if a newly registered or
// reconnecting client caused a previously effective OnDemand network to
// auto-downgrade due to missing capabilities. When that happens, it bumps
// sync_policy_epoch and immediately pushes a policy-wakeup GatewayManifestHint
// to wake Dormant peers back to persistent mode.
func (c *Controller) ReconcileOnDemandEligibilityOnRegistration(networkKey string) (effective bool, policy store.NetworkOnDemandPolicy, downgraded bool) {
	networkKey = strings.TrimSpace(networkKey)
	effective, policy, _ = c.EvaluateEffectiveOnDemand(networkKey)

	c.ondemandPolicyMu.Lock()
	if c.ondemandEffectivePrev == nil {
		c.ondemandEffectivePrev = make(map[string]bool)
	}
	prevEffective := c.ondemandEffectivePrev[networkKey]
	c.ondemandEffectivePrev[networkKey] = effective
	c.ondemandPolicyMu.Unlock()

	if prevEffective && !effective && policy.OnDemandControlEnabled {
		downgraded = true
		updated := c.bumpSyncPolicyEpochAndCache(networkKey)
		if updated.SyncPolicyEpoch > 0 {
			policy = updated
		}
		c.PushPolicyWakeupHintToConnectedGateways(networkKey, policy)
		log.Infof("ondemand control auto-downgraded due to mixed/legacy member network=%s sync_policy_epoch=%d", networkKey, policy.SyncPolicyEpoch)
	}
	return effective, policy, downgraded
}

func (c *Controller) bumpSyncPolicyEpochAndCache(networkKey string) store.NetworkOnDemandPolicy {
	networkKey = strings.TrimSpace(networkKey)
	if c.pgStore != nil {
		issuer := c.effectiveAuthorityIssuer()
		if issuer != "" {
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			p, err := c.pgStore.BumpNetworkSyncPolicyEpoch(ctx, issuer, networkKey)
			cancel()
			if err == nil {
				normalizeOnDemandPolicyDefaults(&p)
				c.ondemandPolicyMu.Lock()
				if c.ondemandPolicies == nil {
					c.ondemandPolicies = make(map[string]store.NetworkOnDemandPolicy)
				}
				c.ondemandPolicies[networkKey] = p
				c.ondemandPolicyMu.Unlock()
				return p
			}
			log.Warnf("bump sync_policy_epoch failed network=%s err=%v", networkKey, err)
		}
	}
	c.ondemandPolicyMu.Lock()
	defer c.ondemandPolicyMu.Unlock()
	if c.ondemandPolicies == nil {
		c.ondemandPolicies = make(map[string]store.NetworkOnDemandPolicy)
	}
	cur, ok := c.ondemandPolicies[networkKey]
	if !ok {
		cur = defaultNetworkOnDemandPolicy(networkKey)
	}
	cur.SyncPolicyEpoch++
	normalizeOnDemandPolicyDefaults(&cur)
	c.ondemandPolicies[networkKey] = cur
	return cur
}

func (c *Controller) ShouldBroadcastDeviceListOnPeerChange(networkKey string) bool {
	effective, _, _ := c.EvaluateEffectiveOnDemand(networkKey)
	return !effective
}

func (c *Controller) BuildMinimalManifestHint(networkKey string, policyOverride *store.NetworkOnDemandPolicy) *pb.GatewayManifestHint {
	networkKey = strings.TrimSpace(networkKey)
	if networkKey == "" {
		return nil
	}
	var policy store.NetworkOnDemandPolicy
	if policyOverride != nil {
		policy = *policyOverride
		normalizeOnDemandPolicyDefaults(&policy)
	} else {
		policy = c.GetNetworkOnDemandPolicy(networkKey)
	}

	var issuer string
	var instIDBytes []byte
	var rev, seq uint64

	if c.manifestShadow != nil {
		if cached := c.manifestShadow.CachedHint(networkKey); cached != nil {
			issuer = cached.GetIssuer()
			instIDBytes = append([]byte(nil), cached.GetNetworkInstanceId()...)
			rev = cached.GetRevision()
			seq = cached.GetIssuanceSeq()
		}
	}
	if len(instIDBytes) != 16 {
		if policy.Issuer != "" {
			issuer = policy.Issuer
		} else {
			issuer = c.effectiveAuthorityIssuer()
		}
		if policy.NetworkInstanceID != "" {
			if decoded, err := decodeInstanceUUIDBytes(policy.NetworkInstanceID); err == nil {
				instIDBytes = decoded
			}
		} else if c.pgStore != nil && issuer != "" {
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			if instID, err := c.pgStore.ActiveNetworkInstanceID(ctx, issuer, networkKey); err == nil {
				if decoded, dErr := decodeInstanceUUIDBytes(instID); dErr == nil {
					instIDBytes = decoded
				}
			}
			cancel()
		}
	}
	if issuer == "" || len(instIDBytes) != 16 {
		return nil
	}
	return &pb.GatewayManifestHint{
		Issuer:            issuer,
		NetworkInstanceId: instIDBytes,
		Revision:          rev,
		IssuanceSeq:       seq,
		PolicyEpoch:       policy.SyncPolicyEpoch,
	}
}

func (c *Controller) PushPolicyWakeupHintToConnectedGateways(networkKey string, policy store.NetworkOnDemandPolicy) {
	hint := c.BuildMinimalManifestHint(networkKey, &policy)
	if hint == nil {
		return
	}
	c.PushMinimalManifestHintToConnectedGateways(hint)
}

func (c *Controller) resolveEffectiveManifestTTL(ctx context.Context, networkKey string, fallback time.Duration) time.Duration {
	if c == nil {
		return fallback
	}
	// If the administrator configured a per-network manifest_ttl_seconds in DB
	// (distinct from default) or no env override was set, honor DB TTL.
	policy := c.GetNetworkOnDemandPolicy(networkKey)
	if policy.ManifestTTLSeconds > 0 {
		if !c.manifestShadow.ttlEnvExplicit || policy.ManifestTTLSeconds != defaultOnDemandManifestTTLSecs {
			return time.Duration(policy.ManifestTTLSeconds) * time.Second
		}
	}
	return fallback
}
