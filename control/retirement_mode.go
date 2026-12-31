package control

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"sdl-control/control/store"
	"sdl-control/protocol/pb"
)

const (
	legacyRejectLogSampleInterval = 60 * time.Second
	legacyRejectRateWindow        = 60 * time.Second
	legacyRejectMaxPerWindow      = 20
	legacyRejectMaxTrackedKeys    = 4096
	retiredInstancesMaxTracked    = 4096
	legacyAuditUnknownGatewayKey  = "__gateway__:unknown"
)

type NonCompliantMemberInfo struct {
	DeviceID            string     `json:"device_id"`
	Online              bool       `json:"online"`
	LastCheckinAt       *time.Time `json:"last_checkin_at,omitempty"`
	MissingCapabilities []string   `json:"missing_capabilities"`
}

type NetworkRetirementModeStatus struct {
	store.NetworkRetirementState
	SyncPolicyEpoch uint64                   `json:"sync_policy_epoch,omitempty"`
	BlockingDevices []NonCompliantMemberInfo `json:"blocking_devices,omitempty"`
	EvictedDevices  []string                 `json:"evicted_devices,omitempty"`
}

type EvictedOnlineSession struct {
	NetworkKey string
	VirtualIP  uint32
	DeviceID   string
}

type legacyRejectBucket struct {
	windowStart time.Time
	windowCount int
	lastLogAt   time.Time
	suppressed  int64
	lastSeenAt  time.Time
}

type legacyRejectLimiter struct {
	mu      sync.Mutex
	entries map[string]*legacyRejectBucket
}

func newLegacyRejectLimiter() *legacyRejectLimiter {
	return &legacyRejectLimiter{
		entries: make(map[string]*legacyRejectBucket),
	}
}

// record evaluates per-key rate limiting and 60s sampled logging for repeated
// legacy client / gateway rejections.
func (l *legacyRejectLimiter) record(key string, now time.Time) (rateLimited bool, shouldLog bool, suppressed int64) {
	if l == nil {
		return false, true, 0
	}
	now = now.UTC()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.entries == nil {
		l.entries = make(map[string]*legacyRejectBucket)
	}
	if len(l.entries) >= legacyRejectMaxTrackedKeys {
		// Evict stale entries before accepting new keys.
		for k, v := range l.entries {
			if now.Sub(v.lastSeenAt) > 2*legacyRejectRateWindow {
				delete(l.entries, k)
			}
		}
		if len(l.entries) >= legacyRejectMaxTrackedKeys {
			for k := range l.entries {
				delete(l.entries, k)
				break
			}
		}
	}
	b, ok := l.entries[key]
	if !ok {
		b = &legacyRejectBucket{
			windowStart: now,
			windowCount: 1,
			lastLogAt:   now,
			lastSeenAt:  now,
		}
		l.entries[key] = b
		return false, true, 0
	}
	b.lastSeenAt = now
	if now.Sub(b.windowStart) >= legacyRejectRateWindow {
		b.windowStart = now
		b.windowCount = 1
	} else {
		b.windowCount++
	}
	rateLimited = b.windowCount > legacyRejectMaxPerWindow
	if now.Sub(b.lastLogAt) >= legacyRejectLogSampleInterval {
		suppressed = b.suppressed
		b.suppressed = 0
		b.lastLogAt = now
		return rateLimited, true, suppressed
	}
	b.suppressed++
	return rateLimited, false, 0
}

// isRateLimited reports whether key has already reached the per-window
// rejection threshold within the active window, allowing callers to short-circuit
// repeated rejected requests BEFORE crypto verification or DB queries.
func (l *legacyRejectLimiter) isRateLimited(key string, now time.Time) bool {
	if l == nil {
		return false
	}
	now = now.UTC()
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.entries[key]
	if !ok {
		return false
	}
	if now.Sub(b.windowStart) >= legacyRejectRateWindow {
		return false
	}
	return b.windowCount >= legacyRejectMaxPerWindow
}

func (l *legacyRejectLimiter) clear(key string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	delete(l.entries, key)
	l.mu.Unlock()
}

func (c *Controller) retirementGateLock(networkKey string) *sync.RWMutex {
	networkKey = strings.TrimSpace(networkKey)
	c.retirementGateMapMu.Lock()
	defer c.retirementGateMapMu.Unlock()
	if c.retirementGateLocks == nil {
		c.retirementGateLocks = make(map[string]*sync.RWMutex)
	}
	mu, ok := c.retirementGateLocks[networkKey]
	if !ok {
		mu = &sync.RWMutex{}
		c.retirementGateLocks[networkKey] = mu
	}
	return mu
}

func normalizeRetirementMode(mode string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case store.RetirementModeCompatible:
		return store.RetirementModeCompatible, true
	case store.RetirementModeRequireModern:
		return store.RetirementModeRequireModern, true
	case store.RetirementModeModernOnly:
		return store.RetirementModeModernOnly, true
	default:
		return "", false
	}
}

func (c *Controller) NewNetworksModernOnlyEnabled() bool {
	return envBool("SDL_NEW_NETWORKS_MODERN_ONLY") || envBool("SDL_REQUIRE_ALL_NETWORKS_AUTHORITY")
}

func (c *Controller) RetireLegacyGatewayReportEnabled() bool {
	return envBool("SDL_RETIRE_LEGACY_GATEWAY_REPORT")
}

func (c *Controller) RequireAllNetworksAuthorityEnabled() bool {
	return envBool("SDL_REQUIRE_ALL_NETWORKS_AUTHORITY")
}

func (c *Controller) newNetworkInitPolicy() store.NetworkInstanceInitPolicy {
	return store.NetworkInstanceInitPolicy{
		ModernOnly: c.NewNetworksModernOnlyEnabled(),
	}
}

// RequireModernGatewayCapabilitiesEnabled returns true when the global
// Gateway strict gate (SDL_RETIRE_LEGACY_GATEWAY_REPORT) is active. Gateways
// are shared cluster-wide, so a single pilot network entering RequireModern or
// ModernOnly must not prematurely reject shared Gateways before global rollout.
func (c *Controller) RequireModernGatewayCapabilitiesEnabled() bool {
	if c == nil {
		return false
	}
	return c.RetireLegacyGatewayReportEnabled()
}

func missingGatewayCapabilitiesForChannel(caps []string, ch *pb.GatewayChannel) []string {
	req := append([]string{}, requiredModernGatewayCapabilities...)
	if ch != nil && ch.GetKind() == pb.GatewayChannelKind_GATEWAY_CHANNEL_UDP {
		req = append(req, capabilityGatewayUDPV2, GatewayObservedAddrCapability)
	}
	return missingCapabilities(caps, req)
}

func (c *Controller) WarmupNetworkRetirementModes(ctx context.Context) {
	if c == nil || c.pgStore == nil {
		return
	}
	issuer := c.effectiveAuthorityIssuer()
	if issuer == "" {
		return
	}
	states, err := c.pgStore.ListNetworkRetirementStates(ctx, issuer)
	if err != nil {
		log.Warnf("warmup network retirement modes failed: %v", err)
		return
	}
	for _, st := range states {
		if _, ok := normalizeRetirementMode(st.RetirementMode); !ok {
			log.Warnf("warmup found invalid retirement_mode %q for network=%s; failing closed to modern_only", st.RetirementMode, st.NetworkKey)
			st.RetirementMode = store.RetirementModeModernOnly
		}
		c.cacheNetworkRetirementState(st)
	}
}

// ResolveNetworkRetirementMode strictly queries the authoritative retirement_mode
// for networkKey and fails closed on any database or schema error. It returns
// RetirementModeCompatible ONLY when no Postgres store is enabled, the network
// row is explicitly absent (sql.ErrNoRows), or the persisted mode is literally
// "compatible".
func (c *Controller) ResolveNetworkRetirementMode(ctx context.Context, networkKey string) (string, error) {
	networkKey = strings.TrimSpace(networkKey)
	if c == nil || networkKey == "" {
		return "", errors.New("network_key is required")
	}
	if c.pgStore == nil {
		c.retirementModeMu.RLock()
		cached, ok := c.retirementModes[networkKey]
		c.retirementModeMu.RUnlock()
		if ok {
			mode, valid := normalizeRetirementMode(cached.RetirementMode)
			if !valid {
				return "", fmt.Errorf("invalid cached retirement_mode %q for network %s", cached.RetirementMode, networkKey)
			}
			return mode, nil
		}
		return store.RetirementModeCompatible, nil
	}
	issuer := c.effectiveAuthorityIssuer()
	if issuer == "" {
		if (c.manifestShadow != nil && c.manifestShadow.IsEnabled()) ||
			c.RequireAllNetworksAuthorityEnabled() ||
			c.NewNetworksModernOnlyEnabled() {
			return "", errors.New("manifest issuer is not configured")
		}
		return store.RetirementModeCompatible, nil
	}
	st, err := c.pgStore.GetNetworkRetirementState(ctx, issuer, networkKey)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return store.RetirementModeCompatible, nil
		}
		return "", fmt.Errorf("query network retirement_mode for %s: %w", networkKey, err)
	}
	mode, valid := normalizeRetirementMode(st.RetirementMode)
	if !valid {
		return "", fmt.Errorf("invalid persisted retirement_mode %q for network %s", st.RetirementMode, networkKey)
	}
	c.cacheNetworkRetirementState(st)
	return mode, nil
}

// GetNetworkRetirementMode returns the cached/persisted retirement_mode for
// non-erroring read paths (e.g. device-list shaping or PunchStart suppression).
// It NEVER silently downgrades an unknown or DB-errored state to Compatible:
// if a Postgres lookup fails on a cache miss, it fails closed to ModernOnly
// without poisoning the cache.
func (c *Controller) GetNetworkRetirementMode(networkKey string) string {
	networkKey = strings.TrimSpace(networkKey)
	if c == nil || networkKey == "" {
		return store.RetirementModeCompatible
	}
	c.retirementModeMu.RLock()
	cached, ok := c.retirementModes[networkKey]
	c.retirementModeMu.RUnlock()
	if ok {
		if mode, valid := normalizeRetirementMode(cached.RetirementMode); valid {
			return mode
		}
		return store.RetirementModeModernOnly
	}
	if c.pgStore != nil {
		issuer := c.effectiveAuthorityIssuer()
		if issuer == "" {
			if (c.manifestShadow != nil && c.manifestShadow.IsEnabled()) ||
				c.RequireAllNetworksAuthorityEnabled() ||
				c.NewNetworksModernOnlyEnabled() {
				return store.RetirementModeModernOnly
			}
			return store.RetirementModeCompatible
		}
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		st, err := c.pgStore.GetNetworkRetirementState(ctx, issuer, networkKey)
		cancel()
		if err == nil {
			mode, valid := normalizeRetirementMode(st.RetirementMode)
			if !valid {
				log.Warnf("invalid persisted retirement_mode %q for network=%s; failing closed to modern_only", st.RetirementMode, networkKey)
				return store.RetirementModeModernOnly
			}
			c.cacheNetworkRetirementState(st)
			return mode
		}
		if errors.Is(err, sql.ErrNoRows) {
			return store.RetirementModeCompatible
		}
		log.Warnf("read network retirement_mode failed network=%s err=%v; failing closed to modern_only", networkKey, err)
		return store.RetirementModeModernOnly
	}
	return store.RetirementModeCompatible
}

// cacheNetworkRetirementState updates the in-memory cache while preventing
// stale out-of-order DB reads from overwriting newer state:
//   - Never caches an instance ID already known to be retired.
//   - Within the same network_instance_id, NEVER lets a lower SyncPolicyEpoch
//     overwrite a higher cached SyncPolicyEpoch.
//   - Across different network_instance_ids, does NOT compare SyncPolicyEpoch
//     (a freshly provisioned replacement instance starts at epoch 1); instead
//     rejects reads older than the cached instance's transition timestamp.
func (c *Controller) cacheNetworkRetirementState(st store.NetworkRetirementState) {
	if c == nil || strings.TrimSpace(st.NetworkKey) == "" {
		return
	}
	key := strings.TrimSpace(st.NetworkKey)
	instID := strings.TrimSpace(st.NetworkInstanceID)
	c.retirementModeMu.Lock()
	defer c.retirementModeMu.Unlock()
	if c.retirementModes == nil {
		c.retirementModes = make(map[string]store.NetworkRetirementState)
	}
	if instID != "" {
		if _, retired := c.retiredRetirementInstances[instID]; retired {
			return
		}
	}
	if existing, ok := c.retirementModes[key]; ok {
		existingInstID := strings.TrimSpace(existing.NetworkInstanceID)
		if existingInstID == instID {
			if st.SyncPolicyEpoch < existing.SyncPolicyEpoch {
				return
			}
		} else if existingInstID != "" && instID != "" {
			// Different network_instance_id: never compare SyncPolicyEpoch across
			// instances. Reject obviously stale reads from an older instance.
			if !existing.RetirementModeChanged.IsZero() && !st.RetirementModeChanged.IsZero() &&
				st.RetirementModeChanged.Before(existing.RetirementModeChanged) {
				return
			}
		}
	}
	c.retirementModes[key] = st
}

func (c *Controller) isRetiredNetworkInstance(instID string) bool {
	instID = strings.TrimSpace(instID)
	if c == nil || instID == "" {
		return false
	}
	c.retirementModeMu.RLock()
	_, retired := c.retiredRetirementInstances[instID]
	c.retirementModeMu.RUnlock()
	return retired
}

func (c *Controller) markRetiredNetworkInstance(instID string) {
	instID = strings.TrimSpace(instID)
	if c == nil || instID == "" {
		return
	}
	c.retirementModeMu.Lock()
	c.markRetiredNetworkInstanceLocked(instID)
	c.retirementModeMu.Unlock()
}

func (c *Controller) markRetiredNetworkInstanceLocked(instID string) {
	instID = strings.TrimSpace(instID)
	if instID == "" {
		return
	}
	if c.retiredRetirementInstances == nil {
		c.retiredRetirementInstances = make(map[string]struct{})
	}
	if len(c.retiredRetirementInstances) >= retiredInstancesMaxTracked {
		for k := range c.retiredRetirementInstances {
			delete(c.retiredRetirementInstances, k)
			break
		}
	}
	c.retiredRetirementInstances[instID] = struct{}{}
}

// invalidateNetworkRetirementState removes the cached retirement, punch, and
// on-demand policies for networkKey and records retiredInstanceID so late
// in-flight reads from the retired instance cannot re-populate or overwrite
// any of the three policy caches after a replacement instance is created.
func (c *Controller) invalidateNetworkRetirementState(networkKey, retiredInstanceID string) {
	if c == nil {
		return
	}
	key := strings.TrimSpace(networkKey)
	retiredID := strings.TrimSpace(retiredInstanceID)
	c.retirementModeMu.Lock()
	if retiredID != "" {
		c.markRetiredNetworkInstanceLocked(retiredID)
	}
	if key != "" {
		if cur, ok := c.retirementModes[key]; ok {
			if retiredID == "" || strings.TrimSpace(cur.NetworkInstanceID) == retiredID {
				delete(c.retirementModes, key)
			}
		}
	}
	c.retirementModeMu.Unlock()

	if key != "" {
		c.punchPolicyMu.Lock()
		if cur, ok := c.punchPolicies[key]; ok {
			if retiredID == "" || strings.TrimSpace(cur.NetworkInstanceID) == retiredID {
				delete(c.punchPolicies, key)
			}
		}
		c.punchPolicyMu.Unlock()

		c.ondemandPolicyMu.Lock()
		if cur, ok := c.ondemandPolicies[key]; ok {
			if retiredID == "" || strings.TrimSpace(cur.NetworkInstanceID) == retiredID {
				delete(c.ondemandPolicies, key)
			}
		}
		c.ondemandPolicyMu.Unlock()
	}
}

// replaceNetworkRetirementState installs retirement state after a provision
// call (which may either create a replacement instance or idempotently reuse
// the existing active instance):
//   - Retired instance: never reinstall.
//   - Same instance: enforce monotonic SyncPolicyEpoch so a concurrent
//     idempotent Provision cannot overwrite a newer mode transition.
//   - New instance: allow replacement (without cross-instance epoch compare)
//     and mark the superseded instance ID as retired.
func (c *Controller) replaceNetworkRetirementState(st store.NetworkRetirementState) {
	if c == nil || strings.TrimSpace(st.NetworkKey) == "" {
		return
	}
	key := strings.TrimSpace(st.NetworkKey)
	newInstID := strings.TrimSpace(st.NetworkInstanceID)
	c.retirementModeMu.Lock()
	defer c.retirementModeMu.Unlock()
	if c.retirementModes == nil {
		c.retirementModes = make(map[string]store.NetworkRetirementState)
	}
	if newInstID != "" {
		if _, retired := c.retiredRetirementInstances[newInstID]; retired {
			return
		}
	}
	if existing, ok := c.retirementModes[key]; ok {
		oldInstID := strings.TrimSpace(existing.NetworkInstanceID)
		if oldInstID == newInstID {
			if st.SyncPolicyEpoch < existing.SyncPolicyEpoch {
				return
			}
		} else if oldInstID != "" {
			c.markRetiredNetworkInstanceLocked(oldInstID)
		}
	}
	c.retirementModes[key] = st
}

// cacheNetworkPunchPolicy enforces the same instance-aware monotonic epoch
// constraint as retirementModes:
//   - Retired instance: never install.
//   - Same instance: reject lower PunchPolicyEpoch.
//   - New instance: allow replacement without cross-instance epoch comparison
//     and mark the superseded instance ID as retired.
func (c *Controller) cacheNetworkPunchPolicy(pp store.NetworkPunchPolicy) {
	if c == nil || strings.TrimSpace(pp.NetworkKey) == "" {
		return
	}
	key := strings.TrimSpace(pp.NetworkKey)
	if pp.PunchPolicyEpoch == 0 {
		pp.PunchPolicyEpoch = 1
	}
	newInstID := strings.TrimSpace(pp.NetworkInstanceID)
	if c.isRetiredNetworkInstance(newInstID) {
		return
	}
	var supersededInstID string
	c.punchPolicyMu.Lock()
	if c.punchPolicies == nil {
		c.punchPolicies = make(map[string]store.NetworkPunchPolicy)
	}
	if existing, ok := c.punchPolicies[key]; ok {
		oldInstID := strings.TrimSpace(existing.NetworkInstanceID)
		if oldInstID == newInstID {
			if pp.PunchPolicyEpoch < existing.PunchPolicyEpoch {
				c.punchPolicyMu.Unlock()
				return
			}
		} else if oldInstID != "" {
			supersededInstID = oldInstID
		}
	}
	c.punchPolicies[key] = pp
	c.punchPolicyMu.Unlock()
	if supersededInstID != "" {
		c.markRetiredNetworkInstance(supersededInstID)
	}
}

// cacheNetworkOnDemandPolicy enforces the same instance-aware monotonic epoch
// constraint as retirementModes:
//   - Retired instance: never install.
//   - Same instance: reject lower SyncPolicyEpoch.
//   - New instance: allow replacement without cross-instance epoch comparison
//     and mark the superseded instance ID as retired.
func (c *Controller) cacheNetworkOnDemandPolicy(op store.NetworkOnDemandPolicy) {
	if c == nil || strings.TrimSpace(op.NetworkKey) == "" {
		return
	}
	key := strings.TrimSpace(op.NetworkKey)
	normalizeOnDemandPolicyDefaults(&op)
	newInstID := strings.TrimSpace(op.NetworkInstanceID)
	if c.isRetiredNetworkInstance(newInstID) {
		return
	}
	var supersededInstID string
	c.ondemandPolicyMu.Lock()
	if c.ondemandPolicies == nil {
		c.ondemandPolicies = make(map[string]store.NetworkOnDemandPolicy)
	}
	if existing, ok := c.ondemandPolicies[key]; ok {
		oldInstID := strings.TrimSpace(existing.NetworkInstanceID)
		if oldInstID == newInstID {
			if op.SyncPolicyEpoch < existing.SyncPolicyEpoch {
				c.ondemandPolicyMu.Unlock()
				return
			}
		} else if oldInstID != "" {
			supersededInstID = oldInstID
		}
	}
	c.ondemandPolicies[key] = op
	c.ondemandPolicyMu.Unlock()
	if supersededInstID != "" {
		c.markRetiredNetworkInstance(supersededInstID)
	}
}

func (c *Controller) refreshCachedPoliciesAfterProvision(ctx context.Context, networkKey string) {
	if c == nil || c.pgStore == nil {
		return
	}
	issuer := c.effectiveAuthorityIssuer()
	if issuer == "" {
		return
	}
	networkKey = strings.TrimSpace(networkKey)
	if st, err := c.pgStore.GetNetworkRetirementState(ctx, issuer, networkKey); err == nil {
		c.replaceNetworkRetirementState(st)
	}
	if pp, err := c.pgStore.GetNetworkPunchPolicy(ctx, issuer, networkKey); err == nil {
		c.cacheNetworkPunchPolicy(pp)
	}
	if op, err := c.pgStore.GetNetworkOnDemandPolicy(ctx, issuer, networkKey); err == nil {
		c.cacheNetworkOnDemandPolicy(op)
	}
}

func (c *Controller) GetNetworkRetirementModeStatus(ctx context.Context, networkKey string) (NetworkRetirementModeStatus, error) {
	networkKey = strings.TrimSpace(networkKey)
	if networkKey == "" {
		return NetworkRetirementModeStatus{}, errors.New("network_key is required")
	}
	if c.pgStore != nil {
		issuer := c.effectiveAuthorityIssuer()
		if issuer == "" {
			return NetworkRetirementModeStatus{}, errors.New("manifest issuer is not configured")
		}
		st, err := c.pgStore.GetNetworkRetirementState(ctx, issuer, networkKey)
		if err != nil {
			return NetworkRetirementModeStatus{}, fmt.Errorf("read network retirement state: %w", err)
		}
		c.cacheNetworkRetirementState(st)
		odPolicy := c.GetNetworkOnDemandPolicy(networkKey)
		blocking, scanErr := c.scanNonCompliantNetworkMembers(ctx, networkKey)
		if scanErr != nil {
			return NetworkRetirementModeStatus{}, fmt.Errorf("scan non-compliant members: %w", scanErr)
		}
		return NetworkRetirementModeStatus{
			NetworkRetirementState: st,
			SyncPolicyEpoch:        odPolicy.SyncPolicyEpoch,
			BlockingDevices:        blocking,
		}, nil
	}
	c.retirementModeMu.RLock()
	st, ok := c.retirementModes[networkKey]
	c.retirementModeMu.RUnlock()
	if !ok {
		st = store.NetworkRetirementState{
			NetworkKey:     networkKey,
			RetirementMode: store.RetirementModeCompatible,
		}
	}
	odPolicy := c.GetNetworkOnDemandPolicy(networkKey)
	blocking, scanErr := c.scanNonCompliantNetworkMembers(ctx, networkKey)
	if scanErr != nil {
		return NetworkRetirementModeStatus{}, fmt.Errorf("scan non-compliant members: %w", scanErr)
	}
	return NetworkRetirementModeStatus{
		NetworkRetirementState: st,
		SyncPolicyEpoch:        odPolicy.SyncPolicyEpoch,
		BlockingDevices:        blocking,
	}, nil
}

// scanNonCompliantNetworkMembers inspects BOTH live online QUIC sessions AND
// all active persisted members (including Dormant nodes) in networkKey to verify
// every active/authorized member possesses the full Phase 5 modern capability set
// (including noise_only_peer_crypto_v1).
func (c *Controller) scanNonCompliantNetworkMembers(ctx context.Context, networkKey string) ([]NonCompliantMemberInfo, error) {
	now := c.legacyAudit.now()
	liveCaps := make(map[string][]string)
	liveOnline := make(map[string]bool)
	c.nc.forEachVirtualNetworkRead(networkKey, func(_ string, network *NetworkInfo) bool {
		for _, cl := range network.Clients {
			if cl.DeviceId == "" || !cl.ControlOnline {
				continue
			}
			liveOnline[cl.DeviceId] = true
			liveCaps[cl.DeviceId] = append([]string(nil), cl.Capabilities...)
		}
		return false
	})

	byDevice := make(map[string]NonCompliantMemberInfo)
	if c.pgStore != nil {
		issuer := c.effectiveAuthorityIssuer()
		if issuer != "" {
			rows, err := c.pgStore.ListActiveMemberCapabilities(ctx, issuer, networkKey, now)
			if err != nil {
				// Fail closed: never allow modern_only if persisted member capabilities
				// cannot be verified from PostgreSQL.
				return nil, fmt.Errorf("list active member capabilities: %w", err)
			}
			for _, r := range rows {
				if strings.TrimSpace(r.NetworkKey) != networkKey {
					continue
				}
				caps := splitCSV(r.LastCapabilities)
				online := liveOnline[r.DeviceID]
				if online {
					caps = liveCaps[r.DeviceID]
				}
				missing := missingCapabilities(caps, requiredModernClientCapabilities)
				if len(missing) > 0 {
					byDevice[r.DeviceID] = NonCompliantMemberInfo{
						DeviceID:            r.DeviceID,
						Online:              online,
						LastCheckinAt:       r.LastCheckinAt,
						MissingCapabilities: missing,
					}
				}
			}
		}
	}
	for devID, caps := range liveCaps {
		missing := missingCapabilities(caps, requiredModernClientCapabilities)
		if len(missing) > 0 {
			existing, ok := byDevice[devID]
			if !ok {
				byDevice[devID] = NonCompliantMemberInfo{
					DeviceID:            devID,
					Online:              true,
					MissingCapabilities: missing,
				}
			} else {
				existing.Online = true
				existing.MissingCapabilities = missing
				byDevice[devID] = existing
			}
		}
	}
	out := make([]NonCompliantMemberInfo, 0, len(byDevice))
	for _, item := range byDevice {
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].DeviceID < out[j].DeviceID
	})
	return out, nil
}

func (c *Controller) SetNetworkRetirementMode(
	ctx context.Context,
	networkKey string,
	targetModeRaw string,
	evictNonCompliant bool,
) (NetworkRetirementModeStatus, []EvictedOnlineSession, error) {
	networkKey = strings.TrimSpace(networkKey)
	if networkKey == "" {
		return NetworkRetirementModeStatus{}, nil, errors.New("network_key is required")
	}
	targetMode, ok := normalizeRetirementMode(targetModeRaw)
	if !ok {
		return NetworkRetirementModeStatus{}, nil, fmt.Errorf("invalid retirement_mode %q (expected compatible, require_modern, or modern_only)", targetModeRaw)
	}
	if c.pgStore == nil {
		return NetworkRetirementModeStatus{}, nil, errors.New("retirement mode management requires DATABASE_URL")
	}
	issuer := c.effectiveAuthorityIssuer()
	if issuer == "" {
		return NetworkRetirementModeStatus{}, nil, errors.New("manifest issuer is not configured")
	}

	// Serialize mode transitions against concurrent registrations and admin
	// prerequisite mutations for this network.
	gateMu := c.retirementGateLock(networkKey)
	gateMu.Lock()
	defer gateMu.Unlock()

	current, err := c.pgStore.GetNetworkRetirementState(ctx, issuer, networkKey)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return NetworkRetirementModeStatus{}, nil, fmt.Errorf("network %s is not provisioned", networkKey)
		}
		return NetworkRetirementModeStatus{}, nil, fmt.Errorf("read network retirement state: %w", err)
	}
	curMode, valid := normalizeRetirementMode(current.RetirementMode)
	if !valid {
		return NetworkRetirementModeStatus{NetworkRetirementState: current}, nil,
			fmt.Errorf("invalid persisted retirement_mode %q for network %s", current.RetirementMode, networkKey)
	}
	if curMode == targetMode {
		c.cacheNetworkRetirementState(current)
		odPolicy := c.GetNetworkOnDemandPolicy(networkKey)
		return NetworkRetirementModeStatus{
			NetworkRetirementState: current,
			SyncPolicyEpoch:        odPolicy.SyncPolicyEpoch,
		}, nil, nil
	}

	// Stock migration rule: NEVER allow jumping directly from compatible -> modern_only.
	if curMode == store.RetirementModeCompatible && targetMode == store.RetirementModeModernOnly {
		return NetworkRetirementModeStatus{NetworkRetirementState: current}, nil,
			errors.New("invalid retirement_mode transition: cannot jump directly from compatible to modern_only; transition through require_modern first")
	}

	// Prerequisites for RequireModern and ModernOnly.
	if targetMode == store.RetirementModeRequireModern || targetMode == store.RetirementModeModernOnly {
		if !current.AuthorityEnabled {
			return NetworkRetirementModeStatus{NetworkRetirementState: current}, nil,
				fmt.Errorf("cannot enter %s: authority_enabled must be true first", targetMode)
		}
		if current.LegacyTicketsAllowed {
			return NetworkRetirementModeStatus{NetworkRetirementState: current}, nil,
				fmt.Errorf("cannot enter %s: legacy_tickets_allowed must be false first", targetMode)
		}
		if !current.AutonomousPunchEnabled {
			return NetworkRetirementModeStatus{NetworkRetirementState: current}, nil,
				fmt.Errorf("cannot enter %s: autonomous_punch_enabled must be true first", targetMode)
		}
	}

	var evictedIDs []string
	var evictedSessions []EvictedOnlineSession
	if targetMode == store.RetirementModeModernOnly {
		blocking, scanErr := c.scanNonCompliantNetworkMembers(ctx, networkKey)
		if scanErr != nil {
			return NetworkRetirementModeStatus{NetworkRetirementState: current}, nil, scanErr
		}
		if len(blocking) > 0 {
			if !evictNonCompliant {
				return NetworkRetirementModeStatus{
						NetworkRetirementState: current,
						BlockingDevices:        blocking,
					}, nil, fmt.Errorf(
						"cannot enter modern_only for %s: %d active/dormant member(s) missing required modern capabilities (use --evict-noncompliant or upgrade/revoke them first)",
						networkKey,
						len(blocking),
					)
			}
			// Locate online sessions to disconnect + revoke each non-compliant device.
			blockingSet := make(map[string]struct{}, len(blocking))
			for _, b := range blocking {
				blockingSet[b.DeviceID] = struct{}{}
			}
			c.nc.forEachVirtualNetworkRead(networkKey, func(_ string, network *NetworkInfo) bool {
				for vip, cl := range network.Clients {
					if _, match := blockingSet[cl.DeviceId]; match && cl.ControlOnline {
						evictedSessions = append(evictedSessions, EvictedOnlineSession{
							NetworkKey: networkKey,
							VirtualIP:  vip,
							DeviceID:   cl.DeviceId,
						})
					}
				}
				return false
			})
			for _, dev := range c.um.ListAuthedDevices() {
				if _, match := blockingSet[dev.DeviceID]; !match {
					continue
				}
				if NewNetworkIdentity(dev.GroupName, dev.UserID).Key() != networkKey {
					continue
				}
				if _, delErr := c.DeleteAuthedDevice(dev.UserID, dev.GroupName, dev.DeviceID); delErr != nil {
					return NetworkRetirementModeStatus{
						NetworkRetirementState: current,
						BlockingDevices:        blocking,
					}, evictedSessions, fmt.Errorf("evict non-compliant device %s failed: %w", dev.DeviceID, delErr)
				}
				evictedIDs = append(evictedIDs, dev.DeviceID)
			}
			// Synchronously reconcile um_network_members (retiring evicted
			// bindings) and publish the updated signed Manifest BEFORE
			// re-scanning for remaining non-compliant members.
			if _, pubErr := c.PublishShadowManifest(ctx, networkKey, false); pubErr != nil {
				return NetworkRetirementModeStatus{
					NetworkRetirementState: current,
					BlockingDevices:        blocking,
					EvictedDevices:         evictedIDs,
				}, evictedSessions, fmt.Errorf("publish manifest after evicting non-compliant members failed: %w", pubErr)
			}
			// Re-verify no non-compliant member remains after eviction.
			remaining, remErr := c.scanNonCompliantNetworkMembers(ctx, networkKey)
			if remErr != nil {
				return NetworkRetirementModeStatus{
					NetworkRetirementState: current,
					EvictedDevices:         evictedIDs,
				}, evictedSessions, remErr
			}
			if len(remaining) > 0 {
				return NetworkRetirementModeStatus{
					NetworkRetirementState: current,
					BlockingDevices:        remaining,
					EvictedDevices:         evictedIDs,
				}, evictedSessions, fmt.Errorf("cannot enter modern_only for %s: %d non-compliant member(s) still remain after eviction", networkKey, len(remaining))
			}
			c.NotifyShadowAuthorityChanged(networkKey)
		}
	}

	if c.beforeRetirementModeUpdateHook != nil {
		c.beforeRetirementModeUpdateHook()
	}

	now := c.legacyAudit.now()
	updated, syncEpoch, err := c.pgStore.SetNetworkRetirementMode(
		ctx,
		issuer,
		networkKey,
		current.NetworkInstanceID,
		curMode,
		current.SyncPolicyEpoch,
		targetMode,
		now,
	)
	if err != nil {
		return NetworkRetirementModeStatus{}, evictedSessions, fmt.Errorf("persist retirement_mode=%s: %w", targetMode, err)
	}
	c.cacheNetworkRetirementState(updated)

	// Sync in-memory OnDemand policy epoch & push policy wakeup hint so Dormant
	// members immediately re-check with Control.
	odPolicy := c.GetNetworkOnDemandPolicy(networkKey)
	if updated.Issuer != "" {
		odPolicy.Issuer = updated.Issuer
	}
	if updated.NetworkInstanceID != "" {
		odPolicy.NetworkInstanceID = updated.NetworkInstanceID
	}
	if syncEpoch > odPolicy.SyncPolicyEpoch {
		odPolicy.SyncPolicyEpoch = syncEpoch
	}
	odPolicy.AuthorityEnabled = updated.AuthorityEnabled
	odPolicy.AutonomousPunchEnabled = updated.AutonomousPunchEnabled
	odPolicy.OnDemandControlEnabled = updated.OnDemandControlEnabled
	c.cacheNetworkOnDemandPolicy(odPolicy)
	c.PushPolicyWakeupHintToConnectedGateways(networkKey, odPolicy)

	log.Infof("network retirement_mode updated network=%s from=%s to=%s sync_policy_epoch=%d evicted=%d",
		networkKey, curMode, targetMode, syncEpoch, len(evictedIDs))
	return NetworkRetirementModeStatus{
		NetworkRetirementState: updated,
		SyncPolicyEpoch:        syncEpoch,
		EvictedDevices:         evictedIDs,
	}, evictedSessions, nil
}

func legacyRejectionKey(metricKind string, remoteAddr net.Addr, deviceID string) string {
	host := ""
	if remoteAddr != nil {
		if h, _, err := net.SplitHostPort(remoteAddr.String()); err == nil {
			host = h
		} else {
			host = remoteAddr.String()
		}
	}
	return host + "|" + strings.TrimSpace(deviceID) + "|" + metricKind
}

func (c *Controller) isLegacyRejectionRateLimited(metricKind string, remoteAddr net.Addr, deviceID string) bool {
	if c == nil || c.legacyRejects == nil {
		return false
	}
	return c.legacyRejects.isRateLimited(legacyRejectionKey(metricKind, remoteAddr, deviceID), c.legacyAudit.now())
}

func (c *Controller) clearLegacyRejectionLimit(metricKind string, remoteAddr net.Addr, deviceID string) {
	if c == nil || c.legacyRejects == nil {
		return
	}
	c.legacyRejects.clear(legacyRejectionKey(metricKind, remoteAddr, deviceID))
}

func (c *Controller) recordAndCheckLegacyRejection(networkKey, metricKind string, remoteAddr net.Addr, deviceID, detail string) bool {
	c.RecordLegacyUsage(networkKey, metricKind, store.LegacyDispositionRejected, 1)
	host := ""
	if remoteAddr != nil {
		if h, _, err := net.SplitHostPort(remoteAddr.String()); err == nil {
			host = h
		} else {
			host = remoteAddr.String()
		}
	}
	key := host + "|" + strings.TrimSpace(deviceID) + "|" + metricKind
	rateLimited, shouldLog, suppressed := c.legacyRejects.record(key, c.legacyAudit.now())
	if shouldLog {
		log.Warnf("legacy rejection metric=%s network=%s remote=%s device=%s rate_limited=%v suppressed_in_60s=%d detail=%s",
			metricKind, networkKey, host, strings.TrimSpace(deviceID), rateLimited, suppressed, detail)
	}
	return rateLimited
}

const RegistrationMetricProofInvalid = "registration_proof_invalid"

func (c *Controller) isProofRejectionRateLimited(remoteAddr net.Addr, deviceID string) bool {
	if c == nil || c.proofRejects == nil {
		return false
	}
	return c.proofRejects.isRateLimited(
		legacyRejectionKey(RegistrationMetricProofInvalid, remoteAddr, deviceID),
		c.legacyAudit.now(),
	)
}

func (c *Controller) clearProofRejectionLimit(remoteAddr net.Addr, deviceID string) {
	if c == nil || c.proofRejects == nil {
		return
	}
	c.proofRejects.clear(legacyRejectionKey(RegistrationMetricProofInvalid, remoteAddr, deviceID))
}

func (c *Controller) recordAndCheckProofRejection(
	networkKey string,
	remoteAddr net.Addr,
	deviceID string,
	registrationNonce []byte,
	detail string,
) bool {
	if c == nil || c.proofRejects == nil {
		return false
	}
	c.proofRejectTotal.Add(1)
	host := registrationRemoteHost(remoteAddr)
	key := host + "|" + strings.TrimSpace(deviceID) + "|" + RegistrationMetricProofInvalid
	rateLimited, shouldLog, suppressed := c.proofRejects.record(key, c.legacyAudit.now())
	if shouldLog {
		log.Warnf(
			"registration proof rejected metric=%s network=%s remote=%s device=%s nonce_prefix=%s rate_limited=%v suppressed_in_60s=%d detail=%s",
			RegistrationMetricProofInvalid,
			networkKey,
			host,
			strings.TrimSpace(deviceID),
			registrationNoncePrefixHex(registrationNonce),
			rateLimited,
			suppressed,
			detail,
		)
	}
	return rateLimited
}
