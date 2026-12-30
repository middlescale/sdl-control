package control

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"
	"google.golang.org/protobuf/proto"
	"sdl-control/control/store"
	"sdl-control/protocol/pb"
	"sdl-control/util"
)

const (
	defaultManifestShadowTTL             = 7 * 24 * time.Hour
	defaultManifestShadowRetiredCooldown = 24 * time.Hour
	manifestShadowDBTimeout              = 2 * time.Second
)

type ManifestShadowInstanceStatus struct {
	Issuer               string `json:"issuer"`
	NetworkKey           string `json:"network_key"`
	NetworkInstanceID    string `json:"network_instance_id"`
	Revision             uint64 `json:"revision"`
	IssuanceSeq          uint64 `json:"issuance_seq"`
	PublishedInputSeq    uint64 `json:"published_input_seq"`
	ShadowInputSeq       uint64 `json:"shadow_input_seq"`
	PendingPublication   bool   `json:"pending_publication"`
	ConflictBlocked      bool   `json:"conflict_blocked"`
	PendingBindings      int    `json:"pending_bindings"`
	AuthorityMemberCount int    `json:"authority_member_count"`
	BoundMemberCount     int    `json:"bound_member_count"`
	EnvelopeBytes        int    `json:"envelope_bytes"`
	LastPublishElapsedUs int64  `json:"last_publish_elapsed_us"`
	LastVerifyOK         bool   `json:"last_verify_ok"`
	LastError            string `json:"last_error,omitempty"`
}

// ManifestShadowAdminStatus is intentionally safe for read-only diagnostics:
// it exposes instance summaries, version counters, public verification keys,
// and diff/error counts, NEVER member lists, private keys, or tickets.
type ManifestShadowAdminStatus struct {
	Enabled           bool                           `json:"enabled"`
	Issuer            string                         `json:"issuer,omitempty"`
	ActiveKeyID       string                         `json:"active_key_id,omitempty"`
	SigningConfigured bool                           `json:"signing_configured"`
	AllowedNetworks   []string                       `json:"allowed_networks,omitempty"`
	PublicKeys        map[string]string              `json:"public_keys,omitempty"`
	PullServedCount   uint64                         `json:"pull_served_count"`
	PullRejectedCount uint64                         `json:"pull_rejected_count"`
	Instances         []ManifestShadowInstanceStatus `json:"instances,omitempty"`
	ConfigError       string                         `json:"config_error,omitempty"`
}

type manifestShadowRuntimeDiag struct {
	pendingBindings      int
	authorityMemberCount int
	lastPublishElapsedUs int64
	lastVerifyOK         bool
	lastError            string
}

type cachedShadowHint struct {
	hint        *pb.ManifestShadowHint
	issuedAtMs  int64
	expiresAtMs int64
}

type manifestShadowManager struct {
	mu               sync.RWMutex
	enabled          bool
	issuer           string
	allowAllNetworks bool
	allowedNetworks  map[string]struct{}
	keyID            string
	signingKey       ed25519.PrivateKey
	trustedKeys      map[string]ed25519.PublicKey
	ttl              time.Duration
	ttlEnvExplicit   bool
	retiredCooldown  time.Duration
	configError      string

	// Per-network serialization lock (outer to DB row lock).
	lockMapMu sync.Mutex
	netLocks  map[string]*sync.Mutex

	// In-memory committed hint cache (updated strictly AFTER Postgres commit).
	hintMu      sync.RWMutex
	cachedHints map[string]cachedShadowHint
	diagByNet   map[string]manifestShadowRuntimeDiag

	pullServedCount    atomic.Uint64
	pullRejectedCount  atomic.Uint64
	authorityEpoch     atomic.Uint64
	gatewayMutationSeq atomic.Uint64
	gatewaySyncedSeq   atomic.Uint64
	// Test-only hooks to deterministically exercise concurrent authority
	// mutations and DB invalidation failures.
	beforeCommitHook   func()
	beforeDBCommitHook func()
	gatewayBumpHook    func(ctx context.Context) error
}

func newManifestShadowManagerFromEnv() *manifestShadowManager {
	m := &manifestShadowManager{
		allowedNetworks: make(map[string]struct{}),
		trustedKeys:     make(map[string]ed25519.PublicKey),
		ttl:             defaultManifestShadowTTL,
		retiredCooldown: defaultManifestShadowRetiredCooldown,
		netLocks:    make(map[string]*sync.Mutex),
		cachedHints: make(map[string]cachedShadowHint),
		diagByNet:   make(map[string]manifestShadowRuntimeDiag),
	}
	m.loadFromEnv()
	return m
}

func (m *manifestShadowManager) loadFromEnv() {
	m.issuer = strings.TrimSpace(os.Getenv("SDL_MANIFEST_SHADOW_ISSUER"))

	rawNetworks := strings.TrimSpace(os.Getenv("SDL_MANIFEST_SHADOW_NETWORKS"))
	singleNetwork := strings.TrimSpace(os.Getenv("SDL_MANIFEST_SHADOW_NETWORK"))
	for _, raw := range strings.Split(rawNetworks, ",") {
		name := strings.TrimSpace(raw)
		if name == "" {
			continue
		}
		if name == "*" {
			m.allowAllNetworks = true
			continue
		}
		m.allowedNetworks[name] = struct{}{}
	}
	if singleNetwork != "" {
		if singleNetwork == "*" {
			m.allowAllNetworks = true
		} else {
			m.allowedNetworks[singleNetwork] = struct{}{}
		}
	}

	rawEnabled := strings.TrimSpace(strings.ToLower(os.Getenv("SDL_MANIFEST_SHADOW_ENABLED")))
	switch rawEnabled {
	case "1", "true", "yes", "on":
		m.enabled = true
	case "0", "false", "no", "off":
		m.enabled = false
	default:
		// Backward-compatible pilot enablement when issuer + network(s) are set.
		m.enabled = m.issuer != "" && (m.allowAllNetworks || len(m.allowedNetworks) > 0)
	}

	if ttlRaw := strings.TrimSpace(os.Getenv("SDL_MANIFEST_SHADOW_TTL_SECONDS")); ttlRaw != "" {
		if secs, err := strconv.ParseInt(ttlRaw, 10, 64); err == nil && secs > 0 {
			m.ttl = time.Duration(secs) * time.Second
			m.ttlEnvExplicit = true
		} else {
			m.configError = fmt.Sprintf("invalid SDL_MANIFEST_SHADOW_TTL_SECONDS=%q", ttlRaw)
		}
	}
	if coolRaw := strings.TrimSpace(os.Getenv("SDL_MANIFEST_SHADOW_RETIRED_COOLDOWN_SECONDS")); coolRaw != "" {
		if secs, err := strconv.ParseInt(coolRaw, 10, 64); err == nil && secs > 0 {
			m.retiredCooldown = time.Duration(secs) * time.Second
		}
	}

	// Load trusted public keys first (format: "key1=<64-hex>,key2=<64-hex>").
	if trustedRaw := strings.TrimSpace(os.Getenv("SDL_MANIFEST_SHADOW_TRUSTED_KEYS")); trustedRaw != "" {
		for _, entry := range strings.Split(trustedRaw, ",") {
			entry = strings.TrimSpace(entry)
			if entry == "" {
				continue
			}
			kid, hexPub, ok := strings.Cut(entry, "=")
			kid = strings.TrimSpace(kid)
			hexPub = strings.TrimSpace(hexPub)
			if !ok || !validManifestKeyID(kid) {
				m.configError = "invalid SDL_MANIFEST_SHADOW_TRUSTED_KEYS entry"
				continue
			}
			pub, err := hex.DecodeString(hexPub)
			if err != nil || len(pub) != ed25519.PublicKeySize {
				m.configError = fmt.Sprintf("invalid trusted public key for %q", kid)
				continue
			}
			m.trustedKeys[kid] = ed25519.PublicKey(pub)
		}
	}

	// Load active signing private key (either hex seed/key env var or file path).
	keyID := strings.TrimSpace(os.Getenv("SDL_MANIFEST_SHADOW_KEY_ID"))
	privHex := strings.TrimSpace(os.Getenv("SDL_MANIFEST_SHADOW_PRIVATE_KEY"))
	if privHex == "" {
		if keyPath := strings.TrimSpace(os.Getenv("SDL_MANIFEST_SHADOW_PRIVATE_KEY_PATH")); keyPath != "" {
			data, err := readPrivateStateFile(keyPath)
			if err != nil {
				m.configError = fmt.Sprintf("read manifest signing key failed: %v", err)
			} else {
				privHex = strings.TrimSpace(string(data))
			}
		}
	}
	if privHex != "" {
		if keyID == "" {
			keyID = "manifest-v1"
		}
		if !validManifestKeyID(keyID) {
			m.configError = fmt.Sprintf("invalid SDL_MANIFEST_SHADOW_KEY_ID=%q", keyID)
		} else if priv, err := parseEd25519PrivateKeyHex(privHex); err != nil {
			m.configError = fmt.Sprintf("invalid manifest signing private key: %v", err)
		} else {
			m.keyID = keyID
			m.signingKey = priv
			m.trustedKeys[keyID] = priv.Public().(ed25519.PublicKey)
		}
	}
}

func parseEd25519PrivateKeyHex(raw string) (ed25519.PrivateKey, error) {
	decoded, err := hex.DecodeString(strings.TrimSpace(raw))
	if err != nil {
		return nil, err
	}
	switch len(decoded) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(decoded), nil
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(decoded), nil
	default:
		return nil, fmt.Errorf("expected 32-byte seed or 64-byte private key, got %d bytes", len(decoded))
	}
}

func (m *manifestShadowManager) networkLock(networkKey string) *sync.Mutex {
	m.lockMapMu.Lock()
	defer m.lockMapMu.Unlock()
	mu, ok := m.netLocks[networkKey]
	if !ok {
		mu = &sync.Mutex{}
		m.netLocks[networkKey] = mu
	}
	return mu
}

func (m *manifestShadowManager) IsEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.enabled && m.issuer != ""
}

func (m *manifestShadowManager) AllowsNetwork(networkKey string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.enabled || m.issuer == "" {
		return false
	}
	if m.allowAllNetworks {
		return true
	}
	_, ok := m.allowedNetworks[networkKey]
	return ok
}

func (m *manifestShadowManager) Issuer() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.issuer
}

func (c *Controller) ManifestTrustRootAdvertisement() (string, []*pb.ManifestTrustKey) {
	if c == nil || c.manifestShadow == nil || !c.ManifestShadowEnabled() {
		return "", nil
	}
	c.manifestShadow.mu.RLock()
	defer c.manifestShadow.mu.RUnlock()
	if !c.manifestShadow.enabled || c.manifestShadow.issuer == "" || len(c.manifestShadow.trustedKeys) == 0 {
		return "", nil
	}
	keyIDs := make([]string, 0, len(c.manifestShadow.trustedKeys))
	for kid := range c.manifestShadow.trustedKeys {
		keyIDs = append(keyIDs, kid)
	}
	sort.Strings(keyIDs)
	keys := make([]*pb.ManifestTrustKey, 0, len(keyIDs))
	for _, kid := range keyIDs {
		pub := c.manifestShadow.trustedKeys[kid]
		if len(pub) != ed25519.PublicKeySize {
			continue
		}
		keys = append(keys, &pb.ManifestTrustKey{
			KeyId:     kid,
			PublicKey: append([]byte(nil), pub...),
		})
	}
	if len(keys) == 0 {
		return "", nil
	}
	return c.manifestShadow.issuer, keys
}

func (m *manifestShadowManager) SetEnabled(enabled bool) {
	m.mu.Lock()
	m.enabled = enabled
	m.mu.Unlock()
	if !enabled {
		m.hintMu.Lock()
		m.cachedHints = make(map[string]cachedShadowHint)
		m.hintMu.Unlock()
	}
}

func (m *manifestShadowManager) CachedHint(networkKey string) *pb.ManifestShadowHint {
	if !m.AllowsNetwork(networkKey) || !m.isGatewaySynced() {
		return nil
	}
	m.hintMu.RLock()
	entry, ok := m.cachedHints[networkKey]
	m.hintMu.RUnlock()
	nowMs := time.Now().UnixMilli()
	if !ok || entry.hint == nil ||
		(entry.issuedAtMs > 0 && nowMs < entry.issuedAtMs) ||
		(entry.expiresAtMs > 0 && nowMs >= entry.expiresAtMs) {
		return nil
	}
	return proto.Clone(entry.hint).(*pb.ManifestShadowHint)
}

func (m *manifestShadowManager) setCachedHint(networkKey string, hint *pb.ManifestShadowHint) {
	m.setCachedHintWithWindow(networkKey, hint, 0, 0)
}

func (m *manifestShadowManager) setCachedHintWithWindow(networkKey string, hint *pb.ManifestShadowHint, issuedAtMs, expiresAtMs int64) {
	m.hintMu.Lock()
	defer m.hintMu.Unlock()
	if hint == nil {
		delete(m.cachedHints, networkKey)
		return
	}
	m.cachedHints[networkKey] = cachedShadowHint{
		hint:        proto.Clone(hint).(*pb.ManifestShadowHint),
		issuedAtMs:  issuedAtMs,
		expiresAtMs: expiresAtMs,
	}
}

func (m *manifestShadowManager) invalidateAuthority(networkKeys ...string) {
	m.authorityEpoch.Add(1)
	m.hintMu.Lock()
	defer m.hintMu.Unlock()
	if len(networkKeys) == 0 {
		m.cachedHints = make(map[string]cachedShadowHint)
		return
	}
	for _, nk := range networkKeys {
		delete(m.cachedHints, strings.TrimSpace(nk))
	}
}

func (m *manifestShadowManager) isGatewaySynced() bool {
	return m.gatewaySyncedSeq.Load() >= m.gatewayMutationSeq.Load()
}

func (m *manifestShadowManager) markGatewaySynced(seq uint64) {
	for {
		cur := m.gatewaySyncedSeq.Load()
		if cur >= seq {
			return
		}
		if m.gatewaySyncedSeq.CompareAndSwap(cur, seq) {
			return
		}
	}
}

func (c *Controller) bumpGatewayShadowInputSeq(ctx context.Context) error {
	if c.manifestShadow != nil {
		c.manifestShadow.mu.RLock()
		hook := c.manifestShadow.gatewayBumpHook
		c.manifestShadow.mu.RUnlock()
		if hook != nil {
			return hook(ctx)
		}
	}
	if c.pgStore == nil {
		return nil
	}
	return c.pgStore.BumpAllActiveShadowInputSeq(ctx)
}

func (c *Controller) invalidateGatewayShadowAuthorityLocked() {
	var targetSeq uint64
	if c.manifestShadow != nil {
		targetSeq = c.manifestShadow.gatewayMutationSeq.Add(1)
		c.manifestShadow.invalidateAuthority()
	}
	if c.pgStore == nil {
		if c.manifestShadow != nil {
			c.manifestShadow.markGatewaySynced(targetSeq)
		}
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), manifestShadowDBTimeout)
	err := c.bumpGatewayShadowInputSeq(ctx)
	cancel()
	if err != nil {
		log.Warnf("manifest shadow bump shadow_input_seq on gateway change failed (shadow pull/publish gated until reconciled): %v", err)
		return
	}
	if c.manifestShadow != nil {
		c.manifestShadow.markGatewaySynced(targetSeq)
	}
}

func (c *Controller) ensureGatewayShadowSynced(ctx context.Context) error {
	if c.manifestShadow == nil || c.manifestShadow.isGatewaySynced() {
		return nil
	}
	targetSeq := c.manifestShadow.gatewayMutationSeq.Load()
	if c.pgStore != nil {
		if err := c.bumpGatewayShadowInputSeq(ctx); err != nil {
			return fmt.Errorf("pending gateway shadow invalidation failed: %w", err)
		}
	}
	c.manifestShadow.markGatewaySynced(targetSeq)
	return nil
}

func manifestGatewaysEqual(a, b []*pb.ManifestGateway) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].GetGatewayId() != b[i].GetGatewayId() || a[i].GetEndpoint() != b[i].GetEndpoint() {
			return false
		}
		ca := a[i].GetCapabilities()
		cb := b[i].GetCapabilities()
		if len(ca) != len(cb) {
			return false
		}
		for j := range ca {
			if ca[j] != cb[j] {
				return false
			}
		}
	}
	return true
}

func (m *manifestShadowManager) setDiag(networkKey string, diag manifestShadowRuntimeDiag) {
	m.hintMu.Lock()
	m.diagByNet[networkKey] = diag
	m.hintMu.Unlock()
}

func (m *manifestShadowManager) getDiag(networkKey string) manifestShadowRuntimeDiag {
	m.hintMu.RLock()
	defer m.hintMu.RUnlock()
	return m.diagByNet[networkKey]
}

func newRandomUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// WarmupManifestShadowHints loads already-committed shadow envelopes from
// PostgreSQL into the in-memory hint cache on startup after verifying them.
func (c *Controller) WarmupManifestShadowHints(ctx context.Context) {
	if c.pgStore == nil || c.manifestShadow == nil || !c.manifestShadow.IsEnabled() {
		return
	}
	issuer := c.manifestShadow.Issuer()
	c.manifestShadow.mu.RLock()
	trusted := make(map[string]ed25519.PublicKey, len(c.manifestShadow.trustedKeys))
	for k, v := range c.manifestShadow.trustedKeys {
		trusted[k] = v
	}
	c.manifestShadow.mu.RUnlock()
	if len(trusted) == 0 {
		return
	}
	instances, err := c.pgStore.ListActiveNetworkInstances(ctx, issuer)
	if err != nil {
		log.Warnf("manifest shadow startup warmup list failed: %v", err)
		// Fail closed until startup reconciliation against DB succeeds.
		c.manifestShadow.gatewayMutationSeq.Add(1)
		return
	}
	currentGateways := c.projectApprovedManifestGateways()
	for _, inst := range instances {
		if !c.manifestShadow.AllowsNetwork(inst.NetworkKey) || inst.ConflictBlocked || inst.IssuanceSeq == 0 {
			continue
		}
		if inst.PublishedInputSeq == nil || *inst.PublishedInputSeq != inst.ShadowInputSeq {
			continue
		}
		_, rev, seq, wire, err := c.pgStore.ReadPublishedShadowEnvelope(ctx, issuer, inst.NetworkInstanceID)
		if err != nil {
			continue
		}
		idBytes, err := decodeInstanceUUIDBytes(inst.NetworkInstanceID)
		if err != nil {
			continue
		}
		validated, err := validateShadowManifestWire(wire, trusted, shadowValidationScope{
			Issuer:     issuer,
			NetworkKey: inst.NetworkKey,
			InstanceID: idBytes,
			NowUnixMs:  time.Now().UnixMilli(),
		}, nil)
		if err != nil {
			c.manifestShadow.setDiag(inst.NetworkKey, manifestShadowRuntimeDiag{
				lastVerifyOK: false,
				lastError:    err.Error(),
			})
			continue
		}
		if validated.Manifest.Revision != rev || validated.Manifest.IssuanceSeq != seq {
			continue
		}
		// If gateways.json changed before restart while shadow_input_seq failed
		// to advance in Postgres, invalidate the stale persisted envelope now so
		// neither Warmup nor ReadShadowManifest can serve delisted/stale gateways.
		if !manifestGatewaysEqual(validated.Config.Gateways, currentGateways) {
			if _, bumpErr := c.pgStore.BumpShadowInputSeq(ctx, issuer, inst.NetworkInstanceID); bumpErr != nil {
				log.Warnf("manifest shadow startup gateway-drift invalidation failed network=%s err=%v", inst.NetworkKey, bumpErr)
				c.manifestShadow.gatewayMutationSeq.Add(1)
			}
			c.manifestShadow.setCachedHint(inst.NetworkKey, nil)
			c.manifestShadow.setDiag(inst.NetworkKey, manifestShadowRuntimeDiag{
				lastVerifyOK: false,
				lastError:    "gateway approval drift detected on startup; pending republication",
			})
			continue
		}
		authorityEnabled := false
		if st, stErr := c.pgStore.GetNetworkAuthorityState(ctx, issuer, inst.NetworkKey); stErr == nil {
			authorityEnabled = st.AuthorityEnabled
		}
		c.manifestShadow.setCachedHintWithWindow(inst.NetworkKey, &pb.ManifestShadowHint{
			Issuer:            issuer,
			NetworkKey:        inst.NetworkKey,
			NetworkInstanceId: idBytes,
			Revision:          rev,
			IssuanceSeq:       seq,
			AuthorityEnabled:  authorityEnabled,
		}, validated.Manifest.IssuedAtUnixMs, validated.Manifest.ExpiresAtUnixMs)
		c.manifestShadow.setDiag(inst.NetworkKey, manifestShadowRuntimeDiag{
			authorityMemberCount: len(validated.Config.Members),
			lastVerifyOK:         true,
		})
	}
}

func (c *Controller) ManifestShadowEnabled() bool {
	return c.pgStore != nil && c.manifestShadow != nil && c.manifestShadow.IsEnabled()
}

func (c *Controller) SetManifestShadowEnabled(enabled bool) error {
	if !enabled {
		return errors.New("manifest authority cannot be disabled: legacy non-authority mode is retired (P5-03)")
	}
	if c.pgStore == nil || c.manifestShadow == nil {
		return errors.New("manifest shadow requires DATABASE_URL")
	}
	if c.manifestShadow.Issuer() == "" {
		return errors.New("SDL_MANIFEST_SHADOW_ISSUER is not configured")
	}
	c.manifestShadow.SetEnabled(true)
	ctx, cancel := context.WithTimeout(context.Background(), manifestShadowDBTimeout)
	defer cancel()
	c.WarmupManifestShadowHints(ctx)
	return nil
}

func (c *Controller) ManifestShadowHintForNetwork(networkKey string, capabilities []string) *pb.ManifestShadowHint {
	if c.pgStore == nil || c.manifestShadow == nil || !hasCapability(capabilities, ManifestShadowCapability) {
		return nil
	}
	return c.manifestShadow.CachedHint(networkKey)
}

// ProvisionShadowNetworkInstance explicitly provisions an active instance for
// networkKey (or reuses the already committed active UUID).
func (c *Controller) ProvisionShadowNetworkInstance(ctx context.Context, networkKey, requestedInstanceID string) (string, bool, error) {
	if c.pgStore == nil || c.manifestShadow == nil {
		return "", false, errors.New("manifest shadow requires DATABASE_URL")
	}
	issuer := c.manifestShadow.Issuer()
	if issuer == "" {
		return "", false, errors.New("SDL_MANIFEST_SHADOW_ISSUER is required")
	}
	networkKey = strings.TrimSpace(networkKey)
	if networkKey == "" {
		return "", false, errors.New("network_key is required")
	}
	mu := c.manifestShadow.networkLock(networkKey)
	mu.Lock()
	defer mu.Unlock()

	policy := c.newNetworkInitPolicy()
	if strings.TrimSpace(requestedInstanceID) != "" {
		if _, err := decodeInstanceUUIDBytes(requestedInstanceID); err != nil {
			return "", false, err
		}
		if err := c.pgStore.CreateNetworkInstanceWithPolicy(ctx, issuer, strings.TrimSpace(requestedInstanceID), networkKey, policy); err != nil {
			return "", false, err
		}
		c.refreshCachedPoliciesAfterProvision(ctx, networkKey)
		return strings.TrimSpace(requestedInstanceID), true, nil
	}
	candidate, err := newRandomUUIDv4()
	if err != nil {
		return "", false, err
	}
	id, created, err := c.pgStore.EnsureNetworkInstanceWithPolicy(ctx, issuer, networkKey, candidate, policy)
	if err != nil {
		return "", false, err
	}
	c.refreshCachedPoliciesAfterProvision(ctx, networkKey)
	return id, created, nil
}

// BackfillShadowNetworkInstances idempotently provisions instances for all
// existing group and personal networks discovered from authoritative config
// and um_certified_devices.
func (c *Controller) BackfillShadowNetworkInstances(ctx context.Context) (map[string]string, error) {
	if c.pgStore == nil || c.manifestShadow == nil {
		return nil, errors.New("manifest shadow requires DATABASE_URL")
	}
	issuer := c.manifestShadow.Issuer()
	if issuer == "" {
		return nil, errors.New("SDL_MANIFEST_SHADOW_ISSUER is required")
	}
	networkSet := make(map[string]struct{})
	for _, rec := range c.um.ListAuthedDevices() {
		id := NewNetworkIdentity(rec.GroupName, rec.UserID)
		if !id.IsZero() {
			networkSet[id.Key()] = struct{}{}
		}
	}
	if c.cfg != nil {
		for domain, dc := range c.cfg.Domains {
			for group := range dc.Groups {
				networkSet[group+"."+domain] = struct{}{}
			}
		}
		for group := range c.cfg.Groups {
			if c.cfg.Domain != "" {
				networkSet[group+"."+c.cfg.Domain] = struct{}{}
			} else {
				networkSet[group] = struct{}{}
			}
		}
	}
	result := make(map[string]string, len(networkSet))
	keys := make([]string, 0, len(networkSet))
	for k := range networkSet {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, networkKey := range keys {
		id, _, err := c.ProvisionShadowNetworkInstance(ctx, networkKey, "")
		if err != nil {
			return nil, fmt.Errorf("backfill network %q: %w", networkKey, err)
		}
		result[networkKey] = id
	}
	return result, nil
}

// RetireShadowNetworkInstance retires the active instance for networkKey and
// clears its cached hint.
func (c *Controller) RetireShadowNetworkInstance(ctx context.Context, networkKey string) (string, error) {
	if c.pgStore == nil || c.manifestShadow == nil {
		return "", errors.New("manifest shadow requires DATABASE_URL")
	}
	issuer := c.manifestShadow.Issuer()
	if issuer == "" {
		return "", errors.New("SDL_MANIFEST_SHADOW_ISSUER is required")
	}
	networkKey = strings.TrimSpace(networkKey)
	if networkKey == "" {
		return "", errors.New("network_key is required")
	}
	mu := c.manifestShadow.networkLock(networkKey)
	mu.Lock()
	defer mu.Unlock()

	id, err := c.pgStore.ActiveNetworkInstanceID(ctx, issuer, networkKey)
	if err != nil {
		return "", err
	}
	if err := c.pgStore.RetireNetworkInstance(ctx, issuer, id); err != nil {
		return "", err
	}
	c.invalidateNetworkRetirementState(networkKey, id)
	c.manifestShadow.setCachedHint(networkKey, nil)
	_, _ = c.RecordNetworkRetirementRevocation(ctx, id)
	return id, nil
}

// RecordAdminShadowBinding records an administrator-verified VIP + raw Ed25519
// public key binding for an offline authorized device (P1A-02b) after verifying
// its fingerprint against um_certified_devices, then attempts shadow publication.
func (c *Controller) RecordAdminShadowBinding(ctx context.Context, networkKey, deviceID, vipText, rawPubKeyHex string) error {
	if c.pgStore == nil || c.manifestShadow == nil {
		return errors.New("manifest shadow requires DATABASE_URL")
	}
	issuer := c.manifestShadow.Issuer()
	if issuer == "" {
		return errors.New("SDL_MANIFEST_SHADOW_ISSUER is required")
	}
	vip, err := netip.ParseAddr(strings.TrimSpace(vipText))
	if err != nil || !vip.Is4() {
		return fmt.Errorf("invalid IPv4 address %q", vipText)
	}
	authGroup, _ := parseShadowNetworkKey(networkKey)
	rec, ok := c.UMGetAuthedDevice(authGroup, strings.TrimSpace(deviceID))
	if !ok {
		return fmt.Errorf("device %s is not authed in group %s", deviceID, authGroup)
	}
	if NewNetworkIdentity(rec.GroupName, rec.UserID).Key() != networkKey {
		return fmt.Errorf("device %s does not belong to network %s", deviceID, networkKey)
	}
	pubKey, err := hex.DecodeString(strings.TrimSpace(rawPubKeyHex))
	if err != nil || len(pubKey) != ed25519.PublicKeySize {
		return fmt.Errorf("device %s requires a 32-byte raw Ed25519 public key hex", deviceID)
	}
	if !strings.EqualFold(toPubKeyHex(pubKey, "ed25519"), strings.TrimSpace(rec.PubKeyHex)) {
		return fmt.Errorf("device %s public key does not match certified fingerprint", deviceID)
	}
	if rec.AuthExpireAt.IsZero() || !rec.AuthExpireAt.After(time.Now()) {
		return fmt.Errorf("device %s authorization is expired or unbounded", deviceID)
	}

	mu := c.manifestShadow.networkLock(networkKey)
	mu.Lock()
	defer mu.Unlock()

	instanceID, err := c.pgStore.ActiveNetworkInstanceID(ctx, issuer, networkKey)
	if err != nil {
		return err
	}
	if err := c.pgStore.RecordShadowBinding(ctx, issuer, instanceID, rec.DeviceID, vip, pubKey, rec.AuthExpireAt.UTC().Truncate(time.Millisecond), 1); err != nil {
		c.manifestShadow.setCachedHint(networkKey, nil)
		return err
	}
	_, err = c.reconcileAndPublishShadowLocked(ctx, networkKey, false)
	return err
}

func parseShadowNetworkKey(networkKey string) (authGroup string, personalUserID string) {
	networkKey = strings.TrimSpace(networkKey)
	if strings.HasPrefix(networkKey, personalNetworkPrefix) {
		rest := strings.TrimPrefix(networkKey, personalNetworkPrefix)
		if userID, group, ok := strings.Cut(rest, "@"); ok {
			return strings.TrimSpace(group), strings.TrimSpace(userID)
		}
	}
	return networkKey, ""
}

func (c *Controller) projectShadowAuthority(networkKey string, now time.Time) ([]manifestAuthorityMember, *pb.ManifestNetworkConfig, error) {
	authGroup, _ := parseShadowNetworkKey(networkKey)
	gateway, netmask, err := c.resolveGroupNetworkConfig(authGroup)
	if err != nil {
		return nil, nil, err
	}
	approvedExits := c.exitNodeApprovedSnapshot()
	records := c.um.ListAuthedDevices()
	authority := make([]manifestAuthorityMember, 0)
	for _, rec := range records {
		if NewNetworkIdentity(rec.GroupName, rec.UserID).Key() != networkKey {
			continue
		}
		if rec.AuthExpireAt.IsZero() {
			return nil, nil, fmt.Errorf("unbounded authorization expiry for device %s", rec.DeviceID)
		}
		if !rec.AuthExpireAt.After(now) {
			continue
		}
		fp := strings.TrimSpace(rec.PubKeyHex)
		if len(fp) != 64 {
			return nil, nil, fmt.Errorf("invalid public key fingerprint for device %s", rec.DeviceID)
		}
		name := strings.TrimSpace(rec.DisplayName)
		if name == "" {
			name = rec.DeviceID
		}
		authority = append(authority, manifestAuthorityMember{
			deviceID:          rec.DeviceID,
			name:              name,
			pubKeyFingerprint: fp,
			expiry:            rec.AuthExpireAt.UTC().Truncate(time.Millisecond),
			exitApproved:      approvedExits[rec.UserID][rec.DeviceID],
		})
	}
	sort.Slice(authority, func(i, j int) bool {
		return authority[i].deviceID < authority[j].deviceID
	})

	networkCfg := &pb.ManifestNetworkConfig{
		VirtualGateway: util.IpToUint32(gateway),
		VirtualNetmask: util.MaskToUint32(netmask),
		DnsProfile:     c.BuildClientDNSProfile(authGroup),
		Gateways:       c.projectApprovedManifestGateways(),
	}
	return authority, networkCfg, nil
}

// projectApprovedManifestGateways collects only static administrator-approved
// gateway descriptors (NO online/alive signals, NO per-device tickets).
func (c *Controller) projectApprovedManifestGateways() []*pb.ManifestGateway {
	c.gatewayMu.RLock()
	defer c.gatewayMu.RUnlock()
	if len(c.gatewayAllow) == 0 {
		return nil
	}
	ids := make([]string, 0, len(c.gatewayAllow))
	for id := range c.gatewayAllow {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]*pb.ManifestGateway, 0, len(ids))
	for _, id := range ids {
		endpoint := strings.TrimSpace(c.gatewayAllow[id])
		if id == "" || endpoint == "" {
			continue
		}
		out = append(out, &pb.ManifestGateway{
			GatewayId: id,
			Endpoint:  endpoint,
		})
	}
	return out
}

// PublishShadowManifest triggers a live reconciliation and publication (or pure
// renewal when forceRenew is true) for networkKey.
func (c *Controller) PublishShadowManifest(ctx context.Context, networkKey string, forceRenew bool) (ManifestShadowInstanceStatus, error) {
	if c.pgStore == nil || c.manifestShadow == nil {
		return ManifestShadowInstanceStatus{}, errors.New("manifest shadow requires DATABASE_URL")
	}
	if !c.manifestShadow.IsEnabled() {
		return ManifestShadowInstanceStatus{}, errors.New("manifest shadow is disabled")
	}
	networkKey = strings.TrimSpace(networkKey)
	if !c.manifestShadow.AllowsNetwork(networkKey) {
		return ManifestShadowInstanceStatus{}, fmt.Errorf("manifest shadow not enabled for network %q", networkKey)
	}
	mu := c.manifestShadow.networkLock(networkKey)
	mu.Lock()
	defer mu.Unlock()
	return c.reconcileAndPublishShadowLocked(ctx, networkKey, forceRenew)
}

// NotifyShadowAuthorityChanged reconciles & republishes shadow manifests for
// affected networks after an admin/config change (rename, exit-node approval,
// device delete, expiry extend, gateway enlist/delist). Never returns errors to
// disrupt legacy operations.
func (c *Controller) NotifyShadowAuthorityChanged(networkKeys ...string) {
	if c.pgStore == nil || c.manifestShadow == nil || !c.manifestShadow.IsEnabled() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), manifestShadowDBTimeout)
	defer cancel()

	targets := networkKeys
	if len(targets) == 0 {
		instances, err := c.pgStore.ListActiveNetworkInstances(ctx, c.manifestShadow.Issuer())
		if err != nil {
			log.Warnf("manifest shadow list active instances failed: %v", err)
			return
		}
		for _, inst := range instances {
			if c.manifestShadow.AllowsNetwork(inst.NetworkKey) {
				targets = append(targets, inst.NetworkKey)
			}
		}
	}
	seen := make(map[string]struct{}, len(targets))
	for _, networkKey := range targets {
		networkKey = strings.TrimSpace(networkKey)
		if networkKey == "" || !c.manifestShadow.AllowsNetwork(networkKey) {
			continue
		}
		if _, dup := seen[networkKey]; dup {
			continue
		}
		seen[networkKey] = struct{}{}
		mu := c.manifestShadow.networkLock(networkKey)
		mu.Lock()
		if _, err := c.reconcileAndPublishShadowLocked(ctx, networkKey, false); err != nil {
			log.Warnf("manifest shadow publish after authority change failed network=%s err=%v", networkKey, err)
		}
		mu.Unlock()
	}
}

func (c *Controller) reconcileAndPublishShadowLocked(ctx context.Context, networkKey string, forceRenew bool) (ManifestShadowInstanceStatus, error) {
	start := time.Now()
	issuer := c.manifestShadow.Issuer()
	instanceID, err := c.pgStore.ActiveNetworkInstanceID(ctx, issuer, networkKey)
	if err != nil {
		c.manifestShadow.setCachedHint(networkKey, nil)
		c.manifestShadow.setDiag(networkKey, manifestShadowRuntimeDiag{lastError: err.Error()})
		return ManifestShadowInstanceStatus{Issuer: issuer, NetworkKey: networkKey, LastError: err.Error()}, err
	}

	c.manifestShadow.mu.RLock()
	keyID := c.manifestShadow.keyID
	signingKey := c.manifestShadow.signingKey
	trusted := make(map[string]ed25519.PublicKey, len(c.manifestShadow.trustedKeys))
	for k, v := range c.manifestShadow.trustedKeys {
		trusted[k] = v
	}
	ttl := c.manifestShadow.ttl
	retiredCooldown := c.manifestShadow.retiredCooldown
	configErr := c.manifestShadow.configError
	beforeCommitHook := c.manifestShadow.beforeCommitHook
	beforeDBCommitHook := c.manifestShadow.beforeDBCommitHook
	c.manifestShadow.mu.RUnlock()

	if len(signingKey) != ed25519.PrivateKeySize || keyID == "" {
		errMsg := "missing manifest signing key"
		if configErr != "" {
			errMsg = configErr
		}
		c.manifestShadow.setDiag(networkKey, manifestShadowRuntimeDiag{
			lastError: errMsg,
		})
		return c.buildInstanceStatus(ctx, issuer, instanceID, networkKey), errors.New(errMsg)
	}

	// If a previous gateway approval/delist failed to persist its
	// shadow_input_seq bump, drain that invalidation into PostgreSQL first;
	// keep publication blocked fail-closed until persisted invalidation succeeds.
	if err := c.ensureGatewayShadowSynced(ctx); err != nil {
		c.manifestShadow.setCachedHint(networkKey, nil)
		c.manifestShadow.setDiag(networkKey, manifestShadowRuntimeDiag{lastError: err.Error()})
		return c.buildInstanceStatus(ctx, issuer, instanceID, networkKey), err
	}

	// Read the database fence (shadow_input_seq) and in-process authorityEpoch
	// BEFORE projecting authority from memory so any concurrent DB authority
	// mutation (um_certified_devices, control_exit_node_approvals) or gateway
	// allowlist change invalidates this publication's CAS deterministically.
	now := time.Now().UTC().Truncate(time.Millisecond)
	authEpochBefore := c.manifestShadow.authorityEpoch.Load()
	input, err := c.pgStore.LoadShadowManifestInput(ctx, issuer, instanceID)
	if err != nil {
		c.manifestShadow.setCachedHint(networkKey, nil)
		c.manifestShadow.setDiag(networkKey, manifestShadowRuntimeDiag{
			lastError: err.Error(),
		})
		return c.buildInstanceStatus(ctx, issuer, instanceID, networkKey), err
	}
	authority, networkCfg, err := c.projectShadowAuthority(networkKey, now)
	if err != nil {
		c.manifestShadow.setDiag(networkKey, manifestShadowRuntimeDiag{lastError: err.Error()})
		return c.buildInstanceStatus(ctx, issuer, instanceID, networkKey), err
	}

	// Control-side bidirectional reconciliation:
	// 1. Retire bindings whose device is no longer in the persistent authorized set.
	// 2. Sync authorized_until if same (device_id, vip, pubkey) was extended.
	// 3. Detect authorized members missing verified VIP bindings (never silently omit!).
	authByDevice := make(map[string]manifestAuthorityMember, len(authority))
	for _, a := range authority {
		authByDevice[a.deviceID] = a
	}
	boundDevices := make(map[string]store.ShadowMemberInput, len(input.Members))
	needsReload := false
	for _, m := range input.Members {
		boundDevices[m.DeviceID] = m
		a, ok := authByDevice[m.DeviceID]
		if !ok {
			// Revoked or expired device: retire binding into cooldown pool.
			retired, retireErr := c.pgStore.RetireShadowBinding(ctx, issuer, instanceID, m.DeviceID, now.Add(retiredCooldown))
			if retireErr != nil {
				c.manifestShadow.setCachedHint(networkKey, nil)
				c.manifestShadow.setDiag(networkKey, manifestShadowRuntimeDiag{
					authorityMemberCount: len(authority),
					lastError:            retireErr.Error(),
				})
				return c.buildInstanceStatus(ctx, issuer, instanceID, networkKey), retireErr
			}
			if retired {
				needsReload = true
			}
			continue
		}
		if a.matchesBindingKey(m.Key) && a.expiry.UnixMilli() != m.Expiry.UnixMilli() {
			vip, parseErr := netip.ParseAddr(m.VIP)
			if parseErr == nil && vip.Is4() {
				updated, updErr := c.pgStore.UpdateShadowBindingExpiry(ctx, issuer, instanceID, m.DeviceID, vip, m.Key, a.expiry)
				if updErr != nil {
					c.manifestShadow.setCachedHint(networkKey, nil)
					c.manifestShadow.setDiag(networkKey, manifestShadowRuntimeDiag{
						authorityMemberCount: len(authority),
						lastError:            updErr.Error(),
					})
					return c.buildInstanceStatus(ctx, issuer, instanceID, networkKey), updErr
				}
				if updated {
					needsReload = true
				}
			}
		}
	}
	if needsReload {
		authEpochBefore = c.manifestShadow.authorityEpoch.Load()
		input, err = c.pgStore.LoadShadowManifestInput(ctx, issuer, instanceID)
		if err != nil {
			c.manifestShadow.setCachedHint(networkKey, nil)
			c.manifestShadow.setDiag(networkKey, manifestShadowRuntimeDiag{
				authorityMemberCount: len(authority),
				lastError:            err.Error(),
			})
			return c.buildInstanceStatus(ctx, issuer, instanceID, networkKey), err
		}
		authority, networkCfg, err = c.projectShadowAuthority(networkKey, now)
		if err != nil {
			c.manifestShadow.setDiag(networkKey, manifestShadowRuntimeDiag{lastError: err.Error()})
			return c.buildInstanceStatus(ctx, issuer, instanceID, networkKey), err
		}
		boundDevices = make(map[string]store.ShadowMemberInput, len(input.Members))
		for _, m := range input.Members {
			boundDevices[m.DeviceID] = m
		}
	}

	pendingBindings := 0
	for _, a := range authority {
		if _, ok := boundDevices[a.deviceID]; !ok {
			pendingBindings++
		}
	}
	if pendingBindings > 0 {
		errMsg := fmt.Sprintf("pending_bindings: %d authorized member(s) lack verified VIP binding", pendingBindings)
		c.manifestShadow.setCachedHint(networkKey, nil)
		c.manifestShadow.setDiag(networkKey, manifestShadowRuntimeDiag{
			pendingBindings:      pendingBindings,
			authorityMemberCount: len(authority),
			lastPublishElapsedUs: time.Since(start).Microseconds(),
			lastVerifyOK:         false,
			lastError:            errMsg,
		})
		return c.buildInstanceStatus(ctx, issuer, instanceID, networkKey), errors.New(errMsg)
	}
	if len(authority) == 0 {
		errMsg := "no active authorized members for network"
		c.manifestShadow.setCachedHint(networkKey, nil)
		c.manifestShadow.setDiag(networkKey, manifestShadowRuntimeDiag{
			authorityMemberCount: 0,
			lastError:            errMsg,
		})
		return c.buildInstanceStatus(ctx, issuer, instanceID, networkKey), errors.New(errMsg)
	}

	// Clamp manifest expiry to the earliest member authorization deadline so the
	// snapshot never outlives any member's authorization window.
	effectiveTTL := c.resolveEffectiveManifestTTL(ctx, networkKey, ttl)
	expires := now.Add(effectiveTTL)
	for _, a := range authority {
		if a.expiry.Before(expires) {
			expires = a.expiry
		}
	}
	if !expires.After(now) {
		errMsg := "computed manifest expiry is not in the future"
		c.manifestShadow.setDiag(networkKey, manifestShadowRuntimeDiag{
			authorityMemberCount: len(authority),
			lastError:            errMsg,
		})
		return c.buildInstanceStatus(ctx, issuer, instanceID, networkKey), errors.New(errMsg)
	}

	beforeCommit := func() error {
		if beforeCommitHook != nil {
			beforeCommitHook()
		}
		if c.manifestShadow.authorityEpoch.Load() != authEpochBefore {
			return store.ErrStaleManifestPublication
		}
		// Runs strictly AFTER the in-memory epoch check and immediately BEFORE
		// CommitShadowManifest CAS so tests can prove persisted shadow_input_seq
		// closes the post-check window on its own.
		if beforeDBCommitHook != nil {
			beforeDBCommitHook()
		}
		return nil
	}

	outcome, err := publishShadowManifestFromInput(
		ctx, c.pgStore, issuer, instanceID, keyID, signingKey, trusted,
		input, authority, networkCfg, now, expires, forceRenew, beforeCommit,
	)
	if err != nil {
		// Fail closed: keep existing DB counters untouched and drop cached hint.
		c.manifestShadow.setCachedHint(networkKey, nil)
		c.manifestShadow.setDiag(networkKey, manifestShadowRuntimeDiag{
			authorityMemberCount: len(authority),
			lastPublishElapsedUs: time.Since(start).Microseconds(),
			lastVerifyOK:         false,
			lastError:            err.Error(),
		})
		return c.buildInstanceStatus(ctx, issuer, instanceID, networkKey), err
	}

	authorityEnabled := false
	if st, stErr := c.pgStore.GetNetworkAuthorityState(ctx, issuer, networkKey); stErr == nil {
		authorityEnabled = st.AuthorityEnabled
	}
	hint := &pb.ManifestShadowHint{
		Issuer:            issuer,
		NetworkKey:        networkKey,
		NetworkInstanceId: outcome.InstanceIDBytes,
		Revision:          outcome.Revision,
		IssuanceSeq:       outcome.IssuanceSeq,
		AuthorityEnabled:  authorityEnabled,
	}
	c.manifestShadow.setCachedHintWithWindow(networkKey, hint, now.UnixMilli(), expires.UnixMilli())
	if !outcome.Reused {
		c.PushManifestHintToConnectedGateways(hint)
	}
	c.manifestShadow.setDiag(networkKey, manifestShadowRuntimeDiag{
		pendingBindings:      0,
		authorityMemberCount: len(authority),
		lastPublishElapsedUs: time.Since(start).Microseconds(),
		lastVerifyOK:         true,
		lastError:            "",
	})
	return c.buildInstanceStatus(ctx, issuer, instanceID, networkKey), nil
}

func (c *Controller) buildInstanceStatus(ctx context.Context, issuer, instanceID, networkKey string) ManifestShadowInstanceStatus {
	diag := c.manifestShadow.getDiag(networkKey)
	summary, err := c.pgStore.GetNetworkInstanceSummary(ctx, issuer, instanceID)
	if err != nil {
		return ManifestShadowInstanceStatus{
			Issuer:               issuer,
			NetworkKey:           networkKey,
			NetworkInstanceID:    instanceID,
			PendingBindings:      diag.pendingBindings,
			AuthorityMemberCount: diag.authorityMemberCount,
			LastPublishElapsedUs: diag.lastPublishElapsedUs,
			LastVerifyOK:         diag.lastVerifyOK,
			LastError:            diag.lastError,
		}
	}
	var pubSeq uint64
	pendingPub := summary.IssuanceSeq == 0 || summary.PublishedInputSeq == nil
	if summary.PublishedInputSeq != nil {
		pubSeq = *summary.PublishedInputSeq
		pendingPub = pubSeq != summary.ShadowInputSeq
	}
	if diag.pendingBindings > 0 || summary.ConflictBlocked {
		pendingPub = true
	}
	return ManifestShadowInstanceStatus{
		Issuer:               summary.Issuer,
		NetworkKey:           summary.NetworkKey,
		NetworkInstanceID:    summary.NetworkInstanceID,
		Revision:             summary.Revision,
		IssuanceSeq:          summary.IssuanceSeq,
		PublishedInputSeq:    pubSeq,
		ShadowInputSeq:       summary.ShadowInputSeq,
		PendingPublication:   pendingPub,
		ConflictBlocked:      summary.ConflictBlocked,
		PendingBindings:      diag.pendingBindings,
		AuthorityMemberCount: diag.authorityMemberCount,
		BoundMemberCount:     summary.BoundMemberCount,
		EnvelopeBytes:        summary.EnvelopeBytes,
		LastPublishElapsedUs: diag.lastPublishElapsedUs,
		LastVerifyOK:         diag.lastVerifyOK,
		LastError:            diag.lastError,
	}
}

func (c *Controller) ManifestShadowStatus(ctx context.Context) ManifestShadowAdminStatus {
	if c.manifestShadow == nil {
		return ManifestShadowAdminStatus{}
	}
	c.manifestShadow.mu.RLock()
	out := ManifestShadowAdminStatus{
		Enabled:           c.pgStore != nil && c.manifestShadow.enabled && c.manifestShadow.issuer != "",
		Issuer:            c.manifestShadow.issuer,
		ActiveKeyID:       c.manifestShadow.keyID,
		SigningConfigured: len(c.manifestShadow.signingKey) == ed25519.PrivateKeySize && c.manifestShadow.keyID != "",
		PullServedCount:   c.manifestShadow.pullServedCount.Load(),
		PullRejectedCount: c.manifestShadow.pullRejectedCount.Load(),
		ConfigError:       c.manifestShadow.configError,
	}
	if c.manifestShadow.allowAllNetworks {
		out.AllowedNetworks = []string{"*"}
	} else if len(c.manifestShadow.allowedNetworks) > 0 {
		out.AllowedNetworks = make([]string, 0, len(c.manifestShadow.allowedNetworks))
		for k := range c.manifestShadow.allowedNetworks {
			out.AllowedNetworks = append(out.AllowedNetworks, k)
		}
		sort.Strings(out.AllowedNetworks)
	}
	if len(c.manifestShadow.trustedKeys) > 0 {
		out.PublicKeys = make(map[string]string, len(c.manifestShadow.trustedKeys))
		for kid, pub := range c.manifestShadow.trustedKeys {
			out.PublicKeys[kid] = hex.EncodeToString(pub)
		}
	}
	issuer := c.manifestShadow.issuer
	c.manifestShadow.mu.RUnlock()

	if c.pgStore != nil && issuer != "" {
		instances, err := c.pgStore.ListActiveNetworkInstances(ctx, issuer)
		if err != nil {
			if out.ConfigError == "" {
				out.ConfigError = err.Error()
			}
			return out
		}
		out.Instances = make([]ManifestShadowInstanceStatus, 0, len(instances))
		for _, inst := range instances {
			out.Instances = append(out.Instances, c.buildInstanceStatus(ctx, issuer, inst.NetworkInstanceID, inst.NetworkKey))
		}
	}
	return out
}

const defaultManifestRenewalScanInterval = 15 * time.Minute

// EnsureManifestRenewedIfHalfLife implements the instance-level serialized
// half-life renewal coordinator (Phase 4 §3.2(1)): both the periodic 15-minute
// scanner and the first half-life ManifestShadowPull / Check-in enter this
// singleflight-serialized check under networkLock(networkKey). Concurrent
// half-life callers coalesce into ONE pure renewal (issuance_seq + 1) whose
// config_payload is byte-identical.
func (c *Controller) EnsureManifestRenewedIfHalfLife(ctx context.Context, networkKey string) (bool, error) {
	if c == nil || c.pgStore == nil || c.manifestShadow == nil || !c.manifestShadow.IsEnabled() {
		return false, nil
	}
	networkKey = strings.TrimSpace(networkKey)
	if networkKey == "" || !c.manifestShadow.AllowsNetwork(networkKey) {
		return false, nil
	}
	mu := c.manifestShadow.networkLock(networkKey)
	mu.Lock()
	defer mu.Unlock()

	nowMs := time.Now().UnixMilli()
	// Fast path: check cached hint validity window first (updated inside this lock).
	c.manifestShadow.hintMu.RLock()
	entry, hasCached := c.manifestShadow.cachedHints[networkKey]
	c.manifestShadow.hintMu.RUnlock()
	if hasCached && entry.hint != nil && entry.issuedAtMs > 0 && entry.expiresAtMs > entry.issuedAtMs {
		halfLifeMs := entry.issuedAtMs + (entry.expiresAtMs-entry.issuedAtMs)/2
		if nowMs < halfLifeMs {
			return false, nil
		}
	}

	issuer := c.manifestShadow.Issuer()
	instanceID, err := c.pgStore.ActiveNetworkInstanceID(ctx, issuer, networkKey)
	if err != nil {
		return false, nil
	}
	_, _, _, wire, err := c.pgStore.ReadPublishedShadowEnvelope(ctx, issuer, instanceID)
	if err != nil || len(wire) == 0 {
		return false, nil
	}
	var signed pb.SignedNetworkManifest
	var manifest pb.NetworkManifest
	if proto.Unmarshal(wire, &signed) != nil || proto.Unmarshal(signed.Payload, &manifest) != nil {
		return false, nil
	}
	if manifest.IssuedAtUnixMs <= 0 || manifest.ExpiresAtUnixMs <= manifest.IssuedAtUnixMs {
		return false, nil
	}
	// Only trigger proactive half-life pure renewal while the current snapshot
	// is still within its valid window; an already-expired or future-issued
	// snapshot must not be silently auto-renewed by a read path.
	if nowMs < manifest.IssuedAtUnixMs || nowMs >= manifest.ExpiresAtUnixMs {
		return false, nil
	}
	halfLifeMs := manifest.IssuedAtUnixMs + (manifest.ExpiresAtUnixMs-manifest.IssuedAtUnixMs)/2
	if nowMs < halfLifeMs {
		return false, nil
	}
	// At or past half-life: check whether renewing would actually advance
	// expires_at_unix_ms (if clamped to earliest member expiry and member expiry
	// hasn't moved, avoid pointless churn).
	effectiveTTL := c.resolveEffectiveManifestTTL(ctx, networkKey, c.manifestShadow.ttl)
	candidateExpMs := time.Now().UTC().Truncate(time.Millisecond).Add(effectiveTTL).UnixMilli()
	if candidateExpMs <= manifest.ExpiresAtUnixMs {
		return false, nil
	}

	_, err = c.reconcileAndPublishShadowLocked(ctx, networkKey, true)
	if err != nil {
		return false, err
	}
	return true, nil
}

// StartManifestRenewalScanner periodically scans active instances every 15 min
// (overridable via SDL_MANIFEST_RENEWAL_SCAN_INTERVAL_SECONDS) and performs
// coalesced instance-level half-life renewals.
func (c *Controller) StartManifestRenewalScanner(ctx context.Context) {
	if c == nil || c.pgStore == nil || c.manifestShadow == nil {
		return
	}
	interval := durationFromEnvSeconds("SDL_MANIFEST_RENEWAL_SCAN_INTERVAL_SECONDS", defaultManifestRenewalScanInterval)
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if !c.manifestShadow.IsEnabled() {
					continue
				}
				scanCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
				instances, err := c.pgStore.ListActiveNetworkInstances(scanCtx, c.manifestShadow.Issuer())
				if err != nil {
					cancel()
					continue
				}
				for _, inst := range instances {
					if !c.manifestShadow.AllowsNetwork(inst.NetworkKey) || inst.ConflictBlocked || inst.IssuanceSeq == 0 {
						continue
					}
					if renewed, rErr := c.EnsureManifestRenewedIfHalfLife(scanCtx, inst.NetworkKey); rErr != nil {
						log.Warnf("manifest half-life scanner renewal failed network=%s err=%v", inst.NetworkKey, rErr)
					} else if renewed {
						log.Infof("manifest half-life scanner renewed network=%s", inst.NetworkKey)
					}
				}
				cancel()
			}
		}
	}()
}
