package control

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"sdl-control/control/store"
	"sdl-control/protocol/pb"
)

const (
	// Formal release window minimums (NEVER shortened by --window-hours).
	PilotRequiredReleaseWindowHours  = 48
	GlobalRequiredReleaseWindowHours = 336 // 14 days

	defaultLegacyAuditFlushInterval   = 5 * time.Minute
	defaultLegacyAuditDowntimeGap     = 10 * time.Minute
	defaultGatewayTelemetryMaxStale   = 60 * time.Second
	defaultLegacyAuditDBTimeout       = 3 * time.Second
)

const (
	LegacyMetricPunchStartEmitted          = "punch_start_emitted"
	LegacyMetricDynamicKxServed            = "legacy_dynamic_kx_served"
	LegacyMetricHMACTicketIssued           = "legacy_hmac_ticket_issued"
	LegacyMetricUnsignedRegistration       = "unsigned_registration_accepted"
	LegacyMetricGatewayReportAccepted      = "legacy_gateway_report_accepted"
	LegacyMetricShadowOnlyRegistration     = "shadow_only_registration"
	LegacyMetricGatewayHMACTicketAccepted  = "gateway_legacy_hmac_ticket_accepted"
	LegacyMetricGatewayHMACTicketRejected  = "gateway_legacy_hmac_ticket_rejected"
	LegacyMetricCapabilityRejected         = "legacy_capability_rejected"
	LegacyMetricGatewayReportRejected      = "legacy_gateway_report_rejected"
	LegacyMetricRetiredPunchPacketDropped  = "retired_punch_packet_dropped"
)

// Required modern client capability set enforced in Phase 5 (protocol-level truth).
var requiredModernClientCapabilities = []string{
	ManifestShadowCapability,
	ManifestAuthorityCapability,
	GatewayTicketV2Capability,
	OfflineColdStartCapability,
	PeerHandshakeNoiseXXCapability,
	NoiseOnlyPeerCryptoCapability,
	HRWRendezvousCapability,
	PeerPunchCoordCapability,
	PeerManifestSyncCapability,
	OnDemandControlCapability,
}

// Required modern gateway capability set enforced in Phase 5.
var requiredModernGatewayCapabilities = []string{
	GatewayMgmtStreamCapability,
	GatewayInstanceIsolationCapability,
	GatewayOfflineAuthCapability,
	ManifestNotifyCapability,
}

type LegacyRetirementAuditRequest struct {
	NetworkKey  string
	WindowHours int
}

type UnupgradedDeviceAuditView struct {
	NetworkKey          string     `json:"network_key"`
	DeviceID            string     `json:"device_id"`
	Online              bool       `json:"online"`
	LastCheckinAt       *time.Time `json:"last_checkin_at,omitempty"`
	AuthorizedUntil     time.Time  `json:"authorized_until"`
	CurrentCapabilities []string   `json:"current_capabilities,omitempty"`
	MissingCapabilities []string   `json:"missing_capabilities"`
}

type GatewayTelemetryAuditView struct {
	GatewayRunID              string     `json:"gateway_run_id,omitempty"`
	LegacyScopeActiveSessions int        `json:"legacy_scope_active_sessions"`
	CleanShutdown             bool       `json:"clean_shutdown"`
	LastReportedAt            *time.Time `json:"last_reported_at,omitempty"`
	Fresh                     bool       `json:"fresh"`
	TelemetryComplete         bool       `json:"telemetry_complete"`
}

type UnupgradedGatewayAuditView struct {
	GatewayID                       string                    `json:"gateway_id"`
	Endpoint                        string                    `json:"endpoint,omitempty"`
	Approved                        bool                      `json:"approved"`
	MgmtStreamConnected             bool                      `json:"mgmt_stream_connected"`
	PersistedAuthorizedCapabilities []string                  `json:"persisted_authorized_capabilities,omitempty"`
	LiveMgmtStreamCapabilities      []string                  `json:"live_mgmt_stream_capabilities,omitempty"`
	MissingCapabilities             []string                  `json:"missing_capabilities,omitempty"`
	GatewayTelemetry                GatewayTelemetryAuditView `json:"gateway_telemetry"`
}

type LegacyRetirementAuditReport struct {
	Scope                          string                       `json:"scope"` // "global" or "network"
	NetworkKey                     string                       `json:"network_key,omitempty"`
	Issuer                         string                       `json:"issuer,omitempty"`
	SampledAt                      time.Time                    `json:"sampled_at"`
	QueryWindowHours               int                          `json:"query_window_hours"`
	RequiredReleaseWindowHours     int                          `json:"required_release_window_hours"`
	SyncFlushOK                    bool                         `json:"sync_flush_ok"`
	SyncFlushError                 string                       `json:"sync_flush_error,omitempty"`
	ObservationStartedAt           *time.Time                   `json:"observation_started_at,omitempty"`
	EffectiveObservationStart      *time.Time                   `json:"effective_observation_start,omitempty"`
	ObservedContinuousHours        float64                      `json:"observed_continuous_hours"`
	ObservationGaps                []store.LegacyAuditGapRecord `json:"observation_gaps,omitempty"`
	ObservationComplete            bool                         `json:"observation_complete"`
	AllStrictGatesActive           bool                         `json:"all_strict_gates_active"`
	StrictGatesActivatedAt         *time.Time                   `json:"strict_gates_activated_at,omitempty"`
	ModernOnlyObservationStartedAt *time.Time                   `json:"modern_only_observation_started_at,omitempty"`
	EffectiveWindowStart           *time.Time                   `json:"effective_window_start,omitempty"`
	ModernOnlyObservedHours        float64                      `json:"modern_only_observed_hours"`
	ModernOnlyObservationComplete  bool                         `json:"modern_only_observation_complete"`
	PilotModernOnlyReady           *bool                        `json:"pilot_modern_only_ready,omitempty"`
	GatewayTelemetryComplete       bool                         `json:"gateway_telemetry_complete"`
	UnprovisionedNetworks          []string                     `json:"unprovisioned_networks,omitempty"`
	NetworksNotAuthority           []string                     `json:"networks_not_authority,omitempty"`
	NetworksAllowingLegacyTickets  []string                     `json:"networks_allowing_legacy_tickets,omitempty"`
	NetworksNotAutonomousPunch     []string                     `json:"networks_not_autonomous_punch,omitempty"`
	NetworksNotModernOnly          []string                     `json:"networks_not_modern_only,omitempty"`
	UnupgradedDevices              []UnupgradedDeviceAuditView  `json:"unupgraded_devices,omitempty"`
	UnupgradedGateways             []UnupgradedGatewayAuditView `json:"unupgraded_gateways,omitempty"`
	LegacyUsageUsed                map[string]int64             `json:"legacy_usage_used"`
	LegacyUsageObserved            map[string]int64             `json:"legacy_usage_observed"`
	LegacyUsageRejected            map[string]int64             `json:"legacy_usage_rejected"`
	ReadyForP502Enforcement        bool                         `json:"ready_for_p5_02_enforcement"`
	P502BlockingReasons            []string                     `json:"p5_02_blocking_reasons,omitempty"`
	ReadyForP503CodeRemoval        bool                         `json:"ready_for_p5_03_code_removal"`
	P503BlockingReasons            []string                     `json:"p5_03_blocking_reasons,omitempty"`
}

type legacyDeltaKey struct {
	bucketHour  int64
	networkKey  string
	metricKind  string
	disposition string
}

type legacyDeltaVal struct {
	count      int64
	lastSeenAt time.Time
}

type legacyAuditManager struct {
	// flushMu serializes "drain pending -> DB flush or restore" so concurrent
	// periodic and synchronous flushes never let an audit query race past an
	// uncommitted in-flight batch. Lock order is strictly flushMu -> mu;
	// event recording only takes mu and never blocks on DB I/O.
	flushMu          sync.Mutex
	mu               sync.Mutex
	runID            string
	runStarted       bool
	pending          map[legacyDeltaKey]legacyDeltaVal
	nowFn            func() time.Time
	flushFailFn      func() error
	beforeDBFlushFn  func()
	maxStale         time.Duration
	gapThreshold     time.Duration
	stopCh           chan struct{}
	closed           bool
}

func newLegacyAuditManager() *legacyAuditManager {
	return &legacyAuditManager{
		runID:        generateAuditUUIDv4(),
		pending:      make(map[legacyDeltaKey]legacyDeltaVal),
		nowFn:        time.Now,
		maxStale:     defaultGatewayTelemetryMaxStale,
		gapThreshold: defaultLegacyAuditDowntimeGap,
		stopCh:       make(chan struct{}),
	}
}

func generateAuditUUIDv4() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		now := time.Now().UnixNano()
		for i := 0; i < 8; i++ {
			b[i] = byte(now >> (i * 8))
		}
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func (m *legacyAuditManager) now() time.Time {
	m.mu.Lock()
	fn := m.nowFn
	m.mu.Unlock()
	if fn != nil {
		return fn().UTC()
	}
	return time.Now().UTC()
}

func (m *legacyAuditManager) record(networkKey, metricKind, disposition string, count int64, eventAt time.Time) {
	if count <= 0 || strings.TrimSpace(metricKind) == "" {
		return
	}
	if eventAt.IsZero() {
		eventAt = m.now()
	} else {
		eventAt = eventAt.UTC()
	}
	bucketHour := eventAt.Truncate(time.Hour)
	key := legacyDeltaKey{
		bucketHour:  bucketHour.Unix(),
		networkKey:  strings.TrimSpace(networkKey),
		metricKind:  metricKind,
		disposition: disposition,
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cur := m.pending[key]
	cur.count += count
	if eventAt.After(cur.lastSeenAt) {
		cur.lastSeenAt = eventAt
	}
	m.pending[key] = cur
}

func (m *legacyAuditManager) snapshotPending() []store.LegacyUsageBucketDelta {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.collectPendingLocked(false)
}

func (m *legacyAuditManager) collectPendingLocked(clear bool) []store.LegacyUsageBucketDelta {
	if len(m.pending) == 0 {
		return nil
	}
	out := make([]store.LegacyUsageBucketDelta, 0, len(m.pending))
	for k, v := range m.pending {
		out = append(out, store.LegacyUsageBucketDelta{
			BucketHour:  time.Unix(k.bucketHour, 0).UTC(),
			NetworkKey:  k.networkKey,
			MetricKind:  k.metricKind,
			Disposition: k.disposition,
			Count:       v.count,
			LastSeenAt:  v.lastSeenAt.UTC(),
		})
	}
	if clear {
		m.pending = make(map[legacyDeltaKey]legacyDeltaVal)
	}
	return out
}

func (c *Controller) initLegacyAudit() {
	if c == nil || c.legacyAudit == nil {
		return
	}
	issuer := c.effectiveAuthorityIssuer()
	if c.pgStore != nil && issuer != "" {
		ctx, cancel := context.WithTimeout(context.Background(), defaultLegacyAuditDBTimeout)
		now := c.legacyAudit.now()
		if gap, err := c.pgStore.StartLegacyAuditRun(ctx, issuer, c.legacyAudit.runID, now, c.legacyAudit.gapThreshold); err != nil {
			log.Warnf("legacy audit StartLegacyAuditRun failed: %v", err)
		} else {
			c.legacyAudit.mu.Lock()
			c.legacyAudit.runStarted = true
			c.legacyAudit.mu.Unlock()
			if gap != nil {
				log.Warnf("legacy audit recorded control gap reason=%s start=%s end=%s",
					gap.Reason, gap.GapStart.Format(time.RFC3339), gap.GapEnd.Format(time.RFC3339))
			}
		}
		if _, err := c.pgStore.SyncLegacyGlobalGateState(ctx, issuer, c.allGlobalStrictGatesActive(), now); err != nil {
			log.Warnf("legacy audit SyncLegacyGlobalGateState failed: %v", err)
		}
		cancel()
	}
	go c.runLegacyAuditFlushLoop()
}

func (c *Controller) runLegacyAuditFlushLoop() {
	ticker := time.NewTicker(defaultLegacyAuditFlushInterval)
	defer ticker.Stop()
	for {
		select {
		case <-c.legacyAudit.stopCh:
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), defaultLegacyAuditDBTimeout)
			if err := c.FlushLegacyAudit(ctx, false); err != nil {
				log.Warnf("periodic legacy audit flush failed: %v", err)
			}
			cancel()
		}
	}
}

func (c *Controller) closeLegacyAudit() {
	if c == nil || c.legacyAudit == nil {
		return
	}
	c.legacyAudit.mu.Lock()
	if c.legacyAudit.closed {
		c.legacyAudit.mu.Unlock()
		return
	}
	c.legacyAudit.closed = true
	close(c.legacyAudit.stopCh)
	c.legacyAudit.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), defaultLegacyAuditDBTimeout)
	defer cancel()
	if err := c.FlushLegacyAudit(ctx, true); err != nil {
		log.Warnf("graceful shutdown legacy audit flush failed: %v", err)
	}
}

func (c *Controller) FlushLegacyAudit(ctx context.Context, cleanShutdown bool) error {
	if c == nil || c.legacyAudit == nil || c.pgStore == nil {
		return nil
	}
	issuer := c.effectiveAuthorityIssuer()
	if issuer == "" {
		return nil
	}

	c.legacyAudit.flushMu.Lock()
	defer c.legacyAudit.flushMu.Unlock()

	c.legacyAudit.mu.Lock()
	failFn := c.legacyAudit.flushFailFn
	beforeDBFlushFn := c.legacyAudit.beforeDBFlushFn
	runID := c.legacyAudit.runID
	runStarted := c.legacyAudit.runStarted
	c.legacyAudit.mu.Unlock()
	if failFn != nil {
		if err := failFn(); err != nil {
			return err
		}
	}
	now := c.legacyAudit.now()
	if !runStarted {
		if _, err := c.pgStore.StartLegacyAuditRun(ctx, issuer, runID, now, c.legacyAudit.gapThreshold); err != nil {
			return err
		}
		c.legacyAudit.mu.Lock()
		c.legacyAudit.runStarted = true
		c.legacyAudit.mu.Unlock()
	}

	c.legacyAudit.mu.Lock()
	deltas := c.legacyAudit.collectPendingLocked(true)
	c.legacyAudit.mu.Unlock()

	if beforeDBFlushFn != nil {
		beforeDBFlushFn()
	}

	if err := c.pgStore.FlushLegacyAuditBuckets(ctx, issuer, runID, now, cleanShutdown, deltas); err != nil {
		// Restore unflushed deltas while still holding flushMu so subsequent
		// flushes/reads see the restored batch atomically.
		for _, d := range deltas {
			c.legacyAudit.record(d.NetworkKey, d.MetricKind, d.Disposition, d.Count, d.LastSeenAt)
		}
		return err
	}
	return nil
}

func (c *Controller) RecordLegacyUsage(networkKey, metricKind, disposition string, count int64) {
	if c == nil || c.legacyAudit == nil {
		return
	}
	c.legacyAudit.record(networkKey, metricKind, disposition, count, c.legacyAudit.now())
}

func (c *Controller) allGlobalStrictGatesActive() bool {
	return envBool("SDL_NEW_NETWORKS_MODERN_ONLY") &&
		envBool("SDL_RETIRE_LEGACY_GATEWAY_REPORT") &&
		envBool("SDL_REQUIRE_ALL_NETWORKS_AUTHORITY")
}

func envBool(name string) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(name)))
	return v == "1" || v == "true" || v == "yes"
}

func missingCapabilities(have, required []string) []string {
	set := make(map[string]struct{}, len(have))
	for _, capName := range have {
		trimmed := strings.TrimSpace(capName)
		if trimmed != "" {
			set[trimmed] = struct{}{}
		}
	}
	var missing []string
	for _, req := range required {
		if _, ok := set[req]; !ok {
			missing = append(missing, req)
		}
	}
	return missing
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// GetLegacyRetirementAudit runs a synchronous flush before evaluating formal
// release readiness, merges any unflushed in-memory deltas for diagnostics,
// and enforces hard minimum release windows (48h pilot / 336h global) that
// cannot be shortened by `--window-hours`.
func (c *Controller) GetLegacyRetirementAudit(
	ctx context.Context,
	req LegacyRetirementAuditRequest,
) (*LegacyRetirementAuditReport, error) {
	if c == nil || c.pgStore == nil {
		return nil, fmt.Errorf("legacy retirement audit requires PostgreSQL store")
	}
	issuer := c.effectiveAuthorityIssuer()
	if issuer == "" {
		return nil, fmt.Errorf("authority issuer is not configured")
	}
	now := c.legacyAudit.now()
	netFilter := strings.TrimSpace(req.NetworkKey)
	isPilotScope := netFilter != ""

	requiredHours := GlobalRequiredReleaseWindowHours
	scope := "global"
	if isPilotScope {
		requiredHours = PilotRequiredReleaseWindowHours
		scope = "network"
	}
	queryHours := req.WindowHours
	if queryHours <= 0 {
		queryHours = requiredHours
	}

	report := &LegacyRetirementAuditReport{
		Scope:                      scope,
		NetworkKey:                 netFilter,
		Issuer:                     issuer,
		SampledAt:                  now,
		QueryWindowHours:           queryHours,
		RequiredReleaseWindowHours: requiredHours,
		LegacyUsageUsed:            make(map[string]int64),
		LegacyUsageObserved:        make(map[string]int64),
		LegacyUsageRejected:        make(map[string]int64),
	}

	// Sync global strict gate state and synchronously flush pending in-memory
	// deltas BEFORE formal readiness evaluation (fail-closed on flush error).
	gateState, gateErr := c.pgStore.SyncLegacyGlobalGateState(ctx, issuer, c.allGlobalStrictGatesActive(), now)
	if gateErr != nil {
		report.SyncFlushOK = false
		report.SyncFlushError = fmt.Sprintf("sync global gate state: %v", gateErr)
	} else if flushErr := c.FlushLegacyAudit(ctx, false); flushErr != nil {
		report.SyncFlushOK = false
		report.SyncFlushError = flushErr.Error()
	} else {
		report.SyncFlushOK = true
	}
	report.AllStrictGatesActive = gateState.AllStrictGatesActive
	report.StrictGatesActivatedAt = gateState.StrictGatesActivatedAt

	// Load network states and cross-check unprovisioned active certified networks.
	netStates, err := c.pgStore.ListNetworkRetirementStates(ctx, issuer)
	if err != nil {
		return nil, fmt.Errorf("list network retirement states: %w", err)
	}
	provisionedSet := make(map[string]store.NetworkRetirementState, len(netStates))
	for _, st := range netStates {
		provisionedSet[st.NetworkKey] = st
	}
	if !isPilotScope {
		certRefs, err := c.pgStore.ListActiveCertifiedNetworkRefs(ctx, now)
		if err != nil {
			return nil, fmt.Errorf("list active certified networks: %w", err)
		}
		unprovSeen := make(map[string]struct{})
		for _, ref := range certRefs {
			nk := NewNetworkIdentity(ref.GroupName, ref.UserID).Key()
			if _, ok := provisionedSet[nk]; !ok {
				if _, dup := unprovSeen[nk]; !dup {
					unprovSeen[nk] = struct{}{}
					report.UnprovisionedNetworks = append(report.UnprovisionedNetworks, nk)
				}
			}
		}
		sort.Strings(report.UnprovisionedNetworks)
	}

	var targetStates []store.NetworkRetirementState
	if isPilotScope {
		st, ok := provisionedSet[netFilter]
		if !ok {
			report.UnprovisionedNetworks = append(report.UnprovisionedNetworks, netFilter)
		} else {
			targetStates = append(targetStates, st)
		}
	} else {
		targetStates = netStates
	}

	for _, st := range targetStates {
		if !st.AuthorityEnabled {
			report.NetworksNotAuthority = append(report.NetworksNotAuthority, st.NetworkKey)
		}
		if st.LegacyTicketsAllowed {
			report.NetworksAllowingLegacyTickets = append(report.NetworksAllowingLegacyTickets, st.NetworkKey)
		}
		if !st.AutonomousPunchEnabled {
			report.NetworksNotAutonomousPunch = append(report.NetworksNotAutonomousPunch, st.NetworkKey)
		}
		if st.RetirementMode != store.RetirementModeModernOnly {
			report.NetworksNotModernOnly = append(report.NetworksNotModernOnly, st.NetworkKey)
		}
	}

	// Build online device lookup for visibility in unupgraded_devices.
	onlineDevices := make(map[string]bool)
	c.nc.forEachVirtualNetworkRead(netFilter, func(key string, network *NetworkInfo) bool {
		for _, cl := range network.Clients {
			if cl.ControlOnline {
				onlineDevices[key+"|"+cl.DeviceId] = true
			}
		}
		return true
	})

	members, err := c.pgStore.ListActiveMemberCapabilities(ctx, issuer, netFilter, now)
	if err != nil {
		return nil, fmt.Errorf("list active member capabilities: %w", err)
	}
	for _, m := range members {
		caps := splitCSV(m.LastCapabilities)
		missing := missingCapabilities(caps, requiredModernClientCapabilities)
		if len(missing) > 0 {
			report.UnupgradedDevices = append(report.UnupgradedDevices, UnupgradedDeviceAuditView{
				NetworkKey:          m.NetworkKey,
				DeviceID:            m.DeviceID,
				Online:              onlineDevices[m.NetworkKey+"|"+m.DeviceID],
				LastCheckinAt:       m.LastCheckinAt,
				AuthorizedUntil:     m.AuthorizedUntil,
				CurrentCapabilities: caps,
				MissingCapabilities: missing,
			})
		}
	}

	// Dual-dimension Gateway audit: persisted um_gateway_authorizations vs live mgmt_stream + freshness.
	gwRows, err := c.pgStore.ListGatewayAuthorizationsAndTelemetry(ctx, issuer)
	if err != nil {
		return nil, fmt.Errorf("list gateway authorizations and telemetry: %w", err)
	}
	liveGwCaps := make(map[string][]string)
	liveGwConnected := make(map[string]bool)
	for _, gw := range c.ListGateways() {
		if gw.MgmtStreamConnected {
			liveGwConnected[gw.GatewayID] = true
			liveGwCaps[gw.GatewayID] = append([]string(nil), gw.Capabilities...)
		}
	}
	liveGwKinds := c.liveGatewayChannelKinds()

	gwTelemetryComplete := true
	maxStale := c.legacyAudit.maxStale
	for _, row := range gwRows {
		if !row.Approved || row.RevokedAt != nil {
			continue
		}
		reqGwCaps := append([]string(nil), requiredModernGatewayCapabilities...)
		if isUDPGatewayForAudit(liveGwKinds[row.GatewayID], row) {
			reqGwCaps = append(reqGwCaps, capabilityGatewayUDPV2, "gateway_observed_addr_v1")
		}
		persistedMissing := missingCapabilities(row.PersistedCapabilities, reqGwCaps)
		liveCaps := liveGwCaps[row.GatewayID]
		connected := liveGwConnected[row.GatewayID]
		var liveMissing []string
		if connected {
			liveMissing = missingCapabilities(liveCaps, reqGwCaps)
		} else {
			liveMissing = append([]string(nil), reqGwCaps...)
		}
		// Union of persisted & live missing capabilities for clear reporting.
		missingSet := make(map[string]struct{})
		var combinedMissing []string
		for _, capName := range append(persistedMissing, liveMissing...) {
			if _, ok := missingSet[capName]; !ok {
				missingSet[capName] = struct{}{}
				combinedMissing = append(combinedMissing, capName)
			}
		}
		sort.Strings(combinedMissing)

		fresh := row.LastReportedAt != nil && now.Sub(*row.LastReportedAt) <= maxStale
		telemetryOK := row.TelemetryRunID != "" && fresh && row.LegacyScopeActiveSessions == 0
		if !telemetryOK {
			gwTelemetryComplete = false
		}
		if len(combinedMissing) > 0 || !telemetryOK || !connected {
			report.UnupgradedGateways = append(report.UnupgradedGateways, UnupgradedGatewayAuditView{
				GatewayID:                       row.GatewayID,
				Endpoint:                        row.Endpoint,
				Approved:                        row.Approved,
				MgmtStreamConnected:             connected,
				PersistedAuthorizedCapabilities: row.PersistedCapabilities,
				LiveMgmtStreamCapabilities:      liveCaps,
				MissingCapabilities:             combinedMissing,
				GatewayTelemetry: GatewayTelemetryAuditView{
					GatewayRunID:              row.TelemetryRunID,
					LegacyScopeActiveSessions: row.LegacyScopeActiveSessions,
					CleanShutdown:             row.CleanShutdown,
					LastReportedAt:            row.LastReportedAt,
					Fresh:                     fresh,
					TelemetryComplete:         telemetryOK,
				},
			})
		}
	}
	report.GatewayTelemetryComplete = gwTelemetryComplete

	// Determine earliest observation start and query horizon covering BOTH query window and release window.
	obsStart, err := c.pgStore.EarliestLegacyAuditRunStart(ctx, issuer)
	if err != nil {
		return nil, fmt.Errorf("load earliest legacy audit run: %w", err)
	}
	report.ObservationStartedAt = obsStart

	lookbackHours := queryHours
	if requiredHours > lookbackHours {
		lookbackHours = requiredHours
	}
	loadSince := now.Add(-time.Duration(lookbackHours) * time.Hour)
	if obsStart != nil && obsStart.Before(loadSince) {
		loadSince = *obsStart
	}

	gaps, err := c.pgStore.ListLegacyAuditGaps(ctx, issuer, loadSince)
	if err != nil {
		return nil, fmt.Errorf("list legacy audit gaps: %w", err)
	}
	report.ObservationGaps = gaps

	buckets, err := c.pgStore.ListLegacyUsageBuckets(ctx, issuer, loadSince, netFilter)
	if err != nil {
		return nil, fmt.Errorf("list legacy usage buckets: %w", err)
	}
	// Merge any unflushed in-memory deltas (important if sync flush failed or
	// concurrent events arrived right after flush).
	for _, pending := range c.legacyAudit.snapshotPending() {
		if isPilotScope && pending.NetworkKey != netFilter && pending.NetworkKey != "" && !strings.HasPrefix(pending.NetworkKey, "__gateway__:") {
			continue
		}
		buckets = append(buckets, pending)
	}

	// Aggregate diagnostic query window counters and track latest blocking event timestamps.
	querySince := now.Add(-time.Duration(queryHours) * time.Hour)
	var latestGapEnd time.Time
	for _, g := range gaps {
		if g.GapEnd.After(latestGapEnd) {
			latestGapEnd = g.GapEnd
		}
	}

	var latestP502BlockingEvent time.Time
	var latestP503BlockingEvent time.Time
	for _, b := range buckets {
		if !b.LastSeenAt.Before(querySince) {
			switch b.Disposition {
			case store.LegacyDispositionUsed:
				report.LegacyUsageUsed[b.MetricKind] += b.Count
			case store.LegacyDispositionObserved:
				report.LegacyUsageObserved[b.MetricKind] += b.Count
			case store.LegacyDispositionRejected:
				report.LegacyUsageRejected[b.MetricKind] += b.Count
			}
		}
		if b.Count <= 0 {
			continue
		}
		if b.Disposition == store.LegacyDispositionUsed {
			if b.MetricKind != LegacyMetricDynamicKxServed && b.LastSeenAt.After(latestP502BlockingEvent) {
				latestP502BlockingEvent = b.LastSeenAt
			}
			if b.LastSeenAt.After(latestP503BlockingEvent) {
				latestP503BlockingEvent = b.LastSeenAt
			}
		} else if b.Disposition == store.LegacyDispositionObserved && b.MetricKind == LegacyMetricDynamicKxServed {
			// In ModernOnly, any non-zero legacy_dynamic_kx_served also pushes the P5-03 window.
			if b.LastSeenAt.After(latestP503BlockingEvent) {
				latestP503BlockingEvent = b.LastSeenAt
			}
		}
	}

	// Check counter regression gaps within the required window: marks gateway telemetry untrusted.
	for _, g := range gaps {
		if g.Reason == "gateway_counter_regression" && now.Sub(g.GapEnd) < time.Duration(requiredHours)*time.Hour {
			report.GatewayTelemetryComplete = false
		}
	}

	// Base observation continuity (`P5-01 -> P5-02`) with sliding effective_observation_start.
	requiredDur := time.Duration(requiredHours) * time.Hour
	if obsStart != nil {
		effObs := *obsStart
		if latestGapEnd.After(effObs) {
			effObs = latestGapEnd
		}
		if latestP502BlockingEvent.After(effObs) {
			effObs = latestP502BlockingEvent
		}
		report.EffectiveObservationStart = &effObs
		elapsed := now.Sub(effObs)
		if elapsed < 0 {
			elapsed = 0
		}
		report.ObservedContinuousHours = elapsed.Hours()
		report.ObservationComplete = report.SyncFlushOK && elapsed >= requiredDur
	} else {
		report.ObservationComplete = false
	}

	// Compute P5-02 enforcement readiness (global or pilot scope).
	var p502Blockers []string
	if !report.SyncFlushOK {
		p502Blockers = append(p502Blockers, "sync_flush_failed")
	}
	if !report.ObservationComplete {
		p502Blockers = append(p502Blockers, fmt.Sprintf("observation_window_incomplete_need_%dh", requiredHours))
	}
	if !report.GatewayTelemetryComplete {
		p502Blockers = append(p502Blockers, "gateway_telemetry_incomplete")
	}
	if len(report.UnprovisionedNetworks) > 0 {
		p502Blockers = append(p502Blockers, "unprovisioned_networks_present")
	}
	if len(report.NetworksNotAuthority) > 0 {
		p502Blockers = append(p502Blockers, "networks_not_authority")
	}
	if len(report.NetworksAllowingLegacyTickets) > 0 {
		p502Blockers = append(p502Blockers, "networks_allowing_legacy_tickets")
	}
	if len(report.NetworksNotAutonomousPunch) > 0 {
		p502Blockers = append(p502Blockers, "networks_not_autonomous_punch")
	}
	if len(report.UnupgradedDevices) > 0 {
		p502Blockers = append(p502Blockers, "unupgraded_devices_present")
	}
	if len(report.UnupgradedGateways) > 0 {
		p502Blockers = append(p502Blockers, "unupgraded_gateways_present")
	}
	report.P502BlockingReasons = p502Blockers
	report.ReadyForP502Enforcement = len(p502Blockers) == 0

	// Compute ModernOnly independent continuous window (shared network
	// preconditions for pilot and global; global adds global-only gates on top).
	var modernCommonBlockers []string
	if !report.SyncFlushOK {
		modernCommonBlockers = append(modernCommonBlockers, "sync_flush_failed")
	}
	if !report.GatewayTelemetryComplete {
		modernCommonBlockers = append(modernCommonBlockers, "gateway_telemetry_incomplete")
	}
	if len(report.UnprovisionedNetworks) > 0 {
		modernCommonBlockers = append(modernCommonBlockers, "unprovisioned_networks_present")
	}
	if len(report.NetworksNotAuthority) > 0 {
		modernCommonBlockers = append(modernCommonBlockers, "networks_not_authority")
	}
	if len(report.NetworksAllowingLegacyTickets) > 0 {
		modernCommonBlockers = append(modernCommonBlockers, "networks_allowing_legacy_tickets")
	}
	if len(report.NetworksNotAutonomousPunch) > 0 {
		modernCommonBlockers = append(modernCommonBlockers, "networks_not_autonomous_punch")
	}
	if len(report.NetworksNotModernOnly) > 0 {
		modernCommonBlockers = append(modernCommonBlockers, "networks_not_modern_only")
	}
	if len(report.UnupgradedDevices) > 0 {
		modernCommonBlockers = append(modernCommonBlockers, "unupgraded_devices_present")
	}
	if len(report.UnupgradedGateways) > 0 {
		modernCommonBlockers = append(modernCommonBlockers, "unupgraded_gateways_present")
	}

	var p503Blockers []string
	if isPilotScope {
		p503Blockers = append(p503Blockers, "single_network_scope_cannot_authorize_global_code_removal")
	}
	p503Blockers = append(p503Blockers, modernCommonBlockers...)

	// The ModernOnly observation window can NEVER start before actual audit
	// observation started (obsStart). Without an actual audit start timestamp,
	// neither pilot nor global readiness can be satisfied.
	var modernBase *time.Time
	if obsStart == nil {
		modernCommonBlockers = append(modernCommonBlockers, "observation_start_missing")
		p503Blockers = append(p503Blockers, "observation_start_missing")
	}
	if !isPilotScope && (!report.AllStrictGatesActive || report.StrictGatesActivatedAt == nil) {
		p503Blockers = append(p503Blockers, "global_strict_gates_not_all_active")
	}
	if obsStart != nil && len(targetStates) > 0 && len(report.NetworksNotModernOnly) == 0 {
		base := *obsStart
		if isPilotScope {
			if targetStates[0].RetirementModeChanged.After(base) {
				base = targetStates[0].RetirementModeChanged
			}
			bCopy := base
			modernBase = &bCopy
		} else {
			for _, st := range targetStates {
				if !st.CreatedInModernOnly && st.RetirementModeChanged.After(base) {
					base = st.RetirementModeChanged
				}
			}
			if report.AllStrictGatesActive && report.StrictGatesActivatedAt != nil {
				if report.StrictGatesActivatedAt.After(base) {
					base = *report.StrictGatesActivatedAt
				}
				bCopy := base
				modernBase = &bCopy
			}
		}
	}

	if modernBase != nil {
		report.ModernOnlyObservationStartedAt = modernBase
		effModern := *modernBase
		if latestGapEnd.After(effModern) {
			effModern = latestGapEnd
		}
		if latestP503BlockingEvent.After(effModern) {
			effModern = latestP503BlockingEvent
		}
		report.EffectiveWindowStart = &effModern
		elapsed := now.Sub(effModern)
		if elapsed < 0 {
			elapsed = 0
		}
		report.ModernOnlyObservedHours = elapsed.Hours()
		report.ModernOnlyObservationComplete = report.SyncFlushOK && elapsed >= requiredDur
	}

	if !report.ModernOnlyObservationComplete {
		incompleteReason := fmt.Sprintf("modern_only_observation_incomplete_need_%dh", requiredHours)
		modernCommonBlockers = append(modernCommonBlockers, incompleteReason)
		p503Blockers = append(p503Blockers, incompleteReason)
	}

	if isPilotScope {
		pilotReady := len(modernCommonBlockers) == 0
		report.PilotModernOnlyReady = &pilotReady
		report.ReadyForP503CodeRemoval = false
	} else {
		report.ReadyForP503CodeRemoval = len(p503Blockers) == 0
	}
	report.P503BlockingReasons = p503Blockers
	return report, nil
}

// liveGatewayChannelKinds returns the structured pb.GatewayChannelKind for each
// gateway observed on the live management stream or registered gateway tables,
// avoiding protocol inference from normalized host:port endpoints.
func (c *Controller) liveGatewayChannelKinds() map[string]pb.GatewayChannelKind {
	kinds := make(map[string]pb.GatewayChannelKind)
	c.gatewayMu.RLock()
	for gwID, seen := range c.gatewaySeen {
		for _, ch := range seen.Channels {
			if k := normalizeGatewayChannelKind(ch.GetKind()); k != pb.GatewayChannelKind_GATEWAY_CHANNEL_UNKNOWN {
				kinds[gwID] = k
				break
			}
		}
	}
	for gwID, node := range c.gatewayNodes {
		for _, ch := range node.Channels {
			if k := normalizeGatewayChannelKind(ch.GetKind()); k != pb.GatewayChannelKind_GATEWAY_CHANNEL_UNKNOWN {
				kinds[gwID] = k
				break
			}
		}
	}
	c.gatewayMu.RUnlock()
	if c.gatewayMgmt != nil {
		for _, sess := range c.gatewayMgmt.connectedSessionsSnapshot() {
			if k := normalizeGatewayChannelKind(sess.channel.GetKind()); k != pb.GatewayChannelKind_GATEWAY_CHANNEL_UNKNOWN {
				if _, exists := kinds[sess.gatewayID]; !exists {
					kinds[sess.gatewayID] = k
				}
			}
		}
	}
	return kinds
}

// isUDPGatewayForAudit determines whether a gateway requires UDP-specific
// capabilities (gateway_udp_v2, gateway_observed_addr_v1) using structured
// GatewayChannel.kind first, falling back to persisted UDP key/capability
// metadata only when no live channel kind is known (e.g. gateway offline).
func isUDPGatewayForAudit(
	liveKind pb.GatewayChannelKind,
	row store.GatewayAuthorizationTelemetryRow,
) bool {
	if liveKind != pb.GatewayChannelKind_GATEWAY_CHANNEL_UNKNOWN {
		return liveKind == pb.GatewayChannelKind_GATEWAY_CHANNEL_UDP
	}
	return len(row.UDPPublicKey) > 0 ||
		strings.TrimSpace(row.UDPKeyID) != "" ||
		hasCapability(row.PersistedCapabilities, capabilityGatewayUDPV2)
}
