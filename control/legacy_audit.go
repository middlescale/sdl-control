package control

import (
	"context"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	LegacyMetricGatewayHMACTicketRejected = "gateway_legacy_hmac_ticket_rejected"
	LegacyMetricCapabilityRejected        = "legacy_capability_rejected"
	LegacyMetricGatewayReportRejected     = "legacy_gateway_report_rejected"
	LegacyMetricRetiredPunchPacketDropped = "retired_punch_packet_dropped"
)

// Required modern client capability set enforced unconditionally in Phase 5 P5-03.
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

// Required modern gateway capability set enforced unconditionally in Phase 5 P5-03.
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

// LegacyRetirementAuditReport in P5-03 is a lightweight diagnostic view of
// in-process legacy rejection counters. Migration readiness computation,
// 5-minute DB flushing, and process-continuity gap tracking are retired per
// Phase 5 §3.1 (historical audit tables are preserved read-only for the 30-day
// 1.1.0 rollback window and never dropped).
type LegacyRetirementAuditReport struct {
	Scope                    string           `json:"scope"`
	NetworkKey               string           `json:"network_key,omitempty"`
	Issuer                   string           `json:"issuer,omitempty"`
	SampledAt                time.Time        `json:"sampled_at"`
	RetirementMode           string           `json:"retirement_mode"`
	AuditCollectionRetired   bool             `json:"audit_collection_retired"`
	LegacyUsageRejected      map[string]int64 `json:"legacy_usage_rejected"`
	ReadyForP502Enforcement  bool             `json:"ready_for_p5_02_enforcement"`
	ReadyForP503CodeRemoval  bool             `json:"ready_for_p5_03_code_removal"`
}

type gwRejectedSnapshot struct {
	runID string
	total int64
}

type legacyAuditManager struct {
	mu          sync.Mutex
	nowFn       func() time.Time
	rejected    map[string]int64              // metric_kind -> cumulative in-process rejected count
	rejectedNet map[string]map[string]int64   // network_key -> metric_kind -> rejected count
	gwLastTotal map[string]gwRejectedSnapshot // gateway_id -> last reported cumulative rejected total
}

func newLegacyAuditManager() *legacyAuditManager {
	return &legacyAuditManager{
		nowFn:       time.Now,
		rejected:    make(map[string]int64),
		rejectedNet: make(map[string]map[string]int64),
		gwLastTotal: make(map[string]gwRejectedSnapshot),
	}
}

func (m *legacyAuditManager) now() time.Time {
	if m == nil {
		return time.Now().UTC()
	}
	m.mu.Lock()
	fn := m.nowFn
	m.mu.Unlock()
	if fn != nil {
		return fn().UTC()
	}
	return time.Now().UTC()
}

func (m *legacyAuditManager) recordRejected(networkKey, metricKind string, count int64) {
	if m == nil || count <= 0 || strings.TrimSpace(metricKind) == "" {
		return
	}
	nk := strings.TrimSpace(networkKey)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rejected[metricKind] += count
	if nk != "" {
		byMetric := m.rejectedNet[nk]
		if byMetric == nil {
			// Bound map cardinality defensively for unauthenticated inputs.
			if len(m.rejectedNet) < legacyRejectMaxTrackedKeys {
				byMetric = make(map[string]int64)
				m.rejectedNet[nk] = byMetric
			}
		}
		if byMetric != nil {
			byMetric[metricKind] += count
		}
	}
}

func (m *legacyAuditManager) snapshotRejected(networkFilter string) map[string]int64 {
	out := make(map[string]int64)
	if m == nil {
		return out
	}
	nf := strings.TrimSpace(networkFilter)
	m.mu.Lock()
	defer m.mu.Unlock()
	if nf == "" {
		for k, v := range m.rejected {
			out[k] = v
		}
		return out
	}
	if byMetric, ok := m.rejectedNet[nf]; ok {
		for k, v := range byMetric {
			out[k] = v
		}
	}
	return out
}

// initLegacyAudit is a no-op in P5-03: legacy usage DB flushing and run/gap
// tracking are retired while existing audit tables remain untouched for 1.1.0 rollback.
func (c *Controller) initLegacyAudit() {}

// closeLegacyAudit is a no-op in P5-03.
func (c *Controller) closeLegacyAudit() {}

func (c *Controller) recordGatewayLegacyRejectedInMemory(gatewayID, runID string, total int64) {
	if c == nil || c.legacyAudit == nil || total <= 0 {
		return
	}
	gwID := strings.TrimSpace(gatewayID)
	runID = strings.TrimSpace(runID)
	if gwID == "" || runID == "" {
		return
	}
	c.legacyAudit.mu.Lock()
	prev, ok := c.legacyAudit.gwLastTotal[gwID]
	var delta int64
	if !ok || prev.runID != runID {
		delta = total
	} else if total > prev.total {
		delta = total - prev.total
	}
	c.legacyAudit.gwLastTotal[gwID] = gwRejectedSnapshot{runID: runID, total: total}
	if delta > 0 {
		c.legacyAudit.rejected[LegacyMetricGatewayHMACTicketRejected] += delta
	}
	c.legacyAudit.mu.Unlock()
}

// RecordRetiredPunchPacketDropped records a dropped legacy Control-coordinated
// punch packet (AppProto 10/11/12/13/14) with rate-limited sampled logging.
func (c *Controller) RecordRetiredPunchPacketDropped(networkKey string, remoteAddr net.Addr, deviceID string) {
	if c == nil {
		return
	}
	nk := strings.TrimSpace(networkKey)
	if nk == "" {
		nk = "__unregistered__"
	}
	c.recordAndCheckLegacyRejection(nk, LegacyMetricRetiredPunchPacketDropped, remoteAddr, deviceID, "retired control punch packet dropped")
}

// LegacyRejectedCount returns the current in-process rejected count for a
// retired protocol metric (e.g., LegacyMetricRetiredPunchPacketDropped).
func (c *Controller) LegacyRejectedCount(metricKind string) int64 {
	if c == nil || c.legacyAudit == nil {
		return 0
	}
	c.legacyAudit.mu.Lock()
	defer c.legacyAudit.mu.Unlock()
	return c.legacyAudit.rejected[metricKind]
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

// GetLegacyRetirementAudit returns lightweight in-process rejection diagnostics
// in P5-03; migration readiness windows and DB audit writes are permanently retired.
func (c *Controller) GetLegacyRetirementAudit(
	_ context.Context,
	req LegacyRetirementAuditRequest,
) (*LegacyRetirementAuditReport, error) {
	netFilter := strings.TrimSpace(req.NetworkKey)
	scope := "global"
	if netFilter != "" {
		scope = "network"
	}
	return &LegacyRetirementAuditReport{
		Scope:                   scope,
		NetworkKey:              netFilter,
		Issuer:                  c.effectiveAuthorityIssuer(),
		SampledAt:               c.legacyAudit.now(),
		RetirementMode:          "modern_only",
		AuditCollectionRetired:  true,
		LegacyUsageRejected:     c.legacyAudit.snapshotRejected(netFilter),
		ReadyForP502Enforcement: false,
		ReadyForP503CodeRemoval: false,
	}, nil
}
