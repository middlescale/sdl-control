package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	RetirementModeCompatible    = "compatible"
	RetirementModeRequireModern = "require_modern"
	RetirementModeModernOnly    = "modern_only"

	LegacyDispositionUsed     = "used"
	LegacyDispositionObserved = "observed"
	LegacyDispositionRejected = "rejected"
)

type LegacyUsageBucketDelta struct {
	BucketHour  time.Time
	NetworkKey  string
	MetricKind  string
	Disposition string
	Count       int64
	LastSeenAt  time.Time
}

type LegacyAuditGapRecord struct {
	ID       int64     `json:"id,omitempty"`
	Scope    string    `json:"scope"`
	GapStart time.Time `json:"gap_start"`
	GapEnd   time.Time `json:"gap_end"`
	Reason   string    `json:"reason"`
}

type LegacyGlobalGateState struct {
	Issuer                 string     `json:"issuer"`
	AllStrictGatesActive   bool       `json:"all_strict_gates_active"`
	StrictGatesActivatedAt *time.Time `json:"strict_gates_activated_at,omitempty"`
	UpdatedAt              time.Time  `json:"updated_at"`
}

var ErrRetirementModeConflict = errors.New("retirement_mode transition conflict: network state changed concurrently; retry")

type NetworkRetirementState struct {
	Issuer                 string    `json:"issuer"`
	NetworkInstanceID      string    `json:"network_instance_id"`
	NetworkKey             string    `json:"network_key"`
	AuthorityEnabled       bool      `json:"authority_enabled"`
	LegacyTicketsAllowed   bool      `json:"legacy_tickets_allowed"`
	AutonomousPunchEnabled bool      `json:"autonomous_punch_enabled"`
	OnDemandControlEnabled bool      `json:"ondemand_control_enabled"`
	RetirementMode         string    `json:"retirement_mode"`
	RetirementModeChanged  time.Time `json:"retirement_mode_changed_at"`
	CreatedInModernOnly    bool      `json:"created_in_modern_only"`
	SyncPolicyEpoch        uint64    `json:"sync_policy_epoch,omitempty"`
}

type ActiveMemberCapabilityRow struct {
	NetworkKey       string
	DeviceID         string
	LastCapabilities string
	LastCheckinAt    *time.Time
	AuthorizedUntil  time.Time
}

type GatewayAuthorizationTelemetryRow struct {
	GatewayID                 string
	Endpoint                  string
	Approved                  bool
	RevokedAt                 *time.Time
	UDPPublicKey              []byte
	UDPKeyID                  string
	PersistedCapabilities     []string
	TelemetryRunID            string
	LastAcceptedTotal         int64
	LastRejectedTotal         int64
	LegacyScopeActiveSessions int
	CleanShutdown             bool
	LastReportedAt            *time.Time
}

type ActiveCertifiedNetworkRef struct {
	GroupName string
	UserID    string
}

type GatewayTelemetryResult struct {
	RecordedGapReason string
	CounterRegression bool
	AcceptedDelta     int64
	RejectedDelta     int64
}

func (s *Store) StartLegacyAuditRun(
	ctx context.Context,
	issuer, runID string,
	now time.Time,
	downtimeGapThreshold time.Duration,
) (*LegacyAuditGapRecord, error) {
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var prevLastFlushed time.Time
	var prevClean bool
	var gap *LegacyAuditGapRecord
	err = tx.QueryRowContext(ctx, `
		SELECT last_flushed_at, clean_shutdown
		FROM um_legacy_audit_runs
		WHERE issuer = $1
		ORDER BY started_at DESC
		LIMIT 1
	`, issuer).Scan(&prevLastFlushed, &prevClean)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("load previous legacy audit run: %w", err)
	}
	if err == nil {
		prevLastFlushed = prevLastFlushed.UTC()
		gapEnd := now
		if gapEnd.Before(prevLastFlushed) {
			gapEnd = prevLastFlushed
		}
		var reason string
		if !prevClean {
			reason = "unclean_shutdown"
		} else if downtimeGapThreshold > 0 && gapEnd.Sub(prevLastFlushed) > downtimeGapThreshold {
			reason = "observation_downtime"
		}
		if reason != "" {
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO um_legacy_audit_gaps (issuer, scope, gap_start, gap_end, reason)
				VALUES ($1, 'control', $2, $3, $4)
			`, issuer, prevLastFlushed, gapEnd, reason); err != nil {
				return nil, fmt.Errorf("record control audit gap: %w", err)
			}
			gap = &LegacyAuditGapRecord{
				Scope:    "control",
				GapStart: prevLastFlushed,
				GapEnd:   gapEnd,
				Reason:   reason,
			}
		}
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO um_legacy_audit_runs (run_id, issuer, started_at, last_flushed_at, clean_shutdown)
		VALUES ($1, $2, $3, $3, FALSE)
	`, runID, issuer, now); err != nil {
		return nil, fmt.Errorf("insert legacy audit run: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return gap, nil
}

func (s *Store) FlushLegacyAuditBuckets(
	ctx context.Context,
	issuer, runID string,
	now time.Time,
	cleanShutdown bool,
	deltas []LegacyUsageBucketDelta,
) error {
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	for _, d := range deltas {
		if d.Count <= 0 {
			continue
		}
		lastSeen := d.LastSeenAt.UTC()
		if lastSeen.IsZero() {
			lastSeen = now
		}
		bucketHour := d.BucketHour.UTC().Truncate(time.Hour)
		if bucketHour.IsZero() {
			bucketHour = lastSeen.Truncate(time.Hour)
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO um_legacy_usage_buckets (
				issuer, bucket_hour, network_key, metric_kind, disposition, count, last_seen_at
			)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (issuer, bucket_hour, network_key, metric_kind, disposition)
			DO UPDATE SET
				count = um_legacy_usage_buckets.count + EXCLUDED.count,
				last_seen_at = GREATEST(um_legacy_usage_buckets.last_seen_at, EXCLUDED.last_seen_at)
		`, issuer, bucketHour, d.NetworkKey, d.MetricKind, d.Disposition, d.Count, lastSeen); err != nil {
			return fmt.Errorf("upsert legacy usage bucket (%s/%s): %w", d.MetricKind, d.Disposition, err)
		}
	}

	if cleanShutdown {
		if _, err := tx.ExecContext(ctx, `
			UPDATE um_legacy_audit_runs
			SET last_flushed_at = GREATEST(last_flushed_at, $2),
			    ended_at = $2,
			    clean_shutdown = TRUE
			WHERE run_id = $1
		`, runID, now); err != nil {
			return fmt.Errorf("finalize legacy audit run: %w", err)
		}
	} else {
		if _, err := tx.ExecContext(ctx, `
			UPDATE um_legacy_audit_runs
			SET last_flushed_at = GREATEST(last_flushed_at, $2)
			WHERE run_id = $1
		`, runID, now); err != nil {
			return fmt.Errorf("advance legacy audit run flush time: %w", err)
		}
	}
	return tx.Commit()
}

func (s *Store) RecordGatewayLegacyTelemetry(
	ctx context.Context,
	issuer, gatewayID, runID string,
	acceptedTotal, rejectedTotal int64,
	activeLegacySessions int,
	finalReport bool,
	now time.Time,
	gapThreshold time.Duration,
) (GatewayTelemetryResult, error) {
	var out GatewayTelemetryResult
	if strings.TrimSpace(issuer) == "" || strings.TrimSpace(gatewayID) == "" || strings.TrimSpace(runID) == "" {
		return out, nil
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()

	var prevRunID string
	var prevAccepted, prevRejected int64
	var prevClean bool
	var prevReportedAt time.Time
	err = tx.QueryRowContext(ctx, `
		SELECT gateway_run_id, last_accepted_total, last_rejected_total, clean_shutdown, last_reported_at
		FROM um_gateway_legacy_telemetry
		WHERE issuer = $1 AND gateway_id = $2
		FOR UPDATE
	`, issuer, gatewayID).Scan(&prevRunID, &prevAccepted, &prevRejected, &prevClean, &prevReportedAt)
	hasPrev := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return out, fmt.Errorf("load gateway legacy telemetry: %w", err)
	}

	scope := "gateway:" + gatewayID
	networkKey := "__gateway__:" + gatewayID
	bucketHour := now.Truncate(time.Hour)

	insertGap := func(start, end time.Time, reason string) error {
		if end.Before(start) {
			end = start
		}
		if _, gErr := tx.ExecContext(ctx, `
			INSERT INTO um_legacy_audit_gaps (issuer, scope, gap_start, gap_end, reason)
			VALUES ($1, $2, $3, $4, $5)
		`, issuer, scope, start.UTC(), end.UTC(), reason); gErr != nil {
			return fmt.Errorf("insert gateway audit gap: %w", gErr)
		}
		out.RecordedGapReason = reason
		return nil
	}

	if !hasPrev {
		out.AcceptedDelta = acceptedTotal
		out.RejectedDelta = rejectedTotal
	} else if prevRunID == runID {
		prevReportedAt = prevReportedAt.UTC()
		if acceptedTotal > prevAccepted {
			out.AcceptedDelta = acceptedTotal - prevAccepted
		}
		if rejectedTotal > prevRejected {
			out.RejectedDelta = rejectedTotal - prevRejected
		}
		if acceptedTotal < prevAccepted || rejectedTotal < prevRejected {
			// Counter regression on the SAME gateway_run_id: never silently ignore,
			// while still accounting for any positive delta on the other counter.
			out.CounterRegression = true
			if err := insertGap(prevReportedAt, now, "gateway_counter_regression"); err != nil {
				return out, err
			}
		} else if gapThreshold > 0 && now.Sub(prevReportedAt) > gapThreshold {
			if err := insertGap(prevReportedAt, now, "gateway_telemetry_gap"); err != nil {
				return out, err
			}
		}
	} else {
		// Different gateway_run_id: Gateway restarted.
		prevReportedAt = prevReportedAt.UTC()
		out.AcceptedDelta = acceptedTotal
		out.RejectedDelta = rejectedTotal
		if !prevClean {
			if err := insertGap(prevReportedAt, now, "gateway_unclean_restart"); err != nil {
				return out, err
			}
		} else if gapThreshold > 0 && now.Sub(prevReportedAt) > gapThreshold {
			if err := insertGap(prevReportedAt, now, "gateway_telemetry_gap"); err != nil {
				return out, err
			}
		}
	}

	upsertBucket := func(metricKind, disposition string, delta int64) error {
		if delta <= 0 {
			return nil
		}
		_, uErr := tx.ExecContext(ctx, `
			INSERT INTO um_legacy_usage_buckets (
				issuer, bucket_hour, network_key, metric_kind, disposition, count, last_seen_at
			)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (issuer, bucket_hour, network_key, metric_kind, disposition)
			DO UPDATE SET
				count = um_legacy_usage_buckets.count + EXCLUDED.count,
				last_seen_at = GREATEST(um_legacy_usage_buckets.last_seen_at, EXCLUDED.last_seen_at)
		`, issuer, bucketHour, networkKey, metricKind, disposition, delta, now)
		return uErr
	}
	if err := upsertBucket("gateway_legacy_hmac_ticket_accepted", LegacyDispositionUsed, out.AcceptedDelta); err != nil {
		return out, fmt.Errorf("upsert gateway accepted bucket: %w", err)
	}
	if err := upsertBucket("gateway_legacy_hmac_ticket_rejected", LegacyDispositionRejected, out.RejectedDelta); err != nil {
		return out, fmt.Errorf("upsert gateway rejected bucket: %w", err)
	}

	persistedAccepted := acceptedTotal
	persistedRejected := rejectedTotal
	if hasPrev && prevRunID == runID {
		if prevAccepted > persistedAccepted {
			persistedAccepted = prevAccepted
		}
		if prevRejected > persistedRejected {
			persistedRejected = prevRejected
		}
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO um_gateway_legacy_telemetry (
			issuer, gateway_id, gateway_run_id, last_accepted_total, last_rejected_total,
			legacy_scope_active_sessions, clean_shutdown, last_reported_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (issuer, gateway_id)
		DO UPDATE SET
			gateway_run_id = EXCLUDED.gateway_run_id,
			last_accepted_total = EXCLUDED.last_accepted_total,
			last_rejected_total = EXCLUDED.last_rejected_total,
			legacy_scope_active_sessions = EXCLUDED.legacy_scope_active_sessions,
			clean_shutdown = EXCLUDED.clean_shutdown,
			last_reported_at = EXCLUDED.last_reported_at
	`, issuer, gatewayID, runID, persistedAccepted, persistedRejected, activeLegacySessions, finalReport, now); err != nil {
		return out, fmt.Errorf("upsert gateway legacy telemetry: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return out, err
	}
	return out, nil
}

func (s *Store) SyncLegacyGlobalGateState(
	ctx context.Context,
	issuer string,
	allStrictGatesActive bool,
	now time.Time,
) (LegacyGlobalGateState, error) {
	now = now.UTC()
	var st LegacyGlobalGateState
	st.Issuer = issuer
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return st, err
	}
	defer tx.Rollback()

	var prevActive bool
	var prevActivated sql.NullTime
	err = tx.QueryRowContext(ctx, `
		SELECT all_strict_gates_active, strict_gates_activated_at
		FROM um_legacy_global_gate_state
		WHERE issuer = $1
		FOR UPDATE
	`, issuer).Scan(&prevActive, &prevActivated)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return st, err
	}

	var nextActivated sql.NullTime
	if allStrictGatesActive {
		if prevActive && prevActivated.Valid {
			nextActivated = prevActivated
		} else {
			nextActivated = sql.NullTime{Time: now, Valid: true}
		}
	} else {
		nextActivated = sql.NullTime{Valid: false}
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO um_legacy_global_gate_state (issuer, all_strict_gates_active, strict_gates_activated_at, updated_at)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (issuer)
		DO UPDATE SET
			all_strict_gates_active = EXCLUDED.all_strict_gates_active,
			strict_gates_activated_at = EXCLUDED.strict_gates_activated_at,
			updated_at = EXCLUDED.updated_at
	`, issuer, allStrictGatesActive, nextActivated, now); err != nil {
		return st, err
	}
	if err := tx.Commit(); err != nil {
		return st, err
	}
	st.AllStrictGatesActive = allStrictGatesActive
	st.UpdatedAt = now
	if nextActivated.Valid {
		t := nextActivated.Time.UTC()
		st.StrictGatesActivatedAt = &t
	}
	return st, nil
}

func (s *Store) GetLegacyGlobalGateState(ctx context.Context, issuer string) (LegacyGlobalGateState, error) {
	var st LegacyGlobalGateState
	st.Issuer = issuer
	var activated sql.NullTime
	err := s.db.QueryRowContext(ctx, `
		SELECT all_strict_gates_active, strict_gates_activated_at, updated_at
		FROM um_legacy_global_gate_state
		WHERE issuer = $1
	`, issuer).Scan(&st.AllStrictGatesActive, &activated, &st.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	st.UpdatedAt = st.UpdatedAt.UTC()
	if activated.Valid {
		t := activated.Time.UTC()
		st.StrictGatesActivatedAt = &t
	}
	return st, nil
}

func (s *Store) ListNetworkRetirementStates(ctx context.Context, issuer string) ([]NetworkRetirementState, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT issuer, network_instance_id::text, network_key,
		       authority_enabled, legacy_tickets_allowed,
		       autonomous_punch_enabled, ondemand_control_enabled,
		       retirement_mode, retirement_mode_changed_at, created_in_modern_only,
		       sync_policy_epoch
		FROM um_network_instances
		WHERE issuer = $1 AND retired_at IS NULL
		ORDER BY network_key ASC
	`, issuer)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]NetworkRetirementState, 0)
	for rows.Next() {
		var r NetworkRetirementState
		if err := rows.Scan(
			&r.Issuer, &r.NetworkInstanceID, &r.NetworkKey,
			&r.AuthorityEnabled, &r.LegacyTicketsAllowed,
			&r.AutonomousPunchEnabled, &r.OnDemandControlEnabled,
			&r.RetirementMode, &r.RetirementModeChanged, &r.CreatedInModernOnly,
			&r.SyncPolicyEpoch,
		); err != nil {
			return nil, err
		}
		r.RetirementModeChanged = r.RetirementModeChanged.UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) ListActiveCertifiedNetworkRefs(ctx context.Context, now time.Time) ([]ActiveCertifiedNetworkRef, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT DISTINCT group_name, user_id
		FROM um_certified_devices
		WHERE auth_expire_at > $1
		ORDER BY group_name ASC, user_id ASC
	`, now.UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ActiveCertifiedNetworkRef, 0)
	for rows.Next() {
		var r ActiveCertifiedNetworkRef
		if err := rows.Scan(&r.GroupName, &r.UserID); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) ListActiveMemberCapabilities(
	ctx context.Context,
	issuer, networkKeyFilter string,
	now time.Time,
) ([]ActiveMemberCapabilityRow, error) {
	query := `
		SELECT i.network_key, m.device_id, m.last_capabilities, m.last_checkin_at, m.authorized_until
		FROM um_network_members m
		JOIN um_network_instances i
		  ON i.issuer = m.issuer AND i.network_instance_id = m.network_instance_id
		WHERE m.issuer = $1
		  AND i.retired_at IS NULL
		  AND m.authorized_until > $2
	`
	args := []any{issuer, now.UTC()}
	if strings.TrimSpace(networkKeyFilter) != "" {
		query += ` AND i.network_key = $3`
		args = append(args, strings.TrimSpace(networkKeyFilter))
	}
	query += ` ORDER BY i.network_key ASC, m.device_id ASC`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ActiveMemberCapabilityRow, 0)
	for rows.Next() {
		var r ActiveMemberCapabilityRow
		var lastCheckin sql.NullTime
		if err := rows.Scan(&r.NetworkKey, &r.DeviceID, &r.LastCapabilities, &lastCheckin, &r.AuthorizedUntil); err != nil {
			return nil, err
		}
		r.AuthorizedUntil = r.AuthorizedUntil.UTC()
		if lastCheckin.Valid {
			t := lastCheckin.Time.UTC()
			r.LastCheckinAt = &t
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) ListGatewayAuthorizationsAndTelemetry(
	ctx context.Context,
	issuer string,
) ([]GatewayAuthorizationTelemetryRow, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT a.gateway_id, a.endpoint, a.approved, a.revoked_at,
		       a.udp_public_key, a.udp_key_id, a.capabilities,
		       COALESCE(t.gateway_run_id, ''),
		       COALESCE(t.last_accepted_total, 0),
		       COALESCE(t.last_rejected_total, 0),
		       COALESCE(t.legacy_scope_active_sessions, 0),
		       COALESCE(t.clean_shutdown, FALSE),
		       t.last_reported_at
		FROM um_gateway_authorizations a
		LEFT JOIN um_gateway_legacy_telemetry t
		  ON t.issuer = a.issuer AND t.gateway_id = a.gateway_id
		WHERE a.issuer = $1
		ORDER BY a.gateway_id ASC
	`, issuer)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]GatewayAuthorizationTelemetryRow, 0)
	for rows.Next() {
		var r GatewayAuthorizationTelemetryRow
		var revokedAt sql.NullTime
		var capsJSON []byte
		var lastReported sql.NullTime
		if err := rows.Scan(
			&r.GatewayID, &r.Endpoint, &r.Approved, &revokedAt,
			&r.UDPPublicKey, &r.UDPKeyID, &capsJSON,
			&r.TelemetryRunID, &r.LastAcceptedTotal, &r.LastRejectedTotal,
			&r.LegacyScopeActiveSessions, &r.CleanShutdown, &lastReported,
		); err != nil {
			return nil, err
		}
		if revokedAt.Valid {
			t := revokedAt.Time.UTC()
			r.RevokedAt = &t
		}
		if len(capsJSON) > 0 {
			_ = json.Unmarshal(capsJSON, &r.PersistedCapabilities)
		}
		if lastReported.Valid {
			t := lastReported.Time.UTC()
			r.LastReportedAt = &t
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) EarliestLegacyAuditRunStart(ctx context.Context, issuer string) (*time.Time, error) {
	var started sql.NullTime
	err := s.db.QueryRowContext(ctx, `
		SELECT MIN(started_at)
		FROM um_legacy_audit_runs
		WHERE issuer = $1
	`, issuer).Scan(&started)
	if err != nil {
		return nil, err
	}
	if !started.Valid {
		return nil, nil
	}
	t := started.Time.UTC()
	return &t, nil
}

func (s *Store) ListLegacyAuditGaps(ctx context.Context, issuer string, since time.Time) ([]LegacyAuditGapRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, scope, gap_start, gap_end, reason
		FROM um_legacy_audit_gaps
		WHERE issuer = $1 AND gap_end >= $2
		ORDER BY gap_end ASC, id ASC
	`, issuer, since.UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]LegacyAuditGapRecord, 0)
	for rows.Next() {
		var r LegacyAuditGapRecord
		if err := rows.Scan(&r.ID, &r.Scope, &r.GapStart, &r.GapEnd, &r.Reason); err != nil {
			return nil, err
		}
		r.GapStart = r.GapStart.UTC()
		r.GapEnd = r.GapEnd.UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) ListLegacyUsageBuckets(
	ctx context.Context,
	issuer string,
	since time.Time,
	networkKeyFilter string,
) ([]LegacyUsageBucketDelta, error) {
	query := `
		SELECT bucket_hour, network_key, metric_kind, disposition, count, last_seen_at
		FROM um_legacy_usage_buckets
		WHERE issuer = $1 AND last_seen_at >= $2
	`
	args := []any{issuer, since.UTC()}
	if strings.TrimSpace(networkKeyFilter) != "" {
		// In single-network pilot scope, include that network's metrics plus
		// global/gateway telemetry metrics so gateway legacy usage is visible.
		query += ` AND (network_key = $3 OR network_key = '' OR network_key LIKE '__gateway__:%')`
		args = append(args, strings.TrimSpace(networkKeyFilter))
	}
	query += ` ORDER BY bucket_hour ASC`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]LegacyUsageBucketDelta, 0)
	for rows.Next() {
		var r LegacyUsageBucketDelta
		if err := rows.Scan(&r.BucketHour, &r.NetworkKey, &r.MetricKind, &r.Disposition, &r.Count, &r.LastSeenAt); err != nil {
			return nil, err
		}
		r.BucketHour = r.BucketHour.UTC()
		r.LastSeenAt = r.LastSeenAt.UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) GetNetworkRetirementState(ctx context.Context, issuer, networkKey string) (NetworkRetirementState, error) {
	var r NetworkRetirementState
	err := s.db.QueryRowContext(ctx, `
		SELECT issuer, network_instance_id::text, network_key,
		       authority_enabled, legacy_tickets_allowed, autonomous_punch_enabled,
		       ondemand_control_enabled, retirement_mode, retirement_mode_changed_at,
		       created_in_modern_only, sync_policy_epoch
		FROM um_network_instances
		WHERE issuer = $1 AND network_key = $2 AND retired_at IS NULL
	`, issuer, strings.TrimSpace(networkKey)).Scan(
		&r.Issuer, &r.NetworkInstanceID, &r.NetworkKey,
		&r.AuthorityEnabled, &r.LegacyTicketsAllowed, &r.AutonomousPunchEnabled,
		&r.OnDemandControlEnabled, &r.RetirementMode, &r.RetirementModeChanged,
		&r.CreatedInModernOnly, &r.SyncPolicyEpoch,
	)
	if err != nil {
		return r, err
	}
	r.RetirementModeChanged = r.RetirementModeChanged.UTC()
	return r, nil
}

// SetNetworkRetirementMode atomically transitions a provisioned network's
// retirement_mode using optimistic CAS on (network_instance_id, retirement_mode,
// sync_policy_epoch) and current prerequisite columns, records
// retirement_mode_changed_at, bumps sync_policy_epoch, and resets
// created_in_modern_only = FALSE whenever rolling back out of modern_only so
// any subsequent re-entry restarts the independent observation window from scratch.
func (s *Store) SetNetworkRetirementMode(
	ctx context.Context,
	issuer, networkKey, expectedInstanceID, expectedMode string,
	expectedSyncPolicyEpoch uint64,
	nextMode string,
	now time.Time,
) (NetworkRetirementState, uint64, error) {
	var r NetworkRetirementState
	var syncEpoch uint64
	now = now.UTC()
	requirePrereqs := nextMode == RetirementModeRequireModern || nextMode == RetirementModeModernOnly
	err := s.db.QueryRowContext(ctx, `
		UPDATE um_network_instances
		SET retirement_mode = $6,
		    retirement_mode_changed_at = $7,
		    sync_policy_epoch = sync_policy_epoch + 1,
		    created_in_modern_only = CASE
		        WHEN $6 <> 'modern_only' THEN FALSE
		        ELSE created_in_modern_only
		    END
		WHERE issuer = $1
		  AND network_key = $2
		  AND network_instance_id = $3
		  AND retired_at IS NULL
		  AND retirement_mode = $4
		  AND sync_policy_epoch = $5
		  AND (
		      NOT $8::boolean
		      OR (authority_enabled = TRUE AND legacy_tickets_allowed = FALSE AND autonomous_punch_enabled = TRUE)
		  )
		RETURNING issuer, network_instance_id::text, network_key,
		          authority_enabled, legacy_tickets_allowed, autonomous_punch_enabled,
		          ondemand_control_enabled, retirement_mode, retirement_mode_changed_at,
		          created_in_modern_only, sync_policy_epoch
	`, issuer, strings.TrimSpace(networkKey), strings.TrimSpace(expectedInstanceID),
		expectedMode, expectedSyncPolicyEpoch, nextMode, now, requirePrereqs).Scan(
		&r.Issuer, &r.NetworkInstanceID, &r.NetworkKey,
		&r.AuthorityEnabled, &r.LegacyTicketsAllowed, &r.AutonomousPunchEnabled,
		&r.OnDemandControlEnabled, &r.RetirementMode, &r.RetirementModeChanged,
		&r.CreatedInModernOnly, &syncEpoch,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return r, 0, ErrRetirementModeConflict
		}
		return r, 0, err
	}
	r.SyncPolicyEpoch = syncEpoch
	r.RetirementModeChanged = r.RetirementModeChanged.UTC()
	return r, syncEpoch, nil
}
