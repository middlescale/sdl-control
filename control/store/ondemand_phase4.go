package store

import (
	"context"
	"database/sql"
	"strconv"
	"strings"
	"time"
)

type NetworkOnDemandPolicy struct {
	Issuer                 string `json:"issuer,omitempty"`
	NetworkInstanceID      string `json:"network_instance_id,omitempty"`
	NetworkKey             string `json:"network_key"`
	OnDemandControlEnabled bool   `json:"ondemand_control_enabled"`
	SyncPolicyEpoch        uint64 `json:"sync_policy_epoch"`
	ManifestTTLSeconds     int64  `json:"manifest_ttl_seconds"`
	ControlSyncMinSecs     uint32 `json:"control_sync_min_secs"`
	ControlSyncMaxSecs     uint32 `json:"control_sync_max_secs"`
	AuthorityEnabled       bool   `json:"authority_enabled"`
	AutonomousPunchEnabled bool   `json:"autonomous_punch_enabled"`
}

type PublishedManifestHintRow struct {
	Issuer            string
	NetworkInstanceID string
	NetworkKey        string
	Revision          uint64
	IssuanceSeq       uint64
	SyncPolicyEpoch   uint64
}

type MemberCheckinRecord struct {
	DeviceID         string
	LastCapabilities string
	LastCheckinAt    *time.Time
}

func (s *Store) GetNetworkOnDemandPolicy(ctx context.Context, issuer, networkKey string) (NetworkOnDemandPolicy, error) {
	var p NetworkOnDemandPolicy
	var minSecs, maxSecs int64
	err := s.db.QueryRowContext(ctx, `
		SELECT issuer, network_instance_id::text, network_key,
		       ondemand_control_enabled, sync_policy_epoch,
		       manifest_ttl_seconds, control_sync_min_secs, control_sync_max_secs,
		       authority_enabled, autonomous_punch_enabled
		FROM um_network_instances
		WHERE issuer = $1 AND network_key = $2 AND retired_at IS NULL
	`, issuer, networkKey).Scan(
		&p.Issuer, &p.NetworkInstanceID, &p.NetworkKey,
		&p.OnDemandControlEnabled, &p.SyncPolicyEpoch,
		&p.ManifestTTLSeconds, &minSecs, &maxSecs,
		&p.AuthorityEnabled, &p.AutonomousPunchEnabled,
	)
	if err != nil {
		return p, err
	}
	p.ControlSyncMinSecs = uint32(minSecs)
	p.ControlSyncMaxSecs = uint32(maxSecs)
	return p, nil
}

func (s *Store) ListNetworkOnDemandPolicies(ctx context.Context, issuer string) ([]NetworkOnDemandPolicy, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT issuer, network_instance_id::text, network_key,
		       ondemand_control_enabled, sync_policy_epoch,
		       manifest_ttl_seconds, control_sync_min_secs, control_sync_max_secs,
		       authority_enabled, autonomous_punch_enabled
		FROM um_network_instances
		WHERE issuer = $1 AND retired_at IS NULL
		ORDER BY network_key ASC
	`, issuer)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]NetworkOnDemandPolicy, 0)
	for rows.Next() {
		var p NetworkOnDemandPolicy
		var minSecs, maxSecs int64
		if err := rows.Scan(
			&p.Issuer, &p.NetworkInstanceID, &p.NetworkKey,
			&p.OnDemandControlEnabled, &p.SyncPolicyEpoch,
			&p.ManifestTTLSeconds, &minSecs, &maxSecs,
			&p.AuthorityEnabled, &p.AutonomousPunchEnabled,
		); err != nil {
			return nil, err
		}
		p.ControlSyncMinSecs = uint32(minSecs)
		p.ControlSyncMaxSecs = uint32(maxSecs)
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) SetNetworkOnDemandPolicy(
	ctx context.Context,
	issuer, networkKey string,
	enabled bool,
	minSecs, maxSecs uint32,
	manifestTTLSecs int64,
) (NetworkOnDemandPolicy, error) {
	var p NetworkOnDemandPolicy
	var outMin, outMax int64
	err := s.db.QueryRowContext(ctx, `
		UPDATE um_network_instances
		SET ondemand_control_enabled = $3,
		    sync_policy_epoch = sync_policy_epoch + 1,
		    control_sync_min_secs = CASE WHEN $4 > 0 THEN $4 ELSE control_sync_min_secs END,
		    control_sync_max_secs = CASE WHEN $5 > 0 THEN $5 ELSE control_sync_max_secs END,
		    manifest_ttl_seconds = CASE WHEN $6 > 0 THEN $6 ELSE manifest_ttl_seconds END
		WHERE issuer = $1 AND network_key = $2 AND retired_at IS NULL
		RETURNING issuer, network_instance_id::text, network_key,
		          ondemand_control_enabled, sync_policy_epoch,
		          manifest_ttl_seconds, control_sync_min_secs, control_sync_max_secs,
		          authority_enabled, autonomous_punch_enabled
	`, issuer, networkKey, enabled, int64(minSecs), int64(maxSecs), manifestTTLSecs).Scan(
		&p.Issuer, &p.NetworkInstanceID, &p.NetworkKey,
		&p.OnDemandControlEnabled, &p.SyncPolicyEpoch,
		&p.ManifestTTLSeconds, &outMin, &outMax,
		&p.AuthorityEnabled, &p.AutonomousPunchEnabled,
	)
	if err != nil {
		return p, err
	}
	p.ControlSyncMinSecs = uint32(outMin)
	p.ControlSyncMaxSecs = uint32(outMax)
	return p, nil
}

func (s *Store) BumpNetworkSyncPolicyEpoch(ctx context.Context, issuer, networkKey string) (NetworkOnDemandPolicy, error) {
	var p NetworkOnDemandPolicy
	var outMin, outMax int64
	err := s.db.QueryRowContext(ctx, `
		UPDATE um_network_instances
		SET sync_policy_epoch = sync_policy_epoch + 1
		WHERE issuer = $1 AND network_key = $2 AND retired_at IS NULL
		RETURNING issuer, network_instance_id::text, network_key,
		          ondemand_control_enabled, sync_policy_epoch,
		          manifest_ttl_seconds, control_sync_min_secs, control_sync_max_secs,
		          authority_enabled, autonomous_punch_enabled
	`, issuer, networkKey).Scan(
		&p.Issuer, &p.NetworkInstanceID, &p.NetworkKey,
		&p.OnDemandControlEnabled, &p.SyncPolicyEpoch,
		&p.ManifestTTLSeconds, &outMin, &outMax,
		&p.AuthorityEnabled, &p.AutonomousPunchEnabled,
	)
	if err != nil {
		return p, err
	}
	p.ControlSyncMinSecs = uint32(outMin)
	p.ControlSyncMaxSecs = uint32(outMax)
	return p, nil
}

func (s *Store) RecordMemberRegistrationMetadata(
	ctx context.Context,
	issuer, instanceID, deviceID string,
	capabilitiesCSV string,
	checkinAt time.Time,
) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE um_network_members
		SET last_capabilities = $4,
		    last_checkin_at = $5
		WHERE issuer = $1 AND network_instance_id = $2::uuid AND device_id = $3
	`, issuer, instanceID, deviceID, strings.TrimSpace(capabilitiesCSV), checkinAt.UTC())
	return err
}

func (s *Store) RecordMemberCheckinAt(
	ctx context.Context,
	issuer, instanceID, deviceID string,
	checkinAt time.Time,
) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE um_network_members
		SET last_checkin_at = $4
		WHERE issuer = $1 AND network_instance_id = $2::uuid AND device_id = $3
	`, issuer, instanceID, deviceID, checkinAt.UTC())
	return err
}

func (s *Store) ListMemberCheckinsForInstance(
	ctx context.Context,
	issuer, instanceID string,
	now time.Time,
) ([]MemberCheckinRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT device_id, last_capabilities, last_checkin_at
		FROM um_network_members
		WHERE issuer = $1 AND network_instance_id = $2::uuid AND authorized_until > $3
		ORDER BY device_id ASC
	`, issuer, instanceID, now.UTC().Truncate(time.Millisecond))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]MemberCheckinRecord, 0)
	for rows.Next() {
		var rec MemberCheckinRecord
		var checkin sql.NullTime
		if err := rows.Scan(&rec.DeviceID, &rec.LastCapabilities, &checkin); err != nil {
			return nil, err
		}
		if checkin.Valid {
			t := checkin.Time.UTC()
			rec.LastCheckinAt = &t
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *Store) ListActivePublishedManifestHints(ctx context.Context, issuer string) ([]PublishedManifestHintRow, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT issuer, network_instance_id::text, network_key,
		       revision::text, issuance_seq::text, sync_policy_epoch
		FROM um_network_instances
		WHERE issuer = $1
		  AND retired_at IS NULL
		  AND shadow_conflict_at IS NULL
		  AND issuance_seq > 0
		  AND published_input_seq IS NOT NULL
		  AND published_input_seq = shadow_input_seq
		ORDER BY network_key ASC
	`, issuer)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]PublishedManifestHintRow, 0)
	for rows.Next() {
		var r PublishedManifestHintRow
		var revStr, seqStr string
		if err := rows.Scan(&r.Issuer, &r.NetworkInstanceID, &r.NetworkKey, &revStr, &seqStr, &r.SyncPolicyEpoch); err != nil {
			return nil, err
		}
		r.Revision, _ = strconv.ParseUint(revStr, 10, 64)
		r.IssuanceSeq, _ = strconv.ParseUint(seqStr, 10, 64)
		out = append(out, r)
	}
	return out, rows.Err()
}
