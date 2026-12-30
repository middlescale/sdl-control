package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

var (
	ErrVIPInCooldown    = errors.New("virtual ip is in cooldown")
	ErrVIPAlreadyBound  = errors.New("virtual ip is already bound")
	ErrRebindNotAllowed = errors.New("fixed vip rebind precondition failed")
)

type NetworkAuthorityState struct {
	Issuer                 string
	NetworkInstanceID      string
	NetworkKey             string
	AuthorityEnabled       bool
	LegacyTicketsAllowed   bool
	AuthorityEnabledAt     *time.Time
	AutonomousPunchEnabled bool
	PunchPolicyEpoch       uint64
}

type NetworkPunchPolicy struct {
	Issuer                 string `json:"issuer,omitempty"`
	NetworkInstanceID      string `json:"network_instance_id,omitempty"`
	NetworkKey             string `json:"network_key"`
	AutonomousPunchEnabled bool   `json:"autonomous_punch_enabled"`
	PunchPolicyEpoch       uint64 `json:"punch_policy_epoch"`
}

type PersistedGatewayChannel struct {
	Kind         string `json:"kind"`
	Addr         string `json:"addr"`
	ServerName   string `json:"server_name,omitempty"`
	UDPPublicKey []byte `json:"udp_public_key,omitempty"`
	UDPKeyID     string `json:"udp_key_id,omitempty"`
}

type GatewayAuthorizationRecord struct {
	Issuer            string
	GatewayID         string
	Endpoint          string
	GatewayPubKey     []byte
	UDPPublicKey      []byte
	UDPKeyID          string
	Capabilities      []string
	Channels          []PersistedGatewayChannel
	AuthSeq           uint64
	SignedGatewayAuth []byte
	Approved          bool
	RevokedAt         *time.Time
	UpdatedAt         time.Time
}

type PersistedRevocationRecord struct {
	RevocationSeq      uint64
	Issuer             string
	NetworkInstanceID  string
	Kind               uint32
	DeviceID           string
	DevicePubKey       []byte
	VirtualIP          string
	MinBindingRevision uint64
	GatewayID          string
	EffectiveUntil     time.Time
	SignedRecord       []byte
	CreatedAt          time.Time
}

type GatewayRevocationCursorRecord struct {
	Issuer             string
	GatewayID          string
	AckedRevocationSeq uint64
	AckedBaselineSeq   uint64
	InstanceCursors    map[string]uint64
	AckedAt            time.Time
}

type VIPRebindOperationRecord struct {
	Issuer                string
	NetworkInstanceID     string
	VirtualIP             string
	TargetBindingRevision uint64
	OldDeviceID           string
	OldDevicePubKey       []byte
	NewDeviceID           string
	NewDevicePubKey       []byte
	RevocationSeq         uint64
	RiskUntil             time.Time
	Status                string
	CreatedAt             time.Time
	UpdatedAt             time.Time
}

type PersistedMemberBinding struct {
	DeviceID        string
	VirtualIP       netip.Addr
	DevicePubKey    []byte
	AuthorizedUntil time.Time
	BindingRevision uint64
}

func (s *Store) GetNetworkAuthorityState(ctx context.Context, issuer, networkKey string) (NetworkAuthorityState, error) {
	var st NetworkAuthorityState
	var enabledAt sql.NullTime
	err := s.db.QueryRowContext(ctx, `
		SELECT issuer, network_instance_id::text, network_key, authority_enabled, legacy_tickets_allowed, authority_enabled_at,
		       autonomous_punch_enabled, punch_policy_epoch
		FROM um_network_instances
		WHERE issuer = $1 AND network_key = $2 AND retired_at IS NULL
	`, issuer, networkKey).Scan(
		&st.Issuer, &st.NetworkInstanceID, &st.NetworkKey, &st.AuthorityEnabled, &st.LegacyTicketsAllowed, &enabledAt,
		&st.AutonomousPunchEnabled, &st.PunchPolicyEpoch,
	)
	if err != nil {
		return st, err
	}
	if enabledAt.Valid {
		t := enabledAt.Time.UTC()
		st.AuthorityEnabledAt = &t
	}
	return st, nil
}

func (s *Store) SetNetworkAuthorityMode(ctx context.Context, issuer, networkKey string, authorityEnabled, legacyTicketsAllowed bool) (NetworkAuthorityState, error) {
	var st NetworkAuthorityState
	var enabledAt sql.NullTime
	err := s.db.QueryRowContext(ctx, `
		UPDATE um_network_instances
		SET authority_enabled = $3,
		    legacy_tickets_allowed = $4,
		    authority_enabled_at = CASE WHEN $3 AND authority_enabled_at IS NULL THEN NOW() ELSE authority_enabled_at END
		WHERE issuer = $1 AND network_key = $2 AND retired_at IS NULL
		RETURNING issuer, network_instance_id::text, network_key, authority_enabled, legacy_tickets_allowed, authority_enabled_at,
		          autonomous_punch_enabled, punch_policy_epoch
	`, issuer, networkKey, authorityEnabled, legacyTicketsAllowed).Scan(
		&st.Issuer, &st.NetworkInstanceID, &st.NetworkKey, &st.AuthorityEnabled, &st.LegacyTicketsAllowed, &enabledAt,
		&st.AutonomousPunchEnabled, &st.PunchPolicyEpoch,
	)
	if err != nil {
		return st, err
	}
	if enabledAt.Valid {
		t := enabledAt.Time.UTC()
		st.AuthorityEnabledAt = &t
	}
	return st, nil
}

func (s *Store) GetNetworkPunchPolicy(ctx context.Context, issuer, networkKey string) (NetworkPunchPolicy, error) {
	var p NetworkPunchPolicy
	err := s.db.QueryRowContext(ctx, `
		SELECT issuer, network_instance_id::text, network_key, autonomous_punch_enabled, punch_policy_epoch
		FROM um_network_instances
		WHERE issuer = $1 AND network_key = $2 AND retired_at IS NULL
	`, issuer, networkKey).Scan(&p.Issuer, &p.NetworkInstanceID, &p.NetworkKey, &p.AutonomousPunchEnabled, &p.PunchPolicyEpoch)
	return p, err
}

func (s *Store) SetNetworkAutonomousPunch(ctx context.Context, issuer, networkKey string, enabled bool) (NetworkPunchPolicy, error) {
	var p NetworkPunchPolicy
	err := s.db.QueryRowContext(ctx, `
		UPDATE um_network_instances
		SET autonomous_punch_enabled = $3,
		    punch_policy_epoch = punch_policy_epoch + 1,
		    sync_policy_epoch = sync_policy_epoch + 1
		WHERE issuer = $1 AND network_key = $2 AND retired_at IS NULL
		RETURNING issuer, network_instance_id::text, network_key, autonomous_punch_enabled, punch_policy_epoch
	`, issuer, networkKey, enabled).Scan(&p.Issuer, &p.NetworkInstanceID, &p.NetworkKey, &p.AutonomousPunchEnabled, &p.PunchPolicyEpoch)
	return p, err
}

func (s *Store) ListNetworkPunchPolicies(ctx context.Context, issuer string) ([]NetworkPunchPolicy, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT issuer, network_instance_id::text, network_key, autonomous_punch_enabled, punch_policy_epoch
		FROM um_network_instances
		WHERE issuer = $1 AND retired_at IS NULL
		ORDER BY network_key ASC
	`, issuer)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]NetworkPunchPolicy, 0)
	for rows.Next() {
		var p NetworkPunchPolicy
		if err := rows.Scan(&p.Issuer, &p.NetworkInstanceID, &p.NetworkKey, &p.AutonomousPunchEnabled, &p.PunchPolicyEpoch); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) UpsertGatewayAuthorization(ctx context.Context, rec GatewayAuthorizationRecord) (GatewayAuthorizationRecord, error) {
	if strings.TrimSpace(rec.Issuer) == "" || strings.TrimSpace(rec.GatewayID) == "" || strings.TrimSpace(rec.Endpoint) == "" {
		return GatewayAuthorizationRecord{}, errors.New("issuer, gateway_id and endpoint are required")
	}
	if len(rec.GatewayPubKey) != 0 && len(rec.GatewayPubKey) != 32 {
		return GatewayAuthorizationRecord{}, errors.New("gateway_pub_key must be 32 bytes")
	}
	if len(rec.UDPPublicKey) != 0 && len(rec.UDPPublicKey) != 32 {
		return GatewayAuthorizationRecord{}, errors.New("udp_public_key must be 32 bytes")
	}
	capsJSON, err := json.Marshal(rec.Capabilities)
	if err != nil {
		return GatewayAuthorizationRecord{}, err
	}
	channelsToPersist := rec.Channels
	if channelsToPersist == nil {
		channelsToPersist = []PersistedGatewayChannel{}
	}
	channelsJSON, err := json.Marshal(channelsToPersist)
	if err != nil {
		return GatewayAuthorizationRecord{}, err
	}
	var pubKeyArg, udpPubArg, signedArg any
	if len(rec.GatewayPubKey) == 32 {
		pubKeyArg = rec.GatewayPubKey
	}
	if len(rec.UDPPublicKey) == 32 {
		udpPubArg = rec.UDPPublicKey
	}
	if len(rec.SignedGatewayAuth) > 0 {
		signedArg = rec.SignedGatewayAuth
	}
	var out GatewayAuthorizationRecord
	var capsRaw []byte
	var channelsRaw []byte
	var authSeqStr string
	var revokedAt sql.NullTime
	err = s.db.QueryRowContext(ctx, `
		INSERT INTO um_gateway_authorizations (
			issuer, gateway_id, endpoint, gateway_pub_key, udp_public_key, udp_key_id,
			capabilities, channels, auth_seq, signed_gateway_auth, approved, revoked_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8::jsonb, $9::numeric, $10, $11, $12, NOW())
		ON CONFLICT (issuer, gateway_id) DO UPDATE SET
			endpoint = EXCLUDED.endpoint,
			gateway_pub_key = COALESCE(EXCLUDED.gateway_pub_key, um_gateway_authorizations.gateway_pub_key),
			udp_public_key = COALESCE(EXCLUDED.udp_public_key, um_gateway_authorizations.udp_public_key),
			udp_key_id = CASE WHEN EXCLUDED.udp_key_id <> '' THEN EXCLUDED.udp_key_id ELSE um_gateway_authorizations.udp_key_id END,
			capabilities = EXCLUDED.capabilities,
			channels = CASE WHEN jsonb_array_length(EXCLUDED.channels) > 0 THEN EXCLUDED.channels ELSE um_gateway_authorizations.channels END,
			auth_seq = GREATEST(um_gateway_authorizations.auth_seq, EXCLUDED.auth_seq),
			signed_gateway_auth = COALESCE(EXCLUDED.signed_gateway_auth, um_gateway_authorizations.signed_gateway_auth),
			approved = EXCLUDED.approved,
			revoked_at = EXCLUDED.revoked_at,
			updated_at = NOW()
		RETURNING issuer, gateway_id, endpoint, gateway_pub_key, udp_public_key, udp_key_id,
		          capabilities, channels, auth_seq::text, signed_gateway_auth, approved, revoked_at, updated_at
	`, rec.Issuer, rec.GatewayID, rec.Endpoint, pubKeyArg, udpPubArg, rec.UDPKeyID,
		string(capsJSON), string(channelsJSON), strconv.FormatUint(rec.AuthSeq, 10), signedArg, rec.Approved, rec.RevokedAt).Scan(
		&out.Issuer, &out.GatewayID, &out.Endpoint, &out.GatewayPubKey, &out.UDPPublicKey, &out.UDPKeyID,
		&capsRaw, &channelsRaw, &authSeqStr, &out.SignedGatewayAuth, &out.Approved, &revokedAt, &out.UpdatedAt,
	)
	if err != nil {
		return out, err
	}
	out.AuthSeq, _ = strconv.ParseUint(authSeqStr, 10, 64)
	_ = json.Unmarshal(capsRaw, &out.Capabilities)
	_ = json.Unmarshal(channelsRaw, &out.Channels)
	if revokedAt.Valid {
		t := revokedAt.Time.UTC()
		out.RevokedAt = &t
	}
	return out, nil
}

// UpdateGatewayAuthorizationChannels atomically backfills or updates only the
// persisted channels column for an active, non-revoked authorization matching
// the expected auth_seq. It never touches approved or revoked_at, preventing
// concurrent admin delist/revocation from being overwritten.
func (s *Store) UpdateGatewayAuthorizationChannels(
	ctx context.Context,
	issuer, gatewayID string,
	authSeq uint64,
	channels []PersistedGatewayChannel,
) (bool, error) {
	issuer = strings.TrimSpace(issuer)
	gatewayID = strings.TrimSpace(gatewayID)
	if issuer == "" || gatewayID == "" {
		return false, errors.New("issuer and gateway_id are required")
	}
	if len(channels) == 0 {
		return false, nil
	}
	channelsJSON, err := json.Marshal(channels)
	if err != nil {
		return false, err
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE um_gateway_authorizations
		SET channels = $4::jsonb,
		    updated_at = NOW()
		WHERE issuer = $1
		  AND gateway_id = $2
		  AND auth_seq = $3::numeric
		  AND approved = TRUE
		  AND revoked_at IS NULL
	`, issuer, gatewayID, strconv.FormatUint(authSeq, 10), string(channelsJSON))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// InsertGatewayAuthorizationIfAbsent creates a brand-new approved gateway
// authorization row only if no row exists for (issuer, gateway_id). If a row
// appeared concurrently (including a revoked row), it leaves the existing row
// untouched and returns (false, nil).
func (s *Store) InsertGatewayAuthorizationIfAbsent(ctx context.Context, rec GatewayAuthorizationRecord) (bool, error) {
	if strings.TrimSpace(rec.Issuer) == "" || strings.TrimSpace(rec.GatewayID) == "" || strings.TrimSpace(rec.Endpoint) == "" {
		return false, errors.New("issuer, gateway_id and endpoint are required")
	}
	if len(rec.GatewayPubKey) != 0 && len(rec.GatewayPubKey) != 32 {
		return false, errors.New("gateway_pub_key must be 32 bytes")
	}
	if len(rec.UDPPublicKey) != 0 && len(rec.UDPPublicKey) != 32 {
		return false, errors.New("udp_public_key must be 32 bytes")
	}
	capsJSON, err := json.Marshal(rec.Capabilities)
	if err != nil {
		return false, err
	}
	channelsToPersist := rec.Channels
	if channelsToPersist == nil {
		channelsToPersist = []PersistedGatewayChannel{}
	}
	channelsJSON, err := json.Marshal(channelsToPersist)
	if err != nil {
		return false, err
	}
	var pubKeyArg, udpPubArg, signedArg any
	if len(rec.GatewayPubKey) == 32 {
		pubKeyArg = rec.GatewayPubKey
	}
	if len(rec.UDPPublicKey) == 32 {
		udpPubArg = rec.UDPPublicKey
	}
	if len(rec.SignedGatewayAuth) > 0 {
		signedArg = rec.SignedGatewayAuth
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO um_gateway_authorizations (
			issuer, gateway_id, endpoint, gateway_pub_key, udp_public_key, udp_key_id,
			capabilities, channels, auth_seq, signed_gateway_auth, approved, revoked_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8::jsonb, $9::numeric, $10, $11, $12, NOW())
		ON CONFLICT (issuer, gateway_id) DO NOTHING
	`, strings.TrimSpace(rec.Issuer), strings.TrimSpace(rec.GatewayID), strings.TrimSpace(rec.Endpoint),
		pubKeyArg, udpPubArg, strings.TrimSpace(rec.UDPKeyID),
		string(capsJSON), string(channelsJSON), strconv.FormatUint(rec.AuthSeq, 10), signedArg, rec.Approved, rec.RevokedAt)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// RenewGatewayAuthorization atomically advances an existing active gateway
// authorization from expectedPrevAuthSeq to rec.AuthSeq without touching
// approved or revoked_at. If an admin concurrently revoked/delisted the gateway
// or another writer advanced auth_seq, it returns (false, nil).
func (s *Store) RenewGatewayAuthorization(
	ctx context.Context,
	rec GatewayAuthorizationRecord,
	expectedPrevAuthSeq uint64,
) (bool, error) {
	if strings.TrimSpace(rec.Issuer) == "" || strings.TrimSpace(rec.GatewayID) == "" || strings.TrimSpace(rec.Endpoint) == "" {
		return false, errors.New("issuer, gateway_id and endpoint are required")
	}
	if len(rec.GatewayPubKey) != 0 && len(rec.GatewayPubKey) != 32 {
		return false, errors.New("gateway_pub_key must be 32 bytes")
	}
	if len(rec.UDPPublicKey) != 0 && len(rec.UDPPublicKey) != 32 {
		return false, errors.New("udp_public_key must be 32 bytes")
	}
	capsJSON, err := json.Marshal(rec.Capabilities)
	if err != nil {
		return false, err
	}
	channelsToPersist := rec.Channels
	if channelsToPersist == nil {
		channelsToPersist = []PersistedGatewayChannel{}
	}
	channelsJSON, err := json.Marshal(channelsToPersist)
	if err != nil {
		return false, err
	}
	var pubKeyArg, udpPubArg, signedArg any
	if len(rec.GatewayPubKey) == 32 {
		pubKeyArg = rec.GatewayPubKey
	}
	if len(rec.UDPPublicKey) == 32 {
		udpPubArg = rec.UDPPublicKey
	}
	if len(rec.SignedGatewayAuth) > 0 {
		signedArg = rec.SignedGatewayAuth
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE um_gateway_authorizations
		SET endpoint = $4,
		    gateway_pub_key = COALESCE($5, gateway_pub_key),
		    udp_public_key = COALESCE($6, udp_public_key),
		    udp_key_id = CASE WHEN $7 <> '' THEN $7 ELSE udp_key_id END,
		    capabilities = $8::jsonb,
		    channels = CASE WHEN jsonb_array_length($9::jsonb) > 0 THEN $9::jsonb ELSE channels END,
		    auth_seq = $10::numeric,
		    signed_gateway_auth = COALESCE($11, signed_gateway_auth),
		    updated_at = NOW()
		WHERE issuer = $1
		  AND gateway_id = $2
		  AND auth_seq = $3::numeric
		  AND approved = TRUE
		  AND revoked_at IS NULL
	`, strings.TrimSpace(rec.Issuer), strings.TrimSpace(rec.GatewayID), strconv.FormatUint(expectedPrevAuthSeq, 10),
		strings.TrimSpace(rec.Endpoint), pubKeyArg, udpPubArg, strings.TrimSpace(rec.UDPKeyID),
		string(capsJSON), string(channelsJSON), strconv.FormatUint(rec.AuthSeq, 10), signedArg)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// RevokeGatewayAndRecordRevocation atomically persists a revoked gateway
// authorization tombstone (inserting one when absent so concurrent first-time
// authorization cannot insert an approved row) and, when signFn != nil,
// allocates and inserts the signed gateway revocation record in the same
// database transaction. If any step fails, both writes roll back together.
func (s *Store) RevokeGatewayAndRecordRevocation(
	ctx context.Context,
	issuer, gatewayID, fallbackEndpoint string,
	revokedAt time.Time,
	kind uint32,
	effectiveUntil time.Time,
	signFn func(seq uint64) ([]byte, error),
) (*PersistedRevocationRecord, error) {
	issuer = strings.TrimSpace(issuer)
	gatewayID = strings.TrimSpace(gatewayID)
	if issuer == "" || gatewayID == "" {
		return nil, errors.New("issuer and gateway_id are required")
	}
	endpoint := strings.TrimSpace(fallbackEndpoint)
	if endpoint == "" {
		endpoint = "revoked"
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO um_gateway_authorizations (
			issuer, gateway_id, endpoint, approved, revoked_at, updated_at
		) VALUES ($1, $2, $3, FALSE, $4, NOW())
		ON CONFLICT (issuer, gateway_id) DO UPDATE SET
			approved = FALSE,
			revoked_at = COALESCE(um_gateway_authorizations.revoked_at, EXCLUDED.revoked_at),
			updated_at = NOW()
	`, issuer, gatewayID, endpoint, revokedAt.UTC()); err != nil {
		return nil, err
	}
	var revRec *PersistedRevocationRecord
	if signFn != nil {
		rec, err := insertRevocationTx(
			ctx, tx, issuer, "",
			kind,
			"", nil, "", 0, gatewayID, effectiveUntil, signFn,
		)
		if err != nil {
			return nil, err
		}
		revRec = &rec
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return revRec, nil
}

func (s *Store) GetGatewayAuthorization(ctx context.Context, issuer, gatewayID string) (GatewayAuthorizationRecord, error) {
	var out GatewayAuthorizationRecord
	var capsRaw []byte
	var channelsRaw []byte
	var authSeqStr string
	var revokedAt sql.NullTime
	err := s.db.QueryRowContext(ctx, `
		SELECT issuer, gateway_id, endpoint, gateway_pub_key, udp_public_key, udp_key_id,
		       capabilities, channels, auth_seq::text, signed_gateway_auth, approved, revoked_at, updated_at
		FROM um_gateway_authorizations
		WHERE issuer = $1 AND gateway_id = $2
	`, issuer, gatewayID).Scan(
		&out.Issuer, &out.GatewayID, &out.Endpoint, &out.GatewayPubKey, &out.UDPPublicKey, &out.UDPKeyID,
		&capsRaw, &channelsRaw, &authSeqStr, &out.SignedGatewayAuth, &out.Approved, &revokedAt, &out.UpdatedAt,
	)
	if err != nil {
		return out, err
	}
	out.AuthSeq, _ = strconv.ParseUint(authSeqStr, 10, 64)
	_ = json.Unmarshal(capsRaw, &out.Capabilities)
	_ = json.Unmarshal(channelsRaw, &out.Channels)
	if revokedAt.Valid {
		t := revokedAt.Time.UTC()
		out.RevokedAt = &t
	}
	return out, nil
}

func (s *Store) ListGatewayAuthorizations(ctx context.Context, issuer string) ([]GatewayAuthorizationRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT issuer, gateway_id, endpoint, gateway_pub_key, udp_public_key, udp_key_id,
		       capabilities, channels, auth_seq::text, signed_gateway_auth, approved, revoked_at, updated_at
		FROM um_gateway_authorizations
		WHERE issuer = $1
		ORDER BY gateway_id ASC
	`, issuer)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]GatewayAuthorizationRecord, 0)
	for rows.Next() {
		var rec GatewayAuthorizationRecord
		var capsRaw []byte
		var channelsRaw []byte
		var authSeqStr string
		var revokedAt sql.NullTime
		if err := rows.Scan(
			&rec.Issuer, &rec.GatewayID, &rec.Endpoint, &rec.GatewayPubKey, &rec.UDPPublicKey, &rec.UDPKeyID,
			&capsRaw, &channelsRaw, &authSeqStr, &rec.SignedGatewayAuth, &rec.Approved, &revokedAt, &rec.UpdatedAt,
		); err != nil {
			return nil, err
		}
		rec.AuthSeq, _ = strconv.ParseUint(authSeqStr, 10, 64)
		_ = json.Unmarshal(capsRaw, &rec.Capabilities)
		_ = json.Unmarshal(channelsRaw, &rec.Channels)
		if revokedAt.Valid {
			t := revokedAt.Time.UTC()
			rec.RevokedAt = &t
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// AllocateAndInsertRevocation inserts a revocation record with a newly allocated
// monotonic revocation_seq, calling signFn(seq) inside the transaction so the
// signed payload carries the exact committed sequence number.
func (s *Store) AllocateAndInsertRevocation(
	ctx context.Context,
	issuer string,
	networkInstanceID string,
	kind uint32,
	deviceID string,
	devicePubKey []byte,
	virtualIP string,
	minBindingRevision uint64,
	gatewayID string,
	effectiveUntil time.Time,
	signFn func(seq uint64) ([]byte, error),
) (PersistedRevocationRecord, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return PersistedRevocationRecord{}, err
	}
	defer tx.Rollback()
	rec, err := insertRevocationTx(ctx, tx, issuer, networkInstanceID, kind, deviceID, devicePubKey, virtualIP, minBindingRevision, gatewayID, effectiveUntil, signFn)
	if err != nil {
		return PersistedRevocationRecord{}, err
	}
	if err := tx.Commit(); err != nil {
		return PersistedRevocationRecord{}, err
	}
	return rec, nil
}

func insertRevocationTx(
	ctx context.Context,
	tx *sql.Tx,
	issuer string,
	networkInstanceID string,
	kind uint32,
	deviceID string,
	devicePubKey []byte,
	virtualIP string,
	minBindingRevision uint64,
	gatewayID string,
	effectiveUntil time.Time,
	signFn func(seq uint64) ([]byte, error),
) (PersistedRevocationRecord, error) {
	var seq int64
	if err := tx.QueryRowContext(ctx, `SELECT nextval('um_revocations_revocation_seq_seq')`).Scan(&seq); err != nil {
		return PersistedRevocationRecord{}, err
	}
	if seq <= 0 {
		return PersistedRevocationRecord{}, errors.New("invalid revocation sequence")
	}
	signedRecord, err := signFn(uint64(seq))
	if err != nil {
		return PersistedRevocationRecord{}, err
	}
	if len(signedRecord) == 0 {
		return PersistedRevocationRecord{}, errors.New("signed revocation record is empty")
	}
	var instArg, keyArg, vipArg any
	if strings.TrimSpace(networkInstanceID) != "" {
		instArg = networkInstanceID
	}
	if len(devicePubKey) == 32 {
		keyArg = devicePubKey
	}
	if strings.TrimSpace(virtualIP) != "" {
		vipArg = virtualIP
	}
	var createdAt time.Time
	err = tx.QueryRowContext(ctx, `
		INSERT INTO um_revocations (
			revocation_seq, issuer, network_instance_id, kind, device_id,
			device_pub_key, virtual_ip, min_binding_revision, gateway_id,
			effective_until, signed_record
		) VALUES ($1, $2, $3::uuid, $4, $5, $6, $7::inet, $8::numeric, $9, $10, $11)
		RETURNING created_at
	`, seq, issuer, instArg, kind, deviceID, keyArg, vipArg, strconv.FormatUint(minBindingRevision, 10),
		gatewayID, effectiveUntil.UTC().Truncate(time.Millisecond), signedRecord).Scan(&createdAt)
	if err != nil {
		return PersistedRevocationRecord{}, err
	}
	return PersistedRevocationRecord{
		RevocationSeq:      uint64(seq),
		Issuer:             issuer,
		NetworkInstanceID:  networkInstanceID,
		Kind:               kind,
		DeviceID:           deviceID,
		DevicePubKey:       append([]byte(nil), devicePubKey...),
		VirtualIP:          virtualIP,
		MinBindingRevision: minBindingRevision,
		GatewayID:          gatewayID,
		EffectiveUntil:     effectiveUntil.UTC().Truncate(time.Millisecond),
		SignedRecord:       append([]byte(nil), signedRecord...),
		CreatedAt:          createdAt.UTC(),
	}, nil
}

func (s *Store) GetRevocationBounds(ctx context.Context, issuer string) (minRetained uint64, latestSeq uint64, err error) {
	var minSeq int64
	if err := s.db.QueryRowContext(ctx, `
		SELECT COALESCE((SELECT min_retained_seq FROM um_revocation_retention WHERE issuer = $1), 1)
	`, issuer).Scan(&minSeq); err != nil {
		return 0, 0, err
	}
	var maxSeq int64
	if err := s.db.QueryRowContext(ctx, `
		SELECT COALESCE(MAX(revocation_seq), 0) FROM um_revocations WHERE issuer = $1
	`, issuer).Scan(&maxSeq); err != nil {
		return 0, 0, err
	}
	if minSeq < 1 {
		minSeq = 1
	}
	return uint64(minSeq), uint64(maxSeq), nil
}

func (s *Store) SetRevocationRetentionFloor(ctx context.Context, issuer string, minRetainedSeq uint64) error {
	if minRetainedSeq < 1 {
		minRetainedSeq = 1
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO um_revocation_retention (issuer, min_retained_seq, updated_at)
		VALUES ($1, $2, NOW())
		ON CONFLICT (issuer) DO UPDATE SET
			min_retained_seq = GREATEST(um_revocation_retention.min_retained_seq, EXCLUDED.min_retained_seq),
			updated_at = NOW()
	`, issuer, int64(minRetainedSeq))
	return err
}

func (s *Store) ListRevocationsSince(ctx context.Context, issuer string, afterSeq uint64, limit int) ([]PersistedRevocationRecord, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT revocation_seq, issuer, COALESCE(network_instance_id::text, ''), kind, device_id,
		       device_pub_key, COALESCE(host(virtual_ip), ''), min_binding_revision::text,
		       gateway_id, effective_until, signed_record, created_at
		FROM um_revocations
		WHERE issuer = $1 AND revocation_seq > $2
		ORDER BY revocation_seq ASC
		LIMIT $3
	`, issuer, int64(afterSeq), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanRevocationRows(rows)
}

func (s *Store) ListActiveRevocationBaseline(ctx context.Context, issuer string, now time.Time) ([]PersistedRevocationRecord, uint64, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, 0, err
	}
	defer tx.Rollback()
	var latest int64
	if err := tx.QueryRowContext(ctx, `
		SELECT COALESCE(MAX(revocation_seq), 0) FROM um_revocations WHERE issuer = $1
	`, issuer).Scan(&latest); err != nil {
		return nil, 0, err
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT revocation_seq, issuer, COALESCE(network_instance_id::text, ''), kind, device_id,
		       device_pub_key, COALESCE(host(virtual_ip), ''), min_binding_revision::text,
		       gateway_id, effective_until, signed_record, created_at
		FROM um_revocations
		WHERE issuer = $1 AND effective_until > $2
		ORDER BY revocation_seq ASC
	`, issuer, now.UTC().Truncate(time.Millisecond))
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	records, err := scanRevocationRows(rows)
	if err != nil {
		return nil, 0, err
	}
	return records, uint64(latest), nil
}

func scanRevocationRows(rows *sql.Rows) ([]PersistedRevocationRecord, error) {
	out := make([]PersistedRevocationRecord, 0)
	for rows.Next() {
		var rec PersistedRevocationRecord
		var seq int64
		var kind int16
		var minRevStr string
		if err := rows.Scan(
			&seq, &rec.Issuer, &rec.NetworkInstanceID, &kind, &rec.DeviceID,
			&rec.DevicePubKey, &rec.VirtualIP, &minRevStr,
			&rec.GatewayID, &rec.EffectiveUntil, &rec.SignedRecord, &rec.CreatedAt,
		); err != nil {
			return nil, err
		}
		rec.RevocationSeq = uint64(seq)
		rec.Kind = uint32(kind)
		rec.MinBindingRevision, _ = strconv.ParseUint(minRevStr, 10, 64)
		rec.EffectiveUntil = rec.EffectiveUntil.UTC()
		rec.CreatedAt = rec.CreatedAt.UTC()
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *Store) UpdateGatewayRevocationCursor(ctx context.Context, issuer, gatewayID string, ackedSeq, baselineSeq uint64, instanceCursors map[string]uint64) (GatewayRevocationCursorRecord, error) {
	if instanceCursors == nil {
		instanceCursors = map[string]uint64{}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return GatewayRevocationCursorRecord{}, err
	}
	defer tx.Rollback()

	var existingRaw []byte
	var existingAck, existingBase int64
	err = tx.QueryRowContext(ctx, `
		SELECT acked_revocation_seq, acked_baseline_seq, instance_cursors
		FROM um_gateway_revocation_cursors
		WHERE issuer = $1 AND gateway_id = $2
		FOR UPDATE
	`, issuer, gatewayID).Scan(&existingAck, &existingBase, &existingRaw)
	merged := make(map[string]uint64, len(instanceCursors))
	if err == nil {
		_ = json.Unmarshal(existingRaw, &merged)
		if uint64(existingAck) > ackedSeq {
			ackedSeq = uint64(existingAck)
		}
		if uint64(existingBase) > baselineSeq {
			baselineSeq = uint64(existingBase)
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return GatewayRevocationCursorRecord{}, err
	}
	for k, v := range instanceCursors {
		if v > merged[k] {
			merged[k] = v
		}
	}
	mergedJSON, err := json.Marshal(merged)
	if err != nil {
		return GatewayRevocationCursorRecord{}, err
	}
	var ackedAt time.Time
	err = tx.QueryRowContext(ctx, `
		INSERT INTO um_gateway_revocation_cursors (issuer, gateway_id, acked_revocation_seq, acked_baseline_seq, instance_cursors, acked_at)
		VALUES ($1, $2, $3, $4, $5::jsonb, NOW())
		ON CONFLICT (issuer, gateway_id) DO UPDATE SET
			acked_revocation_seq = GREATEST(um_gateway_revocation_cursors.acked_revocation_seq, EXCLUDED.acked_revocation_seq),
			acked_baseline_seq = GREATEST(um_gateway_revocation_cursors.acked_baseline_seq, EXCLUDED.acked_baseline_seq),
			instance_cursors = EXCLUDED.instance_cursors,
			acked_at = NOW()
		RETURNING acked_at
	`, issuer, gatewayID, int64(ackedSeq), int64(baselineSeq), string(mergedJSON)).Scan(&ackedAt)
	if err != nil {
		return GatewayRevocationCursorRecord{}, err
	}
	// Promote any pending VIP rebind operations whose revocation_seq has now
	// been acknowledged by at least one gateway.
	if _, err := tx.ExecContext(ctx, `
		UPDATE um_vip_rebind_operations
		SET status = 'active', updated_at = NOW()
		WHERE issuer = $1 AND status = 'pending' AND revocation_seq <= $2
	`, issuer, int64(ackedSeq)); err != nil {
		return GatewayRevocationCursorRecord{}, err
	}
	if err := tx.Commit(); err != nil {
		return GatewayRevocationCursorRecord{}, err
	}
	return GatewayRevocationCursorRecord{
		Issuer:             issuer,
		GatewayID:          gatewayID,
		AckedRevocationSeq: ackedSeq,
		AckedBaselineSeq:   baselineSeq,
		InstanceCursors:    merged,
		AckedAt:            ackedAt.UTC(),
	}, nil
}

func (s *Store) GetGatewayRevocationCursor(ctx context.Context, issuer, gatewayID string) (GatewayRevocationCursorRecord, error) {
	var rec GatewayRevocationCursorRecord
	var ack, base int64
	var raw []byte
	err := s.db.QueryRowContext(ctx, `
		SELECT issuer, gateway_id, acked_revocation_seq, acked_baseline_seq, instance_cursors, acked_at
		FROM um_gateway_revocation_cursors
		WHERE issuer = $1 AND gateway_id = $2
	`, issuer, gatewayID).Scan(&rec.Issuer, &rec.GatewayID, &ack, &base, &raw, &rec.AckedAt)
	if err != nil {
		return rec, err
	}
	rec.AckedRevocationSeq = uint64(ack)
	rec.AckedBaselineSeq = uint64(base)
	rec.InstanceCursors = map[string]uint64{}
	_ = json.Unmarshal(raw, &rec.InstanceCursors)
	rec.AckedAt = rec.AckedAt.UTC()
	return rec, nil
}

func (s *Store) ListGatewayRevocationCursors(ctx context.Context, issuer string) (map[string]GatewayRevocationCursorRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT issuer, gateway_id, acked_revocation_seq, acked_baseline_seq, instance_cursors, acked_at
		FROM um_gateway_revocation_cursors
		WHERE issuer = $1
	`, issuer)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]GatewayRevocationCursorRecord)
	for rows.Next() {
		var rec GatewayRevocationCursorRecord
		var ack, base int64
		var raw []byte
		if err := rows.Scan(&rec.Issuer, &rec.GatewayID, &ack, &base, &raw, &rec.AckedAt); err != nil {
			return nil, err
		}
		rec.AckedRevocationSeq = uint64(ack)
		rec.AckedBaselineSeq = uint64(base)
		rec.InstanceCursors = map[string]uint64{}
		_ = json.Unmarshal(raw, &rec.InstanceCursors)
		rec.AckedAt = rec.AckedAt.UTC()
		out[rec.GatewayID] = rec
	}
	return out, rows.Err()
}

func (s *Store) GetMemberBindingByDevice(ctx context.Context, issuer, instanceID, deviceID string) (PersistedMemberBinding, error) {
	var out PersistedMemberBinding
	var ipStr, revStr string
	err := s.db.QueryRowContext(ctx, `
		SELECT device_id, host(virtual_ip), device_pub_key, authorized_until, binding_revision::text
		FROM um_network_members
		WHERE issuer = $1 AND network_instance_id = $2::uuid AND device_id = $3
	`, issuer, instanceID, deviceID).Scan(&out.DeviceID, &ipStr, &out.DevicePubKey, &out.AuthorizedUntil, &revStr)
	if err != nil {
		return out, err
	}
	addr, err := netip.ParseAddr(ipStr)
	if err != nil || !addr.Is4() {
		return out, fmt.Errorf("invalid persisted virtual_ip %q", ipStr)
	}
	out.VirtualIP = addr.Unmap()
	out.AuthorizedUntil = out.AuthorizedUntil.UTC()
	out.BindingRevision, _ = strconv.ParseUint(revStr, 10, 64)
	return out, nil
}

// AllocatePersistentVIP returns the device's already persisted VIP if present,
// or atomically allocates and persists an eligible VIP from candidates while
// respecting active um_network_members and unexpired um_network_retired_bindings.
// Never auto-rebinds an occupied or cooling VIP.
func (s *Store) AllocatePersistentVIP(
	ctx context.Context,
	issuer, instanceID, deviceID string,
	pubKey []byte,
	authorizedUntil time.Time,
	requestedIP netip.Addr,
	allowFallback bool,
	candidates []netip.Addr,
	now time.Time,
) (PersistedMemberBinding, bool, error) {
	if len(pubKey) != 32 {
		return PersistedMemberBinding{}, false, errors.New("device public key must be 32 bytes")
	}
	nowUTC := now.UTC().Truncate(time.Millisecond)
	expiryUTC := authorizedUntil.UTC().Truncate(time.Millisecond)
	if !expiryUTC.After(nowUTC) {
		return PersistedMemberBinding{}, false, errors.New("authorized_until must be in the future")
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return PersistedMemberBinding{}, false, err
	}
	defer tx.Rollback()

	var instRevStr string
	var retiredAt sql.NullTime
	var conflictAt sql.NullTime
	if err := tx.QueryRowContext(ctx, `
		SELECT revision::text, retired_at, shadow_conflict_at
		FROM um_network_instances
		WHERE issuer = $1 AND network_instance_id = $2::uuid
		FOR UPDATE
	`, issuer, instanceID).Scan(&instRevStr, &retiredAt, &conflictAt); err != nil {
		return PersistedMemberBinding{}, false, err
	}
	if retiredAt.Valid {
		return PersistedMemberBinding{}, false, errors.New("network instance is retired")
	}
	if conflictAt.Valid {
		return PersistedMemberBinding{}, false, ErrManifestBindingConflict
	}

	// 1. Existing persistent binding for this device always wins (VIP is stable
	// across offline/sleep/restarts).
	var existing PersistedMemberBinding
	var existIPStr, existRevStr string
	err = tx.QueryRowContext(ctx, `
		SELECT device_id, host(virtual_ip), device_pub_key, authorized_until, binding_revision::text
		FROM um_network_members
		WHERE issuer = $1 AND network_instance_id = $2::uuid AND device_id = $3
		FOR UPDATE
	`, issuer, instanceID, deviceID).Scan(&existing.DeviceID, &existIPStr, &existing.DevicePubKey, &existing.AuthorizedUntil, &existRevStr)
	if err == nil {
		if !bytes.Equal(existing.DevicePubKey, pubKey) {
			return PersistedMemberBinding{}, false, ErrManifestBindingConflict
		}
		addr, _ := netip.ParseAddr(existIPStr)
		existing.VirtualIP = addr.Unmap()
		existing.BindingRevision, _ = strconv.ParseUint(existRevStr, 10, 64)
		if !existing.AuthorizedUntil.UTC().Truncate(time.Millisecond).Equal(expiryUTC) {
			if _, err := tx.ExecContext(ctx, `
				UPDATE um_network_members
				SET authorized_until = $4
				WHERE issuer = $1 AND network_instance_id = $2::uuid AND device_id = $3
			`, issuer, instanceID, deviceID, expiryUTC); err != nil {
				return PersistedMemberBinding{}, false, err
			}
			if _, err := tx.ExecContext(ctx, `
				UPDATE um_network_instances
				SET shadow_input_seq = shadow_input_seq + 1
				WHERE issuer = $1 AND network_instance_id = $2::uuid
			`, issuer, instanceID); err != nil {
				return PersistedMemberBinding{}, false, err
			}
		}
		existing.AuthorizedUntil = expiryUTC
		if err := tx.Commit(); err != nil {
			return PersistedMemberBinding{}, false, err
		}
		return existing, false, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return PersistedMemberBinding{}, false, err
	}

	// 2. Load occupied active VIPs and retired cooldown history for this instance.
	activeVIPs := map[netip.Addr]string{}
	rows, err := tx.QueryContext(ctx, `
		SELECT device_id, host(virtual_ip)
		FROM um_network_members
		WHERE issuer = $1 AND network_instance_id = $2::uuid
	`, issuer, instanceID)
	if err != nil {
		return PersistedMemberBinding{}, false, err
	}
	for rows.Next() {
		var dev, ip string
		if err := rows.Scan(&dev, &ip); err != nil {
			rows.Close()
			return PersistedMemberBinding{}, false, err
		}
		if a, parseErr := netip.ParseAddr(ip); parseErr == nil && a.Is4() {
			activeVIPs[a.Unmap()] = dev
		}
	}
	rows.Close()

	retiredMaxCooldown := map[netip.Addr]time.Time{}
	retRows, err := tx.QueryContext(ctx, `
		SELECT host(virtual_ip), MAX(cooldown_until)
		FROM um_network_retired_bindings
		WHERE issuer = $1 AND network_instance_id = $2::uuid
		GROUP BY virtual_ip
	`, issuer, instanceID)
	if err != nil {
		return PersistedMemberBinding{}, false, err
	}
	for retRows.Next() {
		var ip string
		var until time.Time
		if err := retRows.Scan(&ip, &until); err != nil {
			retRows.Close()
			return PersistedMemberBinding{}, false, err
		}
		if a, parseErr := netip.ParseAddr(ip); parseErr == nil && a.Is4() {
			retiredMaxCooldown[a.Unmap()] = until.UTC()
		}
	}
	retRows.Close()

	var chosen netip.Addr
	if requestedIP.IsValid() && requestedIP.Is4() {
		req := requestedIP.Unmap()
		if _, occ := activeVIPs[req]; occ {
			if !allowFallback {
				return PersistedMemberBinding{}, false, ErrVIPAlreadyBound
			}
		} else if until, hasRet := retiredMaxCooldown[req]; hasRet && until.After(nowUTC) {
			if !allowFallback {
				return PersistedMemberBinding{}, false, ErrVIPInCooldown
			}
		} else {
			chosen = req
		}
	}

	if !chosen.IsValid() {
		// Prefer never-used VIPs first; if none remain, pick oldest-expired retired VIP.
		var oldestExpired netip.Addr
		var oldestExpiredAt time.Time
		for _, cand := range candidates {
			c := cand.Unmap()
			if !c.Is4() {
				continue
			}
			if _, occ := activeVIPs[c]; occ {
				continue
			}
			until, hasRet := retiredMaxCooldown[c]
			if !hasRet {
				chosen = c
				break
			}
			if until.After(nowUTC) {
				continue
			}
			if !oldestExpired.IsValid() || until.Before(oldestExpiredAt) {
				oldestExpired = c
				oldestExpiredAt = until
			}
		}
		if !chosen.IsValid() && oldestExpired.IsValid() {
			chosen = oldestExpired
		}
	}

	if !chosen.IsValid() {
		return PersistedMemberBinding{}, false, errors.New("no eligible virtual ip available in pool")
	}

	instRev, _ := strconv.ParseUint(instRevStr, 10, 64)
	bindingRev := instRev + 1
	if bindingRev == 0 {
		bindingRev = 1
	}
	// Ensure binding_revision exceeds any previous retired binding for this device.
	var maxDevRetStr string
	if err := tx.QueryRowContext(ctx, `
		SELECT COALESCE(MAX(binding_revision), 0)::text
		FROM um_network_retired_bindings
		WHERE issuer = $1 AND network_instance_id = $2::uuid AND device_id = $3
	`, issuer, instanceID, deviceID).Scan(&maxDevRetStr); err != nil {
		return PersistedMemberBinding{}, false, err
	}
	maxDevRet, _ := strconv.ParseUint(maxDevRetStr, 10, 64)
	if bindingRev <= maxDevRet {
		bindingRev = maxDevRet + 1
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO um_network_members (
			issuer, network_instance_id, device_id, virtual_ip, device_pub_key, authorized_until, binding_revision
		) VALUES ($1, $2::uuid, $3, $4::inet, $5, $6, $7::numeric)
	`, issuer, instanceID, deviceID, chosen.String(), pubKey, expiryUTC, strconv.FormatUint(bindingRev, 10)); err != nil {
		return PersistedMemberBinding{}, false, err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE um_network_instances
		SET shadow_input_seq = shadow_input_seq + 1
		WHERE issuer = $1 AND network_instance_id = $2::uuid
	`, issuer, instanceID); err != nil {
		return PersistedMemberBinding{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return PersistedMemberBinding{}, false, err
	}
	return PersistedMemberBinding{
		DeviceID:        deviceID,
		VirtualIP:       chosen,
		DevicePubKey:    append([]byte(nil), pubKey...),
		AuthorizedUntil: expiryUTC,
		BindingRevision: bindingRev,
	}, true, nil
}

// ExecuteFixedVIPRebind atomically rebinds a fixed VIP from oldDeviceID to
// newDeviceID, increments binding_revision to targetRev, retires oldDeviceID
// into um_network_retired_bindings, inserts the signed VIP_REBIND revocation
// record, and records a pending um_vip_rebind_operations row.
func (s *Store) ExecuteFixedVIPRebind(
	ctx context.Context,
	issuer, instanceID string,
	vip netip.Addr,
	newDeviceID string,
	newPubKey []byte,
	newAuthorizedUntil time.Time,
	riskUntil time.Time,
	signRevocationFn func(seq uint64, oldDeviceID string, oldPubKey []byte, targetRev uint64) ([]byte, error),
) (VIPRebindOperationRecord, PersistedRevocationRecord, error) {
	if !vip.Is4() || strings.TrimSpace(newDeviceID) == "" || len(newPubKey) != 32 {
		return VIPRebindOperationRecord{}, PersistedRevocationRecord{}, ErrRebindNotAllowed
	}
	vip4 := vip.Unmap()
	riskUTC := riskUntil.UTC().Truncate(time.Millisecond)
	authUTC := newAuthorizedUntil.UTC().Truncate(time.Millisecond)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return VIPRebindOperationRecord{}, PersistedRevocationRecord{}, err
	}
	defer tx.Rollback()

	var instRevStr string
	var retiredAt sql.NullTime
	if err := tx.QueryRowContext(ctx, `
		SELECT revision::text, retired_at
		FROM um_network_instances
		WHERE issuer = $1 AND network_instance_id = $2::uuid
		FOR UPDATE
	`, issuer, instanceID).Scan(&instRevStr, &retiredAt); err != nil {
		return VIPRebindOperationRecord{}, PersistedRevocationRecord{}, err
	}
	if retiredAt.Valid {
		return VIPRebindOperationRecord{}, PersistedRevocationRecord{}, errors.New("network instance is retired")
	}

	// Locate current owner of vip4 (either active member or most recent retired cooldown owner).
	var oldDeviceID string
	var oldPubKey []byte
	var oldBindingRevStr string
	fromActive := false
	err = tx.QueryRowContext(ctx, `
		SELECT device_id, device_pub_key, binding_revision::text
		FROM um_network_members
		WHERE issuer = $1 AND network_instance_id = $2::uuid AND virtual_ip = $3::inet
		FOR UPDATE
	`, issuer, instanceID, vip4.String()).Scan(&oldDeviceID, &oldPubKey, &oldBindingRevStr)
	if err == nil {
		fromActive = true
	} else if errors.Is(err, sql.ErrNoRows) {
		err = tx.QueryRowContext(ctx, `
			SELECT device_id, device_pub_key, binding_revision::text
			FROM um_network_retired_bindings
			WHERE issuer = $1 AND network_instance_id = $2::uuid AND virtual_ip = $3::inet
			ORDER BY binding_revision DESC
			LIMIT 1
		`, issuer, instanceID, vip4.String()).Scan(&oldDeviceID, &oldPubKey, &oldBindingRevStr)
		if err != nil {
			return VIPRebindOperationRecord{}, PersistedRevocationRecord{}, fmt.Errorf("%w: virtual_ip %s has no prior binding", ErrRebindNotAllowed, vip4.String())
		}
	} else {
		return VIPRebindOperationRecord{}, PersistedRevocationRecord{}, err
	}
	if oldDeviceID == newDeviceID && bytes.Equal(oldPubKey, newPubKey) {
		return VIPRebindOperationRecord{}, PersistedRevocationRecord{}, fmt.Errorf("%w: device already holds %s", ErrRebindNotAllowed, vip4.String())
	}

	// Ensure newDeviceID does not already hold a different active VIP in this instance.
	var newExistingIP string
	err = tx.QueryRowContext(ctx, `
		SELECT host(virtual_ip) FROM um_network_members
		WHERE issuer = $1 AND network_instance_id = $2::uuid AND device_id = $3
	`, issuer, instanceID, newDeviceID).Scan(&newExistingIP)
	if err == nil {
		return VIPRebindOperationRecord{}, PersistedRevocationRecord{}, fmt.Errorf("%w: target device %s already bound to %s", ErrRebindNotAllowed, newDeviceID, newExistingIP)
	} else if !errors.Is(err, sql.ErrNoRows) {
		return VIPRebindOperationRecord{}, PersistedRevocationRecord{}, err
	}

	instRev, _ := strconv.ParseUint(instRevStr, 10, 64)
	oldBindingRev, _ := strconv.ParseUint(oldBindingRevStr, 10, 64)
	var maxBindingStr string
	if err := tx.QueryRowContext(ctx, `
		SELECT GREATEST(
			COALESCE((SELECT MAX(binding_revision) FROM um_network_members WHERE issuer = $1 AND network_instance_id = $2::uuid), 0),
			COALESCE((SELECT MAX(binding_revision) FROM um_network_retired_bindings WHERE issuer = $1 AND network_instance_id = $2::uuid), 0),
			COALESCE((SELECT MAX(target_binding_revision) FROM um_vip_rebind_operations WHERE issuer = $1 AND network_instance_id = $2::uuid), 0)
		)::text
	`, issuer, instanceID).Scan(&maxBindingStr); err != nil {
		return VIPRebindOperationRecord{}, PersistedRevocationRecord{}, err
	}
	maxBinding, _ := strconv.ParseUint(maxBindingStr, 10, 64)
	targetRev := instRev + 1
	if targetRev <= oldBindingRev {
		targetRev = oldBindingRev + 1
	}
	if targetRev <= maxBinding {
		targetRev = maxBinding + 1
	}
	if targetRev == 0 {
		targetRev = 1
	}

	if fromActive {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO um_network_retired_bindings (
				issuer, network_instance_id, device_id, virtual_ip, device_pub_key, binding_revision, cooldown_until
			) VALUES ($1, $2::uuid, $3, $4::inet, $5, $6::numeric, $7)
			ON CONFLICT (issuer, network_instance_id, device_id, binding_revision) DO UPDATE SET
				cooldown_until = GREATEST(um_network_retired_bindings.cooldown_until, EXCLUDED.cooldown_until)
		`, issuer, instanceID, oldDeviceID, vip4.String(), oldPubKey, strconv.FormatUint(oldBindingRev, 10), riskUTC); err != nil {
			return VIPRebindOperationRecord{}, PersistedRevocationRecord{}, err
		}
		if _, err := tx.ExecContext(ctx, `
			DELETE FROM um_network_members
			WHERE issuer = $1 AND network_instance_id = $2::uuid AND device_id = $3
		`, issuer, instanceID, oldDeviceID); err != nil {
			return VIPRebindOperationRecord{}, PersistedRevocationRecord{}, err
		}
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO um_network_members (
			issuer, network_instance_id, device_id, virtual_ip, device_pub_key, authorized_until, binding_revision
		) VALUES ($1, $2::uuid, $3, $4::inet, $5, $6, $7::numeric)
	`, issuer, instanceID, newDeviceID, vip4.String(), newPubKey, authUTC, strconv.FormatUint(targetRev, 10)); err != nil {
		return VIPRebindOperationRecord{}, PersistedRevocationRecord{}, err
	}

	revRec, err := insertRevocationTx(
		ctx, tx, issuer, instanceID, 2, /* VIP_REBIND */
		oldDeviceID, oldPubKey, vip4.String(), targetRev, "", riskUTC,
		func(seq uint64) ([]byte, error) {
			return signRevocationFn(seq, oldDeviceID, oldPubKey, targetRev)
		},
	)
	if err != nil {
		return VIPRebindOperationRecord{}, PersistedRevocationRecord{}, err
	}

	var createdAt, updatedAt time.Time
	err = tx.QueryRowContext(ctx, `
		INSERT INTO um_vip_rebind_operations (
			issuer, network_instance_id, virtual_ip, target_binding_revision,
			old_device_id, old_device_pub_key, new_device_id, new_device_pub_key,
			revocation_seq, risk_until, status
		) VALUES ($1, $2::uuid, $3::inet, $4::numeric, $5, $6, $7, $8, $9, $10, 'pending')
		RETURNING created_at, updated_at
	`, issuer, instanceID, vip4.String(), strconv.FormatUint(targetRev, 10),
		oldDeviceID, oldPubKey, newDeviceID, newPubKey,
		int64(revRec.RevocationSeq), riskUTC).Scan(&createdAt, &updatedAt)
	if err != nil {
		return VIPRebindOperationRecord{}, PersistedRevocationRecord{}, err
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE um_network_instances
		SET shadow_input_seq = shadow_input_seq + 1
		WHERE issuer = $1 AND network_instance_id = $2::uuid
	`, issuer, instanceID); err != nil {
		return VIPRebindOperationRecord{}, PersistedRevocationRecord{}, err
	}

	if err := tx.Commit(); err != nil {
		return VIPRebindOperationRecord{}, PersistedRevocationRecord{}, err
	}
	return VIPRebindOperationRecord{
		Issuer:                issuer,
		NetworkInstanceID:     instanceID,
		VirtualIP:             vip4.String(),
		TargetBindingRevision: targetRev,
		OldDeviceID:           oldDeviceID,
		OldDevicePubKey:       append([]byte(nil), oldPubKey...),
		NewDeviceID:           newDeviceID,
		NewDevicePubKey:       append([]byte(nil), newPubKey...),
		RevocationSeq:         revRec.RevocationSeq,
		RiskUntil:             riskUTC,
		Status:                "pending",
		CreatedAt:             createdAt.UTC(),
		UpdatedAt:             updatedAt.UTC(),
	}, revRec, nil
}

// GetActiveVIPRebindForDevice returns the latest still-in-risk-window rebind
// operation for (issuer, instanceID, deviceID), if any. Control uses its
// RevocationSeq to gate which Gateways may be included in newDeviceID's tickets.
func (s *Store) GetActiveVIPRebindForDevice(ctx context.Context, issuer, instanceID, newDeviceID string, now time.Time) (*VIPRebindOperationRecord, error) {
	var rec VIPRebindOperationRecord
	var revStr string
	var seq int64
	err := s.db.QueryRowContext(ctx, `
		SELECT issuer, network_instance_id::text, host(virtual_ip), target_binding_revision::text,
		       old_device_id, old_device_pub_key, new_device_id, new_device_pub_key,
		       revocation_seq, risk_until, status, created_at, updated_at
		FROM um_vip_rebind_operations
		WHERE issuer = $1 AND network_instance_id = $2::uuid AND new_device_id = $3
		  AND status IN ('pending', 'active') AND risk_until > $4
		ORDER BY target_binding_revision DESC
		LIMIT 1
	`, issuer, instanceID, newDeviceID, now.UTC().Truncate(time.Millisecond)).Scan(
		&rec.Issuer, &rec.NetworkInstanceID, &rec.VirtualIP, &revStr,
		&rec.OldDeviceID, &rec.OldDevicePubKey, &rec.NewDeviceID, &rec.NewDevicePubKey,
		&seq, &rec.RiskUntil, &rec.Status, &rec.CreatedAt, &rec.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rec.TargetBindingRevision, _ = strconv.ParseUint(revStr, 10, 64)
	rec.RevocationSeq = uint64(seq)
	rec.RiskUntil = rec.RiskUntil.UTC()
	rec.CreatedAt = rec.CreatedAt.UTC()
	rec.UpdatedAt = rec.UpdatedAt.UTC()
	return &rec, nil
}
