package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

var ErrManifestBindingConflict = errors.New("manifest shadow member binding conflicts with a stored binding")
var ErrStaleManifestPublication = errors.New("manifest publication inputs changed or instance is unavailable")

type NetworkInstanceSummary struct {
	Issuer            string
	NetworkInstanceID string
	NetworkKey        string
	Revision          uint64
	IssuanceSeq       uint64
	PublishedInputSeq *uint64
	ShadowInputSeq    uint64
	ConflictBlocked   bool
	Retired           bool
	EnvelopeBytes     int
	BoundMemberCount  int
}

type AddressPoolRestoreSnapshot struct {
	Issuer            string
	NetworkInstanceID string
	NetworkKey        string
	ActiveBindings    map[string]netip.Addr // device_id -> virtual_ip
	ActiveVIPs        map[netip.Addr]string // virtual_ip -> device_id
	CooldownVIPs      map[netip.Addr]time.Time
}

func (s *Store) ActiveNetworkInstanceID(ctx context.Context, issuer, networkKey string) (string, error) {
	var id string
	err := s.db.QueryRowContext(ctx, `
		SELECT network_instance_id::text FROM um_network_instances
		WHERE issuer = $1 AND network_key = $2 AND retired_at IS NULL
	`, issuer, networkKey).Scan(&id)
	return id, err
}

// NetworkInstanceInitPolicy controls how a brand-new network instance row is
// atomically initialized on first INSERT (distinct from stock migration).
type NetworkInstanceInitPolicy struct {
	ModernOnly bool
}

// CreateNetworkInstance is for explicit provisioning, not registration.
// Repeating a request must reuse its instance UUID. Using a new UUID for an
// already active name fails; a retired UUID cannot be provisioned again.
// In P5-03, all brand-new instances unconditionally initialize in modern_only.
func (s *Store) CreateNetworkInstance(ctx context.Context, issuer, instanceID, networkKey string) error {
	return s.CreateNetworkInstanceWithPolicy(ctx, issuer, instanceID, networkKey, NetworkInstanceInitPolicy{ModernOnly: true})
}

func (s *Store) CreateNetworkInstanceWithPolicy(
	ctx context.Context,
	issuer, instanceID, networkKey string,
	policy NetworkInstanceInitPolicy,
) error {
	var (
		result sql.Result
		err    error
	)
	if policy.ModernOnly {
		result, err = s.db.ExecContext(ctx, `
			INSERT INTO um_network_instances (
				issuer, network_instance_id, network_key,
				authority_enabled, authority_enabled_at,
				legacy_tickets_allowed, autonomous_punch_enabled,
				ondemand_control_enabled, retirement_mode,
				retirement_mode_changed_at, created_in_modern_only
			) VALUES ($1, $2, $3, TRUE, NOW(), FALSE, TRUE, TRUE, 'modern_only', NOW(), TRUE)
			ON CONFLICT (issuer, network_instance_id) DO UPDATE
			SET network_key = um_network_instances.network_key
			WHERE um_network_instances.network_key = EXCLUDED.network_key
			  AND um_network_instances.retired_at IS NULL
		`, issuer, instanceID, networkKey)
	} else {
		result, err = s.db.ExecContext(ctx, `
			INSERT INTO um_network_instances (issuer, network_instance_id, network_key)
			VALUES ($1, $2, $3)
			ON CONFLICT (issuer, network_instance_id) DO UPDATE
			SET network_key = um_network_instances.network_key
			WHERE um_network_instances.network_key = EXCLUDED.network_key
			  AND um_network_instances.retired_at IS NULL
		`, issuer, instanceID, networkKey)
	}
	if err != nil {
		return fmt.Errorf("provision network instance: %w", err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrManifestBindingConflict
	}
	return nil
}

// EnsureNetworkInstance idempotently provisions an active instance for
// (issuer, networkKey). Concurrent first callers race safely on the active
// partial unique index and all observe the same committed instance UUID.
// In P5-03, all brand-new instances unconditionally initialize in modern_only.
func (s *Store) EnsureNetworkInstance(ctx context.Context, issuer, networkKey, candidateInstanceID string) (string, bool, error) {
	return s.EnsureNetworkInstanceWithPolicy(ctx, issuer, networkKey, candidateInstanceID, NetworkInstanceInitPolicy{ModernOnly: true})
}

func (s *Store) EnsureNetworkInstanceWithPolicy(
	ctx context.Context,
	issuer, networkKey, candidateInstanceID string,
	policy NetworkInstanceInitPolicy,
) (string, bool, error) {
	if issuer == "" || networkKey == "" || candidateInstanceID == "" {
		return "", false, errors.New("issuer, network_key and candidate instance_id are required")
	}
	var (
		result sql.Result
		err    error
	)
	if policy.ModernOnly {
		result, err = s.db.ExecContext(ctx, `
			INSERT INTO um_network_instances (
				issuer, network_instance_id, network_key,
				authority_enabled, authority_enabled_at,
				legacy_tickets_allowed, autonomous_punch_enabled,
				ondemand_control_enabled, retirement_mode,
				retirement_mode_changed_at, created_in_modern_only
			) VALUES ($1, $2, $3, TRUE, NOW(), FALSE, TRUE, TRUE, 'modern_only', NOW(), TRUE)
			ON CONFLICT DO NOTHING
		`, issuer, candidateInstanceID, networkKey)
	} else {
		result, err = s.db.ExecContext(ctx, `
			INSERT INTO um_network_instances (issuer, network_instance_id, network_key)
			VALUES ($1, $2, $3)
			ON CONFLICT DO NOTHING
		`, issuer, candidateInstanceID, networkKey)
	}
	if err != nil {
		return "", false, fmt.Errorf("ensure network instance: %w", err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return "", false, err
	}
	if n == 1 {
		return candidateInstanceID, true, nil
	}
	activeID, err := s.ActiveNetworkInstanceID(ctx, issuer, networkKey)
	if err != nil {
		return "", false, fmt.Errorf("resolve active network instance after conflict: %w", err)
	}
	return activeID, false, nil
}

// RetireNetworkInstance marks an active instance retired. Its UUID stays
// permanently retired while the management network_key becomes eligible for a
// brand-new instance UUID.
func (s *Store) RetireNetworkInstance(ctx context.Context, issuer, instanceID string) error {
	result, err := s.db.ExecContext(ctx, `
		UPDATE um_network_instances
		SET retired_at = COALESCE(retired_at, now())
		WHERE issuer = $1 AND network_instance_id = $2
	`, issuer, instanceID)
	if err != nil {
		return fmt.Errorf("retire network instance: %w", err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) ListActiveNetworkInstances(ctx context.Context, issuer string) ([]NetworkInstanceSummary, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT i.issuer, i.network_instance_id::text, i.network_key,
		       i.revision::text, i.issuance_seq::text, i.published_input_seq::text,
		       i.shadow_input_seq::text, i.shadow_conflict_at IS NOT NULL,
		       i.retired_at IS NOT NULL, COALESCE(octet_length(i.signed_manifest), 0),
		       (SELECT count(*) FROM um_network_members m
		        WHERE m.issuer = i.issuer AND m.network_instance_id = i.network_instance_id)
		FROM um_network_instances i
		WHERE i.issuer = $1 AND i.retired_at IS NULL
		ORDER BY i.network_key
	`, issuer)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NetworkInstanceSummary
	for rows.Next() {
		item, err := scanNetworkInstanceSummary(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) GetNetworkInstanceSummary(ctx context.Context, issuer, instanceID string) (NetworkInstanceSummary, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT i.issuer, i.network_instance_id::text, i.network_key,
		       i.revision::text, i.issuance_seq::text, i.published_input_seq::text,
		       i.shadow_input_seq::text, i.shadow_conflict_at IS NOT NULL,
		       i.retired_at IS NOT NULL, COALESCE(octet_length(i.signed_manifest), 0),
		       (SELECT count(*) FROM um_network_members m
		        WHERE m.issuer = i.issuer AND m.network_instance_id = i.network_instance_id)
		FROM um_network_instances i
		WHERE i.issuer = $1 AND i.network_instance_id = $2
	`, issuer, instanceID)
	return scanNetworkInstanceSummary(row)
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanNetworkInstanceSummary(scanner rowScanner) (NetworkInstanceSummary, error) {
	var item NetworkInstanceSummary
	var pubSeq sql.NullString
	if err := scanner.Scan(
		&item.Issuer,
		&item.NetworkInstanceID,
		&item.NetworkKey,
		&item.Revision,
		&item.IssuanceSeq,
		&pubSeq,
		&item.ShadowInputSeq,
		&item.ConflictBlocked,
		&item.Retired,
		&item.EnvelopeBytes,
		&item.BoundMemberCount,
	); err != nil {
		return NetworkInstanceSummary{}, err
	}
	if pubSeq.Valid {
		var parsed uint64
		if _, err := fmt.Sscan(pubSeq.String, &parsed); err != nil {
			return NetworkInstanceSummary{}, fmt.Errorf("parse published_input_seq %q: %w", pubSeq.String, err)
		}
		item.PublishedInputSeq = &parsed
	}
	return item, nil
}

// RecordShadowBinding records an already authenticated allocation. It does
// not allocate an address, extend the authorization, or publish a manifest.
// Expiry changes are intentionally rejected here; callers must use
// UpdateShadowBindingExpiry for versioned authorization renewals.
func (s *Store) RecordShadowBinding(ctx context.Context, issuer, instanceID, deviceID string, vip netip.Addr, publicKey []byte, expiresAt time.Time, revision uint64) error {
	if !vip.Is4() || len(publicKey) != 32 || expiresAt.IsZero() || revision == 0 {
		return errors.New("invalid manifest shadow binding")
	}
	expiresAt = expiresAt.UTC().Truncate(time.Millisecond)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var active int
	if err := tx.QueryRowContext(ctx, `
		SELECT 1 FROM um_network_instances
		WHERE issuer = $1 AND network_instance_id = $2 AND retired_at IS NULL
		FOR UPDATE
	`, issuer, instanceID).Scan(&active); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrManifestBindingConflict
		}
		return err
	}
	result, err := tx.ExecContext(ctx, `
		INSERT INTO um_network_members
			(issuer, network_instance_id, device_id, virtual_ip, device_pub_key, authorized_until, binding_revision)
		SELECT $1, $2, $3, $4, $5, $6, $7::numeric
		WHERE NOT EXISTS (
			SELECT 1 FROM um_network_retired_bindings
			WHERE issuer = $1 AND network_instance_id = $2 AND virtual_ip = $4
			  AND cooldown_until > now()
		)
		ON CONFLICT DO NOTHING
	`, issuer, instanceID, deviceID, vip.String(), publicKey, expiresAt, fmt.Sprint(revision))
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		var same bool
		err = tx.QueryRowContext(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM um_network_members
				WHERE issuer = $1 AND network_instance_id = $2 AND device_id = $3
				  AND virtual_ip = $4 AND device_pub_key = $5 AND authorized_until = $6
			)
		`, issuer, instanceID, deviceID, vip.String(), publicKey, expiresAt).Scan(&same)
		if err != nil {
			return err
		}
		if !same {
			if _, err := tx.ExecContext(ctx, `
				UPDATE um_network_instances SET shadow_conflict_at = COALESCE(shadow_conflict_at, now())
				WHERE issuer = $1 AND network_instance_id = $2
			`, issuer, instanceID); err != nil {
				return err
			}
			if err := tx.Commit(); err != nil {
				return err
			}
			return ErrManifestBindingConflict
		}
	}
	if n == 1 {
		if _, err := tx.ExecContext(ctx, `
			UPDATE um_network_instances SET shadow_input_seq = shadow_input_seq + 1
			WHERE issuer = $1 AND network_instance_id = $2
		`, issuer, instanceID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// UpdateShadowBindingExpiry updates authorized_until for an existing binding
// whose (device_id, virtual_ip, device_pub_key) match exactly. Any VIP or key
// mismatch is rejected without overwriting the binding.
func (s *Store) UpdateShadowBindingExpiry(ctx context.Context, issuer, instanceID, deviceID string, vip netip.Addr, publicKey []byte, expiresAt time.Time) (bool, error) {
	if !vip.Is4() || len(publicKey) != 32 || expiresAt.IsZero() {
		return false, errors.New("invalid shadow binding expiry update")
	}
	expiresAt = expiresAt.UTC().Truncate(time.Millisecond)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	var active int
	if err := tx.QueryRowContext(ctx, `
		SELECT 1 FROM um_network_instances
		WHERE issuer = $1 AND network_instance_id = $2 AND retired_at IS NULL
		FOR UPDATE
	`, issuer, instanceID).Scan(&active); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, ErrManifestBindingConflict
		}
		return false, err
	}
	var existingExpiry time.Time
	err = tx.QueryRowContext(ctx, `
		SELECT authorized_until FROM um_network_members
		WHERE issuer = $1 AND network_instance_id = $2 AND device_id = $3
		  AND virtual_ip = $4 AND device_pub_key = $5
	`, issuer, instanceID, deviceID, vip.String(), publicKey).Scan(&existingExpiry)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrManifestBindingConflict
	}
	if err != nil {
		return false, err
	}
	if existingExpiry.Equal(expiresAt) {
		return false, tx.Commit()
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE um_network_members
		SET authorized_until = $6
		WHERE issuer = $1 AND network_instance_id = $2 AND device_id = $3
		  AND virtual_ip = $4 AND device_pub_key = $5
	`, issuer, instanceID, deviceID, vip.String(), publicKey, expiresAt); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE um_network_instances SET shadow_input_seq = shadow_input_seq + 1
		WHERE issuer = $1 AND network_instance_id = $2
	`, issuer, instanceID); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// RetireShadowBinding removes an active member binding and moves it into
// um_network_retired_bindings with a cooldown deadline while advancing
// shadow_input_seq.
func (s *Store) RetireShadowBinding(ctx context.Context, issuer, instanceID, deviceID string, cooldownUntil time.Time) (bool, error) {
	if issuer == "" || instanceID == "" || deviceID == "" || cooldownUntil.IsZero() {
		return false, errors.New("invalid shadow binding retirement")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	var active int
	if err := tx.QueryRowContext(ctx, `
		SELECT 1 FROM um_network_instances
		WHERE issuer = $1 AND network_instance_id = $2 AND retired_at IS NULL
		FOR UPDATE
	`, issuer, instanceID).Scan(&active); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, ErrManifestBindingConflict
		}
		return false, err
	}
	var vipText string
	var pubKey []byte
	var bindingRev string
	err = tx.QueryRowContext(ctx, `
		DELETE FROM um_network_members
		WHERE issuer = $1 AND network_instance_id = $2 AND device_id = $3
		RETURNING host(virtual_ip), device_pub_key, binding_revision::text
	`, issuer, instanceID, deviceID).Scan(&vipText, &pubKey, &bindingRev)
	if errors.Is(err, sql.ErrNoRows) {
		return false, tx.Commit()
	}
	if err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO um_network_retired_bindings
			(issuer, network_instance_id, device_id, virtual_ip, device_pub_key, binding_revision, cooldown_until)
		VALUES ($1, $2, $3, $4, $5, $6::numeric, $7)
		ON CONFLICT (issuer, network_instance_id, device_id, binding_revision) DO UPDATE
		SET cooldown_until = GREATEST(um_network_retired_bindings.cooldown_until, EXCLUDED.cooldown_until)
	`, issuer, instanceID, deviceID, vipText, pubKey, bindingRev, cooldownUntil); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE um_network_instances SET shadow_input_seq = shadow_input_seq + 1
		WHERE issuer = $1 AND network_instance_id = $2
	`, issuer, instanceID); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// RehearseAddressPoolRestore reconstructs the authoritative occupied and
// cooling-down IPv4 address set strictly from persisted bindings without
// consulting um_devices or in-memory online sessions.
func (s *Store) RehearseAddressPoolRestore(ctx context.Context, issuer, instanceID string, now time.Time) (AddressPoolRestoreSnapshot, error) {
	out := AddressPoolRestoreSnapshot{
		Issuer:            issuer,
		NetworkInstanceID: instanceID,
		ActiveBindings:    make(map[string]netip.Addr),
		ActiveVIPs:        make(map[netip.Addr]string),
		CooldownVIPs:      make(map[netip.Addr]time.Time),
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()

	if err := tx.QueryRowContext(ctx, `
		SELECT network_key FROM um_network_instances
		WHERE issuer = $1 AND network_instance_id = $2 AND retired_at IS NULL
	`, issuer, instanceID).Scan(&out.NetworkKey); err != nil {
		return out, err
	}
	mRows, err := tx.QueryContext(ctx, `
		SELECT device_id, host(virtual_ip) FROM um_network_members
		WHERE issuer = $1 AND network_instance_id = $2
	`, issuer, instanceID)
	if err != nil {
		return out, err
	}
	defer mRows.Close()
	for mRows.Next() {
		var deviceID, vipText string
		if err := mRows.Scan(&deviceID, &vipText); err != nil {
			return out, err
		}
		vip, err := netip.ParseAddr(vipText)
		if err != nil || !vip.Is4() {
			return out, fmt.Errorf("invalid persisted member vip %q", vipText)
		}
		out.ActiveBindings[deviceID] = vip
		out.ActiveVIPs[vip] = deviceID
	}
	if err := mRows.Err(); err != nil {
		return out, err
	}

	rRows, err := tx.QueryContext(ctx, `
		SELECT host(virtual_ip), MAX(cooldown_until)
		FROM um_network_retired_bindings
		WHERE issuer = $1 AND network_instance_id = $2 AND cooldown_until > $3
		GROUP BY host(virtual_ip)
	`, issuer, instanceID, now)
	if err != nil {
		return out, err
	}
	defer rRows.Close()
	for rRows.Next() {
		var vipText string
		var cooldownUntil time.Time
		if err := rRows.Scan(&vipText, &cooldownUntil); err != nil {
			return out, err
		}
		vip, err := netip.ParseAddr(vipText)
		if err != nil || !vip.Is4() {
			return out, fmt.Errorf("invalid persisted cooldown vip %q", vipText)
		}
		out.CooldownVIPs[vip] = cooldownUntil
	}
	if err := rRows.Err(); err != nil {
		return out, err
	}
	return out, tx.Commit()
}

func (s *Store) ReadShadowManifest(ctx context.Context, issuer, networkKey, deviceID string, vip netip.Addr, publicKey []byte) ([]byte, error) {
	var envelope []byte
	err := s.db.QueryRowContext(ctx, `
		SELECT i.signed_manifest FROM um_network_instances i
		JOIN um_network_members m USING (issuer, network_instance_id)
		WHERE i.issuer = $1 AND i.network_key = $2 AND i.retired_at IS NULL
		  AND i.shadow_conflict_at IS NULL AND i.published_input_seq = i.shadow_input_seq
		  AND octet_length(i.signed_manifest) BETWEEN 1 AND 262144
		  AND m.device_id = $3 AND m.virtual_ip = $4 AND m.device_pub_key = $5
		  AND m.authorized_until > now()
	`, issuer, networkKey, deviceID, vip.String(), publicKey).Scan(&envelope)
	return envelope, err
}

// ReadPublishedShadowEnvelope returns the committed envelope and metadata for
// an active, conflict-free instance (used for Control startup warmup and
// verification).
func (s *Store) ReadPublishedShadowEnvelope(ctx context.Context, issuer, instanceID string) (networkKey string, revision, issuanceSeq uint64, envelope []byte, err error) {
	err = s.db.QueryRowContext(ctx, `
		SELECT network_key, revision::text, issuance_seq::text, signed_manifest
		FROM um_network_instances
		WHERE issuer = $1 AND network_instance_id = $2
		  AND retired_at IS NULL AND shadow_conflict_at IS NULL
		  AND issuance_seq > 0 AND published_input_seq = shadow_input_seq
		  AND octet_length(signed_manifest) BETWEEN 1 AND 262144
	`, issuer, instanceID).Scan(&networkKey, &revision, &issuanceSeq, &envelope)
	return
}

// BumpShadowInputSeq marks an external config/authority change (e.g., rename,
// exit-node approval, gateway change) inside the instance row so publication
// fences against stale snapshots.
func (s *Store) BumpShadowInputSeq(ctx context.Context, issuer, instanceID string) (uint64, error) {
	var seq uint64
	err := s.db.QueryRowContext(ctx, `
		UPDATE um_network_instances
		SET shadow_input_seq = shadow_input_seq + 1
		WHERE issuer = $1 AND network_instance_id = $2 AND retired_at IS NULL
		RETURNING shadow_input_seq::text
	`, issuer, instanceID).Scan(&seq)
	return seq, err
}

// BumpAllActiveShadowInputSeq atomically advances shadow_input_seq on every
// non-retired network instance in PostgreSQL. Used for global authority changes
// (such as approved gateway list updates) so both ReadShadowManifest and any
// in-flight CommitShadowManifest CAS are fenced by the same persisted version.
func (s *Store) BumpAllActiveShadowInputSeq(ctx context.Context) error {
	var exists bool
	if err := s.db.QueryRowContext(ctx, `SELECT to_regclass('public.um_network_instances') IS NOT NULL`).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE um_network_instances
		SET shadow_input_seq = shadow_input_seq + 1
		WHERE retired_at IS NULL
	`)
	return err
}

// CommitShadowManifest is the final compare-and-swap, not the signer. The
// caller must check the complete authoritative input and encode the matching
// revision and next issuance sequence before this call.
func (s *Store) CommitShadowManifest(ctx context.Context, issuer, instanceID string,
	inputSeq, previousRevision, previousIssuance, revision uint64, envelope []byte) error {
	if len(envelope) == 0 || len(envelope) > 256*1024 || revision == 0 ||
		previousIssuance == ^uint64(0) ||
		(revision != previousRevision && (previousRevision == ^uint64(0) || revision != previousRevision+1)) {
		return errors.New("invalid manifest publication")
	}
	result, err := s.db.ExecContext(ctx, `
		UPDATE um_network_instances
		SET revision = $6::numeric, issuance_seq = issuance_seq + 1, signed_manifest = $7,
		    published_input_seq = shadow_input_seq
		WHERE issuer = $1 AND network_instance_id = $2
		  AND shadow_input_seq = $3::numeric AND revision = $4::numeric
		  AND issuance_seq = $5::numeric AND retired_at IS NULL
		  AND shadow_conflict_at IS NULL
	`, issuer, instanceID, fmt.Sprint(inputSeq), fmt.Sprint(previousRevision),
		fmt.Sprint(previousIssuance), fmt.Sprint(revision), envelope)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrStaleManifestPublication
	}
	return nil
}

// CheckShadowBindingConflicts is a diagnostic preflight. The signer repeats
// the check under the same instance row CAS used to publish.
func (s *Store) CheckShadowBindingConflicts(ctx context.Context, issuer, instanceID string) error {
	var blocked bool
	err := s.db.QueryRowContext(ctx, `
		SELECT shadow_conflict_at IS NOT NULL FROM um_network_instances
		WHERE issuer = $1 AND network_instance_id = $2 AND retired_at IS NULL
	`, issuer, instanceID).Scan(&blocked)
	if err != nil {
		return err
	}
	if blocked {
		return ErrManifestBindingConflict
	}
	return nil
}
