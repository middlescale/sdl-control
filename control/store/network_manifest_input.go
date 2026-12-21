package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

type ShadowMemberInput struct {
	DeviceID string
	VIP      string
	Key      []byte
	Expiry   time.Time
}

type ShadowManifestInput struct {
	NetworkKey                 string
	Sequence, Revision, Issued uint64
	PublishedInputSeq          *uint64
	Members                    []ShadowMemberInput
	PreviousEnvelope           []byte
}

// LoadShadowManifestInput reads the instance and its members at one database
// snapshot. The later publication must compare Sequence with the current row.
func (s *Store) LoadShadowManifestInput(ctx context.Context, issuer, id string) (ShadowManifestInput, error) {
	var out ShadowManifestInput
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	var pubSeq sql.NullString
	err = tx.QueryRowContext(ctx, `
		SELECT network_key, shadow_input_seq::text, revision::text, issuance_seq::text,
		       published_input_seq::text, signed_manifest
		FROM um_network_instances WHERE issuer=$1 AND network_instance_id=$2
		AND retired_at IS NULL AND shadow_conflict_at IS NULL
	`, issuer, id).Scan(&out.NetworkKey, &out.Sequence, &out.Revision, &out.Issued, &pubSeq, &out.PreviousEnvelope)
	if err != nil {
		return out, err
	}
	if pubSeq.Valid {
		var parsed uint64
		if _, err := fmt.Sscan(pubSeq.String, &parsed); err != nil {
			return out, fmt.Errorf("parse published_input_seq %q: %w", pubSeq.String, err)
		}
		out.PublishedInputSeq = &parsed
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT device_id, host(virtual_ip), device_pub_key, authorized_until
		FROM um_network_members WHERE issuer=$1 AND network_instance_id=$2
		ORDER BY device_id
	`, issuer, id)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var m ShadowMemberInput
		if err := rows.Scan(&m.DeviceID, &m.VIP, &m.Key, &m.Expiry); err != nil {
			return out, err
		}
		out.Members = append(out.Members, m)
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	return out, tx.Commit()
}
