package control

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
)

const (
	// HRWRendezvousDomain is the frozen domain separation prefix shared with Rust.
	HRWRendezvousDomain = "sdl-hrw-rendezvous-v1\x00"
	// HRWMaxScanDepth caps the number of HRW candidates scanned by exploration slots.
	HRWMaxScanDepth = 8
	// HRWAnchorSlots is the steady-state number of locally reachable anchor gateways.
	HRWAnchorSlots = 2
	// HRWMaxConcurrentSlots is the global cap on concurrent rendezvous connections (2 anchor + 2 exploration).
	HRWMaxConcurrentSlots = 4
)

// HRWGatewayScore holds a deterministic HRW ranking entry for a single Gateway ID.
type HRWGatewayScore struct {
	GatewayID string
	Score     uint64
	Digest    [32]byte
}

// ComputeHRWGatewayScore computes the canonical Phase 3 HRW score for
// (issuer, networkInstanceID[16], gatewayID).
//
// Canonical encoding:
//   "sdl-hrw-rendezvous-v1\0"
//   || u32_be(len(issuer)) || issuer_utf8
//   || network_instance_id[16]
//   || u32_be(len(gateway_id)) || gateway_id_utf8
func ComputeHRWGatewayScore(issuer string, networkInstanceID []byte, gatewayID string) (HRWGatewayScore, error) {
	trimmedIssuer := strings.TrimSpace(issuer)
	trimmedGW := strings.TrimSpace(gatewayID)
	if trimmedIssuer == "" {
		return HRWGatewayScore{}, fmt.Errorf("hrw: empty issuer")
	}
	if len(networkInstanceID) != 16 {
		return HRWGatewayScore{}, fmt.Errorf("hrw: network_instance_id must be 16 bytes, got %d", len(networkInstanceID))
	}
	if trimmedGW == "" {
		return HRWGatewayScore{}, fmt.Errorf("hrw: empty gateway_id")
	}

	h := sha256.New()
	h.Write([]byte(HRWRendezvousDomain))
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(trimmedIssuer)))
	h.Write(lenBuf[:])
	h.Write([]byte(trimmedIssuer))
	h.Write(networkInstanceID)
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(trimmedGW)))
	h.Write(lenBuf[:])
	h.Write([]byte(trimmedGW))

	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	score := binary.BigEndian.Uint64(digest[:8])
	return HRWGatewayScore{
		GatewayID: trimmedGW,
		Score:     score,
		Digest:    digest,
	}, nil
}

// CompareHRWEntries defines the deterministic total order:
//  1. Score descending (higher u64 wins)
//  2. Full 32-byte SHA-256 digest descending (lexicographical)
//  3. GatewayID UTF-8 ascending (lexicographical)
func CompareHRWEntries(a, b HRWGatewayScore) int {
	if a.Score != b.Score {
		if a.Score > b.Score {
			return -1
		}
		return 1
	}
	if cmp := bytes.Compare(a.Digest[:], b.Digest[:]); cmp != 0 {
		return -cmp // descending
	}
	return strings.Compare(a.GatewayID, b.GatewayID) // ascending
}

// RankGatewaysHRW deduplicates gatewayIDs (ignoring empty/whitespace entries)
// and returns them in canonical HRW rendezvous priority order.
func RankGatewaysHRW(issuer string, networkInstanceID []byte, gatewayIDs []string) ([]HRWGatewayScore, error) {
	trimmedIssuer := strings.TrimSpace(issuer)
	if trimmedIssuer == "" {
		return nil, fmt.Errorf("hrw: empty issuer")
	}
	if len(networkInstanceID) != 16 {
		return nil, fmt.Errorf("hrw: network_instance_id must be 16 bytes, got %d", len(networkInstanceID))
	}
	seen := make(map[string]struct{}, len(gatewayIDs))
	entries := make([]HRWGatewayScore, 0, len(gatewayIDs))
	for _, raw := range gatewayIDs {
		gid := strings.TrimSpace(raw)
		if gid == "" {
			continue
		}
		if _, dup := seen[gid]; dup {
			continue
		}
		seen[gid] = struct{}{}
		entry, err := ComputeHRWGatewayScore(trimmedIssuer, networkInstanceID, gid)
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	sort.Slice(entries, func(i, j int) bool {
		return CompareHRWEntries(entries[i], entries[j]) < 0
	})
	return entries, nil
}
