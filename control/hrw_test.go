package control

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type hrwVectorFile struct {
	Version int             `json:"version"`
	Domain  string          `json:"domain"`
	Cases   []hrwVectorCase `json:"cases"`
}

type hrwVectorCase struct {
	Name                   string            `json:"name"`
	Issuer                 string            `json:"issuer"`
	NetworkInstanceIDHex   string            `json:"network_instance_id_hex"`
	InputGatewayIDs        []string          `json:"input_gateway_ids"`
	ExpectedOrder          []string          `json:"expected_order"`
	ExpectedEntries        []hrwVectorEntry  `json:"expected_entries"`
}

type hrwVectorEntry struct {
	GatewayID string `json:"gateway_id"`
	ScoreU64  uint64 `json:"score_u64"`
	SHA256Hex string `json:"sha256_hex"`
}

func TestHRWRendezvousSharedVectors(t *testing.T) {
	vectorPath := filepath.Join("..", "..", "sdl", "sdl", "tests", "data", "hrw_rendezvous_vectors.json")
	raw, err := os.ReadFile(vectorPath)
	if err != nil {
		t.Fatalf("read shared HRW vectors %s: %v", vectorPath, err)
	}
	var vf hrwVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("unmarshal shared HRW vectors: %v", err)
	}
	if vf.Version != 1 || len(vf.Cases) == 0 {
		t.Fatalf("unexpected HRW vector file version=%d cases=%d", vf.Version, len(vf.Cases))
	}
	for _, tc := range vf.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			inst, err := hex.DecodeString(tc.NetworkInstanceIDHex)
			if err != nil {
				t.Fatalf("decode instance hex: %v", err)
			}
			ranked, err := RankGatewaysHRW(tc.Issuer, inst, tc.InputGatewayIDs)
			if err != nil {
				t.Fatalf("RankGatewaysHRW failed: %v", err)
			}
			if len(ranked) != len(tc.ExpectedOrder) || len(ranked) != len(tc.ExpectedEntries) {
				t.Fatalf("length mismatch: got=%d want=%d", len(ranked), len(tc.ExpectedOrder))
			}
			for i, got := range ranked {
				want := tc.ExpectedEntries[i]
				if got.GatewayID != tc.ExpectedOrder[i] || got.GatewayID != want.GatewayID {
					t.Fatalf("index %d gateway mismatch: got=%q want=%q", i, got.GatewayID, want.GatewayID)
				}
				if got.Score != want.ScoreU64 {
					t.Fatalf("index %d score mismatch: got=%d want=%d", i, got.Score, want.ScoreU64)
				}
				gotHex := hex.EncodeToString(got.Digest[:])
				if gotHex != want.SHA256Hex {
					t.Fatalf("index %d digest mismatch: got=%s want=%s", i, gotHex, want.SHA256Hex)
				}
			}
		})
	}
}

func TestHRWTieBreakingDeterministicOrder(t *testing.T) {
	// Equal Score: higher full digest wins; equal full digest: lower gateway_id wins.
	var dLow, dHigh [32]byte
	dLow[0] = 0x10
	dLow[31] = 0x01
	dHigh[0] = 0x10
	dHigh[31] = 0x02

	a := HRWGatewayScore{GatewayID: "gw-a", Score: 42, Digest: dLow}
	b := HRWGatewayScore{GatewayID: "gw-b", Score: 42, Digest: dHigh}
	c := HRWGatewayScore{GatewayID: "gw-c", Score: 42, Digest: dLow}

	if CompareHRWEntries(b, a) >= 0 {
		t.Fatalf("higher full digest must rank before lower digest when score ties")
	}
	if CompareHRWEntries(a, c) >= 0 {
		t.Fatalf("lexicographically smaller gateway_id must rank first when full digest ties")
	}
}

func TestHRWRejectsInvalidInputs(t *testing.T) {
	if _, err := RankGatewaysHRW("", make([]byte, 16), []string{"gw-1"}); err == nil {
		t.Fatalf("expected error on empty issuer")
	}
	if _, err := RankGatewaysHRW("ctrl", make([]byte, 15), []string{"gw-1"}); err == nil {
		t.Fatalf("expected error on non-16-byte instance ID")
	}
}
