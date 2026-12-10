package control

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
)

type GatewayStoreSnapshot struct {
	Approved map[string]string `json:"approved"`
}

type JSONGatewayStore struct {
	path string
	mu   sync.Mutex
}

func NewJSONGatewayStore(path string) *JSONGatewayStore {
	return &JSONGatewayStore{path: path}
}

func (s *JSONGatewayStore) Load() (GatewayStoreSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := sealPrivateStateFile(s.path + ".tmp"); err != nil && !os.IsNotExist(err) {
		return GatewayStoreSnapshot{}, fmt.Errorf("protect legacy gateway json temp file: %w", err)
	}
	data, err := readPrivateStateFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return GatewayStoreSnapshot{}, nil
		}
		return GatewayStoreSnapshot{}, fmt.Errorf("read gateway json: %w", err)
	}
	var snapshot GatewayStoreSnapshot
	if err := json.Unmarshal(data, &snapshot); err != nil {
		return GatewayStoreSnapshot{}, fmt.Errorf("unmarshal gateway json: %w", err)
	}
	return snapshot, nil
}

func (s *JSONGatewayStore) Save(snapshot GatewayStoreSnapshot) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal gateway json: %w", err)
	}
	if err := writePrivateAtomicFile(s.path, data); err != nil {
		return fmt.Errorf("save gateway json: %w", err)
	}
	return nil
}
