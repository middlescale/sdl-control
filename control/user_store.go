package control

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
)

type UMStore interface {
	Load() (UMSnapshot, error)
	Save(UMSnapshot) error
}

type UMSnapshot struct {
	UserSeq          uint64                    `json:"user_seq"`
	EnrollmentSeq    uint64                    `json:"enrollment_seq"`
	Users            map[string]UMUser         `json:"users"`
	Policies         map[string]UMPolicy       `json:"policies"`
	Enrollments      map[string]UMEnrollment   `json:"enrollments"`
	DeviceByPubKey   map[string]UMDevice       `json:"device_by_pub_key"`
	CertifiedDevices map[string]UMAuthDevice   `json:"certified_devices"`
	DeviceTickets    map[string]UMDeviceTicket `json:"device_tickets"`
}

type JSONUMStore struct {
	path string
	mu   sync.Mutex
}

func NewJSONUMStore(path string) *JSONUMStore {
	return &JSONUMStore{path: path}
}

func (s *JSONUMStore) Load() (UMSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := sealPrivateStateFile(s.path + ".tmp"); err != nil && !os.IsNotExist(err) {
		return UMSnapshot{}, fmt.Errorf("protect legacy um json temp file: %w", err)
	}
	return loadUMJSON(s.path, readPrivateStateFile)
}

func loadUMJSON(path string, read func(string) ([]byte, error)) (UMSnapshot, error) {
	data, err := read(path)
	if err != nil {
		if os.IsNotExist(err) {
			return UMSnapshot{}, nil
		}
		return UMSnapshot{}, fmt.Errorf("read um json: %w", err)
	}
	var snapshot UMSnapshot
	if err := json.Unmarshal(data, &snapshot); err != nil {
		return UMSnapshot{}, fmt.Errorf("unmarshal um json: %w", err)
	}
	return snapshot, nil
}

func (s *JSONUMStore) Save(snapshot UMSnapshot) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal um json: %w", err)
	}
	if err := writePrivateAtomicFile(s.path, data); err != nil {
		return fmt.Errorf("save um json: %w", err)
	}
	return nil
}
