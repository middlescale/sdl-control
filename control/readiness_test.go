package control

import "testing"

func TestReadinessRequiresSustainedContentionAndRecovers(t *testing.T) {
	c := &Controller{}
	probes := []lockProbe{{name: "network", mu: &c.nc.VirtualNetwork.mutex}, {name: "gateway", mu: &c.gatewayMu}}
	c.gatewayMu.RLock()
	for range 4 {
		c.sampleReadiness(probes)
		if !c.Ready() {
			t.Fatal("short contention marked unavailable")
		}
	}
	c.sampleReadiness(probes)
	c.gatewayMu.RUnlock()
	if c.Ready() {
		t.Fatal("stalled reader went undetected")
	}
	c.sampleReadiness(probes)
	if !c.Ready() {
		t.Fatal("did not recover")
	}
	c.nc.VirtualNetwork.mutex.Lock()
	for range 5 {
		c.sampleReadiness(probes)
	}
	c.nc.VirtualNetwork.mutex.Unlock()
	if c.Ready() {
		t.Fatal("stalled writer went undetected")
	}
}

func TestReadinessCustomCheckDetectsSaturationAndRecovers(t *testing.T) {
	c := &Controller{}
	saturated := true
	c.RegisterReadinessCheck("admin_unix_slots", func() (bool, string) {
		if saturated {
			return false, "active=64/64 rejected=3 oldest=12s actions=list_device:64"
		}
		return true, ""
	})
	for range 4 {
		c.sampleReadiness(nil)
		if !c.Ready() {
			t.Fatal("transient saturation marked unavailable before threshold")
		}
	}
	c.sampleReadiness(nil)
	if c.Ready() {
		t.Fatal("sustained admin_unix_slots saturation went undetected")
	}
	saturated = false
	c.sampleReadiness(nil)
	if !c.Ready() {
		t.Fatal("readiness did not recover after saturation cleared")
	}
}
