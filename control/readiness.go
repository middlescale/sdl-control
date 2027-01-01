package control

import (
	"context"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

// ReadinessCheckFunc evaluates an additional non-blocking readiness signal
// (for example, admin Unix socket connection-slot saturation). When ok is
// false, detail should carry concise diagnostic context for logs.
type ReadinessCheckFunc func() (ok bool, detail string)

type namedReadinessCheck struct {
	name   string
	check  ReadinessCheckFunc
	misses int
}

type lockProbe struct {
	name   string
	mu     *sync.RWMutex
	misses int
}

// RegisterReadinessCheck adds a non-blocking readiness probe sampled alongside
// the core lock probes by MonitorReadiness.
func (c *Controller) RegisterReadinessCheck(name string, check ReadinessCheckFunc) {
	if c == nil || strings.TrimSpace(name) == "" || check == nil {
		return
	}
	c.readinessChecksMu.Lock()
	defer c.readinessChecksMu.Unlock()
	for i := range c.readinessChecks {
		if c.readinessChecks[i].name == name {
			c.readinessChecks[i].check = check
			c.readinessChecks[i].misses = 0
			return
		}
	}
	c.readinessChecks = append(c.readinessChecks, namedReadinessCheck{
		name:  name,
		check: check,
	})
}

// Nonblocking writer probes also detect stranded readers. Never hold two
// locks, queue behind a writer, or start a goroutine per HTTP request.
func (c *Controller) sampleReadiness(probes []lockProbe) {
	blocked := false
	const threshold = 5
	for i := range probes {
		p := &probes[i]
		if p.mu.TryLock() {
			p.mu.Unlock()
			if p.misses == threshold {
				log.Infof("control readiness recovered lock=%s", p.name)
			}
			p.misses = 0
			continue
		}
		if p.misses < threshold {
			p.misses++
			if p.misses == threshold {
				log.Warnf("control readiness failed lock=%s consecutive_samples=%d", p.name, threshold)
			}
		}
		blocked = blocked || p.misses == threshold
	}

	c.readinessChecksMu.Lock()
	checks := make([]namedReadinessCheck, len(c.readinessChecks))
	copy(checks, c.readinessChecks)
	c.readinessChecksMu.Unlock()

	for i := range checks {
		chk := &checks[i]
		ok, detail := chk.check()
		if ok {
			if chk.misses == threshold {
				log.Infof("control readiness recovered check=%s", chk.name)
			}
			chk.misses = 0
			continue
		}
		if chk.misses < threshold {
			chk.misses++
			if chk.misses == threshold {
				if strings.TrimSpace(detail) != "" {
					log.Warnf("control readiness failed check=%s consecutive_samples=%d detail=%s", chk.name, threshold, detail)
				} else {
					log.Warnf("control readiness failed check=%s consecutive_samples=%d", chk.name, threshold)
				}
			}
		}
		blocked = blocked || chk.misses == threshold
	}

	if len(checks) > 0 {
		c.readinessChecksMu.Lock()
		for i := range c.readinessChecks {
			for j := range checks {
				if c.readinessChecks[i].name == checks[j].name {
					c.readinessChecks[i].misses = checks[j].misses
					break
				}
			}
		}
		c.readinessChecksMu.Unlock()
	}

	c.unready.Store(blocked)
}

func (c *Controller) Ready() bool { return !c.unready.Load() }

func (c *Controller) MonitorReadiness(ctx context.Context) {
	probes := []lockProbe{
		{name: "virtual_network", mu: &c.nc.VirtualNetwork.mutex},
		{name: "gateway", mu: &c.gatewayMu},
		{name: "ondemand_policy", mu: &c.ondemandPolicyMu},
	}
	if c.gatewayMgmt != nil {
		probes = append(probes, lockProbe{name: "gateway_management", mu: &c.gatewayMgmt.mu})
	}
	if c.um != nil {
		probes = append(probes, lockProbe{name: "users", mu: &c.um.mu})
	}
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.sampleReadiness(probes)
		}
	}
}
