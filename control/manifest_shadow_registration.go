package control

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"time"

	log "github.com/sirupsen/logrus"
	"google.golang.org/protobuf/proto"
	"sdl-control/control/store"
	"sdl-control/protocol/pb"
)

const ManifestShadowCapability = "manifest_shadow_v1"

func (c *Controller) ReadShadowManifest(networkKey string, vip uint32, deviceID string) ([]byte, error) {
	if c.pgStore == nil || c.manifestShadow == nil || !c.manifestShadow.AllowsNetwork(networkKey) {
		if c.manifestShadow != nil {
			c.manifestShadow.pullRejectedCount.Add(1)
		}
		return nil, errors.New("manifest shadow not enabled")
	}
	if !c.manifestShadow.isGatewaySynced() {
		c.manifestShadow.pullRejectedCount.Add(1)
		return nil, errors.New("manifest shadow gateway invalidation pending")
	}
	client, ok := c.nc.FindClientByVirtualIPInNetwork(networkKey, vip)
	if !ok || client.DeviceId != deviceID || !client.ControlOnline {
		c.manifestShadow.pullRejectedCount.Add(1)
		return nil, errors.New("manifest shadow session unavailable")
	}
	if err := c.UMCheckAuthedDevice(client.AuthGroup, deviceID, client.DevicePubKey); err != nil {
		c.manifestShadow.pullRejectedCount.Add(1)
		return nil, err
	}
	var raw [4]byte
	binary.BigEndian.PutUint32(raw[:], vip)
	// On-demand half-life fallback (Phase 4 §3.2(1)): if this instance's
	// published envelope has reached its half-life, coalesce renewal once
	// before serving so concurrent half-life pulls share the exact same
	// renewed envelope (issuance_seq + 1).
	renewCtx, renewCancel := context.WithTimeout(context.Background(), manifestShadowDBTimeout)
	if _, rErr := c.EnsureManifestRenewedIfHalfLife(renewCtx, networkKey); rErr != nil {
		log.Debugf("manifest half-life on-demand renewal skipped network=%s err=%v", networkKey, rErr)
	}
	renewCancel()

	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	envelope, err := c.pgStore.ReadShadowManifest(ctx, c.manifestShadow.Issuer(), networkKey, deviceID, netip.AddrFrom4(raw), client.DevicePubKey)
	if err != nil || len(envelope) == 0 || len(envelope) > maxManifestWire {
		c.manifestShadow.pullRejectedCount.Add(1)
		if err != nil {
			return nil, err
		}
		return nil, newShadowVerifyError(ShadowErrSizeLimit, "manifest envelope exceeds wire budget")
	}
	// Defense in depth: ensure the served envelope is still within its validity
	// window and its gateway list matches the currently approved allowlist.
	var signed pb.SignedNetworkManifest
	var manifest pb.NetworkManifest
	var cfg pb.ManifestNetworkConfig
	if proto.Unmarshal(envelope, &signed) != nil ||
		proto.Unmarshal(signed.Payload, &manifest) != nil ||
		proto.Unmarshal(manifest.ConfigPayload, &cfg) != nil {
		c.manifestShadow.pullRejectedCount.Add(1)
		return nil, errors.New("manifest shadow envelope malformed")
	}
	nowMs := time.Now().UnixMilli()
	if manifest.IssuedAtUnixMs <= 0 || manifest.IssuedAtUnixMs > nowMs || manifest.ExpiresAtUnixMs <= nowMs {
		c.manifestShadow.setCachedHint(networkKey, nil)
		c.manifestShadow.pullRejectedCount.Add(1)
		return nil, errors.New("manifest shadow envelope outside validity window")
	}
	if !manifestGatewaysEqual(cfg.Gateways, c.projectApprovedManifestGateways()) {
		c.manifestShadow.setCachedHint(networkKey, nil)
		c.manifestShadow.pullRejectedCount.Add(1)
		return nil, errors.New("manifest shadow envelope gateways stale; pending republication")
	}
	c.manifestShadow.pullServedCount.Add(1)
	return envelope, nil
}

// captureShadowRegistration records an already authenticated registration's VIP
// binding outside VirtualNetwork.mutex and, if all authoritative members are
// bound and a signing key is configured, publishes (or reuses) the shadow
// manifest. It NEVER provisions an instance automatically and NEVER alters the
// registration result on failure.
func (c *Controller) captureShadowRegistration(networkKey, deviceID string, vip uint32, key []byte, expiry time.Time) *pb.ManifestShadowHint {
	if c.pgStore == nil || c.manifestShadow == nil || !c.manifestShadow.AllowsNetwork(networkKey) ||
		!expiry.After(time.Now()) {
		return nil
	}
	mu := c.manifestShadow.networkLock(networkKey)
	mu.Lock()
	defer mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	issuer := c.manifestShadow.Issuer()
	id, err := c.pgStore.ActiveNetworkInstanceID(ctx, issuer, networkKey)
	if err != nil {
		log.Warnf("manifest shadow registration skipped (no provisioned instance) network=%s err=%v", networkKey, err)
		c.manifestShadow.setCachedHint(networkKey, nil)
		return nil
	}
	var raw [4]byte
	binary.BigEndian.PutUint32(raw[:], vip)
	addr := netip.AddrFrom4(raw)
	expiryUTC := expiry.UTC().Truncate(time.Millisecond)
	// If an existing binding already matches (device_id, virtual_ip, pub_key)
	// identically, update authorized_until via the versioned expiry path before
	// calling RecordShadowBinding so legitimate renewals never falsely trigger a
	// VIP/key conflict freeze.
	if _, updErr := c.pgStore.UpdateShadowBindingExpiry(ctx, issuer, id, deviceID, addr, key, expiryUTC); errors.Is(updErr, store.ErrManifestBindingConflict) {
		// Row either does not exist yet or VIP/key drifted; RecordShadowBinding
		// inserts new bindings and freezes the instance on real drift/conflict.
		err = c.pgStore.RecordShadowBinding(ctx, issuer, id, deviceID, addr, key, expiryUTC, 1)
	} else {
		err = updErr
	}
	if errors.Is(err, store.ErrManifestBindingConflict) {
		c.manifestShadow.setCachedHint(networkKey, nil)
		c.manifestShadow.setDiag(networkKey, manifestShadowRuntimeDiag{
			lastError: err.Error(),
		})
		log.Warnf("manifest shadow registration binding conflict froze instance network=%s device=%s", networkKey, deviceID)
		return nil
	} else if err != nil {
		log.Warnf("manifest shadow registration binding was not recorded network=%s err=%v", networkKey, err)
		return nil
	}
	if _, pubErr := c.reconcileAndPublishShadowLocked(ctx, networkKey, false); pubErr != nil {
		log.Debugf("manifest shadow live publish deferred network=%s: %v", networkKey, pubErr)
		return c.manifestShadow.CachedHint(networkKey)
	}
	return c.manifestShadow.CachedHint(networkKey)
}
