package control

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
	"sdl-control/control/store"
	"sdl-control/protocol"
	"sdl-control/protocol/pb"
)

const (
	HRWRendezvousCapability       = "hrw_rendezvous_v1"
	PeerPunchCoordCapability      = "peer_punch_coord_v1"
	GatewayObservedAddrCapability = "gateway_observed_addr_v1"
)

func defaultNetworkPunchPolicy(networkKey string) store.NetworkPunchPolicy {
	return store.NetworkPunchPolicy{
		NetworkKey:             strings.TrimSpace(networkKey),
		AutonomousPunchEnabled: false,
		PunchPolicyEpoch:       1,
	}
}

func (c *Controller) WarmupNetworkPunchPolicies(ctx context.Context) {
	if c == nil || c.pgStore == nil {
		return
	}
	issuer := c.effectiveAuthorityIssuer()
	if issuer == "" {
		return
	}
	policies, err := c.pgStore.ListNetworkPunchPolicies(ctx, issuer)
	if err != nil {
		log.Warnf("warmup network punch policies failed: %v", err)
		return
	}
	for _, p := range policies {
		c.cacheNetworkPunchPolicy(p)
	}
}

func (c *Controller) GetNetworkPunchPolicy(networkKey string) store.NetworkPunchPolicy {
	networkKey = strings.TrimSpace(networkKey)
	if c == nil || networkKey == "" {
		return defaultNetworkPunchPolicy(networkKey)
	}
	c.punchPolicyMu.RLock()
	cached, ok := c.punchPolicies[networkKey]
	c.punchPolicyMu.RUnlock()
	if ok {
		if cached.PunchPolicyEpoch == 0 {
			cached.PunchPolicyEpoch = 1
		}
		return cached
	}
	if c.pgStore != nil {
		issuer := c.effectiveAuthorityIssuer()
		if issuer != "" {
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			p, err := c.pgStore.GetNetworkPunchPolicy(ctx, issuer, networkKey)
			cancel()
			if err == nil {
				if p.PunchPolicyEpoch == 0 {
					p.PunchPolicyEpoch = 1
				}
				c.cacheNetworkPunchPolicy(p)
				return p
			}
			if !errors.Is(err, sql.ErrNoRows) {
				log.Warnf("read network punch policy failed network=%s err=%v", networkKey, err)
			}
		}
	}
	return defaultNetworkPunchPolicy(networkKey)
}

func (c *Controller) SetNetworkAutonomousPunch(ctx context.Context, networkKey string, enabled bool) (store.NetworkPunchPolicy, error) {
	networkKey = strings.TrimSpace(networkKey)
	if networkKey == "" {
		return store.NetworkPunchPolicy{}, errors.New("network_key is required")
	}
	if !enabled {
		gateMu := c.retirementGateLock(networkKey)
		gateMu.Lock()
		defer gateMu.Unlock()
		curMode, modeErr := c.ResolveNetworkRetirementMode(ctx, networkKey)
		if modeErr != nil {
			return store.NetworkPunchPolicy{}, fmt.Errorf("verify network retirement_mode failed: %w", modeErr)
		}
		if curMode == store.RetirementModeRequireModern || curMode == store.RetirementModeModernOnly {
			return store.NetworkPunchPolicy{}, fmt.Errorf("cannot disable autonomous_punch_enabled while retirement_mode=%s (roll back retirement_mode to compatible first)", curMode)
		}
	}
	if c.pgStore != nil {
		issuer := c.effectiveAuthorityIssuer()
		if issuer == "" {
			return store.NetworkPunchPolicy{}, errors.New("manifest issuer is not configured")
		}
		p, err := c.pgStore.SetNetworkAutonomousPunch(ctx, issuer, networkKey, enabled)
		if err != nil {
			return store.NetworkPunchPolicy{}, fmt.Errorf("persist autonomous punch policy failed: %w", err)
		}
		if p.PunchPolicyEpoch == 0 {
			p.PunchPolicyEpoch = 1
		}
		c.cacheNetworkPunchPolicy(p)
		// Sync ondemand cache (SetNetworkAutonomousPunch also bumped sync_policy_epoch in DB)
		// and wake Dormant clients via Gateway hint.
		if odPolicy, odErr := c.pgStore.GetNetworkOnDemandPolicy(ctx, issuer, networkKey); odErr == nil {
			normalizeOnDemandPolicyDefaults(&odPolicy)
			c.cacheNetworkOnDemandPolicy(odPolicy)
			c.PushPolicyWakeupHintToConnectedGateways(networkKey, odPolicy)
		}
		return p, nil
	}
	c.punchPolicyMu.Lock()
	if c.punchPolicies == nil {
		c.punchPolicies = make(map[string]store.NetworkPunchPolicy)
	}
	cur, ok := c.punchPolicies[networkKey]
	if !ok {
		cur = defaultNetworkPunchPolicy(networkKey)
	}
	cur.AutonomousPunchEnabled = enabled
	cur.PunchPolicyEpoch++
	c.punchPolicies[networkKey] = cur
	c.punchPolicyMu.Unlock()

	odPolicy := c.bumpSyncPolicyEpochAndCache(networkKey)
	c.PushPolicyWakeupHintToConnectedGateways(networkKey, odPolicy)
	return cur, nil
}

func clientPunchScheduleKey(networkKey string, virtualIP uint32) string {
	return strings.TrimSpace(networkKey) + "\x00" + strconv.FormatUint(uint64(virtualIP), 10)
}

func (c *Controller) resetClientPunchScheduleSeq(networkKey string, virtualIP uint32) uint64 {
	c.punchScheduleSeqMu.Lock()
	defer c.punchScheduleSeqMu.Unlock()
	if c.punchScheduleSeqs == nil {
		c.punchScheduleSeqs = make(map[string]uint64)
	}
	key := clientPunchScheduleKey(networkKey, virtualIP)
	c.punchScheduleSeqs[key] = 1
	return 1
}

func (c *Controller) nextClientPunchScheduleSeq(networkKey string, virtualIP uint32) uint64 {
	c.punchScheduleSeqMu.Lock()
	defer c.punchScheduleSeqMu.Unlock()
	if c.punchScheduleSeqs == nil {
		c.punchScheduleSeqs = make(map[string]uint64)
	}
	key := clientPunchScheduleKey(networkKey, virtualIP)
	next := c.punchScheduleSeqs[key] + 1
	c.punchScheduleSeqs[key] = next
	return next
}

func resolveDefaultPunchCoordinator(policy store.NetworkPunchPolicy, receiver ClientInfo) pb.PunchCoordinatorMode {
	if policy.AutonomousPunchEnabled && hasCapability(receiver.Capabilities, PeerPunchCoordCapability) {
		return pb.PunchCoordinatorMode_PUNCH_COORDINATOR_PEER
	}
	return pb.PunchCoordinatorMode_PUNCH_COORDINATOR_CONTROL
}

func resolvePairPunchCoordinator(policy store.NetworkPunchPolicy, receiver, peer ClientInfo) pb.PunchCoordinatorMode {
	if policy.AutonomousPunchEnabled &&
		hasCapability(receiver.Capabilities, PeerPunchCoordCapability) &&
		hasCapability(peer.Capabilities, PeerPunchCoordCapability) {
		return pb.PunchCoordinatorMode_PUNCH_COORDINATOR_PEER
	}
	return pb.PunchCoordinatorMode_PUNCH_COORDINATOR_CONTROL
}

func annotateDeviceInfoListPunchCoordinator(
	policy store.NetworkPunchPolicy,
	receiver ClientInfo,
	clients map[uint32]ClientInfo,
	deviceInfoList []*pb.DeviceInfo,
) {
	for _, item := range deviceInfoList {
		if item == nil {
			continue
		}
		peer, ok := clients[item.GetVirtualIp()]
		if !ok {
			item.PunchCoordinator = pb.PunchCoordinatorMode_PUNCH_COORDINATOR_CONTROL
			continue
		}
		item.PunchCoordinator = resolvePairPunchCoordinator(policy, receiver, peer)
	}
}

// BuildPushDeviceListPacketsForNetwork pushes an authoritative DeviceList (with
// updated punch_policy_epoch, per-session punch_schedule_seq, and per-pair
// DeviceInfo.punch_coordinator) to every online client in the target network.
func (c *Controller) BuildPushDeviceListPacketsForNetwork(networkKey string) ([]*protocol.Packet, error) {
	networkKey = strings.TrimSpace(networkKey)
	if networkKey == "" {
		return nil, nil
	}
	var snapshots []pushDeviceListSnapshot
	c.nc.forEachVirtualNetworkRead(networkKey, func(_ string, network *NetworkInfo) bool {
		snapshots = make([]pushDeviceListSnapshot, 0, len(network.Clients))
		for targetIP, targetClient := range network.Clients {
			if !targetClient.ControlOnline {
				continue
			}
			targetNetworkKey := clientNetworkKey(targetClient, network.Group)
			deviceInfoList := buildDeviceInfoListWithOptions(
				network.Clients,
				targetIP,
				c.GetNetworkRetirementMode(targetNetworkKey) == store.RetirementModeModernOnly,
			)
			c.enrichDeviceInfoListExitNodesFromClients(deviceInfoList, network.Clients)
			policy := c.GetNetworkPunchPolicy(targetNetworkKey)
			annotateDeviceInfoListPunchCoordinator(policy, targetClient, network.Clients, deviceInfoList)
			snapshots = append(snapshots, pushDeviceListSnapshot{
				targetNetworkKey:        targetNetworkKey,
				targetIP:                targetIP,
				targetDeviceID:          targetClient.DeviceId,
				targetDevicePubKey:      append([]byte(nil), targetClient.DevicePubKey...),
				targetCapabilities:      append([]string(nil), targetClient.Capabilities...),
				epoch:                   uint32(network.Epoch),
				deviceInfoList:          deviceInfoList,
				punchPolicyEpoch:        policy.PunchPolicyEpoch,
				punchScheduleSeq:        c.nextClientPunchScheduleSeq(targetNetworkKey, targetIP),
				defaultPunchCoordinator: resolveDefaultPunchCoordinator(policy, targetClient),
			})
		}
		return false
	})
	return c.buildPushDeviceListPacketsFromSnapshots(snapshots)
}
