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
	c.punchPolicyMu.Lock()
	defer c.punchPolicyMu.Unlock()
	if c.punchPolicies == nil {
		c.punchPolicies = make(map[string]store.NetworkPunchPolicy, len(policies))
	}
	for _, p := range policies {
		if p.PunchPolicyEpoch == 0 {
			p.PunchPolicyEpoch = 1
		}
		c.punchPolicies[strings.TrimSpace(p.NetworkKey)] = p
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
				c.punchPolicyMu.Lock()
				if c.punchPolicies == nil {
					c.punchPolicies = make(map[string]store.NetworkPunchPolicy)
				}
				c.punchPolicies[networkKey] = p
				c.punchPolicyMu.Unlock()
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
		c.punchPolicyMu.Lock()
		if c.punchPolicies == nil {
			c.punchPolicies = make(map[string]store.NetworkPunchPolicy)
		}
		c.punchPolicies[networkKey] = p
		c.punchPolicyMu.Unlock()
		// Sync ondemand cache (SetNetworkAutonomousPunch also bumped sync_policy_epoch in DB)
		// and wake Dormant clients via Gateway hint.
		if odPolicy, odErr := c.pgStore.GetNetworkOnDemandPolicy(ctx, issuer, networkKey); odErr == nil {
			normalizeOnDemandPolicyDefaults(&odPolicy)
			c.ondemandPolicyMu.Lock()
			if c.ondemandPolicies == nil {
				c.ondemandPolicies = make(map[string]store.NetworkOnDemandPolicy)
			}
			c.ondemandPolicies[networkKey] = odPolicy
			c.ondemandPolicyMu.Unlock()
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
	var packets []*protocol.Packet
	var buildErr error
	c.nc.forEachVirtualNetworkRead(networkKey, func(_ string, network *NetworkInfo) bool {
		for targetIP, targetClient := range network.Clients {
			if !targetClient.ControlOnline {
				continue
			}
			targetNetworkKey := clientNetworkKey(targetClient, network.Group)
			gatewayGrants, gatewayPolicyRev := c.buildGatewayAccessGrantsForExistingClient(targetNetworkKey, targetIP, targetClient.DeviceId, targetClient.Capabilities)
			deviceInfoList := buildDeviceInfoList(network.Clients, targetIP)
			c.enrichDeviceInfoListExitNodesFromClients(deviceInfoList, network.Clients)
			policy := c.GetNetworkPunchPolicy(targetNetworkKey)
			annotateDeviceInfoListPunchCoordinator(policy, targetClient, network.Clients, deviceInfoList)
			seq := c.nextClientPunchScheduleSeq(targetNetworkKey, targetIP)
			packet, err := c.buildPushDeviceListPacket(
				targetNetworkKey,
				targetIP,
				uint32(network.Epoch),
				deviceInfoList,
				gatewayGrants,
				gatewayPolicyRev,
				c.ManifestShadowHintForNetwork(targetNetworkKey, targetClient.Capabilities),
				policy.PunchPolicyEpoch,
				seq,
				resolveDefaultPunchCoordinator(policy, targetClient),
			)
			if err != nil {
				buildErr = err
				return false
			}
			packets = append(packets, packet)
		}
		return false
	})
	if buildErr != nil {
		return nil, buildErr
	}
	return packets, nil
}
