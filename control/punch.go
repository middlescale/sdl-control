package control

import (
	"fmt"
	"net"
	"strings"
	"time"

	"sdl-control/protocol"
	"sdl-control/protocol/pb"
	"sdl-control/util"

	log "github.com/sirupsen/logrus"
	"google.golang.org/protobuf/proto"
)

// HandleClientStatusInfoPacket updates slimmed runtime telemetry and Exit Node
// advertisement/readiness state for the registered client. Control-coordinated
// hole punching (PunchStart/PunchRequest/PunchAck/PunchResult) is physically
// retired in Phase 5 P5-03; peers coordinate NAT traversal autonomously.
func (c *Controller) HandleClientStatusInfoPacket(request *protocol.Packet) (bool, error) {
	return c.HandleClientStatusInfoPacketInNetwork(request, request.RouteNetworkKey)
}

func (c *Controller) HandleClientStatusInfoPacketInNetwork(request *protocol.Packet, networkKey string) (bool, error) {
	var status pb.ClientStatusInfo
	if err := proto.Unmarshal(request.Payload, &status); err != nil {
		return false, fmt.Errorf("ClientStatusInfo unmarshal error: %v", err)
	}
	srcIP := util.IpToUint32(request.SrcIP)
	if status.GetSource() != 0 && status.GetSource() != srcIP {
		return false, fmt.Errorf("client status source mismatch: %d != %d", status.GetSource(), srcIP)
	}
	now := time.Now().Unix()
	clientStatus := &ClientStatusInfo{
		P2PList:            make([]net.IP, 0, len(status.GetP2PList())),
		UpStream:           status.GetUpStream(),
		DownStream:         status.GetDownStream(),
		UpdateTime:         now,
		ExitNodeAdvertised: status.GetExitNodeAdvertised(),
		ExitNodeLocalReady: status.GetExitNodeLocalReady(),
	}
	for _, item := range status.GetP2PList() {
		clientStatus.P2PList = append(clientStatus.P2PList, util.Uint32ToIP(item.GetNextIp()))
	}
	reachable := len(clientStatus.P2PList) > 0
	c.nc.VirtualNetwork.mutex.Lock()
	defer c.nc.VirtualNetwork.mutex.Unlock()
	for key, network := range c.nc.VirtualNetwork.data {
		if strings.TrimSpace(networkKey) != "" && key != networkKey {
			continue
		}
		client, ok := network.Clients[srcIP]
		if !ok {
			continue
		}
		client.ControlOnline = true
		client.ControlLastSeen = now
		client.DataPlaneReachable = reachable
		if reachable {
			client.DataPlaneLastSeen = now
		}
		changed := client.PreferredChannelMode != status.GetPreferredChannelMode()
		if client.ClientStatus == nil ||
			client.ClientStatus.ExitNodeAdvertised != clientStatus.ExitNodeAdvertised ||
			client.ClientStatus.ExitNodeLocalReady != clientStatus.ExitNodeLocalReady {
			changed = true
		}
		client.ClientStatus = clientStatus
		client.PreferredChannelMode = status.GetPreferredChannelMode()
		network.UpsertClient(srcIP, client)
		return changed, nil
	}
	return false, fmt.Errorf("client %s not registered", request.SrcIP)
}

func (c *Controller) HandleControlPacket(request *protocol.Packet, remoteAddr net.Addr) (*protocol.Packet, error) {
	return c.HandleControlPacketInNetwork(request, remoteAddr, request.RouteNetworkKey)
}

func (c *Controller) HandleControlPacketInNetwork(request *protocol.Packet, remoteAddr net.Addr, networkKey string) (*protocol.Packet, error) {
	switch protocol.ControlProtocol(request.AppProto) {
	case protocol.ControlPing:
		pingTime, _, err := protocol.ParsePingPayload(request.Payload)
		if err != nil {
			return nil, err
		}
		epoch := c.nc.TouchClientByIPInNetwork(networkKey, request.SrcIP)
		if epoch == 0 {
			log.Warnf("received control ping from srcIP=%s but client touch failed, sending disconnect packet", request.SrcIP)
			return c.buildDisconnectPacket(request), nil
		}
		payload := protocol.BuildPingPayload(pingTime, epoch)
		return &protocol.Packet{
			Ver:       protocol.V3,
			Proto:     protocol.ProtocolControl,
			AppProto:  protocol.AppProtocol(protocol.ControlPong),
			SourceTTL: protocol.MAX_TTL,
			TTL:       protocol.MAX_TTL,
			SrcIP:     request.DstIP,
			DstIP:     request.SrcIP,
			Payload:   payload,
		}, nil
	case protocol.ControlAddrRequest:
		payload, err := protocol.BuildAddrPayloadByAddr(remoteAddr)
		if err != nil {
			return nil, err
		}
		return &protocol.Packet{
			Ver:       protocol.V3,
			Proto:     protocol.ProtocolControl,
			AppProto:  protocol.AppProtocol(protocol.ControlAddrResponse),
			SourceTTL: protocol.MAX_TTL,
			TTL:       protocol.MAX_TTL,
			SrcIP:     request.DstIP,
			DstIP:     request.SrcIP,
			Payload:   payload,
		}, nil
	default:
		return nil, fmt.Errorf("unsupported control protocol: %d", request.AppProto)
	}
}
