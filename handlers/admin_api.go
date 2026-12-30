package handlers

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"sdl-control/control"
	"sdl-control/util"

	log "github.com/sirupsen/logrus"
)

func executeAdminRequest(ctrl *control.Controller, version string, req adminRequest) adminResponse {
	switch req.Action {
	case "control_traffic":
		return adminResponse{OK: true, ControlTraffic: controlTraffic.snapshot()}
	case "version":
		return adminResponse{OK: true, Version: strings.TrimSpace(version)}
	case "create_user":
		user, err := ctrl.UMCreateUserWithID(strings.TrimSpace(req.UserID), strings.TrimSpace(req.Group), strings.TrimSpace(req.Domain))
		if err != nil {
			return adminResponse{OK: false, Error: err.Error()}
		}
		return adminResponse{OK: true, UserID: user.UserID, Name: user.Name, Domain: user.Domain}
	case "list_users":
		users, err := ctrl.UMListUsers(strings.TrimSpace(req.IDFilter), strings.TrimSpace(req.NameFilter))
		if err != nil {
			return adminResponse{OK: false, Error: err.Error()}
		}
		return adminResponse{OK: true, Users: users}
	case "issue_device_ticket", "issue_auth_ticket":
		group := strings.TrimSpace(req.Group)
		if group == "" {
			group = "default.ms.net"
		}
		ttl := req.TTLSeconds
		if ttl <= 0 {
			ttl = 300
		}
		t, err := ctrl.UMIssueDeviceTicket(strings.TrimSpace(req.UserID), group, time.Duration(ttl)*time.Second)
		if err != nil {
			return adminResponse{OK: false, Error: err.Error()}
		}
		return adminResponse{OK: true, Ticket: t.Ticket, ExpireAtUnix: t.ExpireAt.Unix()}
	case "register_gateway", "gateway_enlist":
		gatewayID := strings.TrimSpace(req.GatewayID)
		if gatewayID == "" {
			return adminResponse{OK: false, Error: "gateway_id required"}
		}
		if err := ctrl.ApproveGatewayNodeByID(gatewayID); err != nil {
			return adminResponse{OK: false, Error: err.Error()}
		}
		ctrl.NotifyShadowAuthorityChanged()
		if pushPackets, pushErr := ctrl.BuildPushDeviceListPacketsForGatewayChangeIfNeeded(); pushErr != nil {
			log.Errorf("BuildPushDeviceListPacketsForGatewayChangeIfNeeded error: %v", pushErr)
		} else {
			for _, push := range pushPackets {
				if push == nil || push.DstIP == nil {
					continue
				}
				if err := quicStreams.writeToRoute(push.RouteNetworkKey, util.IpToUint32(push.DstIP), push.Marshal()); err != nil {
					log.Warnf("PushDeviceList dispatch failed: %s err=%v", push.DstIP, err)
				}
			}
		}
		return adminResponse{OK: true}
	case "delist_gateway", "gateway_delist":
		gatewayID := strings.TrimSpace(req.GatewayID)
		if gatewayID == "" {
			return adminResponse{OK: false, Error: "gateway_id required"}
		}
		if err := ctrl.DelistGatewayNodeByID(gatewayID); err != nil {
			return adminResponse{OK: false, Error: err.Error()}
		}
		ctrl.NotifyShadowAuthorityChanged()
		if pushPackets, pushErr := ctrl.BuildPushDeviceListPacketsForGatewayChangeIfNeeded(); pushErr != nil {
			log.Errorf("BuildPushDeviceListPacketsForGatewayChangeIfNeeded error: %v", pushErr)
		} else {
			for _, push := range pushPackets {
				if push == nil || push.DstIP == nil {
					continue
				}
				if err := quicStreams.writeToRoute(push.RouteNetworkKey, util.IpToUint32(push.DstIP), push.Marshal()); err != nil {
					log.Warnf("PushDeviceList dispatch failed: %s err=%v", push.DstIP, err)
				}
			}
		}
		return adminResponse{OK: true}
	case "list_gateway", "gateway_list":
		return adminResponse{OK: true, Gateways: ctrl.ListGateways()}
	case "exit_node_list":
		return adminResponse{OK: true, ExitNodes: ctrl.ListExitNodes(strings.TrimSpace(req.UserID))}
	case "exit_node_approve":
		userID, deviceID, err := ctrl.ApproveExitNodeTarget(
			strings.TrimSpace(req.UserID),
			strings.TrimSpace(req.DeviceID),
			strings.TrimSpace(req.Name),
		)
		if err != nil {
			return adminResponse{OK: false, Error: err.Error()}
		}
		ctrl.NotifyShadowAuthorityChanged()
		if pushPackets, pushErr := ctrl.BuildPushDeviceListPacketsForAuthedDeviceChange(userID, deviceID); pushErr != nil {
			log.Errorf("BuildPushDeviceListPacketsForAuthedDeviceChange error: %v", pushErr)
		} else {
			for _, push := range pushPackets {
				if push == nil || push.DstIP == nil {
					continue
				}
				if err := quicStreams.writeToRoute(push.RouteNetworkKey, util.IpToUint32(push.DstIP), push.Marshal()); err != nil {
					log.Warnf("PushDeviceList dispatch failed: %s err=%v", push.DstIP, err)
				}
			}
		}
		return adminResponse{OK: true, ExitNodes: ctrl.ListExitNodes(userID)}
	case "exit_node_revoke":
		if err := ctrl.RevokeExitNode(strings.TrimSpace(req.UserID), strings.TrimSpace(req.DeviceID)); err != nil {
			return adminResponse{OK: false, Error: err.Error()}
		}
		ctrl.NotifyShadowAuthorityChanged()
		if pushPackets, pushErr := ctrl.BuildPushDeviceListPacketsForAuthedDeviceChange(strings.TrimSpace(req.UserID), strings.TrimSpace(req.DeviceID)); pushErr != nil {
			log.Errorf("BuildPushDeviceListPacketsForAuthedDeviceChange error: %v", pushErr)
		} else {
			for _, push := range pushPackets {
				if push == nil || push.DstIP == nil {
					continue
				}
				if err := quicStreams.writeToRoute(push.RouteNetworkKey, util.IpToUint32(push.DstIP), push.Marshal()); err != nil {
					log.Warnf("PushDeviceList dispatch failed: %s err=%v", push.DstIP, err)
				}
			}
		}
		return adminResponse{OK: true, ExitNodes: ctrl.ListExitNodes(strings.TrimSpace(req.UserID))}
	case "list_device", "list_devices":
		userID := strings.TrimSpace(req.UserID)
		if userID == "" {
			return adminResponse{OK: false, Error: "user_id required"}
		}
		return adminResponse{OK: true, Devices: ctrl.ListDevices(userID)}
	case "extend_device_expiry":
		userID := strings.TrimSpace(req.UserID)
		if userID == "" {
			return adminResponse{OK: false, Error: "user_id required"}
		}
		ttl := req.TTLSeconds
		if ttl <= 0 {
			ttl = int64((30 * 24 * time.Hour).Seconds())
		}
		updated, err := ctrl.UMExtendAuthedDeviceExpiry(
			userID,
			strings.TrimSpace(req.Group),
			strings.TrimSpace(req.DeviceID),
			time.Duration(ttl)*time.Second,
			req.All,
		)
		if err != nil {
			return adminResponse{OK: false, Error: err.Error()}
		}
		ctrl.NotifyShadowAuthorityChanged()
		devices := ctrl.ListDevices(userID)
		return adminResponse{
			OK:             true,
			Devices:        devices,
			UpdatedDevices: selectUpdatedDeviceViews(updated, devices),
			UpdatedCount:   len(updated),
		}
	case "delete_device":
		userID := strings.TrimSpace(req.UserID)
		if userID == "" {
			return adminResponse{OK: false, Error: "user_id required"}
		}
		deleted, err := ctrl.DeleteAuthedDevice(userID, strings.TrimSpace(req.Group), strings.TrimSpace(req.DeviceID))
		if err != nil {
			return adminResponse{OK: false, Error: err.Error()}
		}
		ctrl.NotifyShadowAuthorityChanged()
		if pushPackets, pushErr := ctrl.BuildPushDeviceListPacketsForGatewayChange(); pushErr != nil {
			log.Errorf("BuildPushDeviceListPacketsForGatewayChange error: %v", pushErr)
		} else {
			for _, push := range pushPackets {
				if push == nil || push.DstIP == nil {
					continue
				}
				if err := quicStreams.writeToRoute(push.RouteNetworkKey, util.IpToUint32(push.DstIP), push.Marshal()); err != nil {
					log.Warnf("PushDeviceList dispatch failed: %s err=%v", push.DstIP, err)
				}
			}
		}
		devices := ctrl.ListDevices(userID)
		return adminResponse{
			OK:             true,
			Devices:        devices,
			UpdatedDevices: selectUpdatedDeviceViews(deleted, devices),
			UpdatedCount:   len(deleted),
		}
	case "rename_device":
		userID := strings.TrimSpace(req.UserID)
		if userID == "" {
			return adminResponse{OK: false, Error: "user_id required"}
		}
		renamed, err := ctrl.RenameAuthedDevice(userID, strings.TrimSpace(req.Group), strings.TrimSpace(req.DeviceID), strings.TrimSpace(req.Name))
		if err != nil {
			return adminResponse{OK: false, Error: err.Error()}
		}
		ctrl.NotifyShadowAuthorityChanged(control.NewNetworkIdentity(renamed.GroupName, renamed.UserID).Key())
		if pushPackets, pushErr := ctrl.BuildPushDeviceListPacketsForGatewayChange(); pushErr != nil {
			log.Errorf("BuildPushDeviceListPacketsForGatewayChange error: %v", pushErr)
		} else {
			for _, push := range pushPackets {
				if push == nil || push.DstIP == nil {
					continue
				}
				if err := quicStreams.writeToRoute(push.RouteNetworkKey, util.IpToUint32(push.DstIP), push.Marshal()); err != nil {
					log.Warnf("PushDeviceList dispatch failed: %s err=%v", push.DstIP, err)
				}
			}
		}
		devices := ctrl.ListDevices(userID)
		return adminResponse{
			OK:             true,
			Devices:        devices,
			UpdatedDevices: selectUpdatedDeviceViews([]control.UMAuthDevice{renamed}, devices),
			UpdatedCount:   1,
		}
	case "dns_domains":
		return adminResponse{OK: true, Domains: ctrl.ListDNSDomains()}
	case "dns_snapshot":
		domain := strings.TrimSpace(req.Domain)
		snapshot, err := ctrl.BuildDNSSnapshot(domain, strings.TrimSpace(req.Group))
		if err != nil {
			return adminResponse{OK: false, Error: err.Error()}
		}
		return adminResponse{OK: true, DNSSnapshot: snapshot}
	case "collect_debug":
		timeoutSec := req.TimeoutSec
		if timeoutSec <= 0 {
			timeoutSec = 10
		}
		packet, targetIP, requestID, err := ctrl.PrepareDebugCollectByName(
			strings.TrimSpace(req.Name),
			strings.TrimSpace(req.UserID),
			strings.TrimSpace(req.Group),
			req.Sections,
		)
		if err != nil {
			return adminResponse{OK: false, Error: err.Error()}
		}
		if err := quicStreams.writeToRoute(packet.RouteNetworkKey, targetIP, packet.Marshal()); err != nil {
			ctrl.CancelDebugCollect(requestID)
			return adminResponse{OK: false, Error: err.Error()}
		}
		result, err := ctrl.AwaitDebugCollect(requestID, time.Duration(timeoutSec)*time.Second)
		if err != nil {
			return adminResponse{OK: false, Error: err.Error()}
		}
		raw := json.RawMessage(result.SnapshotJSON)
		if !json.Valid(raw) {
			raw, err = json.Marshal(map[string]string{"raw": result.SnapshotJSON})
			if err != nil {
				return adminResponse{OK: false, Error: err.Error()}
			}
		}
		return adminResponse{OK: true, DebugResult: raw, DebugPath: result.SavedPath}
	case "start_debug_watch":
		timeoutSec := req.TimeoutSec
		if timeoutSec <= 0 {
			timeoutSec = 10
		}
		durationSec := req.DurationSec
		if durationSec <= 0 {
			durationSec = 300
		}
		packet, targetIP, requestID, err := ctrl.PrepareDebugWatchStartByName(
			strings.TrimSpace(req.Name),
			strings.TrimSpace(req.UserID),
			strings.TrimSpace(req.Group),
			req.Sections,
			time.Duration(durationSec)*time.Second,
		)
		if err != nil {
			return adminResponse{OK: false, Error: err.Error()}
		}
		if err := quicStreams.writeToRoute(packet.RouteNetworkKey, targetIP, packet.Marshal()); err != nil {
			ctrl.CancelDebugWatchStart(requestID)
			return adminResponse{OK: false, Error: err.Error()}
		}
		result, err := ctrl.AwaitDebugWatchStart(requestID, time.Duration(timeoutSec)*time.Second)
		if err != nil {
			return adminResponse{OK: false, Error: err.Error()}
		}
		return adminResponse{OK: true, DebugWatchID: result.WatchID, DebugPath: result.SavedPath}
	case "stop_debug_watch":
		timeoutSec := req.TimeoutSec
		if timeoutSec <= 0 {
			timeoutSec = 10
		}
		packet, targetIP, requestID, err := ctrl.PrepareDebugWatchStopByName(
			strings.TrimSpace(req.Name),
			strings.TrimSpace(req.UserID),
			strings.TrimSpace(req.Group),
		)
		if err != nil {
			return adminResponse{OK: false, Error: err.Error()}
		}
		if err := quicStreams.writeToRoute(packet.RouteNetworkKey, targetIP, packet.Marshal()); err != nil {
			ctrl.CancelDebugWatchStop(requestID)
			return adminResponse{OK: false, Error: err.Error()}
		}
		result, err := ctrl.AwaitDebugWatchStop(requestID, time.Duration(timeoutSec)*time.Second)
		if err != nil {
			return adminResponse{OK: false, Error: err.Error()}
		}
		return adminResponse{OK: true, DebugWatchID: result.WatchID, DebugPath: result.SavedPath}
	case "manifest_shadow_status":
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		status := ctrl.ManifestShadowStatus(ctx)
		return adminResponse{OK: true, ManifestShadow: &status}
	case "manifest_shadow_provision":
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if strings.TrimSpace(req.NetworkKey) != "" {
			id, _, err := ctrl.ProvisionShadowNetworkInstance(ctx, strings.TrimSpace(req.NetworkKey), strings.TrimSpace(req.InstanceID))
			if err != nil {
				return adminResponse{OK: false, Error: err.Error()}
			}
			status := ctrl.ManifestShadowStatus(ctx)
			return adminResponse{OK: true, Provisioned: map[string]string{strings.TrimSpace(req.NetworkKey): id}, ManifestShadow: &status}
		}
		provisioned, err := ctrl.BackfillShadowNetworkInstances(ctx)
		if err != nil {
			return adminResponse{OK: false, Error: err.Error()}
		}
		status := ctrl.ManifestShadowStatus(ctx)
		return adminResponse{OK: true, Provisioned: provisioned, ManifestShadow: &status}
	case "manifest_shadow_retire":
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		id, err := ctrl.RetireShadowNetworkInstance(ctx, strings.TrimSpace(req.NetworkKey))
		if err != nil {
			return adminResponse{OK: false, Error: err.Error()}
		}
		status := ctrl.ManifestShadowStatus(ctx)
		return adminResponse{OK: true, Provisioned: map[string]string{strings.TrimSpace(req.NetworkKey): id}, ManifestShadow: &status}
	case "manifest_shadow_publish":
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := ctrl.PublishShadowManifest(ctx, strings.TrimSpace(req.NetworkKey), req.ForceRenew); err != nil {
			status := ctrl.ManifestShadowStatus(ctx)
			return adminResponse{OK: false, Error: err.Error(), ManifestShadow: &status}
		}
		status := ctrl.ManifestShadowStatus(ctx)
		return adminResponse{OK: true, ManifestShadow: &status}
	case "manifest_shadow_record_binding":
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := ctrl.RecordAdminShadowBinding(ctx, strings.TrimSpace(req.NetworkKey), strings.TrimSpace(req.DeviceID), strings.TrimSpace(req.VirtualIP), strings.TrimSpace(req.DevicePubKey)); err != nil {
			status := ctrl.ManifestShadowStatus(ctx)
			return adminResponse{OK: false, Error: err.Error(), ManifestShadow: &status}
		}
		status := ctrl.ManifestShadowStatus(ctx)
		return adminResponse{OK: true, ManifestShadow: &status}
	case "manifest_shadow_set_enabled":
		if req.Enabled == nil {
			return adminResponse{OK: false, Error: "enabled boolean is required"}
		}
		if err := ctrl.SetManifestShadowEnabled(*req.Enabled); err != nil {
			return adminResponse{OK: false, Error: err.Error()}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		status := ctrl.ManifestShadowStatus(ctx)
		return adminResponse{OK: true, ManifestShadow: &status}
	case "manifest_authority_set":
		if req.Enabled == nil || strings.TrimSpace(req.NetworkKey) == "" {
			return adminResponse{OK: false, Error: "network_key and enabled boolean are required"}
		}
		allowLegacy := true
		if req.AllowLegacyTickets != nil {
			allowLegacy = *req.AllowLegacyTickets
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		st, err := ctrl.SetNetworkAuthorityMode(ctx, strings.TrimSpace(req.NetworkKey), *req.Enabled, allowLegacy)
		if err != nil {
			return adminResponse{OK: false, Error: err.Error()}
		}
		if pushPackets, pushErr := ctrl.BuildPushDeviceListPacketsForNetwork(strings.TrimSpace(req.NetworkKey)); pushErr != nil {
			log.Errorf("BuildPushDeviceListPacketsForNetwork after manifest_authority_set error: %v", pushErr)
		} else {
			for _, push := range pushPackets {
				if push == nil || push.DstIP == nil {
					continue
				}
				if err := quicStreams.writeToRoute(push.RouteNetworkKey, util.IpToUint32(push.DstIP), push.Marshal()); err != nil {
					log.Warnf("PushDeviceList after manifest_authority_set dispatch failed: %s err=%v", push.DstIP, err)
				}
			}
		}
		status := ctrl.ManifestShadowStatus(ctx)
		return adminResponse{OK: true, Authority: st, ManifestShadow: &status}
	case "manifest_rebind_vip":
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		riskTTL := time.Duration(req.TTLSeconds) * time.Second
		op, err := ctrl.RebindFixedVIP(
			ctx,
			strings.TrimSpace(req.NetworkKey),
			strings.TrimSpace(req.VirtualIP),
			strings.TrimSpace(req.DeviceID),
			strings.TrimSpace(req.DevicePubKey),
			riskTTL,
		)
		if err != nil {
			return adminResponse{OK: false, Error: err.Error()}
		}
		return adminResponse{OK: true, Authority: op}
	case "revocation_retention_set":
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := ctrl.SetRevocationRetentionFloor(ctx, req.MinRetainedSeq); err != nil {
			return adminResponse{OK: false, Error: err.Error()}
		}
		return adminResponse{OK: true}
	case "gateway_revocation_status":
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		st, err := ctrl.GetRevocationStatus(ctx)
		if err != nil {
			return adminResponse{OK: false, Error: err.Error()}
		}
		return adminResponse{OK: true, Authority: st}
	case "network_punch_policy_get":
		networkKey := strings.TrimSpace(req.NetworkKey)
		if networkKey == "" {
			return adminResponse{OK: false, Error: "network_key is required"}
		}
		policy := ctrl.GetNetworkPunchPolicy(networkKey)
		return adminResponse{OK: true, Authority: policy}
	case "network_punch_policy_set":
		networkKey := strings.TrimSpace(req.NetworkKey)
		if req.Enabled == nil || networkKey == "" {
			return adminResponse{OK: false, Error: "network_key and enabled boolean are required"}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		policy, err := ctrl.SetNetworkAutonomousPunch(ctx, networkKey, *req.Enabled)
		if err != nil {
			return adminResponse{OK: false, Error: err.Error()}
		}
		if pushPackets, pushErr := ctrl.BuildPushDeviceListPacketsForNetwork(networkKey); pushErr != nil {
			log.Errorf("BuildPushDeviceListPacketsForNetwork error: %v", pushErr)
		} else {
			for _, push := range pushPackets {
				if push == nil || push.DstIP == nil {
					continue
				}
				if err := quicStreams.writeToRoute(push.RouteNetworkKey, util.IpToUint32(push.DstIP), push.Marshal()); err != nil {
					log.Warnf("PushDeviceList dispatch failed: %s err=%v", push.DstIP, err)
				}
			}
		}
		return adminResponse{OK: true, Authority: policy}
	case "network_ondemand_policy_get":
		networkKey := strings.TrimSpace(req.NetworkKey)
		if networkKey == "" {
			return adminResponse{OK: false, Error: "network_key is required"}
		}
		status := ctrl.GetNetworkOnDemandPolicyStatus(networkKey)
		return adminResponse{OK: true, Authority: status}
	case "network_ondemand_policy_set":
		networkKey := strings.TrimSpace(req.NetworkKey)
		if req.Enabled == nil || networkKey == "" {
			return adminResponse{OK: false, Error: "network_key and enabled boolean are required"}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		status, err := ctrl.SetNetworkOnDemandControl(
			ctx,
			networkKey,
			*req.Enabled,
			req.SyncMinIntervalSecs,
			req.SyncMaxIntervalSecs,
			req.ManifestTTLSeconds,
		)
		if err != nil {
			return adminResponse{OK: false, Error: err.Error()}
		}
		if pushPackets, pushErr := ctrl.BuildPushDeviceListPacketsForNetwork(networkKey); pushErr != nil {
			log.Errorf("BuildPushDeviceListPacketsForNetwork error: %v", pushErr)
		} else {
			for _, push := range pushPackets {
				if push == nil || push.DstIP == nil {
					continue
				}
				if err := quicStreams.writeToRoute(push.RouteNetworkKey, util.IpToUint32(push.DstIP), push.Marshal()); err != nil {
					log.Warnf("PushDeviceList dispatch failed: %s err=%v", push.DstIP, err)
				}
			}
		}
		return adminResponse{OK: true, Authority: status}
	case "legacy_retirement_audit":
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		report, err := ctrl.GetLegacyRetirementAudit(ctx, control.LegacyRetirementAuditRequest{
			NetworkKey:  strings.TrimSpace(req.NetworkKey),
			WindowHours: req.WindowHours,
		})
		if err != nil {
			return adminResponse{OK: false, Error: err.Error()}
		}
		return adminResponse{OK: true, Authority: report}
	case "network_retirement_mode_get":
		networkKey := strings.TrimSpace(req.NetworkKey)
		if networkKey == "" {
			return adminResponse{OK: false, Error: "network_key is required"}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		status, err := ctrl.GetNetworkRetirementModeStatus(ctx, networkKey)
		if err != nil {
			return adminResponse{OK: false, Error: err.Error()}
		}
		return adminResponse{OK: true, Authority: status}
	case "network_retirement_mode_set":
		networkKey := strings.TrimSpace(req.NetworkKey)
		if networkKey == "" || strings.TrimSpace(req.RetirementMode) == "" {
			return adminResponse{OK: false, Error: "network_key and retirement_mode are required"}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		status, evictedSessions, err := ctrl.SetNetworkRetirementMode(ctx, networkKey, req.RetirementMode, req.EvictNonCompliant)
		for _, sess := range evictedSessions {
			quicStreams.closeRoute(sess.NetworkKey, sess.VirtualIP)
		}
		if err != nil {
			return adminResponse{OK: false, Error: err.Error(), Authority: status}
		}
		if pushPackets, pushErr := ctrl.BuildPushDeviceListPacketsForNetwork(networkKey); pushErr != nil {
			log.Errorf("BuildPushDeviceListPacketsForNetwork error: %v", pushErr)
		} else {
			for _, push := range pushPackets {
				if push == nil || push.DstIP == nil {
					continue
				}
				if err := quicStreams.writeToRoute(push.RouteNetworkKey, util.IpToUint32(push.DstIP), push.Marshal()); err != nil {
					log.Warnf("PushDeviceList dispatch failed: %s err=%v", push.DstIP, err)
				}
			}
		}
		return adminResponse{OK: true, Authority: status}
	default:
		return adminResponse{OK: false, Error: "unsupported action"}
	}
}
