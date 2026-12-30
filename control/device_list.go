package control

import (
	"sort"
	"strings"
	"time"

	"sdl-control/util"
)

func (c *Controller) ListDevices(userID string) []DeviceAdminView {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return nil
	}
	records := c.um.ListAuthedDevicesByUser(userID)
	if len(records) == 0 {
		return nil
	}
	deviceByGroupDevice := make(map[string]DeviceAdminView, len(records))
	hasPersistedName := make(map[string]bool, len(records))
	for _, record := range records {
		key := record.GroupName + "\x00" + record.DeviceID
		name := strings.TrimSpace(record.DisplayName)
		if name != "" {
			hasPersistedName[key] = true
		} else {
			name = record.DeviceID
		}
		deviceByGroupDevice[key] = DeviceAdminView{
			UserID:           record.UserID,
			Group:            record.GroupName,
			Name:             name,
			DeviceID:         record.DeviceID,
			AuthedAtUnix:     record.AuthedAt.Unix(),
			AuthExpireAtUnix: record.AuthExpireAt.Unix(),
			AuthExpired:      !record.AuthExpireAt.IsZero() && time.Now().After(record.AuthExpireAt),
			UpdatedAtUnix:    record.AuthedAt.Unix(),
		}
	}

	c.nc.forEachVirtualNetworkRead("", func(_ string, network *NetworkInfo) bool {
		for ip, client := range network.Clients {
			authGroup := clientAuthGroup(client, network.Group)
			key := authGroup + "\x00" + client.DeviceId
			device, ok := deviceByGroupDevice[key]
			if !ok {
				continue
			}
			updatedAt := client.ControlLastSeen
			if client.DataPlaneLastSeen > updatedAt {
				updatedAt = client.DataPlaneLastSeen
			}
			if client.LastJoin > updatedAt {
				updatedAt = client.LastJoin
			}
			if !hasPersistedName[key] && strings.TrimSpace(client.Name) != "" {
				device.Name = client.Name
			}
			device.Group = authGroup
			device.VirtualIP = util.Uint32ToIP(ip).String()
			device.ControlOnline = client.ControlOnline
			device.DataPlaneReachable = client.DataPlaneReachable
			if client.LastJoin > device.LastCheckinAtUnix {
				device.LastCheckinAtUnix = client.LastJoin
			}
			if updatedAt > device.UpdatedAtUnix {
				device.UpdatedAtUnix = updatedAt
			}
			deviceByGroupDevice[key] = device
		}
		return true
	})

	// Enrich LastCheckinAtUnix from persisted/in-memory check-in timestamps so
	// admin views report factual event timestamps even when clients are Dormant.
	c.ondemandPolicyMu.RLock()
	for nk, byDev := range c.memberCheckinByNet {
		authGroup, _ := parseShadowNetworkKey(nk)
		for devID, ts := range byDev {
			key := authGroup + "\x00" + devID
			if dev, ok := deviceByGroupDevice[key]; ok && ts > dev.LastCheckinAtUnix {
				dev.LastCheckinAtUnix = ts
				if ts > dev.UpdatedAtUnix {
					dev.UpdatedAtUnix = ts
				}
				deviceByGroupDevice[key] = dev
			}
		}
	}
	c.ondemandPolicyMu.RUnlock()

	devices := make([]DeviceAdminView, 0, len(deviceByGroupDevice))
	for _, device := range deviceByGroupDevice {
		devices = append(devices, device)
	}
	sort.Slice(devices, func(i, j int) bool {
		if devices[i].Group != devices[j].Group {
			return devices[i].Group < devices[j].Group
		}
		if devices[i].UserID != devices[j].UserID {
			return devices[i].UserID < devices[j].UserID
		}
		if devices[i].Name != devices[j].Name {
			return devices[i].Name < devices[j].Name
		}
		if devices[i].VirtualIP != devices[j].VirtualIP {
			return devices[i].VirtualIP < devices[j].VirtualIP
		}
		return devices[i].DeviceID < devices[j].DeviceID
	})
	return devices
}
