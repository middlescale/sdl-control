package protocol

import "testing"

func TestRetiredAppProtocolsArePermanentlyLocked(t *testing.T) {
	for code := uint8(31); code <= 35; code++ {
		if got := AppProtocolFromUint8(code); got != AppProtoUnknown {
			t.Fatalf("retired service ID %d mapped to %d", code, got)
		}
	}
	retired := map[uint8]AppProtocol{
		10: AppProtoRetiredPunchRequest,
		11: AppProtoRetiredPunchAck,
		12: AppProtoRetiredPunchStart,
		13: AppProtoRetiredPunchResult,
		14: AppProtoRetiredPunchCancel,
		17: AppProtoRetiredGatewayReportRequest,
		18: AppProtoRetiredGatewayReportAck,
	}
	for code, want := range retired {
		if uint8(want) != code {
			t.Fatalf("retired constant mismatch for code %d: got %d", code, want)
		}
		if got := AppProtocolFromUint8(code); got != want {
			t.Fatalf("AppProtocolFromUint8(%d) = %d, want %d", code, got, want)
		}
	}
	// Ensure active protocol numbers do not collide with retired numbers.
	active := []AppProtocol{
		AppProtoRegistrationRequest,
		AppProtoRegistrationResponse,
		AppProtoPullDeviceList,
		AppProtoPushDeviceList,
		AppProtoHandshakeRequest,
		AppProtoHandshakeResponse,
		AppProtoClientStatusInfo,
		AppProtoDeviceAuthRequest,
		AppProtoDeviceAuthAck,
		AppProtoGatewayConnectHello,
		AppProtoGatewayConnectAck,
		AppProtoRefreshGatewayGrantRequest,
		AppProtoRefreshGatewayGrantResponse,
		AppProtoDeviceAuthChallenge,
		AppProtoDeviceAuthProof,
		AppProtoDNSQueryRequest,
		AppProtoDNSQueryResponse,
		AppProtoDeviceRenameRequest,
		AppProtoDeviceRenameResponse,
		AppProtoDebugCollectRequest,
		AppProtoDebugCollectResponse,
		AppProtoManifestShadowPull,
		AppProtoManifestShadowResponse,
		AppProtoGatewayMgmtHello,
		AppProtoGatewayMgmtChallenge,
		AppProtoGatewayMgmtAuth,
		AppProtoGatewayMgmtWelcome,
		AppProtoGatewayMgmtHeartbeat,
		AppProtoGatewayMgmtHeartbeatAck,
		AppProtoGatewayMgmtRevocationBatch,
		AppProtoGatewayMgmtRevocationAck,
		AppProtoGatewayMgmtManifestHint,
		AppProtoGatewayManifestHint,
		AppProtoGatewayMgmtManifestHintBatch,
	}
	for _, protoCode := range active {
		if _, collides := retired[uint8(protoCode)]; collides {
			t.Fatalf("active protocol %d collides with retired protocol table", protoCode)
		}
	}
}
