# sdl-control

`sdl-control` is the control plane for SDL (Software Defined LAN). It authenticates users and devices, assigns virtual network identity, tracks online state, and distributes gateway/DNS policy to SDL clients. Packet forwarding is handled by separate `sdl-gateway` instances, so the control plane and data plane can be deployed and scaled independently.

SDL is an overlay LAN system: it connects devices across WAN, cloud VPCs, and home networks into isolated virtual networks controlled by policy.

## Control readiness

On the Control HTTP/3 listener, `GET /healthz` checks liveness only.
Monitor `GET /readyz` via the local admin HTTP listener (`curl -fsS --max-time 3 http://127.0.0.1:8081/readyz` when `admin_http_addr` is enabled) or over HTTP/3 (`curl --http3-only -fsS --max-time 3 https://CONTROL_HOST/readyz`). Alert on repeated failures or timeouts.
Every 2 seconds Control independently samples write access to the virtual
network, gateway registry, gateway management, user and on-demand policy
locks, plus Admin Unix socket concurrency-slot saturation (`admin_unix_slots`).
Five consecutive misses on the same lock or check yield HTTP 503; logs name
the failing lock/check (including active admin socket action breakdown) on
failure and recovery. HTTP 200 means no sustained contention or admin slot
exhaustion was detected, not proof of database pool, per-network manifest
lock, management stream write or end-to-end registration health. Also check
`sdl-admin version` and `sdl-admin gateway --list` with external timeouts.
Do not automatically restart solely on `/readyz`.

## Architecture

```text
sdl client  <-- QUIC control session -->  sdl-control  <-- admin API -->  sdl-admin / sdl-www
    |                                      |
    |                                      +-- PostgreSQL or JSON-backed user/device state
    |
    +-- UDP / QUIC / HTTPS relay ---------->  sdl-gateway fleet
```

Main responsibilities:

- User and device authentication.
- Device registration and virtual IP allocation.
- Per-user personal network isolation.
- Gateway grant creation and refresh.
- Split DNS policy distribution.
- Runtime status, debug snapshots, and debug watch event collection.
- Local Unix socket and optional internal HTTP admin APIs.

## Repository Layout

- `main.go`: service entry point, config loading, TLS/ACME setup, command dispatch.
- `cmd/sdl-admin/`: local admin CLI.
- `config/`: configuration model, validation, and default config.
- `control/`: registration, network identity, IP allocation, DNS, gateway grants, debug collection, and user/device state.
- `handlers/`: QUIC/HTTP3 control handlers plus admin APIs.
- `proto/`: protocol definitions.
- `protocol/`: packet helpers and generated protobuf code.

## Build

```bash
make build
```

This creates:

- `./sdl-control`
- `./sdl-admin`

Useful Make targets:

```bash
make run              # run ./sdl-control
make migrate-schema   # run PostgreSQL migrations through sdl-control migrate
make proto            # regenerate protobuf Go code
make clean            # remove local binaries
```

Run tests:

```bash
go test ./...
```

## Configuration

By default the service reads `config/config.json`, falling back to `config.json`.

Minimal example:

```json
{
  "default_domain": "ms.net",
  "default_gateway_id": "default",
  "gateway_ticket_secret": "change-me",
  "dns_service_addr": "127.0.0.1:53",
  "domains": {
    "ms.net": {
      "groups": {
        "default": {
          "gateway": "10.26.0.1",
          "netmask": "255.255.255.0",
          "dns_service_ip": "10.26.0.53"
        },
        "user": {
          "gateway": "10.26.0.1",
          "netmask": "255.255.255.0",
          "dns_service_ip": "10.26.0.53"
        }
      }
    }
  },
  "listen_addr": ":443",
  "autocert_http_addr": ":80",
  "autocert_email": "admin@example.com",
  "cert_cache_dir": "./cert-cache"
}
```

Important fields:

- `default_domain`: domain used when a user or group does not specify one.
- `default_gateway_id`: gateway ID used as the default gateway. The default gateway report must come from `gateway.middlescale.net`.
- `gateway_ticket_secret`: shared HMAC secret used for gateway reports and gateway access tickets.
- `dns_service_addr`: real DNS backend address from the control process perspective, for example `sdl-dns:53` in compose.
- `dns_service_ip`: logical DNS service IP advertised to clients.
- `dns_servers`: optional split DNS server list sent to clients.
- `dns_match_domains`: optional split DNS match suffixes sent to clients.
- `domains.<domain>.groups.<group>`: virtual network settings for a group, including gateway IP and netmask.
- `listen_addr`: shared HTTP/3 listener for `/control` and normal HTTP APIs.
- `tls_cert_path` / `tls_key_path`: static TLS certificate files.
- `client_ca_path` / `require_client_cert`: optional client certificate validation.
- `require_registration_proof`: require an Ed25519 signature over the handshake `registration_nonce` on every `RegistrationRequest` (default `true`; set to `false` only temporarily during a rolling upgrade from `sdl` `0.8.0` or older).

If `dns_servers` or `dns_match_domains` are omitted, control derives them from the group DNS service IP and domain.

## Environment Variables

Environment variables override the config file.

- `CONFIG_PATH`
- `LISTEN_ADDR`
- `TLS_CERT`
- `TLS_KEY`
- `DATABASE_URL`
- `AUTOCERT_DOMAIN`
- `AUTOCERT_HTTP_ADDR`
- `AUTOCERT_EMAIL`
- `CERT_CACHE_DIR`
- `TLS_CLIENT_CA`
- `TLS_REQUIRE_CLIENT_CERT`
- `REQUIRE_REGISTRATION_PROOF`
- `DEBUG_COLLECT_DIR`
- `DEBUG_COLLECT_KEEP_PER_DEVICE`
- `LOG_LEVEL`
- `ADMIN_SOCKET_PATH`
- `ADMIN_HTTP_ADDR`
- `ADMIN_HTTP_TOKEN`
- `ADMIN_HTTP_ALLOW_NON_LOOPBACK`
- `UM_STORE_JSON_PATH`
- `UM_STORE_MIGRATION_JSON_PATH`

## Database

When `DATABASE_URL` is set, PostgreSQL is the source of truth for user and device state. The running service checks that required migrations exist; it does not silently initialize missing schema.

Run migrations before starting the service:

```bash
DATABASE_URL=postgres://user:password@host:5432/dbname?sslmode=disable \
  make migrate-schema
```

Storage modes:

- With `DATABASE_URL`: use PostgreSQL `um_*` tables.
- Without `DATABASE_URL`: use JSON state from `UM_STORE_JSON_PATH`.
- `UM_STORE_MIGRATION_JSON_PATH`: one-time JSON-to-PostgreSQL import when the `um_*` tables are empty.

Control writes live JSON state and debug output with mode `0600` and creates their directories with mode `0700`. At startup it tightens existing live JSON files and the dedicated debug tree. Provision custom JSON store parents as trusted private directories owned by the service user; Control does not chmod arbitrary custom parents. `DEBUG_COLLECT_DIR` must point to a dedicated directory. A one-time migration input can be mounted read-only and must be protected by its administrator. In PostgreSQL mode, separately protect any old `um.json` no longer used by Control. Tightening permissions does not revoke tickets that may already have been exposed.

## TLS and ACME

If `TLS_CERT` / `TLS_KEY` or `tls_cert_path` / `tls_key_path` are provided, `sdl-control` uses those files.

Otherwise it can use built-in ACME:

```bash
AUTOCERT_DOMAIN=control.example.com \
AUTOCERT_HTTP_ADDR=:80 \
AUTOCERT_EMAIL=admin@example.com \
LISTEN_ADDR=:443 \
./sdl-control
```

Requirements:

- `AUTOCERT_DOMAIN` resolves to the control host.
- TCP port 80 reaches the built-in HTTP-01 challenge server.
- The QUIC UDP port from `LISTEN_ADDR` is reachable by clients.
- `CERT_CACHE_DIR` is persistent across restarts.

## Admin CLI

`sdl-admin` talks to `sdl-control` through the local Unix domain socket. The default socket is `/run/sdl-control/admin.sock`; override it with `--socket` or `SDL_ADMIN_SOCKET`.

For a bare-metal service running as a non-root user, provision `/run/sdl-control` as mode `0700` owned by that service user (with systemd, set `RuntimeDirectory=sdl-control` and `RuntimeDirectoryMode=0700`). The container image creates this directory for UID 1000. Custom `ADMIN_SOCKET_PATH` values must use a directory owned by the service user, with no group or other write permission and with trusted ancestors. The old socket directly under `/tmp` is no longer supported; use a private subdirectory if you need a temporary socket. Point `sdl-admin` and any local `sdl-dns` instance at the same socket.

Examples:

```bash
./sdl-admin version

./sdl-admin user create --id user1 --group sales.ms.net
./sdl-admin user create -u user1
./sdl-admin user list
./sdl-admin user list --id 'sdl-*'
./sdl-admin user list --name huang

./sdl-admin device list --id <user_id>
./sdl-admin device issue-auth-ticket -u <user_id> -g sales.ms.net
./sdl-admin device extend-expiry -u <user_id> --device-id <device_id> --ttl-seconds 2592000
./sdl-admin device extend-expiry -u <user_id> --all --ttl-seconds 2592000

./sdl-admin exit-node approve <device_id>
./sdl-admin exit-node approve -u <user_id> --name <node_name>

./sdl-admin gateway --list
./sdl-admin gateway --enlist gw-1
./sdl-admin gateway --delist gw-1

./sdl-admin dnsDomains
./sdl-admin dnsSnapshot --domain ms.net

./sdl-admin collectDebug --name laptop-01
./sdl-admin collectDebug --name laptop-01 --group sales.ms.net --sections runtime,gateway,peers,routes,nat,traffic
./sdl-admin startDebugWatch --name laptop-01 --sections gateway,icmp,punch,route,runtime --durationSec 300
./sdl-admin stopDebugWatch --name laptop-01
```

Notes:

- `user create --group` accepts short group names such as `sales` and FQDNs such as `sales.ms.net`.
- `user list --id/-u` filters by user ID with `*` and `?` wildcard support.
- `user list --name/-n` filters by display name case-insensitively; without wildcards it performs substring matching.
- `device issue-auth-ticket` defaults to group `default.ms.net` and TTL `300` seconds.
- `device list` shows all authorized devices for a user, including offline devices and auth expiry.
- `device extend-expiry` can extend one device or all devices for the user.

## Internal Admin HTTP API

The internal admin HTTP API is off unless `ADMIN_HTTP_ADDR` (or `admin_http_addr` in the config) is set. When enabled, its plaintext listener is restricted to loopback by default:

```bash
ADMIN_HTTP_ADDR=127.0.0.1:8081
ADMIN_HTTP_TOKEN=<strong-token>
```

Supported endpoints include:

- `POST /admin/v1/create_user`
- `GET /admin/v1/list_users?id=sdl-*&name=huang`
- `POST /admin/v1/issue_auth_ticket`
- `GET /admin/v1/list_devices?user_id=<id>`
- `POST /admin/v1/extend_device_expiry`

Requests must include:

```text
Authorization: Bearer <ADMIN_HTTP_TOKEN>
```

For an off-host `sdl-www`, terminate TLS in a reverse proxy and keep the plaintext backend inaccessible to untrusted hosts. If the backend must listen on a private container network, explicitly set `ADMIN_HTTP_ALLOW_NON_LOOPBACK=true` (or `"admin_http_allow_non_loopback": true` in the config). Existing non-loopback listeners need this explicit opt-in or a move to loopback before upgrading. Do not expose the plaintext listener publicly: it carries the administrative bearer token.

JSON POST bodies are limited to 1 MiB. Admin HTTP debug operations accept `timeout_sec` up to 30 seconds; this does not change Unix socket behavior.

### Private WWW User API

With PostgreSQL enabled, set `WWW_USER_API_ADDR`, `WWW_USER_API_ALLOWED_IP` (the WWW host's private IPv4 address), and `WWW_USER_API_TOKEN` (a separate random token, at least 32 characters) to enable the account API. It is served on a dedicated listener, not on the public Control or Admin HTTP listener. It checks the TCP source address without trusting forwarded headers. Bind the published port to the Control host's private IP and allow only the WWW host in the firewall/security group. This plaintext listener is for an isolated private network only.

`GET /www/v1/ready` checks access to the existing account tables. The authenticated JSON POST routes are `/www/v1/lookup`, `/www/v1/account`, `/www/v1/register`, and `/www/v1/provision`. WWW verifies OAuth before calling the API; the API never accepts a caller-selected SDL identity or group for a new account. The existing PostgreSQL tables and account IDs stay in place during rollout.

## Gateway Model

Gateway reports and grants are channel-aware.

Gateway registration has two layers:

1. HMAC authentication. Each `GatewayReportRequest` includes `nonce + signature`. The signature is HMAC-SHA256 over the protobuf report proof using `gateway_ticket_secret`.
2. Admin approval. Non-default gateways must be approved with `sdl-admin gateway --enlist <gateway-id>` before clients receive grants for them.

Gateway state:

- The default gateway is identified by `default_gateway_id`.
- The default gateway host must be `gateway.middlescale.net`.
- Approved gateways use a lease/keepalive model; expired gateways stop being sent to clients.
- `sdl-admin gateway --delist <id>` permanently revokes that `gateway_id` (persisting the revocation tombstone in PostgreSQL and emitting a signed `GATEWAY_REVOKE` record) and triggers gateway grant refresh. Revocation is irreversible for that ID: revoked `gateway_id`s cannot be re-enlisted via `--enlist`, and returning a Gateway host to service requires deploying with a new `gateway_id`. Note: pure JSON mode (without PostgreSQL) does not persist revocation tombstones across Control restarts.

Gateway channels:

- UDP is the default client-to-gateway data channel.
- UDP grants include `udp_public_key` and `udp_key_id` for secure channel bootstrap.
- QUIC/HTTPS channels may also be reported and distributed for fallback.

## Device Authentication

Clients authenticate devices with:

```bash
sdl auth --userId <user-id> --group <group.ms.net> <ticket>
```

The ticket is issued by `sdl-admin device issue-auth-ticket`. After successful authentication, the device can register into the network. The default auth validity is 30 days unless extended by admin commands.

### Registration Proof and Rolling Upgrades

Every `HandshakeResponse` now includes a per-session 32-byte random `registration_nonce`. During registration, `sdl-control` verifies an Ed25519 `registration_signature` over `(domain, registration_nonce, group, device_id, device_pub_key, online_kx_pub)` using the device's registered public key, and consumes the nonce once registration succeeds. Failed `device_key_mismatch` attempts no longer evict an already-online device.

Because `sdl` `0.8.0` and earlier clients do not send `registration_signature`, follow one of these rollout orders:

1. **Recommended (upgrade clients first)**: upgrade `sdl` clients to a version supporting `registration_signature` (new clients automatically sign when `registration_nonce` is present and remain compatible with older `sdl-control`), then upgrade `sdl-control` with default strict enforcement (`require_registration_proof=true`).
2. **If `sdl-control` must be upgraded first**: temporarily set `REQUIRE_REGISTRATION_PROOF=false` (or `"require_registration_proof": false` in `config.json`). During this window, unsigned legacy registrations are logged with a warning (`allowing legacy unsigned registration`), while any non-empty signature is still strictly verified. Note that this warning is only emitted when a legacy client registers—the absence of warnings does not guarantee that offline or not-yet-reconnected clients have been upgraded. Before re-enabling strict mode (`REQUIRE_REGISTRATION_PROOF=true` or removing the override), confirm client versions across the device inventory (for example via `sdl-admin device list`) and verify at least one reconnect after upgrade.

## Debug Collection

`collectDebug` requests a structured snapshot from an online device and stores it under `DEBUG_COLLECT_DIR` (default `./data/debug-collect`). The latest snapshot is also written as `latest.json`.

Supported snapshot sections include:

- `runtime`
- `gateway`
- `peers`
- `routes`
- `nat`
- `traffic`

`startDebugWatch` / `stopDebugWatch` create an asynchronous event stream under the watch directory. Current event sections cover gateway auth/connect, ICMP path events, punch events, route repunch triggers, and runtime watch lifecycle.

## Release Image

The repository includes a `release-image` GitHub Actions workflow:

- Tag push publishes `ghcr.io/<owner>/sdl-control:<tag>`.
- `workflow_dispatch` can publish a chosen `source_ref` as `release_tag`.

The image is consumed by `sdl-integration` release gates and `sdl-deploy`.

## Roadmap

- Keep `sdl-control` and normal HTTP APIs on the same HTTP/3 listener.
- Continue tightening the SDL control protocol around auth, registration, status, gateway grants, and DNS policy.
- Keep forwarding out of the control process and rely on independently deployable gateway fleets.
