# Ghostwire Implementation Notes

Maintainer reference for the current Ghostwire implementation. The public setup guide is in [README.md](README.md). This document explains how the main components fit together, what was changed in the current implementation pass, and what remains outside the verified scope.

## End-to-end request path

```text
Google OAuth + PKCE
        │ verified Google ID token
        ▼
Device registration ──> SQLite device row (token hashes, public key, virtual IP)
        │ refresh token                         ▲
        ▼                                       │
Linux agent ── refresh/check-in ───────────────┘
        │ STUN endpoint + real WireGuard public key
        ▼
Authorized peer discovery ──> WireGuard peer and route reconciliation
        │
        ▼
UDP proxy / best-effort hole punching ──> encrypted WireGuard packets
```

## Authentication and enrollment

Implementation is in `coordination/routes/general/enroll.go`, `register.go`, `login.go`, `device_auth.go`, and the database user/device helpers.

1. `POST /enroll` creates a random state and PKCE verifier and returns Google's authorization URL.
2. The callback checks state, exchanges the authorization code using the verifier, and verifies the ID token through Google's OIDC verifier.
3. Ghostwire checks the verified Google subject against its approved user records. The first verified identity matching `GHOSTWIRE_BOOTSTRAP_ADMIN_EMAIL` may become the initial superadmin when no superadmin exists.
4. `POST /api/v1/register` accepts a Google ID token, checks its issuer/audience/signature/expiry through OIDC, verifies the user's authorization, and creates or updates the device record.
5. The server creates independent Ghostwire access and refresh tokens. Tokens contain an issue timestamp and random bytes; SQLite stores SHA-256 hashes rather than raw tokens.
6. Device API handlers accept only Ghostwire access tokens in `Authorization: Bearer ...`. Access tokens expire after 24 hours. Refresh tokens expire after 30 days and are rotated by `/api/v1/login`.

Google ID tokens and Ghostwire device tokens are separate credentials. The ID token is for registering a device. The access token authorizes device API calls. The refresh token exchanges for a new access/refresh pair.

Enrollment sessions are stored in process memory for ten minutes. Restarting the server invalidates active enrollment sessions. There is no admin web interface for approving later users; they remain pending until an administrator provisions them in the database.

## Roles and admin authorization

Existing rows migrate to `USER`; roles are normalized and persisted in SQLite. The bootstrap email can become SUPERADMIN only while no SUPERADMIN exists. Remove the bootstrap setting after first use. The frontend role comes from `/api/v1/me` and controls navigation only.

Every `/api/v1/admin/*` route is wrapped by `RequireAdmin` or `RequireSuperAdmin`. Middleware validates the Ghostwire bearer access token, its expiry/hash and the current persisted user role on each request. Admin access reuses this session rather than issuing a second credential. Unauthorized attempts are logged without recording credentials. Role, account, device, group, and policy mutations record audit entries in the same transaction as their changes where supported. ADMIN cannot reach role assignment, relay inspection, or system configuration endpoints; these require SUPERADMIN.

Admin API surface: `GET /overview`; `GET /users`, `PATCH|DELETE /users/{userID}`, `GET /users/{userID}/details`, `PUT /users/{userID}/role`, `POST /users/{userID}/sessions/revoke`; `GET|DELETE /devices[/{deviceID}]`; `GET|POST /groups`, `PUT|DELETE /groups/{groupID}`, `PUT|DELETE /groups/{groupID}/{user|device}/{memberID}`; `GET|POST /policies`, `PUT|DELETE /policies/{policyID}`; `GET /targets`, `/audit`, and `GET|POST /relays`, `PUT|DELETE /relays/{relayID}` (ADMIN/SUPERADMIN). `GET /system` is SUPERADMIN-only. Relay heartbeat updates use a separate shared-secret endpoint.

## Device registration and agent lifecycle

The agent lives in `client-backend/main.go`; the coordination HTTP client is in `client-backend/coordination/checkin.go`.

- WireGuard private keys are generated with `wgtypes.GeneratePrivateKey`. Key files must be regular files with no group/other permissions, and keygen refuses to overwrite an existing file.
- The agent reads its device ID, virtual IP, private key path, and refresh-token path from environment variables. It refreshes the session at startup and rotates/persists refresh credentials every 12 hours.
- One ten-second loop performs check-in and peer refresh together, avoiding separate duplicate scheduling loops. A failed refresh is logged; it does not terminate the process.
- Check-in reports the assigned virtual IP, WireGuard public key, health, discovered public endpoint, and UDP port. The server authenticates the bearer token, checks device ownership and the assigned virtual IP, then updates the endpoint and last-seen timestamp.
- A peer is considered online for a 90-second window after its last check-in. Expired/offline peers are returned without an endpoint and removed from the agent's configured peer set.

Agent coordination currently has a one-peer limitation: it rejects multiple online peers rather than accidentally sharing one NAT proxy endpoint across peers.

## WireGuard and NAT

`client-backend/wireguard/manager.go` owns the Linux kernel interface lifecycle. It creates the interface, assigns the device's virtual IP, applies private key/listen port/peer configuration, installs routes for peer `AllowedIPs`, and removes its owned interface during cleanup. The agent uses its real keypair and real server-provided peer keys; no demo key is used by tunnel mode.

`client-backend/nat/` owns STUN endpoint discovery and the UDP proxy. The proxy uses one UDP socket for STUN mapping, punch attempts, and forwarding WireGuard datagrams to the local kernel listener. The agent reports the mapped endpoint to the coordination server and updates the proxy when a peer endpoint changes.

This is best-effort direct connectivity. STUN can discover a mapped endpoint but cannot guarantee that inbound UDP will pass through a particular NAT or firewall. Symmetric NAT, carrier-grade NAT, and endpoint-dependent filtering can prevent hole punching. When direct connectivity fails, the separate TLS relay path described below provides a fallback for authorized peer pairs.

## Relay fallback

`relay-server/` is a separate TLS/TCP service. It forwards framed WireGuard UDP datagrams without decrypting them. It requires TLS 1.3, validates Ed25519 signed tickets from `shared/relayticket`, checks device/peer/session binding, rejects replayed nonces and malformed WireGuard packet types, and applies bounded connection, session, packet-size, idle-time, and per-pair byte-rate limits. It logs relay/session/device identifiers only; tickets and packet contents are never logged.

Coordination stores relay entries in SQLite and exposes authenticated heartbeats. ADMIN and SUPERADMIN can configure, enable, disable, and remove relay entries; an entry becomes selectable only while enabled and heartbeating within 45 seconds. Peer discovery hashes the two device IDs over the sorted healthy relay list, so both sides choose the same relay despite changing load counts. Tickets last 100 seconds, are signed only for an already authorized peer pair, and bind one device to its peer. The signing private key stays in coordination; relay receives the matching public key. A separate shared heartbeat bearer secret authenticates relay status updates.

The agent preserves its local WireGuard UDP endpoint. It continues direct UDP and bounded NAT punching, verifies a direct path using a recent WireGuard handshake plus direct handshake packet evidence, and enables the TLS relay after the configured direct timeout. Direct packets continue while relaying; a verified direct path disables/closes the relay stream. Relay tickets are refreshed via the existing peer refresh request and the stream is reconnected before ticket expiry. When peer authorization disappears or the device session is rejected, the agent closes the relay and removes configured WireGuard peers.

Deployment uses `relay-server/Dockerfile`, a mounted externally managed TLS certificate/key, and TCP 8443. Relay health is served on an internal health port and heartbeat data supplies admin session metrics. Compose constrains CPU and memory. The default relay limits are documented in README and are environment configurable. The heartbeat endpoint uses HTTP only over the isolated Compose network; deployments that place coordination and relay on separate networks should set an HTTPS coordination URL.

The server tests exercise real TLS sessions, ticket rejection and replay rejection, opaque WireGuard packet forwarding, disconnect cleanup, pair/session bounds, packet shape/size, and byte-rate limits. Client tests exercise framing and closed-stream handling; policy tests exercise direct-timeout and direct-recovery decisions. These tests do not establish that a real encrypted WireGuard handshake or traffic works across deployed relay agents. That needs a two-host or network-namespace test with a privileged WireGuard interface and a TLS relay certificate trusted by both agents.

## Peer access and revocation

Peer selection is implemented by `coordination/database/devices.go` and `coordination/routes/general/peers.go`.

- A device can see another device owned by the same user or included through that user's group membership.
- Active allow policies may grant peer visibility beyond the default relationship.
- An active block policy overrides an allow or default grant.
- Revoked users, offline endpoints, invalid public keys, and invalid virtual IPs are excluded from usable peer configuration.
- `DELETE /api/v1/devices/{deviceID}` lets an authenticated user remove a device they own. The dashboard surfaces this as a revoke action. Removing the record invalidates its credentials and prevents it from being returned in peer discovery.

The admin dashboard creates/edits groups and policies. SQLite migrations add persistent role defaults, policy priority/protocol/port/update time, and audit logs. Peer evaluation starts with explicit same-owner and shared-group grants; matching enabled allow policies add access, and any matching enabled block overrides grants regardless of priority. With no relationship or allow, access is denied. Priority is stored and used for stable ordering; it does not supersede deny precedence. Disabled users and deleted devices cannot appear as usable peers. Agents reconcile peers on the existing ten-second check-in/refresh loop. If authentication is rejected, the agent removes its active WireGuard peers and clears its NAT target.

Policies validate referenced scope IDs and currently support user/group/device selectors. Protocol and port restrictions are deliberately rejected because the agent does not install Ghostwire-owned nftables rules. WireGuard AllowedIPs provide routing/cryptokey selection, not complete host firewall authorization. System settings remain informational only. Device revocation deletes its record; user disablement invalidates all associated device tokens.

## Dashboard

The React frontend uses Google enrollment endpoints, stores Ghostwire access and refresh credentials in `sessionStorage`, restores a session through `/api/v1/me`, and renews an expired access token through `/api/v1/login`. Sign-out clears local credentials. Device revocation calls the owner-scoped DELETE endpoint.

The dashboard's registration uses a demo public key because a browser dashboard is not a WireGuard host. Register real agents with their device public keys through `/api/v1/register`; the README documents that flow. The dashboard's online indicator reflects a recent check-in timestamp, not a WireGuard handshake. Traffic pages, mutable system settings, and agent management are not implemented.

## Deployment configuration

Deployment files added for this implementation:

- `coordination/Dockerfile`: builds and runs the Go coordination API as an unprivileged user.
- `client-frontend/Dockerfile` and `client-frontend/nginx.conf`: create and serve the production Vite build, proxying API/enrollment paths to the coordination service.
- `compose.yaml`: coordinates the API, frontend, Caddy, persistent SQLite volume, and API health check.
- `relay-server/`: TLS relay service, bounded opaque-packet forwarding, health endpoint, and container image.
- `Caddyfile`: reverse proxies the frontend and lets Caddy manage HTTPS certificates.
- `.env.example` and `.dockerignore`: document deployment inputs and keep secrets/build artifacts out of images.

The Go server listens on HTTP behind Caddy. The Docker deployment persists SQLite in the `ghostwire-data` volume. Google must have the public HTTPS callback URI configured. The bootstrap admin email should be removed from deployment environment after first use. Keep `.env`, key files, and refresh-token files private.

## Verification performed

The following checks passed during implementation:

- `go test ./...` in the root module.
- `go test ./...` in `coordination`.
- `go test ./...` in `client-backend`, including NAT and WireGuard manager unit tests.
- Opt-in `RUN_STUN_TEST=1 go test ./nat -run '^TestDiscoverPublicAddr$' -count=1 -v`; STUN returned a mapped endpoint.
- `npm run build` in `client-frontend`.
- `go test ./...` in `relay-server` and `shared/relayticket`, including loopback TLS packet forwarding integration tests.
- `docker compose --env-file .env.example -f compose.yaml config`.
- `bash -n client-backend/scripts/netns-e2e.sh` and `git diff --check`.

The coordination tests cover login token rotation/expiry, check-in authentication and persistence, peer authorization, policy allow/block precedence, and device revocation ownership. Client tests cover authenticated requests, refresh response decoding, NAT proxy behavior, STUN protocol integration, and WireGuard configuration logic.

## Not verified in this environment

- Live Google OAuth sign-in using deployment credentials.
- A privileged WireGuard kernel interface handshake and packet transfer between two devices. The `CAP_NET_ADMIN` network-namespace test is documented in `client-backend/scripts/NETNS_E2E.md` but was not run here.
- UDP hole punching between devices on different real networks.
- Docker image builds or a live HTTPS deployment. Compose configuration parsed successfully, but the containers were not started.

These are verification limits, not simulated passes. The unit tests and STUN test do not establish that arbitrary NAT paths will form a WireGuard tunnel.
