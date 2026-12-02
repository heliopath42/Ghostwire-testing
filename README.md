# Ghostwire

Ghostwire is a self-hosted coordination service and Linux device agent for Zero Trust remote access using WireGuard. The coordination server authenticates devices, records their current endpoints, and returns only authorized peers. Each agent configures a real WireGuard interface and attempts direct UDP connectivity between peers.

> **Project status:** Ghostwire is under active development. Direct STUN/NAT traversal remains the preferred path; a TLS relay fallback with short-lived coordination tickets is implemented. Relay packet forwarding is integration-tested, but a real WireGuard handshake and encrypted peer traffic through a deployed relay still need to be verified on Linux hosts.

## What it includes

- Google OAuth/OIDC enrollment with PKCE and an optional first-admin bootstrap.
- A Go coordination server with SQLite persistence and device token authentication.
- Device check-in, endpoint discovery, peer discovery, user/group sharing, active allow/block policy evaluation, and device revocation.
- A Linux Go agent that generates/uses real WireGuard keys, refreshes device credentials, configures a kernel interface, and reconciles peers.
- STUN endpoint discovery and best-effort UDP hole punching through the existing NAT proxy.
- TLS relay fallback for authorized peers when direct connectivity has not produced a verified WireGuard handshake.
- A React dashboard for account/device viewing and device revocation.
- A role protected administration dashboard for users, devices, groups, access policies, and audit events.
- Docker Compose deployment with persistent SQLite storage and Caddy-managed HTTPS.

## Architecture

```text
Browser ──Google OIDC──> Coordination API ──> SQLite
                              ▲                  │
                              │ check-in/peers    │ authorized endpoints
                         Device agent <───────────┘
                              │
                         WireGuard/UDP
                              ⇄
                         Peer agent
```

The browser dashboard registers a demo device for viewing account data and reuses that browser's device registration on later sign-ins. Its demo public key does not correspond to a running WireGuard endpoint, so it has no public endpoint until a real agent checks in. A real endpoint needs its own WireGuard keypair and device registration, then runs the `client-backend` agent. Dashboard activity is not proof of a working tunnel.

## Requirements

### Local development

- Go 1.26.4 or newer.
- Node.js 22.12 or newer and npm.
- A Google OAuth Web application client ID and secret for sign-in.
- Linux with WireGuard support and `CAP_NET_ADMIN` to run the agent or the namespace E2E test. The coordination server and dashboard can run without those privileges.

### Production deployment

- Docker Engine with the Compose plugin.
- A DNS name pointed at the host, with inbound TCP ports 80 and 443 available to Caddy.
- A Google OAuth Web application configured with `https://YOUR_DOMAIN/enroll/callback` as an authorized redirect URI.

## Start locally

Clone the repository and install the frontend dependencies:

```sh
git clone https://github.com/devlup-labs/Ghostwire.git
cd Ghostwire
cd client-frontend && npm ci && cd ..
```

Create a Google OAuth Web client. For local development, add this authorized redirect URI:

```text
http://127.0.0.1:8000/enroll/callback
```

Start the coordination server in one terminal. For a new database, set `GHOSTWIRE_BOOTSTRAP_ADMIN_EMAIL` to the exact email of the first verified Google account that should administer this instance.

```sh
cd coordination
export GOOGLE_CLIENT_ID='your-client-id.apps.googleusercontent.com'
export GOOGLE_CLIENT_SECRET='your-client-secret'
export GOOGLE_REDIRECT_URI='http://127.0.0.1:8000/enroll/callback'
export GHOSTWIRE_BOOTSTRAP_ADMIN_EMAIL='you@example.com' # first setup only
go run .
```

The server listens on `127.0.0.1:8000` and creates `coordination/test.db` when run from this directory. After the first administrator signs in successfully, remove `GHOSTWIRE_BOOTSTRAP_ADMIN_EMAIL` and restart the server. Unknown accounts remain pending; there is no admin approval screen yet, so additional users must be provisioned by an administrator through the database.

In a second terminal, start the frontend:

```sh
cd client-frontend
npm run dev
```

Open [http://127.0.0.1:3000](http://127.0.0.1:3000) and choose **Continue with Google**. A first-time account matching the configured bootstrap email receives SUPERADMIN only when the database has no SUPERADMIN. After that sign-in, remove `GHOSTWIRE_BOOTSTRAP_ADMIN_EMAIL` and restart the server. New accounts default to USER; grant ADMIN from the SUPERADMIN dashboard after an account is approved through the current database-backed enrollment workflow.

The account dashboard displays registered devices. Its browser registration uses a demo public key; do not treat that row as a running WireGuard endpoint. The **Admin** navigation and `/admin` routes are shown only to ADMIN and SUPERADMIN accounts. Every `/api/v1/admin/*` request independently checks the Ghostwire bearer session and the current database role. The role shown by React is only for navigation; it cannot authorize API access.

Administrators can review overview metrics, users, devices, groups, policies, relay configuration/status, and audit events. SUPERADMIN can also assign/revoke ADMIN roles and inspect system settings. Relay status comes from authenticated relay heartbeats; relay configuration can be added, edited, enabled, disabled, or removed in the dashboard.

### Relay deployment

The relay transports length-framed UDP datagrams over TLS/TCP 8443. WireGuard packets stay encrypted end to end; the relay authenticates short-lived signed tickets and forwards only between the ticket's device pair. The coordination server issues tickets only for peers already authorized by the existing peer policy evaluation. Agents keep trying direct UDP while using the relay and switch back after direct packet evidence accompanies a recent WireGuard handshake.

1. Give the relay a public DNS name and open inbound TCP 8443 on the host/firewall. The relay protocol is TLS/TCP; no relay UDP port is needed.
2. Generate the ticket-signing keypair and heartbeat secret:

   ```sh
   cd relay-server
   go run . -generate-signing-key
   openssl rand -hex 32
   cd ..
   ```

   Put the private key only in `GHOSTWIRE_RELAY_SIGNING_KEY` and the public key in `GHOSTWIRE_RELAY_PUBLIC_KEY`. Set the random value as `GHOSTWIRE_RELAY_HEARTBEAT_TOKEN` in `.env`; coordination and relay must share it.
3. Install a publicly trusted TLS certificate with the relay DNS name in its SAN at `secrets/relay.crt` and its private key at `secrets/relay.key`. Set `GHOSTWIRE_RELAY_UID`/`GHOSTWIRE_RELAY_GID` in `.env` to the numeric owner of the mounted certificate key (default `100:100`), and restrict the key to that owner (`0400`). The relay terminates TLS itself; do not put this raw TCP service behind the HTTP Caddy proxy.
4. Set `GHOSTWIRE_RELAY_ID` and `GHOSTWIRE_RELAY_PUBLIC_ENDPOINT` in `.env` to the relay's configured ID and `host:port`. Start the relay profile with `docker compose --profile relay up -d --build`. Register the same ID and endpoint in **Admin → Relays**. The relay becomes available after its authenticated heartbeat arrives.
5. Set `GHOSTWIRE_RELAY_FALLBACK_TIMEOUT` in each Linux agent environment (default `30s`). The agent requires TLS certificate validation using the host trust store.

The default limits are 512 simultaneous peer sessions, 2 KiB per packet, 2 MiB/s per pair, 64 connections from one source IP, 100-second tickets, and a two-minute idle timeout. If changing the packet limit, set `GHOSTWIRE_RELAY_MAX_PACKET_BYTES` on both relay and agents. Compose also limits the relay container to 0.5 CPU and 256 MiB. Tune these with the `GHOSTWIRE_RELAY_MAX_*` and `GHOSTWIRE_RELAY_IDLE_TIMEOUT` settings.

### Access policy behavior

Policies apply centrally during peer discovery, which the agent refreshes every ten seconds. Existing same-user and shared-group relationships are explicit grants. An enabled `allow` policy can grant an additional relationship; any matching enabled `block` policy overrides all grants, regardless of numeric priority. If there is no existing relationship or matching allow, access is denied. Disabled users and removed devices are excluded. On Linux, the agent enforces protocol/port restrictions through its Ghostwire-owned nftables table. Each authorized online peer uses its own proxy socket and can have an independent relay session.

## Register and run a real device

Do this separately for each endpoint. Keep private keys and refresh tokens on the device that uses them.

### 1. Generate a real keypair

On the device (or a trusted machine), generate a private key file. The command refuses to overwrite an existing file, stores it with restrictive permissions, and prints the public key.

```sh
cd /path/to/Ghostwire/client-backend
go run . -wg-keygen "$HOME/ghostwire-device.key"
PUBLIC_KEY=$(go run . -wg-public-key "$HOME/ghostwire-device.key")
```

### 2. Authenticate and register the public key

Start a Google enrollment session. Open the printed authorization URL in a browser, complete sign-in, and wait for the redirect back to Ghostwire. The example uses `jq` to keep the ID token out of terminal output.

```sh
SERVER='http://127.0.0.1:8000' # use https://YOUR_DOMAIN for production
ENROLLMENT=$(curl -fsS -X POST "$SERVER/enroll")
printf '%s\n' "$(jq -r '.authUrl' <<<"$ENROLLMENT")"
SESSION_ID=$(jq -r '.sessionId' <<<"$ENROLLMENT")
```

After Google redirects to the callback, retrieve the approved session's ID token and register this device. For a first local setup, the bootstrap email must match the authenticated, verified Google email.

```sh
ID_TOKEN=$(curl -fsS "$SERVER/enroll/status?sessionId=$SESSION_ID" | jq -er '.idToken')
REGISTRATION=$(curl -fsS -X POST "$SERVER/api/v1/register" \
  -H 'Content-Type: application/json' \
  --data "$(jq -cn --arg idToken "$ID_TOKEN" --arg publicKey "$PUBLIC_KEY" \
    '{idToken:$idToken,publicKey:$publicKey,isHealthy:true}')")
DEVICE_ID=$(jq -r '.deviceId' <<<"$REGISTRATION")
VIRTUAL_IP=$(jq -r '.virtualIp' <<<"$REGISTRATION")
umask 077
jq -r '.refreshToken' <<<"$REGISTRATION" > "$HOME/ghostwire-refresh-token"
chmod 600 "$HOME/ghostwire-refresh-token"
```

Google ID tokens and Ghostwire device tokens serve different purposes. The ID token is sent to `/register`; the returned refresh token is for the device agent. The agent rotates that refresh token and writes each new value back to the protected file.

### 3. Start the device agent

Build the agent, then run it with permission to create/configure a WireGuard interface and routes. Replace the example values with the registration values above.

```sh
cd /path/to/Ghostwire/client-backend
go build -o ghostwire-agent .
sudo env \
  GHOSTWIRE_COORDINATION_URL="$SERVER" \
  GHOSTWIRE_DEVICE_ID="$DEVICE_ID" \
  GHOSTWIRE_REFRESH_TOKEN_FILE="$HOME/ghostwire-refresh-token" \
  GHOSTWIRE_GW_IP="$VIRTUAL_IP" \
  GHOSTWIRE_WG_PRIVATE_KEY_FILE="$HOME/ghostwire-device.key" \
  ./ghostwire-agent
```

The agent obtains an access token at startup, checks in its real public key and endpoint, fetches authorized peers every 10 seconds, and rotates the refresh token every 12 hours. It attempts STUN discovery using the UDP socket that carries proxied WireGuard packets. Check its logs and run `sudo wg show` to inspect the kernel interface and peer handshake timestamps.

Repeat the key generation and registration steps for the second device. Put both devices under the same account or configure shared-group membership so peer discovery authorizes them. Ping the other device's `10.77.0.x` virtual IP only after `wg show` reports a recent handshake.

## Production deployment with Docker Compose

1. Point your web DNS name at the host and allow inbound TCP 80/443. Allow TCP 8443 for relay traffic if enabling the relay service.
2. In Google Cloud Console, configure the OAuth redirect URI as `https://YOUR_DOMAIN/enroll/callback` and the JavaScript origin as `https://YOUR_DOMAIN`.
3. Configure and start the deployment:

```sh
cp .env.example .env
# Edit .env: set GHOSTWIRE_DOMAIN, GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET.
# For a new database, also set GHOSTWIRE_BOOTSTRAP_ADMIN_EMAIL to the first admin email.
# Relay is optional. For relaying, set signing/heartbeat values and install the TLS files in secrets/;
# then use: docker compose --profile relay up -d --build
docker compose up -d --build
docker compose ps
docker compose logs -f coordination
```

Caddy obtains and renews HTTPS certificates. SQLite data persists in the `ghostwire-data` Docker volume. Remove the bootstrap email from `.env` after the first administrator signs in. Back up the SQLite database regularly; stop the stack before copying its database file directly. Never commit `.env` or device credentials.

## Tests and verification

Run the Go suites from each module and build the frontend:

```sh
go test ./...
(cd coordination && go test ./...)
(cd client-backend && go test ./...)
(cd relay-server && go test ./...)
(cd shared/relayticket && go test ./...)
(cd client-frontend && npm run build)
```

The opt-in STUN test needs outbound UDP access:

```sh
cd client-backend
RUN_STUN_TEST=1 go test ./nat -run '^TestDiscoverPublicAddr$' -count=1 -v
```

For a real local two-device test, follow [the network-namespace E2E guide](client-backend/scripts/NETNS_E2E.md). It uses real keys, kernel WireGuard interfaces, and packet traffic, and requires Linux network-administration capability. It uses a private bridge endpoint, so it does not verify public NAT traversal or relay routing.

## Current limitations

- Each authorized peer uses an independent NAT proxy, local endpoint, and relay client; coordination retains peer-specific endpoint candidates. Public NAT behavior and simultaneous multi-peer encrypted traffic still require external host validation.
- Hole punching is best-effort. Symmetric NAT, carrier-grade NAT, or restrictive firewall behavior can prevent direct connections.
- Relay TLS framing, authorization, and opaque WireGuard-shaped packet forwarding have local integration tests. End-to-end encrypted traffic and a real handover between direct and relay paths have not been verified with kernel WireGuard peers.
- Linux host firewall policy enforcement is implemented with Ghostwire-owned nftables rules. A user approval screen and client-agent management UI are not implemented.
- OAuth enrollment sessions are held in server memory and are lost on restart.
- The dashboard's activity time can reflect registration or session activity; it is not a dedicated agent check-in timestamp or a live WireGuard handshake.

## Repository map

| Path | Purpose |
| --- | --- |
| `coordination/` | Go API server, Google OIDC enrollment, SQLite schema and queries |
| `client-backend/` | Device agent, check-in/peer API client, STUN/NAT proxy, Linux WireGuard manager |
| `client-frontend/` | React/Vite dashboard |
| `compose.yaml`, `Caddyfile` | Production container and HTTPS configuration |
| `PROJECT_STATUS.md` | Completed work, verification limits, deployment guidance, and future scope |
| `IMPLEMENTATION_NOTES.md` | Maintainer reference describing implementation details and verification |

## License

See [LICENSE](LICENSE).
# Production hardening notes

The Linux agent now owns an isolated nftables table per WireGuard interface and reconciles the server's per-peer ingress/egress policy into that table. It installs a default drop for traffic on the Ghostwire interface, applies explicit policy rules, and clears related conntrack entries when policy state changes. It does not flush the host ruleset or modify other tables. Install `nftables` and `conntrack-tools` (`conntrack` command) on each Linux agent host before running the agent. The agent exits if it cannot establish its fail-closed firewall state.

Policy changes are delivered by the existing peer refresh request; the server returns effective ingress/egress rules, and the agent applies them during that refresh. Established state is flushed when the effective rules change. Each peer has an isolated proxy socket and independent relay session; the coordination server stores per-peer endpoint candidates. The agent caps active peer discovery at 256 peers.

## Validation and deployment checks

Run the Go suites from the repository root:

```sh
(cd coordination && go test ./...)
(cd client-backend && go test ./...)
(cd relay-server && go test ./...)
go test ./...
```

Agent tests that bind loopback UDP/TCP sockets need local networking permission. Exercise real nftables behavior only on a disposable Linux host or VM with `CAP_NET_ADMIN`; the unit tests validate generated rules and fail-closed behavior without changing the host firewall.

For a two-device smoke test, enroll two Linux devices with distinct WireGuard keys and virtual `/32` addresses, install `nft` and `conntrack`, configure each agent's coordination URL, refresh-token file, device ID, tunnel address, and private-key file, then start both agents. Confirm both devices appear online, inspect `wg show <interface>` for a recent handshake, and verify allowed traffic succeeds. Add a deny policy and wait for a peer refresh; confirm the peer is removed or the denied protocol/port is blocked, then inspect `nft list table inet <Ghostwire-table>` and `conntrack -L` to confirm stale flows are gone. This smoke test has not been run in this environment.

## Current limitations

- Multi-peer direct connectivity and relay sessions use separate per-peer proxy instances and advertised endpoint candidates. STUN candidates may not represent endpoint-dependent NAT mappings; relay fallback remains necessary for those networks.
- Docker Compose syntax was validated earlier, but image builds could not be verified because this environment has no Docker daemon/socket.
- End-to-end encrypted WireGuard packet traversal through the relay and real privileged nftables enforcement require an external Linux deployment environment; local unit tests do not establish those claims.
