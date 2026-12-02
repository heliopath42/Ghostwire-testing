# Ghostwire Project Status

**As of 2 December 2026**

This document is a practical handoff: it describes what is present in the repository, what has been exercised, what remains unverified, and what should happen before a public deployment. It distinguishes implementation from proof of end-to-end behavior. A feature can exist in code without having been validated against real peers or production infrastructure.

## Summary

Ghostwire currently contains a Go coordination API, SQLite persistence, a React dashboard, a Linux WireGuard agent, a policy-aware peer configuration path, a TLS relay service, and Docker Compose/Caddy deployment files. The coordination server and dashboard can run locally. A Linux agent can discover and report a public UDP endpoint; this was observed on one device during local use on 2 December 2026.

The project is **not yet verified as a production Zero Trust VPN**. A public endpoint and recent device check-in prove endpoint discovery and control-plane communication. They do not prove a WireGuard handshake or encrypted data transfer between peers. That requires at least two distinct agents and a real handshake/traffic check. Relay packet forwarding has tests, but encrypted WireGuard traffic and direct/relay handover have not been demonstrated between deployed agents.

## Implemented

### Identity, enrollment, and device records

- Google OIDC enrollment uses an authorization state and PKCE flow.
- The server checks verified Google identity against Ghostwire user records. The configured bootstrap email may become the first SUPERADMIN only when no active SUPERADMIN exists.
- Device registration creates a device ID, virtual IPv4 address, and separate Ghostwire access and refresh credentials. Token hashes are stored in SQLite; agents rotate refresh credentials.
- Authenticated device check-in updates the device's WireGuard public key, last-seen time, and discovered endpoint. A device can check in without a public endpoint so relay-only discovery can still operate.
- The browser dashboard's current enrollment is a demo registration, not a WireGuard endpoint. It uses a placeholder public key. The backend now reuses that per-user demo record when its browser storage hint is missing. The Linux agent must be separately registered with its real WireGuard public key and its own device credentials.

### Coordination API and authorization

- SQLite stores users, roles, device records, groups, group membership, policies, relays, and audit records. Migrations default existing users to USER; they do not automatically grant administrator roles.
- Roles are SUPERADMIN, ADMIN, and USER. Admin endpoints use server-side bearer-token and current-database-role checks. SUPERADMIN-only operations include role assignment and protected system settings.
- User endpoints support account/device viewing and owner-scoped device revocation. Admin endpoints cover overview metrics, users, devices, groups, policies, relays, audit events, and system information.
- Admin mutations and relevant security events are audited. Secret tokens and WireGuard private keys are not intended to be written to audit records.
- Existing same-user and shared-group relationships grant peer visibility. Active policy allows can grant relationships; a matching block takes precedence. No relationship or matching allow defaults to deny. Peer responses exclude revoked users, invalid keys/IPs, and devices outside the recent check-in window.

### Linux agent, WireGuard, and network discovery

- The Go agent uses a real WireGuard private key and configures a Linux kernel WireGuard interface, peer keys, tunnel addresses, routes, and keepalive settings.
- The agent obtains a Ghostwire access token, checks in, and refreshes peer configuration through the existing coordination loop.
- STUN discovery uses the agent's UDP proxy socket. The endpoint can be reported to the coordination server; the latest local screenshot showed a public endpoint on the existing device record.
- The NAT proxy supports direct UDP forwarding and best-effort hole punching. A STUN timeout no longer prevents agent startup; with no direct endpoint, an authorized relay path can still be selected.
- The agent checks actual WireGuard handshake state and direct packet evidence before preferring a direct path over a relay. It keeps the same local WireGuard endpoint while changing transport paths.
- Linux firewall enforcement uses a Ghostwire-owned nftables table with per-peer ingress/egress rules, default-deny behavior, and scoped conntrack cleanup. It does not flush unrelated host firewall rules. A conntrack delete that reports zero matching entries is treated as a successful no-op; other errors remain fail-closed.

### Central policies and administration UI

- The React app has separate user and admin navigation. Frontend role checks control presentation only; backend middleware enforces API access.
- Administrators can inspect/manage users, devices, groups, policies, relay records, and audit events. SUPERADMIN-only operations are separately protected.
- Policy records support allow/block action, source and destination user/group/device selectors, bidirectional behavior, enabled state, priority, protocol/port scope, and audit attribution.
- Policy decisions are applied during peer discovery; agents receive effective flow rules on their normal refresh and reconcile those rules in the Ghostwire-owned nftables table.

### Relay service and deployment files

- `relay-server/` implements a TLS/TCP relay that forwards framed UDP datagrams without decrypting WireGuard payloads. Signed, short-lived tickets bind sessions to authorized device pairs.
- The relay has bounded packet sizes, sessions, per-IP connections, idle sessions, and per-pair data rates. Coordination relay entries support registration/configuration, health heartbeats, selection, and authorized ticket issuance.
- Dockerfiles, Compose configuration, Caddy HTTPS proxy configuration, health checks, environment examples, and a persistent SQLite volume are included.
- Secrets are supplied through environment/configuration and mounted files; they should not be committed to the repository.

## Verification and evidence

### Recorded in the repository

The README and maintainer notes record successful unit/integration test runs for the Go modules, frontend production build, Compose configuration parsing, and shell syntax checks. Test coverage includes registration/token handling, role enforcement, device and group operations, policy decisions, STUN protocol handling, relay authentication/forwarding/limits, WireGuard configuration, and generated firewall rules.

Those recorded checks do not equal a live production deployment. Docker images were not built in the earlier documented environment, and privileged nftables behavior was not validated on a disposable production-like host.

### Observed during local use

- On 2 December 2026, one Linux device discovered a public endpoint and the dashboard showed it on the matching device ID with a refreshed last-activity time.
- The agent and dashboard were initially being compared using different device records. An endpoint belongs to the device ID used by the agent's environment and refresh token; it will not appear on a separate browser-demo device row.
- This confirms endpoint discovery and check-in for that one device. It does not confirm a peer handshake, encrypted peer traffic, multi-network NAT traversal, or relay fallback.

### Not yet proven end to end

- Two independent agents forming a WireGuard handshake and exchanging encrypted traffic on real hosts.
- Direct hole punching across distinct NATs, including symmetric NAT and carrier-grade NAT cases.
- Encrypted WireGuard traffic traversing the deployed relay and successfully switching direct-to-relay and relay-to-direct.
- Policy revocation and firewall behavior under real, active traffic on supported Linux distributions.
- A live HTTPS deployment using production Google OAuth credentials, backups, monitoring, and recovery procedures.

## Remaining work, in priority order

### P0 — Complete a real two-device validation

1. Register two Linux agents with distinct real WireGuard keypairs, device IDs, virtual IPs, and refresh-token files.
2. Start both agents and verify a recent handshake using `sudo wg show <interface>` on both sides.
3. Send traffic over the tunnel and verify transfer counters increase at both peers. Use an application-level check (for example, ping where permitted) to verify payload delivery.
4. Repeat across separate networks to exercise real NAT traversal. Then disable/block the direct path and repeat with an enabled deployed relay.
5. Change or revoke a policy during traffic and verify the peer is removed or traffic stops, stale conntrack state is cleared, and unrelated host firewall rules remain intact.

The repository includes a Linux network-namespace guide for a local two-node handshake/traffic test. It is useful when a second physical computer is unavailable, but it does not validate public NAT traversal. A single laptop by itself cannot prove peer-to-peer connectivity.

### P0 — Choose and implement a production hosting split for Vercel

The repository's current production path is Docker Compose plus Caddy. It expects a long-running Go coordination server, a persistent SQLite file, in-memory OAuth enrollment sessions, and an optional raw TLS/TCP relay listener. The frontend's production container uses Nginx to proxy `/api` and `/enroll` to coordination; the Vite proxy only serves local development. There is no Vercel deployment configuration in the repository.

If Vercel is the target, treat it as a **frontend host** unless the backend architecture is deliberately adapted:

- Deploy the Vite output as a static frontend and configure API/enrollment routing to a separately hosted coordination service.
- Host the coordination API on a service that supports the required Go server lifecycle and durable data. Either keep SQLite on a backed-up persistent volume with a single server instance or migrate to a production database such as PostgreSQL before horizontal/serverless scaling.
- Move enrollment session state from process memory to a durable/shared store before running multiple coordination instances or accepting restarts during sign-in.
- Keep the relay on a public host that supports inbound TLS/TCP on its configured port; it is a separate service from the HTTP frontend.
- Configure production Google OAuth origins and callback URI, HTTPS, CORS or same-origin proxy behavior, environment secrets, health checks, database backups, restore drills, and monitoring.
- Remove the bootstrap administrator setting once the initial SUPERADMIN exists. Verify that production startup cannot silently create a second database because of a changed working directory.

Do not point real devices at a Vercel frontend URL unless its `/api` and `/enroll` paths are routed to the coordination API. The agents need the coordination server's reachable HTTPS URL, and relay-enabled agents need the relay's reachable TLS/TCP endpoint.

### P1 — Finish account provisioning and operations

- Add an administrator workflow for reviewing and approving pending Google accounts; current unknown users remain pending and require database-side provisioning.
- Define safe recovery for a lost/revoked device credential, administrator lockout, and SUPERADMIN succession.
- Add a stable, documented database path for local development and production. Back up SQLite and test restore/upgrade procedures; plan a PostgreSQL migration if concurrent scale is required.
- Improve audit-log filtering/export, operational metrics, structured logs, alerting, and user-facing error guidance.
- Add a systemd service or equivalent agent supervisor, startup ordering, crash/reconnect behavior, key rotation guidance, supported-distro documentation, and upgrade procedure.

### P1 — Harden and clarify product boundaries

- Separate browser account authentication from device enrollment more cleanly. The current browser dashboard demo record has a placeholder key and should never be mistaken for a tunnel-capable device.
- Add frontend/API configuration for deployment origins instead of relying on relative routes and local development proxy behavior.
- Document which policy fields are effective at the packet filter, how priority relates to deny precedence, and what happens when endpoint or relay data is stale.
- Add compatibility checks for nftables/conntrack versions and test policy updates, revocation, startup cleanup, and shutdown on supported Linux releases.
- Reconcile older maintainer notes with current code. In particular, some sections still describe an earlier one-peer limitation or say protocol/port policy enforcement is unsupported, while the current implementation has per-peer proxies and nftables flow rules.

### P2 — Broaden deployment and product readiness

- Add CI to run each Go module, frontend build, static analysis, dependency/security scanning, and Compose validation on changes.
- Define versioned API compatibility and database migration/rollback policies.
- Add IPv6 support only with end-to-end address validation, endpoint storage, peer filtering, relay behavior, and tests; current endpoint handling is primarily IPv4.
- Define capacity targets and load tests for peer refresh, policy evaluation, SQLite contention, relay sessions, rate limits, and reconnect storms.
- Add multi-platform agent support only after the Linux implementation and its firewall semantics are stable.

## Deployment recommendation

For the next milestone, first validate two agents and a relay on Linux. Then deploy the **dashboard** to Vercel only if its API paths are routed to a separately hosted coordination service. Keep the coordination API, durable database, and relay on infrastructure designed for long-running services and persistent state. Move the whole stack to a serverless platform only after deliberately redesigning its persistence, enrollment sessions, API routing, and relay transport.

## Related documentation

- [README.md](README.md) — user setup, real-device registration, relay deployment, and test commands.
- [IMPLEMENTATION_NOTES.md](IMPLEMENTATION_NOTES.md) — maintainer notes on flows and components; some older sections need reconciliation with current code.
- [client-backend/scripts/NETNS_E2E.md](client-backend/scripts/NETNS_E2E.md) — local Linux two-node test guide and its limits.
