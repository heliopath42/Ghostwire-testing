# Single-Host Network-Namespace E2E Demo

This test runs the real coordination agent and the existing Linux WireGuard manager in two isolated network namespaces. It verifies coordination, peer exchange, WireGuard handshake, bidirectional ping, and transfer counters on one Ubuntu/Linux host.

## What This Proves And Does Not Prove

- It uses real WireGuard keypairs, kernel WireGuard interfaces, the real coordination server/database, the real authenticated check-in/peer API, and actual encrypted WireGuard packets.
- It uses two isolated namespaces connected to a private Linux bridge. This simulates two distinct network stacks on one physical machine.
- It does **not** use public Internet routing or test actual NAT behavior. The namespaces have no default route and no Internet access. The agent uses an explicit reachable veth endpoint override, so STUN is intentionally skipped. Test real NAT traversal later on two real networks.
- No relay, firewall rule, IP forwarding, host default route, or global sysctl is changed by the script.

## Requirements

- Ubuntu or another Linux with `iproute2` network namespace/veth/bridge support, the WireGuard kernel module, and permission to create interfaces. `sudo` is required only for `setup`, `start`, `status`, `verify`, and `cleanup`.
- Go matching this repo's module version (`go 1.26.4` or newer).
- `wireguard-tools` (`wg`) for key inspection and verification. On Ubuntu: `sudo apt install -y wireguard-tools iproute2`.
- The coordination server's Google OAuth settings and two approved device registrations from the existing frontend.
- Both devices must be registered under the same approved user (or visible through an existing shared group). The test requires two distinct device IDs and two distinct tunnel IPs in `10.77.0.0/24`.
- No existing route/address using `10.203.0.0/24`, and no existing namespace/interface named `gw-e2e-a`, `gw-e2e-b`, `gw-e2e-br`, `gwe2e-ha`, `gwe2e-hb`, `gwe2e-a0`, or `gwe2e-b0`.

## 1. Register The Devices

Start the coordination server normally and register Device A and Device B using real WireGuard public keys. Use the same approved account for both to use the current same-owner peer authorization. Keep the returned refresh tokens private; the script stores them in mode-600 files inside its private runtime directory.

Record each registration's `deviceId`, `virtualIp`, and `refreshToken`. The allocator selects unused addresses from `10.77.0.2` upward; use the actual values returned. Keep the server's database and working directory unchanged when it is restarted below.

## 2. Create A Private Test Config

Copy the example outside the repository and restrict access:

```sh
cp /path/to/Ghostwire/client-backend/scripts/netns-e2e.env.example "$HOME/ghostwire-netns-e2e.env"
chmod 600 "$HOME/ghostwire-netns-e2e.env"
```

Edit that file and replace the example values with the two registered IDs, refresh tokens, and allocated virtual IPs. Do not put private WireGuard keys in this config. Do not commit the config or share it in logs/screenshots.

## 3. Build Agent And Generate Private Keys

From the repository, run the script's unprivileged preparation step:

```sh
bash /path/to/Ghostwire/client-backend/scripts/netns-e2e.sh prepare "$HOME/ghostwire-netns-e2e.env"
```

It builds the real `client-backend` agent under the config's private `.runtime` directory and creates separate `device-a.key` and `device-b.key` files with mode `600`. The command prints only each public key. The frontend's registered demo public key is replaced on the first authenticated agent check-in with the real public key.

## 4. Set Up The Private Bridge

Before running this command, inspect its fixed names and subnet in the script. It creates:

- Bridge `gw-e2e-br`, host address `10.203.0.1/24`.
- Namespace `gw-e2e-a`, address `10.203.0.2/24`, attached through veth pair `gwe2e-ha` / `gwe2e-a0`.
- Namespace `gw-e2e-b`, address `10.203.0.3/24`, attached through veth pair `gwe2e-hb` / `gwe2e-b0`.

It does not change the default route, enable forwarding, or touch firewall configuration. It refuses to continue if any names or the subnet already exist.

```sh
sudo bash /path/to/Ghostwire/client-backend/scripts/netns-e2e.sh setup "$HOME/ghostwire-netns-e2e.env"
```

The script records an ownership marker and interface aliases. On setup failure it attempts alias-checked rollback. A separate cleanup command is provided below.

## 5. Bind The Coordination Server To The Private Bridge

Stop the loopback-bound coordination server you used for enrollment. Start it again from the same `coordination` directory so it opens the same SQLite file, but bind it to the bridge IP:

```sh
cd /path/to/Ghostwire/coordination
export GHOSTWIRE_LISTEN_ADDR='10.203.0.1:8000'
export GOOGLE_CLIENT_ID='your-google-client-id'
export GOOGLE_CLIENT_SECRET='your-google-client-secret'
go run .
```

The namespaces reach this exact host address directly over the bridge. No host routing/forwarding is needed. Leave this server running.

## 6. Start Both Agents

The script runs the actual agent separately inside each namespace. It sets these per-device values:

- Coordination URL: `http://10.203.0.1:8000`.
- A/B namespace endpoint overrides: `10.203.0.2:51820` and `10.203.0.3:51820`.
- NAT proxy UDP bind port: `51820`.
- Kernel WireGuard listen port: `51821` (separate so the proxy can bind `51820`).
- Interface names: `gw-e2e-device-a` and `gw-e2e-device-b`.
- Each registered virtual IP and separate protected private key.

Start both agents:

```sh
sudo bash /path/to/Ghostwire/client-backend/scripts/netns-e2e.sh start "$HOME/ghostwire-netns-e2e.env"
```

The agent logs are saved under `$HOME/ghostwire-netns-e2e.env.runtime/device-a.log` and `device-b.log`. The namespace endpoint override means STUN is skipped in this test; logs explicitly say so. Peer discovery and check-in still use the real server. Both check-ins publish the actual key and endpoint; peer responses are restricted to same-owner/shared-group devices.

## 7. Check Status And Verify Traffic

Inspect both namespaces and WireGuard devices:

```sh
sudo bash /path/to/Ghostwire/client-backend/scripts/netns-e2e.sh status "$HOME/ghostwire-netns-e2e.env"
```

Run the automated verification:

```sh
sudo bash /path/to/Ghostwire/client-backend/scripts/netns-e2e.sh verify "$HOME/ghostwire-netns-e2e.env"
```

The verifier sends pings both ways, requires recent handshakes on both peers, then checks that each side has non-zero transfer counters. Success ends with output similar to:

```text
PASS: recent handshakes A=... B=...
PASS: Device A transfer rx=... tx=...; Device B rx=... tx=...
PASS: bidirectional tunnel pings succeeded
```

A successful `setup` or `start` alone is not a pass. The verifier's recent handshakes, changing counters, and ping responses are the evidence that packets crossed the encrypted tunnel.

## 8. Cleanup

After verification, stop both agent processes and remove only resources marked and aliased as created by this script:

```sh
sudo bash /path/to/Ghostwire/client-backend/scripts/netns-e2e.sh cleanup "$HOME/ghostwire-netns-e2e.env"
```

Cleanup refuses to proceed if the ownership marker or expected namespace interface aliases do not match. It leaves the generated keys, refresh-token config, logs, and agent binary in the private `.runtime` directory for inspection; remove that directory manually only when you no longer need it.

## STUN And NAT Limitations

The namespace test intentionally sets `GHOSTWIRE_WG_ENDPOINT`, so it proves the real WireGuard/control-plane/data-plane path over a simulated local network, not STUN. The agent's ordinary mode still attempts STUN on the same UDP socket used by its proxy; without the explicit override, outbound Internet UDP is required. This single-host namespace topology does not provide an Internet route or NAT, so it cannot prove public STUN discovery or hole punching across real NATs. Those require a separate test on two external networks.
