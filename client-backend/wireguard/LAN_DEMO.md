# Two-Device WireGuard LAN Demo

This is a temporary data-plane test using the existing `wireguard.Manager`. It does not use coordination-server peer exchange, policy evaluation, STUN, NAT traversal, or a relay. Do not treat the static files below as the production device configuration flow.

The demo creates exactly one interface per device: `gw-demo-a` on A and `gw-demo-b` on B. It installs one peer route on each host: respectively `10.77.0.2/32` and `10.77.0.1/32`. It does not change the default route, enable IP forwarding, or change firewall rules. `Up()` refuses to replace an interface whose name already exists. The demo cleanup command deletes only a WireGuard interface whose public key matches that device's private key file.

## Requirements And Safety

- Two separate Linux hosts on the same reachable LAN. This test uses each host's LAN IP as the WireGuard UDP endpoint; it does not test NAT traversal.
- Go 1.26.4 or newer and this repository checked out on both hosts.
- Linux WireGuard kernel support and permission to create interfaces/add routes. The commands below use `sudo` only for the demo agent process, which creates the named interface and its single `/32` peer route.
- `wg` and `wg-quick` tools are not required by the Go agent, but `wg` is useful for independent inspection and `wg genkey`/`wg pubkey` create the demo keys. On Ubuntu, if absent, install the tools with `sudo apt install -y wireguard-tools iproute2`. Installing them does not create interfaces or change networking.
- UDP port 51820 must be free on both hosts and reachable between the two LAN addresses. This guide makes no firewall changes. If a firewall blocks the traffic, arrange a narrowly scoped rule for UDP 51820 between these two hosts with the machine administrator.
- The addresses `10.77.0.1/32` and `10.77.0.2/32` must not already be used by another route, VPN, or interface on either host. Check before starting.

Run on each host and stop if these commands show an existing `10.77.0.0/24` route or `10.77.0.x` address:

```sh
ip route show table all | grep '10.77.0.' || true
ip -4 address show | grep '10.77.0.' || true
```

Do not run the root-level `main.go` demo for this test: it uses the fixed interface name `wg0` and fixed example keys. Do not use any existing production interface name in the demo JSON.

## Create Keys

On **Device A**, run:

```sh
mkdir -p "$HOME/ghostwire-demo-a"
chmod 700 "$HOME/ghostwire-demo-a"
umask 077
if [ -e "$HOME/ghostwire-demo-a/device.key" ]; then
  printf '%s\n' 'device.key already exists; leaving it unchanged'
else
  wg genkey > "$HOME/ghostwire-demo-a/device.key"
  chmod 600 "$HOME/ghostwire-demo-a/device.key"
  wg pubkey < "$HOME/ghostwire-demo-a/device.key"
fi
```

On **Device B**, run:

```sh
mkdir -p "$HOME/ghostwire-demo-b"
chmod 700 "$HOME/ghostwire-demo-b"
umask 077
if [ -e "$HOME/ghostwire-demo-b/device.key" ]; then
  printf '%s\n' 'device.key already exists; leaving it unchanged'
else
  wg genkey > "$HOME/ghostwire-demo-b/device.key"
  chmod 600 "$HOME/ghostwire-demo-b/device.key"
  wg pubkey < "$HOME/ghostwire-demo-b/device.key"
fi
```

Exchange only the public keys and LAN IP addresses. Never copy or display `device.key`. The config loader rejects private-key files with group or other permissions, so keep mode `600` (or more restrictive).

Find each host's LAN IP with `ip -4 addr`. Choose the address reachable from the other test host; do not use `127.0.0.1`. Confirm UDP 51820 is unused on each host before continuing:

```sh
sudo ss -lunp | grep ':51820 ' || true
```

If the port is occupied, stop and identify its owner. Do not kill an unrelated process. Change the demo's listen port and both endpoint ports together only if needed.

## Write Device A Config

On Device A, substitute Device B's **public** key and LAN IP in this file:

```sh
if [ -e "$HOME/ghostwire-demo-a/device.json" ]; then
  printf '%s\n' 'device.json already exists; edit it manually rather than overwriting it'
else
cat > "$HOME/ghostwire-demo-a/device.json" <<'JSON'
{
  "deviceLabel": "A",
  "interfaceName": "gw-demo-a",
  "privateKeyFile": "device.key",
  "listenPort": 51820,
  "tunnelAddress": "10.77.0.1/32",
  "peerPublicKey": "DEVICE_B_PUBLIC_KEY",
  "peerEndpoint": "DEVICE_B_LAN_IP:51820",
  "peerAllowedIp": "10.77.0.2/32",
  "persistentKeepaliveSeconds": 25
}
JSON
chmod 600 "$HOME/ghostwire-demo-a/device.json"
fi
```

## Write Device B Config

On Device B, substitute Device A's **public** key and LAN IP:

```sh
if [ -e "$HOME/ghostwire-demo-b/device.json" ]; then
  printf '%s\n' 'device.json already exists; edit it manually rather than overwriting it'
else
cat > "$HOME/ghostwire-demo-b/device.json" <<'JSON'
{
  "deviceLabel": "B",
  "interfaceName": "gw-demo-b",
  "privateKeyFile": "device.key",
  "listenPort": 51820,
  "tunnelAddress": "10.77.0.2/32",
  "peerPublicKey": "DEVICE_A_PUBLIC_KEY",
  "peerEndpoint": "DEVICE_A_LAN_IP:51820",
  "peerAllowedIp": "10.77.0.1/32",
  "persistentKeepaliveSeconds": 25
}
JSON
chmod 600 "$HOME/ghostwire-demo-b/device.json"
fi
```

The loader accepts only interface names beginning `gw-demo-`, one IPv4 `/32` local address and one `/32` peer address inside `10.77.0.0/24`, distinct local/peer addresses, a numeric unicast IPv4 peer endpoint, and a private key file with no group/other access.

## Build And Start

On **both hosts**, from the repository:

```sh
cd /path/to/Ghostwire/client-backend
go test ./wireguard -count=1
go build -o "$HOME/ghostwire-agent-demo" .
"$HOME/ghostwire-agent-demo" -wg-validate "$HOME/ghostwire-demo-a/device.json"
```

On Device B, validate its config as well before starting either interface:

```sh
"$HOME/ghostwire-agent-demo" -wg-validate "$HOME/ghostwire-demo-b/device.json"
```

Start Device A in a terminal and leave it running:

```sh
sudo "$HOME/ghostwire-agent-demo" -wg-config "$HOME/ghostwire-demo-a/device.json"
```

Start Device B in another terminal:

```sh
sudo "$HOME/ghostwire-agent-demo" -wg-config "$HOME/ghostwire-demo-b/device.json"
```

Each process logs only the demo label, interface name, tunnel address, and status; it does not print private keys. Starting creates the named WireGuard interface, assigns its local `/32`, configures the one peer, and adds a route for only that peer's `/32`. If the interface name already exists, startup stops rather than replacing it.

## Verify The Tunnel

On A, inspect the interface and peer:

```sh
sudo ip -details addr show dev gw-demo-a
sudo wg show gw-demo-a
sudo ip route get 10.77.0.2
```

On B:

```sh
sudo ip -details addr show dev gw-demo-b
sudo wg show gw-demo-b
sudo ip route get 10.77.0.1
```

Both `wg show` outputs should list the other device's public key and endpoint. `latest handshake` should become recent after traffic starts. To verify actual encrypted traffic rather than just interface creation, run these while both agent processes are up:

On A:

```sh
ping -c 5 10.77.0.2
```

On B:

```sh
ping -c 5 10.77.0.1
```

Both directions should receive replies. If host firewall policy blocks ICMP, do not disable the firewall globally; use an already-approved test service or ask the administrator for a narrowly scoped temporary ICMP rule between the two tunnel IPs.

Run the agent's read-only status command on each host to capture handshake time and byte counters:

```sh
sudo "$HOME/ghostwire-agent-demo" -wg-status "$HOME/ghostwire-demo-a/device.json"
sudo "$HOME/ghostwire-agent-demo" -wg-status "$HOME/ghostwire-demo-b/device.json"
```

Repeat status before and after the ping. A recent non-zero handshake plus receive/transmit counters increasing on both ends and successful pings is the evidence for the demo. A configured peer alone is not sufficient.

## Stop And Clean Up

Normally, press **Ctrl-C** in each agent terminal. The agent catches SIGINT/SIGTERM and calls the existing manager's `Close()`, which removes the interface it created. The interface-specific routes disappear with it.

If an agent was killed and left an interface behind, first ensure its agent process is stopped. Then run the matching command on that host:

```sh
sudo "$HOME/ghostwire-agent-demo" -wg-cleanup "$HOME/ghostwire-demo-a/device.json"
```

On B, use:

```sh
sudo "$HOME/ghostwire-agent-demo" -wg-cleanup "$HOME/ghostwire-demo-b/device.json"
```

Cleanup is idempotent for an absent interface. If the interface is not a WireGuard interface or its public key does not match the config's private key, cleanup refuses to delete it. No firewall rules are installed by this demo.

## Coordination-Backed Peer Discovery

The agent also has a coordination mode that performs check-in and refreshes authorized peers every 10 seconds. This uses the coordination server and its same-owner/shared-group visibility rules; it is separate from the static `-wg-config` mode above. It requires both devices to have already completed enrollment and registration and to share the same approved owner or a group already present in the database.

For a LAN demo, configure the server to listen on its LAN address, not just loopback. On the server host:

```sh
cd /path/to/Ghostwire/coordination
export GHOSTWIRE_LISTEN_ADDR='COORDINATION_SERVER_LAN_IP:8000'
export GOOGLE_CLIENT_ID='your-google-client-id'
export GOOGLE_CLIENT_SECRET='your-google-client-secret'
go run .
```

Use the already registered device ID, Ghostwire access token, and virtual IP for each device. Registration must have created each record under the same approved user (or a group membership must exist). The browser demo currently starts with a placeholder public key; the agent's first authenticated check-in replaces it with the real public key from the local private key file.

On each device, set its own private-key file to mode `600`, then configure that device's values. The agent discovers an external mapping through STUN on the same public UDP socket it uses for punching and packet forwarding; no manual endpoint environment variable is required. For A:

```sh
export GHOSTWIRE_COORDINATION_URL='http://COORDINATION_SERVER_LAN_IP:8000'
export GHOSTWIRE_DEVICE_ID='DEVICE_A_ID'
export GHOSTWIRE_REFRESH_TOKEN_FILE="$HOME/ghostwire-demo-a/refresh-token"
export GHOSTWIRE_GW_IP='DEVICE_A_VIRTUAL_IP'
export GHOSTWIRE_WG_PRIVATE_KEY_FILE="$HOME/ghostwire-demo-a/device.key"
export GHOSTWIRE_WG_LISTEN_PORT=51820
cd /path/to/Ghostwire/client-backend
go build -o "$HOME/ghostwire-agent"
sudo --preserve-env=GHOSTWIRE_COORDINATION_URL,GHOSTWIRE_DEVICE_ID,GHOSTWIRE_REFRESH_TOKEN_FILE,GHOSTWIRE_GW_IP,GHOSTWIRE_WG_PRIVATE_KEY_FILE,GHOSTWIRE_WG_LISTEN_PORT "$HOME/ghostwire-agent"
```

On B, use its own device ID, refresh-token file, virtual IP, and key file, with the same server URL and port. Store each returned refresh token in its file with mode 600. The agent obtains its access token at startup and rotates the refresh token every 12 hours. It reports the mapped UDP address returned by STUN for its proxy socket. Both devices must be able to reach the coordination server, and their NATs must permit simultaneous outbound UDP punching; symmetric NAT or endpoint-dependent filtering may prevent direct connectivity. UDP hole punching is best-effort and does not guarantee a direct path.

The agent derives a `gw-...` interface name from the device ID, creates the interface through the existing manager, checks in its key and endpoint candidates, fetches peers, and reconciles all authorized peers without recreating that interface. Each WireGuard peer points to its own local proxy socket; direct packets and relay sessions are isolated per peer. Stop with Ctrl-C. Coordination mode status can be inspected with `sudo wg show`.

For peer exchange, device records must contain real WireGuard public keys. The agent check-in updates the key, but it does not migrate an old duplicate placeholder virtual IP. Use fresh registrations allocated from `10.77.0.2` upward for this demo. `/api/v1/peers` grants same-owner devices and devices explicitly visible through the owner's existing groups, then applies active allow/block policies with block taking precedence.

## What This Demo Does Not Prove

The static configuration mode proves only direct WireGuard traffic over the selected LAN path. The coordination mode attempts direct UDP hole punching and can request authorized relay fallback; this document does not prove that end-to-end encrypted WireGuard traffic traverses the deployed relay. Symmetric NAT, carrier-grade NAT, or restrictive endpoint-dependent filtering can prevent direct connectivity. Local key provisioning and registration still happen separately. The coordination server has no TLS configuration in this demo, so use only a trusted isolated network and do not expose its HTTP listener publicly.
