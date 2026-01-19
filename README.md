# UDP Hole Punching for WireGuard

Simple UDP hole punching solution to connect WireGuard peers behind NAT.

## How it Works

```
Requester                    Rendezvous Server                    Provider
    │                              │                                  │
    │  1. Hello (join room)        │      1. Hello (join room)        │
    │ ──────────────────────────>  │  <────────────────────────────── │
    │                              │                                  │
    │  2. Peer info + GO signal    │      2. Peer info + GO signal    │
    │ <──────────────────────────  │  ──────────────────────────────> │
    │                              │                                  │
    │  3. UDP Hole Punching ───────┼──────────────────────────────>   │
    │  <───────────────────────────┼─────────────────────────────── 3.│
    │                              │                                  │
    │  4. Direct UDP tunnel established                               │
    │ <═══════════════════════════════════════════════════════════> 4.│
    │                              │                                  │
    │  5. WireGuard traffic flows through tunnel                      │
    │ <═══════════════════════════════════════════════════════════> 5.│
```

## Requirements

- Provider: WireGuard server running on localhost:51820
- Requester: WireGuard client configured to connect to 127.0.0.1:51821
- Both: Python 3.8+

## Usage

### 1. Start the Rendezvous Server

```bash
# On a public server with open UDP port
python3 server.py --port 9999
```

### 2. Start the Provider (has WireGuard server)

```bash
# Linux
python3 provider.py -s SERVER_IP:9999 -r myroom

# Windows
python provider_win.py -s SERVER_IP:9999 -r myroom
```

Options:
- `-s, --server` - Rendezvous server address (required)
- `-r, --room` - Room name (required)
- `-n, --name` - Client name (default: provider)
- `-w, --wireguard` - Local WireGuard address (default: 127.0.0.1:51820)

### 3. Start the Requester (wants to connect via WireGuard)

```bash
# Linux
python3 requester.py -s SERVER_IP:9999 -r myroom

# Windows
python requester_win.py -s SERVER_IP:9999 -r myroom
```

Options:
- `-s, --server` - Rendezvous server address (required)
- `-r, --room` - Room name (required)
- `-n, --name` - Client name (default: requester)
- `-p, --port` - Local WireGuard port (default: 51821)

### 4. Configure WireGuard

**Provider WireGuard Config (wg0.conf):**
```ini
[Interface]
Address = 10.0.0.1/24
PrivateKey = <provider_private_key>
ListenPort = 51820

[Peer]
PublicKey = <requester_public_key>
AllowedIPs = 10.0.0.2/32
```

**Requester WireGuard Config:**
```ini
[Interface]
Address = 10.0.0.2/24
PrivateKey = <requester_private_key>

[Peer]
PublicKey = <provider_public_key>
AllowedIPs = 0.0.0.0/0
Endpoint = 127.0.0.1:51821
PersistentKeepalive = 25
```

**Important:** The Requester's endpoint must be `127.0.0.1:51821` (or whatever port you set with `-p`).

## Files

- `server.py` - Rendezvous server (runs on public server)
- `provider.py` - Provider client for Linux (forwards to WireGuard)
- `provider_win.py` - Provider client for Windows
- `requester.py` - Requester client for Linux (exposes local WireGuard port)
- `requester_win.py` - Requester client for Windows

## Example Setup

```bash
# Terminal 1 - Server (on public VPS)
python3 server.py

# Terminal 2 - Provider (has internet/WireGuard)
python3 provider.py -s vps.example.com:9999 -r tunnel1

# Terminal 3 - Requester (wants to use Provider's network)
python3 requester.py -s vps.example.com:9999 -r tunnel1

# After "Tunnel established" message, start WireGuard on requester:
wg-quick up wg0
```

## Troubleshooting

**Hole punch fails:**
- Ensure both clients can reach the rendezvous server
- Some NAT types (symmetric) may not work
- Try running the requester behind a simpler NAT

**WireGuard doesn't connect:**
- Check that WireGuard is running on provider (port 51820)
- Verify requester's endpoint is 127.0.0.1:51821
- Check public/private key configuration

**Connection drops:**
- WireGuard's PersistentKeepalive should keep the tunnel alive
- If issues persist, restart both clients
