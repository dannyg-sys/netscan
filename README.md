# Net Scanner

Native macOS (SwiftUI) local-network scanner — a replacement for IP Scanner Home: pick an interface,
find every device on it in seconds, see open ports, and connect with one click. The same engine is
available to AI tools as a CLI, a loopback HTTP API and an MCP server.

- **Interfaces** as buttons: Wi-Fi, Ethernet, USB LAN, Thunderbolt Bridge, Bluetooth PAN, iPhone USB,
  Internet Sharing, VM networks (OrbStack/Docker…), VPN. Updates live when cables, Wi-Fi or IPs change.
- **Fast mode** (masscan-style): raw ARP sweep for discovery + stateless SYN scan — the sequence number is a
  keyed hash of ip:port, so no per-connection state or waiting. A /24 with ~110 ports takes a few seconds.
- **Connect mode** (no privileges): kqueue `connect()` scan with ICMP + kernel-ARP-cache discovery and a
  re-check pass for hosts that rate-limit RSTs (macOS/BSD).
- **Identification**: Bonjour/mDNS, NetBIOS and reverse-DNS names; IEEE vendor lookup; SSH/FTP/SMTP/MySQL
  banners; HTTP(S) titles and Server headers. Printer (9100/515) and industrial ports (Modbus, S7,
  EtherNet/IP…) are scanned but never sent probe data.
- **Click to connect**: SSH (Terminal or the Serial Terminal app; IPs in `~/.ssh/config` open as their alias),
  browser, Screen Sharing (VNC), Finder (SMB/AFP), Remote Desktop, FTP, RTSP; Wake-on-LAN.
- **Inventory per network**, saved in `~/Library/Application Support/NetScanner/scans/`. A full scan replaces
  it; a range or single-host scan updates it.

## Install

```sh
scripts/install-app.sh      # build → /Applications/NetScanner.app, CLI linked to ~/.local/bin/netscan
```

Requires Xcode 16+ (Swift 6 toolchain) and macOS 14+. The first build downloads the IEEE OUI registry into
`Resources/oui.tsv` (slow site, ~1 min; falls back to Homebrew nmap's prefixes). On first use macOS asks to
let Net Scanner find devices on local networks — allow it (ad-hoc signed, so a rebuild may ask again).

### Fast mode

Raw scanning needs `/dev/bpf*`, which macOS gives only to root. Enable once from the app (⚡ button →
*Enable fast mode…*) or:

```sh
sudo scripts/install-fast-mode.sh $USER     # undo: sudo scripts/uninstall-fast-mode.sh
```

It creates group `access_bpf` (same as Wireshark), adds you, and installs a LaunchDaemon that opens the BPF
devices to that group at boot. Any program you run can then capture packets.

## CLI

```
netscan interfaces [--json]              IPv4 interfaces (primary first)
netscan scan [targets] [-i en0] [-p …]   discover + scan ports (default: quick list)
netscan discover [targets]               hosts only
netscan ports <targets> [-p 1-1024|all]  scan given hosts, no discovery
netscan hosts [ip]                       last saved scan
netscan open <ip> <port>                 open SSH / browser / VNC / SMB … on this Mac
netscan serve [--port 8766]              HTTP API, headless
netscan mcp                              MCP server on stdio
netscan fast-mode                        fast mode on/off
```

Targets: `192.168.1.0/24`, `192.168.1.10-50`, `10.0.0.1,10.0.0.9`, hostnames. Ports: `quick`, `none`,
`1-1024`, `all`, `22,80,8000-8100`. Flags: `--json`, `-v`, `--connect`, `--rate N`, `--timeout MS`,
`--no-names`, `--no-banners`, `--user NAME`, `--app` (run inside the open app so it shows live).

## API and MCP

The app serves a loopback API on `127.0.0.1:8766` (`GET /` lists the endpoints): `/status`, `/interfaces`,
`POST /scan`, `/cancel`, `/result`, `/hosts`, `/vendor`, `POST /open`.

`netscan mcp` exposes `list_interfaces`, `scan_network`, `scan_ports`, `get_hosts`, `open_connection`,
`lookup_vendor`, `status`, `cancel_scan`. It forwards to the app when it is open (scans show live in the
window), otherwise scans in-process.

```sh
claude mcp add --scope user netscan -- ~/.local/bin/netscan mcp
```

Claude Desktop (`~/Library/Application Support/Claude/claude_desktop_config.json`):

```json
"netscan": { "command": "/Users/<you>/.local/bin/netscan", "args": ["mcp"] }
```

The Claude skill lives in `.claude/skills/netscan/` (symlink it into `~/.claude/skills/`).

## Examples (Claude + MCP)

> check what computers have port 22 open on the local area network (wifi)

I scanned your Wi-Fi network (192.168.1.0/24) and found 28 devices. 5 of them have port 22 open:

| IP | Vendor / name | Note |
|---|---|---|
| 192.168.1.116 | Shenzhen Trolink | — |
| 192.168.1.187 | China Dragon Technology | — |
| 192.168.1.193 | Private/randomized MAC | Probably a phone or laptop with MAC privacy on |
| 192.168.1.199 | Intel | Matches `build-box` in your SSH config |
| 192.168.1.200 | This Mac | OpenSSH 10.2 |

The fast scan only got an SSH version banner from your own Mac, so I don't know what's running on .116, .187
or .193 yet. The Trolink and China Dragon vendors suggest mini PCs or embedded boxes. I can run a full port
scan on those three to find out what they are.

More prompts and the tools they use:

| Prompt | Tools |
|---|---|
| "What's connected to the USB LAN?" | `list_interfaces`, `scan_network` (interface en8) |
| "Full port scan of 192.168.1.116, .187 and .193" | `scan_ports` (ports `all`) |
| "Find the printer and open its web page" | `get_hosts` / `scan_network`, `open_connection` |
| "Which IP did the Raspberry Pi get?" | `scan_network` (match on vendor) |
| "Open an SSH session to the build box" | `open_connection` → `ssh://build-box` in Terminal or Serial Terminal |
| "Who makes aa:bb:cc:11:22:33?" | `lookup_vendor` |

## Layout

```
Sources/CNetScan      C: BPF ioctls, routing/ARP sysctls, kqueue connect scanner
Sources/NetScanKit    engine (ARP/SYN/connect/probe), names, banners, OUI, inventory, API service
Sources/netscan       CLI + MCP server
Sources/NetScanner    SwiftUI app
scripts/              build-app, install-app, install/uninstall-fast-mode, update-oui, make_icon
```

## License

MIT — see [LICENSE](LICENSE).
