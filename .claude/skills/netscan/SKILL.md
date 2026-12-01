---
name: netscan
description: Scan the local network from this Mac — find which devices are on a LAN / Wi-Fi / USB-LAN / Bluetooth-PAN interface (IP, MAC, vendor, Bonjour/NetBIOS name), which TCP ports they have open (with SSH banners and web page titles), and open SSH / browser / VNC / SMB connections to them. Use for "what is on the network", "find the printer / NAS / IoT box / Raspberry Pi", "which IP did the device get", "is port X open on Y", "open the router admin page", "ssh into the box at …".
---

# netscan

`netscan` is the CLI of the Net Scanner app (source `~/git/netscan`, installed in `/Applications/NetScanner.app`,
reinstall with `~/git/netscan/scripts/install-app.sh`). One binary does everything:

```
NETSCAN=~/.local/bin/netscan     # → /Applications/NetScanner.app/Contents/MacOS/netscan
```

Always add `--json` when you need to read the output; progress lines go to stderr.

| Command | What it does |
|---|---|
| `$NETSCAN interfaces --json` | IPv4 interfaces (primary first): name (en0), displayName (Wi-Fi, USB 10/100/1000 LAN, Bluetooth PAN, iPhone USB…), subnet, gateway, MAC, `layer2` |
| `$NETSCAN scan [targets] -i en0 --json` | discover hosts + scan the quick port list (~120 LAN ports). Default targets: the interface subnet (/24 → a few seconds in fast mode) |
| `$NETSCAN discover -i en8 --json` | hosts only, no ports |
| `$NETSCAN ports 192.168.1.20 -p all --json` | scan given hosts without discovery (`-p 1-1024` default, `all`, `22,80,8000-8100`); merges into the saved inventory |
| `$NETSCAN hosts [ip] --json` | last saved scan — no network traffic |
| `$NETSCAN open <ip> <port>` | opens the service on the Mac (Terminal ssh://, browser, Screen Sharing, Finder, Remote Desktop) |
| `$NETSCAN fast-mode` | whether raw BPF fast mode is enabled |

Targets: `192.168.1.0/24`, `192.168.1.10-50`, `10.0.0.1,10.0.0.9`, hostnames. Interface by BSD name or display name (`-i "Wi-Fi"`).
Other flags: `--connect` (force connect scan), `--no-names`, `--no-banners`, `--rate N`, `--timeout MS`, `--user NAME` (ssh URL user), `--app` (run inside the open app so the user sees it live).

Each host in the JSON has `ip, mac, vendor, name, names{bonjour,netbios,mdns,dns}, services (Bonjour types), category (router/printer/media/apple-device/computer/server/camera/iot/industrial), isSelf, isGateway, ports[{port, service, banner, title, server, tls, url}]`. `url` is ready to hand to the user or to `open`; SSH URLs use the `~/.ssh/config` alias when one points at that IP.

## Modes
- **Fast mode** (ARP sweep + stateless masscan-style SYN scan) needs `/dev/bpf*` access. If `fast-mode` says OFF, scans still work via connect() (slower on hosts that drop packets). Don't try to enable it yourself — it needs the user's admin password: tell them to click the ⚡ button in the app, or run `sudo ~/git/netscan/scripts/install-fast-mode.sh $USER`.
- Results are saved in `~/Library/Application Support/NetScanner/scans/` (`latest.json`).

## API / MCP
- The app serves the same operations on `http://127.0.0.1:8766` (`GET /` lists them; `netscan serve` runs it headless).
- `netscan mcp` is a stdio MCP server (tools: list_interfaces, scan_network, scan_ports, get_hosts, open_connection, lookup_vendor, status, cancel_scan). It uses the app when it is open, else scans in-process.

## Etiquette
- Scan only networks the user is on / asked about. Don't run `-p all` across a whole subnet unless asked (65535 ports × every host).
- Ports 9100/515 (printers) and industrial ports (502 Modbus, 102 S7, 44818) are scanned but never probed with data.
- To actually work on a box after finding it, use the `ssh_remote` MCP / Serial Terminal app as usual.
