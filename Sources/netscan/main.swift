import Foundation
import NetScanKit

// netscan — fast LAN scanner: CLI (human / --json), HTTP API (`serve`) and MCP server (`mcp`).

let usage = """
netscan — fast local-network scanner

USAGE
  netscan interfaces [--json]                 list IPv4 interfaces (primary first)
  netscan scan [targets] [options]            discover hosts + scan ports (default: quick port list)
  netscan discover [targets] [options]        hosts only (no port scan)
  netscan ports <targets> [options]           scan given hosts without discovery (default ports 1-1024)
  netscan hosts [ip] [--json]                 hosts from the last scan
  netscan open <ip> <port>                    open SSH / browser / VNC / SMB … for that service
  netscan serve [--port 8766]                 loopback HTTP API (the app serves the same API)
  netscan mcp                                 MCP server on stdio (routes to the app when it is open)
  netscan fast-mode                           is raw (BPF) fast mode enabled?

TARGETS  192.168.1.0/24 | 192.168.1.10-50 | 10.0.0.1,10.0.0.9 | hostname   (default: interface subnet)
OPTIONS
  -i, --interface en0|"Wi-Fi"   interface (default: the one routing to the targets / primary)
  -p, --ports SPEC              quick | none | 1-1024 | all | 22,80,8000-8100
  --connect                     force the unprivileged connect() scan
  --rate N                      SYN packets per second in fast mode (default 8000)
  --timeout MS                  connect-scan timeout (default 700)
  --no-names / --no-banners     skip name resolution / service identification
  --user NAME                   user for ssh:// URLs
  --app                         run the scan inside the open NetScanner app (it shows live)
  --json                        machine-readable output (progress goes to stderr)
  -v                            list every open port with banner / title / URL
  -q                            no progress output
"""

// MARK: - Arguments

var args = Array(CommandLine.arguments.dropFirst())
guard let command = args.first else { print(usage); exit(0) }
args.removeFirst()

var flags = Set<String>()
var opts: [String: String] = [:]
var positional: [String] = []
let valued: [String: String] = ["-i": "interface", "--interface": "interface", "-p": "ports", "--ports": "ports",
                                "--rate": "rate", "--timeout": "timeout", "--user": "user", "--port": "port"]
var ai = 0
while ai < args.count {
    let a = args[ai]
    if let key = valued[a] {
        guard ai + 1 < args.count else { FileHandle.standardError.write(Data("missing value for \(a)\n".utf8)); exit(2) }
        opts[key] = args[ai + 1]; ai += 2; continue
    }
    if a.hasPrefix("-") { flags.insert(a) } else { positional.append(a) }
    ai += 1
}
let jsonOut = flags.contains("--json")

func err(_ s: String) { FileHandle.standardError.write(Data((s + "\n").utf8)) }
func die(_ s: String) -> Never { err("netscan: " + s); exit(1) }

func printJSON<T: Encodable>(_ v: T) {
    guard let d = try? JSONCoding.encoder(pretty: true).encode(v) else { return }
    FileHandle.standardOutput.write(d)
    print()
}

func pad(_ s: String, _ n: Int) -> String {
    s.count > n - 1 ? String(s.prefix(n - 2)) + "… " : s + String(repeating: " ", count: n - s.count)
}

// MARK: - Output

func printInterfaces(_ list: [NetInterface]) {
    print(pad("IF", 12) + pad("NAME", 26) + pad("KIND", 12) + pad("ADDRESS", 20) + pad("GATEWAY", 16) + "L2   MAC")
    for n in list {
        print(pad((n.isPrimary ? "*" : " ") + n.name, 12) + pad(n.displayName, 26) + pad(n.kind.rawValue, 12)
              + pad("\(n.address)/\(n.prefix)", 20) + pad(n.gateway?.description ?? "-", 16)
              + (n.layer2 ? "yes  " : "no   ") + (n.mac?.description ?? "-"))
    }
}

func printResult(_ r: ScanResult, verbose: Bool) {
    print(pad("IP", 18) + pad("NAME", 28) + pad("MAC", 19) + pad("VENDOR", 26) + "PORTS")
    for h in r.hosts {
        let tag = h.isSelf ? " me" : (h.isGateway ? " gw" : "")
        let ports = h.ports.map { String($0.port) }.joined(separator: " ")
        print(pad(h.ip.description + tag, 18) + pad(h.name ?? "", 28) + pad(h.mac?.description ?? "", 19)
              + pad(h.vendor ?? "", 26) + ports)
        if verbose {
            for p in h.ports {
                let info = [p.title, p.banner, p.server].compactMap { $0 }.first ?? ""
                print("    " + pad("\(p.port)/tcp", 10) + pad(p.service ?? "", 16) + pad(info, 50) + (p.url ?? ""))
            }
        }
    }
    let secs = String(format: "%.1f", r.duration)
    print("\n\(r.hosts.count) hosts, \(r.openPortCount) open ports on \(r.network) via \(r.interface.name) "
          + "in \(secs)s — \(r.mode)\(r.cancelled ? " (cancelled)" : "")")
    for n in r.notes { print("note: \(n)") }
}

// MARK: - Scanning

func request(discover: Bool, defaultPorts: String) -> ScanRequest {
    var req = ScanRequest()
    req.interface = opts["interface"]
    req.targets = positional.isEmpty ? nil : positional.joined(separator: ",")
    req.ports = opts["ports"] ?? defaultPorts
    req.discover = discover
    if flags.contains("--no-names") { req.names = false }
    if flags.contains("--no-banners") { req.banners = false }
    if flags.contains("--connect") { req.connect = true }
    req.rate = opts["rate"].flatMap(Int.init)
    req.timeoutMs = opts["timeout"].flatMap(Int.init)
    req.sshUser = opts["user"]
    return req
}

final class Seen: @unchecked Sendable {
    var ports: [IPv4Address: Set<UInt16>] = [:]
    let lock = NSLock()
}

func runScan(_ req: ScanRequest) {
    func show(_ r: ScanResult) {
        var r = r
        if let spec = req.targets, let ips = try? TargetSpec.parse(spec) {
            let set = Set(ips)                       // just the targets, not the merged inventory
            r.hosts = r.hosts.filter { set.contains($0.ip) }
        }
        jsonOut ? printJSON(r) : printResult(r, verbose: flags.contains("-v") || req.discover == false)
    }
    if flags.contains("--app") {
        guard APIClient.appIsRunning() else { die("NetScanner app is not running (API port \(NetScanService.defaultPort))") }
        guard let body = try? JSONCoding.encoder().encode(req),
              let r = APIClient.call("POST", "/scan", body: body) else { die("app did not answer") }
        guard r.status == 200, let result = try? JSONCoding.decoder.decode(ScanResult.self, from: r.body) else {
            die(String(decoding: r.body, as: UTF8.self))
        }
        show(result)
        return
    }
    let service = NetScanService()
    let quiet = flags.contains("-q")
    let seen = Seen()
    let t0 = Date()
    do {
        let result = try service.scan(req) { e in
            guard !quiet else { return }
            switch e {
            case .phase(let p): err(String(format: "» %5.1fs  ", Date().timeIntervalSince(t0)) + p)
            case .note(let n): err("note: " + n)
            case .host(let h):
                seen.lock.lock()
                let new = Set(h.ports.map(\.port)).subtracting(seen.ports[h.ip] ?? [])
                seen.ports[h.ip, default: []].formUnion(new)
                seen.lock.unlock()
                for p in new.sorted() { err("  + \(h.ip):\(p)") }
            case .progress: break
            }
        }
        show(result)
    } catch {
        die("\(error)")
    }
}

// MARK: - Commands

switch command {
case "interfaces", "if", "ifaces":
    let list = NetInterface.all()
    jsonOut ? printJSON(list) : printInterfaces(list)

case "scan":
    runScan(request(discover: true, defaultPorts: "quick"))

case "discover", "sweep":
    runScan(request(discover: true, defaultPorts: "none"))

case "ports":
    guard !positional.isEmpty else { die("ports needs targets, e.g. netscan ports 192.168.1.10 -p all") }
    runScan(request(discover: false, defaultPorts: "1-1024"))

case "hosts", "last":
    guard let r = ScanStore.latest() else { die("no saved scan yet — run `netscan scan`") }
    if let ip = positional.first {
        guard let h = r.hosts.first(where: { $0.ip.description == ip }) else { die("\(ip) not in the last scan") }
        if jsonOut { printJSON(h) } else {
            var one = r
            one.hosts = [h]
            printResult(one, verbose: true)
        }
    } else {
        jsonOut ? printJSON(r) : printResult(r, verbose: flags.contains("-v"))
    }

case "open":
    guard positional.count >= 2, let port = UInt16(positional[1]), let ip = IPv4Address(positional[0]) else {
        die("usage: netscan open <ip> <port>")
    }
    let saved = ScanStore.latest()?.hosts.first { $0.ip == ip }?.ports.first { $0.port == port }
    guard let url = saved?.url ?? ServiceCatalog.url(ip: ip, port: OpenPort(port: port), sshUser: opts["user"]) else {
        die("don't know how to open port \(port)")
    }
    print(url)
    _ = NetScanService(loadLast: false).openURL(url)

case "fast-mode", "fastmode":
    if NetScanEngine.fastModeAvailable {
        print("fast mode: ON — ARP sweep + stateless SYN scan")
    } else {
        print("fast mode: OFF — /dev/bpf* is root-only, scans use connect()")
        print("enable once (installs a boot-time LaunchDaemon that opens /dev/bpf* to group access_bpf):")
        print("  sudo scripts/install-fast-mode.sh $USER      (or the button in the NetScanner app)")
    }

case "serve":
    let port = opts["port"].flatMap(UInt16.init) ?? NetScanService.defaultPort
    let server = APIServer(service: NetScanService(), port: port)
    do { try server.start() } catch { die("cannot listen on 127.0.0.1:\(port): \(error)") }
    err("netscan API on http://127.0.0.1:\(port)  (fast mode: \(NetScanEngine.fastModeAvailable ? "on" : "off"))")
    dispatchMain()

case "mcp":
    MCPServer().run()

case "help", "-h", "--help":
    print(usage)

default:
    err("unknown command '\(command)'\n")
    print(usage)
    exit(2)
}
