import Foundation
import NetScanKit

/// MCP (JSON-RPC over stdio, one message per line). Every tool maps onto the HTTP API routes: when the
/// NetScanner app is open the call goes to the app (the scan shows live in its window and shares its
/// inventory); otherwise the same routes run in-process.
final class MCPServer {
    private lazy var local = NetScanService()

    private func call(_ method: String, _ path: String, query: [String: String] = [:], body: [String: Any]? = nil) -> (Int, Data) {
        let data = body.flatMap { try? JSONSerialization.data(withJSONObject: $0) } ?? Data()
        if APIClient.appIsRunning() {
            var p = path
            if !query.isEmpty {
                p += "?" + query.map { "\($0.key)=\($0.value.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? $0.value)" }
                    .joined(separator: "&")
            }
            if let r = APIClient.call(method, p, body: data.isEmpty ? nil : data) { return (r.status, r.body) }
        }
        let r = local.handle(method: method, path: path, query: query, body: data)
        return (r.status, r.body)
    }

    // MARK: Tools

    private func tool(_ name: String, _ description: String, _ props: [String: Any] = [:], required: [String] = []) -> [String: Any] {
        ["name": name, "description": description,
         "inputSchema": ["type": "object", "properties": props, "required": required] as [String: Any]]
    }

    private lazy var tools: [[String: Any]] = {
        let str: [String: Any] = ["type": "string"]
        let bool: [String: Any] = ["type": "boolean"]
        let iface: [String: Any] = ["type": "string", "description": "BSD name (en0) or display name (Wi-Fi). Default: the interface routing to the targets, else the primary one. See list_interfaces."]
        let ports: [String: Any] = ["type": "string", "description": "quick (curated ~120 LAN ports) | none | 1-1024 | all | list like 22,80,8000-8100"]
        return [
            tool("list_interfaces", "List the Mac's IPv4 interfaces (Wi-Fi, Ethernet, USB LAN, Bluetooth PAN, iPhone USB, VPN): name, subnet, gateway, MAC, and whether raw layer-2 scanning works on it."),
            tool("scan_network",
                 "Discover the devices on a local network and scan their common ports. Returns each host with IP, MAC, vendor, best name (Bonjour/NetBIOS/DNS), category guess, open ports with banner/web title and a connect URL (ssh://, http://, vnc://, smb://…). A /24 takes a few seconds in fast mode, longer in connect mode.",
                 ["interface": iface, "targets": ["type": "string", "description": "Optional CIDR/range/list; default the interface subnet"],
                  "ports": ports, "names": bool, "banners": bool,
                  "connect": ["type": "boolean", "description": "Force the unprivileged connect scan"]]),
            tool("scan_ports",
                 "Port-scan specific hosts without host discovery (e.g. all 65535 ports of one box). Results are merged into the last inventory.",
                 ["targets": ["type": "string", "description": "IP, list, range or CIDR"], "ports": ports, "interface": iface],
                 required: ["targets"]),
            tool("get_hosts", "Hosts from the most recent scan (no new scan). With ip: just that host.", ["ip": str]),
            tool("open_connection",
                 "Open a service on the user's Mac: SSH session, web page in the browser, Screen Sharing (VNC), Finder (SMB/AFP), Remote Desktop… Give ip+port from a scan, or a url.",
                 ["ip": str, "port": ["type": "integer"], "url": str]),
            tool("lookup_vendor", "Vendor for a MAC address (IEEE OUI).", ["mac": str], required: ["mac"]),
            tool("status", "Scanner status: fast mode (BPF) on/off, whether a scan is running, last scan summary."),
            tool("cancel_scan", "Stop the running scan."),
        ]
    }()

    private func run(tool name: String, _ a: [String: Any]) -> (String, Bool) {
        let r: (Int, Data)
        switch name {
        case "list_interfaces":
            r = call("GET", "/interfaces")
        case "scan_network", "scan_ports":
            var body: [String: Any] = [:]
            for k in ["interface", "targets", "ports"] { if let v = a[k] as? String, !v.isEmpty { body[k] = v } }
            for k in ["names", "banners", "connect"] { if let v = a[k] as? Bool { body[k] = v } }
            if name == "scan_ports" {
                guard body["targets"] != nil else { return ("targets is required", true) }
                body["discover"] = false
            }
            r = call("POST", "/scan", body: body)
            if r.0 == 200, var result = try? JSONCoding.decoder.decode(ScanResult.self, from: r.1) {
                if let spec = body["targets"] as? String,
                   let ips = try? TargetSpec.parse(spec) {          // just the scanned hosts, not the merged inventory
                    let set = Set(ips)
                    result.hosts = result.hosts.filter { set.contains($0.ip) }
                }
                return (compact(result), false)
            }
        case "get_hosts":
            var q: [String: String] = [:]
            if let ip = a["ip"] as? String, !ip.isEmpty { q["ip"] = ip }
            r = call("GET", "/hosts", query: q)
        case "open_connection":
            r = call("POST", "/open", body: a)
        case "lookup_vendor":
            r = call("GET", "/vendor", query: ["mac": a["mac"] as? String ?? ""])
        case "status":
            r = call("GET", "/status")
        case "cancel_scan":
            r = call("POST", "/cancel")
        default:
            return ("unknown tool \(name)", true)
        }
        let text = String(decoding: r.1, as: UTF8.self)
        return (text, r.0 != 200)
    }

    /// Token-lean rendering of a scan result for the model.
    private func compact(_ r: ScanResult) -> String {
        let hosts: [[String: Any]] = r.hosts.map { h in
            var d: [String: Any] = ["ip": h.ip.description]
            if let v = h.name { d["name"] = v }
            if let v = h.mac { d["mac"] = v.description }
            if let v = h.vendor { d["vendor"] = v }
            if let v = h.category { d["category"] = v }
            if h.isSelf { d["self"] = true }
            if h.isGateway { d["gateway"] = true }
            if !h.services.isEmpty { d["bonjour"] = h.services }
            if !h.ports.isEmpty {
                d["ports"] = h.ports.map { p -> [String: Any] in
                    var x: [String: Any] = ["port": Int(p.port)]
                    if let v = p.service { x["service"] = v }
                    if let v = p.title { x["title"] = v }
                    if let v = p.banner { x["banner"] = v }
                    if let v = p.server { x["server"] = v }
                    if let v = p.url { x["url"] = v }
                    return x
                }
            }
            return d
        }
        var out: [String: Any] = [
            "network": r.network, "interface": "\(r.interface.name) (\(r.interface.displayName))",
            "mode": r.mode, "seconds": (r.duration * 10).rounded() / 10, "hostCount": r.hosts.count,
            "openPorts": r.openPortCount, "hosts": hosts,
        ]
        if !r.notes.isEmpty { out["notes"] = r.notes }
        if r.cancelled { out["cancelled"] = true }
        let d = (try? JSONSerialization.data(withJSONObject: out, options: [.sortedKeys, .withoutEscapingSlashes])) ?? Data()
        return String(decoding: d, as: UTF8.self)
    }

    // MARK: JSON-RPC loop

    private func reply(_ obj: [String: Any]) {
        guard let d = try? JSONSerialization.data(withJSONObject: obj, options: [.withoutEscapingSlashes]) else { return }
        FileHandle.standardOutput.write(d)
        FileHandle.standardOutput.write(Data("\n".utf8))
    }

    func run() {
        while let line = readLine(strippingNewline: true) {
            guard let data = line.data(using: .utf8),
                  let msg = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
                  let id = msg["id"] else { continue }          // notifications need no answer
            let params = msg["params"] as? [String: Any] ?? [:]
            switch msg["method"] as? String ?? "" {
            case "initialize":
                reply(["jsonrpc": "2.0", "id": id, "result": [
                    "protocolVersion": params["protocolVersion"] as? String ?? "2025-06-18",
                    "capabilities": ["tools": [String: Any]()],
                    "serverInfo": ["name": "netscan", "version": "1.0"],
                ] as [String: Any]])
            case "ping":
                reply(["jsonrpc": "2.0", "id": id, "result": [String: Any]()])
            case "tools/list":
                reply(["jsonrpc": "2.0", "id": id, "result": ["tools": tools]])
            case "tools/call":
                let (text, isError) = run(tool: params["name"] as? String ?? "", params["arguments"] as? [String: Any] ?? [:])
                reply(["jsonrpc": "2.0", "id": id, "result": [
                    "content": [["type": "text", "text": text]], "isError": isError,
                ] as [String: Any]])
            default:
                reply(["jsonrpc": "2.0", "id": id, "error": ["code": -32601, "message": "method not found"] as [String: Any]])
            }
        }
    }
}
