import Foundation

/// What a client (CLI, MCP, HTTP API, the app) asks for. Every field is optional.
public struct ScanRequest: Codable, Sendable {
    public var interface: String?   // en0 / "Wi-Fi"; default: interface routing to the targets, else primary
    public var targets: String?     // CIDR / range / list; default: the interface subnet
    public var ports: String?       // quick | none | all | 1-1024 | 22,80,8000-8100  (default quick; 1-1024 when discover=false)
    public var discover: Bool?      // false: skip host discovery, scan the targets as given
    public var names: Bool?
    public var banners: Bool?
    public var connect: Bool?       // force the unprivileged connect scan
    public var rate: Int?           // SYN packets/s (fast mode)
    public var timeoutMs: Int?      // connect-scan timeout
    public var sshUser: String?

    public init() {}
}

/// Scan state shared by the HTTP API, the MCP server and the app (one scan at a time).
public final class NetScanService: @unchecked Sendable {
    public static let defaultPort: UInt16 = 8766

    public private(set) var last: ScanResult?
    public private(set) var phase = ""
    /// Every event of every scan (whoever started it) — the app hooks this to live-update its UI.
    public var onEvent: ((ScanEvent) -> Void)?
    public var onStart: ((ScanRequest, NetInterface) -> Void)?
    public var onFinish: ((ScanResult) -> Void)?
    /// How to open a connect URL on this Mac (the app overrides it for its SSH preference).
    public var openURL: (String) -> Bool = { url in
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/open")
        p.arguments = [url]
        do { try p.run(); p.waitUntilExit(); return p.terminationStatus == 0 } catch { return false }
    }

    private let lock = NSLock()
    private var running: CancelToken?
    private let engine = NetScanEngine()

    public init(loadLast: Bool = true) {
        if loadLast { last = ScanStore.latest() }
    }

    public var isRunning: Bool { lock.lock(); defer { lock.unlock() }; return running != nil }

    public func cancel() {
        lock.lock(); running?.cancel(); lock.unlock()
    }

    public func resolveInterface(_ req: ScanRequest, targets: [IPv4Address]?) throws -> NetInterface {
        if let name = req.interface, !name.isEmpty {
            guard let i = NetInterface.find(name) else { throw NetScanError.noInterface(name) }
            return i
        }
        if let first = targets?.first, let i = NetInterface.route(to: first) { return i }
        guard let i = NetInterface.primary() else { throw NetScanError.noInterface("(none up)") }
        return i
    }

    /// Runs a scan synchronously (blocks the caller) and merges/saves the result.
    public func scan(_ req: ScanRequest, event: ((ScanEvent) -> Void)? = nil) throws -> ScanResult {
        let targets: [IPv4Address]? = try req.targets.flatMap { $0.isEmpty ? nil : try TargetSpec.parse($0) }
        let iface = try resolveInterface(req, targets: targets)
        let discover = req.discover ?? true
        var o = ScanOptions()
        o.discover = discover
        o.ports = try PortSpec.parse(req.ports ?? (discover ? "quick" : "1-1024"))
        o.resolveNames = req.names ?? discover
        o.banners = req.banners ?? true
        o.forceConnect = req.connect ?? false
        if let r = req.rate, r > 0 { o.rate = r }
        if let t = req.timeoutMs, t > 0 { o.connectTimeoutMs = t }
        o.sshUser = req.sshUser
        if !discover && (targets?.isEmpty ?? true) { throw NetScanError.badTargets("discover=false needs targets") }

        let token = CancelToken()
        lock.lock()
        if running != nil { lock.unlock(); throw NetScanError.busy }
        running = token
        lock.unlock()
        defer { lock.lock(); running = nil; lock.unlock() }

        onStart?(req, iface)
        var result = engine.run(interface: iface, targets: targets, options: o, cancel: token) { [weak self] e in
            if case .phase(let p) = e { self?.phase = p }
            event?(e)
            self?.onEvent?(e)
        }
        result = merge(result, targets: targets, discover: discover, ports: o.ports)
        last = result
        ScanStore.save(result)
        onFinish?(result)
        return result
    }

    /// A whole-subnet scan replaces the network's inventory; a range or single-host scan updates it.
    private func merge(_ r: ScanResult, targets: [IPv4Address]?, discover: Bool, ports: [UInt16]) -> ScanResult {
        guard let targets, !targets.isEmpty,
              var base = (last?.network == r.network ? last : nil) ?? ScanStore.load(network: r.network) else { return r }
        let scanned = Set(ports)
        var byIP = Dictionary(uniqueKeysWithValues: base.hosts.map { ($0.ip.value, $0) })
        if discover {   // targets that no longer answer are gone
            let found = Set(r.hosts.map(\.ip.value))
            for t in targets where !found.contains(t.value) && byIP[t.value]?.isSelf != true { byIP[t.value] = nil }
        }
        for h in r.hosts {
            guard let old = byIP[h.ip.value] else {
                if discover || !h.ports.isEmpty { byIP[h.ip.value] = h }   // unknown target: keep it if it answered
                continue
            }
            var n = discover ? h : old
            n.ports = (old.ports.filter { !scanned.contains($0.port) } + h.ports).sorted { $0.port < $1.port }
            n.names = old.names.merging(h.names) { _, new in new }
            if n.services.isEmpty { n.services = old.services }
            if n.mac == nil { n.mac = h.mac ?? old.mac; n.vendor = h.vendor ?? old.vendor }
            if n.rttMs == nil { n.rttMs = old.rttMs }
            n.isSelf = old.isSelf || h.isSelf
            n.isGateway = old.isGateway || h.isGateway
            n.lastSeen = h.lastSeen
            n.chooseName()
            n.classify()
            byIP[h.ip.value] = n
        }
        base.hosts = byIP.values.sorted { $0.ip < $1.ip }
        base.startedAt = r.startedAt
        base.finishedAt = r.finishedAt
        base.notes = r.notes
        base.mode = r.mode
        return base
    }

    // MARK: - HTTP routing (shared by the API server and the in-process MCP fallback)

    public struct Response {
        public let status: Int
        public let body: Data
        public let contentType: String
    }

    struct Status: Codable {
        let fastMode: Bool
        let running: Bool
        let phase: String
        let lastNetwork: String?
        let lastFinishedAt: Date?
        let lastHostCount: Int?
        let lastMode: String?
    }

    public func handle(method: String, path: String, query: [String: String], body: Data) -> Response {
        switch (method, path) {
        case ("GET", "/"), ("GET", "/help"):
            return Response(status: 200, body: Data(Self.help.utf8), contentType: "text/plain; charset=utf-8")
        case ("GET", "/status"):
            return json(Status(fastMode: NetScanEngine.fastModeAvailable, running: isRunning, phase: phase,
                               lastNetwork: last?.network, lastFinishedAt: last?.finishedAt,
                               lastHostCount: last?.hosts.count, lastMode: last?.mode))
        case ("GET", "/interfaces"):
            return json(NetInterface.all())
        case ("POST", "/scan"):
            do {
                let req = body.isEmpty ? ScanRequest() : try JSONCoding.decoder.decode(ScanRequest.self, from: body)
                return json(try scan(req))
            } catch let e as NetScanError {
                if case .busy = e { return error(409, e.description) }
                return error(400, e.description)
            } catch let e {
                return self.error(400, "bad request: \(e)")
            }
        case ("POST", "/cancel"):
            cancel()
            return json(["ok": true])
        case ("GET", "/result"):
            guard let last else { return error(404, "no scan yet") }
            return json(last)
        case ("GET", "/hosts"):
            let hosts = last?.hosts ?? []
            if let q = query["ip"], !q.isEmpty {
                guard let h = hosts.first(where: { $0.ip.description == q }) else { return error(404, "\(q) not in the last scan") }
                return json(h)
            }
            return json(hosts)
        case ("GET", "/vendor"):
            guard let m = query["mac"].flatMap(MACAddress.init) else { return error(400, "mac=aa:bb:cc:dd:ee:ff") }
            return json(["mac": m.description, "vendor": OUIDatabase.shared.vendor(for: m) ?? ""])
        case ("POST", "/open"):
            let obj = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any] ?? [:]
            var url = obj["url"] as? String
            if url == nil, let ip = obj["ip"] as? String {
                let port = (obj["port"] as? Int) ?? Int(obj["port"] as? String ?? "") ?? 0
                url = last?.hosts.first { $0.ip.description == ip }?.ports.first { Int($0.port) == port }?.url
                if url == nil, let a = IPv4Address(ip), port > 0 {
                    url = ServiceCatalog.url(ip: a, port: OpenPort(port: UInt16(port)))
                }
            }
            guard let u = url else { return error(404, "no connect URL for that host/port") }
            return openURL(u) ? json(["opened": u]) : error(500, "could not open \(u)")
        default:
            return error(404, "unknown endpoint \(method) \(path) — GET / for help")
        }
    }

    private func json<T: Encodable>(_ v: T) -> Response {
        let d = (try? JSONCoding.encoder().encode(v)) ?? Data("{}".utf8)
        return Response(status: 200, body: d, contentType: "application/json")
    }

    private func error(_ status: Int, _ message: String) -> Response {
        let d = (try? JSONSerialization.data(withJSONObject: ["error": message])) ?? Data()
        return Response(status: status, body: d, contentType: "application/json")
    }

    public static let help = """
    netscan API (loopback only)
      GET  /status                 fast mode, running scan, last result summary
      GET  /interfaces             IPv4 interfaces (primary first)
      POST /scan     {json}        run a scan and return the result (blocks until done)
             interface  "en0" | "Wi-Fi"            default: primary / routes to targets
             targets    "192.168.1.0/24", "10.0.0.5,10.0.0.9", "192.168.1.10-50"
             ports      "quick" | "none" | "1-1024" | "all" | "22,80,8000-8100"
             discover   false = scan targets as given (merges into the last inventory)
             names, banners, connect (force connect scan), rate (SYN pps), timeoutMs, sshUser
      POST /cancel                 stop the running scan
      GET  /result                 last full result
      GET  /hosts[?ip=1.2.3.4]     hosts of the last scan (each port has a connect url)
      GET  /vendor?mac=…           MAC vendor lookup
      POST /open  {"ip","port"} | {"url"}   open SSH / browser / VNC / SMB … on this Mac
    """
}
