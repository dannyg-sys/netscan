import Foundation
import SystemConfiguration
import CNetScan

/// Thread-safe host map; every change is emitted as a `.host` event.
final class HostTable {
    private var hosts: [UInt32: NetHost] = [:]
    private let lock = NSLock()
    private let emit: (ScanEvent) -> Void

    init(emit: @escaping (ScanEvent) -> Void) { self.emit = emit }

    func update(_ ip: IPv4Address, emit doEmit: Bool = true, _ body: (inout NetHost) -> Void) {
        lock.lock()
        var h = hosts[ip.value] ?? NetHost(ip: ip)
        body(&h)
        h.lastSeen = Date()
        if let r = h.rttMs { h.rttMs = (r * 10).rounded() / 10 }
        hosts[ip.value] = h
        lock.unlock()
        if doEmit { emit(.host(h)) }
    }

    func get(_ ip: IPv4Address) -> NetHost? {
        lock.lock(); defer { lock.unlock() }
        return hosts[ip.value]
    }

    var all: [NetHost] {
        lock.lock(); defer { lock.unlock() }
        return hosts.values.sorted { $0.ip < $1.ip }
    }
}

private final class Box<T>: @unchecked Sendable { var value: T; init(_ v: T) { value = v } }

public final class NetScanEngine: @unchecked Sendable {
    public init() {}

    /// True when /dev/bpf* is usable: ARP sweep + stateless SYN scan.
    public static var fastModeAvailable: Bool { ns_bpf_accessible() == 1 }

    public static func computerName() -> String {
        (SCDynamicStoreCopyComputerName(nil, nil) as String?) ?? ProcessInfo.processInfo.hostName
    }

    /// Discover hosts and scan ports. Blocking: run it off the main thread. Results stream via `event`.
    public func run(interface iface: NetInterface, targets explicit: [IPv4Address]?, options o: ScanOptions,
                    cancel: CancelToken, event: @escaping (ScanEvent) -> Void) -> ScanResult {
        let started = Date()
        var notes: [String] = []
        func note(_ s: String) { notes.append(s); event(.note(s)) }
        let table = HostTable(emit: event)
        let net = iface.network
        let oui = OUIDatabase.shared
        let gw = iface.gateway

        var targets: [IPv4Address]
        if let explicit, !explicit.isEmpty {
            targets = explicit
        } else if net.size > 4096 {
            let local = IPv4Network(address: iface.address, prefix: 24)
            targets = local.hosts
            note("\(net) is large: scanning \(local) only — pass targets to cover more")
        } else {
            targets = net.hosts
        }
        let targetSet = Set(targets.map(\.value))
        let inNet = targets.filter { net.contains($0) }
        let offNet = targets.filter { !net.contains($0) }

        let fastPossible = !o.forceConnect && iface.layer2 && iface.mac != nil
        var fast = fastPossible && Self.fastModeAvailable
        if fastPossible && !fast { note("fast mode not enabled (no /dev/bpf access): using connect scan") }

        if targetSet.contains(iface.address.value) {
            table.update(iface.address) { h in
                h.isSelf = true
                h.mac = iface.mac
                h.vendor = iface.mac.flatMap { oui.vendor(for: $0) }
                h.names["self"] = Self.computerName()
                h.seen("self")
            }
        }
        func markGateway(_ ip: IPv4Address, _ h: inout NetHost) { if ip == gw { h.isGateway = true } }

        // 1. Discovery ---------------------------------------------------------------------------
        if o.discover {
            event(.phase("Discovering hosts on \(iface.displayName) (\(net))…"))
            var probeTargets = offNet
            if fast && !inNet.isEmpty {
                do {
                    // Wi-Fi sends broadcasts at the basic rate: be gentler there.
                    try ArpSweeper.sweep(interface: iface, targets: inNet, rate: iface.kind == .wifi ? 1000 : 3000,
                                         cancel: cancel) { ip, mac, rtt in
                        table.update(ip) { h in
                            h.mac = mac; h.vendor = oui.vendor(for: mac); h.rttMs = rtt
                            h.seen("arp"); markGateway(ip, &h)
                        }
                    }
                } catch {
                    note("ARP sweep failed (\(error)); using probe discovery")
                    fast = false
                    probeTargets = targets
                }
            } else {
                probeTargets = targets
            }
            probeTargets.removeAll { $0 == iface.address }
            if !probeTargets.isEmpty && !cancel.isCancelled {
                ProbeDiscovery.sweep(interface: iface, targets: probeTargets, cancel: cancel) { ip, how, rtt in
                    table.update(ip) { h in
                        h.seen(how)
                        if h.rttMs == nil, let rtt { h.rttMs = rtt }
                        markGateway(ip, &h)
                    }
                }
                if iface.layer2 {   // every neighbour our probes made the kernel ARP for
                    let probeSet = Set(probeTargets.map(\.value))
                    for e in ArpCache.entries(ifindex: iface.index) where probeSet.contains(e.ip.value) {
                        table.update(e.ip) { h in
                            if h.mac == nil { h.mac = e.mac; h.vendor = oui.vendor(for: e.mac) }
                            h.seen("arp-cache"); markGateway(e.ip, &h)
                        }
                    }
                }
            }
        } else {
            var macs: [UInt32: MACAddress] = [:]
            if iface.layer2 {
                for e in ArpCache.entries(ifindex: iface.index) { macs[e.ip.value] = e.mac }
                let missing = inNet.filter { macs[$0.value] == nil && $0 != iface.address }
                if fast && !missing.isEmpty {
                    for (k, v) in ArpSweeper.resolve(interface: iface, ips: missing, cancel: cancel) { macs[k] = v }
                }
            }
            for ip in targets {
                table.update(ip, emit: false) { h in
                    h.seen("target"); markGateway(ip, &h)
                    if let m = macs[ip.value] { h.mac = m; h.vendor = oui.vendor(for: m) }
                }
            }
        }

        let hosts = table.all
        event(.phase("\(hosts.count) hosts up"))

        // 2. Names (in parallel with the port scan) -----------------------------------------------
        let nameBox = Box<NameInfo?>(nil)
        let namesDone = DispatchSemaphore(value: 0)
        if o.resolveNames && !cancel.isCancelled {
            let ips = hosts.map(\.ip)
            DispatchQueue.global(qos: .userInitiated).async {
                nameBox.value = NameResolver.resolve(interface: iface, ips: ips)
                namesDone.signal()
            }
        } else {
            namesDone.signal()
        }

        // 3. Ports -----------------------------------------------------------------------------------
        if !o.ports.isEmpty && !cancel.isCancelled && !hosts.isEmpty {
            event(.phase("Scanning \(o.ports.count) ports on \(hosts.count) hosts…"))
            let addOpen: (IPv4Address, UInt16) -> Void = { ip, port in table.update(ip) { h in h.addPort(port) } }
            var connectIPs: [IPv4Address] = []
            let selfIPs = hosts.filter(\.isSelf).map(\.ip)
            if fast {
                var l2: [(IPv4Address, MACAddress)] = []
                let gwMAC = gw.flatMap { table.get($0)?.mac }
                    ?? gw.flatMap { g in ArpCache.entries(ifindex: iface.index).first { $0.ip == g }?.mac }
                for h in hosts where !h.isSelf {
                    if net.contains(h.ip) {
                        if let m = h.mac { l2.append((h.ip, m)) } else { connectIPs.append(h.ip) }
                    } else if let gm = gwMAC {
                        l2.append((h.ip, gm))
                    } else {
                        connectIPs.append(h.ip)
                    }
                }
                do {
                    try SynScanner.scan(interface: iface, targets: l2, ports: o.ports, rate: o.rate, retries: o.retries,
                                        cancel: cancel, progress: { d, t in event(.progress(done: d, total: t)) },
                                        open: addOpen)
                } catch {
                    note("SYN scan failed (\(error)); using connect scan")
                    connectIPs += l2.map(\.0)
                    fast = false
                }
            } else {
                connectIPs = hosts.filter { !$0.isSelf }.map(\.ip)
            }
            let total = (connectIPs.count + selfIPs.count) * o.ports.count
            let counter = Box(0)
            let handler: (IPv4Address, UInt16, Int32, Double) -> Void = { ip, port, state, _ in
                if state == 1 { addOpen(ip, port) }
                counter.value += 1
                if counter.value % 2048 == 0 { event(.progress(done: counter.value, total: total)) }
            }
            if !connectIPs.isEmpty && !cancel.isCancelled {
                // Cap SYNs in flight per host; give slow links (high RTT) more time.
                let concurrency = min(o.connectConcurrency, max(64, connectIPs.count * 256))
                let maxRTT = connectIPs.compactMap { table.get($0)?.rttMs }.max() ?? 0
                var timeout = max(o.connectTimeoutMs, min(3000, Int(maxRTT * 4)))
                if !o.discover { timeout = max(timeout, 1000) }
                let stats = Box([UInt32: (closed: Int, silent: [UInt16])]())
                ConnectScanner.scan(ips: connectIPs, ports: o.ports, ifindex: iface.index, concurrency: concurrency,
                                    timeoutMs: timeout, cancel: cancel) { ip, port, state, rtt in
                    if state == 0 { stats.value[ip.value, default: (0, [])].closed += 1 }
                    if state == -1 { stats.value[ip.value, default: (0, [])].silent.append(port) }
                    handler(ip, port, state, rtt)
                }
                // A host that answers with RSTs isn't firewall-dropping: its silent ports were lost packets or
                // rate-limited RSTs (macOS/BSD cap them at ~250/s). One combined, gentler retry pass.
                let retry = stats.value.filter { $0.value.closed > 0 && !$0.value.silent.isEmpty }
                if !retry.isEmpty && !cancel.isCancelled {
                    let ips = retry.keys.sorted().map(IPv4Address.init)
                    let ports = Array(Set(retry.values.flatMap(\.silent))).sorted()
                    event(.phase("Re-checking \(retry.values.reduce(0) { $0 + $1.silent.count }) silent ports on \(ips.count) hosts…"))
                    ConnectScanner.scan(ips: ips, ports: ports, ifindex: iface.index,
                                        concurrency: min(o.connectConcurrency, max(64, ips.count * 128)),
                                        timeoutMs: timeout + 500, cancel: cancel) { ip, port, state, _ in
                        if state == 1 { addOpen(ip, port) }
                    }
                }
            }
            if !selfIPs.isEmpty && !cancel.isCancelled {   // own address: unbound (it routes via lo0)
                ConnectScanner.scan(ips: selfIPs, ports: o.ports, ifindex: 0, concurrency: o.connectConcurrency,
                                    timeoutMs: o.connectTimeoutMs, cancel: cancel, handler: handler)
            }
            if total > 0 { event(.progress(done: total, total: total)) }
        }

        // 4. Service banners / web titles ------------------------------------------------------------
        if o.banners && !cancel.isCancelled {
            let all = table.all
            let items = all.flatMap { h in h.ports.map { (h.ip, $0.port) } }
            if !items.isEmpty {
                event(.phase("Identifying \(items.count) services…"))
                BannerGrabber.grabAll(items, ifindex: iface.index, selfIP: iface.address, cancel: cancel) { ip, port, info in
                    table.update(ip) { h in
                        h.updatePort(port) { p in
                            p.banner = info.banner ?? p.banner
                            p.title = info.title ?? p.title
                            p.server = info.server ?? p.server
                            p.tls = info.tls ?? p.tls
                        }
                    }
                }
            }
        }

        // 5. Merge names -----------------------------------------------------------------------------
        if o.resolveNames {
            event(.phase("Resolving names…"))
            _ = namesDone.wait(timeout: .now() + 6)
            if let info = nameBox.value {
                for (ip, names) in info.names where table.get(IPv4Address(ip)) != nil {
                    table.update(IPv4Address(ip), emit: false) { h in
                        for (k, v) in names where h.names[k] == nil { h.names[k] = v }
                    }
                }
                for (ip, s) in info.services where table.get(IPv4Address(ip)) != nil {
                    table.update(IPv4Address(ip), emit: false) { h in h.services = Array(Set(h.services).union(s)).sorted() }
                }
            }
        }

        // 6. Finalise: display name, category, connect URLs -------------------------------------------
        let aliases = SSHConfig.aliasesByAddress()
        for h in table.all {
            table.update(h.ip) { h in
                h.chooseName()
                h.classify()
                let alias = aliases[h.ip.description]?.alias
                for i in h.ports.indices {
                    h.ports[i].url = ServiceCatalog.url(ip: h.ip, port: h.ports[i], sshAlias: alias, sshUser: o.sshUser)
                }
            }
        }
        event(.phase(cancel.isCancelled ? "Cancelled" : "Done"))

        return ScanResult(interface: iface, network: net.description,
                          mode: fast ? "fast (ARP + SYN)" : "connect",
                          startedAt: started, finishedAt: Date(), portsScanned: o.ports.count,
                          cancelled: cancel.isCancelled, notes: notes, hosts: table.all)
    }
}

// MARK: - Persistence

public enum JSONCoding {
    public static func encoder(pretty: Bool = false) -> JSONEncoder {
        let e = JSONEncoder()
        e.dateEncodingStrategy = .iso8601
        e.outputFormatting = pretty ? [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes] : [.sortedKeys, .withoutEscapingSlashes]
        return e
    }

    public static let decoder: JSONDecoder = {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .iso8601
        return d
    }()
}

public enum ScanStore {
    static var dir: URL { OUIDatabase.supportDirectory.appendingPathComponent("scans", isDirectory: true) }

    public static func save(_ r: ScanResult) {
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        guard let data = try? JSONCoding.encoder(pretty: true).encode(r) else { return }
        let key = r.network.replacingOccurrences(of: "/", with: "_")
        try? data.write(to: dir.appendingPathComponent("net-\(key).json"), options: .atomic)
        try? data.write(to: dir.appendingPathComponent("latest.json"), options: .atomic)
    }

    public static func latest() -> ScanResult? { load(dir.appendingPathComponent("latest.json")) }

    public static func load(network: String) -> ScanResult? {
        load(dir.appendingPathComponent("net-\(network.replacingOccurrences(of: "/", with: "_")).json"))
    }

    private static func load(_ url: URL) -> ScanResult? {
        guard let d = try? Data(contentsOf: url) else { return nil }
        return try? JSONCoding.decoder.decode(ScanResult.self, from: d)
    }
}
