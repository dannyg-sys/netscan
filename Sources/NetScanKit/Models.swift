import Foundation

public struct OpenPort: Codable, Hashable, Identifiable, Sendable {
    public var id: UInt16 { port }
    public let port: UInt16
    public var service: String?      // well-known name for the port
    public var banner: String?       // first line the service sent (SSH-2.0-…, 220 …)
    public var title: String?        // HTML <title> for web ports
    public var server: String?       // HTTP Server header
    public var tls: Bool?
    public var url: String?          // how to connect: ssh://, http://, vnc://, smb://…

    public init(port: UInt16) {
        self.port = port
        self.service = ServiceCatalog.name(for: port)
    }
}

public struct NetHost: Codable, Hashable, Identifiable, Sendable {
    public var id: IPv4Address { ip }
    public var ip: IPv4Address
    public var mac: MACAddress?
    public var vendor: String?
    public var name: String?                  // best display name
    public var names: [String: String] = [:]  // source (bonjour/netbios/mdns/dns) → name
    public var services: [String] = []        // Bonjour service types (_ssh._tcp, _airplay._tcp…)
    public var category: String?              // router, printer, media, apple-device, computer, server, camera…
    public var rttMs: Double?
    public var isSelf = false
    public var isGateway = false
    public var seenBy: [String] = []          // arp, icmp, tcp, arp-cache, self, target
    public var ports: [OpenPort] = []
    public var lastSeen = Date()

    public init(ip: IPv4Address) { self.ip = ip }

    mutating func seen(_ method: String) {
        if !seenBy.contains(method) { seenBy.append(method) }
    }

    mutating func addPort(_ port: UInt16) {
        guard !ports.contains(where: { $0.port == port }) else { return }
        ports.append(OpenPort(port: port))
        ports.sort { $0.port < $1.port }
    }

    mutating func updatePort(_ port: UInt16, _ body: (inout OpenPort) -> Void) {
        if let i = ports.firstIndex(where: { $0.port == port }) { body(&ports[i]) }
    }

    /// Pick the friendliest name we have.
    mutating func chooseName() {
        for key in ["self", "bonjour", "netbios", "mdns", "dns"] {
            if let n = names[key], !n.isEmpty { name = n; return }
        }
    }

    mutating func classify() {
        let s = Set(services)
        let p = Set(ports.map(\.port))
        let v = (vendor ?? "").lowercased()
        func has(_ types: [String]) -> Bool { types.contains { s.contains($0) } }
        if isSelf { category = "this-mac"; return }
        if isGateway { category = "router"; return }
        if has(["_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp"]) || !p.isDisjoint(with: [9100, 515]) {
            category = "printer"
        } else if has(["_googlecast._tcp", "_airplay._tcp", "_raop._tcp", "_spotify-connect._tcp", "_sonos._tcp"]) {
            category = "media"
        } else if has(["_companion-link._tcp", "_apple-mobdev2._tcp", "_rdlink._tcp"]) || p.contains(62078) {
            category = "apple-device"
        } else if !p.isDisjoint(with: [554, 8554]) || v.contains("hikvision") || v.contains("dahua") {
            category = "camera"
        } else if !p.isDisjoint(with: [3389, 445, 139, 5985]) || has(["_smb._tcp", "_afpovertcp._tcp"]) {
            category = "computer"
        } else if p.contains(22) || has(["_ssh._tcp", "_sftp-ssh._tcp"]) {
            category = "server"
        } else if ["espressif", "tuya", "shelly", "sonoff", "xiaomi", "broadlink"].contains(where: { v.contains($0) }) {
            category = "iot"
        } else if !p.isDisjoint(with: [502, 102, 44818, 20000]) {
            category = "industrial"
        } else {
            category = nil
        }
    }
}

public enum ScanEvent: Sendable {
    case phase(String)
    case host(NetHost)
    case progress(done: Int, total: Int)
    case note(String)
}

public struct ScanOptions: Codable, Sendable {
    public var ports: [UInt16] = ServiceCatalog.quickPorts
    public var discover = true            // false: treat every target as up
    public var resolveNames = true
    public var banners = true
    public var forceConnect = false       // ignore fast (BPF) mode
    public var rate = 8000                // SYN packets / s in fast mode
    public var retries = 1
    public var connectConcurrency = 768
    public var connectTimeoutMs = 700
    public var sshUser: String?

    public init() {}
}

public struct ScanResult: Codable, Sendable {
    public var interface: NetInterface
    public var network: String
    public var mode: String               // "fast (ARP + SYN)" or "connect"
    public var startedAt: Date
    public var finishedAt: Date
    public var portsScanned: Int
    public var cancelled: Bool
    public var notes: [String]
    public var hosts: [NetHost]

    public var duration: Double { finishedAt.timeIntervalSince(startedAt) }
    public var openPortCount: Int { hosts.reduce(0) { $0 + $1.ports.count } }
}
