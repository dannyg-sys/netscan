import Foundation
import CNetScan

public enum NetScanError: Error, CustomStringConvertible {
    case noPermission
    case bpf(Int32)
    case notEthernet(String)
    case noInterface(String)
    case badTargets(String)
    case badPorts(String)
    case busy
    case system(String)

    public var description: String {
        switch self {
        case .noPermission: return "no access to /dev/bpf* (fast mode not enabled)"
        case .bpf(let e): return "BPF error: \(String(cString: strerror(e)))"
        case .notEthernet(let n): return "\(n) has no Ethernet framing (VPN/tunnel): raw scanning not possible"
        case .noInterface(let n): return "no usable IPv4 interface '\(n)'"
        case .badTargets(let s): return "cannot parse targets: \(s)"
        case .badPorts(let s): return "cannot parse ports: \(s)"
        case .busy: return "a scan is already running"
        case .system(let s): return s
        }
    }
}

/// Cooperative cancellation flag shared with the C scanner.
public final class CancelToken: @unchecked Sendable {
    let flag: UnsafeMutablePointer<Int32>
    public init() { flag = .allocate(capacity: 1); flag.initialize(to: 0) }
    deinit { flag.deallocate() }
    public func cancel() { flag.pointee = 1 }
    public var isCancelled: Bool { flag.pointee != 0 }
}

/// Sends at a steady packets-per-second rate without busy-waiting.
struct Pacer {
    let intervalNs: UInt64
    var next: UInt64

    init(rate: Int) {
        intervalNs = rate > 0 ? UInt64(1_000_000_000 / rate) : 0
        next = DispatchTime.now().uptimeNanoseconds
    }

    mutating func wait() {
        guard intervalNs > 0 else { return }
        next += intervalNs
        let now = DispatchTime.now().uptimeNanoseconds
        if next > now + 2_000_000 {
            usleep(UInt32((next - now) / 1000))
        } else if now > next + 50_000_000 {
            next = now                     // fell behind (stall): don't burst to catch up
        }
    }
}

// MARK: - Target / port specs

public enum TargetSpec {
    /// "192.168.1.0/24", "192.168.1.10-50", "10.0.0.1-10.0.0.9", "10.0.0.5" — comma/space separated.
    public static func parse(_ spec: String, limit: Int = 65536) throws -> [IPv4Address] {
        var out: [IPv4Address] = []
        var seen = Set<UInt32>()
        func add(_ ip: IPv4Address) throws {
            if seen.insert(ip.value).inserted { out.append(ip) }
            if out.count > limit { throw NetScanError.badTargets("more than \(limit) addresses") }
        }
        let tokens = spec.split(whereSeparator: { $0 == "," || $0 == " " || $0 == "\n" || $0 == "\t" })
        for raw in tokens {
            let t = String(raw)
            if let slash = t.firstIndex(of: "/") {
                guard let ip = IPv4Address(String(t[..<slash])),
                      let p = Int(t[t.index(after: slash)...]), (0...32).contains(p) else {
                    throw NetScanError.badTargets(t)
                }
                let net = IPv4Network(address: ip, prefix: p)
                guard net.size <= limit else { throw NetScanError.badTargets("\(t) is too large") }
                for h in net.hosts { try add(h) }
            } else if let dash = t.firstIndex(of: "-") {
                guard let a = IPv4Address(String(t[..<dash])) else { throw NetScanError.badTargets(t) }
                let rest = String(t[t.index(after: dash)...])
                let b: IPv4Address
                if let full = IPv4Address(rest) { b = full }
                else if let last = UInt32(rest), last <= 255 { b = IPv4Address((a.value & 0xFFFF_FF00) | last) }
                else { throw NetScanError.badTargets(t) }
                guard b.value >= a.value, b.value - a.value < UInt32(limit) else { throw NetScanError.badTargets(t) }
                for v in a.value...b.value { try add(IPv4Address(v)) }
            } else if let ip = IPv4Address(t) {
                try add(ip)
            } else {
                // Hostname: resolve once.
                guard let ip = resolveHost(t) else { throw NetScanError.badTargets(t) }
                try add(ip)
            }
        }
        return out
    }

    static func resolveHost(_ name: String) -> IPv4Address? {
        var hints = addrinfo(ai_flags: 0, ai_family: AF_INET, ai_socktype: SOCK_STREAM,
                             ai_protocol: 0, ai_addrlen: 0, ai_canonname: nil, ai_addr: nil, ai_next: nil)
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(name, nil, &hints, &res) == 0, let first = res else { return nil }
        defer { freeaddrinfo(res) }
        guard let sa = first.pointee.ai_addr else { return nil }
        return sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
            IPv4Address(UInt32(bigEndian: $0.pointee.sin_addr.s_addr))
        }
    }
}

public enum PortSpec {
    /// "quick" (curated LAN list), "all", "none", "1-1024", "22,80,443,8000-8100".
    public static func parse(_ spec: String) throws -> [UInt16] {
        let s = spec.trimmingCharacters(in: .whitespaces).lowercased()
        switch s {
        case "", "quick", "common", "default": return ServiceCatalog.quickPorts
        case "none", "0", "no": return []
        case "all", "full", "1-65535": return Array(1...65535)
        case "top", "well-known", "1-1024": return Array(1...1024)
        default: break
        }
        var set = Set<UInt16>()
        for raw in s.split(whereSeparator: { $0 == "," || $0 == " " }) {
            let t = String(raw)
            if t == "quick" { set.formUnion(ServiceCatalog.quickPorts); continue }
            if let dash = t.firstIndex(of: "-") {
                guard let a = UInt16(t[..<dash]), let b = UInt16(t[t.index(after: dash)...]), a >= 1, b >= a else {
                    throw NetScanError.badPorts(t)
                }
                for p in a...b { set.insert(p) }
            } else {
                guard let p = UInt16(t), p >= 1 else { throw NetScanError.badPorts(t) }
                set.insert(p)
            }
        }
        return set.sorted()
    }
}

func now_ms() -> Double { ns_now_ms() }
