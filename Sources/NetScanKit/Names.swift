import Foundation
import Darwin
import CNetScan

// MARK: - Minimal DNS wire format (for mDNS)

enum DNS {
    enum Data { case a(UInt32), ptr([String]), srv(port: UInt16, target: [String]), other }
    struct Record { let name: [String]; let type: UInt16; let data: Data }

    static func query(id: UInt16, _ questions: [(String, UInt16)], unicastResponse: Bool) -> [UInt8] {
        var p: [UInt8] = [UInt8(id >> 8), UInt8(id & 0xFF), 0, 0,
                          UInt8(questions.count >> 8), UInt8(questions.count & 0xFF), 0, 0, 0, 0, 0, 0]
        for (name, type) in questions {
            for label in name.split(separator: ".") {
                let bytes = Array(label.utf8.prefix(63))
                p.append(UInt8(bytes.count)); p += bytes
            }
            p.append(0)
            p += [UInt8(type >> 8), UInt8(type & 0xFF), unicastResponse ? 0x80 : 0x00, 0x01]
        }
        return p
    }

    static func readName(_ p: [UInt8], _ offset: inout Int) -> [String]? {
        var labels: [String] = []
        var off = offset
        var jumped = false
        var hops = 0
        while true {
            guard off < p.count else { return nil }
            let len = Int(p[off])
            if len == 0 { off += 1; break }
            if len & 0xC0 == 0xC0 {
                guard off + 1 < p.count else { return nil }
                let ptr = ((len & 0x3F) << 8) | Int(p[off + 1])
                if !jumped { offset = off + 2 }
                jumped = true
                hops += 1
                if hops > 64 || ptr >= p.count { return nil }
                off = ptr
                continue
            }
            guard len < 64, off + 1 + len <= p.count else { return nil }
            labels.append(String(decoding: p[(off + 1)..<(off + 1 + len)], as: UTF8.self))
            off += 1 + len
        }
        if !jumped { offset = off }
        return labels
    }

    static func be16(_ p: [UInt8], _ o: Int) -> Int { Int(p[o]) << 8 | Int(p[o + 1]) }

    static func parse(_ p: [UInt8]) -> [Record] {
        guard p.count >= 12 else { return [] }
        let qd = be16(p, 4), rr = be16(p, 6) + be16(p, 8) + be16(p, 10)
        var off = 12
        for _ in 0..<qd {
            guard readName(p, &off) != nil else { return [] }
            off += 4
        }
        var out: [Record] = []
        for _ in 0..<rr {
            guard let name = readName(p, &off), off + 10 <= p.count else { break }
            let type = UInt16(be16(p, off))
            let rdlen = be16(p, off + 8)
            off += 10
            guard off + rdlen <= p.count else { break }
            var data: Data = .other
            switch type {
            case 1 where rdlen == 4:
                data = .a(UInt32(p[off]) << 24 | UInt32(p[off + 1]) << 16 | UInt32(p[off + 2]) << 8 | UInt32(p[off + 3]))
            case 12:
                var o = off
                if let n = readName(p, &o) { data = .ptr(n) }
            case 33 where rdlen >= 7:
                var o = off + 6
                if let t = readName(p, &o) { data = .srv(port: UInt16(be16(p, off + 4)), target: t) }
            default:
                break
            }
            out.append(Record(name: name, type: type, data: data))
            off += rdlen
        }
        return out
    }
}

// MARK: - Name resolution: mDNS / Bonjour, NetBIOS, reverse DNS

public struct NameInfo: Sendable {
    public var names: [UInt32: [String: String]] = [:]   // ip → source → name
    public var services: [UInt32: Set<String>] = [:]     // ip → Bonjour service types
}

enum NameResolver {
    static func resolve(interface iface: NetInterface, ips: [IPv4Address], timeout: Double = 2.5) -> NameInfo {
        guard !ips.isEmpty else { return NameInfo() }
        var info = NameInfo()
        let lock = NSLock()
        func put(_ ip: UInt32, _ source: String, _ name: String) {
            let n = clean(name)
            guard !n.isEmpty else { return }
            lock.lock()
            if info.names[ip]?[source] == nil { info.names[ip, default: [:]][source] = n }
            lock.unlock()
        }
        let ipSet = Set(ips.map(\.value))
        let group = DispatchGroup()
        DispatchQueue.global(qos: .userInitiated).async(group: group) {
            mdns(iface: iface, ips: ips, timeout: timeout,
                 name: { ip, src, n in if ipSet.contains(ip) { put(ip, src, n) } },
                 service: { ip, s in
                     guard ipSet.contains(ip) else { return }
                     lock.lock(); info.services[ip, default: []].insert(s); lock.unlock()
                 })
        }
        DispatchQueue.global(qos: .userInitiated).async(group: group) {
            netbios(iface: iface, ips: ips, timeout: min(timeout, 1.5)) { ip, n in put(ip, "netbios", n) }
        }
        DispatchQueue.global(qos: .userInitiated).async(group: group) {
            reverseDNS(ips: ips, timeout: timeout) { ip, n in put(ip, "dns", n) }
        }
        _ = group.wait(timeout: .now() + timeout + 1.5)
        lock.lock(); defer { lock.unlock() }
        return info
    }

    static func clean(_ s: String) -> String {
        var n = s.trimmingCharacters(in: .whitespacesAndNewlines)
        while n.hasSuffix(".") { n.removeLast() }
        if n.lowercased().hasSuffix(".local") { n = String(n.dropLast(6)) }
        return n
    }

    /// Bonjour instance names from these service types make the friendliest device names.
    static let nameRank = ["_device-info._tcp", "_companion-link._tcp", "_airplay._tcp", "_smb._tcp",
                           "_afpovertcp._tcp", "_rfb._tcp", "_ssh._tcp", "_sftp-ssh._tcp", "_workstation._tcp",
                           "_ipp._tcp", "_printer._tcp", "_hap._tcp", "_googlecast._tcp", "_http._tcp", "_raop._tcp"]
    static let skipNaming: Set<String> = ["_sleep-proxy._udp", "_matter._tcp", "_matterc._udp", "_meshcop._udp",
                                          "_trel._udp", "_srpl-tls._tcp"]

    // Bonjour: reverse PTR per host + service enumeration; legacy-unicast queries (source port ≠ 5353)
    // make responders answer us directly, so no multicast group membership is needed.
    static func mdns(iface: NetInterface, ips: [IPv4Address], timeout: Double,
                     name: (UInt32, String, String) -> Void, service: (UInt32, String) -> Void) {
        let fd = ns_udp_socket(iface.index, iface.address.value, 0)
        guard fd >= 0 else { return }
        defer { close(fd) }
        let group: UInt32 = 0xE000_00FB     // 224.0.0.251
        func send(_ qs: [(String, UInt16)]) {
            let pkt = DNS.query(id: UInt16.random(in: 1...UInt16.max), qs, unicastResponse: true)
            _ = ns_sendto(fd, group, 5353, pkt, pkt.count)
        }
        send([("_services._dns-sd._udp.local", 12)])
        var i = 0
        while i < ips.count {
            send(ips[i..<min(i + 10, ips.count)].map { ($0.reversePointer, 12) })
            i += 10
        }

        var types = Set<String>()
        var queried = Set<String>()
        var best: [UInt32: (rank: Int, name: String)] = [:]
        defer { for (ip, b) in best { name(ip, "bonjour", b.name) } }
        var buf = [UInt8](repeating: 0, count: 9000)
        let start = now_ms()
        let deadline = start + timeout * 1000
        while now_ms() < deadline {
            if now_ms() > start + 350 {
                let pending = types.subtracting(queried)
                if !pending.isEmpty {
                    let list = Array(pending)
                    var j = 0
                    while j < list.count {
                        send(list[j..<min(j + 8, list.count)].map { ($0 + ".local", 12) })
                        j += 8
                    }
                    queried.formUnion(pending)
                }
            }
            guard ns_wait_readable(fd, 60) > 0 else { continue }
            while true {
                var src: UInt32 = 0
                var port: UInt16 = 0
                let n = ns_recvfrom(fd, &buf, buf.count, &src, &port)
                if n <= 0 { break }
                for r in DNS.parse(Array(buf[0..<n])) {
                    let rname = r.name.joined(separator: ".").lowercased()
                    switch r.data {
                    case .ptr(let target) where rname == "_services._dns-sd._udp.local":
                        if target.count >= 2 { types.insert(target.prefix(2).joined(separator: ".")) }
                    case .ptr(let target) where rname.hasSuffix(".in-addr.arpa"):
                        let parts = r.name.prefix(4).compactMap { UInt32($0) }
                        if parts.count == 4 {
                            let ip = parts[3] << 24 | parts[2] << 16 | parts[1] << 8 | parts[0]
                            name(ip, "mdns", target.joined(separator: "."))
                        }
                    case .ptr(let target) where r.name.count >= 3 && r.name[0].hasPrefix("_"):
                        // <instance>.<_type>.<_tcp>.local — the device that sent it offers the service
                        let type = r.name.prefix(2).joined(separator: ".")
                        service(src, type)
                        if let instance = target.first, !instance.isEmpty {
                            let friendly = String(instance.split(separator: "@").last ?? "")   // "MAC@Living Room"
                            let rank = nameRank.firstIndex(of: type) ?? nameRank.count
                            if rank < (best[src]?.rank ?? Int.max), !friendly.isEmpty, !skipNaming.contains(type) {
                                best[src] = (rank, friendly)
                            }
                        }
                    case .a(let addr) where rname.hasSuffix(".local"):
                        name(addr, "mdns", r.name.joined(separator: "."))
                    default:
                        break
                    }
                }
            }
        }
    }

    // NetBIOS node status (Windows, Samba, many NAS boxes).
    static func netbios(iface: NetInterface, ips: [IPv4Address], timeout: Double, found: (UInt32, String) -> Void) {
        let fd = ns_udp_socket(iface.index, 0, 0)
        guard fd >= 0 else { return }
        defer { close(fd) }
        var q: [UInt8] = [0x4E, 0x53, 0x00, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0x20]
        q += Array("CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".utf8)
        q += [0x00, 0x00, 0x21, 0x00, 0x01]
        var pacer = Pacer(rate: 1500)
        for ip in ips {
            _ = ns_sendto(fd, ip.value, 137, q, q.count)
            pacer.wait()
        }
        var buf = [UInt8](repeating: 0, count: 2048)
        var done = Set<UInt32>()
        let deadline = now_ms() + timeout * 1000
        while now_ms() < deadline, done.count < ips.count {
            guard ns_wait_readable(fd, 60) > 0 else { continue }
            while true {
                var src: UInt32 = 0
                var port: UInt16 = 0
                let n = ns_recvfrom(fd, &buf, buf.count, &src, &port)
                if n <= 0 { break }
                let p = Array(buf[0..<n])
                var off = 12
                guard p.count > 12, DNS.readName(p, &off) != nil, off + 11 <= p.count else { continue }
                off += 10                                   // type, class, ttl, rdlength
                let count = Int(p[off]); off += 1
                for k in 0..<count {
                    let e = off + k * 18
                    guard e + 18 <= p.count else { break }
                    let suffix = p[e + 15]
                    let group = p[e + 16] & 0x80 != 0
                    if suffix == 0x00 && !group {
                        let raw = String(decoding: p[e..<(e + 15)], as: UTF8.self).trimmingCharacters(in: .whitespaces)
                        if !raw.isEmpty, done.insert(src).inserted { found(src, raw) }
                        break
                    }
                }
            }
        }
    }

    static func reverseDNS(ips: [IPv4Address], timeout: Double, found: @escaping (UInt32, String) -> Void) {
        let queue = OperationQueue()
        queue.maxConcurrentOperationCount = 24
        for ip in ips {
            queue.addOperation {
                var sin = sockaddr_in()
                sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
                sin.sin_family = sa_family_t(AF_INET)
                sin.sin_addr.s_addr = ip.value.bigEndian
                var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                let r = withUnsafePointer(to: &sin) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        getnameinfo($0, socklen_t(MemoryLayout<sockaddr_in>.size), &host, socklen_t(host.count), nil, 0, NI_NAMEREQD)
                    }
                }
                if r == 0 {
                    let name = String(cString: host)
                    if name != ip.description { found(ip.value, name) }
                }
            }
        }
        let deadline = Date().addingTimeInterval(timeout)
        while queue.operationCount > 0 && Date() < deadline { Thread.sleep(forTimeInterval: 0.05) }
        queue.cancelAllOperations()
    }
}
