import Foundation
import Darwin
import CNetScan

// MARK: - ARP sweep (fast mode)

enum ArpSweeper {
    /// Broadcasts ARP who-has for every target and collects replies. ~2 rounds catch Wi-Fi losses.
    static func sweep(interface iface: NetInterface, targets: [IPv4Address], rate: Int = 3000, rounds: Int = 2,
                      settle: Double = 0.8, cancel: CancelToken,
                      found: @escaping (IPv4Address, MACAddress, Double) -> Void) throws {
        guard iface.layer2, let mac = iface.mac else { throw NetScanError.notEthernet(iface.name) }
        let dev = try BPFDevice(interface: iface.name)
        dev.setFilter(tcpPort: 0)
        let targetSet = Set(targets.map(\.value))
        let lock = NSLock()
        var sentAt: [UInt32: Double] = [:]
        var seen = Set<UInt32>()
        let me = iface.address

        dev.startReading { pkt in
            guard let r = Frame.parseARPReply(pkt), r.targetIP == me, targetSet.contains(r.ip.value) else { return }
            lock.lock()
            let isNew = seen.insert(r.ip.value).inserted
            let t0 = sentAt[r.ip.value]
            lock.unlock()
            if isNew { found(r.ip, r.mac, t0.map { now_ms() - $0 } ?? 0) }
        }
        defer { dev.stop() }

        var pacer = Pacer(rate: rate)
        for round in 0..<rounds {
            for ip in targets where ip != me {
                if cancel.isCancelled { return }
                lock.lock()
                let answered = seen.contains(ip.value)
                if !answered { sentAt[ip.value] = now_ms() }
                lock.unlock()
                if answered { continue }
                dev.send(Frame.arpRequest(srcMAC: mac.bytes, srcIP: me, target: ip))
                pacer.wait()
            }
            Thread.sleep(forTimeInterval: round == rounds - 1 ? settle : settle / 2)
        }
    }

    /// Resolve MACs for a few addresses (used before SYN-scanning explicit targets).
    static func resolve(interface iface: NetInterface, ips: [IPv4Address], cancel: CancelToken) -> [UInt32: MACAddress] {
        var out: [UInt32: MACAddress] = [:]
        let lock = NSLock()
        try? sweep(interface: iface, targets: ips, rate: 2000, rounds: 2, settle: 0.5, cancel: cancel) { ip, mac, _ in
            lock.lock(); out[ip.value] = mac; lock.unlock()
        }
        lock.lock(); defer { lock.unlock() }
        return out
    }
}

// MARK: - Stateless SYN scan (fast mode, masscan style)

enum SynScanner {
    /// Sends SYNs without keeping per-connection state: the sequence number is a keyed hash of
    /// (ip, port), so a SYN-ACK whose ack = cookie + 1 proves it answers us. The kernel resets the
    /// half-open connection itself (it has no socket for our source port).
    static func scan(interface iface: NetInterface, targets: [(IPv4Address, MACAddress)], ports: [UInt16],
                     rate: Int, retries: Int, settle: Double = 1.0, cancel: CancelToken,
                     progress: @escaping (Int, Int) -> Void,
                     open: @escaping (IPv4Address, UInt16) -> Void) throws {
        guard let srcMAC = iface.mac else { throw NetScanError.notEthernet(iface.name) }
        guard !targets.isEmpty, !ports.isEmpty else { return }
        let dev = try BPFDevice(interface: iface.name)
        let srcPort = UInt16.random(in: 40000...60999)
        dev.setFilter(tcpPort: srcPort)
        let secret = UInt32.random(in: 0...UInt32.max)
        let targetSet = Set(targets.map(\.0.value))

        func cookie(_ ip: UInt32, _ port: UInt16) -> UInt32 {
            var h = secret ^ (ip &* 0x9E37_79B1)
            h ^= UInt32(port) &* 0x85EB_CA6B
            h ^= h >> 16; h = h &* 0x7FEB_352D
            h ^= h >> 15; h = h &* 0x846C_A68B
            h ^= h >> 16
            return h
        }

        let lock = NSLock()
        var answered = Set<UInt64>()
        var opened = Set<UInt64>()
        dev.startReading { pkt in
            guard let r = Frame.parseTCP(pkt), r.dstPort == srcPort, targetSet.contains(r.srcIP.value),
                  r.ack == cookie(r.srcIP.value, r.srcPort) &+ 1 else { return }
            let key = UInt64(r.srcIP.value) << 16 | UInt64(r.srcPort)
            let isOpen = r.flags & 0x12 == 0x12           // SYN+ACK (RST = closed)
            lock.lock()
            answered.insert(key)
            let new = isOpen && opened.insert(key).inserted
            lock.unlock()
            if new { open(r.srcIP, r.srcPort) }
        }
        defer { dev.stop() }

        var pacer = Pacer(rate: rate)
        var ipID = UInt16.random(in: 0...UInt16.max)
        let total = targets.count * ports.count
        for attempt in 0...max(0, retries) {
            var sent = 0
            for port in ports {
                for (ip, mac) in targets {
                    if cancel.isCancelled { return }
                    if attempt > 0 {
                        let key = UInt64(ip.value) << 16 | UInt64(port)
                        lock.lock(); let skip = answered.contains(key); lock.unlock()
                        if skip { continue }
                    }
                    dev.send(Frame.tcpSyn(srcMAC: srcMAC.bytes, dstMAC: mac.bytes, srcIP: iface.address, dstIP: ip,
                                          srcPort: srcPort, dstPort: port, seq: cookie(ip.value, port), ipID: ipID))
                    ipID &+= 1
                    sent += 1
                    pacer.wait()
                    if attempt == 0 && sent % 1024 == 0 { progress(sent, total) }
                }
            }
            if attempt == 0 { progress(total, total) }
            Thread.sleep(forTimeInterval: settle)
        }
    }
}

// MARK: - connect() scan (no privileges)

enum ConnectScanner {
    private final class Box {
        let handler: (IPv4Address, UInt16, Int32, Double) -> Void
        init(_ h: @escaping (IPv4Address, UInt16, Int32, Double) -> Void) { handler = h }
    }

    /// state: 1 open, 0 closed (RST), -1 filtered / timeout, -2 host unreachable.
    static func scan(ips: [IPv4Address], ports: [UInt16], ifindex: UInt32, concurrency: Int, timeoutMs: Int,
                     cancel: CancelToken, handler: @escaping (IPv4Address, UInt16, Int32, Double) -> Void) {
        guard !ips.isEmpty, !ports.isEmpty else { return }
        let box = Unmanaged.passRetained(Box(handler))
        defer { box.release() }
        let cb: ns_connect_cb = { ctx, ip, port, state, rtt in
            guard let ctx else { return }
            Unmanaged<Box>.fromOpaque(ctx).takeUnretainedValue().handler(IPv4Address(ip), port, state, rtt)
        }
        let raw = ips.map(\.value)
        raw.withUnsafeBufferPointer { ib in
            ports.withUnsafeBufferPointer { pb in
                _ = ns_connect_scan(ib.baseAddress, ib.count, pb.baseAddress, pb.count, ifindex,
                                    Int32(concurrency), Int32(timeoutMs), cb, box.toOpaque(), cancel.flag)
            }
        }
    }
}

// MARK: - Probe discovery (no privileges): ICMP + TCP probes, then the kernel ARP cache

enum ProbeDiscovery {
    static let probePorts: [UInt16] = [80, 443, 22, 445, 62078, 7000, 8080, 554, 3389]

    static func sweep(interface iface: NetInterface, targets: [IPv4Address], cancel: CancelToken,
                      found: @escaping (IPv4Address, String, Double?) -> Void) {
        let group = DispatchGroup()
        DispatchQueue.global(qos: .userInitiated).async(group: group) {
            icmp(iface: iface, targets: targets, cancel: cancel, found: found)
        }
        DispatchQueue.global(qos: .userInitiated).async(group: group) {
            ConnectScanner.scan(ips: targets, ports: probePorts, ifindex: iface.index, concurrency: 1024,
                                timeoutMs: 600, cancel: cancel) { ip, _, state, rtt in
                if state == 1 || state == 0 { found(ip, "tcp", rtt) }   // even a RST proves the host is up
            }
        }
        group.wait()
    }

    static func icmp(iface: NetInterface, targets: [IPv4Address], cancel: CancelToken,
                     found: @escaping (IPv4Address, String, Double?) -> Void) {
        let fd = ns_icmp_socket(iface.index)
        guard fd >= 0 else { return }
        defer { close(fd) }
        let targetSet = Set(targets.map(\.value))
        let ident = UInt16.random(in: 1...UInt16.max)
        var sentAt: [UInt32: Double] = [:]
        var seen = Set<UInt32>()
        var buf = [UInt8](repeating: 0, count: 2048)

        func drain() {
            while true {
                var ip: UInt32 = 0
                var port: UInt16 = 0
                let n = ns_recvfrom(fd, &buf, buf.count, &ip, &port)
                if n <= 0 { break }
                var off = 0
                if buf[0] >> 4 == 4 { off = Int(buf[0] & 0x0F) * 4 }      // macOS hands us the IP header
                guard n >= off + 8, buf[off] == 0 else { continue }       // echo reply
                if targetSet.contains(ip), seen.insert(ip).inserted {
                    found(IPv4Address(ip), "icmp", sentAt[ip].map { now_ms() - $0 })
                }
            }
        }

        var pacer = Pacer(rate: 2000)
        for (i, ip) in targets.enumerated() {
            if cancel.isCancelled { return }
            var pkt = [UInt8](repeating: 0, count: 16)
            pkt[0] = 8                                                   // echo request
            Frame.put16(&pkt, 4, ident)
            Frame.put16(&pkt, 6, UInt16(truncatingIfNeeded: i))
            Frame.put16(&pkt, 2, Frame.checksum(pkt, 0..<pkt.count))
            sentAt[ip.value] = now_ms()
            _ = ns_sendto(fd, ip.value, 0, pkt, pkt.count)
            pacer.wait()
            if i % 32 == 0 { drain() }
        }
        let deadline = now_ms() + 1200
        while now_ms() < deadline, !cancel.isCancelled {
            if ns_wait_readable(fd, 100) > 0 { drain() }
        }
    }
}

// MARK: - Kernel ARP cache

public enum ArpCache {
    public struct Entry { public let ip: IPv4Address; public let mac: MACAddress; public let ifindex: UInt32 }

    public static func entries(ifindex: UInt32? = nil) -> [Entry] {
        var raw = [ns_arp_entry](repeating: ns_arp_entry(), count: 4096)
        let n = Int(ns_arp_table(&raw, Int32(raw.count)))
        guard n > 0 else { return [] }
        return raw[0..<n].compactMap { e in
            var m = e.mac
            let bytes = withUnsafeBytes(of: &m) { Array($0) }
            let mac = MACAddress(bytes: bytes)
            guard !mac.isBroadcast, !mac.isZero, bytes[0] & 0x01 == 0 else { return nil }   // skip multicast
            if let i = ifindex, e.ifindex != i { return nil }
            return Entry(ip: IPv4Address(e.ip), mac: mac, ifindex: e.ifindex)
        }
    }
}
