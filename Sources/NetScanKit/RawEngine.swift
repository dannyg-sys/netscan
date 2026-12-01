import Foundation
import Darwin
import CNetScan

// MARK: - Frames

enum Frame {
    static func checksum(_ b: [UInt8], _ range: Range<Int>, initial: UInt32 = 0) -> UInt16 {
        var sum = initial
        var i = range.lowerBound
        while i + 1 < range.upperBound {
            sum &+= UInt32(b[i]) << 8 | UInt32(b[i + 1])
            i += 2
        }
        if i < range.upperBound { sum &+= UInt32(b[i]) << 8 }
        while sum >> 16 != 0 { sum = (sum & 0xFFFF) &+ (sum >> 16) }
        return ~UInt16(sum & 0xFFFF)
    }

    static func put16(_ b: inout [UInt8], _ o: Int, _ v: UInt16) { b[o] = UInt8(v >> 8); b[o + 1] = UInt8(v & 0xFF) }
    static func put32(_ b: inout [UInt8], _ o: Int, _ v: UInt32) {
        b[o] = UInt8(v >> 24); b[o + 1] = UInt8((v >> 16) & 0xFF); b[o + 2] = UInt8((v >> 8) & 0xFF); b[o + 3] = UInt8(v & 0xFF)
    }

    /// Broadcast "who-has target tell me" (padded to the 60-byte Ethernet minimum).
    static func arpRequest(srcMAC: [UInt8], srcIP: IPv4Address, target: IPv4Address) -> [UInt8] {
        var f = [UInt8](repeating: 0, count: 60)
        for i in 0..<6 { f[i] = 0xFF }
        f.replaceSubrange(6..<12, with: srcMAC)
        f[12] = 0x08; f[13] = 0x06
        f[15] = 1; f[16] = 0x08; f[18] = 6; f[19] = 4; f[21] = 1        // Ethernet/IPv4, request
        f.replaceSubrange(22..<28, with: srcMAC)
        put32(&f, 28, srcIP.value)
        put32(&f, 38, target.value)
        return f
    }

    /// Ethernet + IPv4 + TCP SYN with an MSS option; `seq` carries the stateless cookie.
    static func tcpSyn(srcMAC: [UInt8], dstMAC: [UInt8], srcIP: IPv4Address, dstIP: IPv4Address,
                       srcPort: UInt16, dstPort: UInt16, seq: UInt32, ipID: UInt16) -> [UInt8] {
        var f = [UInt8](repeating: 0, count: 60)
        f.replaceSubrange(0..<6, with: dstMAC)
        f.replaceSubrange(6..<12, with: srcMAC)
        f[12] = 0x08; f[13] = 0x00
        let ip = 14
        f[ip] = 0x45
        put16(&f, ip + 2, 44)                 // 20 IP + 24 TCP
        put16(&f, ip + 4, ipID)
        f[ip + 6] = 0x40                      // DF
        f[ip + 8] = 64                        // TTL
        f[ip + 9] = 6                         // TCP
        put32(&f, ip + 12, srcIP.value)
        put32(&f, ip + 16, dstIP.value)
        put16(&f, ip + 10, checksum(f, ip..<(ip + 20)))
        let t = 34
        put16(&f, t, srcPort)
        put16(&f, t + 2, dstPort)
        put32(&f, t + 4, seq)
        f[t + 12] = 0x60                      // data offset 6 words
        f[t + 13] = 0x02                      // SYN
        put16(&f, t + 14, 64240)              // window
        f[t + 20] = 2; f[t + 21] = 4; put16(&f, t + 22, 1460)   // MSS
        var pseudo = srcIP.value >> 16 &+ (srcIP.value & 0xFFFF) &+ dstIP.value >> 16 &+ (dstIP.value & 0xFFFF)
        pseudo &+= 6 &+ 24
        put16(&f, t + 16, checksum(f, t..<(t + 24), initial: pseudo))
        return f
    }

    struct ARPReply { let ip: IPv4Address; let mac: MACAddress; let targetIP: IPv4Address }

    static func parseARPReply(_ p: UnsafeBufferPointer<UInt8>) -> ARPReply? {
        guard p.count >= 42, p[12] == 0x08, p[13] == 0x06, p[20] == 0, p[21] == 2 else { return nil }
        let mac = MACAddress(bytes: Array(p[22..<28]))
        let ip = IPv4Address(be32(p, 28))
        let tpa = IPv4Address(be32(p, 38))
        return ARPReply(ip: ip, mac: mac, targetIP: tpa)
    }

    struct TCPReply { let srcIP: IPv4Address; let srcPort: UInt16; let dstPort: UInt16; let flags: UInt8; let ack: UInt32 }

    static func parseTCP(_ p: UnsafeBufferPointer<UInt8>) -> TCPReply? {
        guard p.count >= 34, p[12] == 0x08, p[13] == 0x00, p[23] == 6 else { return nil }
        let ihl = Int(p[14] & 0x0F) * 4
        let t = 14 + ihl
        guard ihl >= 20, p.count >= t + 20 else { return nil }
        return TCPReply(srcIP: IPv4Address(be32(p, 26)),
                        srcPort: UInt16(p[t]) << 8 | UInt16(p[t + 1]),
                        dstPort: UInt16(p[t + 2]) << 8 | UInt16(p[t + 3]),
                        flags: p[t + 13], ack: be32(p, t + 8))
    }

    static func be32(_ p: UnsafeBufferPointer<UInt8>, _ o: Int) -> UInt32 {
        UInt32(p[o]) << 24 | UInt32(p[o + 1]) << 16 | UInt32(p[o + 2]) << 8 | UInt32(p[o + 3])
    }
}

// MARK: - BPF device

final class BPFDevice {
    let fd: Int32
    let bufferSize: Int
    private var stopped = false
    private let done = DispatchSemaphore(value: 0)
    private var reading = false

    init(interface: String) throws {
        var bl: UInt32 = 0
        var dlt: UInt32 = 0
        let r = ns_bpf_open(interface, &bl, &dlt)
        if r == -EACCES || r == -EPERM { throw NetScanError.noPermission }
        if r < 0 { throw NetScanError.bpf(-r) }
        guard dlt == 1 else { close(r); throw NetScanError.notEthernet(interface) }   // DLT_EN10MB
        fd = r
        bufferSize = Int(bl)
        _ = ns_bpf_set_read_timeout(fd, 100)
    }

    deinit { stop(); close(fd) }

    func setFilter(tcpPort: UInt16) { _ = ns_bpf_set_filter_arp_tcp(fd, tcpPort) }

    @discardableResult
    func send(_ frame: [UInt8]) -> Bool {
        frame.withUnsafeBytes { write(fd, $0.baseAddress, $0.count) == $0.count }
    }

    /// Delivers every captured frame to `handler` on a background thread until `stop()`.
    func startReading(_ handler: @escaping (UnsafeBufferPointer<UInt8>) -> Void) {
        reading = true
        let fd = self.fd
        let size = bufferSize
        let t = Thread { [weak self] in
            let buf = UnsafeMutableRawPointer.allocate(byteCount: size, alignment: 16)
            defer { buf.deallocate(); self?.done.signal() }
            let base = buf.assumingMemoryBound(to: UInt8.self)
            while let s = self, !s.stopped {
                let n = read(fd, buf, size)
                if n <= 0 {
                    if n < 0 && errno != EINTR && errno != EAGAIN { break }
                    continue
                }
                var off = 0
                var pkt: UnsafePointer<UInt8>?
                var cap: UInt32 = 0
                while ns_bpf_next(base, n, &off, &pkt, &cap) == 1, let pkt {
                    handler(UnsafeBufferPointer(start: pkt, count: Int(cap)))
                }
            }
        }
        t.qualityOfService = .userInitiated
        t.start()
    }

    func stop() {
        guard reading, !stopped else { return }
        stopped = true
        _ = done.wait(timeout: .now() + 1)
    }
}
