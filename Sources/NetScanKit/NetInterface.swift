import Foundation
import Darwin
import SystemConfiguration
import CNetScan

/// A local IPv4 interface we can scan from (Wi-Fi, Ethernet, USB LAN, Bluetooth PAN, iPhone USB, VPN…).
public struct NetInterface: Codable, Hashable, Identifiable, Sendable {
    public enum Kind: String, Codable, Sendable {
        case wifi, ethernet, usb, thunderbolt, bluetooth, iphone, bridge, sharing, vm, vpn, other
    }

    public var id: String { name }
    public let name: String            // BSD name: en0
    public let displayName: String     // "Wi-Fi", "USB 10/100/1000 LAN"
    public let kind: Kind
    public let index: UInt32
    public let address: IPv4Address
    public let prefix: Int
    public let mac: MACAddress?
    public let gateway: IPv4Address?
    /// Ethernet framing: ARP sweep + raw SYN scanning possible.
    public let layer2: Bool
    public let isPrimary: Bool
    /// false = no cable / not associated / bridge without active members (nil = unknown, e.g. VPN).
    public var linkActive: Bool?
    /// Bridge member interfaces (Thunderbolt ports, Internet Sharing ports, VM vmenet…).
    public var members: [String]?

    public var network: IPv4Network { IPv4Network(address: address, prefix: prefix) }
    public var hasLink: Bool { linkActive != false }

    /// All up interfaces with an IPv4 address; the primary (default route) one first.
    public static func all() -> [NetInterface] {
        var ifap: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifap) == 0, let first = ifap else { return [] }
        defer { freeifaddrs(ifap) }

        var links: [String: (mac: MACAddress?, type: UInt8)] = [:]
        var v4: [(name: String, flags: UInt32, ip: UInt32, mask: UInt32)] = []

        var p: UnsafeMutablePointer<ifaddrs>? = first
        while let cur = p {
            defer { p = cur.pointee.ifa_next }
            guard let sa = cur.pointee.ifa_addr else { continue }
            let name = String(cString: cur.pointee.ifa_name)
            switch Int32(sa.pointee.sa_family) {
            case AF_LINK:
                var mac = [UInt8](repeating: 0, count: 6)
                var type: UInt8 = 0
                let has = ns_link_info(sa, &mac, &type) == 1
                let m = MACAddress(bytes: mac)
                links[name] = (has && !m.isZero ? m : nil, type)
            case AF_INET:
                let ip = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { UInt32(bigEndian: $0.pointee.sin_addr.s_addr) }
                var mask: UInt32 = 0
                if let nm = cur.pointee.ifa_netmask {
                    mask = nm.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { UInt32(bigEndian: $0.pointee.sin_addr.s_addr) }
                }
                v4.append((name, cur.pointee.ifa_flags, ip, mask))
            default:
                break
            }
        }

        let sc = systemConfigNames()
        var primaryIndex: UInt32 = 0
        var gwPrimary: UInt32 = 0
        _ = ns_default_gateway(0, &gwPrimary, &primaryIndex)

        var out: [NetInterface] = []
        var used = Set<String>()
        for a in v4 {
            let flags = Int32(bitPattern: a.flags)
            guard flags & IFF_UP != 0, flags & IFF_RUNNING != 0, flags & IFF_LOOPBACK == 0 else { continue }
            guard !used.contains(a.name) else { continue }     // first IPv4 per interface
            used.insert(a.name)
            let index = if_nametoindex(a.name)
            let link = links[a.name]
            // IFT_ETHER = 6, IFT_L2VLAN = 0x87, IFT_IEEE8023ADLAG = 0x88, IFT_BRIDGE = 0xd1
            let l2Types: Set<UInt8> = [0x06, 0x87, 0x88, 0xd1]
            let layer2 = link?.mac != nil && l2Types.contains(link?.type ?? 0) && flags & IFF_POINTOPOINT == 0
            var gw: UInt32 = 0
            var gwIf: UInt32 = 0
            let gateway: IPv4Address? = ns_default_gateway(index, &gw, &gwIf) == 0 ? IPv4Address(gw) : nil
            let scInfo = sc[a.name]
            var display = scInfo?.display ?? a.name
            var k = kind(name: a.name, display: display, scType: scInfo?.type, layer2: layer2)
            let state = ns_link_active(a.name)
            var members: [String]?
            if a.name.hasPrefix("bridge") {
                members = bridgeMembers(a.name)
                if scInfo == nil {   // bridges macOS creates on the fly, not configured ones (Thunderbolt Bridge)
                    if members!.contains(where: { $0.hasPrefix("vmenet") || $0.hasPrefix("vmnet") }) {
                        k = .vm; display = "Virtual machines"
                    } else if !members!.isEmpty {
                        k = .sharing; display = "Internet Sharing"
                    }
                }
            }
            out.append(NetInterface(
                name: a.name, displayName: display, kind: k,
                index: index, address: IPv4Address(a.ip), prefix: a.mask.nonzeroBitCount,
                mac: link?.mac, gateway: gateway, layer2: layer2, isPrimary: index == primaryIndex,
                linkActive: state < 0 ? nil : state == 1, members: members))
        }
        return out.sorted {
            if $0.isPrimary != $1.isPrimary { return $0.isPrimary }
            if $0.hasLink != $1.hasLink { return $0.hasLink }
            if $0.layer2 != $1.layer2 { return $0.layer2 }
            return $0.name.localizedStandardCompare($1.name) == .orderedAscending
        }
    }

    /// `ifconfig bridgeN` member lines (no public API for bridge membership).
    static func bridgeMembers(_ name: String) -> [String] {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/sbin/ifconfig")
        p.arguments = [name]
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return [] }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return String(decoding: data, as: UTF8.self).split(separator: "\n").compactMap { line in
            let t = line.trimmingCharacters(in: .whitespaces)
            guard t.hasPrefix("member: ") else { return nil }
            return t.dropFirst(8).split(separator: " ").first.map(String.init)
        }
    }

    public static func primary() -> NetInterface? { all().first }

    /// Find by BSD name or display name (case-insensitive).
    public static func find(_ name: String) -> NetInterface? {
        all().first {
            $0.name == name || $0.displayName.caseInsensitiveCompare(name) == .orderedSame
        }
    }

    /// The interface with the most specific subnet containing `ip` (else the primary one).
    public static func route(to ip: IPv4Address) -> NetInterface? {
        let list = all()
        return list.filter { $0.network.contains(ip) }.max { $0.prefix < $1.prefix } ?? list.first
    }

    private static func systemConfigNames() -> [String: (display: String, type: String)] {
        guard let list = SCNetworkInterfaceCopyAll() as? [SCNetworkInterface] else { return [:] }
        var out: [String: (String, String)] = [:]
        for i in list {
            guard let bsd = SCNetworkInterfaceGetBSDName(i) as String? else { continue }
            let display = (SCNetworkInterfaceGetLocalizedDisplayName(i) as String?) ?? bsd
            let type = (SCNetworkInterfaceGetInterfaceType(i) as String?) ?? ""
            out[bsd] = (display, type)
        }
        return out
    }

    private static func kind(name: String, display: String, scType: String?, layer2: Bool) -> Kind {
        let d = display.lowercased()
        if scType == (kSCNetworkInterfaceTypeIEEE80211 as String) || d.contains("wi-fi") { return .wifi }
        if scType == (kSCNetworkInterfaceTypeBluetooth as String) || d.contains("bluetooth") { return .bluetooth }
        if d.contains("iphone") || d.contains("ipad") { return .iphone }
        if d.contains("thunderbolt") { return .thunderbolt }
        if d.contains("usb") { return .usb }
        for p in ["utun", "ipsec", "ppp", "tun", "tap", "gif", "wg"] where name.hasPrefix(p) { return .vpn }
        if name.hasPrefix("bridge") { return .bridge }
        if scType == (kSCNetworkInterfaceTypeEthernet as String) || (layer2 && name.hasPrefix("en")) { return .ethernet }
        return .other
    }
}

/// Calls `onChange` (on the main thread, debounced) when interfaces appear/disappear, get or lose an
/// IPv4 address, or a cable / Wi-Fi link goes up or down — via SystemConfiguration's dynamic store.
public final class InterfaceMonitor {
    private let onChange: () -> Void
    private var store: SCDynamicStore?
    private var source: CFRunLoopSource?
    private var pending = false

    public init(onChange: @escaping () -> Void) {
        self.onChange = onChange
        var ctx = SCDynamicStoreContext(version: 0, info: Unmanaged.passUnretained(self).toOpaque(),
                                        retain: nil, release: nil, copyDescription: nil)
        let callback: SCDynamicStoreCallBack = { _, _, info in
            guard let info else { return }
            Unmanaged<InterfaceMonitor>.fromOpaque(info).takeUnretainedValue().fire()
        }
        guard let s = SCDynamicStoreCreate(nil, "NetScanner" as CFString, callback, &ctx) else { return }
        let keys = ["State:/Network/Interface", "State:/Network/Global/IPv4"] as CFArray
        let patterns = ["State:/Network/Interface/[^/]+/IPv4", "State:/Network/Interface/[^/]+/Link"] as CFArray
        SCDynamicStoreSetNotificationKeys(s, keys, patterns)
        if let src = SCDynamicStoreCreateRunLoopSource(nil, s, 0) {
            CFRunLoopAddSource(CFRunLoopGetMain(), src, .commonModes)
            source = src
        }
        store = s
    }

    deinit {
        if let source { CFRunLoopRemoveSource(CFRunLoopGetMain(), source, .commonModes) }
    }

    private func fire() {
        guard !pending else { return }
        pending = true
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) { [weak self] in
            self?.pending = false
            self?.onChange()
        }
    }
}
