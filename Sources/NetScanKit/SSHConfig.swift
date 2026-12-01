import Foundation
import Darwin
import CNetScan

/// ~/.ssh/config (with `Include`s) → Host aliases, so a scanned IP can be opened as its alias
/// (keys, user, ProxyJump from the config apply). Parser taken from the Serial Terminal app.
public enum SSHConfig {
    public struct HostEntry: Equatable, Sendable {
        public let alias: String
        public var hostName: String?
        public var user: String?
    }

    /// IP literal (HostName) → first alias pointing at it.
    public static func aliasesByAddress() -> [String: HostEntry] {
        var out: [String: HostEntry] = [:]
        for e in discoverHosts() {
            guard let h = e.hostName, IPv4Address(h) != nil, out[h] == nil else { continue }
            out[h] = e
        }
        return out
    }

    public static func discoverHosts() -> [HostEntry] {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        var entries: [HostEntry] = []
        var index: [String: Int] = [:]
        var visited = Set<String>()
        parse(path: home + "/.ssh/config", home: home, entries: &entries, index: &index, visited: &visited, depth: 0)
        return entries
    }

    private static func parse(path: String, home: String, entries: inout [HostEntry], index: inout [String: Int],
                              visited: inout Set<String>, depth: Int) {
        guard depth < 16 else { return }
        let canonical = URL(fileURLWithPath: path).standardizedFileURL.path
        guard !visited.contains(canonical) else { return }
        visited.insert(canonical)
        guard let text = try? String(contentsOfFile: canonical, encoding: .utf8) else { return }

        var current: [String] = []
        for rawLine in text.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            let tokens = line.replacingOccurrences(of: "=", with: " ")
                .split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            guard let keyword = tokens.first?.lowercased() else { continue }
            let values = Array(tokens.dropFirst())
            switch keyword {
            case "host":
                current = []
                for pat in values where !pat.contains("*") && !pat.contains("?") && !pat.hasPrefix("!") {
                    current.append(pat)
                    if index[pat] == nil {
                        index[pat] = entries.count
                        entries.append(HostEntry(alias: pat, hostName: nil, user: nil))
                    }
                }
            case "match":
                current = []
            case "hostname":
                if let v = values.first { for a in current { if let i = index[a] { entries[i].hostName = v } } }
            case "user":
                if let v = values.first { for a in current { if let i = index[a] { entries[i].user = v } } }
            case "include":
                current = []
                for token in values {
                    for file in expandInclude(token, home: home) {
                        parse(path: file, home: home, entries: &entries, index: &index, visited: &visited, depth: depth + 1)
                    }
                }
            default:
                break
            }
        }
    }

    private static func expandInclude(_ token: String, home: String) -> [String] {
        var pattern = token
        if !pattern.hasPrefix("/") && !pattern.hasPrefix("~") { pattern = home + "/.ssh/" + pattern }
        var g = glob_t()
        defer { globfree(&g) }
        guard glob(pattern, GLOB_TILDE | GLOB_BRACE, nil, &g) == 0 else { return [] }
        var out: [String] = []
        for i in 0..<Int(g.gl_pathc) {
            if let c = g.gl_pathv[i] { out.append(String(cString: c)) }
        }
        return out
    }
}

public enum WakeOnLAN {
    /// Magic packet to the interface broadcast address, UDP 9.
    @discardableResult
    public static func send(mac: MACAddress, interface: NetInterface) -> Bool {
        let fd = ns_udp_socket(interface.index, 0, 1)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        var pkt = [UInt8](repeating: 0xFF, count: 6)
        for _ in 0..<16 { pkt += mac.bytes }
        let ok1 = ns_sendto(fd, interface.network.broadcast.value, 9, pkt, pkt.count) > 0
        let ok2 = ns_sendto(fd, 0xFFFF_FFFF, 9, pkt, pkt.count) > 0
        return ok1 || ok2
    }
}
