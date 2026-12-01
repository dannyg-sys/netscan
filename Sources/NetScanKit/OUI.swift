import Foundation

/// MAC prefix → vendor. Reads `oui.tsv` ("AABBCC<TAB>Vendor", built by scripts/update-oui.sh from the
/// IEEE registry) from the app bundle / next to the binary / Application Support, falling back to
/// Homebrew nmap's `nmap-mac-prefixes` when present.
public final class OUIDatabase: @unchecked Sendable {
    public static let shared = OUIDatabase()

    private var table: [UInt32: String]?
    private let lock = NSLock()
    public private(set) var source: String?

    public func vendor(for mac: MACAddress) -> String? {
        if mac.isLocallyAdministered { return "Private / randomized MAC" }
        lock.lock(); defer { lock.unlock() }
        if table == nil { load() }
        return table?[mac.oui]
    }

    public static var supportDirectory: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        return base.appendingPathComponent("NetScanner", isDirectory: true)
    }

    static var candidatePaths: [String] {
        var paths: [String] = []
        if let r = Bundle.main.resourceURL { paths.append(r.appendingPathComponent("oui.tsv").path) }
        if let exe = Bundle.main.executableURL?.resolvingSymlinksInPath() {
            let dir = exe.deletingLastPathComponent()
            paths.append(dir.appendingPathComponent("oui.tsv").path)
            paths.append(dir.appendingPathComponent("../Resources/oui.tsv").standardizedFileURL.path)
            paths.append(dir.appendingPathComponent("../../../Resources/oui.tsv").standardizedFileURL.path) // .build/<cfg>/ in the repo
        }
        paths.append(supportDirectory.appendingPathComponent("oui.tsv").path)
        paths.append("/opt/homebrew/share/nmap/nmap-mac-prefixes")
        paths.append("/usr/local/share/nmap/nmap-mac-prefixes")
        return paths
    }

    private func load() {
        var t: [UInt32: String] = [:]
        for path in Self.candidatePaths where FileManager.default.fileExists(atPath: path) {
            guard let text = try? String(contentsOfFile: path, encoding: .utf8) else { continue }
            t.reserveCapacity(40000)
            for line in text.split(separator: "\n") {
                guard line.count > 7, line.first != "#" else { continue }
                let hex = line.prefix(6)
                let sep = line[line.index(line.startIndex, offsetBy: 6)]
                guard sep == "\t" || sep == " ", let v = UInt32(hex, radix: 16) else { continue }
                let name = line.dropFirst(7).trimmingCharacters(in: .whitespaces)
                if !name.isEmpty { t[v] = name }
            }
            if !t.isEmpty { source = path; break }
        }
        table = t
    }
}
