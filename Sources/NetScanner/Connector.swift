import AppKit
import NetScanKit

/// Opens a discovered service: SSH (Terminal via ssh:// or the Serial Terminal app), browser, Screen
/// Sharing (vnc://), Finder (smb:// / afp://), Remote Desktop (rdp://), FTP, RTSP.
enum Connector {
    enum SSHHandler: String, CaseIterable, Identifiable {
        case system = "Terminal (ssh:// handler)"
        case serialTerminal = "Serial Terminal app"
        var id: String { rawValue }
        var key: String { self == .system ? "system" : "serialTerminal" }
        static var current: SSHHandler {
            UserDefaults.standard.string(forKey: "sshHandler") == "serialTerminal" ? .serialTerminal : .system
        }
    }

    static func open(_ port: OpenPort, on host: NetHost) {
        guard let kind = ServiceCatalog.kind(for: port) else { return }
        if kind == .ssh {
            ssh(host: host, port: port.port)
        } else if let u = port.url ?? ServiceCatalog.url(ip: host.ip, port: port) {
            open(url: u)
        }
    }

    static func ssh(host: NetHost, port: UInt16) {
        let user = UserDefaults.standard.string(forKey: "sshUser") ?? ""
        let alias = port == 22 ? SSHConfig.aliasesByAddress()[host.ip.description]?.alias : nil
        let u = user.isEmpty ? "" : "\(user)@"
        let destination = alias ?? (port == 22 ? "\(u)\(host.ip)" : "ssh://\(u)\(host.ip):\(port)")
        if SSHHandler.current == .serialTerminal {
            SerialTerminalBridge.ssh(destination)
        } else {
            open(url: destination.hasPrefix("ssh://") ? destination : "ssh://" + destination)
        }
    }

    /// Any connect URL (also used by the API's /open).
    static func open(url: String) {
        if url.hasPrefix("ssh://"), SSHHandler.current == .serialTerminal {
            let rest = String(url.dropFirst(6))
            SerialTerminalBridge.ssh(rest.contains(":") ? url : rest)
            return
        }
        guard let u = URL(string: url) else { return }
        NSWorkspace.shared.open(u)
    }

    static func copy(_ s: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(s, forType: .string)
    }
}

/// Hands SSH sessions to the Serial Terminal app ("app is king": it owns the connection) through its
/// loopback API. Uses a window that is not connected yet; if every window is busy, falls back to Terminal.
enum SerialTerminalBridge {
    static let bundleID = "com.local.serialterminal"

    static func ssh(_ destination: String) {
        DispatchQueue.global(qos: .userInitiated).async {
            var port = freeWindowPort()
            if port == nil && !isRunning() {
                launch()
                for _ in 0..<16 where port == nil {
                    Thread.sleep(forTimeInterval: 0.5)
                    port = freeWindowPort()
                }
            }
            guard let p = port else {
                DispatchQueue.main.async {
                    NSWorkspace.shared.open(URL(string: destination.hasPrefix("ssh://") ? destination : "ssh://" + destination)!)
                }
                return
            }
            let body = try? JSONSerialization.data(withJSONObject: ["type": "ssh", "host": destination])
            _ = APIClient.call("POST", "/connect", body: body, port: p, timeout: 5)
            DispatchQueue.main.async {
                NSRunningApplication.runningApplications(withBundleIdentifier: bundleID).first?.activate()
            }
        }
    }

    private static func isRunning() -> Bool {
        !NSRunningApplication.runningApplications(withBundleIdentifier: bundleID).isEmpty
    }

    /// API port of a Serial Terminal window that has no connection (8765…8775).
    private static func freeWindowPort() -> UInt16? {
        for p in UInt16(8765)...UInt16(8775) {
            guard let r = APIClient.call("GET", "/status", port: p, timeout: 0.4), r.status == 200,
                  let obj = try? JSONSerialization.jsonObject(with: r.body) as? [String: Any] else { continue }
            if (obj["connected"] as? Bool) != true { return p }
        }
        return nil
    }

    private static func launch() {
        let ws = NSWorkspace.shared
        let url = ws.urlForApplication(withBundleIdentifier: bundleID)
            ?? URL(fileURLWithPath: NSHomeDirectory() + "/git/serial/SerialTerminal.app")
        guard FileManager.default.fileExists(atPath: url.path) else { return }
        let sem = DispatchSemaphore(value: 0)
        ws.openApplication(at: url, configuration: NSWorkspace.OpenConfiguration()) { _, _ in sem.signal() }
        _ = sem.wait(timeout: .now() + 5)
    }
}

/// Runs scripts/install-fast-mode.sh with administrator rights (macOS password prompt).
enum FastModeInstaller {
    static var scriptPath: String? {
        var candidates: [String] = []
        if let p = Bundle.main.path(forResource: "install-fast-mode", ofType: "sh") { candidates.append(p) }
        if let exe = Bundle.main.executableURL?.resolvingSymlinksInPath().deletingLastPathComponent() {
            candidates.append(exe.appendingPathComponent("../../../scripts/install-fast-mode.sh").standardizedFileURL.path)
        }
        candidates.append(NSHomeDirectory() + "/git/netscan/scripts/install-fast-mode.sh")
        return candidates.first { FileManager.default.fileExists(atPath: $0) }
    }

    /// Runs the script via osascript on a background thread; `done(nil)` on success, else an error message.
    static func install(done: @escaping @MainActor (String?) -> Void) {
        guard let path = scriptPath else {
            Task { @MainActor in done("install-fast-mode.sh not found") }
            return
        }
        func q(_ s: String) -> String { s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") }
        let src = "do shell script \"/bin/bash \" & quoted form of \"\(q(path))\" & \" \" & quoted form of \"\(q(NSUserName()))\" with administrator privileges"
        DispatchQueue.global(qos: .userInitiated).async {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            p.arguments = ["-e", src]
            let errPipe = Pipe()
            p.standardError = errPipe
            p.standardOutput = Pipe()
            var result: String?
            do {
                try p.run()
                p.waitUntilExit()
                if p.terminationStatus != 0 {
                    let msg = String(decoding: errPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
                    result = msg.contains("-128") ? "Cancelled" : msg.trimmingCharacters(in: .whitespacesAndNewlines)
                }
            } catch {
                result = "\(error)"
            }
            let r = result
            Task { @MainActor in done(r) }
        }
    }
}
