import SwiftUI
import AppKit
import NetScanKit

enum PortPreset: String, CaseIterable, Identifiable {
    case none = "Hosts only", quick = "Quick ports", wellKnown = "Ports 1–1024", all = "All 65535", custom = "Custom…"
    var id: String { rawValue }
    var spec: String? {
        switch self {
        case .none: return "none"
        case .quick: return "quick"
        case .wellKnown: return "1-1024"
        case .all: return "all"
        case .custom: return nil
        }
    }
}

/// Coalesces scan events from worker threads into ~8 UI updates per second.
final class EventBuffer: @unchecked Sendable {
    private let lock = NSLock()
    private var hosts: [UInt32: NetHost] = [:]
    private var phase: String?
    private var progress: (Int, Int)?
    private var scheduled = false
    var flush: (([NetHost], String?, (Int, Int)?) -> Void)?

    func push(_ e: ScanEvent) {
        lock.lock()
        switch e {
        case .host(let h): hosts[h.ip.value] = h
        case .phase(let p): phase = p
        case .progress(let d, let t): progress = (d, t)
        case .note: break
        }
        let schedule = !scheduled
        scheduled = true
        lock.unlock()
        if schedule { DispatchQueue.main.asyncAfter(deadline: .now() + 0.12) { self.drain() } }
    }

    private func drain() {
        lock.lock()
        let h = Array(hosts.values), p = phase, pr = progress
        hosts = [:]; phase = nil; progress = nil; scheduled = false
        lock.unlock()
        flush?(h, p, pr)
    }
}

@MainActor
final class ScanController: ObservableObject {
    @Published var interfaces: [NetInterface] = []
    @Published var selectedInterface: String? {
        didSet { if oldValue != selectedInterface { showSaved() } }
    }
    @Published var hosts: [NetHost] = []
    @Published var selection: IPv4Address?
    @Published var stale = Set<IPv4Address>()
    @Published var scanning = false
    @Published var phase = "Ready"
    @Published var progress: Double?
    @Published var fastMode = NetScanEngine.fastModeAvailable
    @Published var lastResult: ScanResult?
    @Published var errorMessage: String?
    @Published var targets = ""
    @Published var preset: PortPreset = .quick
    @Published var customPorts = "22,80,443,8000-8100"
    @Published var apiStatus = ""
    @Published var search = ""
    @Published var installingFastMode = false
    @Published var fastModeMessage: String?

    let service = NetScanService()
    private var server: APIServer?
    private var monitor: InterfaceMonitor?
    private let buffer = EventBuffer()
    private var mergePorts: Set<UInt16>?      // set during targeted (no-discovery) scans
    private var startedAt = Date()

    var current: NetInterface? { interfaces.first { $0.name == selectedInterface } }
    var selectedHost: NetHost? { hosts.first { $0.ip == selection } }

    init() {
        interfaces = NetInterface.all()
        if let last = service.last, interfaces.contains(where: { $0.name == last.interface.name }) {
            selectedInterface = last.interface.name
        } else {
            selectedInterface = interfaces.first?.name
        }
        showSaved()
        buffer.flush = { [weak self] h, p, pr in self?.apply(h, p, pr) }
        let buffer = self.buffer
        service.onEvent = { e in buffer.push(e) }
        service.onStart = { [weak self] req, iface in
            let discover = req.discover ?? true
            let ports = (try? PortSpec.parse(req.ports ?? (discover ? "quick" : "1-1024"))) ?? []
            let targets = req.targets.flatMap { $0.isEmpty ? nil : try? TargetSpec.parse($0) }.map(Set.init)
            DispatchQueue.main.async {
                self?.started(iface: iface, discover: discover, targets: targets, ports: ports)
            }
        }
        service.onFinish = { [weak self] r in DispatchQueue.main.async { self?.finished(r) } }
        service.openURL = { url in
            DispatchQueue.main.async { Connector.open(url: url) }
            return true
        }
        startAPI()
        monitor = InterfaceMonitor { [weak self] in self?.refreshInterfaces() }
    }

    // MARK: Interfaces / API

    /// Called by the ↻ button and automatically by the interface monitor.
    func refreshInterfaces() {
        let oldNet = current?.network
        interfaces = NetInterface.all()
        fastMode = NetScanEngine.fastModeAvailable
        guard !scanning else { return }
        if current == nil {
            selectedInterface = interfaces.first?.name          // selected one went away → didSet shows the new list
        } else if current?.network != oldNet {
            showSaved()                                         // same interface, new network (e.g. other Wi-Fi)
        }
    }

    /// Each interface shows the saved inventory of its own network.
    func showSaved() {
        selection = nil
        stale = []
        guard let i = current else { hosts = []; lastResult = nil; return }
        let net = i.network.description
        if let r = (service.last?.network == net ? service.last : nil) ?? ScanStore.load(network: net) {
            lastResult = r
            hosts = r.hosts
            phase = "\(i.displayName) \(net) — last scan \(r.finishedAt.formatted(date: .abbreviated, time: .shortened)), \(r.mode)"
        } else {
            lastResult = nil
            hosts = []
            phase = "\(i.displayName) \(net) — not scanned yet"
        }
    }

    func startAPI() {
        server?.stop()
        let port = UInt16(UserDefaults.standard.integer(forKey: "apiPort")).nonZero ?? NetScanService.defaultPort
        let s = APIServer(service: service, port: port)
        do {
            try s.start()
            server = s
            apiStatus = "API 127.0.0.1:\(port)"
        } catch {
            apiStatus = "API off (\(error.localizedDescription))"
        }
    }

    // MARK: Scanning

    private func baseRequest() -> ScanRequest {
        let d = UserDefaults.standard
        var req = ScanRequest()
        req.interface = selectedInterface
        req.names = d.object(forKey: "names") as? Bool ?? true
        req.banners = d.object(forKey: "banners") as? Bool ?? true
        req.connect = d.bool(forKey: "forceConnect")
        if d.integer(forKey: "rate") > 0 { req.rate = d.integer(forKey: "rate") }
        if d.integer(forKey: "timeoutMs") > 0 { req.timeoutMs = d.integer(forKey: "timeoutMs") }
        let user = d.string(forKey: "sshUser") ?? ""
        req.sshUser = user.isEmpty ? nil : user
        return req
    }

    func scan() {
        var req = baseRequest()
        let t = targets.trimmingCharacters(in: .whitespaces)
        req.targets = t.isEmpty ? nil : t
        req.ports = preset.spec ?? customPorts
        run(req)
    }

    func scanHost(_ host: NetHost, ports: String) {
        var req = baseRequest()
        req.interface = NetInterface.route(to: host.ip)?.name ?? selectedInterface
        req.targets = host.ip.description
        req.discover = false
        req.names = false
        req.ports = ports
        run(req)
    }

    private func run(_ req: ScanRequest) {
        guard !scanning else { return }
        errorMessage = nil
        scanning = true
        phase = "Starting…"
        let service = self.service
        Task.detached(priority: .userInitiated) {
            do { _ = try service.scan(req) } catch {
                await MainActor.run {
                    self.errorMessage = "\(error)"
                    self.scanning = false
                    self.phase = "Error"
                }
            }
        }
    }

    func stop() { service.cancel() }

    private func started(iface: NetInterface, discover: Bool, targets: Set<IPv4Address>?, ports: [UInt16]) {
        let keepSelection = selection
        if iface.name != selectedInterface { selectedInterface = iface.name }   // shows that network's inventory
        selection = keepSelection
        scanning = true
        progress = nil
        startedAt = Date()
        if let targets {
            // Range / single-host scans update the inventory instead of replacing it.
            mergePorts = Set(ports)
            stale = discover ? Set(hosts.map(\.ip)).intersection(targets) : []
        } else {
            mergePorts = nil
            stale = Set(hosts.map(\.ip))
        }
    }

    private func apply(_ updates: [NetHost], _ p: String?, _ pr: (Int, Int)?) {
        if let p { phase = p }
        if let pr, pr.1 > 0 { progress = Double(pr.0) / Double(pr.1) }
        guard !updates.isEmpty else { return }
        var byIP = Dictionary(uniqueKeysWithValues: hosts.map { ($0.ip, $0) })
        for var h in updates {
            if let old = byIP[h.ip] {
                if h.name == nil { h.name = old.name }
                if h.vendor == nil { h.vendor = old.vendor }
                if h.category == nil { h.category = old.category }
                if let scanned = mergePorts {
                    let keep = old.ports.filter { !scanned.contains($0.port) }
                    h.ports = (keep + h.ports).sorted { $0.port < $1.port }
                    h.names = old.names.merging(h.names) { _, new in new }
                    h.services = old.services
                }
            }
            byIP[h.ip] = h
            stale.remove(h.ip)
        }
        hosts = byIP.values.sorted { $0.ip < $1.ip }
    }

    private func finished(_ r: ScanResult) {
        scanning = false
        progress = nil
        lastResult = r
        hosts = r.hosts
        stale = []
        mergePorts = nil
        fastMode = NetScanEngine.fastModeAvailable
        let secs = String(format: "%.1f", r.duration)
        phase = "\(r.cancelled ? "Cancelled" : "Done") in \(secs)s — \(r.mode)" + (r.notes.isEmpty ? "" : " · " + r.notes.joined(separator: " · "))
    }

    // MARK: Fast mode

    /// Runs the installer off the main thread (the password dialog would otherwise freeze the window).
    func enableFastMode(done: @escaping @MainActor (Bool) -> Void) {
        installingFastMode = true
        fastModeMessage = nil
        FastModeInstaller.install { [weak self] err in
            guard let self else { return }
            self.installingFastMode = false
            if let err {
                self.fastModeMessage = err == "Cancelled" ? nil : err
                done(false)
                return
            }
            self.fastMode = NetScanEngine.fastModeAvailable
            if self.fastMode {
                done(true)
            } else {
                self.fastModeMessage = "Installed. If fast mode stays off, log out and back in (new group membership)."
                done(false)
            }
        }
    }
}

extension UInt16 {
    var nonZero: UInt16? { self == 0 ? nil : self }
}

extension NetHost {
    var sortName: String { name ?? "" }
    var sortVendor: String { vendor ?? "" }
    var portsText: String { ports.map { String($0.port) }.joined(separator: " ") }
}
