import SwiftUI
import NetScanKit

struct HostDetailView: View {
    let host: NetHost
    @EnvironmentObject var c: ScanController

    /// One button per way to connect (SSH, Browser, Screen Sharing, Finder…), first matching port wins.
    private var quickConnect: [(ConnectKind, OpenPort)] {
        var seen = Set<String>()
        var out: [(ConnectKind, OpenPort)] = []
        for p in host.ports {
            guard let k = ServiceCatalog.kind(for: p) else { continue }
            let key = k == .https ? ConnectKind.http.label : k.label
            if seen.insert(key + (k == .http || k == .https ? "\(p.port)" : "")).inserted { out.append((k, p)) }
        }
        return out
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                header
                if !quickConnect.isEmpty {
                    FlowButtons(items: quickConnect.map { k, p in
                        (title: k == .http || k == .https ? "\(k.label) :\(p.port)" : k.label,
                         icon: symbol(k), action: { Connector.open(p, on: host) })
                    })
                }
                portsBox
                if !host.names.isEmpty || !host.services.isEmpty { namesBox }
                actionsBox
                Text("Seen by \(host.seenBy.joined(separator: ", ")) · \(host.lastSeen.formatted(date: .omitted, time: .standard))")
                    .font(.caption2).foregroundStyle(.tertiary)
            }
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private var header: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: icon(for: host)).font(.system(size: 30)).frame(width: 40)
                .foregroundStyle(host.isSelf ? Color.accentColor : (host.isGateway ? .orange : .secondary))
            VStack(alignment: .leading, spacing: 3) {
                Text(host.name ?? host.ip.description).font(.title2.weight(.semibold)).textSelection(.enabled)
                HStack(spacing: 6) {
                    Text(host.ip.description).monospacedDigit()
                    if let m = host.mac { Text("·"); Text(m.description).font(.system(.body, design: .monospaced)) }
                }
                .foregroundStyle(.secondary).textSelection(.enabled)
                HStack(spacing: 6) {
                    if let v = host.vendor { Text(v) }
                    if let cat = host.category { Text(cat).padding(.horizontal, 6).background(Capsule().fill(.quaternary)) }
                    if host.isGateway { Text("gateway").padding(.horizontal, 6).background(Capsule().fill(.orange.opacity(0.25))) }
                    if let r = host.rttMs, r > 0 { Text(String(format: "%.0f ms", r)) }
                }
                .font(.caption).foregroundStyle(.secondary)
            }
            Spacer(minLength: 0)
            Button { c.selection = nil } label: {
                Image(systemName: "xmark.circle.fill").font(.title2).foregroundStyle(.secondary)
            }
            .buttonStyle(.plain)
            .keyboardShortcut(.cancelAction)
            .help("Close (Esc)")
        }
    }

    private var portsBox: some View {
        GroupBox {
            if host.ports.isEmpty {
                Text(c.lastResult?.portsScanned == 0 ? "Ports not scanned (hosts-only scan)" : "No open ports found")
                    .foregroundStyle(.secondary).frame(maxWidth: .infinity, alignment: .leading)
            } else {
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(host.ports) { p in
                        PortRow(port: p, host: host)
                        if p.id != host.ports.last?.id { Divider() }
                    }
                }
            }
        } label: {
            Label("Open TCP ports", systemImage: "door.left.hand.open")
        }
    }

    private var namesBox: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 4) {
                ForEach(host.names.sorted(by: { $0.key < $1.key }), id: \.key) { k, v in
                    HStack(alignment: .firstTextBaseline) {
                        Text(k).font(.caption).foregroundStyle(.secondary).frame(width: 60, alignment: .leading)
                        Text(v).textSelection(.enabled)
                    }
                }
                if !host.services.isEmpty {
                    HStack(alignment: .firstTextBaseline) {
                        Text("bonjour").font(.caption).foregroundStyle(.secondary).frame(width: 60, alignment: .leading)
                        Text(host.services.joined(separator: "  ")).font(.caption).textSelection(.enabled)
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        } label: {
            Label("Names", systemImage: "tag")
        }
    }

    private var actionItems: [(title: String, icon: String, action: () -> Void)] {
        let c = self.c, host = self.host
        var items: [(title: String, icon: String, action: () -> Void)] = [
            ("Ports 1–1024", "magnifyingglass", { c.scanHost(host, ports: "1-1024") }),
            ("All 65535 ports", "magnifyingglass.circle", { c.scanHost(host, ports: "all") }),
            ("Copy IP", "doc.on.doc", { Connector.copy(host.ip.description) }),
        ]
        if let mac = host.mac {
            items.append(("Copy MAC", "doc.on.doc", { Connector.copy(mac.description) }))
            items.append(("Wake on LAN", "power", {
                if let i = c.current { WakeOnLAN.send(mac: mac, interface: i) }
            }))
        }
        return items
    }

    private var actionsBox: some View {
        GroupBox {
            FlowButtons(items: actionItems)
                .disabled(c.scanning)
        } label: {
            Label("Actions", systemImage: "bolt.horizontal")
        }
    }

    private func symbol(_ k: ConnectKind) -> String {
        switch k {
        case .ssh, .telnet: return "terminal"
        case .http, .https: return "safari"
        case .vnc: return "display"
        case .rdp: return "pc"
        case .smb, .afp, .ftp: return "folder"
        case .rtsp: return "play.rectangle"
        }
    }
}

struct PortRow: View {
    let port: OpenPort
    let host: NetHost

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Text("\(port.port)").font(.system(.body, design: .monospaced).weight(.semibold))
                .frame(width: 52, alignment: .trailing)
            VStack(alignment: .leading, spacing: 2) {
                Text(port.service ?? "unknown")
                if let t = port.title { Text(t).font(.caption).lineLimit(2) }
                if let b = port.banner, b != port.title { Text(b).font(.caption).foregroundStyle(.secondary).lineLimit(2) }
                if let s = port.server { Text(s).font(.caption2).foregroundStyle(.tertiary) }
            }
            .textSelection(.enabled)
            Spacer(minLength: 4)
            if let k = ServiceCatalog.kind(for: port) {
                Button(k.label) { Connector.open(port, on: host) }
                    .controlSize(.small)
            }
        }
    }
}

/// Wrapping row of bordered buttons.
struct FlowButtons: View {
    let items: [(title: String, icon: String, action: () -> Void)]

    var body: some View {
        FlowLayout(spacing: 6) {
            ForEach(Array(items.enumerated()), id: \.offset) { _, item in
                Button(action: item.action) { Label(item.title, systemImage: item.icon) }
                    .buttonStyle(.bordered)
            }
        }
    }
}

struct FlowLayout: Layout {
    var spacing: CGFloat = 6

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let width = proposal.width ?? 400
        var x: CGFloat = 0, y: CGFloat = 0, row: CGFloat = 0, maxX: CGFloat = 0
        for s in subviews {
            let size = s.sizeThatFits(.unspecified)
            if x > 0 && x + size.width > width { x = 0; y += row + spacing; row = 0 }
            x += size.width + spacing
            maxX = max(maxX, x)
            row = max(row, size.height)
        }
        return CGSize(width: min(maxX, width), height: y + row)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var x = bounds.minX, y = bounds.minY, row: CGFloat = 0
        for s in subviews {
            let size = s.sizeThatFits(.unspecified)
            if x > bounds.minX && x + size.width > bounds.maxX { x = bounds.minX; y += row + spacing; row = 0 }
            s.place(at: CGPoint(x: x, y: y), proposal: ProposedViewSize(size))
            x += size.width + spacing
            row = max(row, size.height)
        }
    }
}

struct HostActionsMenu: View {
    let host: NetHost
    @EnvironmentObject var c: ScanController

    var body: some View {
        ForEach(host.ports) { p in
            if let k = ServiceCatalog.kind(for: p) {
                Button("\(k.label) — port \(p.port)") { Connector.open(p, on: host) }
            }
        }
        if !host.ports.isEmpty { Divider() }
        Button("Scan ports 1–1024") { c.scanHost(host, ports: "1-1024") }.disabled(c.scanning)
        Button("Scan all ports") { c.scanHost(host, ports: "all") }.disabled(c.scanning)
        Divider()
        Button("Copy IP") { Connector.copy(host.ip.description) }
        if let m = host.mac { Button("Copy MAC") { Connector.copy(m.description) } }
    }
}
