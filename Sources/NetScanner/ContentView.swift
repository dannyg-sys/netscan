import SwiftUI
import NetScanKit

struct ContentView: View {
    @EnvironmentObject var c: ScanController
    @State private var sortOrder = [KeyPathComparator(\NetHost.ip)]
    @State private var showFastMode = false

    var filtered: [NetHost] {
        let q = c.search.trimmingCharacters(in: .whitespaces).lowercased()
        let list = q.isEmpty ? c.hosts : c.hosts.filter { h in
            [h.ip.description, h.name ?? "", h.vendor ?? "", h.mac?.description ?? "", h.category ?? "", h.portsText]
                .contains { $0.lowercased().contains(q) }
                || h.ports.contains { ($0.service ?? "").contains(q) || ($0.title ?? "").lowercased().contains(q) }
        }
        return list.sorted(using: sortOrder)
    }

    var body: some View {
        VStack(spacing: 0) {
            InterfaceBar()
            Divider()
            HSplitView {
                hostTable
                    .frame(minWidth: 560)
                    .overlay {
                        if c.hosts.isEmpty && !c.scanning {
                            VStack(spacing: 8) {
                                Image(systemName: "network").font(.system(size: 40)).foregroundStyle(.tertiary)
                                Text("\(c.current?.displayName ?? "This network") has not been scanned yet — press Scan (⌘R)")
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                if let h = c.selectedHost {
                    HostDetailView(host: h)
                        .frame(minWidth: 340, idealWidth: 400)
                }
            }
            Divider()
            StatusBar()
        }
        .searchable(text: $c.search, placement: .toolbar, prompt: "Filter hosts, ports, vendors")
        .toolbar { toolbar }
        .sheet(isPresented: $showFastMode) { FastModeSheet().environmentObject(c) }
        .alert("Net Scanner", isPresented: Binding(get: { c.errorMessage != nil }, set: { if !$0 { c.errorMessage = nil } })) {
            Button("OK") { c.errorMessage = nil }
        } message: { Text(c.errorMessage ?? "") }
    }

    private var hostTable: some View {
        Table(filtered, selection: $c.selection, sortOrder: $sortOrder) {
            TableColumn("") { h in
                Image(systemName: icon(for: h))
                    .foregroundStyle(h.isSelf ? Color.accentColor : (h.isGateway ? .orange : .secondary))
                    .help(h.category ?? "")
            }
            .width(22)
            TableColumn("IP", value: \.ip) { h in
                Text(h.ip.description).monospacedDigit()
                    .foregroundStyle(c.stale.contains(h.ip) ? .tertiary : .primary)
            }
            .width(min: 100, ideal: 115)
            TableColumn("Name", value: \.sortName) { h in
                Text(h.name ?? "").foregroundStyle(c.stale.contains(h.ip) ? .tertiary : .primary)
            }
            .width(min: 120, ideal: 190)
            TableColumn("Vendor", value: \.sortVendor) { h in
                Text(h.vendor ?? "").foregroundStyle(.secondary)
            }
            .width(min: 90, ideal: 150)
            TableColumn("MAC") { h in
                Text(h.mac?.description ?? "").font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary)
            }
            .width(min: 100, ideal: 120)
            TableColumn("Open ports") { h in
                Text(h.portsText).font(.system(.callout, design: .monospaced))
            }
            .width(min: 80, ideal: 160)
        }
        .contextMenu(forSelectionType: IPv4Address.self) { ips in
            if let ip = ips.first, let h = c.hosts.first(where: { $0.ip == ip }) {
                HostActionsMenu(host: h)
            }
        } primaryAction: { ips in
            // Double-click: open the most useful service (web UI first, then SSH, then anything).
            guard let ip = ips.first, let h = c.hosts.first(where: { $0.ip == ip }) else { return }
            let order: [ConnectKind] = [.https, .http, .ssh, .vnc, .smb, .rdp]
            let best = order.lazy.compactMap { k in h.ports.first { ServiceCatalog.kind(for: $0) == k } }.first
            if let p = best { Connector.open(p, on: h) }
        }
    }

    @ToolbarContentBuilder
    private var toolbar: some ToolbarContent {
        ToolbarItemGroup(placement: .navigation) {
            Button { showFastMode.toggle() } label: {
                Label(c.fastMode ? "Fast" : "Connect mode", systemImage: c.fastMode ? "bolt.fill" : "tortoise")
                    .labelStyle(.titleAndIcon)
                    .foregroundStyle(c.fastMode ? .green : .orange)
            }
            .help(c.fastMode ? "Fast mode: ARP sweep + stateless SYN scan" : "Connect-scan mode — click to enable fast mode")
        }
        ToolbarItemGroup(placement: .primaryAction) {
            TextField("Range (optional)", text: $c.targets)
                .frame(width: 170)
                .help("Empty = whole subnet. 192.168.1.0/24, 192.168.1.10-50, 10.0.0.5,10.0.0.9")
            Picker("Ports", selection: $c.preset) {
                ForEach(PortPreset.allCases) { Text($0.rawValue).tag($0) }
            }
            .frame(width: 140)
            if c.preset == .custom {
                TextField("22,80,8000-8100", text: $c.customPorts).frame(width: 140)
            }
            if c.scanning {
                Button { c.stop() } label: { Label("Stop", systemImage: "stop.fill").labelStyle(.titleAndIcon) }
            } else {
                Button { c.scan() } label: {
                    Label("Scan \(c.current?.name ?? "")", systemImage: "dot.radiowaves.right").labelStyle(.titleAndIcon)
                }
                .disabled(c.current == nil)
                .help("Scan the selected network (or the Range, if filled in) — ⌘R")
            }
        }
    }
}

func icon(for h: NetHost) -> String {
    switch h.category {
    case "this-mac": return "laptopcomputer"
    case "router": return "wifi.router"
    case "printer": return "printer"
    case "media": return "tv"
    case "apple-device": return "iphone"
    case "camera": return "web.camera"
    case "computer": return "desktopcomputer"
    case "server": return "server.rack"
    case "iot": return "sensor"
    case "industrial": return "gearshape.2"
    default: return h.ports.isEmpty ? "circle.dashed" : "circle.fill"
    }
}

func icon(for kind: NetInterface.Kind) -> String {
    switch kind {
    case .wifi: return "wifi"
    case .ethernet: return "cable.connector"
    case .usb: return "cable.connector.horizontal"
    case .thunderbolt: return "bolt.horizontal"
    case .bluetooth: return "antenna.radiowaves.left.and.right"
    case .iphone: return "iphone"
    case .bridge: return "point.3.connected.trianglepath.dotted"
    case .sharing: return "square.and.arrow.up.on.square"
    case .vm: return "shippingbox"
    case .vpn: return "lock.shield"
    case .other: return "network"
    }
}

struct InterfaceBar: View {
    @EnvironmentObject var c: ScanController

    var body: some View {
        HStack(spacing: 8) {
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 8) {
                    ForEach(c.interfaces) { i in
                        let selected = i.name == c.selectedInterface
                        Button { c.selectedInterface = i.name } label: {
                            HStack(spacing: 8) {
                                Image(systemName: icon(for: i.kind)).font(.title3).frame(width: 22)
                                VStack(alignment: .leading, spacing: 1) {
                                    HStack(spacing: 4) {
                                        Text(title(i)).font(.callout.weight(.semibold))
                                        if !i.layer2 { Text("L3").font(.caption2).foregroundStyle(.secondary) }
                                    }
                                    Text("\(i.name) · \(i.address.description)/\(i.prefix)" + (i.hasLink ? "" : " · no link"))
                                        .font(.caption).foregroundStyle(.secondary).monospacedDigit()
                                }
                            }
                            .opacity(i.hasLink ? 1 : 0.45)
                            .padding(.horizontal, 12).padding(.vertical, 6)
                            .background(RoundedRectangle(cornerRadius: 9)
                                .fill(selected ? Color.accentColor.opacity(0.18) : Color.secondary.opacity(0.08)))
                            .overlay(RoundedRectangle(cornerRadius: 9)
                                .stroke(selected ? Color.accentColor : .clear, lineWidth: 1.5))
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .disabled(c.scanning)
                        .help(tooltip(i))
                    }
                }
                .padding(.horizontal, 10).padding(.vertical, 8)
            }
            Button { c.refreshInterfaces() } label: { Image(systemName: "arrow.clockwise") }
                .buttonStyle(.borderless)
                .help("Re-read the network interfaces (they also update by themselves). ⇧⌘I")
                .padding(.trailing, 10)
        }
    }

    private func title(_ i: NetInterface) -> String {
        guard i.kind == .vm, let app = Self.vmApp() else { return i.displayName }
        return "\(app) VMs"
    }

    private func tooltip(_ i: NetInterface) -> String {
        var t: String
        switch i.kind {
        case .sharing: t = "Internet Sharing: this Mac shares its connection to devices on these ports."
        case .vm: t = "Virtual network for containers / VMs running on this Mac."
        case .thunderbolt where i.name.hasPrefix("bridge"): t = "Thunderbolt Bridge: Mac-to-Mac network over a Thunderbolt cable."
        default: t = i.displayName
        }
        if let m = i.members, !m.isEmpty { t += "\nPorts: " + m.joined(separator: ", ") }
        t += "\nGateway \(i.gateway?.description ?? "–") · MAC \(i.mac?.description ?? "–")"
        if !i.hasLink { t += "\nNo link right now (no cable / nothing connected)." }
        return t
    }

    /// Which VM / container app owns the vmenet bridge, for a friendlier label.
    static func vmApp() -> String? {
        let known = ["dev.kdrag0n.MacVirt": "OrbStack", "com.docker.docker": "Docker", "com.utmapp.UTM": "UTM",
                     "com.parallels.desktop.console": "Parallels", "com.vmware.fusion": "VMware"]
        for app in NSWorkspace.shared.runningApplications {
            if let id = app.bundleIdentifier, let name = known[id] { return name }
        }
        return nil
    }
}

struct StatusBar: View {
    @EnvironmentObject var c: ScanController

    var body: some View {
        HStack(spacing: 10) {
            if c.scanning {
                if let p = c.progress {
                    ProgressView(value: p).frame(width: 120)
                } else {
                    ProgressView().controlSize(.small)
                }
            }
            Text(c.phase).lineLimit(1).truncationMode(.tail)
            Spacer()
            let open = c.hosts.reduce(0) { $0 + $1.ports.count }
            Text("\(c.hosts.count) hosts · \(open) open ports").monospacedDigit()
            Text(c.apiStatus).foregroundStyle(.secondary)
        }
        .font(.caption)
        .padding(.horizontal, 10).padding(.vertical, 5)
    }
}

/// A sheet, not a popover: NSPopover's animated resize crashed while SwiftUI re-measured the wrapping text.
struct FastModeSheet: View {
    @EnvironmentObject var c: ScanController
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label(c.fastMode ? "Fast mode is on" : "Fast mode is off",
                  systemImage: c.fastMode ? "bolt.fill" : "tortoise")
                .font(.headline)
                .foregroundStyle(c.fastMode ? .green : .orange)
            Text(c.fastMode
                 ? "Hosts are found with a raw ARP sweep and ports with a stateless SYN scan (no waiting per connection)."
                 : "Scanning uses ordinary connect() calls. Fast mode (raw ARP sweep + stateless SYN scan) needs read/write access to /dev/bpf*, which macOS gives only to root.")
            if !c.fastMode {
                Text("Enabling asks for your Mac password once. It installs a small LaunchDaemon that opens /dev/bpf* to the group access_bpf at boot and adds you to it (same as Wireshark). Any program you run can then capture packets. Undo with scripts/uninstall-fast-mode.sh.")
                    .font(.callout).foregroundStyle(.secondary)
            }
            if let m = c.fastModeMessage {
                Text(m).font(.callout).foregroundStyle(.red)
            }
            HStack {
                Spacer()
                Button("Close") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                if !c.fastMode {
                    Button(c.installingFastMode ? "Waiting for password…" : "Enable fast mode…") {
                        c.enableFastMode { ok in if ok { dismiss() } }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(c.installingFastMode)
                }
            }
        }
        .padding(20)
        .frame(width: 460, alignment: .leading)
        .onAppear { c.fastModeMessage = nil }
    }
}
