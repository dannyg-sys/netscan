import SwiftUI
import AppKit
import NetScanKit

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)        // also when launched as a bare binary (swift run)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}

@main
struct NetScannerApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @StateObject private var controller = ScanController()

    var body: some Scene {
        Window("Net Scanner", id: "main") {
            ContentView()
                .environmentObject(controller)
                .frame(minWidth: 980, minHeight: 560)
        }
        .commands {
            CommandGroup(replacing: .newItem) {}
            // One owner per shortcut, never disabled (a stale disabled state killed ⌘R); scan()/stop() guard themselves.
            CommandMenu("Scan") {
                Button("Scan Network") { controller.scan() }.keyboardShortcut("r", modifiers: .command)
                Button("Stop Scan") { controller.stop() }.keyboardShortcut(".", modifiers: .command)
                Divider()
                Button("Refresh Interfaces") { controller.refreshInterfaces() }.keyboardShortcut("i", modifiers: [.command, .shift])
            }
        }

        Settings {
            SettingsView().environmentObject(controller)
        }
    }
}

struct SettingsView: View {
    @EnvironmentObject var c: ScanController
    @AppStorage("sshUser") private var sshUser = ""
    @AppStorage("sshHandler") private var sshHandler = "system"
    @AppStorage("rate") private var rate = 8000
    @AppStorage("timeoutMs") private var timeoutMs = 700
    @AppStorage("names") private var names = true
    @AppStorage("banners") private var banners = true
    @AppStorage("forceConnect") private var forceConnect = false
    @AppStorage("apiPort") private var apiPort = Int(NetScanService.defaultPort)

    var body: some View {
        Form {
            Section("Connecting") {
                TextField("Default SSH user", text: $sshUser, prompt: Text("none — use ~/.ssh/config"))
                Picker("Open SSH in", selection: $sshHandler) {
                    Text("Terminal (ssh:// handler)").tag("system")
                    Text("Serial Terminal app").tag("serialTerminal")
                }
                Text("Hosts whose IP is a HostName in ~/.ssh/config open as that alias.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section("Scanning") {
                Toggle("Resolve names (Bonjour, NetBIOS, DNS)", isOn: $names)
                Toggle("Identify services (banners, web titles)", isOn: $banners)
                Toggle("Always use connect scan (ignore fast mode)", isOn: $forceConnect)
                Stepper("SYN rate: \(rate) packets/s", value: $rate, in: 500...100_000, step: 500)
                Stepper("Connect timeout: \(timeoutMs) ms", value: $timeoutMs, in: 100...5000, step: 100)
            }
            Section("API for AI tools") {
                TextField("Loopback port", value: $apiPort, format: .number.grouping(.never))
                HStack {
                    Text(c.apiStatus).font(.caption).foregroundStyle(.secondary)
                    Spacer()
                    Button("Restart API") { c.startAPI() }
                }
            }
        }
        .formStyle(.grouped)
        .frame(width: 460)
        .padding()
    }
}
