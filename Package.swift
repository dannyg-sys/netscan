// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "NetScan",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(name: "NetScanKit", targets: ["NetScanKit"]),
        .executable(name: "netscan", targets: ["netscan"]),
        .executable(name: "NetScanner", targets: ["NetScanner"]),
    ],
    targets: [
        // Low-level Darwin plumbing (BPF ioctls, routing sysctls, kqueue connect scanner).
        .target(name: "CNetScan", path: "Sources/CNetScan"),
        // Scan engine, API service — shared by the CLI/MCP and the app.
        .target(
            name: "NetScanKit",
            dependencies: ["CNetScan"],
            path: "Sources/NetScanKit",
            linkerSettings: [.linkedFramework("SystemConfiguration")]
        ),
        // CLI: human / --json output, `serve` (HTTP API) and `mcp` (stdio MCP server).
        .executableTarget(name: "netscan", dependencies: ["NetScanKit"], path: "Sources/netscan"),
        // SwiftUI app.
        .executableTarget(name: "NetScanner", dependencies: ["NetScanKit"], path: "Sources/NetScanner"),
    ]
)
