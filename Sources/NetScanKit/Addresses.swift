import Foundation
import Darwin

// MARK: - IPv4

public struct IPv4Address: Hashable, Comparable, Codable, CustomStringConvertible, Sendable {
    /// Host byte order.
    public var value: UInt32

    public init(_ value: UInt32) { self.value = value }

    public init?(_ string: String) {
        var a = in_addr()
        guard inet_pton(AF_INET, string.trimmingCharacters(in: .whitespaces), &a) == 1 else { return nil }
        value = UInt32(bigEndian: a.s_addr)
    }

    public var description: String {
        "\(value >> 24).\((value >> 16) & 255).\((value >> 8) & 255).\(value & 255)"
    }

    public var bytes: [UInt8] {
        [UInt8(value >> 24), UInt8((value >> 16) & 255), UInt8((value >> 8) & 255), UInt8(value & 255)]
    }

    /// "4.3.2.1.in-addr.arpa" for reverse lookups.
    public var reversePointer: String {
        "\(value & 255).\((value >> 8) & 255).\((value >> 16) & 255).\(value >> 24).in-addr.arpa"
    }

    public static func < (l: IPv4Address, r: IPv4Address) -> Bool { l.value < r.value }

    public init(from decoder: Decoder) throws {
        let s = try decoder.singleValueContainer().decode(String.self)
        guard let v = IPv4Address(s) else {
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "bad IPv4 \(s)"))
        }
        self = v
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(description)
    }
}

public struct IPv4Network: Hashable, Codable, CustomStringConvertible, Sendable {
    public let address: IPv4Address   // network address
    public let prefix: Int

    public init(address: IPv4Address, prefix: Int) {
        let p = max(0, min(32, prefix))
        self.prefix = p
        let m: UInt32 = p == 0 ? 0 : UInt32.max << UInt32(32 - p)
        self.address = IPv4Address(address.value & m)
    }

    public var mask: UInt32 { prefix == 0 ? 0 : UInt32.max << UInt32(32 - prefix) }
    public var broadcast: IPv4Address { IPv4Address(address.value | ~mask) }
    public var description: String { "\(address)/\(prefix)" }
    public var size: Int { prefix >= 31 ? (1 << (32 - prefix)) : (1 << (32 - prefix)) - 2 }

    public func contains(_ ip: IPv4Address) -> Bool { ip.value & mask == address.value }

    /// Usable host addresses (network and broadcast excluded for /0–/30).
    public var hosts: [IPv4Address] {
        if prefix >= 31 { return (address.value...broadcast.value).map(IPv4Address.init) }
        guard broadcast.value > address.value + 1 else { return [] }
        return ((address.value + 1)...(broadcast.value - 1)).map(IPv4Address.init)
    }
}

// MARK: - MAC

public struct MACAddress: Hashable, Codable, CustomStringConvertible, Sendable {
    public let bytes: [UInt8]

    public init(bytes: [UInt8]) { self.bytes = Array(bytes.prefix(6)) + Array(repeating: 0, count: max(0, 6 - bytes.count)) }

    public init?(_ string: String) {
        let parts = string.split(whereSeparator: { $0 == ":" || $0 == "-" || $0 == "." })
        var b: [UInt8] = []
        if parts.count == 6 {
            for p in parts { guard let v = UInt8(p, radix: 16) else { return nil }; b.append(v) }
        } else {
            let hex = string.filter(\.isHexDigit)
            guard hex.count == 12 else { return nil }
            var i = hex.startIndex
            while i < hex.endIndex {
                let j = hex.index(i, offsetBy: 2)
                guard let v = UInt8(hex[i..<j], radix: 16) else { return nil }
                b.append(v); i = j
            }
        }
        bytes = b
    }

    public var description: String { bytes.map { String(format: "%02x", $0) }.joined(separator: ":") }
    public var oui: UInt32 { UInt32(bytes[0]) << 16 | UInt32(bytes[1]) << 8 | UInt32(bytes[2]) }
    /// Locally administered (randomised "private Wi-Fi address", VMs, containers).
    public var isLocallyAdministered: Bool { bytes[0] & 0x02 != 0 }
    public var isBroadcast: Bool { bytes.allSatisfy { $0 == 0xff } }
    public var isZero: Bool { bytes.allSatisfy { $0 == 0 } }

    public init(from decoder: Decoder) throws {
        let s = try decoder.singleValueContainer().decode(String.self)
        guard let v = MACAddress(s) else {
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "bad MAC \(s)"))
        }
        self = v
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(description)
    }
}
