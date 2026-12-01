import Foundation

/// How a service can be opened from the Mac.
public enum ConnectKind: String, Codable, Sendable {
    case ssh, http, https, vnc, rdp, smb, afp, ftp, telnet, rtsp

    public var label: String {
        switch self {
        case .ssh: return "SSH"
        case .http, .https: return "Browser"
        case .vnc: return "Screen Sharing"
        case .rdp: return "Remote Desktop"
        case .smb, .afp: return "Finder"
        case .ftp: return "FTP"
        case .telnet: return "Telnet"
        case .rtsp: return "Stream"
        }
    }
}

public enum ServiceCatalog {
    /// Well-known TCP ports seen on LANs (IANA assignments + common appliance ports).
    public static let names: [UInt16: String] = [
        20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 69: "tftp",
        80: "http", 81: "http-alt", 88: "kerberos", 102: "s7comm", 110: "pop3", 111: "rpcbind",
        135: "msrpc", 139: "netbios-ssn", 143: "imap", 161: "snmp", 179: "bgp", 389: "ldap",
        443: "https", 445: "smb", 465: "smtps", 502: "modbus", 515: "lpd", 548: "afp", 554: "rtsp",
        587: "submission", 631: "ipp", 636: "ldaps", 873: "rsync", 902: "vmware", 990: "ftps",
        993: "imaps", 995: "pop3s", 1080: "socks", 1194: "openvpn", 1433: "mssql", 1521: "oracle",
        1723: "pptp", 1883: "mqtt", 1900: "upnp", 2049: "nfs", 2082: "cpanel", 2083: "cpanel-ssl",
        2222: "ssh-alt", 2375: "docker", 2376: "docker-tls", 3000: "http-dev", 3128: "squid",
        3306: "mysql", 3389: "rdp", 3478: "stun", 3689: "daap", 4000: "http-alt", 4443: "https-alt",
        4840: "opc-ua", 5000: "upnp/http", 5001: "https-alt", 5060: "sip", 5222: "xmpp",
        5357: "wsd", 5432: "postgresql", 5555: "adb", 5601: "kibana", 5672: "amqp",
        5900: "vnc", 5901: "vnc-1", 5985: "winrm", 5986: "winrm-tls", 6379: "redis",
        6443: "kubernetes", 6667: "irc", 7000: "airplay", 7080: "http-alt", 7443: "https-alt",
        7547: "tr-069", 8000: "http-alt", 8006: "proxmox", 8008: "http-alt", 8009: "ajp/cast",
        8069: "odoo", 8072: "odoo-longpoll", 8080: "http-proxy", 8081: "http-alt", 8086: "influxdb",
        8088: "http-alt", 8123: "home-assistant", 8200: "http-alt", 8291: "winbox", 8443: "https-alt",
        8554: "rtsp-alt", 8728: "mikrotik-api", 8834: "nessus", 8883: "mqtt-tls", 8888: "http-alt",
        9000: "http-alt", 9001: "http-alt", 9090: "cockpit/prometheus", 9091: "transmission",
        9100: "jetdirect", 9200: "elasticsearch", 9443: "https-alt", 10000: "webmin",
        11211: "memcached", 20000: "dnp3", 27017: "mongodb", 32400: "plex", 44818: "ethernet-ip",
        49152: "upnp", 62078: "iphone-sync",
    ]

    /// Default "quick" port list.
    public static let quickPorts: [UInt16] = names.keys.filter { $0 != 20 }.sorted()

    /// Plain HTTP: send a request right away instead of waiting for a greeting.
    static let httpPorts: Set<UInt16> = [80, 81, 591, 631, 3000, 4000, 5000, 7000, 7080, 8000, 8008, 8069, 8080,
                                         8081, 8086, 8088, 8123, 8200, 8888, 9000, 9001, 9090, 9091, 9200,
                                         10000, 32400, 5601]
    /// TLS web ports.
    static let tlsPorts: Set<UInt16> = [443, 2083, 4443, 5001, 5986, 6443, 7443, 8006, 8443, 8834, 9443, 10443]
    /// Never send probe bytes here: raw printers print them, industrial controllers may misbehave.
    static let noTouch: Set<UInt16> = [9100, 9101, 9102, 515, 502, 102, 44818, 20000, 2404, 4840, 47808]

    public static func name(for port: UInt16) -> String? { names[port] }

    public static func kind(for p: OpenPort) -> ConnectKind? {
        if let b = p.banner?.uppercased() {
            if b.hasPrefix("SSH-") { return .ssh }
            if b.hasPrefix("RFB ") { return .vnc }
        }
        if p.tls == true || tlsPorts.contains(p.port) { return .https }
        if p.server != nil || p.title != nil || httpPorts.contains(p.port) { return .http }
        switch p.port {
        case 22, 2222: return .ssh
        case 23: return .telnet
        case 21: return .ftp
        case 5900...5909: return .vnc
        case 3389: return .rdp
        case 139, 445: return .smb
        case 548: return .afp
        case 554, 8554: return .rtsp
        default: return nil
        }
    }

    /// Connect URL for a port. `sshTarget` is an ~/.ssh/config alias or "user@" prefix source.
    public static func url(ip: IPv4Address, port p: OpenPort, sshAlias: String? = nil, sshUser: String? = nil) -> String? {
        guard let kind = kind(for: p) else { return nil }
        let h = ip.description
        switch kind {
        case .ssh:
            if let a = sshAlias, p.port == 22 { return "ssh://\(a)" }
            let user = (sshUser?.isEmpty == false) ? "\(sshUser!)@" : ""
            return "ssh://\(user)\(h)" + (p.port == 22 ? "" : ":\(p.port)")
        case .http: return "http://\(h)" + (p.port == 80 ? "" : ":\(p.port)") + "/"
        case .https: return "https://\(h)" + (p.port == 443 ? "" : ":\(p.port)") + "/"
        case .vnc: return "vnc://\(h):\(p.port)"
        case .rdp: return "rdp://full%20address=s:\(h):\(p.port)"
        case .smb: return "smb://\(h)"
        case .afp: return "afp://\(h)"
        case .ftp: return "ftp://\(h)" + (p.port == 21 ? "" : ":\(p.port)")
        case .telnet: return "telnet://\(h)" + (p.port == 23 ? "" : ":\(p.port)")
        case .rtsp: return "rtsp://\(h):\(p.port)/"
        }
    }
}
