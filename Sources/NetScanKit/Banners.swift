import Foundation
import Darwin
import CNetScan

/// Light service identification: greeting banners (SSH, FTP, SMTP…) and HTTP(S) title / Server header.
enum BannerGrabber {
    struct Info { var banner: String?; var title: String?; var server: String?; var tls: Bool? }

    static func grabAll(_ items: [(IPv4Address, UInt16)], ifindex: UInt32, selfIP: IPv4Address?, cancel: CancelToken,
                        budget: Double = 8, result: @escaping (IPv4Address, UInt16, Info) -> Void) {
        guard !items.isEmpty else { return }
        let queue = OperationQueue()
        queue.maxConcurrentOperationCount = 48
        for (ip, port) in items {
            queue.addOperation {
                if cancel.isCancelled { return }
                if let info = grab(ip: ip, port: port, ifindex: ip == selfIP ? 0 : ifindex) { result(ip, port, info) }
            }
        }
        let deadline = Date().addingTimeInterval(budget)
        while queue.operationCount > 0 && Date() < deadline && !cancel.isCancelled { Thread.sleep(forTimeInterval: 0.05) }
        queue.cancelAllOperations()
    }

    static func grab(ip: IPv4Address, port: UInt16, ifindex: UInt32) -> Info? {
        if ServiceCatalog.noTouch.contains(port) { return nil }
        if ServiceCatalog.tlsPorts.contains(port) { return https(ip: ip, port: port) }

        let fd = ns_tcp_connect_timeout(ip.value, port, ifindex, 1200)
        guard fd >= 0 else { return nil }
        defer { close(fd) }

        var data = [UInt8]()
        if !ServiceCatalog.httpPorts.contains(port) {
            data = read(fd, upTo: 2048, ms: 900, stopAtNewline: true)    // wait for a greeting
        }
        if data.isEmpty {
            let req = "GET / HTTP/1.0\r\nHost: \(ip)\r\nUser-Agent: netscan\r\nAccept: */*\r\nConnection: close\r\n\r\n"
            let bytes = Array(req.utf8)
            _ = ns_write_all(fd, bytes, bytes.count, 800)
            data = read(fd, upTo: 32768, ms: 1500, stopAtNewline: false)
        }
        guard !data.isEmpty else { return nil }

        if data.count >= 2, data[0] == 0x15, data[1] == 0x03 { return https(ip: ip, port: port) }   // TLS alert
        let text = String(decoding: data, as: UTF8.self)
        if text.hasPrefix("HTTP/") {
            if text.contains("plain HTTP request was sent to HTTPS") { return https(ip: ip, port: port) }
            var info = parseHTTP(text)
            if info.title == nil, let loc = header("location", in: text), loc.lowercased().hasPrefix("https://"),
               let follow = https(ip: ip, port: 443, url: loc) {
                info.title = follow.title ?? "→ \(loc)"
                info.server = info.server ?? follow.server
            } else if info.title == nil, let loc = header("location", in: text) {
                info.title = "→ \(loc)"
            }
            return info
        }
        if let my = mysql(data) { return Info(banner: my) }
        let line = printable(text.split(whereSeparator: \.isNewline).first.map(String.init) ?? "")
        return line.count < 3 ? nil : Info(banner: String(line.prefix(160)))
    }

    /// MySQL / MariaDB greeting: 4-byte header, then protocol 10 + version, or 0xFF + error.
    private static func mysql(_ d: [UInt8]) -> String? {
        guard d.count > 7, Int(d[0]) | Int(d[1]) << 8 | Int(d[2]) << 16 == d.count - 4 else { return nil }
        if d[4] == 0x0A, let end = d[5...].firstIndex(of: 0) {
            return "MySQL " + String(decoding: d[5..<end], as: UTF8.self)
        }
        if d[4] == 0xFF {
            return "MySQL: " + printable(String(decoding: d[7...], as: UTF8.self))
        }
        return nil
    }

    private static func read(_ fd: Int32, upTo max: Int, ms: Int, stopAtNewline: Bool) -> [UInt8] {
        var out = [UInt8]()
        var buf = [UInt8](repeating: 0, count: 4096)
        let deadline = now_ms() + Double(ms)
        while out.count < max {
            let left = Int(deadline - now_ms())
            if left <= 0 { break }
            let n = ns_read_timeout(fd, &buf, buf.count, Int32(left))
            if n <= 0 { break }
            out += buf[0..<n]
            if stopAtNewline, out.contains(0x0A) {
                // binary greetings (MySQL's protocol byte is 0x0A) — pick up the rest of the packet
                let m = ns_read_timeout(fd, &buf, buf.count, 150)
                if m > 0 { out += buf[0..<m] }
                break
            }
        }
        return out
    }

    private static func printable(_ s: String) -> String {
        String(s.unicodeScalars.filter {
            ($0.value >= 0x20 && $0.value < 0x7F) || ($0.value > 0xA0 && $0.value != 0xFFFD && $0.properties.isAlphabetic)
        }.map(Character.init)).trimmingCharacters(in: .whitespaces)
    }

    static func header(_ name: String, in text: String) -> String? {
        let head = text.components(separatedBy: "\r\n\r\n").first ?? text
        for line in head.components(separatedBy: "\r\n") {
            guard let c = line.firstIndex(of: ":") else { continue }
            if line[..<c].trimmingCharacters(in: .whitespaces).lowercased() == name {
                return line[line.index(after: c)...].trimmingCharacters(in: .whitespaces)
            }
        }
        return nil
    }

    static func title(in html: String) -> String? {
        guard let r = html.range(of: "<title[^>]*>([\\s\\S]*?)</title>", options: [.regularExpression, .caseInsensitive])
        else { return nil }
        var t = String(html[r])
        t = t.replacingOccurrences(of: "<[^>]+>", with: "", options: .regularExpression)
        for (e, c) in [("&amp;", "&"), ("&lt;", "<"), ("&gt;", ">"), ("&quot;", "\""), ("&#39;", "'"), ("&nbsp;", " ")] {
            t = t.replacingOccurrences(of: e, with: c)
        }
        t = t.replacingOccurrences(of: "\\s+", with: " ", options: .regularExpression).trimmingCharacters(in: .whitespaces)
        return t.isEmpty ? nil : String(t.prefix(120))
    }

    private static func parseHTTP(_ text: String) -> Info {
        var info = Info()
        let status = text.split(whereSeparator: \.isNewline).first.map(String.init) ?? ""
        info.banner = printable(status)
        info.server = header("server", in: text)
        info.title = title(in: text)
        info.tls = false
        return info
    }

    // MARK: HTTPS (self-signed certificates are the norm on LAN gear)

    private final class TrustAll: NSObject, URLSessionDelegate {
        func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
            if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
               let trust = challenge.protectionSpace.serverTrust {
                completionHandler(.useCredential, URLCredential(trust: trust))
            } else {
                completionHandler(.performDefaultHandling, nil)
            }
        }
    }

    private static let session: URLSession = {
        let c = URLSessionConfiguration.ephemeral
        c.timeoutIntervalForRequest = 3
        c.timeoutIntervalForResource = 4
        c.requestCachePolicy = .reloadIgnoringLocalCacheData
        c.httpMaximumConnectionsPerHost = 4
        return URLSession(configuration: c, delegate: TrustAll(), delegateQueue: nil)
    }()

    private final class Box: @unchecked Sendable { var info: Info? }

    static func https(ip: IPv4Address, port: UInt16, url: String? = nil) -> Info? {
        guard let u = URL(string: url ?? "https://\(ip):\(port)/") else { return nil }
        var req = URLRequest(url: u)
        req.setValue("netscan", forHTTPHeaderField: "User-Agent")
        let box = Box()
        let sem = DispatchSemaphore(value: 0)
        session.dataTask(with: req) { data, resp, err in
            defer { sem.signal() }
            guard err == nil, let http = resp as? HTTPURLResponse else { return }
            var info = Info(tls: true)
            info.banner = "HTTP \(http.statusCode)"
            info.server = http.value(forHTTPHeaderField: "Server")
            if let d = data { info.title = title(in: String(decoding: d.prefix(65536), as: UTF8.self)) }
            box.info = info
        }.resume()
        _ = sem.wait(timeout: .now() + 5)
        return box.info
    }
}
