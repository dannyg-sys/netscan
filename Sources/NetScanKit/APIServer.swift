import Foundation
import Network

/// Minimal loopback HTTP/1.1 server in front of `NetScanService` (127.0.0.1 only).
public final class APIServer {
    private let service: NetScanService
    private var listener: NWListener?
    private let queue = DispatchQueue(label: "netscan.api")
    public let port: UInt16
    public private(set) var lastError: String?

    public init(service: NetScanService, port: UInt16 = NetScanService.defaultPort) {
        self.service = service
        self.port = port
    }

    public func start() throws {
        stop()
        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        params.requiredLocalEndpoint = NWEndpoint.hostPort(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: port)!)
        let l = try NWListener(using: params)
        l.newConnectionHandler = { [weak self] c in self?.accept(c) }
        l.stateUpdateHandler = { [weak self] state in
            if case .failed(let err) = state { self?.lastError = "\(err)"; NSLog("netscan API failed: \(err)") }
        }
        l.start(queue: queue)
        listener = l
    }

    public func stop() {
        listener?.cancel()
        listener = nil
    }

    private func accept(_ conn: NWConnection) {
        conn.start(queue: queue)
        receive(conn, buffer: Data())
    }

    private func receive(_ conn: NWConnection, buffer: Data) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, error in
            guard let self else { conn.cancel(); return }
            var buf = buffer
            if let data { buf.append(data) }
            switch HTTPRequest.parse(buf) {
            case .complete(let req):
                DispatchQueue.global(qos: .userInitiated).async {   // scans block for seconds
                    let r = self.service.handle(method: req.method, path: req.path, query: req.query, body: req.body)
                    self.send(r, on: conn)
                }
            case .invalid:
                self.send(.init(status: 400, body: Data("bad request".utf8), contentType: "text/plain"), on: conn)
            case .incomplete:
                if isComplete || error != nil || buf.count > 1 << 20 { conn.cancel(); return }
                self.receive(conn, buffer: buf)
            }
        }
    }

    private func send(_ r: NetScanService.Response, on conn: NWConnection) {
        let reason = [200: "OK", 400: "Bad Request", 404: "Not Found", 409: "Conflict", 500: "Internal Server Error"][r.status] ?? "OK"
        var head = "HTTP/1.1 \(r.status) \(reason)\r\n"
        head += "Content-Type: \(r.contentType)\r\nContent-Length: \(r.body.count)\r\nConnection: close\r\n\r\n"
        var out = Data(head.utf8)
        out.append(r.body)
        conn.send(content: out, completion: .contentProcessed { _ in conn.cancel() })
    }
}

struct HTTPRequest {
    enum Parse { case complete(HTTPRequest), incomplete, invalid }

    let method: String
    let path: String
    let query: [String: String]
    let body: Data

    static func parse(_ data: Data) -> Parse {
        guard let end = data.range(of: Data("\r\n\r\n".utf8)) else { return .incomplete }
        let head = String(decoding: data[data.startIndex..<end.lowerBound], as: UTF8.self)
        var lines = head.components(separatedBy: "\r\n")
        let first = lines.removeFirst().split(separator: " ")
        guard first.count >= 2 else { return .invalid }
        var headers: [String: String] = [:]
        for l in lines {
            guard let c = l.firstIndex(of: ":") else { continue }
            headers[l[..<c].lowercased()] = l[l.index(after: c)...].trimmingCharacters(in: .whitespaces)
        }
        let length = Int(headers["content-length"] ?? "0") ?? 0
        let bodyStart = end.upperBound
        guard data.endIndex - bodyStart >= length else { return .incomplete }
        let target = String(first[1])
        var path = target
        var query: [String: String] = [:]
        if let q = target.firstIndex(of: "?") {
            path = String(target[..<q])
            for pair in target[target.index(after: q)...].split(separator: "&") {
                let kv = pair.split(separator: "=", maxSplits: 1).map { String($0).removingPercentEncoding ?? String($0) }
                if let k = kv.first { query[k] = kv.count > 1 ? kv[1] : "" }
            }
        }
        return .complete(HTTPRequest(method: String(first[0]).uppercased(), path: path, query: query,
                                     body: data.subdata(in: bodyStart..<(bodyStart + length))))
    }
}

/// Tiny client for the API (used by the CLI/MCP to talk to a running app).
public enum APIClient {
    public static func call(_ method: String, _ path: String, body: Data? = nil, port: UInt16 = NetScanService.defaultPort,
                            timeout: TimeInterval = 600) -> (status: Int, body: Data)? {
        guard let url = URL(string: "http://127.0.0.1:\(port)\(path)") else { return nil }
        var req = URLRequest(url: url, timeoutInterval: timeout)
        req.httpMethod = method
        if let body { req.httpBody = body; req.setValue("application/json", forHTTPHeaderField: "Content-Type") }
        final class Box: @unchecked Sendable { var v: (Int, Data)? }
        let box = Box()
        let sem = DispatchSemaphore(value: 0)
        URLSession.shared.dataTask(with: req) { data, resp, err in
            if err == nil, let http = resp as? HTTPURLResponse { box.v = (http.statusCode, data ?? Data()) }
            sem.signal()
        }.resume()
        sem.wait()
        return box.v.map { (status: $0.0, body: $0.1) }
    }

    public static func appIsRunning(port: UInt16 = NetScanService.defaultPort) -> Bool {
        call("GET", "/status", port: port, timeout: 0.5)?.status == 200
    }
}
