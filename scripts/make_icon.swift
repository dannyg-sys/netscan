import AppKit

// 1024×1024 app-icon master: light macOS plate + navy tile (same family as Serial Terminal) with
// radar rings, a sweep and a few discovered "hosts". Usage: swift make_icon.swift <output.png>

let outPath = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "icon_1024.png"
let S: CGFloat = 1024

func rgb(_ r: CGFloat, _ g: CGFloat, _ b: CGFloat, _ a: CGFloat = 1) -> NSColor {
    NSColor(srgbRed: r / 255, green: g / 255, blue: b / 255, alpha: a)
}

let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(S), pixelsHigh: Int(S), bitsPerSample: 8,
                           samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .calibratedRGB,
                           bytesPerRow: 0, bitsPerPixel: 0)!
NSGraphicsContext.saveGraphicsState()
NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
let ctx = NSGraphicsContext.current!.cgContext
ctx.clear(CGRect(x: 0, y: 0, width: S, height: S))

// Plate
let plateRect = NSRect(x: 88, y: 88, width: S - 176, height: S - 176)
let platePath = NSBezierPath(roundedRect: plateRect, xRadius: 190, yRadius: 190)
NSGraphicsContext.saveGraphicsState()
let shadow = NSShadow()
shadow.shadowColor = NSColor.black.withAlphaComponent(0.28)
shadow.shadowBlurRadius = 46
shadow.shadowOffset = NSSize(width: 0, height: -22)
shadow.set()
rgb(240, 240, 244).setFill()
platePath.fill()
NSGraphicsContext.restoreGraphicsState()
NSGradient(colors: [rgb(214, 214, 220), rgb(247, 247, 250)])!.draw(in: platePath, angle: 90)

// Tile
let tileSize: CGFloat = 566
let tileRect = NSRect(x: (S - tileSize) / 2, y: (S - tileSize) / 2, width: tileSize, height: tileSize)
let tilePath = NSBezierPath(roundedRect: tileRect, xRadius: 104, yRadius: 104)
NSGradient(colors: [rgb(20, 29, 51), rgb(42, 56, 88)])!.draw(in: tilePath, angle: 90)

NSGraphicsContext.saveGraphicsState()
tilePath.addClip()
let c = NSPoint(x: tileRect.midX, y: tileRect.midY)
let green = rgb(120, 235, 160)

// Sweep wedge
let sweep = NSBezierPath()
sweep.move(to: c)
sweep.appendArc(withCenter: c, radius: 250, startAngle: 20, endAngle: 75)
sweep.close()
NSGradient(colors: [green.withAlphaComponent(0.05), green.withAlphaComponent(0.45)])!.draw(in: sweep, angle: 45)

// Rings
for (i, r) in [70.0, 140.0, 210.0].enumerated() {
    let ring = NSBezierPath(ovalIn: NSRect(x: c.x - r, y: c.y - r, width: 2 * r, height: 2 * r))
    green.withAlphaComponent(0.55 - Double(i) * 0.12).setStroke()
    ring.lineWidth = 7
    ring.stroke()
}
// Sweep line
let line = NSBezierPath()
line.move(to: c)
line.line(to: NSPoint(x: c.x + 250 * cos(75 * .pi / 180), y: c.y + 250 * sin(75 * .pi / 180)))
green.setStroke()
line.lineWidth = 9
line.lineCapStyle = .round
line.stroke()

// Hosts
for (dx, dy, r) in [(120.0, 150.0, 22.0), (-150.0, 80.0, 18.0), (60.0, -170.0, 20.0), (-90.0, -110.0, 15.0)] {
    rgb(240, 244, 250).setFill()
    NSBezierPath(ovalIn: NSRect(x: c.x + dx - r, y: c.y + dy - r, width: 2 * r, height: 2 * r)).fill()
}
green.setFill()
NSBezierPath(ovalIn: NSRect(x: c.x - 20, y: c.y - 20, width: 40, height: 40)).fill()
NSGraphicsContext.restoreGraphicsState()

NSGraphicsContext.restoreGraphicsState()
guard let data = rep.representation(using: .png, properties: [:]) else { exit(1) }
try! data.write(to: URL(fileURLWithPath: outPath))
print("wrote \(outPath)")
