// Run scripts/brand.sh on macOS to rebuild the application and in-window icons.
// The monochrome menu bar artwork is a separate, small-size drawing in PagaLink-tray.svg.
import AppKit

private let srgb = CGColorSpace(name: CGColorSpace.sRGB)!

func point(_ x: CGFloat, _ y: CGFloat) -> CGPoint { CGPoint(x: x, y: y) }

func color(_ rgb: Int, _ alpha: CGFloat = 1) -> CGColor {
    CGColor(srgbRed: CGFloat((rgb >> 16) & 255) / 255,
            green: CGFloat((rgb >> 8) & 255) / 255, blue: CGFloat(rgb & 255) / 255, alpha: alpha)
}

func fill(_ g: CGContext, _ shape: CGPath, _ colors: [Int], from: CGPoint, to: CGPoint) {
    let gradient = CGGradient(colorsSpace: srgb, colors: colors.map { color($0) } as CFArray, locations: nil)!
    g.saveGState()
    g.addPath(shape)
    g.clip()
    g.drawLinearGradient(gradient, start: from, end: to, options: [.drawsBeforeStartLocation, .drawsAfterEndLocation])
    g.restoreGState()
}

func shade(_ g: CGContext, _ shape: CGPath, at center: CGPoint, radius: CGFloat, ink: Int, opacity: CGFloat) {
    let gradient = CGGradient(colorsSpace: srgb, colors: [color(ink, opacity), color(ink, 0)] as CFArray, locations: nil)!
    g.saveGState()
    g.addPath(shape)
    g.clip()
    g.drawRadialGradient(gradient, startCenter: center, startRadius: 0, endCenter: center, endRadius: radius, options: [])
    g.restoreGState()
}

func stroke(_ path: CGPath, _ width: CGFloat) -> CGPath {
    path.copy(strokingWithWidth: width, lineCap: .round, lineJoin: .round, miterLimit: 1)
}

func drawLink(_ g: CGContext, small: Bool) {
    // Work along the chain axis. Give the dots, stems and openings extra pixels at small sizes.
    g.rotate(by: .pi / 4)
    let radius: CGFloat = small ? 96 : 91
    let width: CGFloat = small ? 72 : 67
    let dot: CGFloat = small ? 60 : 55
    let joint = point(36 - radius, 0)
    let nodes = [point(-360, -3), point(-253, 148), point(-247, -154)]
    let stems = CGMutablePath()
    stems.move(to: nodes[0])
    stems.addCurve(to: joint, control1: point(-235, -1.5), control2: point(-136, 0))
    for node in nodes.dropFirst() {
        stems.move(to: node)
        stems.addCurve(to: joint, control1: point(node.x + 78, node.y + (node.y > 0 ? -99 : 99)),
                       control2: point(joint.x - 119, 0))
    }
    var fork = stroke(stems, small ? 54 : 45)
    for node in nodes {
        let bounds = CGRect(x: node.x - dot, y: node.y - dot, width: 2 * dot, height: 2 * dot)
        fork = fork.union(CGPath(ellipseIn: bounds, transform: nil))
    }
    fill(g, fork, [0x41ffcf, 0x40f7e0, 0x58edf5], from: point(-351, 0), to: joint)
    for (node, ink) in zip(nodes, [0x44ffd1, 0x8ff2ff, 0x2affb8]) {
        shade(g, fork, at: node, radius: 178, ink: ink, opacity: 0.98)
        shade(g, fork, at: point(node.x - 18, node.y + dot), radius: dot * 1.68, ink: 0xffffff, opacity: 0.27)
    }

    // Alternate which ring passes in front at the two crossings. A slight overlap avoids hairline seams.
    func ring(_ start: CGFloat, _ end: CGFloat) -> CGPath {
        let bounds = CGRect(x: start - radius, y: -radius, width: end - start + 2 * radius, height: 2 * radius)
        return CGPath(roundedRect: bounds, cornerWidth: radius, cornerHeight: radius, transform: nil)
    }
    let first = ring(36, 122), second = ring(201, 283)
    let top = CGPath(rect: CGRect(x: -500, y: 0, width: 1000, height: 400), transform: nil)
    let bottom = CGPath(rect: CGRect(x: -500, y: -400, width: 1000, height: 400), transform: nil)
    let cut = width - (small ? 12 : 3)
    let near = stroke(first, width).subtracting(stroke(second, cut).intersection(top))
    let far = stroke(second, width).subtracting(stroke(first, cut).intersection(bottom))
    fill(g, near, [0x58edf5, 0x69edff, 0x91f2ff], from: joint, to: point(122 + radius, 0))
    shade(g, near, at: point(161.5, radius * 0.9), radius: radius * 1.34, ink: 0x024d9e, opacity: 0.9)
    fill(g, far, [0xc8ecff, 0xf7fdff, 0xffffff], from: point(129, -122), to: point(283, 8))
    shade(g, far, at: point(161.5, -radius * 0.9), radius: radius * 1.45, ink: 0x146bc8, opacity: 0.77)
}

func icon(_ n: Int, inWindow: Bool = false) -> Data {
    let bitmap = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: n, pixelsHigh: n,
        bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
        colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.saveGraphicsState()
    let ctx = NSGraphicsContext(bitmapImageRep: bitmap)!
    NSGraphicsContext.current = ctx
    let g = ctx.cgContext
    let size = CGFloat(n)
    let scale = size / (inWindow ? 824 : 1024)
    g.translateBy(x: size / 2, y: size / 2)
    g.scaleBy(x: scale, y: scale)
    let tile = CGPath(roundedRect: CGRect(x: -412, y: -412, width: 824, height: 824),
                      cornerWidth: 185, cornerHeight: 185, transform: nil)
    if !inWindow {
        g.saveGState()
        g.setShadow(offset: CGSize(width: 0, height: -size * 0.014), blur: size * 0.026, color: color(0x031537, 0.31))
        g.addPath(tile)
        g.setFillColor(color(0x224adc))
        g.fillPath()
        g.restoreGState()
    }
    fill(g, tile, [0x198ffa, 0x1256e4, 0x1524ab], from: point(-231, 423), to: point(223, -414))
    shade(g, tile, at: point(-324, 444), radius: 586, ink: 0x2ef7ff, opacity: 0.32)
    shade(g, tile, at: point(383, -339), radius: 418, ink: 0x6935ff, opacity: 0.36)
    g.setLineWidth(3)
    g.setStrokeColor(color(0xffffff, 0.25))
    g.addPath(tile)
    g.strokePath()
    g.setShadow(offset: CGSize(width: 0, height: -size * 0.008), blur: size * 0.015, color: color(0x03135a, 0.29))
    g.beginTransparencyLayer(auxiliaryInfo: nil)
    drawLink(g, small: n <= 40)
    g.endTransparencyLayer()
    ctx.flushGraphics()
    NSGraphicsContext.restoreGraphicsState()
    return bitmap.representation(using: .png, properties: [:])!
}

try icon(128, inWindow: true).write(to: URL(fileURLWithPath: "packaging/PagaLink.png"))
let folder = URL(fileURLWithPath:"target/PagaLink.iconset")
try FileManager.default.createDirectory(at:folder,withIntermediateDirectories:true)
for size in [16,32,128,256,512] {
    for scale in [1,2] {
        let name = "icon_\(size)x\(size)" + (scale == 2 ? "@2x" : "") + ".png"
        try icon(size*scale).write(to:folder.appendingPathComponent(name))
    }
}
let sizes = [16,24,32,48,64,128,256]
var ico = Data([0,0,1,0,UInt8(sizes.count),0])
var body = Data()
func le32(_ n:Int) -> [UInt8] { (0..<4).map { UInt8(truncatingIfNeeded:n >> ($0 * 8)) } }
for n in sizes {
    let data = icon(n)
    let side = UInt8(truncatingIfNeeded:n)
    ico.append(contentsOf:[side,side,0,0,1,0,32,0])
    ico.append(contentsOf:le32(data.count))
    ico.append(contentsOf:le32(6 + 16 * sizes.count + body.count))
    body.append(data)
}
ico.append(body)
try ico.write(to:URL(fileURLWithPath:"packaging/PagaLink.ico"))
