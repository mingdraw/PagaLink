// Run scripts/brand.sh on macOS. The tray loads its own monochrome SVG directly.
import AppKit

func artwork(_ name: String) -> NSImage {
    let url = URL(fileURLWithPath: "packaging/\(name).svg")
    guard let image = NSImage(contentsOf: url) else { fatalError("Cannot load \(url.path)") }
    image.cacheMode = .never
    return image
}

let standard = artwork("PagaLink-app")
let small = artwork("PagaLink-small")

func icon(_ n: Int, inWindow: Bool = false) -> Data {
    let bitmap = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: n, pixelsHigh: n,
        bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
        colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.saveGraphicsState()
    defer { NSGraphicsContext.restoreGraphicsState() }
    let context = NSGraphicsContext(bitmapImageRep: bitmap)!
    NSGraphicsContext.current = context
    // The SVG canvas has 120 units of padding around a 1000-unit tile.
    // The window logo fills its bounds, while launcher icons keep that padding.
    let inset = inWindow ? -(CGFloat(n) * 0.12).rounded() : 0
    let bounds = CGRect(origin: .zero, size: bitmap.size).insetBy(dx: inset, dy: inset)
    let image = n <= 48 ? small : standard
    image.draw(in: bounds, from: .zero, operation: .sourceOver, fraction: 1)
    context.flushGraphics()
    return bitmap.representation(using: .png, properties: [:])!
}

try icon(128, inWindow: true).write(to: URL(fileURLWithPath: "packaging/PagaLink.png"))
let folder = URL(fileURLWithPath: "target/PagaLink.iconset")
try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
for size in [16, 32, 128, 256, 512] {
    for scale in [1, 2] {
        let name = "icon_\(size)x\(size)" + (scale == 2 ? "@2x" : "") + ".png"
        try icon(size * scale).write(to: folder.appendingPathComponent(name))
    }
}

let sizes = [16, 24, 32, 48, 64, 128, 256]
var ico = Data([0, 0, 1, 0, UInt8(sizes.count), 0])
var body = Data()
func le32(_ n: Int) -> [UInt8] { (0..<4).map { UInt8(truncatingIfNeeded: n >> ($0 * 8)) } }
for n in sizes {
    let data = icon(n)
    let side = UInt8(truncatingIfNeeded: n)
    ico.append(contentsOf: [side, side, 0, 0, 1, 0, 32, 0])
    ico.append(contentsOf: le32(data.count))
    ico.append(contentsOf: le32(6 + 16 * sizes.count + body.count))
    body.append(data)
}
ico.append(body)
try ico.write(to: URL(fileURLWithPath: "packaging/PagaLink.ico"))
