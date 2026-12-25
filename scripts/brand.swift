// Native vector drawing of PagaLink's two independent lanes and shared link.
// Run scripts/brand.sh on macOS to regenerate both platform assets.
import AppKit

func icon(_ n: Int) -> Data {
    let bitmap = NSBitmapImageRep(bitmapDataPlanes:nil, pixelsWide:n, pixelsHigh:n,
        bitsPerSample:8, samplesPerPixel:4, hasAlpha:true, isPlanar:false,
        colorSpaceName:.deviceRGB, bytesPerRow:0, bitsPerPixel:0)!
    NSGraphicsContext.saveGraphicsState()
    let ctx = NSGraphicsContext(bitmapImageRep:bitmap)!
    NSGraphicsContext.current = ctx
    let g = ctx.cgContext
    g.scaleBy(x:CGFloat(n)/1024, y:CGFloat(n)/1024)
    g.setAllowsAntialiasing(true)
    let tile = NSBezierPath(roundedRect:NSRect(x:85,y:85,width:854,height:854),xRadius:195,yRadius:195)
    let shadow = NSShadow()
    shadow.shadowOffset = NSSize(width:0,height:-16)
    shadow.shadowBlurRadius = 28
    shadow.shadowColor = NSColor(calibratedRed:0.025,green:0.09,blue:0.23,alpha:0.34)
    NSGraphicsContext.saveGraphicsState()
    shadow.set()
    NSColor.systemBlue.setFill()
    tile.fill()
    NSGraphicsContext.restoreGraphicsState()
    let top = NSColor(calibratedRed:0.18,green:0.61,blue:1,alpha:1)
    let bottom = NSColor(calibratedRed:0.12,green:0.18,blue:0.71,alpha:1)
    NSGradient(starting:top, ending:bottom)!.draw(in:tile,angle:-56)
    NSColor.white.withAlphaComponent(0.19).setStroke()
    tile.lineWidth = 3
    tile.stroke()
    g.translateBy(x:512,y:512)
    g.rotate(by:CGFloat.pi/4)
    g.setLineCap(.round)
    g.setLineWidth(78)
    for i in 0...1 {
        g.setStrokeColor(i == 0 ? NSColor.white.cgColor :
             NSColor(calibratedRed:0.58,green:0.94,blue:1,alpha:1).cgColor)
        g.move(to:CGPoint(x:18,y:118))
        g.addLine(to:CGPoint(x:184,y:118))
        g.addArc(center:CGPoint(x:184,y:0),radius:118,startAngle:CGFloat.pi/2,endAngle:-CGFloat.pi/2,clockwise:true)
        g.addLine(to:CGPoint(x:88,y:-118))
        g.strokePath()
        g.rotate(by:CGFloat.pi)
    }
    g.setStrokeColor(NSColor.white.cgColor)
    g.move(to:CGPoint(x:-123,y:0))
    g.addLine(to:CGPoint(x:123,y:0))
    g.strokePath()
    ctx.flushGraphics()
    NSGraphicsContext.restoreGraphicsState()
    return bitmap.representation(using:.png,properties:[:])!
}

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
