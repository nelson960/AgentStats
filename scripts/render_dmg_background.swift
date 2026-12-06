#!/usr/bin/env swift
import AppKit
import Foundation

guard CommandLine.arguments.count >= 2 else {
    fputs("Usage: render_dmg_background.swift <output-png-path>\n", stderr)
    exit(1)
}

let outputPath = CommandLine.arguments[1]
let width: CGFloat = 620
let height: CGFloat = 380
let scale: Int = 2
let pixelWidth = Int(width) * scale
let pixelHeight = Int(height) * scale

guard let rep = NSBitmapImageRep(
    bitmapDataPlanes: nil,
    pixelsWide: pixelWidth,
    pixelsHigh: pixelHeight,
    bitsPerSample: 8,
    samplesPerPixel: 4,
    hasAlpha: true,
    isPlanar: false,
    colorSpaceName: .deviceRGB,
    bytesPerRow: 0,
    bitsPerPixel: 0
) else {
    fputs("Failed to allocate bitmap representation\n", stderr)
    exit(1)
}
rep.size = NSSize(width: width, height: height)

NSGraphicsContext.saveGraphicsState()
guard let nsContext = NSGraphicsContext(bitmapImageRep: rep) else {
    fputs("Failed to create graphics context\n", stderr)
    exit(1)
}
NSGraphicsContext.current = nsContext
let cg = nsContext.cgContext

// Subtle light macOS DMG backdrop gradient (top -> bottom in AppKit unflipped coords)
let topColor = NSColor(calibratedRed: 0.965, green: 0.970, blue: 0.980, alpha: 1.0)
let bottomColor = NSColor(calibratedRed: 0.918, green: 0.928, blue: 0.945, alpha: 1.0)
if let gradient = NSGradient(starting: bottomColor, ending: topColor) {
    gradient.draw(in: NSRect(x: 0, y: 0, width: width, height: height), angle: 90)
}

// Soft drop-zone cards aligned around AgentStats.app (x=165, y=166) and Applications (x=455, y=166)
// Top-down y=92..268 covers both the 112px icon and its label below cleanly inside the 176pt card.
let iconCenterTopY: CGFloat = 166
let arrowY: CGFloat = height - iconCenterTopY
let leftCenterX: CGFloat = 165
let rightCenterX: CGFloat = 455
let wellCenterY: CGFloat = height - 180

func drawIconWell(centerX: CGFloat, centerY: CGFloat) {
    let rect = NSRect(x: centerX - 81, y: centerY - 88, width: 162, height: 176)
    let path = NSBezierPath(roundedRect: rect, xRadius: 22, yRadius: 22)
    NSColor(calibratedWhite: 1.0, alpha: 0.72).setFill()
    path.fill()
    NSColor(calibratedRed: 0.78, green: 0.81, blue: 0.86, alpha: 0.65).setStroke()
    path.lineWidth = 1.0
    path.stroke()
}

drawIconWell(centerX: leftCenterX, centerY: wellCenterY)
drawIconWell(centerX: rightCenterX, centerY: wellCenterY)
// Clean vector arrow between the two wells
let arrowMidX: CGFloat = (leftCenterX + rightCenterX) / 2
let shaftStartX = arrowMidX - 30
let shaftEndX = arrowMidX + 22
let headTipX = arrowMidX + 32

let arrowPath = NSBezierPath()
arrowPath.lineCapStyle = .round
arrowPath.lineJoinStyle = .round
arrowPath.lineWidth = 3.0
arrowPath.move(to: NSPoint(x: shaftStartX, y: arrowY))
arrowPath.line(to: NSPoint(x: headTipX - 2, y: arrowY))
arrowPath.move(to: NSPoint(x: shaftEndX - 2, y: arrowY + 11))
arrowPath.line(to: NSPoint(x: headTipX, y: arrowY))
arrowPath.line(to: NSPoint(x: shaftEndX - 2, y: arrowY - 11))
NSColor(calibratedRed: 0.36, green: 0.42, blue: 0.52, alpha: 0.85).setStroke()
arrowPath.stroke()

// Subtle instruction caption near bottom
let caption = "Drag AgentStats to Applications"
let attrs: [NSAttributedString.Key: Any] = [
    .font: NSFont.systemFont(ofSize: 13.5, weight: .medium),
    .foregroundColor: NSColor(calibratedRed: 0.35, green: 0.40, blue: 0.48, alpha: 0.92),
]
let attrStr = NSAttributedString(string: caption, attributes: attrs)
let textSize = attrStr.size()
let textPoint = NSPoint(x: (width - textSize.width) / 2, y: 36)
attrStr.draw(at: textPoint)

cg.flush()
NSGraphicsContext.restoreGraphicsState()

guard let pngData = rep.representation(using: .png, properties: [:]) else {
    fputs("Failed to encode PNG\n", stderr)
    exit(1)
}

let outputURL = URL(fileURLWithPath: outputPath)
try FileManager.default.createDirectory(
    at: outputURL.deletingLastPathComponent(),
    withIntermediateDirectories: true
)
try pngData.write(to: outputURL)
