import SwiftUI
import AppKit

// A SwiftUI window may retain its view tree while ordered out or fully occluded.
struct WindowVisibilityObserver: NSViewRepresentable {
    let onChange: (Bool) -> Void

    func makeNSView(context: Context) -> VisibilityView {
        let view = VisibilityView()
        view.onChange = onChange
        return view
    }

    func updateNSView(_ view: VisibilityView, context: Context) { view.onChange = onChange }

    final class VisibilityView: NSView {
        var onChange: ((Bool) -> Void)?
        private var lastVisible: Bool?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            NotificationCenter.default.removeObserver(self)
            if let window {
                for name in [NSWindow.didChangeOcclusionStateNotification, NSWindow.didBecomeKeyNotification] {
                    NotificationCenter.default.addObserver(self, selector: #selector(refresh), name: name, object: window)
                }
                NotificationCenter.default.addObserver(self, selector: #selector(closed), name: NSWindow.willCloseNotification, object: window)
            }
            refresh()
        }

        @objc private func refresh() {
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.publish(self.window?.isVisible == true && self.window?.occlusionState.contains(.visible) == true)
            }
        }

        @objc private func closed() { publish(false) }

        private func publish(_ visible: Bool) {
            guard lastVisible != visible else { return }
            lastVisible = visible
            onChange?(visible)
        }

        deinit { NotificationCenter.default.removeObserver(self) }
    }
}

/// Allows dragging the MenuBarExtra window smoothly by its header bar.
struct WindowDragRegion: NSViewRepresentable {
    func makeNSView(context: Context) -> DraggableHeaderNSView {
        DraggableHeaderNSView()
    }

    func updateNSView(_ nsView: DraggableHeaderNSView, context: Context) {}
}

final class DraggableHeaderNSView: NSView {
    private var dragStartMouse: NSPoint = .zero
    private var dragStartOrigin: NSPoint = .zero

    override var mouseDownCanMoveWindow: Bool { false }

    override func resetCursorRects() {
        addCursorRect(bounds, cursor: .openHand)
    }

    override func mouseDown(with event: NSEvent) {
        guard let window else { return }
        dragStartMouse = NSEvent.mouseLocation
        dragStartOrigin = window.frame.origin
        NSCursor.closedHand.push()
    }

    override func mouseDragged(with event: NSEvent) {
        guard let window else { return }
        let current = NSEvent.mouseLocation
        let nextOrigin = NSPoint(
            x: dragStartOrigin.x + (current.x - dragStartMouse.x),
            y: dragStartOrigin.y + (current.y - dragStartMouse.y)
        )
        window.setFrameOrigin(nextOrigin)
    }

    override func mouseUp(with event: NSEvent) {
        NSCursor.pop()
    }
}

/// Native bottom-edge drag grip that resizes the popup downward and persists the height.
struct BottomResizeGrip: NSViewRepresentable {
    @Binding var height: Double
    let minHeight: Double
    let maxHeight: Double

    func makeNSView(context: Context) -> ResizeGripNSView {
        let view = ResizeGripNSView()
        view.onHeightChange = { newHeight in
            height = newHeight
        }
        view.minHeight = minHeight
        view.maxHeight = maxHeight
        view.currentHeightProvider = { height }
        return view
    }

    func updateNSView(_ nsView: ResizeGripNSView, context: Context) {
        nsView.minHeight = minHeight
        nsView.maxHeight = maxHeight
        nsView.currentHeightProvider = { height }
        nsView.onHeightChange = { newHeight in
            height = newHeight
        }
    }
}

final class ResizeGripNSView: NSView {
    var onHeightChange: ((Double) -> Void)?
    var currentHeightProvider: (() -> Double)?
    var minHeight: Double = 460
    var maxHeight: Double = 1040

    private var dragStartMouseY: CGFloat = 0
    private var dragStartHeight: Double = 760
    private var anchoredTopY: CGFloat = 0

    override func resetCursorRects() {
        addCursorRect(bounds, cursor: .resizeUpDown)
    }

    override func mouseDown(with event: NSEvent) {
        dragStartMouseY = NSEvent.mouseLocation.y
        dragStartHeight = currentHeightProvider?() ?? Double(window?.frame.height ?? 760)
        anchoredTopY = window?.frame.maxY ?? 0
    }

    override func mouseDragged(with event: NSEvent) {
        let screenMax = Double((window?.screen ?? NSScreen.main)?.visibleFrame.height ?? CGFloat(maxHeight)) - 24
        let effectiveMax = max(minHeight, min(maxHeight, screenMax))

        // Screen Y increases upward, so dragging downward increases height
        let deltaDown = Double(dragStartMouseY - NSEvent.mouseLocation.y)
        let nextHeight = min(effectiveMax, max(minHeight, dragStartHeight + deltaDown))
        onHeightChange?(nextHeight)

        if let window, anchoredTopY > 0 {
            var frame = window.frame
            frame.size.height = CGFloat(nextHeight)
            frame.origin.y = anchoredTopY - CGFloat(nextHeight)
            window.setFrame(frame, display: true)
        }
    }
}
