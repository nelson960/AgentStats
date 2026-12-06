import SwiftUI
import AppKit
import AgentStatsCore
import Darwin

@main
struct AgentStatsApplication: App {
    private static let instanceLease: AppLivenessLease = {
        do { return try AppLivenessLease.acquireAppInstance() }
        catch {
            let failure = error as NSError
            if failure.domain == NSPOSIXErrorDomain && failure.code == Int(EWOULDBLOCK) { exit(EXIT_SUCCESS) }
            let alert = NSAlert()
            alert.messageText = "AgentStats could not start"
            alert.informativeText = error.localizedDescription
            alert.runModal()
            exit(EXIT_FAILURE)
        }
    }()
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var model: AgentStatsModel

    init() {
        _ = Self.instanceLease
        _model = StateObject(wrappedValue: AgentStatsModel())
    }

    var body: some Scene {
        let _ = AppDelegate.registerTerminationHandler { [weak model] in
            model?.prepareForTermination()
        }
        MenuBarExtra {
            PopoverView(model: model)
        } label: {
            MenuBarView(model: model)
        }
        .menuBarExtraStyle(.window)

        Window("Agent Guard", id: "agent-guard") {
            AgentGuardWindow(model: model)
        }
        .defaultSize(width: 1000, height: 640)
        .windowResizability(.contentMinSize)
        .commands {
            CommandGroup(replacing: .appTermination) {
                Button("Close Window") {
                    AppDelegate.closeActiveWindow()
                }
                .keyboardShortcut("q", modifiers: .command)
            }
        }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    private static var allowExplicitQuit = false
    @MainActor private static var onTerminate: (() -> String?)?
    private var keyMonitor: Any?
    private var powerOffObserver: NSObjectProtocol?

    @MainActor
    static func registerTerminationHandler(_ handler: @escaping () -> String?) {
        onTerminate = handler
    }

    @MainActor
    private static let cachedAppIcon: NSImage? = {
        if let pngURL = Bundle.main.url(forResource: "AppIcon", withExtension: "png"),
           let data = try? Data(contentsOf: pngURL),
           let img = NSImage(data: data) {
            return img
        }
        if let icnsURL = Bundle.main.url(forResource: "AppIcon", withExtension: "icns"),
           let data = try? Data(contentsOf: icnsURL),
           let img = NSImage(data: data) {
            return img
        }
        return Bundle.main.image(forResource: "AppIcon")
    }()

    @MainActor
    static func resolvedAppIcon() -> NSImage? {
        cachedAppIcon
    }

    @MainActor
    static func quitExplicitly() {
        if let error = onTerminate?() {
            let alert = NSAlert()
            alert.alertStyle = .warning
            alert.messageText = "Some hook cleanup did not finish"
            alert.informativeText = error
            alert.addButton(withTitle: "Quit AgentStats")
            alert.runModal()
        }
        allowExplicitQuit = true
        NSApplication.shared.terminate(nil)
    }

    @MainActor
    static func closeActiveWindow() {
        let target = NSApp.keyWindow
            ?? NSApp.windows.first(where: { $0.isVisible && $0.canBecomeKey })
        guard let window = target else { return }
        if window.styleMask.contains(.closable) {
            window.performClose(nil)
        } else {
            window.orderOut(nil)
        }
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
        if let icon = Self.resolvedAppIcon() {
            NSApp.applicationIconImage = icon
        }

        // Allow macOS shutdown / restart / logout cleanly without blocking OS termination
        powerOffObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.willPowerOffNotification,
            object: nil,
            queue: .main
        ) { _ in
            Self.allowExplicitQuit = true
        }

        // In an LSUIElement/.accessory menu bar app, intercept Cmd+Q and Cmd+W across
        // secondary windows and popovers so Cmd+Q closes the active window without quitting.
        keyMonitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { event in
            let mods = event.modifierFlags.intersection(.deviceIndependentFlagsMask)
            guard mods == .command,
                  let chars = event.charactersIgnoringModifiers?.lowercased() else {
                return event
            }
            if chars == "q" || chars == "w" {
                Self.closeActiveWindow()
                return nil
            }
            return event
        }
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if Self.allowExplicitQuit {
            _ = Self.onTerminate?()
            return .terminateNow
        }
        return .terminateCancel
    }

    func applicationWillTerminate(_ notification: Notification) {
        _ = Self.onTerminate?()
    }

    deinit {
        if let keyMonitor {
            NSEvent.removeMonitor(keyMonitor)
        }
        if let powerOffObserver {
            NSWorkspace.shared.notificationCenter.removeObserver(powerOffObserver)
        }
    }
}
