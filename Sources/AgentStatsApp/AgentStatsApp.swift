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
    private let model: AgentStatsModel

    init() {
        _ = Self.instanceLease
        self.model = AgentStatsModel()
    }

    var body: some Scene {
        let _ = AppDelegate.registerTerminationHandler { [weak model] in
            model?.prepareForTermination()
        }
        MenuBarExtra {
            PopoverView(model: model)
        } label: {
            MenuBarView(indicator: model.menuBarIndicator)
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
    private var themeObserver: NSObjectProtocol?
    @MainActor private static var currentPreference: AppAppearance = .system

    @MainActor
    static func applyAppearance(_ appearance: AppAppearance, forceRedraw: Bool = false) {
        currentPreference = appearance
        guard let app = NSApp else { return }
        let resolved: NSAppearance?
        switch appearance {
        case .system: resolved = nil
        case .light: resolved = NSAppearance(named: .aqua)
        case .dark: resolved = NSAppearance(named: .darkAqua)
        }
        if app.appearance?.name != resolved?.name {
            app.appearance = resolved
        }
        for window in app.windows {
            if window.appearance?.name != resolved?.name {
                window.appearance = resolved
            }
            if forceRedraw {
                window.viewsNeedDisplay = true
            }
        }
    }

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
    static func showAboutPanel(appearance: AppAppearance) {
        let shortVersion = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0.3.0"
        let paragraph = NSMutableParagraphStyle()
        paragraph.alignment = .center
        paragraph.paragraphSpacing = 3

        let credits = NSMutableAttributedString()
        let baseAttrs: [NSAttributedString.Key: Any] = [
            .font: NSFont.systemFont(ofSize: 11),
            .foregroundColor: NSColor.secondaryLabelColor,
            .paragraphStyle: paragraph
        ]
        credits.append(NSAttributedString(string: "Nelson Alex\nMIT License\n", attributes: baseAttrs))
        if let repoURL = URL(string: "https://github.com/nelson960/AgentStats") {
            let linkAttrs: [NSAttributedString.Key: Any] = [
                .font: NSFont.systemFont(ofSize: 11),
                .link: repoURL,
                .paragraphStyle: paragraph
            ]
            credits.append(NSAttributedString(string: "GitHub", attributes: linkAttrs))
        }

        var options: [NSApplication.AboutPanelOptionKey: Any] = [
            .applicationName: "AgentStats",
            .applicationVersion: shortVersion,
            .version: "",
            .credits: credits,
            NSApplication.AboutPanelOptionKey(rawValue: "Copyright"): ""
        ]
        if let icon = resolvedAppIcon() {
            options[.applicationIcon] = icon
        }

        NSApp.activate(ignoringOtherApps: true)
        NSApp.orderFrontStandardAboutPanel(options: options)
        applyAppearance(appearance, forceRedraw: true)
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

        // Apply persisted appearance preference (System/Light/Dark) and track OS theme changes.
        Self.applyAppearance(ActivityPreferences().appearance, forceRedraw: true)
        themeObserver = DistributedNotificationCenter.default().addObserver(
            forName: NSNotification.Name("AppleInterfaceThemeChangedNotification"),
            object: nil,
            queue: .main
        ) { _ in
            DispatchQueue.main.async {
                Self.applyAppearance(Self.currentPreference, forceRedraw: true)
            }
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
        if let themeObserver {
            DistributedNotificationCenter.default().removeObserver(themeObserver)
        }
        if let keyMonitor {
            NSEvent.removeMonitor(keyMonitor)
        }
        if let powerOffObserver {
            NSWorkspace.shared.notificationCenter.removeObserver(powerOffObserver)
        }
    }
}
