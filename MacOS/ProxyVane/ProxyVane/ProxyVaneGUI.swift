import SwiftUI
import ServiceManagement
import Darwin

enum SingleInstanceGuard {
    static let activateNotification = Notification.Name("io.github.shuangxingtian.proxyvane.activateMainWindow")
    private static var lockFD: Int32 = -1

    /// Enforces a single GUI process without blocking CLI invocations (`ProxyVane --...`).
    /// Uses a per-user `flock` inside the app container temp dir and wakes an existing
    /// instance (including menu-bar-hidden `.accessory` processes) via sandbox-safe
    /// nil-payload `DistributedNotificationCenter`.
    static func acquireOrActivateExisting() -> Bool {
        let lockPath = (NSTemporaryDirectory() as NSString)
            .appendingPathComponent("proxyvane-gui-\(getuid()).lock")
        let fd = open(lockPath, O_CREAT | O_RDWR, S_IRUSR | S_IWUSR)
        guard fd >= 0 else {
            return true
        }
        if flock(fd, LOCK_EX | LOCK_NB) != 0 {
            let err = errno
            close(fd)
            if err == EWOULDBLOCK || err == EAGAIN {
                DistributedNotificationCenter.default().postNotificationName(
                    activateNotification,
                    object: nil,
                    userInfo: nil,
                    deliverImmediately: true
                )
                if let bundleId = Bundle.main.bundleIdentifier {
                    let selfPid = ProcessInfo.processInfo.processIdentifier
                    for app in NSRunningApplication.runningApplications(withBundleIdentifier: bundleId)
                    where app.processIdentifier != selfPid {
                        app.activate()
                    }
                }
                return false
            }
            return true
        }
        lockFD = fd
        return true
    }
}

// launch-at-login. Separates desired preference from real SMAppService status and surfaces
// registration/unregistration failures instead of reporting false success.
enum LoginItem {
    enum SystemState: String {
        case enabled
        case disabled
        case requiresApproval
    }

    static var desiredEnabled: Bool { UserDefaults.standard.bool(forKey: "runAtStartup") }

    static var systemState: SystemState {
        switch SMAppService.mainApp.status {
        case .enabled: return .enabled
        case .requiresApproval: return .requiresApproval
        default: return .disabled
        }
    }

    static var isEnabled: Bool {
        systemState == .enabled
    }

    @discardableResult
    static func setEnabled(_ enabled: Bool) throws -> SystemState {
        try applyToSystemStrict(enabled)
        let state = systemState
        UserDefaults.standard.set(enabled, forKey: "runAtStartup")
        return state
    }

    static func applyToSystemStrict(_ enabled: Bool) throws {
        if enabled {
            if SMAppService.mainApp.status != .enabled {
                try SMAppService.mainApp.register()
            }
        } else {
            if SMAppService.mainApp.status == .enabled || SMAppService.mainApp.status == .requiresApproval {
                try SMAppService.mainApp.unregister()
            }
        }
    }

    // Reconcile login item on app launch without revoking a pending System Settings approval.
    static func syncOnLaunch() {
        let desired = desiredEnabled
        let status = SMAppService.mainApp.status
        if desired {
            if status != .enabled && status != .requiresApproval {
                try? SMAppService.mainApp.register()
            }
        } else if status == .enabled || status == .requiresApproval {
            try? SMAppService.mainApp.unregister()
        }
    }

    // Best-effort sync on non-interactive contexts.
    static func applyToSystem(_ enabled: Bool) {
        try? applyToSystemStrict(enabled)
    }
}

// no @main here, main.swift starts this for a normal launch (and the command line mode otherwise)
struct ProxyVaneGUIApp: App {
    @StateObject private var viewModel = ProxyVaneViewModel()
    @NSApplicationDelegateAdaptor(AppDelegate.self) var appDelegate

    var body: some Scene {
        WindowGroup {
            WebShellView(viewModel: viewModel)
                .frame(minWidth: 960, minHeight: 640)
                .background(WindowAccessor())
                .onAppear {
                    AppDelegate.viewModel = viewModel
                    AppDelegate.shared?.refreshPopoverContent()
                }
        }
        .defaultSize(width: 1240, height: 780)
        .windowStyle(.hiddenTitleBar)
        .commands {
            CommandGroup(replacing: .newItem) { }
            CommandGroup(replacing: .help) {
                Button("Documentation") {
                    if let url = URL(string: "https://github.com/ShuangxingTian/proxy-vane") {
                        NSWorkspace.shared.open(url)
                    }
                }
            }
        }
    }
}

class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
    static var viewModel: ProxyVaneViewModel?
    static weak var shared: AppDelegate?
    static weak var mainWindow: NSWindow?
    // set at launch, tells WindowAccessor to keep the first window hidden
    static var startHidden = false

    private var statusItem: NSStatusItem?
    private let popover = NSPopover()
    private var activateObserver: NSObjectProtocol?

    private var closeToMenuBar: Bool { UserDefaults.standard.bool(forKey: "closeToMenuBar") }

    private static let windowThemeKey = "uiWindowTheme"
    private static let windowLocaleKey = "uiLocale"
    private static let lightCanvasColor = NSColor(srgbRed: 0xF7 / 255.0, green: 0xF6 / 255.0, blue: 0xF3 / 255.0, alpha: 1.0)
    private static let darkCanvasColor = NSColor(srgbRed: 0x18 / 255.0, green: 0x18 / 255.0, blue: 0x1A / 255.0, alpha: 1.0)
    private static let dynamicCanvasColor = NSColor(name: nil) { appearance in
        appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua ? darkCanvasColor : lightCanvasColor
    }

    @discardableResult
    @MainActor
    static func applyWindowTheme(_ theme: String, persist: Bool = true) -> String {
        let normalized: String
        switch theme {
        case "light", "dark", "system": normalized = theme
        default: normalized = "light"
        }
        if persist {
            UserDefaults.standard.set(normalized, forKey: windowThemeKey)
        }
        let appearance: NSAppearance?
        let bgColor: NSColor
        switch normalized {
        case "light":
            appearance = NSAppearance(named: .aqua)
            bgColor = lightCanvasColor
        case "dark":
            appearance = NSAppearance(named: .darkAqua)
            bgColor = darkCanvasColor
        default:
            appearance = nil
            bgColor = dynamicCanvasColor
        }
        NSApp.appearance = appearance
        if let window = mainWindow {
            window.appearance = appearance
            window.backgroundColor = bgColor
            window.titlebarSeparatorStyle = .none
        }
        let effective = (mainWindow?.effectiveAppearance ?? NSApp.effectiveAppearance)
        return effective.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua ? "dark" : "light"
    }

    static var savedWindowTheme: String {
        UserDefaults.standard.string(forKey: windowThemeKey) ?? "light"
    }

    static var savedWindowLocale: String {
        if let saved = UserDefaults.standard.string(forKey: windowLocaleKey), !saved.isEmpty {
            return saved.lowercased().hasPrefix("zh") ? "zh-CN" : "en"
        }
        let preferred = Locale.preferredLanguages.first?.lowercased() ?? "zh"
        return preferred.hasPrefix("zh") ? "zh-CN" : "en"
    }

    @MainActor
    static func applyWindowTitle(for locale: String) {
        let isZh = locale.lowercased().hasPrefix("zh")
        mainWindow?.title = isZh ? "寻风" : "ProxyVane"
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        AppDelegate.shared = self
        NSWindow.allowsAutomaticWindowTabbing = false
        AppDelegate.applyWindowTheme(AppDelegate.savedWindowTheme, persist: false)
        setupStatusItem()
        LoginItem.syncOnLaunch()

        activateObserver = DistributedNotificationCenter.default().addObserver(
            forName: SingleInstanceGuard.activateNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            self?.showMainWindow()
        }

        let isDefaultLaunch = notification.userInfo?[NSApplication.launchIsDefaultUserInfoKey] as? Bool ?? true
        if !isDefaultLaunch && LoginItem.isEnabled {
            AppDelegate.startHidden = true
            NSApp.setActivationPolicy(.accessory)
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showMainWindow()
        return false
    }

    func applicationWillTerminate(_ notification: Notification) {
        if let observer = activateObserver {
            DistributedNotificationCenter.default().removeObserver(observer)
            activateObserver = nil
        }
    }

    // Never let AppKit auto-quit when closing popovers or status menus (#233).
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        return false
    }

    func windowWillClose(_ notification: Notification) {
        guard let window = notification.object as? NSWindow,
              window === AppDelegate.mainWindow,
              !closeToMenuBar else { return }
        NSApp.terminate(nil)
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        guard closeToMenuBar else { return true }
        sender.orderOut(nil)
        NSApp.setActivationPolicy(.accessory)
        return false
    }

    private func setupStatusItem() {
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        item.button?.image = NSImage(named: "MenuBarRoute")
        item.button?.setAccessibilityLabel("ProxyVane")
        item.button?.action = #selector(togglePopover(_:))
        item.button?.target = self

        popover.behavior = .transient
        popover.animates = true
        refreshPopoverContent()
        statusItem = item
    }

    func refreshPopoverContent() {
        guard let vm = AppDelegate.viewModel else { return }
        popover.contentViewController = NSHostingController(
            rootView: MenuBarPopoverView(
                viewModel: vm,
                onOpenMain: { [weak self] in
                    self?.popover.performClose(nil)
                    self?.showMainWindow()
                },
                onQuit: {
                    NSApp.terminate(nil)
                }
            )
        )
    }

    @objc private func togglePopover(_ sender: AnyObject?) {
        guard let button = statusItem?.button else { return }
        if popover.isShown {
            popover.performClose(sender)
        } else {
            refreshPopoverContent()
            popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
            popover.contentViewController?.view.window?.makeKey()
        }
    }

    @objc private func showMainWindow() {
        NSApp.setActivationPolicy(.regular)
        AppDelegate.mainWindow?.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        AppDelegate.viewModel?.stopProxy()
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
            NSApp.reply(toApplicationShouldTerminate: true)
        }
        return .terminateLater
    }
}

// grabs the main SwiftUI window so the app delegate can intercept its close
struct WindowAccessor: NSViewRepresentable {
    func makeNSView(context: Context) -> NSView {
        let view = NSView()
        DispatchQueue.main.async {
            guard let window = view.window else { return }
            AppDelegate.mainWindow = window
            window.delegate = AppDelegate.shared
            window.titlebarAppearsTransparent = true
            window.titlebarSeparatorStyle = .none
            window.isMovableByWindowBackground = true
            AppDelegate.applyWindowTheme(AppDelegate.savedWindowTheme, persist: false)
            AppDelegate.applyWindowTitle(for: AppDelegate.savedWindowLocale)
            if AppDelegate.startHidden {
                AppDelegate.startHidden = false
                window.orderOut(nil)
            }
        }
        return view
    }

    func updateNSView(_ nsView: NSView, context: Context) {}
}
