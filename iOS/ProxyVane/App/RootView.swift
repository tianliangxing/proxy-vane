import SwiftUI

struct RootView: View {
    @EnvironmentObject private var i18n: MobileI18n
    @EnvironmentObject private var model: ConfigModel
    @EnvironmentObject private var tunnel: TunnelManager
    @AppStorage("acceptedDisclosureVersion") private var acceptedVersion = 0

    var body: some View {
        Group {
            if model.loadFailed {
                VStack(spacing: 16) {
                    Text(i18n.t("config.loadFailed"))
                    Button(i18n.t("config.retry")) { model.reload() }
                    if tunnel.isOn {
                        Button(i18n.t("config.stop")) { Task { await tunnel.setEnabled(false) } }
                    }
                }.padding()
            } else {
                tabs
            }
        }
        .alert(i18n.t("config.saveFailed"), isPresented: $model.saveFailed) {}
        .fullScreenCover(isPresented: Binding(get: { acceptedVersion < DisclosureView.version }, set: { _ in })) {
            DisclosureView { acceptedVersion = DisclosureView.version }
                .environmentObject(i18n)
        }
    }

    private var tabs: some View {
        TabView {
            StatusView()
                .tabItem { Label(i18n.t("tab.status"), systemImage: "power") }
            RulesView()
                .tabItem { Label(i18n.t("tab.rules"), systemImage: "list.bullet") }
            ProxiesView()
                .tabItem { Label(i18n.t("tab.proxies"), systemImage: "server.rack") }
        }
    }
}
