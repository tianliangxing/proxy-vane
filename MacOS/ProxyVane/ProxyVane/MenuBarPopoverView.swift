import SwiftUI

struct MenuBarPopoverView: View {
    @ObservedObject var viewModel: ProxyVaneViewModel
    @AppStorage("uiLocale") private var uiLocale: String = "zh-CN"
    let onOpenMain: () -> Void
    let onQuit: () -> Void

    private var isZh: Bool { uiLocale.lowercased().hasPrefix("zh") }

    private var statusSubtitle: String {
        if let err = viewModel.routingError { return err }
        if viewModel.routing.pending {
            return isZh ? "等待网络扩展就绪" : "Waiting for extension"
        }
        if viewModel.isPaused {
            return isZh ? "已暂停（全部直连）" : "Paused (All Direct)"
        }
        return isZh ? "代理运行中" : "Routing Active"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            // Header: Status & Bypass Toggle
            HStack(spacing: 10) {
                Circle()
                    .fill(viewModel.isPaused ? Color.orange : Color.green)
                    .frame(width: 9, height: 9)

                VStack(alignment: .leading, spacing: 1) {
                    Text(isZh ? "寻风" : "ProxyVane")
                        .font(.system(size: 13.5, weight: .semibold))
                    Text(statusSubtitle)
                        .font(.system(size: 11))
                        .foregroundColor(.secondary)
                }

                Spacer()

                Toggle("", isOn: Binding(
                    get: { !viewModel.isPaused },
                    set: { enabled in viewModel.runRoutingAction { try await viewModel.setPaused(!enabled) } }
                ))
                .toggleStyle(.switch)
                .labelsHidden()
                .controlSize(.small)
            }

            Divider()

            // Active Profile Switcher
            VStack(alignment: .leading, spacing: 4) {
                Text(isZh ? "配置方案" : "Profile")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundColor(.secondary)

                Picker(isZh ? "配置方案" : "Profile", selection: Binding(
                    get: { viewModel.activeProfile },
                    set: { name in viewModel.runRoutingAction { try await viewModel.switchProfile(to: name) } }
                )) {
                    ForEach(viewModel.profiles, id: \.self) { name in
                        Text(name).tag(name)
                    }
                }
                .labelsHidden()
                .pickerStyle(.menu)
            }

            // Default Proxy Quick Selector
            if !viewModel.proxyConfigs.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text(isZh ? "默认代理" : "Default Proxy")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundColor(.secondary)

                    ForEach(viewModel.proxyConfigs.prefix(4)) { proxy in
                        let isSelected = viewModel.effectiveDefaultProxy?.id == proxy.id
                        let latency = (viewModel.health(for: proxy)?["latencyMs"] as? Int)
                        Button(action: { viewModel.runRoutingAction { try await viewModel.setDefaultProxy(proxy.id) } }) {
                            HStack(spacing: 8) {
                                Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                                    .font(.system(size: 12))
                                    .foregroundColor(isSelected ? .accentColor : .secondary)
                                Text(proxy.name.isEmpty ? "\(proxy.type.uppercased()) \(proxy.host):\(proxy.port)" : proxy.name)
                                    .font(.system(size: 12, weight: isSelected ? .semibold : .regular))
                                    .lineLimit(1)
                                Spacer()
                                if let ms = latency {
                                    Text("\(ms) ms")
                                        .font(.system(size: 10.5, design: .monospaced))
                                        .foregroundColor(ms > 150 ? .orange : .green)
                                }
                            }
                            .padding(.vertical, 4)
                            .padding(.horizontal, 6)
                            .background(isSelected ? Color.accentColor.opacity(0.10) : Color.clear)
                            .cornerRadius(6)
                        }
                        .buttonStyle(.plain)
                    }
                }
            }

            // Quick DNS Toggle
            HStack {
                Text(isZh ? "DNS 域名匹配" : "DNS Domain Matching")
                    .font(.system(size: 12))
                Spacer()
                Toggle("", isOn: Binding(
                    get: { viewModel.isDNSEnabled },
                    set: { _ in viewModel.toggleDNS() }
                ))
                .toggleStyle(.switch)
                .labelsHidden()
                .controlSize(.small)
            }

            Divider()

            // Footer Actions
            HStack(spacing: 8) {
                Button(action: onOpenMain) {
                    Text(isZh ? "打开主界面" : "Open ProxyVane")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)

                Button(isZh ? "退出" : "Quit", action: onQuit)
                    .controlSize(.small)
            }
        }
        .padding(14)
        .frame(width: 280)
    }
}
