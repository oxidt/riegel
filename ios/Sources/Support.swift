import Foundation
import SwiftUI
import UIKit
import UniformTypeIdentifiers

enum Clipboard {
    static let clearAfter: TimeInterval = 60

    /// Local only (not to other devices via Universal Clipboard), gone after a minute.
    static func copySecret(_ value: String) {
        UIPasteboard.general.setItems(
            [[UTType.utf8PlainText.identifier: value]],
            options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(clearAfter)])
    }
}

/// Keeps the app running while a sync holds the sync lock mid-request.
@MainActor
final class BackgroundTask {
    private var id: UIBackgroundTaskIdentifier = .invalid

    init(name: String) {
        id = UIApplication.shared.beginBackgroundTask(withName: name) { [weak self] in
            MainActor.assumeIsolated { self?.end() }
        }
    }

    func end() {
        guard id != .invalid else { return }
        UIApplication.shared.endBackgroundTask(id)
        id = .invalid
    }
}

/// Covers everything, sheets included, while the app is not active, so the
/// app switcher snapshot shows no secrets.
@MainActor
enum PrivacyShield {
    private static var window: UIWindow?

    static func show() {
        guard window == nil,
              let scene = UIApplication.shared.connectedScenes.compactMap({ $0 as? UIWindowScene }).first
        else { return }
        let cover = UIWindow(windowScene: scene)
        cover.windowLevel = .alert + 1
        cover.rootViewController = UIHostingController(rootView: PrivacyCover())
        cover.isHidden = false
        window = cover
    }

    static func hide() {
        window?.isHidden = true
        window = nil
    }
}

struct PrivacyCover: View {
    var body: some View {
        ZStack {
            Color(.systemBackground).ignoresSafeArea()
            VStack(spacing: 12) {
                Image(systemName: "lock.shield.fill").font(.system(size: 56)).foregroundStyle(.tint)
                Text("Riegel").font(.title2.bold())
            }
        }
        .accessibilityElement(children: .combine)
    }
}

extension EntrySummary {
    /// "github.com" from "https://github.com/login" or a bare "github.com".
    var host: String? { url.flatMap(Self.host(of:)) }

    static func host(of url: String) -> String? {
        let trimmed = url.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty else { return nil }
        let full = trimmed.contains("://") ? trimmed : "https://" + trimmed
        return URLComponents(string: full)?.host ?? trimmed
    }
}

/// An http(s) URL to open for an entry, or nil.
func openableURL(_ raw: String) -> URL? {
    let trimmed = raw.trimmingCharacters(in: .whitespaces)
    let full = trimmed.contains("://") ? trimmed : "https://" + trimmed
    guard let url = URL(string: full), ["http", "https"].contains(url.scheme?.lowercased() ?? "") else { return nil }
    return url
}
