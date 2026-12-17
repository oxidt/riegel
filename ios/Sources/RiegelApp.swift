import SwiftUI

@main
struct RiegelApp: App {
    @State private var model = AppModel()

    var body: some Scene {
        WindowGroup {
            RootView().environment(model)
        }
    }
}

struct RootView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        Group {
            switch model.screen {
            case .starting:
                ProgressView()
            case .connect:
                ConnectView(onDone: nil)
            case .locked:
                UnlockView()
            case .unlocked:
                VaultView()
            }
        }
        .alert(
            "Something went wrong",
            isPresented: Binding(get: { model.startupError != nil }, set: { if !$0 { model.startupError = nil } })
        ) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(model.startupError ?? "")
        }
        .sheet(isPresented: Binding(get: { model.setupShown }, set: { model.setupShown = $0 })) {
            SetupView()
        }
        .onChange(of: scenePhase) { _, phase in
            if phase == .active { PrivacyShield.hide() } else { PrivacyShield.show() }
            model.scenePhaseChanged(to: phase)
        }
    }
}
