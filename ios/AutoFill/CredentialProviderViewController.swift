import AuthenticationServices
import SwiftUI

/// The system's entry points, handed to `AutoFillModel`. Face ID needs a
/// visible sheet, so nothing is filled without user interaction.
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private lazy var model = AutoFillModel(context: extensionContext)

    #if os(macOS)
    // No storyboard: the sheet is the SwiftUI view, at a fixed size.
    override func loadView() {
        let host = NSHostingController(rootView: AutoFillView().environment(model))
        addChild(host)
        view = host.view
        preferredContentSize = NSSize(width: 420, height: 520)
    }
    #else
    override func viewDidLoad() {
        super.viewDidLoad()
        let host = UIHostingController(rootView: AutoFillView().environment(model))
        addChild(host)
        host.view.frame = view.bounds
        host.view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        view.addSubview(host.view)
        host.didMove(toParent: self)
    }
    #endif

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        model.showList(for: serviceIdentifiers, passkey: nil)
    }

    override func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier], requestParameters: ASPasskeyCredentialRequestParameters
    ) {
        model.showList(for: serviceIdentifiers, passkey: requestParameters)
    }

    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        model.cancel(.userInteractionRequired)
    }

    override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        model.provide(credentialRequest)
    }

    override func prepareInterface(forPasskeyRegistration registrationRequest: any ASCredentialRequest) {
        model.prepareRegistration(registrationRequest)
    }

    override func prepareInterfaceForExtensionConfiguration() {
        model.configure()
    }
}
