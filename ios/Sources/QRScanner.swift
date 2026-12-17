import AVFoundation
import SwiftUI
import VisionKit

/// Apple's scanner owns camera permission, capture, QR recognition and teardown.
struct QRScanner: View {
    let scanned: (String) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var error: String?
    @State private var cameraAllowed = AVCaptureDevice.authorizationStatus(for: .video) == .authorized

    var body: some View {
        NavigationStack {
            Group {
                if cameraAllowed && DataScannerViewController.isSupported && DataScannerViewController.isAvailable {
                    ScannerCamera(scanned: scanned, failed: { error = $0 })
                        .ignoresSafeArea()
                } else {
                    ContentUnavailableView(
                        "Camera Unavailable", systemImage: "camera",
                        description: Text("Allow camera access in Settings, or close this screen and paste the pairing code."))
                }
            }
            .overlay(alignment: .bottom) {
                if let error {
                    Text(error).padding().background(.regularMaterial)
                } else {
                    Text("Point the camera at the code your Mac shows.")
                        .font(.callout)
                        .padding()
                        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
                        .padding()
                }
            }
            .task {
                if AVCaptureDevice.authorizationStatus(for: .video) == .notDetermined {
                    cameraAllowed = await AVCaptureDevice.requestAccess(for: .video)
                }
            }
            .navigationTitle("Scan QR Code")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Close") { dismiss() } }
            }
        }
    }
}

private struct ScannerCamera: UIViewControllerRepresentable {
    let scanned: (String) -> Void
    let failed: (String) -> Void

    func makeCoordinator() -> Coordinator { Coordinator(scanned: scanned, failed: failed) }

    func makeUIViewController(context: Context) -> DataScannerViewController {
        let scanner = DataScannerViewController(
            recognizedDataTypes: [.barcode(symbologies: [.qr])],
            qualityLevel: .accurate, recognizesMultipleItems: false,
            isHighFrameRateTrackingEnabled: false, isGuidanceEnabled: true, isHighlightingEnabled: true)
        scanner.delegate = context.coordinator
        do {
            try scanner.startScanning()
        } catch {
            DispatchQueue.main.async { failed("The camera could not start. Close this screen and paste the pairing code.") }
        }
        return scanner
    }

    func updateUIViewController(_ scanner: DataScannerViewController, context: Context) {}

    static func dismantleUIViewController(_ scanner: DataScannerViewController, coordinator: Coordinator) {
        scanner.stopScanning()
    }

    final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        let scanned: (String) -> Void
        let failed: (String) -> Void
        private var delivered = false

        init(scanned: @escaping (String) -> Void, failed: @escaping (String) -> Void) {
            self.scanned = scanned
            self.failed = failed
        }

        func dataScanner(_ scanner: DataScannerViewController, didAdd items: [RecognizedItem], allItems: [RecognizedItem]) {
            guard !delivered else { return }
            for item in items {
                if case .barcode(let barcode) = item, let value = barcode.payloadStringValue,
                   ScannedCode.isRiegel(value) {
                    delivered = true
                    scanner.stopScanning()
                    scanned(value)
                    return
                }
            }
        }

        func dataScanner(
            _ scanner: DataScannerViewController,
            becameUnavailableWithError error: DataScannerViewController.ScanningUnavailable
        ) {
            failed("The camera is unavailable. Close this screen and paste the pairing code.")
        }
    }
}

/// Which scanned QR codes go to the connect screen: pairing codes, and also
/// old join strings and recovery kits, so those get their own message
/// instead of being silently ignored. Anything else (or anything too long)
/// is not ours.
enum ScannedCode {
    static let prefixes = ["riegel-pair-1.", "riegel-sync-1.", "riegel-recovery-1.", "riegel-recovery-2."]

    static func isRiegel(_ value: String) -> Bool {
        value.utf8.count <= 8192 && prefixes.contains { value.hasPrefix($0) }
    }
}
