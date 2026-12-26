// SPDX-License-Identifier: GPL-2.0-or-later
import CryptoKit
import HengeSignal
import SwiftUI

@main
struct FrameworkTest: App {
    var body: some Scene { WindowGroup { TestView() } }
}

private struct TestView: View {
    @State private var attempt = 1

    var body: some View {
        let result = Signal.read(attempt)
        let hash = result.resource.map {
            SHA256.hash(data: $0).map { String(format: "%02x", $0) }.joined()
        }
        let success = hash == expectedDigest
        let accent = success ? Color(red: 0.76, green: 0.65, blue: 1) : .orange
        ZStack {
            LinearGradient(colors: [Color(red: 0.13, green: 0.08, blue: 0.25),
                                    Color(red: 0.04, green: 0.05, blue: 0.12)],
                           startPoint: .top, endPoint: .bottom).ignoresSafeArea()
            ScrollView {
                VStack(spacing: 20) {
                    Text("HENGE  /  FRAMEWORK TEST").font(.caption.bold()).tracking(2)
                    Image(systemName: success ? "square.stack.3d.up.fill" : "exclamationmark.triangle")
                        .font(.system(size: 68)).foregroundStyle(accent)
                    Text(success ? "Framework verified" : "Resource check failed")
                        .font(.largeTitle.bold()).multilineTextAlignment(.center)
                    Text(result.message).font(.title3.monospacedDigit())
                    Divider().overlay(accent.opacity(0.4))
                    Text("Beacon.txt").font(.headline)
                    Text(hash.map { "SHA-256   " + $0.prefix(12) } ?? "Missing resource")
                        .font(.body.monospaced()).foregroundStyle(accent)
                    Button {
                        attempt += 1
                    } label: {
                        Label("Run again", systemImage: "arrow.clockwise")
                            .font(.headline).frame(maxWidth: .infinity).padding(.vertical, 8)
                    }
                    .buttonStyle(.borderedProminent).tint(accent).foregroundStyle(.black)
                }
                .frame(maxWidth: 400).padding(28)
                .frame(maxWidth: .infinity, minHeight: 540)
            }
            .scrollBounceBehavior(.basedOnSize)
            .defaultScrollAnchor(.center)
        }
        .preferredColorScheme(.dark)
    }
}
