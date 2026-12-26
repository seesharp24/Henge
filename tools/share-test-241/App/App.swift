// SPDX-License-Identifier: GPL-2.0-or-later
import SwiftUI
import HengeTextKit

@main struct ShareTest: App {
    var body: some Scene { WindowGroup { SampleView() } }
}

struct SampleView: View {
    private let sample = "Henge 241"
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 22) {
                Label("HENGE   /   SHARE TEST", systemImage: "square.and.arrow.up")
                    .font(.caption.bold()).tracking(1.5).foregroundStyle(.teal)
                Text("Share a sample").font(.largeTitle.bold())
                Readout(sample)
                ShareLink(item: sample) {
                    Label("Share “Henge 241”", systemImage: "square.and.arrow.up")
                        .font(.headline).frame(maxWidth: .infinity).padding(.vertical, 8)
                }
                .buttonStyle(.borderedProminent).tint(.teal).foregroundStyle(.black)
                Text("Choose Henge Text in the share sheet. Look under More if needed. Try sharing selected text from Notes too.")
                    .foregroundStyle(.secondary)
            }
            .frame(maxWidth: 440).padding(26)
            .frame(maxWidth: .infinity, minHeight: 520)
        }
        .scrollBounceBehavior(.basedOnSize)
        .defaultScrollAnchor(.center)
    }
}
