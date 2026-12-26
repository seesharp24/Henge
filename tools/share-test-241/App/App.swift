// SPDX-License-Identifier: GPL-2.0-or-later
import SwiftUI
import HengeTextKit

@main struct ShareTest: App {
    var body: some Scene { WindowGroup { SampleView() } }
}

struct SampleView: View {
    #if SHARE_V2
    private let sample = "Henge update 2"
    private let heading = "Share a sample · V2"
    #else
    private let sample = "Henge 241"
    private let heading = "Share a sample"
    #endif
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 22) {
                Label("HENGE   /   SHARE TEST", systemImage: "square.and.arrow.up")
                    .font(.caption.bold()).tracking(1.5).foregroundStyle(.teal)
                Text(heading).font(.largeTitle.bold())
                Readout(sample)
                ShareLink(item: sample) {
                    Label("Share “\(sample)”", systemImage: "square.and.arrow.up")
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
