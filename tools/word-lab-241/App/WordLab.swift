// SPDX-License-Identifier: GPL-2.0-or-later
import SwiftUI
import WordCard

@main struct WordLab: App {
    private let sample = "Henge counts letters"

    var body: some Scene {
        WindowGroup {
            ScrollView {
                VStack(alignment: .leading, spacing: 22) {
                    Label("WORD LAB", systemImage: "character.magnify")
                        .font(.headline).tracking(2).foregroundStyle(.indigo)
                    Text(sample).font(.largeTitle.bold())
                    Readout(sample)
                    ShareLink(item: sample) {
                        Label("Share sample", systemImage: "square.and.arrow.up")
                            .font(.headline).frame(maxWidth: .infinity).padding(.vertical, 8)
                    }
                    .buttonStyle(.borderedProminent).tint(.indigo)
                    Text("Choose Word Lens in the share sheet. Try sharing selected text from Notes too.")
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: 460).padding(24)
                .frame(maxWidth: .infinity)
            }
            .scrollBounceBehavior(.basedOnSize)
            .defaultScrollAnchor(.center)
        }
    }
}
