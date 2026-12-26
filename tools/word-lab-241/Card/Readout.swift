// SPDX-License-Identifier: GPL-2.0-or-later
import SwiftUI
import WordMeasure

public struct Readout: View {
    private let report: WordMeasure.Measurement

    public init(_ text: String) { report = WordMeasure.Measurement(text) }

    public var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Label("WordCard", systemImage: "textformat.abc")
                .font(.caption.bold()).foregroundStyle(.indigo)
            Text("Longest word").foregroundStyle(.secondary)
            Text(verbatim: report.longest).font(.title.bold()).lineLimit(3)
            Divider()
            Text("\(report.words) words   ·   \(report.letters) letters")
                .font(.headline.monospacedDigit())
            Text(report.truncated ? "WordMeasure · First 4,096 characters" : "WordMeasure")
                .font(.caption).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(20)
        .background(.indigo.opacity(0.1), in: RoundedRectangle(cornerRadius: 20))
    }
}
