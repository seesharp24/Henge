// SPDX-License-Identifier: GPL-2.0-or-later
import SwiftUI

public struct Report {
    public let preview: String
    public let words: Int
    public let characters: Int
    public let truncated: Bool

    public init(_ input: String) {
        let sample = String(input.prefix(4097))
        truncated = sample.count > 4096
        let text = String(sample.prefix(4096)).trimmingCharacters(in: .whitespacesAndNewlines)
        characters = text.count
        words = text.split(whereSeparator: { $0.isWhitespace }).count
        preview = String(text.prefix(120)).uppercased() + (text.count > 120 ? "…" : "")
    }
}

public struct Readout: View {
    private let report: Report
    public init(_ text: String) { report = Report(text) }

    public var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Label("HengeTextKit", systemImage: "textformat.abc")
                .font(.caption.bold()).foregroundStyle(.teal)
            Text(verbatim: report.preview).font(.title2.bold()).lineLimit(4)
            HStack(spacing: 32) {
                metric("Words", report.words)
                metric("Characters", report.characters)
            }
            if report.truncated {
                Text("First 4,096 characters only").font(.caption)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(20)
        .background(.teal.opacity(0.12), in: RoundedRectangle(cornerRadius: 20))
    }

    private func metric(_ name: String, _ number: Int) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(String(number)).font(.title.bold().monospacedDigit())
            Text(name).font(.subheadline).foregroundStyle(.secondary)
        }
    }
}
