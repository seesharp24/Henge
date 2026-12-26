// SPDX-License-Identifier: GPL-2.0-or-later
public struct Measurement {
    public let words: Int
    public let letters: Int
    public let longest: String
    public let truncated: Bool

    public init(_ text: String) {
        let sample = text.prefix(4097)
        truncated = sample.count > 4096
        let tokens = sample.prefix(4096).split { !$0.isLetter }
        words = tokens.count
        letters = tokens.reduce(0) { $0 + $1.count }
        let word = tokens.max { $0.count < $1.count } ?? ""
        longest = word.isEmpty ? "—" : word.prefix(60).uppercased() + (word.count > 60 ? "…" : "")
    }
}
