// SPDX-License-Identifier: GPL-2.0-or-later
import Foundation

private final class Anchor: NSObject {}

public enum Signal {
    public static func read(_ attempt: Int) -> (message: String, resource: Data?) {
        let bundle = Bundle(for: Anchor.self)
        let message = "HengeSignal • call \(attempt)"
        guard bundle.bundleIdentifier == "com.seesharp24.HengeSignal241",
              bundle.bundleURL.lastPathComponent == "HengeSignal.framework",
              let url = bundle.url(forResource: "Beacon", withExtension: "txt") else {
            return (message, nil)
        }
        return (message, try? Data(contentsOf: url))
    }
}
