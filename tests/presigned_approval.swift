// SPDX-License-Identifier: GPL-2.0-or-later
// The Python test inserts InstallPilot's actual Request, poll and cancel here.
import Foundation

enum Sharing { static let folder = URL(fileURLWithPath: CommandLine.arguments[1]) }
enum Bundle { static let main = (bundleIdentifier: Optional("org.example.Host"), test: true) }
enum UIApplication {
    enum State { case active }
    static let shared = (applicationState: State.active, test: true)
}
final class Gate {
    static let verifiedPort: UInt16? = 1
    var running = false
    var pending: Request?
    var offeredAt: TimeInterval = 0
    var prepared: (request: Request, time: TimeInterval)?
    // REQUEST AND POLL
}

let gate = Gate()
let first = String(repeating: "a", count: 32)
let second = String(repeating: "b", count: 32)
let digest = String(repeating: "c", count: 64)
let bid = "org.example.Editor"
let pre = Gate.Request(id: first, op: "prepare-update-v2", bundle: bid, digest: digest, size: 80,
                       previous: "8", candidate: "8.2")
func request(_ changes: [String: Any] = [:]) throws -> Bool {
    var fields: [String: Any] = ["id": second, "op": "upgrade-update-v2", "bundle": bid, "digest": digest,
                                 "size": 80, "previous": "8", "candidate": "8.2"]
    fields.merge(changes) { _, new in new }
    try JSONSerialization.data(withJSONObject: fields).write(to: Sharing.folder.appendingPathComponent("HengeInstall.request"))
    gate.poll()
    guard let offered = gate.pending else { return false }
    precondition(offered.update && offered.action == "Update")
    gate.cancel(offered)
    return true
}
func attempt(_ age: Double, _ changes: [String: Any] = [:]) throws -> Bool {
    gate.prepared = (pre, ProcessInfo.processInfo.systemUptime - age)
    return try request(changes)
}
let accepted = try attempt(1)
let replay = try request()
let stale = try attempt(60)
precondition(accepted && !replay && !stale)
for change: [String: Any] in [["id": first], ["bundle": bid + ".other"], ["bundle": "org.example.Host"],
                              ["size": 81], ["previous": "7"], ["candidate": "9"],
                              ["digest": String(repeating: "d", count: 64)]] {
    let offered = try attempt(1, change)
    precondition(!offered)
}
