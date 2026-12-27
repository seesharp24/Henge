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
    static var verifiedPort: UInt16? = 1
    var running = false
    var started: [String] = []
    func start(_ request: Request) { started.append(request.op) }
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
    gate.poll(autoApproveChecks: true)
    precondition(gate.started.isEmpty)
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

let fixture = "com.seesharp24.HengeFileTest241"
func submit(_ op: String, target: String, archive: Bool = false, automatic: Bool,
            nonce: String = first) throws {
    var fields: [String: Any] = ["id": nonce, "op": op, "bundle": target, "size": archive ? 80 : 0,
                                 "digest": archive ? digest : ""]
    if op == "prepare-update-v2" {
        fields["previous"] = "8"
        fields["candidate"] = "8.2"
    }
    try JSONSerialization.data(withJSONObject: fields).write(to: Sharing.folder.appendingPathComponent("HengeInstall.request"))
    gate.started.removeAll()
    gate.poll(autoApproveChecks: automatic)
}

for (op, target, archive) in [("probe", "", false), ("inspect-app-v2", bid, false),
                              ("inspect-file-test-v1", fixture, false), ("prepare-file-test-v1", fixture, true),
                              ("prepare-update-v2", bid, true)] {
    try submit(op, target: target, archive: archive, automatic: false)
    precondition(gate.started.isEmpty && gate.pending?.op == op)
    // Changing the toggle must leave a previously offered dialog alone.
    gate.poll(autoApproveChecks: true)
    precondition(gate.started.isEmpty && gate.pending?.op == op)
    gate.cancel(gate.pending!)
    try submit(op, target: target, archive: archive, automatic: true)
    precondition(gate.started == [op] && gate.pending == nil)
}

for automatic in [false, true] {
    try submit("install", target: bid, archive: true, automatic: automatic)
    precondition(gate.started.isEmpty && gate.pending?.action == "Install")
    gate.cancel(gate.pending!)
    let prepared = Gate.Request(id: first, op: "prepare-file-test-v1", bundle: fixture, digest: digest, size: 80)
    gate.prepared = (prepared, ProcessInfo.processInfo.systemUptime)
    try submit("upgrade-file-test-v1", target: fixture, archive: true, automatic: automatic, nonce: second)
    precondition(gate.started.isEmpty && gate.pending?.action == "Update")
    gate.cancel(gate.pending!)
}
for (op, target, archive) in [("inspect-app-v2", "org.example.Host", false), ("inspect-app-v2", bid, true),
                              ("prepare-update-v2", bid, false), ("unknown", bid, false)] {
    try submit(op, target: target, archive: archive, automatic: true)
    precondition(gate.started.isEmpty && gate.pending == nil)
}
Gate.verifiedPort = nil
try submit("probe", target: "", automatic: true)
precondition(gate.started.isEmpty && gate.pending == nil)
