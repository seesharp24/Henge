// SPDX-License-Identifier: GPL-2.0-or-later
import Foundation
import Darwin
import SwiftUI
import UIKit

// BEGIN PILOT THREAD
// The synchronous Rust entry point drives Tokio on its caller. Swift's cooperative
// pool has a small, fixed stack. Run each approved request on one short-lived thread.
private enum InstallPilotThread {
    static let requestedBytes = 8 * 1024 * 1024
    static let minimumBytes = 4 * 1024 * 1024

    static func run(_ operation: @escaping @Sendable (Int) -> String) async -> String {
        await withCheckedContinuation { (completion: CheckedContinuation<String, Never>) in
            let worker = Thread {
                let bytes = pthread_get_stacksize_np(pthread_self())
                guard !Thread.isMainThread, bytes >= minimumBytes else {
                    completion.resume(returning: "STOP Installer worker stack unavailable (\(bytes / 1024) KiB)")
                    return
                }
                let result = autoreleasepool { operation(bytes) }
                completion.resume(returning: result)
            }
            worker.name = "HengeInstallWorker"
            worker.qualityOfService = .utility
            worker.stackSize = requestedBytes
            worker.start()
        }
    }
}
// END PILOT THREAD

/// The internal WebDAV root is the only guest transport. No app group, listening
/// TCP service or pairing file ever needs to be exposed to macOS.
@MainActor final class InstallPilot: ObservableObject {
    static let shared = InstallPilot()
    static var verifiedPort: UInt16?
    static let marker = "Henge Install Pilot 3"
    @Published var pending: Request?
    @Published private(set) var running = false
    // A successful preflight authorizes only offering a second, explicit prompt.
    private var prepared: (request: Request, time: TimeInterval)?
    private var offeredAt: TimeInterval = 0

    struct Request: Decodable, Identifiable, Sendable {
        let id: String
        let op: String
        let bundle: String
        let digest: String
        let size: Int
        var probe: Bool { op == "probe" }
        var inspection: Bool { op == "inspect-file-test-v1" }
        var prepare: Bool { op == "prepare-file-test-v1" }
        var update: Bool { op == "upgrade-file-test-v1" }
        var hasArchive: Bool { !probe && !inspection }
        var valid: Bool {
            let hex = CharacterSet(charactersIn: "0123456789abcdef")
            guard id.utf8.count == 32 && id.unicodeScalars.allSatisfy({ hex.contains($0) }) else { return false }
            if probe { return bundle.isEmpty && digest.isEmpty && size == 0 }
            if inspection { return bundle == "com.seesharp24.HengeFileTest241" && size == 0 && digest.isEmpty }
            let legal = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-")
            let fixture = (prepare || update) && bundle == "com.seesharp24.HengeFileTest241"
            return (op == "install" || fixture) && (1...67108864).contains(size) &&
                digest.utf8.count == 64 && digest.unicodeScalars.allSatisfy({ hex.contains($0) }) &&
                (3...180).contains(bundle.utf8.count) && bundle.unicodeScalars.allSatisfy({ legal.contains($0) })
        }
        func matches(_ prior: Request) -> Bool {
            update && prior.prepare && prior.bundle == bundle && prior.size == size &&
                prior.digest == digest && prior.id != id
        }
        var title: String {
            if inspection { return "Inspect File Test" }
            if prepare { return "Check File Test update" }
            if update { return "Update File Test in place?" }
            return probe ? "Check iPad connection" : "Install on this iPad"
        }
        var action: String {
            if update { return "Update" }
            return op == "install" ? "Install" : "Check"
        }
        var prompt: String {
            if prepare || update {
                let info = "\(bundle)\n\(size) bytes\nSHA-256 prefix  \(digest.prefix(16))"
                if prepare {
                    return "Compare the signed IPA with installed build 1? This check makes no changes to the app.\n\n\(info)"
                }
                return "Installed build 1 → build 2 (1.1)\nTeam and application ID matched.\n\n\(info)\n\nCompare with Terminal. Record your taps first. Data retention is untested."
            }
            if inspection {
                return "Check the installed File Test build and signing fields on this iPad? Only a summary returns to the Mac. No app will be changed."
            }
            if probe {
                return "Use this iPad’s existing Henge pairing to look up Henge and check the file transfer service? No app will be installed."
            }
            return "Install a new app from your Mac?\n\n\(bundle)\n\(size) bytes\nSHA-256 prefix  \(digest.prefix(16))\n\nCompare this with Terminal before installing."
        }
        var input: URL { Sharing.folder.appendingPathComponent("HengeInstall-\(id).ipa") }
        func reply(_ message: String) {
            let url = Sharing.folder.appendingPathComponent("HengeInstall-\(id).reply")
            try? Data((message + "\n").utf8).write(to: url, options: .atomic)
        }
    }

    func poll() {
        guard !running, UIApplication.shared.applicationState == .active else { return }
        if let current = pending {
            if ProcessInfo.processInfo.systemUptime - offeredAt > 75 {
                pending = nil
                current.reply("STOP Approval timed out")
            }
            return
        }
        let url = Sharing.folder.appendingPathComponent("HengeInstall.request")
        let fm = FileManager.default
        guard let values = try? url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey, .contentModificationDateKey]),
              values.isRegularFile == true, values.isSymbolicLink != true, (values.fileSize ?? 9999) <= 1024 else { return }
        guard let changed = values.contentModificationDate, abs(changed.timeIntervalSinceNow) < 35,
              let bytes = try? Data(contentsOf: url), bytes.count <= 1024,
              let request = try? JSONDecoder().decode(Request.self, from: bytes), request.valid else {
            try? fm.removeItem(at: url)
            return
        }
        do { try fm.removeItem(at: url) } catch { return }
        let prior = prepared
        prepared = nil
        if request.update {
            guard let prior, request.matches(prior.request),
                  ProcessInfo.processInfo.systemUptime - prior.time < 60 else {
                request.reply("STOP Missing, expired or mismatched File Test preflight")
                return
            }
        }
        guard Self.verifiedPort != nil else {
            request.reply("STOP No successful built-in JIT port for this launch. Use Henge’s built-in JIT and wait for detach.")
            return
        }
        offeredAt = ProcessInfo.processInfo.systemUptime
        pending = request
        request.reply("WAIT Confirm the request in Henge on this iPad")
    }

    func cancel(_ r: Request) {
        pending = nil
        r.reply("STOP Cancelled in Henge")
    }

    func start(_ r: Request) {
        pending = nil
        guard !running, r.valid, ProcessInfo.processInfo.systemUptime - offeredAt < 76,
              let port = Self.verifiedPort, let own = Bundle.main.bundleIdentifier,
              henge_vm_state() == 1, henge_vm_sleeping() == 0, JITBootstrap.isLive,
              UIApplication.shared.applicationState == .active else {
            r.reply("STOP Start with Henge in front, JIT on and the Mac running")
            return
        }
        running = true
        HengeLog.log("install", Self.marker + " started " + r.op)
        r.reply("WAIT Starting the Henge Install Pilot 3 worker")
        Task { @MainActor in
            defer { running = false }
            let result = await InstallPilotThread.run { bytes in
                let stack = "Pilot 3 worker \(bytes / 1024) KiB"
                r.reply("WAIT \(stack) / checking local WireGuard, pairing and services")
                return Self.worker(r, port: port, own: own) + " / " + stack
            }
            let live = henge_vm_state() == 1 && henge_vm_sleeping() == 0 && JITBootstrap.isLive
            if live && r.prepare && result.hasPrefix("OK FILE TEST READY / ") {
                prepared = (r, ProcessInfo.processInfo.systemUptime)
            }
            let final = result + (live ? " / VM running, JIT live" : " / CHECK VM or JIT state")
            r.reply(final)
            HengeLog.log("install", final)
        }
    }

    nonisolated private static func worker(_ r: Request, port: UInt16, own: String) -> String {
        let fm = FileManager.default
        let privateURL = fm.temporaryDirectory.appendingPathComponent("pilot-" + UUID().uuidString + ".ipa")
        if r.hasArchive {
            do { try fm.moveItem(at: r.input, to: privateURL) }
            catch { return "STOP Could not take the staged IPA from Shared" }
        }
        defer { if r.hasArchive { try? fm.removeItem(at: privateURL) } }
        guard let data = try? JITPairingFileStore.data(), !data.isEmpty, data.count <= 65536 else {
            return "STOP Built-in JIT pairing record unavailable"
        }
        let session = henge_emproxy_begin()
        defer { henge_emproxy_end(session) }
        guard session.owned && session.ready else {
            return "STOP Henge needs its own WireGuard Loopback endpoint. Close SideStore and check WireGuard. " + String(cString: session.note)
        }
        var reply = [CChar](repeating: 0, count: 512)
        let path = r.hasArchive ? privateURL.path : ""
        let rc: Int32 = data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) -> Int32 in
            henge_pilot_run(raw.bindMemory(to: UInt8.self).baseAddress, raw.count,
                port, own, r.op, UInt64(r.size), path, r.bundle, r.digest, r.id, &reply, 512)
        }
        let message = String(cString: reply)
        return (rc == 0 ? "OK " : "STOP ") + (message.isEmpty ? "Pilot worker failed" : message) + " / internal EMProxy"
    }
}

@MainActor struct InstallPilotUI: ViewModifier {
    @ObservedObject private var pilot = InstallPilot.shared
    let ready: Bool
    init(ready: Bool) { self.ready = ready }
    func body(content: Content) -> some View {
        content
            .task(id: ready) {
                guard ready else { return }
                while !Task.isCancelled {
                    pilot.poll()
                    do { try await Task.sleep(for: .seconds(1)) } catch { return }
                }
            }
            .onDisappear { if let request = pilot.pending { pilot.cancel(request) } }
            .alert(item: $pilot.pending) { request in
                Alert(title: Text(request.title + " · Pilot 3"),
                      message: Text(request.prompt),
                      primaryButton: .default(Text(request.action)) { pilot.start(request) },
                      secondaryButton: .cancel { pilot.cancel(request) })
            }
    }
}
