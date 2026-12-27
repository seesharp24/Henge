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
    static let marker = "Henge Install Pilot 4"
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
        var previous: String?
        var candidate: String?
        var probe: Bool { op == "probe" }
        var inspection: Bool { op == "inspect-file-test-v1" || op == "inspect-app-v2" }
        var prepare: Bool { op == "prepare-file-test-v1" || op == "prepare-update-v2" }
        var update: Bool { op == "upgrade-file-test-v1" || op == "upgrade-update-v2" }
        var general: Bool { op == "prepare-update-v2" || op == "upgrade-update-v2" }
        var hasArchive: Bool { !probe && !inspection }
        // Only operations that return before device staging. Never infer this from a button title.
        var checkOnly: Bool { probe || inspection || prepare }
        private static func build(_ value: String?) -> [Int]? {
            guard let value else { return nil }
            let parts = value.split(separator: ".", omittingEmptySubsequences: false)
            guard (1...3).contains(parts.count) else { return nil }
            var result = [0, 0, 0]
            for (i, part) in parts.enumerated() {
                guard (1...9).contains(part.utf8.count), let n = Int(part), n >= 0,
                      String(n) == part else { return nil }
                result[i] = n
            }
            return result[0] > 0 ? result : nil
        }
        func protectsHost(_ own: String) -> Bool {
            let name = bundle.lowercased()
            return [own.lowercased(), "com.henge.app", "com.apple"].contains {
                name == $0 || name.hasPrefix($0 + ".")
            } || (op != "install" && name == "com.seesharp24.hengeprobe241")
        }
        var valid: Bool {
            let hex = CharacterSet(charactersIn: "0123456789abcdef")
            guard id.utf8.count == 32 && id.unicodeScalars.allSatisfy({ hex.contains($0) }) else { return false }
            let fixture = "com.seesharp24.HengeFileTest241"
            if general {
                guard bundle.lowercased() != fixture.lowercased(),
                      let old = Self.build(previous), let new = Self.build(candidate),
                      old.lexicographicallyPrecedes(new) else { return false }
            } else if previous != nil || candidate != nil { return false }
            if probe { return bundle.isEmpty && digest.isEmpty && size == 0 }
            let legal = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-")
            let parts = bundle.split(separator: ".", omittingEmptySubsequences: false)
            guard (3...180).contains(bundle.utf8.count), bundle.unicodeScalars.allSatisfy({ legal.contains($0) }),
                  parts.count >= 2, !parts.contains(""), !protectsHost("com.henge.app") else { return false }
            if inspection { return (op == "inspect-app-v2" || bundle == fixture) && size == 0 && digest.isEmpty }
            return (op == "install" || general || ((prepare || update) && bundle == fixture)) &&
                (1...67108864).contains(size) && digest.utf8.count == 64 &&
                digest.unicodeScalars.allSatisfy({ hex.contains($0) })
        }
        func matches(_ prior: Request) -> Bool {
            update && prior.prepare && prior.general == general &&
                prior.previous == previous && prior.candidate == candidate &&
                prior.bundle == bundle && prior.size == size &&
                prior.digest == digest && prior.id != id
        }
        var title: String {
            if op == "inspect-app-v2" { return "Inspect installed app" }
            if general { return prepare ? "Check app update" : "Update app in place?" }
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
                if general, let previous, let candidate {
                    if prepare {
                        return "Check build \(previous) → \(candidate) and signing identity? This makes no changes to the app.\n\n\(info)"
                    }
                    return "Installed build \(previous) → build \(candidate)\nTeam and application ID matched.\n\n\(info)\n\nCompare with Terminal. Back up important app data first."
                }
                if prepare {
                    return "Compare the signed IPA with installed build 1? This check makes no changes to the app.\n\n\(info)"
                }
                return "Installed build 1 → build 2 (1.1)\nTeam and application ID matched.\n\n\(info)\n\nCompare with Terminal. Record your taps first. Data retention is untested."
            }
            if inspection {
                if op == "inspect-app-v2" {
                    return "Check the installed build and identity fields for \(bundle)? Only a summary returns to the Mac. No app will be changed."
                }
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

    func poll(autoApproveChecks: Bool) {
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
        guard let own = Bundle.main.bundleIdentifier, !request.protectsHost(own) else {
            request.reply("STOP Henge and its helper are protected")
            return
        }
        if request.update {
            guard let prior, request.matches(prior.request),
                  ProcessInfo.processInfo.systemUptime - prior.time < 60 else {
                request.reply("STOP Missing, expired or mismatched update preflight")
                return
            }
        }
        guard Self.verifiedPort != nil else {
            request.reply("STOP No successful built-in JIT port for this launch. Use Henge’s built-in JIT and wait for detach.")
            return
        }
        offeredAt = ProcessInfo.processInfo.systemUptime
        if autoApproveChecks && request.checkOnly {
            start(request)
            return
        }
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
              let port = Self.verifiedPort, let own = Bundle.main.bundleIdentifier, !r.protectsHost(own),
              henge_vm_state() == 1, henge_vm_sleeping() == 0, JITBootstrap.isLive,
              UIApplication.shared.applicationState == .active else {
            r.reply("STOP Start with Henge in front, JIT on and the Mac running")
            return
        }
        running = true
        HengeLog.log("install", Self.marker + " started " + r.op)
        r.reply("WAIT Starting the Henge Install Pilot 4 worker")
        Task { @MainActor in
            defer { running = false }
            let result = await InstallPilotThread.run { bytes in
                let stack = "Pilot 4 worker \(bytes / 1024) KiB"
                r.reply("WAIT \(stack) / checking local WireGuard, pairing and services")
                return Self.worker(r, port: port, own: own) + " / " + stack
            }
            let live = henge_vm_state() == 1 && henge_vm_sleeping() == 0 && JITBootstrap.isLive
            let ready = r.general ? "OK UPDATE READY / " : "OK FILE TEST READY / "
            if live && r.prepare && result.hasPrefix(ready) {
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
                port, own, r.op, UInt64(r.size), path, r.bundle, r.digest, r.id,
                r.previous ?? "", r.candidate ?? "", &reply, 512)
        }
        let message = String(cString: reply)
        return (rc == 0 ? "OK " : "STOP ") + (message.isEmpty ? "Pilot worker failed" : message) + " / internal EMProxy"
    }
}

@MainActor struct InstallPilotUI: ViewModifier {
    @ObservedObject private var pilot = InstallPilot.shared
    let ready: Bool
    let autoApproveChecks: Bool
    init(ready: Bool, autoApproveChecks: Bool) {
        self.ready = ready
        self.autoApproveChecks = autoApproveChecks
    }
    func body(content: Content) -> some View {
        content
            .task(id: ready ? autoApproveChecks : nil) {
                guard ready else { return }
                while !Task.isCancelled {
                    pilot.poll(autoApproveChecks: autoApproveChecks)
                    do { try await Task.sleep(for: .seconds(1)) } catch { return }
                }
            }
            .onDisappear { if let request = pilot.pending { pilot.cancel(request) } }
            .alert(item: $pilot.pending) { request in
                Alert(title: Text(request.title + " · Pilot 4"),
                      message: Text(request.prompt),
                      primaryButton: .default(Text(request.action)) { pilot.start(request) },
                      secondaryButton: .cancel { pilot.cancel(request) })
            }
    }
}
