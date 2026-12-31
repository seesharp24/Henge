import Foundation

/// Folders picked in Files (an SD card, a drive, another app's folder, iCloud Drive) that the Mac sees inside its
/// shared folder, each as a folder of its own (devices/virtio_fs.c). They are kept as bookmarks and shared again before
/// each Mac starts; one on a drive that isn't connected is left out until it is. Adding and removing works while the
/// Mac runs.
enum SharedFolders {
    struct Entry: Codable, Identifiable, Equatable {
        var name: String
        var bookmark: Data
        var id: String { name }
    }

    private static let key = "henge.sharedFolders"
    /// The folders being shared now, by name, kept open for as long as they are (and whether that took a scope).
    private static var opened: [String: (url: URL, scoped: Bool)] = [:]

    static var entries: [Entry] {
        get {
            guard let data = UserDefaults.standard.data(forKey: key) else { return [] }
            return (try? JSONDecoder().decode([Entry].self, from: data)) ?? []
        }
        set { UserDefaults.standard.set(try? JSONEncoder().encode(newValue), forKey: key) }
    }

    static func isShared(_ name: String) -> Bool { opened[name] != nil }

    /// Every saved folder that can be reached now. One shared before is checked again: a drive taken out is left out
    /// until it is back, and one connected again is opened afresh.
    static func shareAll() {
        for entry in entries {
            if let open = opened[entry.name] {
                if henge_vm_share_folder(entry.name, open.url.path) == 0 { continue }
                henge_vm_unshare_folder(entry.name)
                if open.scoped { open.url.stopAccessingSecurityScopedResource() }
                opened[entry.name] = nil
            }
            share(entry)
        }
    }

    @discardableResult
    private static func share(_ entry: Entry) -> Bool {
        var stale = false
        guard let url = try? URL(resolvingBookmarkData: entry.bookmark, bookmarkDataIsStale: &stale) else {
            HengeLog.log("sharing", "folder \(entry.name): not reachable now")
            return false
        }
        let scoped = url.startAccessingSecurityScopedResource()
        let error = henge_vm_share_folder(entry.name, url.path)
        guard error == 0 else {
            if scoped { url.stopAccessingSecurityScopedResource() }
            HengeLog.log("sharing", "folder \(entry.name): \(String(cString: strerror(error)))")
            return false
        }
        opened[entry.name] = (url, scoped)
        if stale, let fresh = try? url.bookmarkData() {
            entries = entries.map { $0.name == entry.name ? Entry(name: entry.name, bookmark: fresh) : $0 }
        }
        return true
    }

    private static func clean(_ name: String) -> String {
        name.trimmingCharacters(in: .whitespacesAndNewlines).precomposedStringWithCanonicalMapping
    }

    private static func valid(_ name: String) -> Bool {
        !name.isEmpty && name != "." && name != ".." && !name.contains("/") && !name.contains(":")
            && name.rangeOfCharacter(from: .controlCharacters) == nil
    }

    private static func taken(_ name: String, among others: [Entry]) -> Bool {
        if others.contains(where: { $0.name.caseInsensitiveCompare(name) == .orderedSame }) { return true }
        // Don't hide a real item in Shared, including a dangling symbolic link.
        let path = Sharing.folder.appendingPathComponent(name).path
        return (try? FileManager.default.attributesOfItem(atPath: path)) != nil
    }

    /// Files can present an app's Documents directory under the app's name. Some providers
    /// return only the literal path component, or a whole path if the display lookup fails.
    static func suggestedName(component: String, localized: String?, display: String?) -> String {
        let raw = clean(component)
        let preferred = [localized, display].compactMap { $0.map(clean) }.first { valid($0) && $0 != raw }
        let base = preferred ?? (valid(raw) ? raw : "Folder")
        let others = entries
        var number = 1
        while true {
            let suffix = number == 1 ? "" : " \(number)"
            var stem = String(base.prefix(Int(NAME_MAX)))
            while !stem.isEmpty && stem.utf8.count + suffix.utf8.count > Int(NAME_MAX) { stem.removeLast() }
            let name = (stem.isEmpty ? "Folder" : stem) + suffix
            if !taken(name, among: others) { return name }
            number += 1
        }
    }

    /// Choose a name once. Reconnecting a bookmark must never silently change a Mac path.
    static func add(_ url: URL) -> String? {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        guard let bookmark = try? url.bookmarkData() else { return "Henge can't keep this folder. Try another one." }
        let localized = try? url.resourceValues(forKeys: [.localizedNameKey]).localizedName
        let name = suggestedName(component: url.lastPathComponent, localized: localized,
                                 display: FileManager.default.displayName(atPath: url.path))
        let entry = Entry(name: name, bookmark: bookmark)
        entries.append(entry)
        return share(entry) ? nil : "\(name) is saved, but the Mac can't read it now."
    }

    /// Rename only the share. A disconnected drive keeps its original bookmark too.
    static func rename(_ old: String, to proposed: String) -> String? {
        var saved = entries
        guard let i = saved.firstIndex(where: { $0.name == old }) else { return "This folder is no longer shared." }
        let name = clean(proposed)
        if name == old { return nil }
        guard valid(name) else { return "Enter a folder name without slashes, colons or control characters." }
        guard name.utf8.count <= Int(NAME_MAX) else { return "Choose a shorter folder name." }
        guard !taken(name, among: saved.filter { $0.name != old }) else { return "That name is already in use in Shared." }
        if let open = opened[old] {
            let error = henge_vm_rename_folder(old, name)
            guard error == 0 else { return "Couldn’t rename the share. " + String(cString: strerror(error)) }
            opened[old] = nil
            opened[name] = open
        }
        saved[i].name = name
        entries = saved
        return nil
    }

    static func remove(_ name: String) {
        henge_vm_unshare_folder(name)
        if let open = opened.removeValue(forKey: name), open.scoped { open.url.stopAccessingSecurityScopedResource() }
        entries.removeAll { $0.name == name }
    }
}
