// swiftc ios/Henge/SharedFolders.swift tests/test_shared_folders.swift -o /tmp/test_shared_folders
import Foundation

// Exercise the actual bookmark and settings logic with a private directory, an in-memory
// defaults store and a stand-in for the native functions covered by test_devices.
enum Sharing {
    static let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
}
struct TestDefaults {
    var data: Data?
    func data(forKey key: String) -> Data? { precondition(key == "henge.sharedFolders"); return data }
    mutating func set(_ value: Data?, forKey key: String) { precondition(key == "henge.sharedFolders"); data = value }
}
enum UserDefaults { static var standard = TestDefaults() }
enum HengeLog { static func log(_ category: String, _ message: String) {} }
private var active: [String:String] = [:]
private var failRename = false
func henge_vm_share_folder(_ name: String, _ path: String) -> Int32 {
    active[name] = path
    return 0
}
func henge_vm_unshare_folder(_ name: String) { active[name] = nil }
func henge_vm_rename_folder(_ name: String, _ new: String) -> Int32 {
    if failRename { return EIO }
    guard let path = active[name], active[new] == nil else { return EEXIST }
    active[name] = nil
    active[new] = path
    return 0
}

@main enum Test {
    static func main() throws {
        let fm = FileManager.default
        let root = Sharing.folder
        try fm.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? fm.removeItem(at: root) }
        let source = root.appendingPathComponent("Original")
        try fm.createDirectory(at: source, withIntermediateDirectories: false)
        let marker = source.appendingPathComponent("marker")
        try Data([42]).write(to: marker)
        try fm.createSymbolicLink(at: root.appendingPathComponent("Broken"), withDestinationURL: root.appendingPathComponent("missing"))

        let suggest = SharedFolders.suggestedName
        precondition(suggest("Documents", "Notebook", "Documents") == "Notebook")
        precondition(suggest("Documents", "Documents", "Notes") == "Notes")
        precondition(suggest("Documents", nil, nil) == "Documents")
        precondition(suggest("Card", " ", "/Volumes/Folder/Card") == "Card")
        precondition(suggest("..", nil, ".") == "Folder")
        precondition(suggest("Original", nil, nil) == "Original 2")
        precondition(suggest("Broken", nil, nil) == "Broken 2")
        let long = String(repeating: "🎨", count: 80)
        let clipped = suggest(long, nil, nil)
        precondition(clipped.utf8.count <= Int(NAME_MAX) && long.hasPrefix(clipped))

        // A saved folder that isn't connected can be renamed before it becomes reachable.
        let data = try source.bookmarkData()
        SharedFolders.entries = [.init(name: "Documents", bookmark: data), .init(name: clipped, bookmark: Data())]
        let unique = suggest(long, nil, nil)
        precondition(unique.utf8.count <= Int(NAME_MAX) && unique.hasSuffix(" 2"))
        precondition(suggest("documents", nil, nil) == "documents 2")
        precondition(SharedFolders.rename("Documents", to: "  Notes  ") == nil)
        precondition(SharedFolders.entries[0].name == "Notes" && SharedFolders.entries[0].bookmark == data)
        precondition(active.isEmpty)
        SharedFolders.remove(clipped)
        SharedFolders.shareAll()
        precondition(SharedFolders.isShared("Notes") && active["Notes"] != nil)
        let savedPath = active["Notes"]
        for bad in ["", "  ", ".", " .. ", "a/b", "a:b", "a\u{0}b", "a\nb", "Original", "Broken", long] {
            precondition(SharedFolders.rename("Notes", to: bad) != nil)
        }
        precondition(SharedFolders.rename("Missing", to: "New") != nil)
        failRename = true
        precondition(SharedFolders.rename("Notes", to: "New") != nil)
        precondition(SharedFolders.entries[0].name == "Notes" && active["Notes"] == savedPath)
        failRename = false
        precondition(SharedFolders.rename("Notes", to: "NOTES") == nil)
        precondition(SharedFolders.rename("NOTES", to: "Book 📖") == nil)
        precondition(SharedFolders.entries[0].bookmark == data)
        precondition(active.count == 1 && active["Book 📖"] == savedPath && !SharedFolders.isShared("Notes"))
        precondition(SharedFolders.add(source) == nil)
        precondition(SharedFolders.rename(SharedFolders.entries[1].name, to: "book 📖") != nil)
        SharedFolders.remove(SharedFolders.entries[1].name)
        SharedFolders.shareAll()
        precondition(SharedFolders.entries[0].name == "Book 📖" && active.count == 1)
        SharedFolders.remove("Book 📖")
        let contents = try Data(contentsOf: marker)
        precondition(contents == Data([42]) && active.isEmpty && SharedFolders.entries.isEmpty)
        print("Shared folder display names, conflicts, bookmarks, offline rename and rollback passed")
    }
}
