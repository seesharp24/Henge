import CoreGraphics

/// A surface owns five fixed slots. A callback can mention just one finger.
/// Keep the other positions until their own lift, including across a rejected frame.
struct TouchContacts<Key: Equatable> {
    private var keys = [Key?](repeating: nil, count: 5)
    private(set) var xy = [Int32](repeating: 0, count: 10)
    private(set) var active: UInt32 = 0
    var count: Int { active.nonzeroBitCount }
    var isEmpty: Bool { active == 0 }

    /// Use points on the actual view, independent of the emulated pad's sensor size.
    func midpoint(_ location: (Key) -> CGPoint) -> CGPoint {
        precondition(count == 2)
        var center = CGPoint.zero
        for case let key? in keys {
            let point = location(key)
            center.x += point.x / 2
            center.y += point.y / 2
        }
        return center
    }

    @discardableResult
    mutating func observe(_ key: Key, at point: (Int32, Int32)) -> Bool {
        guard let i = keys.firstIndex(of: key) ?? keys.firstIndex(of: nil) else { return false }
        keys[i] = key
        active |= 1 << i
        xy[2 * i] = point.0
        xy[2 * i + 1] = point.1
        return true
    }

    mutating func lift(_ key: Key) {
        guard let i = keys.firstIndex(of: key) else { return }
        keys[i] = nil
        active &= ~(1 << i)
        xy[2 * i] = 0
        xy[2 * i + 1] = 0
    }
}
