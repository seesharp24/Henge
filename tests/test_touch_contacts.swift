import CoreGraphics

@main
struct TouchContactTests {
    static func main() {
        var fingers = TouchContacts<Int>()
        precondition(fingers.isEmpty)
        precondition(fingers.observe(10, at: (500, 600)))
        precondition(fingers.observe(20, at: (700, 800)))
        precondition(fingers.active == 3 && fingers.count == 2)
        precondition(fingers.midpoint { CGPoint(x: $0, y: $0 * 2) } == CGPoint(x: 15, y: 30))
        // Even when the first snapshot was declined, the next one still
        // includes the unmoved finger at its original coordinates.
        for i in 1...60 {
            fingers.observe(20, at: (700, 800 + Int32(i)))
            precondition(fingers.active == 3)
            precondition(fingers.xy.prefix(4).elementsEqual([500, 600, 700, 800 + Int32(i)]))
        }
        fingers.lift(10)
        fingers.lift(10)
        precondition(fingers.active == 2 && fingers.xy[0] == 0 && fingers.xy[3] == 860)
        let before = fingers.active
        fingers.observe(30, at: (30, 31))
        precondition(fingers.active & ~before == 1 && fingers.xy[3] == 860)
        for key in [40, 50, 60] { fingers.observe(key, at: (0, 10)) }
        precondition(fingers.active == 31)
        precondition(!fingers.observe(70, at: (0, 10)))
        precondition(fingers.observe(20, at: (123, 234)) && fingers.xy[3] == 234)
        for key in [30, 20, 60, 50, 40] { fingers.lift(key) }
        precondition(fingers.isEmpty && fingers.xy.allSatisfy { $0 == 0 })
        print("Touch contacts passed: stationary finger, 60 moves, partial lifts, ID reuse and capacity")
        testScroll()
    }

    static func testScroll() {
        var scroll = TouchScroll()
        var ready = true
        var probes = 0
        func connected() -> Bool { probes += 1; return ready }
        func center(_ count: Int, _ x: Int, _ y: Int) -> CGPoint {
            precondition(count == 2)
            return CGPoint(x: x, y: y)
        }
        func frame(_ count: Int, _ x: Int = 100, _ y: Int = 100, cancel: Bool = false) -> TouchScroll.Action {
            scroll.update(count: count, cancelled: cancel, ready: connected(), center: center(count, x, y))
        }
        // Pointing and a single tap stay entirely on the USB path.
        precondition(frame(1) == .usb && frame(1) == .usb && frame(0) == .usb && probes == 0)
        // A two-finger tap sends no motion even with slight jitter or staggered lifts.
        precondition(frame(2) == .takeOver && frame(2, 102, 101) == .quiet)
        precondition(frame(1) == .quiet && frame(1) == .quiet && frame(0) == .quiet)
        // Hand off a pointing finger. Accumulate small motion, then track both
        // axes. A release or changing finger spacing must never pay out travel.
        precondition(frame(1) == .usb && frame(2) == .takeOver)
        precondition(frame(2, 100, 97) == .quiet)
        precondition(frame(2, 100, 94) == .move(0, 1))
        precondition(frame(2, 112, 88) == .move(-2, 1))
        precondition(frame(2, 112, 88) == .quiet)
        precondition(frame(2, 112, 94) == .move(0, -1))
        precondition(frame(1) == .quiet && frame(2, 500, 300) == .takeOver)
        precondition(frame(2, 506, 300) == .move(-1, 0) && frame(0) == .quiet)
        // Four-finger controls never leak a three-finger or two-finger
        // gesture to macOS during the lift, including after a cancellation.
        precondition(frame(4) == .takeOver && frame(3) == .quiet && frame(2) == .quiet && frame(0) == .quiet)
        precondition(frame(2) == .takeOver && frame(3) == .quiet && frame(2, 120, 150) == .quiet)
        precondition(frame(0) == .quiet)
        precondition(frame(2) == .takeOver && frame(1, cancel: true) == .quiet)
        precondition(frame(2, 200, 200) == .quiet && frame(0) == .quiet)
        // Existing USB gestures survive a connection. A failed write switches
        // the current gesture to USB exactly once, then the next can use Helper.
        ready = false
        precondition(frame(2) == .usb)
        ready = true
        precondition(frame(2, 100, 210) == .usb && frame(1) == .usb && frame(0) == .usb)
        precondition(frame(2) == .takeOver && frame(2, 100, 112) == .move(0, -2))
        scroll.fallBack()
        precondition(frame(2, 100, 132) == .usb && frame(0) == .usb)
        precondition(frame(2) == .takeOver)
        let before = probes
        for i in 1...120 {
            precondition(frame(2, 100, 100 + 6 * i) == .move(0, -1))
        }
        precondition(frame(0) == .quiet && probes == before)
        print("Touch Helper passed: taps, handoff, reversal, finger changes, cancellation, fallback and 120 moves")
    }
}
