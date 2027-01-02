@main
struct TouchContactTests {
    static func main() {
        var fingers = TouchContacts<Int>()
        precondition(fingers.isEmpty)
        precondition(fingers.observe(10, at: (500, 600)))
        precondition(fingers.observe(20, at: (700, 800)))
        precondition(fingers.active == 3 && fingers.count == 2)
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
    }
}
