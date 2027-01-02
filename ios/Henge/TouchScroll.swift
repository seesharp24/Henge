import CoreGraphics

/// Route one touchscreen gesture. Stick to USB if it started there with two
/// fingers. After taking over, keep the last finger from dragging the pointer.
struct TouchScroll {
    enum Action: Equatable {
        case usb
        case takeOver
        case move(Float, Float)
        case quiet
    }

    private enum Route { case pointing, usb, helper, local }
    private var route = Route.pointing
    private var anchor: CGPoint?
    private var moving = false

    mutating func update(count: Int, cancelled: Bool,
                         ready: @autoclosure () -> Bool,
                         center: @autoclosure () -> CGPoint) -> Action {
        if count == 0 {
            let release = route == .pointing || route == .usb
            self = TouchScroll()
            return release ? .usb : .quiet
        }
        switch route {
        case .pointing:
            guard count >= 2 else { return .usb }
            guard ready() else {
                route = .usb
                return .usb
            }
            route = count == 2 ? .helper : .local
            if count == 2 { anchor = center() }
            return .takeOver
        case .usb:
            return .usb
        case .local:
            return .quiet
        case .helper:
            break
        }
        if cancelled || count > 2 {
            // Extra fingers belong to the local controls until everyone lifts.
            route = .local
            return .quiet
        }
        guard count == 2 else {
            anchor = nil
            moving = false
            return .quiet
        }
        let point = center()
        guard let last = anchor else {
            // Replacing the second finger changes the midpoint discontinuously.
            anchor = point
            return .takeOver
        }
        let dx = point.x - last.x, dy = point.y - last.y
        // Allow small tap jitter. Retain initial travel until the swipe starts.
        guard moving || dx * dx + dy * dy >= 16 else { return .quiet }
        guard dx != 0 || dy != 0 else { return .quiet }
        moving = true
        anchor = point
        // The helper negates the incoming axes and applies about 6 pixels
        // per unit on slow motion. Let content follow the fingers by default.
        return .move(-Float(dx) / 6, -Float(dy) / 6)
    }

    /// The caller lands fresh USB contacts at the current position. Never
    /// replay a relative delta or switch back to the helper mid-gesture.
    mutating func fallBack() { route = .usb }
}
