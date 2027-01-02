import SwiftUI
import UIKit

/// One finger points on the emulated USB trackpad. When Pixel scrolling is
/// connected, two fingers scroll through Helper and extra fingers stay local.
/// Otherwise the Mac interprets gestures. Four fingers show session controls.
///
/// Clicking depends on the input mode (Settings > Trackpad):
///  - Touchscreen: the surface itself clicks. A quick tap is a left click, a quick
///    two-finger tap is a right click, and touching then holding presses the button
///    down so moving drags. These go out as mouse buttons alongside the pad's fingers.
///  - Volume buttons: the surface only points and gestures; the clicks live on the
///    volume keys (VolumeClicks), so a tap here does nothing.
/// Only fingers count: a real trackpad or mouse goes through HardwareMouse.
struct Trackpad: UIViewRepresentable {
    /// Four fingers tapped together: the session shows its hidden controls.
    static let revealTap = Notification.Name("henge.trackpad.revealTap")

    // In portrait the screen and the separate pad can both have live touches.
    var panel = false
    func makeUIView(context: Context) -> Surface {
        let view = Surface()
        view.firstID = panel ? 6 : 1
        return view
    }
    func updateUIView(_ view: Surface, context: Context) {}
    static func dismantleUIView(_ view: Surface, coordinator: ()) { view.cancelGesture() }

    struct Diagnostics {
        let initialPairs = henge_vm_touch_pairs()
        var pairs = 0, recovered = 0, rejected = 0, cancelled = 0
        var helperSamples = 0, fallbacks = 0
        var summary: String {
            let delivered = henge_vm_touch_pairs() &- initialPairs
            return "Two-finger frames · \(pairs) observed · \(delivered) on USB\n" +
                "\(helperSamples) touch samples to Helper · \(fallbacks) mid-swipe fallbacks\n" +
                "\(recovered) contacts recovered · \(rejected) frames rejected · \(cancelled) cancellations"
        }
    }
    @MainActor static var diagnostics = Diagnostics()

    final class Surface: UIView, UIPointerInteractionDelegate {
        /// The emulated pad's sensor, in the Magic Trackpad 2's own units.
        private static let sensorW: Int32 = 8134
        private static let sensorH: Int32 = 5206
        private static let holdTime: TimeInterval = 0.4
        private static let tapTime: TimeInterval = 0.3
        private static let tapDistance: CGFloat = 8

        fileprivate var firstID: Int32 = 1
        private var fingers = TouchContacts<UITouch>()
        private var scroll = TouchScroll()
        private var source: UInt32 = 0
        private var started = Date()
        private var travelled: CGFloat = 0
        private var mostFingers = 0
        private var suppressTap = false

        /* Touchscreen-mode clicking. */
        private var holding = false
        private var holdTimer: Timer?
        private let buzz = UIImpactFeedbackGenerator(style: .medium)
        private var tapsClick: Bool { VolumeClicks.inputMode == .touchscreen }

        override init(frame: CGRect) {
            super.init(frame: frame)
            isMultipleTouchEnabled = true
            backgroundColor = .clear
            addInteraction(UIPointerInteraction(delegate: self))
        }

        /// Over the Mac there is only the Mac's pointer, if iPadOS hasn't locked its own away.
        func pointerInteraction(_ interaction: UIPointerInteraction, styleFor region: UIPointerRegion) -> UIPointerStyle? { .hidden() }

        required init?(coder: NSCoder) { fatalError("made in code") }

        /// Where the finger is on the pad's sensor, in its units.
        private func sensor(_ t: UITouch) -> (Int32, Int32) {
            let p = t.location(in: self)
            // One scale for both axes. The view and the pad's sensor are different
            // shapes, so stretching the view to fill the sensor would make a finger
            // move the pointer further on one axis than the other. Map the view to a
            // centred part of the sensor at a single scale instead.
            let w = max(Double(bounds.width), 1), h = max(Double(bounds.height), 1)
            let scale = min(Double(Self.sensorW) / w, Double(Self.sensorH) / h)
            let x = (Double(p.x) - w / 2) * scale + Double(Self.sensorW) / 2
            let y = (Double(p.y) - h / 2) * scale + Double(Self.sensorH) / 2
            return (Int32(min(max(x, 0), Double(Self.sensorW))),
                    Int32(min(max(y, 0), Double(Self.sensorH))))
        }

        /* A touch sample's own clock, in ms. The guest derives finger speed from the
           timestamp deltas, so reports must carry the sample time, not the moment we
           process the event -- otherwise a burst of samples reads as one enormous flick
           and scroll inertia goes wild on release. */
        private static func ms(_ t: TimeInterval) -> UInt32 { UInt32(truncatingIfNeeded: Int(t * 1000)) }

        private func send(_ time: TimeInterval, began: UInt32 = 0, cancelled: Bool = false) {
            if fingers.count == 2 { Trackpad.diagnostics.pairs += 1 }
            let action = scroll.update(count: fingers.count, cancelled: cancelled,
                                       ready: henge_pixel_ready() != 0,
                                       center: fingers.midpoint { $0.location(in: self) })
            var down = began
            switch action {
            case .usb:
                break
            case .takeOver:
                endDrag()
                if henge_vm_touch_takeover(firstID, Self.ms(time)) >= 0 {
                    source = HardwareMouse.shared.nextScrollSource()
                    return
                }
                Trackpad.diagnostics.rejected += 1
                scroll.fallBack()
            case .move(let dx, let dy):
                suppressTap = true
                if henge_vm_pixel_scroll(source, dx, dy, HardwareMouse.shared.scrollScale, time) != 0 {
                    Trackpad.diagnostics.helperSamples += 1
                    return
                }
                scroll.fallBack()
                Trackpad.diagnostics.fallbacks += 1
                down = fingers.active
            case .quiet:
                return
            }
            let repaired = henge_vm_touch_snapshot(firstID, fingers.active, down, fingers.xy, Self.ms(time))
            if repaired < 0 { Trackpad.diagnostics.rejected += 1 }
            else { Trackpad.diagnostics.recovered += Int(repaired) }
        }

        private func endDrag() {
            cancelHold()
            if holding {
                holding = false
                henge_vm_mouse_button(0, 0)
            }
        }

        override func touchesBegan(_ touches: Set<UITouch>, with event: UIEvent?) {
            let touches = touches.filter { $0.type != .indirectPointer }
            guard !touches.isEmpty else { return }
            if fingers.isEmpty {
                started = Date()
                travelled = 0
                mostFingers = 0
                suppressTap = false
                if tapsClick { buzz.prepare() }
            }
            let prior = fingers.active
            for t in touches { fingers.observe(t, at: sensor(t)) }
            guard prior != fingers.active else { return }
            send(event?.timestamp ?? touches.map(\.timestamp).max() ?? 0, began: fingers.active & ~prior)
            mostFingers = max(mostFingers, fingers.count)
            guard tapsClick else { return }
            if fingers.count >= 2 {
                endDrag()
            } else {
                armHold()
            }
        }

        override func touchesMoved(_ touches: Set<UITouch>, with event: UIEvent?) {
            /* A drag with the iPad's own pointer, while it isn't locked: the Mac's pointer follows it. */
            if let t = touches.first(where: { $0.type == .indirectPointer }) { AbsolutePointer.move(to: t.location(in: nil)) }
            guard touches.contains(where: { $0.type != .indirectPointer }) else { return }
            let prior = fingers.active
            for t in touches where t.type != .indirectPointer {
                guard fingers.observe(t, at: sensor(t)) else { continue }
                let now = t.location(in: self), before = t.previousLocation(in: self)
                travelled += abs(now.x - before.x) + abs(now.y - before.y)
            }
            // UIKit may still know about a stationary finger whose begin we missed.
            // Only this view's touches qualify, never a finger on the controls.
            if let live = event?.touches(for: self) {
                for t in live where t.type != .indirectPointer && t.phase == .stationary {
                    fingers.observe(t, at: sensor(t))
                }
            }
            if fingers.active != prior {
                suppressTap = true
                mostFingers = max(mostFingers, fingers.count)
                endDrag()
            }
            if tapsClick && travelled >= Self.tapDistance && !holding { cancelHold() }
            send(event?.timestamp ?? touches.first?.timestamp ?? 0)
        }

        override func touchesEnded(_ touches: Set<UITouch>, with event: UIEvent?) { lift(touches, cancelled: false) }
        override func touchesCancelled(_ touches: Set<UITouch>, with event: UIEvent?) { lift(touches, cancelled: true) }

        fileprivate func cancelGesture() {
            guard !fingers.isEmpty else { return }
            fingers = TouchContacts()
            send(ProcessInfo.processInfo.systemUptime)
            endDrag()
            StickyKeys.shared.releaseAll()
        }

        private func lift(_ touches: Set<UITouch>, cancelled: Bool) {
            let prior = fingers.active
            for t in touches { fingers.lift(t) }
            guard prior != fingers.active else { return }
            if cancelled {
                suppressTap = true
                Trackpad.diagnostics.cancelled += 1
                endDrag()
            }
            send(touches.map(\.timestamp).max() ?? 0, cancelled: cancelled)
            guard fingers.isEmpty else { return } /* fingers still down: the gesture goes on */
            /* The whole gesture is over. */
            let wasHolding = holding
            endDrag()
            if tapsClick && !wasHolding && !suppressTap {
                let quick = Date().timeIntervalSince(started) < Self.tapTime
                let still = travelled < Self.tapDistance
                if quick && still {
                    if mostFingers == 1 { click(0) }      /* a tap is a left click */
                    else if mostFingers == 2 { click(1) } /* a two-finger tap is a right click */
                }
            }
            if !suppressTap, mostFingers >= 4, travelled < Self.tapDistance * 3, Date().timeIntervalSince(started) < Self.tapTime * 2 {
                NotificationCenter.default.post(name: Trackpad.revealTap, object: nil)
            }
            StickyKeys.shared.releaseAll()
        }

        /// A brief press of a mouse button: down then up.
        private func click(_ button: Int32) {
            henge_vm_mouse_button(button, 1)
            henge_vm_mouse_button(button, 0)
            buzz.impactOccurred()
        }

        /// A finger that stays put presses the left button down, so moving it drags.
        private func armHold() {
            cancelHold()
            let timer = Timer(timeInterval: Self.holdTime, repeats: false) { [weak self] _ in
                guard let self, self.fingers.count == 1, self.travelled < Self.tapDistance else { return }
                self.holding = true
                henge_vm_mouse_button(0, 1)
                self.buzz.impactOccurred()
            }
            RunLoop.main.add(timer, forMode: .common)
            holdTimer = timer
        }

        private func cancelHold() {
            holdTimer?.invalidate()
            holdTimer = nil
        }
    }
}

/// One mouse button you can hold: down when touched, up when let go.
struct MouseButton: View {
    let title: String
    let button: Int32
    @State private var down = false

    var body: some View {
        Text(title)
            .font(.system(size: 15))
            .foregroundStyle(down ? Desk.text : Desk.dim)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(down ? Desk.raised : Color.clear)
            .contentShape(Rectangle())
            .gesture(
                DragGesture(minimumDistance: 0)
                    .onChanged { _ in
                        guard !down else { return }
                        down = true
                        henge_vm_mouse_button(button, 1)
                        UIImpactFeedbackGenerator(style: .light).impactOccurred()
                    }
                    .onEnded { _ in
                        down = false
                        henge_vm_mouse_button(button, 0)
                        StickyKeys.shared.releaseAll()
                    }
            )
            .accessibilityLabel(title)
    }
}
