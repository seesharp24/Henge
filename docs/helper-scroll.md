# Pixel scrolling via Henge Helper

This opt-in experiment covers the touchscreen, hardware trackpad and mouse
on iPad. All three share a connection and the same scroll speed and direction
settings. The Mac display refresh setting stays unchanged.

## Try it

1. In a running session, show the controls with four fingers. In **Details → Pointer**,
   choose your fallback, then turn on **Pixel scrolling via Helper**. The same switch
   appears in **Settings → Mouse and Trackpad**.
2. Let Henge Helper update in the Mac menu bar. If it isn't installed, use the
   setup command in Details. Choose **Allow Pixel Scrolling…** in its menu if
   offered and approve event posting in macOS. That permission applies to the
   helper app and is broader than scrolling. This code posts only scroll events.
3. Check for **Connected** in Details. Compare one mouse notch, a slow drag,
   a fast swipe, a reversal and an abrupt stop over the same document. Try each
   device separately. Turn the switch off to compare your original mode.
   Scroll speed and Reverse scrolling apply to the experiment.
4. **Fallback active** means the touchscreen uses the Mac's USB trackpad
   gestures and hardware devices use the selected fallback. Turning the
   switch off closes the stream. It leaves macOS permission settings alone.

## Touchscreen controls

One finger points. In Touchscreen click mode, tap to left-click, hold to drag
and tap with two fingers to right-click. With Helper connected, slide two
fingers to scroll. Extra fingers stay local, so pinch and Spaces gestures
are unavailable through this path. Four fingers still reveal Henge's controls.

When the second finger lands, Henge lifts the pointing finger on the Mac and
tracks the midpoint on the iPad. The first four points of displacement let
you tap without scrolling. Once the swipe starts, the initial movement is
included. Lifting one finger leaves the pointer still. Replacing that finger
starts from the new midpoint. The helper receives only relative motion.

If a sample cannot be sent during a swipe, Henge starts the USB contacts
at their current positions. A gesture already using USB stays there until
all fingers lift, even if Helper reconnects.

## What to measure

Details shows session totals for accepted scroll samples (including zeroes),
nonempty batches and buffer overwrites. During sustained input it also shows
the last measured rate of nonzero callbacks in a window of at least 250 ms.
This measures delivery to Henge. The hardware sampling rate and any earlier
coalescing by iPadOS remain unknown. In **Touchscreen diagnostics**, look for
the Helper sample count to increase during a swipe. The USB pair count
should stay still when that swipe uses Helper.

The helper menu shows samples received on this connection, stale samples
discarded and batches limited in size. These counters reset on reconnect.
A large change in a view can still occur if the target app or display stalls
after the helper has posted multiple events.

## How it works

- GameController delivers hardware callbacks on a serial queue. Button and
  pointer handling still runs on the main thread. A scroll record carries
  one or two axis deltas, a temporary source number, a sequence number, scroll
  scale and two uptime timestamps for the device sample and its arrival.
  UIKit supplies touchscreen movement on the main thread. Each new touch
  swipe gets its own source number to clear leftover velocity.
- The iPad keeps the newest 128 records in memory. The helper requests a batch
  over the existing private guest share at `/.henge/scroll-v1`. A single
  outstanding request sleeps until input or a 20-second idle check. Each reply
  consumes one request, so a stalled reader limits the backlog in the socket.
  A client that stops requesting for three seconds after a reply loses the stream.
- The endpoint requires the switch, current share session, matching helper
  version and protocol upgrade. It accepts one reader. The guest is trusted,
  as for the shared clipboard. Another process in that Mac could claim the same
  version and read scroll deltas while enabled. No new external port is opened.
- The helper estimates age using host sample age plus guest round trip time,
  excluding the wait on the iPad. It drops samples older than 75 ms. Reversals,
  losses and source changes clear accumulated movement. A fast gesture can
  coast for up to three ticks. A single Core Graphics event carries at most
  64 pixels on either axis, with at most 30 movement events per second.
  Excess movement is discarded. There is no continuous frame timer while idle.

## Native regression tests

From the checkout on macOS, run

```sh
make build/test_pixel_scroll build/test_share test-scroll
build/test_pixel_scroll
build/test_share
```

The pixel test uses the production share server and helper reader on a temporary
Unix socket. A test callback records the output without asking for permission or
posting input. Physical callback timing, guest network latency, event posting
and actual application behavior need a separate iPad test.
