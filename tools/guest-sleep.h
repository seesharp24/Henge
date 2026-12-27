// Henge Helper checks on demand, so a Mac with no sleep deadline has no new polling.
#import <Foundation/Foundation.h>
#import <IOKit/pwr_mgt/IOPMLib.h>

// The helper's serial status loop renews both idle assertions on each fresh
// pulse. Manual sleep still works. A frozen or lost connection expires both.
typedef struct {
    IOPMAssertionID system;
    IOPMAssertionID display;
    uint64_t pulse;
} HengeKeepAwake;

static int hengeHoldIdle(CFStringRef type, CFStringRef name, IOPMAssertionID *token) {
    return IOPMAssertionCreateWithDescription(type, name, NULL, NULL, NULL, 45.0,
                                             kIOPMAssertionTimeoutActionTurnOff, token) == kIOReturnSuccess;
}

static int hengeUpdateKeepAwake(HengeKeepAwake *hold, uint64_t pulse) {
    if (pulse == hold->pulse) return 1;
    HengeKeepAwake next = { .pulse = pulse };
    if (pulse) {
        if (!hengeHoldIdle(kIOPMAssertionTypePreventUserIdleSystemSleep, CFSTR("Henge Keep Awake"), &next.system)) return 0;
        if (!hengeHoldIdle(kIOPMAssertionTypePreventUserIdleDisplaySleep, CFSTR("Henge Keep Awake display"), &next.display)) {
            IOPMAssertionRelease(next.system);
            return 0; // Keep the previous pair and retry on the next status reply.
        }
    }
    if (hold->system != kIOPMNullAssertionID) IOPMAssertionRelease(hold->system);
    if (hold->display != kIOPMNullAssertionID) IOPMAssertionRelease(hold->display);
    *hold = next;
    return 1;
}

static NSString *sleepBlocker(NSDictionary *byProcess) {
    if (!byProcess) return @"unknown";
    for (NSArray *list in byProcess.allValues) {
        for (NSDictionary *assertion in list) {
            if (![assertion[(__bridge NSString *)kIOPMAssertionLevelKey] boolValue]) continue;
            NSString *type = assertion[(__bridge NSString *)kIOPMAssertionTypeKey];
            if ([type isEqual:@"PreventUserIdleDisplaySleep"] || [type isEqual:@"NoDisplaySleepAssertion"]) return @"display";
            if ([type isEqual:@"PreventUserIdleSystemSleep"] || [type isEqual:@"NoIdleSleepAssertion"]) {
                // This mirrors the display itself. Counting it would require the display to go dark first,
                // even on Macs configured never to turn it off. A real display assertion still counts above.
                if ([assertion[@"Process Name"] isEqual:@"powerd"] &&
                    [assertion[(__bridge NSString *)kIOPMAssertionNameKey] isEqual:@"Powerd - Prevent sleep while display is on"]) continue;
                return @"system";
            }
            if ([type isEqual:@"PreventSystemSleep"] || [type isEqual:@"NetworkClientActive"] ||
                [type isEqual:@"BackgroundTask"] || [type isEqual:@"SoftwareUpdateTask"]) return @"system";
        }
    }
    return @"clear";
}

static NSString *checkSleepAssertions(void) {
    CFDictionaryRef active = NULL;
    IOReturn rc = IOPMCopyAssertionsByProcess(&active);
    NSDictionary *assertions = CFBridgingRelease(active);
    return rc == kIOReturnSuccess ? sleepBlocker(assertions) : @"unknown";
}

static void requestMacSleep(void) {
    // Lab: exercise the one-minute fallback without disabling sleep system-wide (docs/guest-sleep.md).
    if ([NSUserDefaults.standardUserDefaults boolForKey:@"SkipSleepRequest"]) return;
    io_connect_t port = IOPMFindPowerManagement(MACH_PORT_NULL);
    if (!port) return;
    // The console user can ask, without changing pmset or prompting for admin privileges.
    if ([checkSleepAssertions() isEqual:@"clear"]) IOPMSleepSystem(port);
    IOServiceClose(port);
}
