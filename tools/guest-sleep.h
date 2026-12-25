// Henge Helper checks on demand, so a Mac with no sleep deadline has no new polling.
#import <Foundation/Foundation.h>
#import <IOKit/pwr_mgt/IOPMLib.h>

// Owned by the helper's serial status loop. The display may turn off and
// the user can still sleep the Mac manually. A lost connection cannot
// leave a permanent assertion. Renew before releasing the previous one.
typedef struct {
    IOPMAssertionID assertion;
    uint64_t pulse;
} HengeKeepAwake;

static int hengeUpdateKeepAwake(HengeKeepAwake *hold, uint64_t pulse) {
    if (pulse == hold->pulse) return 1;
    IOPMAssertionID next = kIOPMNullAssertionID;
    if (pulse) {
        IOReturn result = IOPMAssertionCreateWithDescription(
            kIOPMAssertionTypePreventUserIdleSystemSleep, CFSTR("Henge Keep Awake"),
            NULL, NULL, NULL, 45.0, kIOPMAssertionTimeoutActionTurnOff, &next);
        if (result != kIOReturnSuccess) return 0;
    }
    if (hold->assertion != kIOPMNullAssertionID) IOPMAssertionRelease(hold->assertion);
    hold->assertion = next;
    hold->pulse = pulse;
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
