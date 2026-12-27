#import "../tools/guest-sleep.h"
#include <assert.h>

static NSDictionary *active(NSString *type) {
    return @{@"AssertLevel": @255, @"AssertType": type};
}

// A timed-out token can retain its original level in IOPMAssertionCopyProperties.
// Count active assertions for this process only, even when caffeinate is running.
static void checkPair(BOOL on) {
    CFDictionaryRef active = NULL;
    assert(IOPMCopyAssertionsByProcess(&active) == kIOReturnSuccess);
    NSDictionary *byProcess = CFBridgingRelease(active);
    int system = 0, display = 0;
    for (NSDictionary *item in byProcess[@(NSProcessInfo.processInfo.processIdentifier)]) {
        if (![item[(__bridge NSString *)kIOPMAssertionLevelKey] boolValue]) continue;
        NSString *type = item[(__bridge NSString *)kIOPMAssertionTypeKey];
        if ([type isEqual:@"PreventUserIdleSystemSleep"]) system++;
        if ([type isEqual:@"PreventUserIdleDisplaySleep"]) display++;
    }
    assert(system == on && display == on);
}

int main(void) {
    @autoreleasepool {
        assert([sleepBlocker(nil) isEqual:@"unknown"]);
        NSDictionary *mirror = @{@"AssertLevel": @255, @"AssertType": @"PreventUserIdleSystemSleep",
                                 @"Process Name": @"powerd", @"AssertName": @"Powerd - Prevent sleep while display is on"};
        NSDictionary *off = @{@"AssertLevel": @0, @"AssertType": @"PreventSystemSleep"};
        assert([sleepBlocker(@{@1: @[mirror, off, active(@"UserIsActive")]}) isEqual:@"clear"]);
        for (NSString *type in @[@"PreventUserIdleSystemSleep", @"PreventSystemSleep", @"NoIdleSleepAssertion",
                                 @"NetworkClientActive", @"BackgroundTask", @"SoftwareUpdateTask"]) {
            assert([sleepBlocker(@{@1: @[mirror], @2: @[active(type)]}) isEqual:@"system"]);
        }
        assert([sleepBlocker(@{@1: @[mirror, active(@"PreventUserIdleDisplaySleep")]}) isEqual:@"display"]);
        // Exercise the real read-only IOKit path with an assertion we own.
        IOPMAssertionID token;
        assert(IOPMAssertionCreateWithName(kIOPMAssertPreventUserIdleSystemSleep, kIOPMAssertionLevelOn,
                                          CFSTR("Henge sleep test"), &token) == kIOReturnSuccess);
        NSString *answer = checkSleepAssertions();
        IOPMAssertionRelease(token);
        assert([answer isEqual:@"system"] || [answer isEqual:@"display"]);
        HengeKeepAwake hold = {0};
        assert(hengeUpdateKeepAwake(&hold, 1));
        checkPair(YES);
        HengeKeepAwake first = hold;
        assert(hengeUpdateKeepAwake(&hold, 1) && hold.system == first.system && hold.display == first.display);
        assert(hengeUpdateKeepAwake(&hold, 2) && hold.pulse == 2);
        assert(hold.system != first.system && hold.display != first.display);
        checkPair(YES);
        if (getenv("HENGE_TEST_KEEP_AWAKE_TIMEOUT")) {
            // Simulate a stalled status connection with the production 45-second timeout.
            [NSThread sleepForTimeInterval:47];
            checkPair(NO);
            assert(hengeUpdateKeepAwake(&hold, 2));
            checkPair(NO);
            assert(hengeUpdateKeepAwake(&hold, 3));
            checkPair(YES);
            puts("Keep Awake expired, ignored the stale pulse and recovered");
        }
        assert(hengeUpdateKeepAwake(&hold, 0) && !hold.system && !hold.display && !hold.pulse);
        checkPair(NO);
        assert(hengeUpdateKeepAwake(&hold, 0));
        puts("Guest power assertions passed");
    }
}
