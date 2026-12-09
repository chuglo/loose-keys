#import <AppKit/AppKit.h>
#import <UserNotifications/UserNotifications.h>
#import <ServiceManagement/ServiceManagement.h>
#import <CommonCrypto/CommonHMAC.h>
#import <CoreServices/CoreServices.h>
#import <sys/stat.h>

// The launchd job in Contents/Library/LaunchAgents that runs the agent.
static NSString *const agentPlist = @"dev.loosekeys.agent.plist";

typedef void (*ReviewCallback)(void);
static ReviewCallback reviewCallback;
static id notificationDelegate;
static void (*permissionCallback)(unsigned char);
static void (*deliveryCallback)(unsigned long long, unsigned char);
static bool (*deliveryAllowed)(unsigned long long);
static void (*sleepCallback)(bool);
static id sleepObserver;
static id wakeObserver;

static BOOL reviewIsVisible(void) {
    // The agent has no window. It asks whether the app is the one in front.
    // Not of NSWorkspace's frontmostApplication: in a process with no
    // application object that is not kept up to date. On macOS 14 it went on
    // naming this app after the app had quit, and the agent sent nothing
    // more. A list of the app's processes, asked for now, says which is
    // active now. The agent is not in it: it is no application to macOS.
    if (NSApp == nil) {
        NSString *bundle = NSBundle.mainBundle.bundleIdentifier;
        if (!bundle) return NO;
        for (NSRunningApplication *app in [NSRunningApplication runningApplicationsWithBundleIdentifier:bundle]) {
            if (app.isActive) return YES;
        }
        return NO;
    }
    if (!NSApp.isActive) return NO;
    for (NSWindow *window in NSApp.windows) {
        if (window.isVisible && !window.isMiniaturized && (window.styleMask & NSWindowStyleMaskTitled)) return YES;
    }
    return NO;
}

static bool login_event(NSAppleEventDescriptor *event) {
    return event != nil && event.eventClass == kCoreEventClass && event.eventID == kAEOpenApplication &&
        [event paramDescriptorForKeyword:keyAEPropData].enumCodeValue == keyAELaunchedAsLogInItem;
}

bool ch_launched_at_login(void) {
    return login_event(NSAppleEventManager.sharedAppleEventManager.currentAppleEvent);
}

static BOOL shouldOpenReview(NSString *identifier, NSString *action) {
    return [identifier isEqualToString:@"credential-review"] &&
        ([action isEqualToString:@"review"] || [action isEqualToString:UNNotificationDefaultActionIdentifier]);
}

static UNNotificationRequest *reviewRequest(void) {
    UNMutableNotificationContent *content = [UNMutableNotificationContent new];
    content.title = @"Loose Keys";
    content.body = NSLocalizedString(@"Found what looks like a password or key in a file. Open Loose Keys to see what to do.",
        @"Notification body, sent by the background helper when it finds something new to review.");
    content.categoryIdentifier = @"credential-review";
    // No userInfo, paths, accounts, counts, secrets, attachments, or sound.
    return [UNNotificationRequest requestWithIdentifier:@"credential-review" content:content trigger:nil];
}

// What the window is told: 3 allowed, 2 blocked, 1 not asked yet, and 5 when
// a request failed and macOS still records no answer. macOS answers a person
// who declines with an error, so an error alone does not mean it could not ask.
static unsigned char permissionValue(UNAuthorizationStatus status, BOOL requestFailed) {
    if (status == UNAuthorizationStatusAuthorized) return 3;
    if (status == UNAuthorizationStatusDenied) return 2;
    return requestFailed ? 5 : 1;
}

static void readPermission(BOOL requestFailed) {
    if (!NSBundle.mainBundle.bundleIdentifier) {
        if (permissionCallback) permissionCallback(4);
        return;
    }
    [UNUserNotificationCenter.currentNotificationCenter getNotificationSettingsWithCompletionHandler:^(UNNotificationSettings *settings) {
        if (permissionCallback) permissionCallback(permissionValue(settings.authorizationStatus, requestFailed));
    }];
}

// Ask macOS again whether notifications are allowed. The answer comes back
// through the permission callback.
void ch_notifications_refresh(void) { readPermission(NO); }

@interface ReviewNotifications : NSObject <UNUserNotificationCenterDelegate>
@end
@implementation ReviewNotifications
- (void)userNotificationCenter:(UNUserNotificationCenter *)center
 didReceiveNotificationResponse:(UNNotificationResponse *)response
         withCompletionHandler:(void (^)(void))completion {
    if (shouldOpenReview(response.notification.request.identifier, response.actionIdentifier)) {
        dispatch_async(dispatch_get_main_queue(), ^{ if (reviewCallback) reviewCallback(); });
    }
    completion();
}
- (void)userNotificationCenter:(UNUserNotificationCenter *)center
      willPresentNotification:(UNNotification *)notification
        withCompletionHandler:(void (^)(UNNotificationPresentationOptions))completion {
    // Recheck activity if the user switches apps while delivery is in progress.
    dispatch_async(dispatch_get_main_queue(), ^{
        completion(reviewIsVisible() ? UNNotificationPresentationOptionNone
                                     : UNNotificationPresentationOptionBanner | UNNotificationPresentationOptionList);
    });
}
@end

void ch_notifications_init(ReviewCallback callback, void (*permission)(unsigned char)) {
    reviewCallback = callback;
    permissionCallback = permission;
    ch_notifications_refresh();
    // UserNotifications requires an app bundle. Command-line builds remain usable.
    if (!NSBundle.mainBundle.bundleIdentifier) return;
    UNUserNotificationCenter *center = UNUserNotificationCenter.currentNotificationCenter;
    notificationDelegate = [ReviewNotifications new];
    center.delegate = notificationDelegate;
    UNNotificationAction *action = [UNNotificationAction actionWithIdentifier:@"review"
        title:NSLocalizedString(@"Review", @"Notification button that opens the app's review list.")
        options:UNNotificationActionOptionForeground];
    UNNotificationCategory *category = [UNNotificationCategory categoryWithIdentifier:@"credential-review"
        actions:@[action] intentIdentifiers:@[] options:UNNotificationCategoryOptionNone];
    [center setNotificationCategories:[NSSet setWithObject:category]];
}

void ch_notifications_permission(void) {
    if (!NSBundle.mainBundle.bundleIdentifier) {
        if (permissionCallback) permissionCallback(4);
        return;
    }
    [UNUserNotificationCenter.currentNotificationCenter requestAuthorizationWithOptions:UNAuthorizationOptionAlert
        completionHandler:^(BOOL granted, NSError *error) {
            readPermission(error != nil);
        }];
}

// The agent's delivery callback reads or saves the review list, which waits
// while the agent's worker saves, so it never runs on the main queue: that
// would hold up the agent's run loop, and its sleep and wake, behind a save.
// Outcome passed to deliveryCallback: 0 failed, 1 delivered, 2 deferred.
static void reportDelivery(unsigned long long revision, unsigned char outcome) {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        if (deliveryCallback) deliveryCallback(revision, outcome);
    });
}

void ch_notifications_send(unsigned long long revision) {
    if (!NSBundle.mainBundle.bundleIdentifier) { if (deliveryCallback) deliveryCallback(revision, 0); return; }
    UNUserNotificationCenter *center = UNUserNotificationCenter.currentNotificationCenter;
    [center getNotificationSettingsWithCompletionHandler:^(UNNotificationSettings *settings) {
        if (settings.authorizationStatus != UNAuthorizationStatusAuthorized) {
            // Turned off since the agent last asked. Said first, so the agent
            // takes the refusal for that and not for a delivery that failed.
            if (permissionCallback) permissionCallback(permissionValue(settings.authorizationStatus, NO));
            reportDelivery(revision, 2);
            return;
        }
        // The agent's check reads the review list, which waits while the
        // agent's worker saves, so it runs off the main queue.
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            if (deliveryAllowed && !deliveryAllowed(revision)) { if (deliveryCallback) deliveryCallback(revision, 2); return; }
            dispatch_async(dispatch_get_main_queue(), ^{
                if (reviewIsVisible()) { reportDelivery(revision, 2); return; }
                [center addNotificationRequest:reviewRequest() withCompletionHandler:^(NSError *error) {
                    reportDelivery(revision, error == nil ? 1 : 0);
                }];
            });
        });
    }];
}

bool ch_app_active(void) { return reviewIsVisible(); }

void ch_background_init(void (*sleep)(bool), void (*delivery)(unsigned long long, unsigned char), bool (*allowed)(unsigned long long)) {
    sleepCallback = sleep;
    deliveryCallback = delivery;
    deliveryAllowed = allowed;
    NSNotificationCenter *center = NSWorkspace.sharedWorkspace.notificationCenter;
    sleepObserver = [center addObserverForName:NSWorkspaceWillSleepNotification object:nil queue:nil usingBlock:^(NSNotification *note) {
        if (sleepCallback) sleepCallback(true);
    }];
    wakeObserver = [center addObserverForName:NSWorkspaceDidWakeNotification object:nil queue:nil usingBlock:^(NSNotification *note) {
        ch_notifications_refresh();
        if (sleepCallback) sleepCallback(false);
    }];
}

// 1 disabled, 2 enabled, 3 approval required, 4 error/not found.
static unsigned char serviceStatus(SMAppService *service) {
    switch (service.status) {
        case SMAppServiceStatusNotRegistered: return 1;
        case SMAppServiceStatusEnabled: return 2;
        case SMAppServiceStatusRequiresApproval: return 3;
        default: return 4;
    }
}

static unsigned char serviceSet(SMAppService *service, bool enabled) {
    NSError *error = nil;
    BOOL ok;
    if (enabled) {
        ok = [service registerAndReturnError:&error];
        if (!ok) {
            // macOS returns NO with kSMErrorLaunchDeniedByUser when approval in
            // System Settings is required, and kSMErrorAlreadyRegistered when
            // already registered; preserve the resulting registered status.
            unsigned char status = serviceStatus(service);
            if (status == 3 || (status == 2 && error.code == kSMErrorAlreadyRegistered)) {
                return status;
            }
            return 4;
        }
        return serviceStatus(service);
    } else {
        // The synchronous unregister returns before the old service is
        // reaped. Wait for Apple's completion before allowing a subsequent
        // registration. Engine requests run off the main thread; Apple's
        // completion runs on the default dispatch queue.
        dispatch_semaphore_t finished = dispatch_semaphore_create(0);
        __block BOOL removed = NO;
        [service unregisterWithCompletionHandler:^(NSError *failure) {
            removed = failure == nil;
            dispatch_semaphore_signal(finished);
        }];
        // A missing completion must not hang the request or permit a new
        // registration. The block retains its state if it completes late.
        if (dispatch_semaphore_wait(finished, dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC)) != 0) return 4;
        ok = removed;
    }
    return ok ? serviceStatus(service) : 4;
}

// The background agent's launchd job.
unsigned char ch_login_status(void) {
    return serviceStatus([SMAppService agentServiceWithPlistName:agentPlist]);
}

unsigned char ch_login_set(bool enabled) {
    return serviceSet([SMAppService agentServiceWithPlistName:agentPlist], enabled);
}

// The app itself in Login Items, which opens it at login in the menu bar.
// Same codes as the agent's job.
unsigned char ch_app_login_status(void) {
    return serviceStatus([SMAppService mainAppService]);
}

unsigned char ch_app_login_set(bool enabled) {
    return serviceSet([SMAppService mainAppService], enabled);
}

void ch_fingerprint(const unsigned char *key, const unsigned char *bytes, size_t length, bool shared, unsigned char *out) {
    CCHmacContext context;
    CCHmacInit(&context, kCCHmacAlgSHA256, key, 32);
    CCHmacUpdate(&context, &shared, sizeof(shared));
    CCHmacUpdate(&context, bytes, length);
    CCHmacFinal(&context, out);
}

// ---- Background agent ----

static FSEventStreamRef watchStream;
static CFArrayRef watchFolders;
static double watchLatency;
static dispatch_queue_t watchQueue;
static void (*watchChange)(const char *, unsigned int);
static void (*watchBatch)(unsigned long long);

static void watchCallback(ConstFSEventStreamRef stream, void *info, size_t count, void *paths,
                          const FSEventStreamEventFlags flags[], const FSEventStreamEventId ids[]) {
    char **list = paths;
    // Some events, such as the end of replayed history, are numbered 0: the
    // batch ends at the last one with a number.
    unsigned long long last = 0;
    for (size_t i = 0; i < count; i++) {
        watchChange(list[i], flags[i]);
        if (ids[i]) last = ids[i];
    }
    if (count) watchBatch(last);
}

static bool watchOpen(unsigned long long since) {
    // Our own writes to the state file are not reported back to us.
    watchStream = FSEventStreamCreate(NULL, watchCallback, NULL, watchFolders,
        since ? since : kFSEventStreamEventIdSinceNow, watchLatency,
        kFSEventStreamCreateFlagFileEvents | kFSEventStreamCreateFlagIgnoreSelf);
    if (!watchStream) return false;
    FSEventStreamSetDispatchQueue(watchStream, watchQueue);
    return FSEventStreamStart(watchStream);
}

// Report file changes under one folder, batched every `latency` seconds on a
// background queue. `since` is the last event already handled, or 0 for now.
bool ch_watch_start(const char *path, unsigned long long since, double latency,
                    void (*change)(const char *, unsigned int), void (*batch)(unsigned long long)) {
    watchChange = change;
    watchBatch = batch;
    watchLatency = latency;
    CFStringRef folder = CFStringCreateWithFileSystemRepresentation(NULL, path);
    if (!folder) return false;
    watchFolders = CFArrayCreate(NULL, (const void **)&folder, 1, &kCFTypeArrayCallBacks);
    CFRelease(folder);
    if (!watchFolders) return false;
    dispatch_queue_attr_t quiet = dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL, QOS_CLASS_BACKGROUND, 0);
    watchQueue = dispatch_queue_create("dev.loosekeys.watch", quiet);
    return watchOpen(since);
}

// Open the stream again from event `since`, after events were dropped because
// this process did not keep up: macOS keeps them in its change history, and
// the new stream replays them. Runs on the stream's own queue, between
// callbacks. Never call it from that queue.
bool ch_watch_resume(unsigned long long since) {
    if (!watchQueue || !since) return false;
    __block bool ok = false;
    dispatch_sync(watchQueue, ^{
        if (watchStream) {
            FSEventStreamStop(watchStream);
            FSEventStreamInvalidate(watchStream);
            FSEventStreamRelease(watchStream);
            watchStream = NULL;
        }
        ok = watchOpen(since);
    });
    return ok;
}

// Identifies the change history of the volume holding `path`. Event numbers
// are only meaningful while this stays the same. `out` holds 37 bytes.
bool ch_watch_volume(const char *path, char *out) {
    struct stat info;
    if (stat(path, &info) != 0) return false;
    CFUUIDRef uuid = FSEventsCopyUUIDForDevice(info.st_dev);
    if (!uuid) return false;
    CFStringRef text = CFUUIDCreateString(NULL, uuid);
    bool ok = CFStringGetCString(text, out, 37, kCFStringEncodingASCII);
    CFRelease(text);
    CFRelease(uuid);
    return ok;
}

bool ch_low_power(void) { return NSProcessInfo.processInfo.lowPowerModeEnabled; }

// Show the app's review page: bring a running app forward, or start it.
// macOS starts the app itself for a click on its notification, and hands
// that app the click, at the same moment as it tells the agent. Started from
// here at once, there were two apps (seen on macOS 14). So this waits a
// moment and starts one only if none has appeared.
void ch_open_app(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        NSWorkspaceOpenConfiguration *configuration = [NSWorkspaceOpenConfiguration configuration];
        configuration.arguments = @[@"--review"];
        pid_t me = NSProcessInfo.processInfo.processIdentifier;
        BOOL running = NO;
        for (NSRunningApplication *app in [NSRunningApplication runningApplicationsWithBundleIdentifier:NSBundle.mainBundle.bundleIdentifier]) {
            if (app.processIdentifier != me) running = YES;
        }
        // The agent runs from the same bundle, so ask for a separate app process.
        configuration.createsNewApplicationInstance = !running;
        [NSWorkspace.sharedWorkspace openApplicationAtURL:NSBundle.mainBundle.bundleURL
                                            configuration:configuration completionHandler:nil];
    });
}

// Serve notifications and sleep/wake callbacks for a process with no window.
void ch_agent_run(void) {
    [NSTimer scheduledTimerWithTimeInterval:1e9 repeats:YES block:^(NSTimer *timer) {}];
    CFRunLoopRun();
}
