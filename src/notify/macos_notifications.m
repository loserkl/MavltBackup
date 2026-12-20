#import <AppKit/AppKit.h>
#import <UserNotifications/UserNotifications.h>

// One short-lived, windowless application instance per request. Only fixed
// result codes go back to the daemon. Never log a notification's contents.
static void finish(const char *status) __attribute__((noreturn));
static void finish(const char *status) {
    puts(status);
    fflush(stdout);
    exit(0);
}

@interface NotificationAgent : NSObject <NSApplicationDelegate, UNUserNotificationCenterDelegate>
@property(nonatomic, strong) UNUserNotificationCenter *center;
@property(nonatomic, copy) NSArray<NSString *> *args;
@end

@implementation NotificationAgent
- (void)userNotificationCenter:(UNUserNotificationCenter *)center
       willPresentNotification:(UNNotification *)notification
         withCompletionHandler:(void (^)(UNNotificationPresentationOptions))completion {
    if (@available(macOS 11.0, *)) {
        completion(UNNotificationPresentationOptionBanner | UNNotificationPresentationOptionList |
                   UNNotificationPresentationOptionSound);
    } else {
        completion(UNNotificationPresentationOptionAlert | UNNotificationPresentationOptionSound);
    }
}

- (void)postWithSettings:(UNNotificationSettings *)settings {
    BOOL quiet = settings.authorizationStatus == UNAuthorizationStatusProvisional ||
                 settings.alertSetting != UNNotificationSettingEnabled ||
                 settings.alertStyle == UNAlertStyleNone;
    if ([self.args[1] isEqualToString:@"authorize"] || [self.args[1] isEqualToString:@"status"]) {
        finish(quiet ? "quiet" : "authorized");
    }
    UNMutableNotificationContent *content = [UNMutableNotificationContent new];
    content.title = self.args[2];
    content.subtitle = self.args[3];
    content.body = self.args[4];
    content.sound = UNNotificationSound.defaultSound;
    NSString *identifier = NSUUID.UUID.UUIDString;
    UNNotificationRequest *request = [UNNotificationRequest requestWithIdentifier:identifier
                                                                         content:content trigger:nil];
    BOOL test = [self.args[1] isEqualToString:@"test"];
    [self.center addNotificationRequest:request withCompletionHandler:^(NSError *error) {
        if (error) {
            finish([error.domain isEqualToString:UNErrorDomain] &&
                   error.code == UNErrorCodeNotificationsNotAllowed ? "denied" : "submit_failed");
        }
        // An accepted request may be suppressed by Focus or notification settings.
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 500 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
            if (quiet) finish("quiet");
            if (!test) finish("accepted");
            [UNUserNotificationCenter.currentNotificationCenter getDeliveredNotificationsWithCompletionHandler:^(NSArray<UNNotification *> *items) {
                for (UNNotification *item in items) {
                    if ([item.request.identifier isEqualToString:identifier]) finish("delivered");
                }
                finish("accepted");
            }];
        });
    }];
}

- (void)checkSettings:(BOOL)canPrompt {
    [UNUserNotificationCenter.currentNotificationCenter getNotificationSettingsWithCompletionHandler:^(UNNotificationSettings *settings) {
        if (!settings) finish("unavailable");
        switch (settings.authorizationStatus) {
            case UNAuthorizationStatusAuthorized:
            case UNAuthorizationStatusProvisional:
                [self postWithSettings:settings];
                return;
            case UNAuthorizationStatusDenied:
                finish("denied");
            case UNAuthorizationStatusNotDetermined: {
                // Only a deliberate enable or test can request permission.
                if (!canPrompt) finish("not_determined");
                dispatch_async(dispatch_get_main_queue(), ^{
                    [UNUserNotificationCenter.currentNotificationCenter requestAuthorizationWithOptions:UNAuthorizationOptionAlert | UNAuthorizationOptionSound
                                              completionHandler:^(BOOL granted, NSError *error) {
                        // A dismissed permission alert may report an error. Always
                        // read the current authorization, without prompting again.
                        [self checkSettings:NO];
                    }];
                });
                return;
            }
            default:
                finish("unavailable");
        }
    }];
}

- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    BOOL interactive = [self.args[1] isEqualToString:@"authorize"] || [self.args[1] isEqualToString:@"test"];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (interactive ? 60 : 8) * NSEC_PER_SEC),
                   dispatch_get_main_queue(), ^{ finish("timeout"); });
    [self checkSettings:interactive];
}
@end

int main(void) {
    @autoreleasepool {
        NSArray<NSString *> *args = NSProcessInfo.processInfo.arguments;
        // Finder launches, including clicks on an old banner, must not repost.
        if (!((args.count == 2 && ([args[1] isEqualToString:@"authorize"] || [args[1] isEqualToString:@"status"])) ||
              (args.count == 5 && ([args[1] isEqualToString:@"test"] || [args[1] isEqualToString:@"send"])))) {
            return 0;
        }
        NSApplication *app = NSApplication.sharedApplication;
        __attribute__((objc_precise_lifetime)) NotificationAgent *agent = [NotificationAgent new];
        agent.args = args;
        agent.center = UNUserNotificationCenter.currentNotificationCenter;
        agent.center.delegate = agent;
        app.delegate = agent;
        [app run];
    }
    return 0;
}
