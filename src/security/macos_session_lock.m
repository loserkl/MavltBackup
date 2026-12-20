#import <Foundation/Foundation.h>
#import <AppKit/AppKit.h>
#import <CoreFoundation/CoreFoundation.h>
#include <stdint.h>

// ===========================================================================
// Native macOS Screen-Lock / Sleep / Fast-User-Switch System Event Observer
// Event codes delivered to Rust callback:
//   1 = com.apple.screenIsLocked
//   2 = com.apple.screensaver.didstart
//   3 = NSWorkspaceWillSleepNotification
//   4 = NSWorkspaceDidWakeNotification
//   5 = NSWorkspaceSessionDidResignActiveNotification (Fast User Switch / Login Window)
//   6 = NSWorkspaceScreensDidSleepNotification
// ===========================================================================
typedef void (*mavlt_lock_event_cb)(int32_t event_code, void *ctx);

static void keep_observer_alive(CFRunLoopTimerRef timer, void *ctx) {
    (void)timer;
    (void)ctx;
}

@interface MavltSystemLockObserver : NSObject
@property (nonatomic, assign) mavlt_lock_event_cb callback;
@property (nonatomic, assign) void *userCtx;
@property (nonatomic, assign) CFRunLoopRef runLoop;
@property (nonatomic, strong) NSMutableArray *distTokens;
@property (nonatomic, strong) NSMutableArray *wsTokens;
@property (nonatomic, strong) dispatch_semaphore_t readySem;
- (void)threadMain:(id)unused;
- (void)stopObserver;
@end

@implementation MavltSystemLockObserver

- (void)fireEvent:(int32_t)code {
    mavlt_lock_event_cb cb = self.callback;
    if (cb) {
        cb(code, self.userCtx);
    }
}

- (void)threadMain:(id)unused {
    (void)unused;
    @autoreleasepool {
        self.runLoop = CFRunLoopGetCurrent();
        self.distTokens = [NSMutableArray array];
        self.wsTokens = [NSMutableArray array];

        __weak typeof(self) weakSelf = self;
        NSDistributedNotificationCenter *dnc = [NSDistributedNotificationCenter defaultCenter];
        [self.distTokens addObject:[dnc addObserverForName:@"com.apple.screenIsLocked"
                                                    object:nil
                                                     queue:nil
                                                usingBlock:^(NSNotification *note) {
            (void)note;
            [weakSelf fireEvent:1];
        }]];
        [self.distTokens addObject:[dnc addObserverForName:@"com.apple.screensaver.didstart"
                                                    object:nil
                                                     queue:nil
                                                usingBlock:^(NSNotification *note) {
            (void)note;
            [weakSelf fireEvent:2];
        }]];

        NSNotificationCenter *wnc = [[NSWorkspace sharedWorkspace] notificationCenter];
        [self.wsTokens addObject:[wnc addObserverForName:NSWorkspaceWillSleepNotification
                                                  object:nil
                                                   queue:nil
                                              usingBlock:^(NSNotification *note) {
            (void)note;
            [weakSelf fireEvent:3];
        }]];
        [self.wsTokens addObject:[wnc addObserverForName:NSWorkspaceDidWakeNotification
                                                  object:nil
                                                   queue:nil
                                              usingBlock:^(NSNotification *note) {
            (void)note;
            [weakSelf fireEvent:4];
        }]];
        [self.wsTokens addObject:[wnc addObserverForName:NSWorkspaceSessionDidResignActiveNotification
                                                  object:nil
                                                   queue:nil
                                              usingBlock:^(NSNotification *note) {
            (void)note;
            [weakSelf fireEvent:5];
        }]];
        [self.wsTokens addObject:[wnc addObserverForName:NSWorkspaceScreensDidSleepNotification
                                                  object:nil
                                                   queue:nil
                                              usingBlock:^(NSNotification *note) {
            (void)note;
            [weakSelf fireEvent:6];
        }]];

        CFRunLoopTimerRef keepAlive = CFRunLoopTimerCreate(
            kCFAllocatorDefault,
            CFAbsoluteTimeGetCurrent() + 31536000.0,
            31536000.0,
            0,
            0,
            keep_observer_alive,
            NULL
        );
        if (keepAlive) {
            CFRunLoopAddTimer(self.runLoop, keepAlive, kCFRunLoopDefaultMode);
        }

        if (self.readySem) {
            dispatch_semaphore_signal(self.readySem);
        }

        CFRunLoopRun();

        if (keepAlive) {
            CFRunLoopTimerInvalidate(keepAlive);
            CFRelease(keepAlive);
        }
        for (id tok in self.distTokens) {
            [dnc removeObserver:tok];
        }
        for (id tok in self.wsTokens) {
            [wnc removeObserver:tok];
        }
        [self.distTokens removeAllObjects];
        [self.wsTokens removeAllObjects];
    }
}

- (void)stopObserver {
    self.callback = NULL;
    CFRunLoopRef rl = self.runLoop;
    if (rl) {
        CFRunLoopStop(rl);
    }
}

@end

void *mavlt_macos_start_lock_observer(mavlt_lock_event_cb cb, void *ctx) {
    @autoreleasepool {
        if (!cb) return NULL;
        MavltSystemLockObserver *obs = [[MavltSystemLockObserver alloc] init];
        obs.callback = cb;
        obs.userCtx = ctx;
        obs.readySem = dispatch_semaphore_create(0);
        NSThread *thread = [[NSThread alloc] initWithTarget:obs selector:@selector(threadMain:) object:nil];
        thread.name = @"mavltbackup.system_lock_observer";
        [thread start];
        dispatch_semaphore_wait(obs.readySem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)));
        return (__bridge_retained void *)obs;
    }
}

void mavlt_macos_stop_lock_observer(void *handle) {
    @autoreleasepool {
        if (!handle) return;
        MavltSystemLockObserver *obs = (__bridge_transfer MavltSystemLockObserver *)handle;
        [obs stopObserver];
    }
}
