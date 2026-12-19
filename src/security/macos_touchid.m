#import <Foundation/Foundation.h>
#import <AppKit/AppKit.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

// Return codes for native macOS Touch ID bridge
//  0 = OK
//  1 = Touch ID unavailable / unsupported on this Mac
//  2 = User cancelled
//  3 = Biometric authentication failed / lockout
//  4 = Keychain / cryptographic error

static void write_err(char *err_buf, size_t err_cap, NSString *msg) {
    if (!err_buf || err_cap == 0) return;
    const char *utf8 = msg ? [msg UTF8String] : "unknown error";
    if (!utf8) utf8 = "unknown error";
    strlcpy(err_buf, utf8, err_cap);
}

// Strict Touch ID check: requires LAPolicyDeviceOwnerAuthenticationWithBiometrics
// AND LABiometryTypeTouchID (no device passcode fallback, no FaceID/other substitution).
int mavlt_touchid_is_available(char *err_buf, size_t err_cap) {
    @autoreleasepool {
        LAContext *ctx = [[LAContext alloc] init];
        ctx.touchIDAuthenticationAllowableReuseDuration = 0;
        ctx.localizedFallbackTitle = @"";
        NSError *err = nil;
        BOOL canEval = [ctx canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:&err];
        LABiometryType bioType = ctx.biometryType;
        [ctx invalidate];
        if (!canEval) {
            write_err(err_buf, err_cap, err ? err.localizedDescription : @"biometrics unavailable");
            return 1;
        }
        if (bioType != LABiometryTypeTouchID) {
            write_err(err_buf, err_cap, @"Touch ID hardware is not available on this device");
            return 1;
        }
        return 0;
    }
}

// Deletes an enrolled EC P-256 Touch ID key by tag from the macOS Keychain.
int mavlt_touchid_delete_key(const char *tag_cstr, char *err_buf, size_t err_cap) {
    @autoreleasepool {
        if (!tag_cstr) return 4;
        NSData *tagData = [[NSString stringWithUTF8String:tag_cstr] dataUsingEncoding:NSUTF8StringEncoding];
        NSDictionary *query = @{
            (__bridge id)kSecClass: (__bridge id)kSecClassKey,
            (__bridge id)kSecAttrApplicationTag: tagData,
            (__bridge id)kSecAttrKeyType: (__bridge id)kSecAttrKeyTypeECSECPrimeRandom,
        };
        OSStatus st = SecItemDelete((__bridge CFDictionaryRef)query);
        if (st == errSecSuccess || st == errSecItemNotFound) {
            return 0;
        }
        write_err(err_buf, err_cap, [NSString stringWithFormat:@"SecItemDelete failed: %d", (int)st]);
        return 4;
    }
}

// Creates a new biometry-gated (kSecAccessControlBiometryCurrentSet) EC P-256 keypair in Keychain
// and exports the X9.63 uncompressed public key bytes for server-side signature verification.
int mavlt_touchid_enroll_key(
    const char *tag_cstr,
    uint8_t *pubkey_out,
    size_t pubkey_cap,
    size_t *pubkey_len_out,
    char *err_buf,
    size_t err_cap
) {
    @autoreleasepool {
        if (!tag_cstr || !pubkey_out || !pubkey_len_out) return 4;
        int avail = mavlt_touchid_is_available(err_buf, err_cap);
        if (avail != 0) return avail;

        mavlt_touchid_delete_key(tag_cstr, NULL, 0);

        CFErrorRef acErr = NULL;
        SecAccessControlRef access = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecAccessControlBiometryCurrentSet,
            &acErr
        );
        if (!access) {
            NSError *nsErr = (__bridge_transfer NSError *)acErr;
            write_err(err_buf, err_cap, nsErr ? nsErr.localizedDescription : @"SecAccessControlCreateWithFlags failed");
            return 4;
        }

        NSData *tagData = [[NSString stringWithUTF8String:tag_cstr] dataUsingEncoding:NSUTF8StringEncoding];
        NSDictionary *attrs = @{
            (__bridge id)kSecAttrKeyType: (__bridge id)kSecAttrKeyTypeECSECPrimeRandom,
            (__bridge id)kSecAttrKeySizeInBits: @256,
            (__bridge id)kSecPrivateKeyAttrs: @{
                (__bridge id)kSecAttrIsPermanent: @YES,
                (__bridge id)kSecAttrApplicationTag: tagData,
                (__bridge id)kSecAttrAccessControl: (__bridge id)access,
            },
        };

        CFErrorRef keyErr = NULL;
        SecKeyRef privKey = SecKeyCreateRandomKey((__bridge CFDictionaryRef)attrs, &keyErr);
        CFRelease(access);
        if (!privKey) {
            NSError *nsErr = (__bridge_transfer NSError *)keyErr;
            write_err(err_buf, err_cap, nsErr ? nsErr.localizedDescription : @"SecKeyCreateRandomKey failed");
            return 4;
        }

        SecKeyRef pubKey = SecKeyCopyPublicKey(privKey);
        CFRelease(privKey);
        if (!pubKey) {
            write_err(err_buf, err_cap, @"SecKeyCopyPublicKey failed");
            return 4;
        }

        CFErrorRef expErr = NULL;
        NSData *pubData = (__bridge_transfer NSData *)SecKeyCopyExternalRepresentation(pubKey, &expErr);
        CFRelease(pubKey);
        if (!pubData) {
            NSError *nsErr = (__bridge_transfer NSError *)expErr;
            write_err(err_buf, err_cap, nsErr ? nsErr.localizedDescription : @"SecKeyCopyExternalRepresentation failed");
            return 4;
        }
        if (pubData.length > pubkey_cap) {
            write_err(err_buf, err_cap, @"public key buffer too small");
            return 4;
        }
        memcpy(pubkey_out, pubData.bytes, pubData.length);
        *pubkey_len_out = pubData.length;
        return 0;
    }
}

// Authenticates with a brand-new LAContext (biometrics-only, zero reuse, no passcode fallback)
// and signs the exact challenge+origin+page_id+purpose payload using the biometry-gated EC key.
int mavlt_touchid_authenticate_and_sign(
    const char *tag_cstr,
    const char *reason_cstr,
    const uint8_t *payload,
    size_t payload_len,
    uint8_t *sig_out,
    size_t sig_cap,
    size_t *sig_len_out,
    char *err_buf,
    size_t err_cap
) {
    @autoreleasepool {
        if (!tag_cstr || !reason_cstr || !payload || !sig_out || !sig_len_out) return 4;

        LAContext *ctx = [[LAContext alloc] init];
        ctx.touchIDAuthenticationAllowableReuseDuration = 0;
        ctx.localizedFallbackTitle = @"";

        NSError *evalCheckErr = nil;
        BOOL canEval = [ctx canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:&evalCheckErr];
        if (!canEval || ctx.biometryType != LABiometryTypeTouchID) {
            write_err(err_buf, err_cap, evalCheckErr ? evalCheckErr.localizedDescription : @"Touch ID unavailable");
            [ctx invalidate];
            return 1;
        }

        NSString *reason = [NSString stringWithUTF8String:reason_cstr];
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        __block BOOL authOk = NO;
        __block NSError *authErr = nil;

        [ctx evaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics
            localizedReason:reason
                      reply:^(BOOL success, NSError * _Nullable error) {
            authOk = success;
            authErr = error;
            dispatch_semaphore_signal(sem);
        }];

        // Wait up to 60 seconds for user Touch ID interaction
        long timedOut = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(60 * NSEC_PER_SEC)));
        if (timedOut != 0) {
            [ctx invalidate];
            write_err(err_buf, err_cap, @"Touch ID authentication timed out");
            return 3;
        }
        if (!authOk) {
            NSInteger code = authErr ? authErr.code : -1;
            write_err(err_buf, err_cap, authErr ? authErr.localizedDescription : @"Touch ID authentication failed");
            [ctx invalidate];
            if (code == LAErrorUserCancel || code == LAErrorSystemCancel || code == LAErrorAppCancel) {
                return 2;
            }
            return 3;
        }

        NSData *tagData = [[NSString stringWithUTF8String:tag_cstr] dataUsingEncoding:NSUTF8StringEncoding];
        NSDictionary *query = @{
            (__bridge id)kSecClass: (__bridge id)kSecClassKey,
            (__bridge id)kSecAttrApplicationTag: tagData,
            (__bridge id)kSecAttrKeyType: (__bridge id)kSecAttrKeyTypeECSECPrimeRandom,
            (__bridge id)kSecReturnRef: @YES,
            (__bridge id)kSecUseAuthenticationContext: ctx,
        };
        SecKeyRef privKey = NULL;
        OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, (CFTypeRef *)&privKey);
        if (status != errSecSuccess || !privKey) {
            [ctx invalidate];
            write_err(err_buf, err_cap, [NSString stringWithFormat:@"Touch ID key lookup failed: %d", (int)status]);
            return 4;
        }

        NSData *msgData = [NSData dataWithBytes:payload length:payload_len];
        CFErrorRef signErr = NULL;
        NSData *sigData = (__bridge_transfer NSData *)SecKeyCreateSignature(
            privKey,
            kSecKeyAlgorithmECDSASignatureMessageX962SHA256,
            (__bridge CFDataRef)msgData,
            &signErr
        );
        CFRelease(privKey);
        [ctx invalidate];

        if (!sigData) {
            NSError *nsErr = (__bridge_transfer NSError *)signErr;
            write_err(err_buf, err_cap, nsErr ? nsErr.localizedDescription : @"SecKeyCreateSignature failed");
            return 4;
        }
        if (sigData.length > sig_cap) {
            write_err(err_buf, err_cap, @"signature buffer too small");
            return 4;
        }
        memcpy(sig_out, sigData.bytes, sigData.length);
        *sig_len_out = sigData.length;
        return 0;
    }
}

// Verifies an ECDSA P-256 SHA-256 signature against a stored X9.63 public key.
int mavlt_touchid_verify_signature(
    const uint8_t *pubkey,
    size_t pubkey_len,
    const uint8_t *payload,
    size_t payload_len,
    const uint8_t *sig,
    size_t sig_len,
    char *err_buf,
    size_t err_cap
) {
    @autoreleasepool {
        if (!pubkey || !payload || !sig) return 4;
        NSData *pubData = [NSData dataWithBytes:pubkey length:pubkey_len];
        NSDictionary *attrs = @{
            (__bridge id)kSecAttrKeyType: (__bridge id)kSecAttrKeyTypeECSECPrimeRandom,
            (__bridge id)kSecAttrKeyClass: (__bridge id)kSecAttrKeyClassPublic,
            (__bridge id)kSecAttrKeySizeInBits: @256,
        };
        CFErrorRef keyErr = NULL;
        SecKeyRef pubKey = SecKeyCreateWithData((__bridge CFDataRef)pubData, (__bridge CFDictionaryRef)attrs, &keyErr);
        if (!pubKey) {
            NSError *nsErr = (__bridge_transfer NSError *)keyErr;
            write_err(err_buf, err_cap, nsErr ? nsErr.localizedDescription : @"invalid public key");
            return 4;
        }
        NSData *msgData = [NSData dataWithBytes:payload length:payload_len];
        NSData *sigData = [NSData dataWithBytes:sig length:sig_len];
        CFErrorRef verErr = NULL;
        Boolean ok = SecKeyVerifySignature(
            pubKey,
            kSecKeyAlgorithmECDSASignatureMessageX962SHA256,
            (__bridge CFDataRef)msgData,
            (__bridge CFDataRef)sigData,
            &verErr
        );
        CFRelease(pubKey);
        if (!ok) {
            NSError *nsErr = (__bridge_transfer NSError *)verErr;
            write_err(err_buf, err_cap, nsErr ? nsErr.localizedDescription : @"signature verification failed");
            return 3;
        }
        return 0;
    }
}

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
            NULL,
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
