#ifndef __Mobile_H__
#define __Mobile_H__

@import Foundation;
#include "ref.h"
#include "Universe.objc.h"
#include "Libbox.objc.h"

@class MobileSetupOptions;
@protocol MobileCoreStoppedListener;
@class MobileCoreStoppedListener;

@protocol MobileCoreStoppedListener <NSObject>
- (void)onCoreStopped:(int32_t)messageType message:(NSString* _Nullable)message;
@end

@interface MobileSetupOptions : NSObject <goSeqRefInterface>
@property(strong, readonly) _Nonnull id _ref;
- (nonnull instancetype)initWithRef:(_Nonnull id)ref;
- (nonnull instancetype)init;
@property (nonatomic) NSString* _Nonnull basePath;
@property (nonatomic) NSString* _Nonnull workingDir;
@property (nonatomic) NSString* _Nonnull tempDir;
@property (nonatomic) NSString* _Nonnull listen;
@property (nonatomic) NSString* _Nonnull secret;
@property (nonatomic) BOOL debug;
@property (nonatomic) long mode;
@property (nonatomic) BOOL fixAndroidStack;
@property (nonatomic) int64_t memoryLimit;
@property (nonatomic) BOOL lowMemory;
@property (nonatomic) NSString* _Nonnull appVersion;
@property (nonatomic) NSString* _Nonnull appMarketingVersion;
@end

FOUNDATION_EXPORT BOOL MobileAddGrpcClientPublicKey(NSData* _Nullable clientPublicKey, NSError* _Nullable* _Nullable error);
FOUNDATION_EXPORT void MobileCancelStart(void);
FOUNDATION_EXPORT void MobileClose(long mode);
FOUNDATION_EXPORT NSData* _Nullable MobileGetServerPublicKey(void);
FOUNDATION_EXPORT void MobilePause(void);
FOUNDATION_EXPORT void MobileSetCoreStoppedListener(id<MobileCoreStoppedListener> _Nullable listener);
FOUNDATION_EXPORT BOOL MobileSetup(MobileSetupOptions* _Nullable opt, id<LibboxPlatformInterface> _Nullable platformInterface, NSError* _Nullable* _Nullable error);
FOUNDATION_EXPORT BOOL MobileStart(NSString* _Nullable configPath, NSString* _Nullable configContent, NSError* _Nullable* _Nullable error);
FOUNDATION_EXPORT BOOL MobileStop(NSError* _Nullable* _Nullable error);
FOUNDATION_EXPORT NSString* _Nonnull MobileTest(void);
FOUNDATION_EXPORT void MobileWake(void);

@interface MobileCoreStoppedListener : NSObject <goSeqRefInterface, MobileCoreStoppedListener>
@property(strong, readonly) _Nonnull id _ref;
- (nonnull instancetype)initWithRef:(_Nonnull id)ref;
- (void)onCoreStopped:(int32_t)messageType message:(NSString* _Nullable)message;
@end

#endif
