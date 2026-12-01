#ifndef __Tunnel_H__
#define __Tunnel_H__

@import Foundation;
#include "ref.h"
#include "Universe.objc.h"
#include "Libbox.objc.h"

@class TunnelOptions;

@interface TunnelOptions : NSObject <goSeqRefInterface>
@property(strong, readonly) _Nonnull id _ref;
- (nonnull instancetype)initWithRef:(_Nonnull id)ref;
- (nonnull instancetype)init;
@property (nonatomic) NSString* _Nonnull basePath;
@property (nonatomic) NSString* _Nonnull workingPath;
@property (nonatomic) NSString* _Nonnull tempPath;
@property (nonatomic) NSString* _Nonnull configContent;
@property (nonatomic) NSString* _Nonnull configName;
@property (nonatomic) NSString* _Nonnull settingsJSON;
@property (nonatomic) NSString* _Nonnull secret;
@property (nonatomic) int32_t port;
@property (nonatomic) BOOL disableMemoryLimit;
@property (nonatomic) BOOL proxyOnly;
@property (nonatomic) BOOL nativeTun;
@end

FOUNDATION_EXPORT BOOL TunnelApply(TunnelOptions* _Nullable options, id<LibboxPlatformInterface> _Nullable platform, NSError* _Nullable* _Nullable error);
FOUNDATION_EXPORT LibboxConnectionOwner* _Nullable TunnelFindConnectionOwner(int32_t ipProtocol, NSString* _Nullable sourceAddress, int32_t sourcePort, NSError* _Nullable* _Nullable error);
FOUNDATION_EXPORT void TunnelPause(void);
FOUNDATION_EXPORT BOOL TunnelStart(TunnelOptions* _Nullable options, id<LibboxPlatformInterface> _Nullable platform, NSError* _Nullable* _Nullable error);
FOUNDATION_EXPORT BOOL TunnelStop(NSError* _Nullable* _Nullable error);
FOUNDATION_EXPORT void TunnelWake(void);

#endif
