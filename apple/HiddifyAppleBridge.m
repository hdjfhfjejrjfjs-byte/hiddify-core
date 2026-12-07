#import <Foundation/Foundation.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "Libbox.objc.h"
#ifdef HIDDIFY_BUILD_MOBILE
#include "Mobile.objc.h"
#endif
#ifdef HIDDIFY_BUILD_TUNNEL
#include "Tunnel.objc.h"
#endif

// ============================================================================
// Rust `hiddify-core-ffi` C-ABI declarations
// ============================================================================

typedef struct {
    void* ctx;
    void (*release_ctx)(void* ctx);
    bool (*under_network_extension)(void* ctx);
    bool (*include_all_networks)(void* ctx);
    bool (*use_auto_detect_control)(void* ctx);
    bool (*auto_detect_control)(void* ctx, int32_t fd, char** err_out);
    bool (*open_tun)(void* ctx, const char* tun_json, int32_t* fd_out, char** err_out);
    void (*clear_dns_cache)(void* ctx);
    bool (*start_default_interface_monitor)(void* ctx, uintptr_t listener_id, char** err_out);
    bool (*close_default_interface_monitor)(void* ctx, char** err_out);
    char* (*get_interfaces_json)(void* ctx, char** err_out);
    char* (*find_connection_owner_json)(void* ctx, int32_t ip_protocol, const char* src_addr, int32_t src_port, const char* dst_addr, int32_t dst_port, char** err_out);
    char* (*read_wifi_state_json)(void* ctx);
    bool (*send_notification)(void* ctx, const char* notif_json, char** err_out);
} HiddifyApplePlatformCallbacks;

typedef struct {
    const char* base_path;
    const char* working_dir;
    const char* temp_dir;
    const char* listen;
    const char* secret;
    bool debug;
    long mode;
    bool fix_android_stack;
    int64_t memory_limit;
    bool low_memory;
    const char* app_version;
    const char* app_marketing_version;
} HiddifyMobileSetupOptionsC;

typedef struct {
    const char* base_path;
    const char* working_path;
    const char* temp_path;
    const char* config_content;
    const char* config_name;
    const char* settings_json;
    const char* secret;
    int32_t port;
    bool disable_memory_limit;
    bool proxy_only;
    bool native_tun;
} HiddifyTunnelOptionsC;

extern void freeString(char* str);
extern void hiddify_apple_interface_listener_update(uintptr_t listener_id, const char* interface_name, int32_t interface_index, bool is_expensive, bool is_constrained);
extern void hiddify_apple_interface_listener_path(uintptr_t listener_id, const char* network_path);

extern bool hiddify_apple_mobile_setup(const HiddifyMobileSetupOptionsC* opts, const HiddifyApplePlatformCallbacks* platform_cb, char** err_out);
extern void hiddify_apple_mobile_cancel_start(void);
extern bool hiddify_apple_mobile_start(const char* config_path, const char* config_content, char** err_out);
extern bool hiddify_apple_mobile_stop(char** err_out);
extern void hiddify_apple_mobile_close(long mode);
extern void hiddify_apple_mobile_pause(void);
extern void hiddify_apple_mobile_wake(void);
extern uint8_t* hiddify_apple_mobile_get_server_public_key(uintptr_t* out_len);
extern bool hiddify_apple_mobile_add_client_public_key(const uint8_t* data, uintptr_t len, char** err_out);
extern void hiddify_apple_mobile_set_stopped_listener(void* ctx, void (*cb)(void*, int32_t, const char*), void (*release_fn)(void*));

extern bool hiddify_apple_tunnel_apply(const HiddifyTunnelOptionsC* opts, const HiddifyApplePlatformCallbacks* platform_cb, char** err_out);
extern bool hiddify_apple_tunnel_start(const HiddifyTunnelOptionsC* opts, const HiddifyApplePlatformCallbacks* platform_cb, char** err_out);
extern bool hiddify_apple_tunnel_stop(char** err_out);
extern void hiddify_apple_tunnel_pause(void);
extern void hiddify_apple_tunnel_wake(void);
extern char* hiddify_apple_tunnel_find_connection_owner(int32_t ip_protocol, const char* source_address, int32_t source_port, char** err_out);

extern void hiddify_apple_libbox_set_memory_limit(bool enabled);
extern int32_t hiddify_apple_libbox_get_tunnel_fd(void);
extern char* hiddify_apple_libbox_version(void);
extern bool hiddify_apple_libbox_standalone_select_outbound(const char* group_tag, const char* outbound_tag, char** err_out);
extern bool hiddify_apple_libbox_standalone_url_test(const char* group_tag, char** err_out);

// ============================================================================
// String / Error Helpers
// ============================================================================

static char* hiddify_strdup_ns(NSString* _Nullable str) {
    const char* utf8 = str ? [str UTF8String] : "";
    if (!utf8) utf8 = "";
    size_t len = strlen(utf8);
    char* out = (char*)malloc(len + 1);
    if (out) {
        memcpy(out, utf8, len + 1);
    }
    return out;
}

static void hiddify_fill_nserror(NSError* _Nullable* _Nullable outError, char* _Nullable cErr, NSString* domain) {
    if (!cErr) return;
    NSString* msg = [NSString stringWithUTF8String:cErr] ?: @"core error";
    freeString(cErr);
    if (outError) {
        *outError = [NSError errorWithDomain:domain
                                        code:1
                                    userInfo:@{NSLocalizedDescriptionKey: msg}];
    }
}

// ============================================================================
// Exported `Libbox*` Constants
// ============================================================================

const int32_t LibboxCommandLog = 0;
const int32_t LibboxCommandStatus = 1;
const int32_t LibboxCommandGroup = 2;
const int32_t LibboxCommandOutbounds = 3;
const int32_t LibboxCommandConnections = 4;
const int32_t LibboxCommandClashMode = 5;

NSString* const LibboxDNSModeDisabled = @"disabled";
NSString* const LibboxDNSModeHijack = @"hijack";
NSString* const LibboxDNSModeNative = @"native";

const int32_t LibboxInterfaceTypeWIFI = 0;
const int32_t LibboxInterfaceTypeCellular = 1;
const int32_t LibboxInterfaceTypeEthernet = 2;
const int32_t LibboxInterfaceTypeOther = 3;

// ============================================================================
// `Libbox*` Data & Iterator Classes
// ============================================================================

@interface LibboxRoutePrefix ()
@property (nonatomic, copy) NSString* privAddress;
@property (nonatomic, copy) NSString* privMask;
@property (nonatomic, assign) int32_t privPrefix;
@property (nonatomic, copy) NSString* privCidr;
- (instancetype)initWithAddress:(NSString*)addr mask:(NSString*)mask prefix:(int32_t)prefix cidr:(NSString*)cidr;
@end

@implementation LibboxRoutePrefix
- (id)_ref { return self; }
- (instancetype)initWithRef:(id)ref { return [self init]; }
- (instancetype)init {
    if ((self = [super init])) {
        _privAddress = @"";
        _privMask = @"";
        _privPrefix = 0;
        _privCidr = @"";
    }
    return self;
}
- (instancetype)initWithAddress:(NSString*)addr mask:(NSString*)mask prefix:(int32_t)prefix cidr:(NSString*)cidr {
    if ((self = [self init])) {
        _privAddress = [addr ?: @"" copy];
        _privMask = [mask ?: @"" copy];
        _privPrefix = prefix;
        _privCidr = [cidr ?: @"" copy];
    }
    return self;
}
- (NSString*)address { return _privAddress ?: @""; }
- (NSString*)mask { return _privMask ?: @""; }
- (int32_t)prefix { return _privPrefix; }
- (NSString*)string { return _privCidr ?: @""; }
@end

@interface HiddifyArrayStringIterator : NSObject <LibboxStringIterator>
@property (nonatomic, strong) NSArray<NSString*>* items;
@property (nonatomic, assign) NSUInteger idx;
- (instancetype)initWithArray:(NSArray<NSString*>*)items;
@end

@implementation HiddifyArrayStringIterator
- (instancetype)initWithArray:(NSArray<NSString*>*)items {
    if ((self = [super init])) {
        _items = items ?: @[];
        _idx = 0;
    }
    return self;
}
- (BOOL)hasNext { return _idx < _items.count; }
- (int32_t)len { return (int32_t)_items.count; }
- (NSString*)next {
    if (_idx >= _items.count) return @"";
    return _items[_idx++];
}
@end

@interface HiddifyArrayRoutePrefixIterator : NSObject <LibboxRoutePrefixIterator>
@property (nonatomic, strong) NSArray<LibboxRoutePrefix*>* items;
@property (nonatomic, assign) NSUInteger idx;
- (instancetype)initWithArray:(NSArray<LibboxRoutePrefix*>*)items;
@end

@implementation HiddifyArrayRoutePrefixIterator
- (instancetype)initWithArray:(NSArray<LibboxRoutePrefix*>*)items {
    if ((self = [super init])) {
        _items = items ?: @[];
        _idx = 0;
    }
    return self;
}
- (BOOL)hasNext { return _idx < _items.count; }
- (LibboxRoutePrefix*)next {
    if (_idx >= _items.count) return nil;
    return _items[_idx++];
}
@end

@interface HiddifyTunOptionsBridge : NSObject <LibboxTunOptions>
@property (nonatomic, strong) NSDictionary* dict;
- (instancetype)initWithDictionary:(NSDictionary*)dict;
@end

@implementation HiddifyTunOptionsBridge
- (instancetype)initWithDictionary:(NSDictionary*)dict {
    if ((self = [super init])) {
        _dict = dict ?: @{};
    }
    return self;
}
- (id<LibboxRoutePrefixIterator>)prefixIterForKey:(NSString*)key {
    NSArray* raw = [_dict[key] isKindOfClass:[NSArray class]] ? _dict[key] : @[];
    NSMutableArray<LibboxRoutePrefix*>* out = [NSMutableArray arrayWithCapacity:raw.count];
    for (id elem in raw) {
        if (![elem isKindOfClass:[NSDictionary class]]) continue;
        NSDictionary* d = (NSDictionary*)elem;
        NSString* addr = [d[@"address"] isKindOfClass:[NSString class]] ? d[@"address"] : @"";
        NSString* mask = [d[@"mask"] isKindOfClass:[NSString class]] ? d[@"mask"] : @"";
        int32_t pfx = [d[@"prefix"] respondsToSelector:@selector(intValue)] ? [d[@"prefix"] intValue] : 0;
        NSString* cidr = [d[@"cidr"] isKindOfClass:[NSString class]] ? d[@"cidr"] : @"";
        [out addObject:[[LibboxRoutePrefix alloc] initWithAddress:addr mask:mask prefix:pfx cidr:cidr]];
    }
    return [[HiddifyArrayRoutePrefixIterator alloc] initWithArray:out];
}
- (id<LibboxStringIterator>)stringIterForKey:(NSString*)key {
    NSArray* raw = [_dict[key] isKindOfClass:[NSArray class]] ? _dict[key] : @[];
    NSMutableArray<NSString*>* out = [NSMutableArray arrayWithCapacity:raw.count];
    for (id elem in raw) {
        if ([elem isKindOfClass:[NSString class]]) [out addObject:elem];
    }
    return [[HiddifyArrayStringIterator alloc] initWithArray:out];
}
- (BOOL)getAutoRoute { return [_dict[@"auto_route"] boolValue]; }
- (BOOL)getStrictRoute { return [_dict[@"strict_route"] boolValue]; }
- (int32_t)getMTU {
    NSNumber* n = _dict[@"mtu"];
    return n ? [n intValue] : 9000;
}
- (LibboxStringBox*)getDNSMode {
    NSString* mode = [_dict[@"dns_mode"] isKindOfClass:[NSString class]] ? _dict[@"dns_mode"] : @"";
    LibboxStringBox* box = [[LibboxStringBox alloc] init];
    box.value = mode;
    return box;
}
- (id<LibboxStringIterator>)getDNSServerAddress:(NSError**)error {
    return [self stringIterForKey:@"dns_servers"];
}
- (id<LibboxRoutePrefixIterator>)getInet4Address { return [self prefixIterForKey:@"inet4_address"]; }
- (id<LibboxRoutePrefixIterator>)getInet6Address { return [self prefixIterForKey:@"inet6_address"]; }
- (id<LibboxRoutePrefixIterator>)getInet4RouteAddress { return [self prefixIterForKey:@"inet4_route_address"]; }
- (id<LibboxRoutePrefixIterator>)getInet4RouteRange { return [self prefixIterForKey:@"inet4_route_address"]; }
- (id<LibboxRoutePrefixIterator>)getInet6RouteAddress { return [self prefixIterForKey:@"inet6_route_address"]; }
- (id<LibboxRoutePrefixIterator>)getInet6RouteRange { return [self prefixIterForKey:@"inet6_route_address"]; }
- (id<LibboxRoutePrefixIterator>)getInet4RouteExcludeAddress { return [self prefixIterForKey:@"inet4_route_exclude_address"]; }
- (id<LibboxRoutePrefixIterator>)getInet6RouteExcludeAddress { return [self prefixIterForKey:@"inet6_route_exclude_address"]; }
- (BOOL)isHTTPProxyEnabled { return [_dict[@"http_proxy_enabled"] boolValue]; }
- (NSString*)getHTTPProxyServer {
    return [_dict[@"http_proxy_server"] isKindOfClass:[NSString class]] ? _dict[@"http_proxy_server"] : @"";
}
- (int32_t)getHTTPProxyServerPort { return [_dict[@"http_proxy_port"] intValue]; }
- (id<LibboxStringIterator>)getHTTPProxyBypassDomain { return [self stringIterForKey:@"http_proxy_bypass_domain"]; }
- (id<LibboxStringIterator>)getHTTPProxyMatchDomain { return [self stringIterForKey:@"http_proxy_match_domain"]; }
- (id<LibboxStringIterator>)getIncludePackage { return [self stringIterForKey:@"include_package"]; }
- (id<LibboxStringIterator>)getExcludePackage { return [self stringIterForKey:@"exclude_package"]; }
@end

@interface HiddifyInterfaceUpdateBridge : NSObject <LibboxInterfaceUpdateListener>
@property (nonatomic, assign) uintptr_t listenerId;
- (instancetype)initWithListenerId:(uintptr_t)listenerId;
@end

@implementation HiddifyInterfaceUpdateBridge
- (instancetype)initWithListenerId:(uintptr_t)listenerId {
    if ((self = [super init])) {
        _listenerId = listenerId;
    }
    return self;
}
- (void)updateDefaultInterface:(NSString*)interfaceName interfaceIndex:(int32_t)interfaceIndex isExpensive:(BOOL)isExpensive isConstrained:(BOOL)isConstrained {
    const char* cname = interfaceName ? [interfaceName UTF8String] : "";
    hiddify_apple_interface_listener_update(_listenerId, cname ?: "", interfaceIndex, isExpensive, isConstrained);
}
- (void)updateNetworkPath:(NSString*)networkPath {
    const char* cpath = networkPath ? [networkPath UTF8String] : NULL;
    hiddify_apple_interface_listener_path(_listenerId, cpath);
}
@end

@implementation LibboxStringBox
- (id)_ref { return self; }
- (instancetype)initWithRef:(id)ref { return [self init]; }
- (instancetype)init {
    if ((self = [super init])) { _value = @""; }
    return self;
}
@end

@implementation LibboxSystemProxyStatus
- (id)_ref { return self; }
- (instancetype)initWithRef:(id)ref { return [self init]; }
- (instancetype)init { return [super init]; }
@end

@implementation LibboxStatusMessage
- (id)_ref { return self; }
- (instancetype)initWithRef:(id)ref { return [self init]; }
- (instancetype)init { return [super init]; }
@end

@implementation LibboxWIFIState
- (id)_ref { return self; }
- (instancetype)initWithRef:(id)ref { return [self init:@"" wifiBSSID:@""]; }
- (instancetype)init:(NSString*)wifiSSID wifiBSSID:(NSString*)wifiBSSID {
    if ((self = [super init])) {
        _ssid = [wifiSSID ?: @"" copy];
        _bssid = [wifiBSSID ?: @"" copy];
    }
    return self;
}
@end

@implementation LibboxNotification
- (id)_ref { return self; }
- (instancetype)initWithRef:(id)ref { return [self init]; }
- (instancetype)init {
    if ((self = [super init])) {
        _identifier = @"";
        _typeName = @"";
        _title = @"";
        _subtitle = @"";
        _body = @"";
        _openURL = @"";
    }
    return self;
}
@end

@implementation LibboxNetworkInterface
- (id)_ref { return self; }
- (instancetype)initWithRef:(id)ref { return [self init]; }
- (instancetype)init {
    if ((self = [super init])) { _name = @""; }
    return self;
}
@end

@interface LibboxConnectionOwner ()
@property (nonatomic, strong) id<LibboxStringIterator> privAndroidPackages;
@property (nonatomic, strong) id<LibboxStringIterator> privProcessPaths;
@end

@implementation LibboxConnectionOwner
- (id)_ref { return self; }
- (instancetype)initWithRef:(id)ref { return [self init]; }
- (instancetype)init {
    if ((self = [super init])) {
        _userName = @"";
        _processPath = @"";
    }
    return self;
}
- (id<LibboxStringIterator>)androidPackageNames { return _privAndroidPackages; }
- (id<LibboxStringIterator>)processPaths { return _privProcessPaths; }
- (void)setAndroidPackageNames:(id<LibboxStringIterator>)names { _privAndroidPackages = names; }
- (void)setProcessPaths:(id<LibboxStringIterator>)paths { _privProcessPaths = paths; }
@end

@implementation LibboxConnections
- (id)_ref { return self; }
- (instancetype)initWithRef:(id)ref { return [self init]; }
- (instancetype)init { return [super init]; }
@end

@implementation LibboxNeighborEntry
- (id)_ref { return self; }
- (instancetype)initWithRef:(id)ref { return [self init]; }
- (instancetype)init {
    if ((self = [super init])) { _address = @""; _macAddress = @""; _hostname = @""; }
    return self;
}
@end

@implementation LibboxOutboundGroup
- (id)_ref { return self; }
- (instancetype)initWithRef:(id)ref { return [self init]; }
- (instancetype)init {
    if ((self = [super init])) { _tag = @""; _type = @""; _selected = @""; }
    return self;
}
- (id<LibboxOutboundGroupItemIterator>)getItems { return nil; }
@end

@implementation LibboxOutboundGroupItem
- (id)_ref { return self; }
- (instancetype)initWithRef:(id)ref { return [self init]; }
- (instancetype)init {
    if ((self = [super init])) { _tag = @""; _type = @""; }
    return self;
}
@end

@implementation LibboxPlatformUser
- (id)_ref { return self; }
- (instancetype)initWithRef:(id)ref { return [self init]; }
- (instancetype)init {
    if ((self = [super init])) { _username = @""; _homeDir = @""; _shell = @""; }
    return self;
}
- (id<LibboxInt32Iterator>)groups { return nil; }
- (void)setGroups:(id<LibboxInt32Iterator>)groups {}
@end

@implementation LibboxBridgeOptions
- (id)_ref { return self; }
- (instancetype)initWithRef:(id)ref { return [self init]; }
- (instancetype)init {
    if ((self = [super init])) {
        _bridgeName = @"";
        _inet4Port = @"";
        _inet6Port = @"";
        _interface = @"";
    }
    return self;
}
@end

@implementation LibboxCommandClientOptions
- (id)_ref { return self; }
- (instancetype)initWithRef:(id)ref { return [self init]; }
- (instancetype)init { return [super init]; }
- (void)addCommand:(int32_t)command {}
@end

@implementation LibboxCommandClient
- (id)_ref { return self; }
- (instancetype)initWithRef:(id)ref { return [super init]; }
- (instancetype)init:(id<LibboxCommandClientHandler>)handler options:(LibboxCommandClientOptions*)options {
    return [super init];
}
- (BOOL)connect:(NSError**)error { return YES; }
- (BOOL)disconnect:(NSError**)error { return YES; }
- (BOOL)serviceClose:(NSError**)error { return YES; }
- (BOOL)serviceReload:(NSError**)error { return YES; }
- (BOOL)selectOutbound:(NSString*)groupTag outboundTag:(NSString*)outboundTag error:(NSError**)error {
    char* cErr = NULL;
    const char* cGrp = groupTag ? [groupTag UTF8String] : "";
    const char* cOut = outboundTag ? [outboundTag UTF8String] : "";
    bool ok = hiddify_apple_libbox_standalone_select_outbound(cGrp ?: "", cOut ?: "", &cErr);
    if (!ok) hiddify_fill_nserror(error, cErr, @"HiddifyLibbox");
    return ok ? YES : NO;
}
- (BOOL)urlTest:(NSString*)outboundTag error:(NSError**)error {
    char* cErr = NULL;
    const char* cTag = outboundTag ? [outboundTag UTF8String] : "";
    bool ok = hiddify_apple_libbox_standalone_url_test(cTag ?: "", &cErr);
    if (!ok) hiddify_fill_nserror(error, cErr, @"HiddifyLibbox");
    return ok ? YES : NO;
}
@end

// Empty protocol-proxy class implementations so ObjC metadata symbols exist at link time
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wprotocol"
@implementation LibboxAutoRedirectHandler - (id)_ref { return self; } @end
@implementation LibboxAutoRedirectSession - (id)_ref { return self; } @end
@implementation LibboxBridgeSession - (id)_ref { return self; } @end
@implementation LibboxCommandClientHandler - (id)_ref { return self; } @end
@implementation LibboxInt32Iterator - (id)_ref { return self; } @end
@implementation LibboxInterfaceUpdateListener - (id)_ref { return self; } @end
@implementation LibboxLocalDNSTransport - (id)_ref { return self; } @end
@implementation LibboxNeighborEntryIterator - (id)_ref { return self; } @end
@implementation LibboxNeighborUpdateListener - (id)_ref { return self; } @end
@implementation LibboxNetworkInterfaceIterator - (id)_ref { return self; } @end
@implementation LibboxOutboundGroupItemIterator - (id)_ref { return self; } @end
@implementation LibboxOutboundGroupIterator - (id)_ref { return self; } @end
@implementation LibboxPlatformInterface - (id)_ref { return self; } @end
@implementation LibboxRoutePrefixIterator - (id)_ref { return self; } @end
@implementation LibboxShellSession - (id)_ref { return self; } @end
@implementation LibboxStringIterator - (id)_ref { return self; } @end
@implementation LibboxTunOptions - (id)_ref { return self; } @end
#pragma clang diagnostic pop

// ============================================================================
// `Libbox*` Top-Level Functions
// ============================================================================

int32_t LibboxGetTunnelFileDescriptor(void) {
    return hiddify_apple_libbox_get_tunnel_fd();
}

LibboxCommandClient* LibboxNewCommandClient(id<LibboxCommandClientHandler> handler, LibboxCommandClientOptions* options) {
    return [[LibboxCommandClient alloc] init:handler options:options];
}

LibboxCommandClient* LibboxNewStandaloneCommandClient(void) {
    return [[LibboxCommandClient alloc] init:nil options:nil];
}

LibboxWIFIState* LibboxNewWIFIState(NSString* wifiSSID, NSString* wifiBSSID) {
    return [[LibboxWIFIState alloc] init:wifiSSID wifiBSSID:wifiBSSID];
}

void LibboxPrepareCrashSignalHandlers(void) {}
void LibboxReinstallCrashSignalHandlers(void) {}

void LibboxSetMemoryLimit(BOOL enabled) {
    hiddify_apple_libbox_set_memory_limit(enabled ? true : false);
}

NSString* LibboxVersion(void) {
    char* cVer = hiddify_apple_libbox_version();
    if (!cVer) return @"5.0.0";
    NSString* ver = [NSString stringWithUTF8String:cVer] ?: @"5.0.0";
    freeString(cVer);
    return ver;
}

// ============================================================================
// `id<LibboxPlatformInterface>` -> C Callback Bridge
// ============================================================================

static void cb_release_ctx(void* ctx) {
    if (ctx) {
        CFBridgingRelease(ctx);
    }
}

static bool cb_under_ne(void* ctx) {
    @autoreleasepool {
        id<LibboxPlatformInterface> plat = (__bridge id<LibboxPlatformInterface>)ctx;
        return [plat underNetworkExtension] ? true : false;
    }
}

static bool cb_include_all_networks(void* ctx) {
    @autoreleasepool {
        id<LibboxPlatformInterface> plat = (__bridge id<LibboxPlatformInterface>)ctx;
        return [plat includeAllNetworks] ? true : false;
    }
}

static bool cb_use_auto_detect(void* ctx) {
    @autoreleasepool {
        id<LibboxPlatformInterface> plat = (__bridge id<LibboxPlatformInterface>)ctx;
        return [plat usePlatformAutoDetectInterfaceControl] ? true : false;
    }
}

static bool cb_auto_detect(void* ctx, int32_t fd, char** err_out) {
    @autoreleasepool {
        id<LibboxPlatformInterface> plat = (__bridge id<LibboxPlatformInterface>)ctx;
        NSError* err = nil;
        BOOL ok = [plat autoDetectInterfaceControl:fd error:&err];
        if (!ok && err_out) {
            *err_out = hiddify_strdup_ns(err.localizedDescription ?: @"autoDetectInterfaceControl error");
        }
        return ok ? true : false;
    }
}

static bool cb_open_tun(void* ctx, const char* tun_json, int32_t* fd_out, char** err_out) {
    @autoreleasepool {
        id<LibboxPlatformInterface> plat = (__bridge id<LibboxPlatformInterface>)ctx;
        NSData* data = tun_json ? [NSData dataWithBytes:tun_json length:strlen(tun_json)] : [NSData data];
        NSDictionary* dict = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        if (![dict isKindOfClass:[NSDictionary class]]) dict = @{};
        HiddifyTunOptionsBridge* opts = [[HiddifyTunOptionsBridge alloc] initWithDictionary:dict];
        NSError* err = nil;
        BOOL ok = [plat openTun:opts ret0_:fd_out error:&err];
        if (!ok && err_out) {
            *err_out = hiddify_strdup_ns(err.localizedDescription ?: @"openTun failed");
        }
        return ok ? true : false;
    }
}

static void cb_clear_dns_cache(void* ctx) {
    @autoreleasepool {
        id<LibboxPlatformInterface> plat = (__bridge id<LibboxPlatformInterface>)ctx;
        [plat clearDNSCache];
    }
}

static bool cb_start_iface_monitor(void* ctx, uintptr_t listener_id, char** err_out) {
    @autoreleasepool {
        id<LibboxPlatformInterface> plat = (__bridge id<LibboxPlatformInterface>)ctx;
        HiddifyInterfaceUpdateBridge* bridge = [[HiddifyInterfaceUpdateBridge alloc] initWithListenerId:listener_id];
        NSError* err = nil;
        BOOL ok = [plat startDefaultInterfaceMonitor:bridge error:&err];
        if (!ok && err_out) {
            *err_out = hiddify_strdup_ns(err.localizedDescription ?: @"startDefaultInterfaceMonitor failed");
        }
        return ok ? true : false;
    }
}

static bool cb_close_iface_monitor(void* ctx, char** err_out) {
    @autoreleasepool {
        id<LibboxPlatformInterface> plat = (__bridge id<LibboxPlatformInterface>)ctx;
        NSError* err = nil;
        BOOL ok = [plat closeDefaultInterfaceMonitor:nil error:&err];
        if (!ok && err_out) {
            *err_out = hiddify_strdup_ns(err.localizedDescription ?: @"closeDefaultInterfaceMonitor failed");
        }
        return ok ? true : false;
    }
}

static NSArray<NSString*>* collect_str_iter(id<LibboxStringIterator> _Nullable iter) {
    if (!iter) return @[];
    NSMutableArray<NSString*>* arr = [NSMutableArray array];
    while ([iter hasNext]) {
        NSString* s = [iter next];
        if (s) [arr addObject:s];
    }
    return arr;
}

static char* cb_get_interfaces_json(void* ctx, char** err_out) {
    @autoreleasepool {
        id<LibboxPlatformInterface> plat = (__bridge id<LibboxPlatformInterface>)ctx;
        NSError* err = nil;
        id<LibboxNetworkInterfaceIterator> iter = [plat getInterfaces:&err];
        if (!iter) {
            if (err && err_out) *err_out = hiddify_strdup_ns(err.localizedDescription);
            return hiddify_strdup_ns(@"[]");
        }
        NSMutableArray<NSDictionary*>* out = [NSMutableArray array];
        while ([iter hasNext]) {
            LibboxNetworkInterface* item = [iter next];
            if (!item) continue;
            [out addObject:@{
                @"index": @(item.index),
                @"mtu": @(item.mtu),
                @"name": item.name ?: @"",
                @"addresses": collect_str_iter(item.addresses),
                @"flags": @(item.flags),
                @"interface_type": @(item.type),
                @"dns_servers": collect_str_iter(item.dnsServer),
                @"dns_search_domains": collect_str_iter(item.dnsSearchDomain),
                @"gateways": collect_str_iter(item.gateway),
                @"metered": @(item.metered ? YES : NO),
            }];
        }
        NSData* json = [NSJSONSerialization dataWithJSONObject:out options:0 error:nil];
        NSString* str = json ? [[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding] : @"[]";
        return hiddify_strdup_ns(str);
    }
}

static char* cb_find_owner_json(void* ctx, int32_t ip_proto, const char* src_addr, int32_t src_port, const char* dst_addr, int32_t dst_port, char** err_out) {
    @autoreleasepool {
        id<LibboxPlatformInterface> plat = (__bridge id<LibboxPlatformInterface>)ctx;
        NSError* err = nil;
        NSString* nsSrc = src_addr ? [NSString stringWithUTF8String:src_addr] : @"";
        NSString* nsDst = dst_addr ? [NSString stringWithUTF8String:dst_addr] : @"";
        LibboxConnectionOwner* owner = [plat findConnectionOwner:ip_proto
                                                   sourceAddress:nsSrc
                                                      sourcePort:src_port
                                              destinationAddress:nsDst
                                                 destinationPort:dst_port
                                                           error:&err];
        if (!owner) {
            if (err && err_out) *err_out = hiddify_strdup_ns(err.localizedDescription);
            return NULL;
        }
        NSDictionary* dict = @{
            @"user_id": @(owner.userId),
            @"user_name": owner.userName ?: @"",
            @"process_path": owner.processPath ?: @"",
            @"process_paths": collect_str_iter([owner processPaths]),
            @"android_package_names": collect_str_iter([owner androidPackageNames]),
        };
        NSData* json = [NSJSONSerialization dataWithJSONObject:dict options:0 error:nil];
        NSString* str = json ? [[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding] : @"";
        return hiddify_strdup_ns(str);
    }
}

static char* cb_read_wifi_json(void* ctx) {
    @autoreleasepool {
        id<LibboxPlatformInterface> plat = (__bridge id<LibboxPlatformInterface>)ctx;
        LibboxWIFIState* st = [plat readWIFIState];
        if (!st) return NULL;
        NSDictionary* dict = @{
            @"ssid": st.ssid ?: @"",
            @"bssid": st.bssid ?: @"",
        };
        NSData* json = [NSJSONSerialization dataWithJSONObject:dict options:0 error:nil];
        NSString* str = json ? [[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding] : @"";
        return hiddify_strdup_ns(str);
    }
}

static bool cb_send_notification(void* ctx, const char* notif_json, char** err_out) {
    @autoreleasepool {
        id<LibboxPlatformInterface> plat = (__bridge id<LibboxPlatformInterface>)ctx;
        NSData* data = notif_json ? [NSData dataWithBytes:notif_json length:strlen(notif_json)] : [NSData data];
        NSDictionary* d = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        if (![d isKindOfClass:[NSDictionary class]]) d = @{};
        LibboxNotification* n = [[LibboxNotification alloc] init];
        n.identifier = [d[@"identifier"] isKindOfClass:[NSString class]] ? d[@"identifier"] : @"";
        n.typeName = [d[@"type_name"] isKindOfClass:[NSString class]] ? d[@"type_name"] : @"";
        n.typeID = [d[@"type_id"] intValue];
        n.title = [d[@"title"] isKindOfClass:[NSString class]] ? d[@"title"] : @"";
        n.subtitle = [d[@"subtitle"] isKindOfClass:[NSString class]] ? d[@"subtitle"] : @"";
        n.body = [d[@"body"] isKindOfClass:[NSString class]] ? d[@"body"] : @"";
        n.openURL = [d[@"open_url"] isKindOfClass:[NSString class]] ? d[@"open_url"] : @"";
        NSError* err = nil;
        BOOL ok = [plat sendNotification:n error:&err];
        if (!ok && err_out) {
            *err_out = hiddify_strdup_ns(err.localizedDescription ?: @"sendNotification failed");
        }
        return ok ? true : false;
    }
}

static bool populate_platform_callbacks(id<LibboxPlatformInterface> _Nullable platform, HiddifyApplePlatformCallbacks* outCb) {
    memset(outCb, 0, sizeof(*outCb));
    if (!platform) return false;
    outCb->ctx = (__bridge_retained void*)platform;
    outCb->release_ctx = cb_release_ctx;
    outCb->under_network_extension = cb_under_ne;
    outCb->include_all_networks = cb_include_all_networks;
    outCb->use_auto_detect_control = cb_use_auto_detect;
    outCb->auto_detect_control = cb_auto_detect;
    outCb->open_tun = cb_open_tun;
    outCb->clear_dns_cache = cb_clear_dns_cache;
    outCb->start_default_interface_monitor = cb_start_iface_monitor;
    outCb->close_default_interface_monitor = cb_close_iface_monitor;
    outCb->get_interfaces_json = cb_get_interfaces_json;
    outCb->find_connection_owner_json = cb_find_owner_json;
    outCb->read_wifi_state_json = cb_read_wifi_json;
    outCb->send_notification = cb_send_notification;
    return true;
}

// ============================================================================
// `Mobile*` Implementation (`HiddifyCore.xcframework`)
// ============================================================================

#ifdef HIDDIFY_BUILD_MOBILE

@implementation MobileSetupOptions
- (id)_ref { return self; }
- (instancetype)initWithRef:(id)ref { return [self init]; }
- (instancetype)init {
    if ((self = [super init])) {
        _basePath = @"";
        _workingDir = @"";
        _tempDir = @"";
        _listen = @"";
        _secret = @"";
        _appVersion = @"";
        _appMarketingVersion = @"";
    }
    return self;
}
@end

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wprotocol"
@implementation MobileCoreStoppedListener
- (id)_ref { return self; }
- (instancetype)initWithRef:(id)ref { return [super init]; }
- (void)onCoreStopped:(int32_t)messageType message:(NSString*)message {}
@end
#pragma clang diagnostic pop

static void cb_mobile_stopped(void* ctx, int32_t msg_type, const char* message) {
    @autoreleasepool {
        id<MobileCoreStoppedListener> listener = (__bridge id<MobileCoreStoppedListener>)ctx;
        NSString* nsMsg = message ? [NSString stringWithUTF8String:message] : @"";
        [listener onCoreStopped:msg_type message:nsMsg];
    }
}

BOOL MobileSetup(MobileSetupOptions* opt, id<LibboxPlatformInterface> platformInterface, NSError** error) {
    if (!opt) opt = [[MobileSetupOptions alloc] init];
    HiddifyMobileSetupOptionsC cOpts;
    cOpts.base_path = opt.basePath ? [opt.basePath UTF8String] : "";
    cOpts.working_dir = opt.workingDir ? [opt.workingDir UTF8String] : "";
    cOpts.temp_dir = opt.tempDir ? [opt.tempDir UTF8String] : "";
    cOpts.listen = opt.listen ? [opt.listen UTF8String] : "";
    cOpts.secret = opt.secret ? [opt.secret UTF8String] : "";
    cOpts.debug = opt.debug ? true : false;
    cOpts.mode = opt.mode;
    cOpts.fix_android_stack = opt.fixAndroidStack ? true : false;
    cOpts.memory_limit = opt.memoryLimit;
    cOpts.low_memory = opt.lowMemory ? true : false;
    cOpts.app_version = opt.appVersion ? [opt.appVersion UTF8String] : "";
    cOpts.app_marketing_version = opt.appMarketingVersion ? [opt.appMarketingVersion UTF8String] : "";

    HiddifyApplePlatformCallbacks cb;
    bool hasPlat = populate_platform_callbacks(platformInterface, &cb);
    char* cErr = NULL;
    bool ok = hiddify_apple_mobile_setup(&cOpts, hasPlat ? &cb : NULL, &cErr);
    if (!ok) hiddify_fill_nserror(error, cErr, @"HiddifyMobile");
    return ok ? YES : NO;
}

void MobileCancelStart(void) {
    hiddify_apple_mobile_cancel_start();
}

BOOL MobileStart(NSString* configPath, NSString* configContent, NSError** error) {
    char* cErr = NULL;
    const char* cPath = configPath ? [configPath UTF8String] : "";
    const char* cContent = configContent ? [configContent UTF8String] : "";
    bool ok = hiddify_apple_mobile_start(cPath ?: "", cContent ?: "", &cErr);
    if (!ok) hiddify_fill_nserror(error, cErr, @"HiddifyMobile");
    return ok ? YES : NO;
}

BOOL MobileStop(NSError** error) {
    char* cErr = NULL;
    bool ok = hiddify_apple_mobile_stop(&cErr);
    if (!ok) hiddify_fill_nserror(error, cErr, @"HiddifyMobile");
    return ok ? YES : NO;
}

void MobileClose(long mode) {
    hiddify_apple_mobile_close(mode);
}

void MobilePause(void) {
    hiddify_apple_mobile_pause();
}

void MobileWake(void) {
    hiddify_apple_mobile_wake();
}

NSData* MobileGetServerPublicKey(void) {
    uintptr_t len = 0;
    uint8_t* ptr = hiddify_apple_mobile_get_server_public_key(&len);
    if (!ptr || len == 0) {
        if (ptr) free(ptr);
        return nil;
    }
    return [NSData dataWithBytesNoCopy:ptr length:len freeWhenDone:YES];
}

BOOL MobileAddGrpcClientPublicKey(NSData* clientPublicKey, NSError** error) {
    if (!clientPublicKey || clientPublicKey.length == 0) {
        if (error) {
            *error = [NSError errorWithDomain:@"HiddifyMobile" code:1 userInfo:@{NSLocalizedDescriptionKey: @"empty client certificate"}];
        }
        return NO;
    }
    char* cErr = NULL;
    bool ok = hiddify_apple_mobile_add_client_public_key((const uint8_t*)clientPublicKey.bytes, clientPublicKey.length, &cErr);
    if (!ok) hiddify_fill_nserror(error, cErr, @"HiddifyMobile");
    return ok ? YES : NO;
}

void MobileSetCoreStoppedListener(id<MobileCoreStoppedListener> listener) {
    if (!listener) {
        hiddify_apple_mobile_set_stopped_listener(NULL, NULL, NULL);
        return;
    }
    void* retained = (__bridge_retained void*)listener;
    hiddify_apple_mobile_set_stopped_listener(retained, cb_mobile_stopped, cb_release_ctx);
}

NSString* MobileTest(void) {
    return @"Hello from mobile";
}

#endif // HIDDIFY_BUILD_MOBILE

// ============================================================================
// `Tunnel*` Implementation (`HiddifyTunnelCore.xcframework`)
// ============================================================================

#ifdef HIDDIFY_BUILD_TUNNEL

@implementation TunnelOptions
- (id)_ref { return self; }
- (instancetype)initWithRef:(id)ref { return [self init]; }
- (instancetype)init {
    if ((self = [super init])) {
        _basePath = @"";
        _workingPath = @"";
        _tempPath = @"";
        _configContent = @"";
        _configName = @"";
        _settingsJSON = @"";
        _secret = @"";
    }
    return self;
}
@end

static void fill_tunnel_opts_c(TunnelOptions* opt, HiddifyTunnelOptionsC* outC) {
    outC->base_path = opt.basePath ? [opt.basePath UTF8String] : "";
    outC->working_path = opt.workingPath ? [opt.workingPath UTF8String] : "";
    outC->temp_path = opt.tempPath ? [opt.tempPath UTF8String] : "";
    outC->config_content = opt.configContent ? [opt.configContent UTF8String] : "";
    outC->config_name = opt.configName ? [opt.configName UTF8String] : "";
    outC->settings_json = opt.settingsJSON ? [opt.settingsJSON UTF8String] : "";
    outC->secret = opt.secret ? [opt.secret UTF8String] : "";
    outC->port = opt.port;
    outC->disable_memory_limit = opt.disableMemoryLimit ? true : false;
    outC->proxy_only = opt.proxyOnly ? true : false;
    outC->native_tun = opt.nativeTun ? true : false;
}

BOOL TunnelApply(TunnelOptions* options, id<LibboxPlatformInterface> platform, NSError** error) {
    if (!options) {
        if (error) *error = [NSError errorWithDomain:@"HiddifyTunnel" code:1 userInfo:@{NSLocalizedDescriptionKey: @"missing tunnel options"}];
        return NO;
    }
    HiddifyTunnelOptionsC cOpts;
    fill_tunnel_opts_c(options, &cOpts);
    HiddifyApplePlatformCallbacks cb;
    bool hasPlat = populate_platform_callbacks(platform, &cb);
    char* cErr = NULL;
    bool ok = hiddify_apple_tunnel_apply(&cOpts, hasPlat ? &cb : NULL, &cErr);
    if (!ok) hiddify_fill_nserror(error, cErr, @"HiddifyTunnel");
    return ok ? YES : NO;
}

BOOL TunnelStart(TunnelOptions* options, id<LibboxPlatformInterface> platform, NSError** error) {
    if (!options) {
        if (error) *error = [NSError errorWithDomain:@"HiddifyTunnel" code:1 userInfo:@{NSLocalizedDescriptionKey: @"missing tunnel options"}];
        return NO;
    }
    HiddifyTunnelOptionsC cOpts;
    fill_tunnel_opts_c(options, &cOpts);
    HiddifyApplePlatformCallbacks cb;
    bool hasPlat = populate_platform_callbacks(platform, &cb);
    char* cErr = NULL;
    bool ok = hiddify_apple_tunnel_start(&cOpts, hasPlat ? &cb : NULL, &cErr);
    if (!ok) hiddify_fill_nserror(error, cErr, @"HiddifyTunnel");
    return ok ? YES : NO;
}

BOOL TunnelStop(NSError** error) {
    char* cErr = NULL;
    bool ok = hiddify_apple_tunnel_stop(&cErr);
    if (!ok) hiddify_fill_nserror(error, cErr, @"HiddifyTunnel");
    return ok ? YES : NO;
}

void TunnelPause(void) {
    hiddify_apple_tunnel_pause();
}

void TunnelWake(void) {
    hiddify_apple_tunnel_wake();
}

LibboxConnectionOwner* TunnelFindConnectionOwner(int32_t ipProtocol, NSString* sourceAddress, int32_t sourcePort, NSError** error) {
    char* cErr = NULL;
    const char* cSrc = sourceAddress ? [sourceAddress UTF8String] : "";
    char* jsonStr = hiddify_apple_tunnel_find_connection_owner(ipProtocol, cSrc ?: "", sourcePort, &cErr);
    if (!jsonStr) {
        hiddify_fill_nserror(error, cErr, @"HiddifyTunnel");
        return nil;
    }
    NSData* data = [NSData dataWithBytes:jsonStr length:strlen(jsonStr)];
    freeString(jsonStr);
    if (cErr) freeString(cErr);
    NSDictionary* dict = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    if (![dict isKindOfClass:[NSDictionary class]]) return nil;
    LibboxConnectionOwner* owner = [[LibboxConnectionOwner alloc] init];
    owner.userId = [dict[@"user_id"] intValue];
    owner.userName = [dict[@"user_name"] isKindOfClass:[NSString class]] ? dict[@"user_name"] : @"";
    owner.processPath = [dict[@"process_path"] isKindOfClass:[NSString class]] ? dict[@"process_path"] : @"";
    return owner;
}

#endif // HIDDIFY_BUILD_TUNNEL
