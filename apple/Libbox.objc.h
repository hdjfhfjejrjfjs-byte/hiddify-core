#ifndef __Libbox_H__
#define __Libbox_H__

@import Foundation;
#include "ref.h"
#include "Universe.objc.h"

@class LibboxBridgeOptions;
@class LibboxCommandClient;
@class LibboxCommandClientOptions;
@class LibboxConnectionOwner;
@class LibboxConnections;
@class LibboxNeighborEntry;
@class LibboxNetworkInterface;
@class LibboxNotification;
@class LibboxOutboundGroup;
@class LibboxOutboundGroupItem;
@class LibboxPlatformUser;
@class LibboxRoutePrefix;
@class LibboxStatusMessage;
@class LibboxStringBox;
@class LibboxSystemProxyStatus;
@class LibboxWIFIState;

@protocol LibboxAutoRedirectHandler;
@class LibboxAutoRedirectHandler;
@protocol LibboxAutoRedirectSession;
@class LibboxAutoRedirectSession;
@protocol LibboxBridgeSession;
@class LibboxBridgeSession;
@protocol LibboxCommandClientHandler;
@class LibboxCommandClientHandler;
@protocol LibboxInt32Iterator;
@class LibboxInt32Iterator;
@protocol LibboxInterfaceUpdateListener;
@class LibboxInterfaceUpdateListener;
@protocol LibboxLocalDNSTransport;
@class LibboxLocalDNSTransport;
@protocol LibboxNeighborEntryIterator;
@class LibboxNeighborEntryIterator;
@protocol LibboxNeighborUpdateListener;
@class LibboxNeighborUpdateListener;
@protocol LibboxNetworkInterfaceIterator;
@class LibboxNetworkInterfaceIterator;
@protocol LibboxOutboundGroupItemIterator;
@class LibboxOutboundGroupItemIterator;
@protocol LibboxOutboundGroupIterator;
@class LibboxOutboundGroupIterator;
@protocol LibboxPlatformInterface;
@class LibboxPlatformInterface;
@protocol LibboxRoutePrefixIterator;
@class LibboxRoutePrefixIterator;
@protocol LibboxShellSession;
@class LibboxShellSession;
@protocol LibboxStringIterator;
@class LibboxStringIterator;
@protocol LibboxTunOptions;
@class LibboxTunOptions;

@protocol LibboxAutoRedirectHandler <NSObject>
- (BOOL)judgeFlow:(int32_t)ipProtocol sourceAddress:(NSString* _Nullable)sourceAddress sourcePort:(int32_t)sourcePort destinationAddress:(NSString* _Nullable)destinationAddress destinationPort:(int32_t)destinationPort firstPacket:(NSData* _Nullable)firstPacket ret0_:(int32_t* _Nullable)ret0_ error:(NSError* _Nullable* _Nullable)error;
- (BOOL)redirectListenerFileDescriptor:(int32_t* _Nullable)ret0_ error:(NSError* _Nullable* _Nullable)error;
- (BOOL)routeAddressSetFileDescriptor:(int32_t* _Nullable)ret0_ error:(NSError* _Nullable* _Nullable)error;
- (void)writeLog:(int32_t)level message:(NSString* _Nullable)message;
@end

@protocol LibboxAutoRedirectSession <NSObject>
- (BOOL)close:(NSError* _Nullable* _Nullable)error;
- (BOOL)updateRouteAddressSet:(NSError* _Nullable* _Nullable)error;
@end

@protocol LibboxBridgeSession <NSObject>
- (BOOL)close:(NSError* _Nullable* _Nullable)error;
- (int32_t)fileDescriptor;
- (BOOL)inet6Active;
- (NSString* _Nonnull)name;
- (BOOL)setEgress:(NSString* _Nullable)interfaceName error:(NSError* _Nullable* _Nullable)error;
@end

@protocol LibboxCommandClientHandler <NSObject>
- (void)clearLogs;
- (void)connected;
- (void)disconnected:(NSString* _Nullable)message;
- (void)initializeClashMode:(id<LibboxStringIterator> _Nullable)modeList currentMode:(NSString* _Nullable)currentMode;
- (void)setDefaultLogLevel:(int32_t)level;
- (void)updateClashMode:(NSString* _Nullable)newMode;
- (void)writeGroups:(id<LibboxOutboundGroupIterator> _Nullable)message;
- (void)writeOutbounds:(id<LibboxOutboundGroupItemIterator> _Nullable)message;
- (void)writeStatus:(LibboxStatusMessage* _Nullable)message;
@end

@protocol LibboxInt32Iterator <NSObject>
- (BOOL)hasNext;
- (int32_t)len;
- (int32_t)next;
@end

@protocol LibboxInterfaceUpdateListener <NSObject>
- (void)updateDefaultInterface:(NSString* _Nullable)interfaceName interfaceIndex:(int32_t)interfaceIndex isExpensive:(BOOL)isExpensive isConstrained:(BOOL)isConstrained;
- (void)updateNetworkPath:(NSString* _Nullable)networkPath;
@end

@protocol LibboxLocalDNSTransport <NSObject>
- (BOOL)raw;
@end

@protocol LibboxNeighborEntryIterator <NSObject>
- (BOOL)hasNext;
- (LibboxNeighborEntry* _Nullable)next;
@end

@protocol LibboxNeighborUpdateListener <NSObject>
- (void)updateNeighborTable:(id<LibboxNeighborEntryIterator> _Nullable)entries;
@end

@protocol LibboxNetworkInterfaceIterator <NSObject>
- (BOOL)hasNext;
- (LibboxNetworkInterface* _Nullable)next;
@end

@protocol LibboxOutboundGroupItemIterator <NSObject>
- (BOOL)hasNext;
- (LibboxOutboundGroupItem* _Nullable)next;
@end

@protocol LibboxOutboundGroupIterator <NSObject>
- (BOOL)hasNext;
- (LibboxOutboundGroup* _Nullable)next;
@end

@protocol LibboxPlatformInterface <NSObject>
- (BOOL)autoDetectInterfaceControl:(int32_t)fd error:(NSError* _Nullable* _Nullable)error;
- (BOOL)cancelNotification:(NSString* _Nullable)identifier typeID:(int32_t)typeID error:(NSError* _Nullable* _Nullable)error;
- (BOOL)checkPlatformShell:(NSError* _Nullable* _Nullable)error;
- (void)clearDNSCache;
- (BOOL)closeDefaultInterfaceMonitor:(id<LibboxInterfaceUpdateListener> _Nullable)listener error:(NSError* _Nullable* _Nullable)error;
- (BOOL)closeNeighborMonitor:(id<LibboxNeighborUpdateListener> _Nullable)listener error:(NSError* _Nullable* _Nullable)error;
- (id<LibboxAutoRedirectSession> _Nullable)createAutoRedirect:(NSData* _Nullable)options handler:(id<LibboxAutoRedirectHandler> _Nullable)handler error:(NSError* _Nullable* _Nullable)error;
- (id<LibboxBridgeSession> _Nullable)createBridge:(LibboxBridgeOptions* _Nullable)options error:(NSError* _Nullable* _Nullable)error;
- (LibboxConnectionOwner* _Nullable)findConnectionOwner:(int32_t)ipProtocol sourceAddress:(NSString* _Nullable)sourceAddress sourcePort:(int32_t)sourcePort destinationAddress:(NSString* _Nullable)destinationAddress destinationPort:(int32_t)destinationPort error:(NSError* _Nullable* _Nullable)error;
- (id<LibboxNetworkInterfaceIterator> _Nullable)getInterfaces:(NSError* _Nullable* _Nullable)error;
- (BOOL)includeAllNetworks;
- (id<LibboxLocalDNSTransport> _Nullable)localDNSTransport;
- (NSString* _Nonnull)lookupSFTPServer:(NSError* _Nullable* _Nullable)error;
- (LibboxPlatformUser* _Nullable)lookupUser:(NSString* _Nullable)username error:(NSError* _Nullable* _Nullable)error;
- (id<LibboxShellSession> _Nullable)openShellSession:(LibboxPlatformUser* _Nullable)user command:(NSString* _Nullable)command environ:(id<LibboxStringIterator> _Nullable)environ term:(NSString* _Nullable)term rows:(int32_t)rows cols:(int32_t)cols error:(NSError* _Nullable* _Nullable)error;
- (BOOL)openTun:(id<LibboxTunOptions> _Nullable)options ret0_:(int32_t* _Nullable)ret0_ error:(NSError* _Nullable* _Nullable)error;
- (NSString* _Nonnull)readSystemSSHHostKey:(NSError* _Nullable* _Nullable)error;
- (LibboxWIFIState* _Nullable)readWIFIState;
- (void)registerMyInterface:(NSString* _Nullable)name;
- (BOOL)sendNotification:(LibboxNotification* _Nullable)notification error:(NSError* _Nullable* _Nullable)error;
- (BOOL)startDefaultInterfaceMonitor:(id<LibboxInterfaceUpdateListener> _Nullable)listener error:(NSError* _Nullable* _Nullable)error;
- (BOOL)startNeighborMonitor:(id<LibboxNeighborUpdateListener> _Nullable)listener error:(NSError* _Nullable* _Nullable)error;
- (id<LibboxStringIterator> _Nullable)systemCertificates;
- (NSString* _Nonnull)tailscaleHostname;
- (BOOL)underNetworkExtension;
- (BOOL)usePlatformAutoDetectInterfaceControl;
- (BOOL)usePlatformAutoRedirect;
- (BOOL)usePlatformBridge;
- (BOOL)usePlatformShell;
@end

@protocol LibboxRoutePrefixIterator <NSObject>
- (BOOL)hasNext;
- (LibboxRoutePrefix* _Nullable)next;
@end

@protocol LibboxShellSession <NSObject>
- (BOOL)close:(NSError* _Nullable* _Nullable)error;
- (int32_t)masterFD;
- (BOOL)resize:(int32_t)rows cols:(int32_t)cols error:(NSError* _Nullable* _Nullable)error;
- (BOOL)signal:(int32_t)signal error:(NSError* _Nullable* _Nullable)error;
- (BOOL)waitExit:(int32_t* _Nullable)ret0_ error:(NSError* _Nullable* _Nullable)error;
@end

@protocol LibboxStringIterator <NSObject>
- (BOOL)hasNext;
- (int32_t)len;
- (NSString* _Nonnull)next;
@end

@protocol LibboxTunOptions <NSObject>
- (BOOL)getAutoRoute;
- (LibboxStringBox* _Nullable)getDNSMode;
- (id<LibboxStringIterator> _Nullable)getDNSServerAddress:(NSError* _Nullable* _Nullable)error;
- (id<LibboxStringIterator> _Nullable)getExcludePackage;
- (id<LibboxStringIterator> _Nullable)getHTTPProxyBypassDomain;
- (id<LibboxStringIterator> _Nullable)getHTTPProxyMatchDomain;
- (NSString* _Nonnull)getHTTPProxyServer;
- (int32_t)getHTTPProxyServerPort;
- (id<LibboxStringIterator> _Nullable)getIncludePackage;
- (id<LibboxRoutePrefixIterator> _Nullable)getInet4Address;
- (id<LibboxRoutePrefixIterator> _Nullable)getInet4RouteAddress;
- (id<LibboxRoutePrefixIterator> _Nullable)getInet4RouteExcludeAddress;
- (id<LibboxRoutePrefixIterator> _Nullable)getInet4RouteRange;
- (id<LibboxRoutePrefixIterator> _Nullable)getInet6Address;
- (id<LibboxRoutePrefixIterator> _Nullable)getInet6RouteAddress;
- (id<LibboxRoutePrefixIterator> _Nullable)getInet6RouteExcludeAddress;
- (id<LibboxRoutePrefixIterator> _Nullable)getInet6RouteRange;
- (int32_t)getMTU;
- (BOOL)getStrictRoute;
- (BOOL)isHTTPProxyEnabled;
@end

@interface LibboxBridgeOptions : NSObject <goSeqRefInterface>
@property(strong, readonly) _Nonnull id _ref;
- (nonnull instancetype)initWithRef:(_Nonnull id)ref;
- (nonnull instancetype)init;
@property (nonatomic) NSString* _Nonnull bridgeName;
@property (nonatomic) int32_t mtu;
@property (nonatomic) NSString* _Nonnull inet4Port;
@property (nonatomic) NSString* _Nonnull inet6Port;
@property (nonatomic) NSString* _Nonnull interface;
@property (nonatomic) int32_t ruleIndex;
@property (nonatomic) int32_t routeTable;
@end

@interface LibboxCommandClient : NSObject <goSeqRefInterface>
@property(strong, readonly) _Nonnull id _ref;
- (nonnull instancetype)initWithRef:(_Nonnull id)ref;
- (nullable instancetype)init:(id<LibboxCommandClientHandler> _Nullable)handler options:(LibboxCommandClientOptions* _Nullable)options;
- (BOOL)connect:(NSError* _Nullable* _Nullable)error;
- (BOOL)disconnect:(NSError* _Nullable* _Nullable)error;
- (BOOL)selectOutbound:(NSString* _Nullable)groupTag outboundTag:(NSString* _Nullable)outboundTag error:(NSError* _Nullable* _Nullable)error;
- (BOOL)serviceClose:(NSError* _Nullable* _Nullable)error;
- (BOOL)serviceReload:(NSError* _Nullable* _Nullable)error;
- (BOOL)urlTest:(NSString* _Nullable)outboundTag error:(NSError* _Nullable* _Nullable)error;
@end

@interface LibboxCommandClientOptions : NSObject <goSeqRefInterface>
@property(strong, readonly) _Nonnull id _ref;
- (nonnull instancetype)initWithRef:(_Nonnull id)ref;
- (nonnull instancetype)init;
@property (nonatomic) int64_t statusInterval;
- (void)addCommand:(int32_t)command;
@end

@interface LibboxConnectionOwner : NSObject <goSeqRefInterface>
@property(strong, readonly) _Nonnull id _ref;
- (nonnull instancetype)initWithRef:(_Nonnull id)ref;
- (nonnull instancetype)init;
@property (nonatomic) int32_t userId;
@property (nonatomic) NSString* _Nonnull userName;
@property (nonatomic) NSString* _Nonnull processPath;
- (id<LibboxStringIterator> _Nullable)androidPackageNames;
- (id<LibboxStringIterator> _Nullable)processPaths;
- (void)setAndroidPackageNames:(id<LibboxStringIterator> _Nullable)names;
- (void)setProcessPaths:(id<LibboxStringIterator> _Nullable)paths;
@end

@interface LibboxConnections : NSObject <goSeqRefInterface>
@property(strong, readonly) _Nonnull id _ref;
- (nonnull instancetype)initWithRef:(_Nonnull id)ref;
- (nonnull instancetype)init;
@end

@interface LibboxNeighborEntry : NSObject <goSeqRefInterface>
@property(strong, readonly) _Nonnull id _ref;
- (nonnull instancetype)initWithRef:(_Nonnull id)ref;
- (nonnull instancetype)init;
@property (nonatomic) NSString* _Nonnull address;
@property (nonatomic) NSString* _Nonnull macAddress;
@property (nonatomic) NSString* _Nonnull hostname;
@end

@interface LibboxNetworkInterface : NSObject <goSeqRefInterface>
@property(strong, readonly) _Nonnull id _ref;
- (nonnull instancetype)initWithRef:(_Nonnull id)ref;
- (nonnull instancetype)init;
@property (nonatomic) int32_t index;
@property (nonatomic) int32_t mtu;
@property (nonatomic) NSString* _Nonnull name;
@property (nonatomic) id<LibboxStringIterator> _Nullable addresses;
@property (nonatomic) int32_t flags;
@property (nonatomic) int32_t type;
@property (nonatomic) id<LibboxStringIterator> _Nullable dnsServer;
@property (nonatomic) id<LibboxStringIterator> _Nullable dnsSearchDomain;
@property (nonatomic) id<LibboxStringIterator> _Nullable gateway;
@property (nonatomic) BOOL metered;
@end

@interface LibboxNotification : NSObject <goSeqRefInterface>
@property(strong, readonly) _Nonnull id _ref;
- (nonnull instancetype)initWithRef:(_Nonnull id)ref;
- (nonnull instancetype)init;
@property (nonatomic) NSString* _Nonnull identifier;
@property (nonatomic) NSString* _Nonnull typeName;
@property (nonatomic) int32_t typeID;
@property (nonatomic) NSString* _Nonnull title;
@property (nonatomic) NSString* _Nonnull subtitle;
@property (nonatomic) NSString* _Nonnull body;
@property (nonatomic) NSString* _Nonnull openURL;
@end

@interface LibboxOutboundGroup : NSObject <goSeqRefInterface>
@property(strong, readonly) _Nonnull id _ref;
- (nonnull instancetype)initWithRef:(_Nonnull id)ref;
- (nonnull instancetype)init;
@property (nonatomic) NSString* _Nonnull tag;
@property (nonatomic) NSString* _Nonnull type;
@property (nonatomic) BOOL selectable;
@property (nonatomic) NSString* _Nonnull selected;
@property (nonatomic) BOOL isExpand;
- (id<LibboxOutboundGroupItemIterator> _Nullable)getItems;
@end

@interface LibboxOutboundGroupItem : NSObject <goSeqRefInterface>
@property(strong, readonly) _Nonnull id _ref;
- (nonnull instancetype)initWithRef:(_Nonnull id)ref;
- (nonnull instancetype)init;
@property (nonatomic) NSString* _Nonnull tag;
@property (nonatomic) NSString* _Nonnull type;
@property (nonatomic) int64_t urlTestTime;
@property (nonatomic) int32_t urlTestDelay;
@end

@interface LibboxPlatformUser : NSObject <goSeqRefInterface>
@property(strong, readonly) _Nonnull id _ref;
- (nonnull instancetype)initWithRef:(_Nonnull id)ref;
- (nonnull instancetype)init;
@property (nonatomic) NSString* _Nonnull username;
@property (nonatomic) int32_t uid;
@property (nonatomic) int32_t gid;
@property (nonatomic) NSString* _Nonnull homeDir;
@property (nonatomic) NSString* _Nonnull shell;
- (id<LibboxInt32Iterator> _Nullable)groups;
- (void)setGroups:(id<LibboxInt32Iterator> _Nullable)groups;
@end

@interface LibboxRoutePrefix : NSObject <goSeqRefInterface>
@property(strong, readonly) _Nonnull id _ref;
- (nonnull instancetype)initWithRef:(_Nonnull id)ref;
- (nonnull instancetype)init;
- (NSString* _Nonnull)address;
- (NSString* _Nonnull)mask;
- (int32_t)prefix;
- (NSString* _Nonnull)string;
@end

@interface LibboxStatusMessage : NSObject <goSeqRefInterface>
@property(strong, readonly) _Nonnull id _ref;
- (nonnull instancetype)initWithRef:(_Nonnull id)ref;
- (nonnull instancetype)init;
@property (nonatomic) int64_t memory;
@property (nonatomic) int32_t goroutines;
@property (nonatomic) int32_t connectionsIn;
@property (nonatomic) int32_t connectionsOut;
@property (nonatomic) BOOL trafficAvailable;
@property (nonatomic) int64_t uplink;
@property (nonatomic) int64_t downlink;
@property (nonatomic) int64_t uplinkTotal;
@property (nonatomic) int64_t downlinkTotal;
@end

@interface LibboxStringBox : NSObject <goSeqRefInterface>
@property(strong, readonly) _Nonnull id _ref;
- (nonnull instancetype)initWithRef:(_Nonnull id)ref;
- (nonnull instancetype)init;
@property (nonatomic) NSString* _Nonnull value;
@end

@interface LibboxSystemProxyStatus : NSObject <goSeqRefInterface>
@property(strong, readonly) _Nonnull id _ref;
- (nonnull instancetype)initWithRef:(_Nonnull id)ref;
- (nonnull instancetype)init;
@property (nonatomic) BOOL available;
@property (nonatomic) BOOL enabled;
@end

@interface LibboxWIFIState : NSObject <goSeqRefInterface>
@property(strong, readonly) _Nonnull id _ref;
- (nonnull instancetype)initWithRef:(_Nonnull id)ref;
- (nullable instancetype)init:(NSString* _Nullable)wifiSSID wifiBSSID:(NSString* _Nullable)wifiBSSID;
@property (nonatomic) NSString* _Nonnull ssid;
@property (nonatomic) NSString* _Nonnull bssid;
@end

FOUNDATION_EXPORT const int32_t LibboxCommandClashMode;
FOUNDATION_EXPORT const int32_t LibboxCommandConnections;
FOUNDATION_EXPORT const int32_t LibboxCommandGroup;
FOUNDATION_EXPORT const int32_t LibboxCommandLog;
FOUNDATION_EXPORT const int32_t LibboxCommandOutbounds;
FOUNDATION_EXPORT const int32_t LibboxCommandStatus;
FOUNDATION_EXPORT NSString* _Nonnull const LibboxDNSModeDisabled;
FOUNDATION_EXPORT NSString* _Nonnull const LibboxDNSModeHijack;
FOUNDATION_EXPORT NSString* _Nonnull const LibboxDNSModeNative;
FOUNDATION_EXPORT const int32_t LibboxInterfaceTypeCellular;
FOUNDATION_EXPORT const int32_t LibboxInterfaceTypeEthernet;
FOUNDATION_EXPORT const int32_t LibboxInterfaceTypeOther;
FOUNDATION_EXPORT const int32_t LibboxInterfaceTypeWIFI;

FOUNDATION_EXPORT int32_t LibboxGetTunnelFileDescriptor(void);
FOUNDATION_EXPORT LibboxCommandClient* _Nullable LibboxNewCommandClient(id<LibboxCommandClientHandler> _Nullable handler, LibboxCommandClientOptions* _Nullable options);
FOUNDATION_EXPORT LibboxCommandClient* _Nullable LibboxNewStandaloneCommandClient(void);
FOUNDATION_EXPORT LibboxWIFIState* _Nullable LibboxNewWIFIState(NSString* _Nullable wifiSSID, NSString* _Nullable wifiBSSID);
FOUNDATION_EXPORT void LibboxPrepareCrashSignalHandlers(void);
FOUNDATION_EXPORT void LibboxReinstallCrashSignalHandlers(void);
FOUNDATION_EXPORT void LibboxSetMemoryLimit(BOOL enabled);
FOUNDATION_EXPORT NSString* _Nonnull LibboxVersion(void);

// Protocol-backing proxy classes (preserves Swift `Libbox*Protocol` naming in Clang importer)
@interface LibboxAutoRedirectHandler : NSObject <goSeqRefInterface, LibboxAutoRedirectHandler>
@property(strong, readonly) _Nonnull id _ref;
@end
@interface LibboxAutoRedirectSession : NSObject <goSeqRefInterface, LibboxAutoRedirectSession>
@property(strong, readonly) _Nonnull id _ref;
@end
@interface LibboxBridgeSession : NSObject <goSeqRefInterface, LibboxBridgeSession>
@property(strong, readonly) _Nonnull id _ref;
@end
@interface LibboxCommandClientHandler : NSObject <goSeqRefInterface, LibboxCommandClientHandler>
@property(strong, readonly) _Nonnull id _ref;
@end
@interface LibboxInt32Iterator : NSObject <goSeqRefInterface, LibboxInt32Iterator>
@property(strong, readonly) _Nonnull id _ref;
@end
@interface LibboxInterfaceUpdateListener : NSObject <goSeqRefInterface, LibboxInterfaceUpdateListener>
@property(strong, readonly) _Nonnull id _ref;
@end
@interface LibboxLocalDNSTransport : NSObject <goSeqRefInterface, LibboxLocalDNSTransport>
@property(strong, readonly) _Nonnull id _ref;
@end
@interface LibboxNeighborEntryIterator : NSObject <goSeqRefInterface, LibboxNeighborEntryIterator>
@property(strong, readonly) _Nonnull id _ref;
@end
@interface LibboxNeighborUpdateListener : NSObject <goSeqRefInterface, LibboxNeighborUpdateListener>
@property(strong, readonly) _Nonnull id _ref;
@end
@interface LibboxNetworkInterfaceIterator : NSObject <goSeqRefInterface, LibboxNetworkInterfaceIterator>
@property(strong, readonly) _Nonnull id _ref;
@end
@interface LibboxOutboundGroupItemIterator : NSObject <goSeqRefInterface, LibboxOutboundGroupItemIterator>
@property(strong, readonly) _Nonnull id _ref;
@end
@interface LibboxOutboundGroupIterator : NSObject <goSeqRefInterface, LibboxOutboundGroupIterator>
@property(strong, readonly) _Nonnull id _ref;
@end
@interface LibboxPlatformInterface : NSObject <goSeqRefInterface, LibboxPlatformInterface>
@property(strong, readonly) _Nonnull id _ref;
@end
@interface LibboxRoutePrefixIterator : NSObject <goSeqRefInterface, LibboxRoutePrefixIterator>
@property(strong, readonly) _Nonnull id _ref;
@end
@interface LibboxShellSession : NSObject <goSeqRefInterface, LibboxShellSession>
@property(strong, readonly) _Nonnull id _ref;
@end
@interface LibboxStringIterator : NSObject <goSeqRefInterface, LibboxStringIterator>
@property(strong, readonly) _Nonnull id _ref;
@end
@interface LibboxTunOptions : NSObject <goSeqRefInterface, LibboxTunOptions>
@property(strong, readonly) _Nonnull id _ref;
@end

#endif
