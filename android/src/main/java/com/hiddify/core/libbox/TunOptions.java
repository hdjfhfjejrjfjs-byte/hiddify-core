package com.hiddify.core.libbox;

import java.util.Collections;
import java.util.Iterator;
import java.util.List;

public final class TunOptions {
    private final int mtu;
    private final boolean autoRoute;
    private final boolean strictRoute;
    private final Int32Box dnsMode;
    private final List<String> dnsServers;
    private final List<RoutePrefix> inet4Address;
    private final List<RoutePrefix> inet6Address;
    private final List<RoutePrefix> inet4RouteAddress;
    private final List<RoutePrefix> inet6RouteAddress;
    private final List<RoutePrefix> inet4RouteExcludeAddress;
    private final List<RoutePrefix> inet6RouteExcludeAddress;
    private final List<String> includePackage;
    private final List<String> excludePackage;
    private final boolean httpProxyEnabled;
    private final String httpProxyServer;
    private final int httpProxyServerPort;

    public TunOptions(
        int mtu,
        boolean autoRoute,
        boolean strictRoute,
        int dnsMode,
        List<String> dnsServers,
        List<RoutePrefix> inet4Address,
        List<RoutePrefix> inet6Address,
        List<RoutePrefix> inet4RouteAddress,
        List<RoutePrefix> inet6RouteAddress,
        List<RoutePrefix> inet4RouteExcludeAddress,
        List<RoutePrefix> inet6RouteExcludeAddress,
        List<String> includePackage,
        List<String> excludePackage,
        boolean httpProxyEnabled,
        String httpProxyServer,
        int httpProxyServerPort
    ) {
        this.mtu = mtu > 0 ? mtu : 9000;
        this.autoRoute = autoRoute;
        this.strictRoute = strictRoute;
        this.dnsMode = new Int32Box(dnsMode);
        this.dnsServers = dnsServers != null ? dnsServers : Collections.emptyList();
        this.inet4Address = inet4Address != null ? inet4Address : Collections.emptyList();
        this.inet6Address = inet6Address != null ? inet6Address : Collections.emptyList();
        this.inet4RouteAddress = inet4RouteAddress != null ? inet4RouteAddress : Collections.emptyList();
        this.inet6RouteAddress = inet6RouteAddress != null ? inet6RouteAddress : Collections.emptyList();
        this.inet4RouteExcludeAddress = inet4RouteExcludeAddress != null ? inet4RouteExcludeAddress : Collections.emptyList();
        this.inet6RouteExcludeAddress = inet6RouteExcludeAddress != null ? inet6RouteExcludeAddress : Collections.emptyList();
        this.includePackage = includePackage != null ? includePackage : Collections.emptyList();
        this.excludePackage = excludePackage != null ? excludePackage : Collections.emptyList();
        this.httpProxyEnabled = httpProxyEnabled;
        this.httpProxyServer = httpProxyServer != null ? httpProxyServer : "";
        this.httpProxyServerPort = httpProxyServerPort;
    }

    public int getMTU() { return mtu; }
    public boolean getAutoRoute() { return autoRoute; }
    public boolean getStrictRoute() { return strictRoute; }
    public Int32Box getDNSMode() { return dnsMode; }
    public StringIterator getDNSServerAddress() { return wrapStrings(dnsServers); }
    public RoutePrefixIterator getInet4Address() { return wrapPrefixes(inet4Address); }
    public RoutePrefixIterator getInet6Address() { return wrapPrefixes(inet6Address); }
    public RoutePrefixIterator getInet4RouteAddress() { return wrapPrefixes(inet4RouteAddress); }
    public RoutePrefixIterator getInet6RouteAddress() { return wrapPrefixes(inet6RouteAddress); }
    public RoutePrefixIterator getInet4RouteExcludeAddress() { return wrapPrefixes(inet4RouteExcludeAddress); }
    public RoutePrefixIterator getInet6RouteExcludeAddress() { return wrapPrefixes(inet6RouteExcludeAddress); }
    public RoutePrefixIterator getInet4RouteRange() {
        return inet4RouteAddress.isEmpty()
            ? wrapPrefixes(Collections.singletonList(new RoutePrefix("0.0.0.0", 0)))
            : wrapPrefixes(inet4RouteAddress);
    }
    public RoutePrefixIterator getInet6RouteRange() {
        return inet6RouteAddress.isEmpty()
            ? wrapPrefixes(Collections.singletonList(new RoutePrefix("::", 0)))
            : wrapPrefixes(inet6RouteAddress);
    }
    public StringIterator getIncludePackage() { return wrapStrings(includePackage); }
    public StringIterator getExcludePackage() { return wrapStrings(excludePackage); }
    public boolean isHTTPProxyEnabled() { return httpProxyEnabled; }
    public String getHTTPProxyServer() { return httpProxyServer; }
    public int getHTTPProxyServerPort() { return httpProxyServerPort; }

    private static StringIterator wrapStrings(final List<String> list) {
        final Iterator<String> it = list.iterator();
        return new StringIterator() {
            @Override public int len() { return list.size(); }
            @Override public boolean hasNext() { return it.hasNext(); }
            @Override public String next() { return it.next(); }
        };
    }

    private static RoutePrefixIterator wrapPrefixes(final List<RoutePrefix> list) {
        final Iterator<RoutePrefix> it = list.iterator();
        return new RoutePrefixIterator() {
            @Override public boolean hasNext() { return it.hasNext(); }
            @Override public RoutePrefix next() { return it.next(); }
        };
    }
}
