package com.hiddify.core.libbox;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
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
        List<RoutePrefix> base = inet4RouteAddress.isEmpty()
            ? Collections.singletonList(new RoutePrefix("0.0.0.0", 0))
            : inet4RouteAddress;
        if (inet4RouteExcludeAddress.isEmpty()) {
            return wrapPrefixes(base);
        }
        return wrapPrefixes(subtractPrefixes(base, inet4RouteExcludeAddress, false));
    }
    public RoutePrefixIterator getInet6RouteRange() {
        List<RoutePrefix> base = inet6RouteAddress.isEmpty()
            ? Collections.singletonList(new RoutePrefix("::", 0))
            : inet6RouteAddress;
        if (inet6RouteExcludeAddress.isEmpty()) {
            return wrapPrefixes(base);
        }
        return wrapPrefixes(subtractPrefixes(base, inet6RouteExcludeAddress, true));
    }
    public StringIterator getIncludePackage() { return wrapStrings(includePackage); }
    public StringIterator getExcludePackage() { return wrapStrings(excludePackage); }
    public boolean isHTTPProxyEnabled() { return httpProxyEnabled; }
    public String getHTTPProxyServer() { return httpProxyServer; }
    public int getHTTPProxyServerPort() { return httpProxyServerPort; }

    static List<RoutePrefix> subtractPrefixes(
        List<RoutePrefix> includes,
        List<RoutePrefix> excludes,
        boolean ipv6
    ) {
        final int maxBits = ipv6 ? 128 : 32;
        List<BitPrefix> excluded = new ArrayList<>(excludes.size());
        for (RoutePrefix ex : excludes) {
            BitPrefix bp = BitPrefix.parse(ex, ipv6);
            if (bp != null) {
                excluded.add(bp);
            }
        }
        if (excluded.isEmpty()) {
            return includes;
        }
        List<RoutePrefix> out = new ArrayList<>();
        for (RoutePrefix inc : includes) {
            BitPrefix bp = BitPrefix.parse(inc, ipv6);
            if (bp == null) {
                continue;
            }
            subtractRecursive(bp, excluded, maxBits, ipv6, out);
        }
        return out;
    }

    private static void subtractRecursive(
        BitPrefix cur,
        List<BitPrefix> excluded,
        int maxBits,
        boolean ipv6,
        List<RoutePrefix> out
    ) {
        boolean overlapsAny = false;
        for (BitPrefix ex : excluded) {
            if (ex.covers(cur)) {
                return;
            }
            if (cur.covers(ex)) {
                overlapsAny = true;
            }
        }
        if (!overlapsAny || cur.prefixLen >= maxBits) {
            out.add(cur.toRoutePrefix(ipv6));
            return;
        }
        BitPrefix left = cur.child(false);
        BitPrefix right = cur.child(true);
        subtractRecursive(left, excluded, maxBits, ipv6, out);
        subtractRecursive(right, excluded, maxBits, ipv6, out);
    }

    private static final class BitPrefix {
        final long hi;
        final long lo;
        final int prefixLen;

        BitPrefix(long hi, long lo, int prefixLen) {
            this.hi = hi;
            this.lo = lo;
            this.prefixLen = prefixLen;
        }

        static BitPrefix parse(RoutePrefix rp, boolean ipv6) {
            if (rp == null || rp.address().isEmpty()) {
                return null;
            }
            int maxBits = ipv6 ? 128 : 32;
            int plen = Math.max(0, Math.min(maxBits, rp.prefix()));
            try {
                InetAddress addr = InetAddress.getByName(rp.address());
                byte[] raw = addr.getAddress();
                if (!ipv6 && addr instanceof Inet4Address && raw.length == 4) {
                    long v = ((raw[0] & 0xFFL) << 24)
                        | ((raw[1] & 0xFFL) << 16)
                        | ((raw[2] & 0xFFL) << 8)
                        | (raw[3] & 0xFFL);
                    return mask128(v << 32, 0L, plen);
                } else if (ipv6 && addr instanceof Inet6Address && raw.length == 16) {
                    long hi = 0L;
                    long lo = 0L;
                    for (int i = 0; i < 8; i++) {
                        hi = (hi << 8) | (raw[i] & 0xFFL);
                        lo = (lo << 8) | (raw[i + 8] & 0xFFL);
                    }
                    return mask128(hi, lo, plen);
                }
            } catch (UnknownHostException ignored) {
            }
            return null;
        }

        private static BitPrefix mask128(long hi, long lo, int plen) {
            if (plen <= 0) {
                return new BitPrefix(0L, 0L, 0);
            }
            if (plen < 64) {
                long maskHi = ~0L << (64 - plen);
                return new BitPrefix(hi & maskHi, 0L, plen);
            }
            if (plen == 64) {
                return new BitPrefix(hi, 0L, 64);
            }
            if (plen < 128) {
                long maskLo = ~0L << (128 - plen);
                return new BitPrefix(hi, lo & maskLo, plen);
            }
            return new BitPrefix(hi, lo, 128);
        }

        boolean covers(BitPrefix other) {
            if (this.prefixLen > other.prefixLen) {
                return false;
            }
            BitPrefix maskedOther = mask128(other.hi, other.lo, this.prefixLen);
            return this.hi == maskedOther.hi && this.lo == maskedOther.lo;
        }

        BitPrefix child(boolean one) {
            int nextLen = this.prefixLen + 1;
            long nHi = this.hi;
            long nLo = this.lo;
            if (one) {
                if (this.prefixLen < 64) {
                    nHi |= 1L << (63 - this.prefixLen);
                } else {
                    nLo |= 1L << (127 - this.prefixLen);
                }
            }
            return new BitPrefix(nHi, nLo, nextLen);
        }

        RoutePrefix toRoutePrefix(boolean ipv6) {
            try {
                if (!ipv6) {
                    long v = (this.hi >>> 32) & 0xFFFF_FFFFL;
                    byte[] b = new byte[] {
                        (byte) ((v >>> 24) & 0xFF),
                        (byte) ((v >>> 16) & 0xFF),
                        (byte) ((v >>> 8) & 0xFF),
                        (byte) (v & 0xFF)
                    };
                    return new RoutePrefix(InetAddress.getByAddress(b).getHostAddress(), this.prefixLen);
                } else {
                    byte[] b = new byte[16];
                    for (int i = 0; i < 8; i++) {
                        b[i] = (byte) ((this.hi >>> (56 - i * 8)) & 0xFF);
                        b[i + 8] = (byte) ((this.lo >>> (56 - i * 8)) & 0xFF);
                    }
                    return new RoutePrefix(InetAddress.getByAddress(b).getHostAddress(), this.prefixLen);
                }
            } catch (UnknownHostException e) {
                return new RoutePrefix(ipv6 ? "::" : "0.0.0.0", this.prefixLen);
            }
        }
    }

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
