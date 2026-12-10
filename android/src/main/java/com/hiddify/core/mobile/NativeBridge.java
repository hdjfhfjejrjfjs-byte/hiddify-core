package com.hiddify.core.mobile;

import com.hiddify.core.libbox.ConnectionOwner;
import com.hiddify.core.libbox.InterfaceUpdateListener;
import com.hiddify.core.libbox.Libbox;
import com.hiddify.core.libbox.NetworkInterface;
import com.hiddify.core.libbox.NetworkInterfaceIterator;
import com.hiddify.core.libbox.Notification;
import com.hiddify.core.libbox.PlatformInterface;
import com.hiddify.core.libbox.RoutePrefix;
import com.hiddify.core.libbox.StringIterator;
import com.hiddify.core.libbox.TunOptions;
import com.hiddify.core.libbox.WIFIState;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public final class NativeBridge {
    static {
        System.loadLibrary("hiddify_core_rs");
    }

    private static final ConcurrentHashMap<PlatformInterface, InterfaceUpdateListener> ACTIVE_MONITORS =
        new ConcurrentHashMap<>();

    private NativeBridge() {}

    public static void setup(SetupOptions opt, PlatformInterface plat) throws Exception {
        SetupOptions o = opt != null ? opt : new SetupOptions();
        String json = "{"
            + "\"base_path\":" + quote(o.getBasePath()) + ","
            + "\"working_dir\":" + quote(o.getWorkingDir()) + ","
            + "\"temp_dir\":" + quote(o.getTempDir()) + ","
            + "\"listen\":" + quote(o.getListen()) + ","
            + "\"secret\":" + quote(o.getSecret()) + ","
            + "\"debug\":" + o.getDebug() + ","
            + "\"mode\":" + o.getMode() + ","
            + "\"fix_android_stack\":" + o.getFixAndroidStack() + ","
            + "\"memory_limit\":" + o.getMemoryLimit() + ","
            + "\"low_memory\":" + o.getLowMemory()
            + "}";
        String err = nativeSetup(json, plat);
        if (err != null && !err.isEmpty()) {
            throw new Exception(err);
        }
    }

    public static void start(String configPath, String configContent) throws Exception {
        String err = nativeStart(configPath != null ? configPath : "", configContent != null ? configContent : "");
        if (err != null && !err.isEmpty()) {
            throw new Exception(err);
        }
    }

    public static void stop() throws Exception {
        String err = nativeStop();
        if (err != null && !err.isEmpty()) {
            throw new Exception(err);
        }
    }

    public static void cancelStart() {
        nativeCancelStart();
    }

    public static void close(long mode) {
        nativeClose(mode);
    }

    public static void pause() {
        nativePause();
    }

    public static void wake() {
        nativeWake();
    }

    public static byte[] getServerPublicKey() {
        return nativeGetServerPublicKey();
    }

    public static void addGrpcClientPublicKey(byte[] pubKey) throws Exception {
        String err = nativeAddGrpcClientPublicKey(pubKey);
        if (err != null && !err.isEmpty()) {
            throw new Exception(err);
        }
    }

    public static void setCoreStoppedListener(CoreStoppedListener listener) {
        nativeSetCoreStoppedListener(listener);
    }

    public static void redirectStderr(String path) throws Exception {
        String err = nativeRedirectStderr(path != null ? path : "");
        if (err != null && !err.isEmpty()) {
            throw new Exception(err);
        }
    }

    public static String version() {
        String v = nativeVersion();
        return v != null ? v : "";
    }

    static boolean cbUnderNetworkExtension(Object plat) {
        try {
            return (plat instanceof PlatformInterface) && ((PlatformInterface) plat).underNetworkExtension();
        } catch (Throwable t) {
            return false;
        }
    }

    static boolean cbIncludeAllNetworks(Object plat) {
        try {
            return (plat instanceof PlatformInterface) && ((PlatformInterface) plat).includeAllNetworks();
        } catch (Throwable t) {
            return false;
        }
    }

    static boolean cbUseAutoDetectControl(Object plat) {
        try {
            return (plat instanceof PlatformInterface)
                && ((PlatformInterface) plat).usePlatformAutoDetectInterfaceControl();
        } catch (Throwable t) {
            return false;
        }
    }

    static String cbAutoDetectControl(Object plat, int fd) {
        try {
            if (plat instanceof PlatformInterface) {
                ((PlatformInterface) plat).autoDetectInterfaceControl(fd);
            }
            return "";
        } catch (Throwable t) {
            return "ERR:" + safeMsg(t);
        }
    }

    static String cbOpenTun(Object plat, String tunJson) {
        try {
            if (!(plat instanceof PlatformInterface)) {
                return "ERR:missing PlatformInterface";
            }
            TunOptions opts = parseTunOptions(tunJson);
            int fd = ((PlatformInterface) plat).openTun(opts);
            return Integer.toString(fd);
        } catch (Throwable t) {
            return "ERR:" + safeMsg(t);
        }
    }

    static void cbClearDnsCache(Object plat) {
        try {
            if (plat instanceof PlatformInterface) {
                ((PlatformInterface) plat).clearDNSCache();
            }
        } catch (Throwable ignored) {}
    }

    static String cbStartDefaultInterfaceMonitor(Object plat, final long listenerId) {
        try {
            if (!(plat instanceof PlatformInterface)) {
                return "";
            }
            PlatformInterface pi = (PlatformInterface) plat;
            InterfaceUpdateListener proxy = new InterfaceUpdateListener() {
                @Override
                public void updateDefaultInterface(
                    String interfaceName,
                    int interfaceIndex,
                    boolean isExpensive,
                    boolean isConstrained
                ) {
                    nativeUpdateDefaultInterface(
                        listenerId,
                        interfaceName != null ? interfaceName : "",
                        interfaceIndex,
                        isExpensive,
                        isConstrained
                    );
                }
            };
            ACTIVE_MONITORS.put(pi, proxy);
            pi.startDefaultInterfaceMonitor(proxy);
            return "";
        } catch (Throwable t) {
            return "ERR:" + safeMsg(t);
        }
    }

    static String cbCloseDefaultInterfaceMonitor(Object plat) {
        try {
            if (plat instanceof PlatformInterface) {
                PlatformInterface pi = (PlatformInterface) plat;
                InterfaceUpdateListener prev = ACTIVE_MONITORS.remove(pi);
                pi.closeDefaultInterfaceMonitor(prev);
            }
            return "";
        } catch (Throwable t) {
            return "ERR:" + safeMsg(t);
        }
    }

    static String cbGetInterfacesJson(Object plat) {
        try {
            if (!(plat instanceof PlatformInterface)) {
                return "[]";
            }
            NetworkInterfaceIterator it = ((PlatformInterface) plat).getInterfaces();
            if (it == null) {
                return "[]";
            }
            StringBuilder sb = new StringBuilder("[");
            boolean first = true;
            while (it.hasNext()) {
                NetworkInterface ni = it.next();
                if (ni == null) continue;
                if (!first) sb.append(',');
                first = false;
                sb.append('{')
                    .append("\"index\":").append(ni.getIndex()).append(',')
                    .append("\"mtu\":").append(ni.getMTU()).append(',')
                    .append("\"name\":").append(quote(ni.getName())).append(',')
                    .append("\"addresses\":").append(encodeIter(ni.getAddresses())).append(',')
                    .append("\"flags\":").append(ni.getFlags()).append(',')
                    .append("\"interface_type\":").append(ni.getType()).append(',')
                    .append("\"dns_servers\":").append(encodeIter(ni.getDNSServer())).append(',')
                    .append("\"dns_search_domains\":[],")
                    .append("\"gateways\":[],")
                    .append("\"metered\":").append(ni.getMetered())
                    .append('}');
            }
            sb.append(']');
            return sb.toString();
        } catch (Throwable t) {
            return "ERR:" + safeMsg(t);
        }
    }

    static String cbFindConnectionOwnerJson(
        Object plat,
        int ipProtocol,
        String srcAddr,
        int srcPort,
        String dstAddr,
        int dstPort
    ) {
        try {
            if (!(plat instanceof PlatformInterface)) {
                return "ERR:missing PlatformInterface";
            }
            ConnectionOwner owner = ((PlatformInterface) plat).findConnectionOwner(
                ipProtocol,
                srcAddr != null ? srcAddr : "",
                srcPort,
                dstAddr != null ? dstAddr : "",
                dstPort
            );
            if (owner == null) {
                return "";
            }
            return "{"
                + "\"user_id\":" + owner.getUserId() + ","
                + "\"user_name\":" + quote(owner.getUserName()) + ","
                + "\"process_path\":" + quote(owner.getProcessPath()) + ","
                + "\"process_paths\":[],"
                + "\"android_package_names\":" + encodeIter(owner.getAndroidPackageNames())
                + "}";
        } catch (Throwable t) {
            return "ERR:" + safeMsg(t);
        }
    }

    static String cbReadWifiStateJson(Object plat) {
        try {
            if (!(plat instanceof PlatformInterface)) {
                return "";
            }
            WIFIState state = ((PlatformInterface) plat).readWIFIState();
            if (state == null) {
                return "";
            }
            return "{\"ssid\":" + quote(state.getSSID()) + ",\"bssid\":" + quote(state.getBSSID()) + "}";
        } catch (Throwable t) {
            return "";
        }
    }

    static String cbSendNotification(Object plat, String notifJson) {
        try {
            if (!(plat instanceof PlatformInterface)) {
                return "";
            }
            Object parsed = MiniJson.parse(notifJson);
            if (parsed instanceof Map) {
                @SuppressWarnings("unchecked")
                Map<String, Object> m = (Map<String, Object>) parsed;
                Notification n = new Notification(
                    asStr(m.get("identifier")),
                    asStr(m.get("type_name")),
                    asInt(m.get("type_id"), 0),
                    asStr(m.get("title")),
                    asStr(m.get("subtitle")),
                    asStr(m.get("body")),
                    asStr(m.get("open_url")),
                    asBool(m.get("sound"), false)
                );
                ((PlatformInterface) plat).sendNotification(n);
            }
            return "";
        } catch (Throwable t) {
            return "ERR:" + safeMsg(t);
        }
    }

    static void cbOnCoreStopped(Object listener, int msgType, String message) {
        try {
            if (listener instanceof CoreStoppedListener) {
                ((CoreStoppedListener) listener).onCoreStopped(msgType, message);
            }
        } catch (Throwable ignored) {}
    }

    @SuppressWarnings("unchecked")
    private static TunOptions parseTunOptions(String raw) {
        Object parsed = MiniJson.parse(raw);
        Map<String, Object> m = (parsed instanceof Map)
            ? (Map<String, Object>) parsed
            : Collections.emptyMap();
        String dnsModeStr = asStr(m.get("dns_mode"));
        int dnsMode = "disabled".equalsIgnoreCase(dnsModeStr)
            ? Libbox.DNSModeDisabled
            : ("fake".equalsIgnoreCase(dnsModeStr) ? Libbox.DNSModeFake : Libbox.DNSModeNormal);
        return new TunOptions(
            asInt(m.get("mtu"), 9000),
            asBool(m.get("auto_route"), false),
            asBool(m.get("strict_route"), false),
            dnsMode,
            asStrList(m.get("dns_servers")),
            asPrefixList(m.get("inet4_address")),
            asPrefixList(m.get("inet6_address")),
            asPrefixList(m.get("inet4_route_address")),
            asPrefixList(m.get("inet6_route_address")),
            asPrefixList(m.get("inet4_route_exclude_address")),
            asPrefixList(m.get("inet6_route_exclude_address")),
            asStrList(m.get("include_package")),
            asStrList(m.get("exclude_package")),
            asBool(m.get("http_proxy_enabled"), false),
            asStr(m.get("http_proxy_server")),
            asInt(m.get("http_proxy_port"), 0)
        );
    }

    private static List<String> asStrList(Object val) {
        if (!(val instanceof List)) return Collections.emptyList();
        List<?> src = (List<?>) val;
        List<String> out = new ArrayList<>(src.size());
        for (Object item : src) {
            if (item != null) out.add(item.toString());
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private static List<RoutePrefix> asPrefixList(Object val) {
        if (!(val instanceof List)) return Collections.emptyList();
        List<?> src = (List<?>) val;
        List<RoutePrefix> out = new ArrayList<>(src.size());
        for (Object item : src) {
            if (item instanceof Map) {
                Map<String, Object> pm = (Map<String, Object>) item;
                out.add(new RoutePrefix(asStr(pm.get("address")), asInt(pm.get("prefix"), 0)));
            }
        }
        return out;
    }

    private static String asStr(Object v) {
        return v instanceof String ? (String) v : (v != null ? v.toString() : "");
    }

    private static int asInt(Object v, int fallback) {
        if (v instanceof Number) return ((Number) v).intValue();
        if (v instanceof String) {
            try { return Integer.parseInt((String) v); } catch (NumberFormatException ignored) {}
        }
        return fallback;
    }

    private static boolean asBool(Object v, boolean fallback) {
        if (v instanceof Boolean) return (Boolean) v;
        if (v instanceof String) return Boolean.parseBoolean((String) v);
        return fallback;
    }

    private static String encodeIter(StringIterator it) {
        if (it == null) return "[]";
        StringBuilder sb = new StringBuilder("[");
        boolean first = true;
        while (it.hasNext()) {
            String s = it.next();
            if (s == null) continue;
            if (!first) sb.append(',');
            first = false;
            sb.append(quote(s));
        }
        sb.append(']');
        return sb.toString();
    }

    private static String safeMsg(Throwable t) {
        String m = t.getMessage();
        return (m != null && !m.isEmpty()) ? m : t.getClass().getSimpleName();
    }

    private static String quote(String s) {
        if (s == null) return "\"\"";
        StringBuilder sb = new StringBuilder(s.length() + 4);
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        sb.append('"');
        return sb.toString();
    }

    private static final class MiniJson {
        private final String src;
        private int pos;

        private MiniJson(String src) {
            this.src = src != null ? src : "";
        }

        static Object parse(String raw) {
            return new MiniJson(raw).readValue();
        }

        private void skipWs() {
            while (pos < src.length()) {
                char c = src.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n') pos++;
                else break;
            }
        }

        private Object readValue() {
            skipWs();
            if (pos >= src.length()) return null;
            char c = src.charAt(pos);
            if (c == '{') return readObject();
            if (c == '[') return readArray();
            if (c == '"') return readString();
            if (src.startsWith("true", pos)) { pos += 4; return Boolean.TRUE; }
            if (src.startsWith("false", pos)) { pos += 5; return Boolean.FALSE; }
            if (src.startsWith("null", pos)) { pos += 4; return null; }
            return readNumber();
        }

        private Map<String, Object> readObject() {
            Map<String, Object> map = new LinkedHashMap<>();
            pos++;
            skipWs();
            if (pos < src.length() && src.charAt(pos) == '}') { pos++; return map; }
            while (pos < src.length()) {
                skipWs();
                String key = readString();
                skipWs();
                if (pos < src.length() && src.charAt(pos) == ':') pos++;
                Object val = readValue();
                map.put(key, val);
                skipWs();
                if (pos < src.length() && src.charAt(pos) == ',') { pos++; continue; }
                if (pos < src.length() && src.charAt(pos) == '}') { pos++; break; }
                break;
            }
            return map;
        }

        private List<Object> readArray() {
            List<Object> list = new ArrayList<>();
            pos++;
            skipWs();
            if (pos < src.length() && src.charAt(pos) == ']') { pos++; return list; }
            while (pos < src.length()) {
                list.add(readValue());
                skipWs();
                if (pos < src.length() && src.charAt(pos) == ',') { pos++; continue; }
                if (pos < src.length() && src.charAt(pos) == ']') { pos++; break; }
                break;
            }
            return list;
        }

        private String readString() {
            if (pos >= src.length() || src.charAt(pos) != '"') return "";
            pos++;
            StringBuilder sb = new StringBuilder();
            while (pos < src.length()) {
                char c = src.charAt(pos++);
                if (c == '"') break;
                if (c == '\\' && pos < src.length()) {
                    char esc = src.charAt(pos++);
                    switch (esc) {
                        case '"': sb.append('"'); break;
                        case '\\': sb.append('\\'); break;
                        case '/': sb.append('/'); break;
                        case 'b': sb.append('\b'); break;
                        case 'f': sb.append('\f'); break;
                        case 'n': sb.append('\n'); break;
                        case 'r': sb.append('\r'); break;
                        case 't': sb.append('\t'); break;
                        case 'u':
                            if (pos + 4 <= src.length()) {
                                sb.append((char) Integer.parseInt(src.substring(pos, pos + 4), 16));
                                pos += 4;
                            }
                            break;
                        default: sb.append(esc);
                    }
                } else {
                    sb.append(c);
                }
            }
            return sb.toString();
        }

        private Number readNumber() {
            int start = pos;
            while (pos < src.length()) {
                char c = src.charAt(pos);
                if ((c >= '0' && c <= '9') || c == '-' || c == '+' || c == '.' || c == 'e' || c == 'E') pos++;
                else break;
            }
            String token = src.substring(start, pos);
            try {
                if (token.contains(".") || token.contains("e") || token.contains("E")) {
                    return Double.parseDouble(token);
                }
                return Long.parseLong(token);
            } catch (NumberFormatException e) {
                return 0L;
            }
        }
    }

    private static native String nativeSetup(String optsJson, Object platformObj);
    private static native String nativeStart(String configPath, String configContent);
    private static native String nativeStop();
    private static native void nativeCancelStart();
    private static native void nativeClose(long mode);
    private static native void nativePause();
    private static native void nativeWake();
    private static native byte[] nativeGetServerPublicKey();
    private static native String nativeAddGrpcClientPublicKey(byte[] clientPublicKey);
    private static native void nativeSetCoreStoppedListener(Object listener);
    private static native void nativeUpdateDefaultInterface(
        long listenerId,
        String interfaceName,
        int interfaceIndex,
        boolean isExpensive,
        boolean isConstrained
    );
    private static native String nativeRedirectStderr(String path);
    private static native String nativeVersion();
}
