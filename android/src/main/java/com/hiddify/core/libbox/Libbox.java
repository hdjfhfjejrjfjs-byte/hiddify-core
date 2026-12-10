package com.hiddify.core.libbox;

import com.hiddify.core.mobile.NativeBridge;
import java.util.Locale;

public final class Libbox {
    public static final int InterfaceTypeWIFI = 0;
    public static final int InterfaceTypeCellular = 1;
    public static final int InterfaceTypeEthernet = 2;
    public static final int InterfaceTypeOther = 3;

    public static final int DNSModeDisabled = 0;
    public static final int DNSModeNormal = 1;
    public static final int DNSModeFake = 2;

    private Libbox() {}

    public static void redirectStderr(String path) throws Exception {
        NativeBridge.redirectStderr(path);
    }

    public static String version() {
        return NativeBridge.version();
    }

    public static String formatBytes(long bytes) {
        long abs = Math.abs(bytes);
        if (abs < 1024L) {
            return bytes + " B";
        }
        String[] units = {"KB", "MB", "GB", "TB", "PB"};
        double val = bytes;
        int unitIdx = -1;
        while (Math.abs(val) >= 1024.0 && unitIdx < units.length - 1) {
            val /= 1024.0;
            unitIdx++;
        }
        return String.format(Locale.US, "%.2f %s", val, units[unitIdx]);
    }
}
