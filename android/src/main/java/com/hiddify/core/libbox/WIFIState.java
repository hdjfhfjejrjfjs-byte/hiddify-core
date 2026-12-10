package com.hiddify.core.libbox;

public final class WIFIState {
    private final String ssid;
    private final String bssid;

    public WIFIState(String ssid, String bssid) {
        this.ssid = ssid != null ? ssid : "";
        this.bssid = bssid != null ? bssid : "";
    }

    public String getSSID() { return ssid; }
    public String getBSSID() { return bssid; }
}
