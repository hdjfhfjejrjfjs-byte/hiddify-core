package com.hiddify.core.libbox;

public final class SystemProxyStatus {
    private boolean available;
    private boolean enabled;

    public SystemProxyStatus() {}

    public boolean getAvailable() { return available; }
    public void setAvailable(boolean available) { this.available = available; }
    public boolean getEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
}
