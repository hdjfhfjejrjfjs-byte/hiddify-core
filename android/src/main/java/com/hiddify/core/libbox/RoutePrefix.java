package com.hiddify.core.libbox;

public final class RoutePrefix {
    private final String address;
    private final int prefix;

    public RoutePrefix(String address, int prefix) {
        this.address = address != null ? address : "";
        this.prefix = prefix;
    }

    public String address() {
        return address;
    }

    public int prefix() {
        return prefix;
    }
}
