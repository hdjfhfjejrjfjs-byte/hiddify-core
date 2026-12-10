package com.hiddify.core.libbox;

public final class NetworkInterface {
    private String name = "";
    private int index;
    private int mtu;
    private int type;
    private int flags;
    private boolean metered;
    private StringIterator dnsServer;
    private StringIterator addresses;

    public NetworkInterface() {}

    public String getName() { return name; }
    public void setName(String name) { this.name = name != null ? name : ""; }
    public int getIndex() { return index; }
    public void setIndex(int index) { this.index = index; }
    public int getMTU() { return mtu; }
    public void setMTU(int mtu) { this.mtu = mtu; }
    public int getType() { return type; }
    public void setType(int type) { this.type = type; }
    public int getFlags() { return flags; }
    public void setFlags(int flags) { this.flags = flags; }
    public boolean getMetered() { return metered; }
    public void setMetered(boolean metered) { this.metered = metered; }
    public StringIterator getDNSServer() { return dnsServer; }
    public void setDNSServer(StringIterator dnsServer) { this.dnsServer = dnsServer; }
    public StringIterator getAddresses() { return addresses; }
    public void setAddresses(StringIterator addresses) { this.addresses = addresses; }
}
