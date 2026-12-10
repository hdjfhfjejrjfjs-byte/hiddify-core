package com.hiddify.core.libbox;

public final class ConnectionOwner {
    private int userId = -1;
    private String userName = "";
    private String processPath = "";
    private StringIterator androidPackageNames;

    public ConnectionOwner() {}

    public int getUserId() { return userId; }
    public void setUserId(int userId) { this.userId = userId; }
    public String getUserName() { return userName; }
    public void setUserName(String userName) { this.userName = userName != null ? userName : ""; }
    public String getProcessPath() { return processPath; }
    public void setProcessPath(String processPath) { this.processPath = processPath != null ? processPath : ""; }
    public StringIterator getAndroidPackageNames() { return androidPackageNames; }
    public void setAndroidPackageNames(StringIterator androidPackageNames) { this.androidPackageNames = androidPackageNames; }
}
