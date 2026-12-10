package com.hiddify.core.mobile;

public final class SetupOptions {
    private String basePath = "";
    private String workingDir = "";
    private String tempDir = "";
    private String listen = "";
    private String secret = "";
    private boolean debug;
    private long mode;
    private boolean fixAndroidStack;
    private long memoryLimit;
    private boolean lowMemory;

    public SetupOptions() {}

    public String getBasePath() { return basePath; }
    public void setBasePath(String basePath) { this.basePath = basePath != null ? basePath : ""; }
    public String getWorkingDir() { return workingDir; }
    public void setWorkingDir(String workingDir) { this.workingDir = workingDir != null ? workingDir : ""; }
    public String getTempDir() { return tempDir; }
    public void setTempDir(String tempDir) { this.tempDir = tempDir != null ? tempDir : ""; }
    public String getListen() { return listen; }
    public void setListen(String listen) { this.listen = listen != null ? listen : ""; }
    public String getSecret() { return secret; }
    public void setSecret(String secret) { this.secret = secret != null ? secret : ""; }
    public boolean getDebug() { return debug; }
    public void setDebug(boolean debug) { this.debug = debug; }
    public long getMode() { return mode; }
    public void setMode(long mode) { this.mode = mode; }
    public boolean getFixAndroidStack() { return fixAndroidStack; }
    public void setFixAndroidStack(boolean fixAndroidStack) { this.fixAndroidStack = fixAndroidStack; }
    public long getMemoryLimit() { return memoryLimit; }
    public void setMemoryLimit(long memoryLimit) { this.memoryLimit = memoryLimit; }
    public boolean getLowMemory() { return lowMemory; }
    public void setLowMemory(boolean lowMemory) { this.lowMemory = lowMemory; }
}
