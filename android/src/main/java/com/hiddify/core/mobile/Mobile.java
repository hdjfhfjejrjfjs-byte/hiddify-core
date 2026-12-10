package com.hiddify.core.mobile;

import com.hiddify.core.libbox.PlatformInterface;

public final class Mobile {
    private Mobile() {}

    public static void setup(SetupOptions opt, PlatformInterface platformInterface) throws Exception {
        NativeBridge.setup(opt, platformInterface);
    }

    public static void start(String configPath, String configContent) throws Exception {
        NativeBridge.start(configPath, configContent);
    }

    public static void stop() throws Exception {
        NativeBridge.stop();
    }

    public static void cancelStart() {
        NativeBridge.cancelStart();
    }

    public static void close(long mode) {
        NativeBridge.close(mode);
    }

    public static void pause() {
        NativeBridge.pause();
    }

    public static void wake() {
        NativeBridge.wake();
    }

    public static byte[] getServerPublicKey() {
        return NativeBridge.getServerPublicKey();
    }

    public static void addGrpcClientPublicKey(byte[] clientPublicKey) throws Exception {
        NativeBridge.addGrpcClientPublicKey(clientPublicKey);
    }

    public static void setCoreStoppedListener(CoreStoppedListener listener) {
        NativeBridge.setCoreStoppedListener(listener);
    }

    public static String test() {
        return "Hello from pure-Rust mobile";
    }
}
