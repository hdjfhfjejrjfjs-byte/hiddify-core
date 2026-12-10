package com.hiddify.core.libbox;

public final class ExchangeContext {
    private volatile Func cancelCallback;
    private volatile String textResult;
    private volatile byte[] rawResult;
    private volatile int rcode;
    private volatile int errno;

    public void onCancel(Func callback) { this.cancelCallback = callback; }
    public void cancel() {
        Func cb = this.cancelCallback;
        if (cb != null) cb.invoke();
    }
    public void success(String result) { this.textResult = result; }
    public void rawSuccess(byte[] result) { this.rawResult = result; }
    public void errorCode(int code) { this.rcode = code; }
    public void errnoCode(int code) { this.errno = code; }

    public String getTextResult() { return textResult; }
    public byte[] getRawResult() { return rawResult; }
    public int getRcode() { return rcode; }
    public int getErrno() { return errno; }
}
