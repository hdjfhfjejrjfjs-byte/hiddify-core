package com.hiddify.core.libbox;

public final class Int32Box {
    private int value;

    public Int32Box() {}

    public Int32Box(int value) {
        this.value = value;
    }

    public int getValue() {
        return value;
    }

    public void setValue(int value) {
        this.value = value;
    }
}
