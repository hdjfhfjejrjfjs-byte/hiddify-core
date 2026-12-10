package com.hiddify.core.libbox;

public final class StringBox {
    private String value = "";

    public StringBox() {}

    public StringBox(String value) {
        this.value = value != null ? value : "";
    }

    public String getValue() {
        return value;
    }

    public void setValue(String value) {
        this.value = value != null ? value : "";
    }
}
