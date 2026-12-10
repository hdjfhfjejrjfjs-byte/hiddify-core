package com.hiddify.core.libbox;

public final class Notification {
    private String identifier = "";
    private String typeName = "";
    private int typeID;
    private String title = "";
    private String subtitle = "";
    private String body = "";
    private String openURL = "";
    private boolean sound;

    public Notification() {}

    public Notification(
        String identifier,
        String typeName,
        int typeID,
        String title,
        String subtitle,
        String body,
        String openURL,
        boolean sound
    ) {
        this.identifier = identifier != null ? identifier : "";
        this.typeName = typeName != null ? typeName : "";
        this.typeID = typeID;
        this.title = title != null ? title : "";
        this.subtitle = subtitle != null ? subtitle : "";
        this.body = body != null ? body : "";
        this.openURL = openURL != null ? openURL : "";
        this.sound = sound;
    }

    public String getIdentifier() { return identifier; }
    public String getTypeName() { return typeName; }
    public int getTypeID() { return typeID; }
    public String getTitle() { return title; }
    public String getSubtitle() { return subtitle; }
    public String getBody() { return body; }
    public String getOpenURL() { return openURL; }
    public boolean getSound() { return sound; }
}
