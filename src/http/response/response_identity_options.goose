namespace silly;

enum ServerNameMode {
    On,
    Off,
    Preserve,
}

struct ResponseIdentityOptions {
    name: u8[..255] = "silly/source",
    mode: ServerNameMode = ServerNameMode.On,
    emit_missing_proxy_date: bool = true,
}
