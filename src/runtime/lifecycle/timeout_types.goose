namespace silly;

enum TimeoutKind {
    None,
    Head,
    Body,
    Idle,
    Write,
    Execution,
    Handshake,
    Drain,
}
