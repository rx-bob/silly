namespace silly;

let WORK_BYTES_MAX = 256;

struct WorkMessage {
    key: TransferKey,
    operation: i32,
    bytes: u8[..WORK_BYTES_MAX] = [],
}

struct WorkCompletion<Owner> {
    key: TransferKey,
    code: i32 = 0,
    bytes: u8[..WORK_BYTES_MAX] = [],
}

enum PublishResult {
    Queued,
    Full,
    WrongOwner,
    QueuedNeedsWake,
    QueuedOwnerGone,
}
