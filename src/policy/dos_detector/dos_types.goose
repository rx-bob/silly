namespace silly;

const DOS_DEFAULT_PERIOD_MS: i64 = 10000;
const DOS_DEFAULT_THRESHOLD: i64 = 100;
const DOS_DEFAULT_BAN_PERIOD_MS: i64 = 300000;
const DOS_DEFAULT_CACHE_SIZE: i64 = 128;

const DOS_PERIOD_MS_MAX: i64 = 86400000;
const DOS_THRESHOLD_MAX: i64 = 1000000;
const DOS_BAN_PERIOD_MS_MAX: i64 = 604800000;
const DOS_CACHE_SIZE_MAX: i64 = 16384;

const DOS_SET_WAYS: i64 = 8;
const DOS_DECLS_MAX: i64 = 64;
const DOS_WORKER_SLOTS_MAX: i64 = 65536;
const DOS_HEADERS_MAX: i64 = 8;
const DOS_BODY_BYTES_MAX: i64 = 4096;
const ROUTE_DOS_DETECTOR_ENABLED_BIT: i64 = 1099511627776;

enum DosError {
    None,
    InvalidConfig,
    LimitExceeded,
    OutOfCapacity,
}

enum DosKeyKind {
    Empty,
    Ipv4,
    Ipv6,
    Unix,
}

enum DosOutcome {
    Allow,
    Deny,
    Ban,
}

enum DosResult {
    Continue,
    Handled,
}

struct DosClientKey {
    kind: DosKeyKind,
    bytes: u8[16],
}

struct DosHeaderSpec {
    name: u8[..64],
    value: u8[..256],
}

struct DosDetectorConfig {
    period_ms: i64,
    threshold: i64,
    ban_period_ms: i64,
    cache_size: i64,
    forwarded: bool,
    status_code: u16,
    retry_after: bool = false,
    headers: DosHeaderSpec[..8],
    body: u8[..4096],
}

struct DosSlot {
    key: DosClientKey,
    hash: u64,
    count: i64,
    window_start_ms: i64,
    ban_until_ms: i64,
    last_seen_ms: i64,
    occupied: bool,
}

struct DosTableMeta {
    num_sets: i64,
    ways: i64,
    total_slots: i64,
    seed: u64,
}

struct DosCounterTable {
    meta: DosTableMeta,
    slots: DosSlot[:],
}

let EMPTY_DOS_TABLES: DosTableMeta[0] = [];
let EMPTY_DOS_SLOTS: DosSlot[0] = [];

struct DosWorkerState {
    table: DosCounterTable,
    seed: u64,
    tables: DosTableMeta[:] = EMPTY_DOS_TABLES,
    slots: DosSlot[:] = EMPTY_DOS_SLOTS,
}

struct DosDecision {
    outcome: DosOutcome,
    status_code: u16,
    retry_after_ms: i64,
}

struct DosStorageDemand {
    slots: i64,
    bytes: i64,
}
