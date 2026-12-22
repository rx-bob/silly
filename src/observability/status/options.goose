namespace silly;

const STATUS_MAIN = 1;
const STATUS_REQUESTS = 2;
const STATUS_EVENTS = 4;
const STATUS_DURATIONS = 8;
const STATUS_MEMORY = 16;
const STATUS_SSL = 32;
const STATUS_ALL = 63;

struct StatusOptions {
    modules: i64 = STATUS_ALL,
    duration_stats: bool = false,
}

enum StatusView {
    None,
    Dashboard,
    Json,
    Prometheus,
}
