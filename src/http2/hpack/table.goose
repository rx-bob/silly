namespace hpack;

struct HpackStaticEntry {
    name: const u8[:],
    value: const u8[:],
}

struct HpackEntry {
    name_offset: i64 = 0,
    name_length: i64 = 0,
    value_offset: i64 = 0,
    value_length: i64 = 0,
    size: i64 = 0,
}

struct HpackDecoder {
    table_bytes: u8[..4096] = [],
    entries: HpackEntry[..128] = [],
    entry_count: i64 = 0,
    byte_count: i64 = 0,
    storage_bytes: i64 = 0,
    max_header_list_size: i64 = 16384,
    max_header_count: i64 = 128,
    table_limit: i64 = 4096,
    allowed_table_limit: i64 = 4096,
}

struct HpackField {
    name_offset: i64 = 0,
    name_length: i64 = 0,
    value_offset: i64 = 0,
    value_length: i64 = 0,
}

struct HpackFields {
    bytes: u8[..16384] = [],
    fields: HpackField[..128] = [],
}

enum HpackResult {
    Ok,
    Invalid,
    IntegerOverflow,
    HuffmanError,
    TableLimit,
    FieldLimit,
    BlockLimit,
    OutputLimit,
}

const STATIC_TABLE: HpackStaticEntry[61] = [
    HpackStaticEntry {
        name: ":authority",
        value: ""
    },
    HpackStaticEntry {
        name: ":method",
        value: "GET"
    },
    HpackStaticEntry {
        name: ":method",
        value: "POST"
    },
    HpackStaticEntry {
        name: ":path",
        value: "/"
    },
    HpackStaticEntry {
        name: ":path",
        value: "/index.html"
    },
    HpackStaticEntry {
        name: ":scheme",
        value: "http"
    },
    HpackStaticEntry {
        name: ":scheme",
        value: "https"
    },
    HpackStaticEntry {
        name: ":status",
        value: "200"
    },
    HpackStaticEntry {
        name: ":status",
        value: "204"
    },
    HpackStaticEntry {
        name: ":status",
        value: "206"
    },
    HpackStaticEntry {
        name: ":status",
        value: "304"
    },
    HpackStaticEntry {
        name: ":status",
        value: "400"
    },
    HpackStaticEntry {
        name: ":status",
        value: "404"
    },
    HpackStaticEntry {
        name: ":status",
        value: "500"
    },
    HpackStaticEntry {
        name: "accept-charset",
        value: ""
    },
    HpackStaticEntry {
        name: "accept-encoding",
        value: "gzip, deflate"
    },
    HpackStaticEntry {
        name: "accept-language",
        value: ""
    },
    HpackStaticEntry {
        name: "accept-ranges",
        value: ""
    },
    HpackStaticEntry {
        name: "accept",
        value: ""
    },
    HpackStaticEntry {
        name: "access-control-allow-origin",
        value: ""
    },
    HpackStaticEntry {
        name: "age",
        value: ""
    },
    HpackStaticEntry {
        name: "allow",
        value: ""
    },
    HpackStaticEntry {
        name: "authorization",
        value: ""
    },
    HpackStaticEntry {
        name: "cache-control",
        value: ""
    },
    HpackStaticEntry {
        name: "content-disposition",
        value: ""
    },
    HpackStaticEntry {
        name: "content-encoding",
        value: ""
    },
    HpackStaticEntry {
        name: "content-language",
        value: ""
    },
    HpackStaticEntry {
        name: "content-length",
        value: ""
    },
    HpackStaticEntry {
        name: "content-location",
        value: ""
    },
    HpackStaticEntry {
        name: "content-range",
        value: ""
    },
    HpackStaticEntry {
        name: "content-type",
        value: ""
    },
    HpackStaticEntry {
        name: "cookie",
        value: ""
    },
    HpackStaticEntry {
        name: "date",
        value: ""
    },
    HpackStaticEntry {
        name: "etag",
        value: ""
    },
    HpackStaticEntry {
        name: "expect",
        value: ""
    },
    HpackStaticEntry {
        name: "expires",
        value: ""
    },
    HpackStaticEntry {
        name: "from",
        value: ""
    },
    HpackStaticEntry {
        name: "host",
        value: ""
    },
    HpackStaticEntry {
        name: "if-match",
        value: ""
    },
    HpackStaticEntry {
        name: "if-modified-since",
        value: ""
    },
    HpackStaticEntry {
        name: "if-none-match",
        value: ""
    },
    HpackStaticEntry {
        name: "if-range",
        value: ""
    },
    HpackStaticEntry {
        name: "if-unmodified-since",
        value: ""
    },
    HpackStaticEntry {
        name: "last-modified",
        value: ""
    },
    HpackStaticEntry {
        name: "link",
        value: ""
    },
    HpackStaticEntry {
        name: "location",
        value: ""
    },
    HpackStaticEntry {
        name: "max-forwards",
        value: ""
    },
    HpackStaticEntry {
        name: "proxy-authenticate",
        value: ""
    },
    HpackStaticEntry {
        name: "proxy-authorization",
        value: ""
    },
    HpackStaticEntry {
        name: "range",
        value: ""
    },
    HpackStaticEntry {
        name: "referer",
        value: ""
    },
    HpackStaticEntry {
        name: "refresh",
        value: ""
    },
    HpackStaticEntry {
        name: "retry-after",
        value: ""
    },
    HpackStaticEntry {
        name: "server",
        value: ""
    },
    HpackStaticEntry {
        name: "set-cookie",
        value: ""
    },
    HpackStaticEntry {
        name: "strict-transport-security",
        value: ""
    },
    HpackStaticEntry {
        name: "transfer-encoding",
        value: ""
    },
    HpackStaticEntry {
        name: "user-agent",
        value: ""
    },
    HpackStaticEntry {
        name: "vary",
        value: ""
    },
    HpackStaticEntry {
        name: "via",
        value: ""
    },
    HpackStaticEntry {
        name: "www-authenticate",
        value: ""
    },
];

struct HpackDecodeState {
    list_bytes: i64 = 0,
    field_count: i64 = 0,
    rejected: bool = false,
    saw_field: bool = false,
}

struct HpackLiteralMode {
    prefix: i64,
    incremental: bool,
}
