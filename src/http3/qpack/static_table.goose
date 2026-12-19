namespace http3_qpack;

struct QpackStaticEntry {
    name: const u8[:],
    value: const u8[:],
}

const QPACK_STATIC_TABLE: QpackStaticEntry[99] = [
    QpackStaticEntry {
        ":authority",
        ""
    },
    QpackStaticEntry {
        ":path",
        "/"
    },
    QpackStaticEntry {
        "age",
        "0"
    },
    QpackStaticEntry {
        "content-disposition",
        ""
    },
    QpackStaticEntry {
        "content-length",
        "0"
    },
    QpackStaticEntry {
        "cookie",
        ""
    },
    QpackStaticEntry {
        "date",
        ""
    },
    QpackStaticEntry {
        "etag",
        ""
    },
    QpackStaticEntry {
        "if-modified-since",
        ""
    },
    QpackStaticEntry {
        "if-none-match",
        ""
    },
    QpackStaticEntry {
        "last-modified",
        ""
    },
    QpackStaticEntry {
        "link",
        ""
    },
    QpackStaticEntry {
        "location",
        ""
    },
    QpackStaticEntry {
        "referer",
        ""
    },
    QpackStaticEntry {
        "set-cookie",
        ""
    },
    QpackStaticEntry {
        ":method",
        "CONNECT"
    },
    QpackStaticEntry {
        ":method",
        "DELETE"
    },
    QpackStaticEntry {
        ":method",
        "GET"
    },
    QpackStaticEntry {
        ":method",
        "HEAD"
    },
    QpackStaticEntry {
        ":method",
        "OPTIONS"
    },
    QpackStaticEntry {
        ":method",
        "POST"
    },
    QpackStaticEntry {
        ":method",
        "PUT"
    },
    QpackStaticEntry {
        ":scheme",
        "http"
    },
    QpackStaticEntry {
        ":scheme",
        "https"
    },
    QpackStaticEntry {
        ":status",
        "103"
    },
    QpackStaticEntry {
        ":status",
        "200"
    },
    QpackStaticEntry {
        ":status",
        "304"
    },
    QpackStaticEntry {
        ":status",
        "404"
    },
    QpackStaticEntry {
        ":status",
        "503"
    },
    QpackStaticEntry {
        "accept",
        "*/*"
    },
    QpackStaticEntry {
        "accept",
        "application/dns-message"
    },
    QpackStaticEntry {
        "accept-encoding",
        "gzip, deflate, br"
    },
    QpackStaticEntry {
        "accept-ranges",
        "bytes"
    },
    QpackStaticEntry {
        "access-control-allow-headers",
        "cache-control"
    },
    QpackStaticEntry {
        "access-control-allow-headers",
        "content-type"
    },
    QpackStaticEntry {
        "access-control-allow-origin",
        "*"
    },
    QpackStaticEntry {
        "cache-control",
        "max-age=0"
    },
    QpackStaticEntry {
        "cache-control",
        "max-age=2592000"
    },
    QpackStaticEntry {
        "cache-control",
        "max-age=604800"
    },
    QpackStaticEntry {
        "cache-control",
        "no-cache"
    },
    QpackStaticEntry {
        "cache-control",
        "no-store"
    },
    QpackStaticEntry {
        "cache-control",
        "public, max-age=31536000"
    },
    QpackStaticEntry {
        "content-encoding",
        "br"
    },
    QpackStaticEntry {
        "content-encoding",
        "gzip"
    },
    QpackStaticEntry {
        "content-type",
        "application/dns-message"
    },
    QpackStaticEntry {
        "content-type",
        "application/javascript"
    },
    QpackStaticEntry {
        "content-type",
        "application/json"
    },
    QpackStaticEntry {
        "content-type",
        "application/x-www-form-urlencoded"
    },
    QpackStaticEntry {
        "content-type",
        "image/gif"
    },
    QpackStaticEntry {
        "content-type",
        "image/jpeg"
    },
    QpackStaticEntry {
        "content-type",
        "image/png"
    },
    QpackStaticEntry {
        "content-type",
        "text/css"
    },
    QpackStaticEntry {
        "content-type",
        "text/html; charset=utf-8"
    },
    QpackStaticEntry {
        "content-type",
        "text/plain"
    },
    QpackStaticEntry {
        "content-type",
        "text/plain;charset=utf-8"
    },
    QpackStaticEntry {
        "range",
        "bytes=0-"
    },
    QpackStaticEntry {
        "strict-transport-security",
        "max-age=31536000"
    },
    QpackStaticEntry {
        "strict-transport-security",
        "max-age=31536000; includesubdomains"
    },
    QpackStaticEntry {
        "strict-transport-security",
        "max-age=31536000; includesubdomains; preload"
    },
    QpackStaticEntry {
        "vary",
        "accept-encoding"
    },
    QpackStaticEntry {
        "vary",
        "origin"
    },
    QpackStaticEntry {
        "x-content-type-options",
        "nosniff"
    },
    QpackStaticEntry {
        "x-xss-protection",
        "1; mode=block"
    },
    QpackStaticEntry {
        ":status",
        "100"
    },
    QpackStaticEntry {
        ":status",
        "204"
    },
    QpackStaticEntry {
        ":status",
        "206"
    },
    QpackStaticEntry {
        ":status",
        "302"
    },
    QpackStaticEntry {
        ":status",
        "400"
    },
    QpackStaticEntry {
        ":status",
        "403"
    },
    QpackStaticEntry {
        ":status",
        "421"
    },
    QpackStaticEntry {
        ":status",
        "425"
    },
    QpackStaticEntry {
        ":status",
        "500"
    },
    QpackStaticEntry {
        "accept-language",
        ""
    },
    QpackStaticEntry {
        "access-control-allow-credentials",
        "FALSE"
    },
    QpackStaticEntry {
        "access-control-allow-credentials",
        "TRUE"
    },
    QpackStaticEntry {
        "access-control-allow-headers",
        "*"
    },
    QpackStaticEntry {
        "access-control-allow-methods",
        "get"
    },
    QpackStaticEntry {
        "access-control-allow-methods",
        "get, post, options"
    },
    QpackStaticEntry {
        "access-control-allow-methods",
        "options"
    },
    QpackStaticEntry {
        "access-control-expose-headers",
        "content-length"
    },
    QpackStaticEntry {
        "access-control-request-headers",
        "content-type"
    },
    QpackStaticEntry {
        "access-control-request-method",
        "get"
    },
    QpackStaticEntry {
        "access-control-request-method",
        "post"
    },
    QpackStaticEntry {
        "alt-svc",
        "clear"
    },
    QpackStaticEntry {
        "authorization",
        ""
    },
    QpackStaticEntry {
        "content-security-policy",
        "script-src 'none'; object-src 'none'; base-uri 'none'"
    },
    QpackStaticEntry {
        "early-data",
        "1"
    },
    QpackStaticEntry {
        "expect-ct",
        ""
    },
    QpackStaticEntry {
        "forwarded",
        ""
    },
    QpackStaticEntry {
        "if-range",
        ""
    },
    QpackStaticEntry {
        "origin",
        ""
    },
    QpackStaticEntry {
        "purpose",
        "prefetch"
    },
    QpackStaticEntry {
        "server",
        ""
    },
    QpackStaticEntry {
        "timing-allow-origin",
        "*"
    },
    QpackStaticEntry {
        "upgrade-insecure-requests",
        "1"
    },
    QpackStaticEntry {
        "user-agent",
        ""
    },
    QpackStaticEntry {
        "x-forwarded-for",
        ""
    },
    QpackStaticEntry {
        "x-frame-options",
        "deny"
    },
    QpackStaticEntry {
        "x-frame-options",
        "sameorigin"
    },
];

fn static_table_len() -> i64 {
    return 99;
}

fn static_table_get(index: i64, out: QpackStaticEntry&) -> bool {
    if index < 0 || index >= 99 {
        return false;
    }
    out = QPACK_STATIC_TABLE[index];
    return true;
}
