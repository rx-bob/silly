namespace http3_qpack;

struct QpackStaticEntry {
    name: const u8[:],
    value: const u8[:],
}

fn static_table_len() -> i64 {
    return 99;
}

fn static_table_get(index: i64, out: QpackStaticEntry&) -> bool {
    if index < 0 || index >= 99 {
        return false;
    }
    if index < 33 {
        return static_table_get_0_32(index, out);
    }
    if index < 66 {
        return static_table_get_33_65(index, out);
    }
    return static_table_get_66_98(index, out);
}

fn static_table_get_0_32(index: i64, out: QpackStaticEntry&) -> bool {
    if index == 0 { out.name = ":authority"; out.value = ""; return true; }
    if index == 1 { out.name = ":path"; out.value = "/"; return true; }
    if index == 2 { out.name = "age"; out.value = "0"; return true; }
    if index == 3 { out.name = "content-disposition"; out.value = ""; return true; }
    if index == 4 { out.name = "content-length"; out.value = "0"; return true; }
    if index == 5 { out.name = "cookie"; out.value = ""; return true; }
    if index == 6 { out.name = "date"; out.value = ""; return true; }
    if index == 7 { out.name = "etag"; out.value = ""; return true; }
    if index == 8 { out.name = "if-modified-since"; out.value = ""; return true; }
    if index == 9 { out.name = "if-none-match"; out.value = ""; return true; }
    if index == 10 { out.name = "last-modified"; out.value = ""; return true; }
    if index == 11 { out.name = "link"; out.value = ""; return true; }
    if index == 12 { out.name = "location"; out.value = ""; return true; }
    if index == 13 { out.name = "referer"; out.value = ""; return true; }
    if index == 14 { out.name = "set-cookie"; out.value = ""; return true; }
    if index == 15 { out.name = ":method"; out.value = "CONNECT"; return true; }
    if index == 16 { out.name = ":method"; out.value = "DELETE"; return true; }
    if index == 17 { out.name = ":method"; out.value = "GET"; return true; }
    if index == 18 { out.name = ":method"; out.value = "HEAD"; return true; }
    if index == 19 { out.name = ":method"; out.value = "OPTIONS"; return true; }
    if index == 20 { out.name = ":method"; out.value = "POST"; return true; }
    if index == 21 { out.name = ":method"; out.value = "PUT"; return true; }
    if index == 22 { out.name = ":scheme"; out.value = "http"; return true; }
    if index == 23 { out.name = ":scheme"; out.value = "https"; return true; }
    if index == 24 { out.name = ":status"; out.value = "103"; return true; }
    if index == 25 { out.name = ":status"; out.value = "200"; return true; }
    if index == 26 { out.name = ":status"; out.value = "304"; return true; }
    if index == 27 { out.name = ":status"; out.value = "404"; return true; }
    if index == 28 { out.name = ":status"; out.value = "503"; return true; }
    if index == 29 { out.name = "accept"; out.value = "*/*"; return true; }
    if index == 30 { out.name = "accept"; out.value = "application/dns-message"; return true; }
    if index == 31 { out.name = "accept-encoding"; out.value = "gzip, deflate, br"; return true; }
    if index == 32 { out.name = "accept-ranges"; out.value = "bytes"; return true; }
    return false;
}

fn static_table_get_33_65(index: i64, out: QpackStaticEntry&) -> bool {
    if index == 33 { out.name = "access-control-allow-headers"; out.value = "cache-control"; return true; }
    if index == 34 { out.name = "access-control-allow-headers"; out.value = "content-type"; return true; }
    if index == 35 { out.name = "access-control-allow-origin"; out.value = "*"; return true; }
    if index == 36 { out.name = "cache-control"; out.value = "max-age=0"; return true; }
    if index == 37 { out.name = "cache-control"; out.value = "max-age=2592000"; return true; }
    if index == 38 { out.name = "cache-control"; out.value = "max-age=604800"; return true; }
    if index == 39 { out.name = "cache-control"; out.value = "no-cache"; return true; }
    if index == 40 { out.name = "cache-control"; out.value = "no-store"; return true; }
    if index == 41 { out.name = "cache-control"; out.value = "public, max-age=31536000"; return true; }
    if index == 42 { out.name = "content-encoding"; out.value = "br"; return true; }
    if index == 43 { out.name = "content-encoding"; out.value = "gzip"; return true; }
    if index == 44 { out.name = "content-type"; out.value = "application/dns-message"; return true; }
    if index == 45 { out.name = "content-type"; out.value = "application/javascript"; return true; }
    if index == 46 { out.name = "content-type"; out.value = "application/json"; return true; }
    if index == 47 { out.name = "content-type"; out.value = "application/x-www-form-urlencoded"; return true; }
    if index == 48 { out.name = "content-type"; out.value = "image/gif"; return true; }
    if index == 49 { out.name = "content-type"; out.value = "image/jpeg"; return true; }
    if index == 50 { out.name = "content-type"; out.value = "image/png"; return true; }
    if index == 51 { out.name = "content-type"; out.value = "text/css"; return true; }
    if index == 52 { out.name = "content-type"; out.value = "text/html; charset=utf-8"; return true; }
    if index == 53 { out.name = "content-type"; out.value = "text/plain"; return true; }
    if index == 54 { out.name = "content-type"; out.value = "text/plain;charset=utf-8"; return true; }
    if index == 55 { out.name = "range"; out.value = "bytes=0-"; return true; }
    if index == 56 { out.name = "strict-transport-security"; out.value = "max-age=31536000"; return true; }
    if index == 57 { out.name = "strict-transport-security"; out.value = "max-age=31536000; includesubdomains"; return true; }
    if index == 58 { out.name = "strict-transport-security"; out.value = "max-age=31536000; includesubdomains; preload"; return true; }
    if index == 59 { out.name = "vary"; out.value = "accept-encoding"; return true; }
    if index == 60 { out.name = "vary"; out.value = "origin"; return true; }
    if index == 61 { out.name = "x-content-type-options"; out.value = "nosniff"; return true; }
    if index == 62 { out.name = "x-xss-protection"; out.value = "1; mode=block"; return true; }
    if index == 63 { out.name = ":status"; out.value = "100"; return true; }
    if index == 64 { out.name = ":status"; out.value = "204"; return true; }
    if index == 65 { out.name = ":status"; out.value = "206"; return true; }
    return false;
}

fn static_table_get_66_98(index: i64, out: QpackStaticEntry&) -> bool {
    if index == 66 { out.name = ":status"; out.value = "302"; return true; }
    if index == 67 { out.name = ":status"; out.value = "400"; return true; }
    if index == 68 { out.name = ":status"; out.value = "403"; return true; }
    if index == 69 { out.name = ":status"; out.value = "421"; return true; }
    if index == 70 { out.name = ":status"; out.value = "425"; return true; }
    if index == 71 { out.name = ":status"; out.value = "500"; return true; }
    if index == 72 { out.name = "accept-language"; out.value = ""; return true; }
    if index == 73 { out.name = "access-control-allow-credentials"; out.value = "FALSE"; return true; }
    if index == 74 { out.name = "access-control-allow-credentials"; out.value = "TRUE"; return true; }
    if index == 75 { out.name = "access-control-allow-headers"; out.value = "*"; return true; }
    if index == 76 { out.name = "access-control-allow-methods"; out.value = "get"; return true; }
    if index == 77 { out.name = "access-control-allow-methods"; out.value = "get, post, options"; return true; }
    if index == 78 { out.name = "access-control-allow-methods"; out.value = "options"; return true; }
    if index == 79 { out.name = "access-control-expose-headers"; out.value = "content-length"; return true; }
    if index == 80 { out.name = "access-control-request-headers"; out.value = "content-type"; return true; }
    if index == 81 { out.name = "access-control-request-method"; out.value = "get"; return true; }
    if index == 82 { out.name = "access-control-request-method"; out.value = "post"; return true; }
    if index == 83 { out.name = "alt-svc"; out.value = "clear"; return true; }
    if index == 84 { out.name = "authorization"; out.value = ""; return true; }
    if index == 85 { out.name = "content-security-policy"; out.value = "script-src 'none'; object-src 'none'; base-uri 'none'"; return true; }
    if index == 86 { out.name = "early-data"; out.value = "1"; return true; }
    if index == 87 { out.name = "expect-ct"; out.value = ""; return true; }
    if index == 88 { out.name = "forwarded"; out.value = ""; return true; }
    if index == 89 { out.name = "if-range"; out.value = ""; return true; }
    if index == 90 { out.name = "origin"; out.value = ""; return true; }
    if index == 91 { out.name = "purpose"; out.value = "prefetch"; return true; }
    if index == 92 { out.name = "server"; out.value = ""; return true; }
    if index == 93 { out.name = "timing-allow-origin"; out.value = "*"; return true; }
    if index == 94 { out.name = "upgrade-insecure-requests"; out.value = "1"; return true; }
    if index == 95 { out.name = "user-agent"; out.value = ""; return true; }
    if index == 96 { out.name = "x-forwarded-for"; out.value = ""; return true; }
    if index == 97 { out.name = "x-frame-options"; out.value = "deny"; return true; }
    if index == 98 { out.name = "x-frame-options"; out.value = "sameorigin"; return true; }
    return false;
}
