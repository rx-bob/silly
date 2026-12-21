namespace silly_client;

import .errors;

const DEFAULT_UPSTREAM_HTTP2_RATIO: i64 = 0;
const DEFAULT_UPSTREAM_HTTP2_MAX_CONCURRENT_STREAMS: i64 = 100;
const MAX_UPSTREAM_HTTP2_CONCURRENT_STREAMS: i64 = 2147483647;

enum UpstreamHttp2Cleartext {
    Inherit,
    Off,
    Force,
}

struct UpstreamHttp2Options {
    ratio: i64 = -1,
    force_cleartext: UpstreamHttp2Cleartext = UpstreamHttp2Cleartext.Inherit,
    max_concurrent_streams: i64 = 0,
}

struct ResolvedUpstreamHttp2 {
    ratio: i64 = DEFAULT_UPSTREAM_HTTP2_RATIO,
    force_cleartext: bool = false,
    max_concurrent_streams: i64 = DEFAULT_UPSTREAM_HTTP2_MAX_CONCURRENT_STREAMS,
}

struct UpstreamHttp2ResolveResult {
    ok: bool,
    policy: ResolvedUpstreamHttp2 = ResolvedUpstreamHttp2 {
    },
    error: ClientError = ClientError.None,
}

struct UpstreamHttp2OverrideResult {
    ok: bool,
    policy: UpstreamHttp2Options = UpstreamHttp2Options {
    },
    error: ClientError = ClientError.None,
}

enum UpstreamHttpVersionMode {
    Http11,
    Http2Tls,
    Http2PriorKnowledge,
}

enum ClientHttpVersion {
    Unknown,
    Http10,
    Http11,
    Http2,
    Http3,
}

struct UpstreamHttp2Stats {
    sessions_live: i64 = 0,
    sessions_created: i64 = 0,
    streams_multiplexed: i64 = 0,
    h2_requests: i64 = 0,
    h1_fallbacks: i64 = 0,
    session_overflows: i64 = 0,
}

struct UpstreamHttp2StatsResult {
    ok: bool,
    stats: UpstreamHttp2Stats = UpstreamHttp2Stats {
    },
    error: ClientError = ClientError.None,
}

fn valid_http2_bounds(http2: UpstreamHttp2Options) -> bool {
    if http2.ratio < - 1 || http2.ratio > 100 {
        return false;
    }
    if http2.max_concurrent_streams < 0
        || http2.max_concurrent_streams > MAX_UPSTREAM_HTTP2_CONCURRENT_STREAMS {
            return false;
    }
    return true;
}

fn resolve_client_http2_options(http2: UpstreamHttp2Options) -> UpstreamHttp2ResolveResult {
    if !valid_http2_bounds(http2) {
        return UpstreamHttp2ResolveResult {
            ok: false,
            error: ClientError.Invalid,
            ..
        };
    }
    return UpstreamHttp2ResolveResult {
        ok: true,
        policy: ResolvedUpstreamHttp2 {
            ratio: if http2.ratio == -1 {
                DEFAULT_UPSTREAM_HTTP2_RATIO
            } else {
                http2.ratio
            },
            force_cleartext: http2.force_cleartext == UpstreamHttp2Cleartext.Force,
            max_concurrent_streams: if http2.max_concurrent_streams == 0 {
                DEFAULT_UPSTREAM_HTTP2_MAX_CONCURRENT_STREAMS
            } else {
                http2.max_concurrent_streams
            },
        },
        error: ClientError.None,
    };
}

fn resolve_override_http2_options(http2: UpstreamHttp2Options) -> UpstreamHttp2OverrideResult {
    if !valid_http2_bounds(http2) {
        return UpstreamHttp2OverrideResult {
            ok: false,
            error: ClientError.Invalid,
            ..
        };
    }
    return UpstreamHttp2OverrideResult {
        ok: true,
        policy: http2,
        error: ClientError.None,
    };
}

fn upstream_http2_cleartext_code(cleartext: UpstreamHttp2Cleartext) -> i64 {
    return match cleartext {
        Inherit => -1,
        Off => 0,
        Force => 1,
    };
}

fn pack_resolved_http2_fields(policy: ResolvedUpstreamHttp2) -> i64[3] {
    return [
        policy.ratio,
        if policy.force_cleartext {
            1
        } else {
            0
        },
        policy.max_concurrent_streams,
    ];
}

fn pack_override_http2_fields(http2: UpstreamHttp2Options) -> i64[3] {
    return [
        http2.ratio,
        upstream_http2_cleartext_code(http2.force_cleartext),
        http2.max_concurrent_streams,
    ];
}

fn has_http2_override(http2: UpstreamHttp2Options) -> bool {
    return http2.ratio != -1
        || http2.force_cleartext != UpstreamHttp2Cleartext.Inherit
        || http2.max_concurrent_streams != 0;
}

fn select_upstream_http2_mode(is_https: bool, ratio: i64, force_cleartext: bool,
    acc: i64&) -> UpstreamHttpVersionMode {
        if ratio <= 0 {
            return UpstreamHttpVersionMode.Http11;
        }
        if !is_https {
            if ratio == 100 && force_cleartext {
                return UpstreamHttpVersionMode.Http2PriorKnowledge;
            }
            return UpstreamHttpVersionMode.Http11;
        }
        if ratio >= 100 {
            return UpstreamHttpVersionMode.Http2Tls;
        }
        acc += ratio;
        if acc >= 100 {
            acc -= 100;
            return UpstreamHttpVersionMode.Http2Tls;
        }
        return UpstreamHttpVersionMode.Http11;
    }

fn client_http_version_from_code(code: i64) -> ClientHttpVersion {
    return match code {
        1 => ClientHttpVersion.Http10,
        2 => ClientHttpVersion.Http11,
        3 => ClientHttpVersion.Http2,
        4 => ClientHttpVersion.Http3,
        _ => ClientHttpVersion.Unknown,
    };
}

fn parse_status_digits(line: const u8[:], offset: i64) -> i32 {
    for index in 3 {
        let byte = line[offset + index];
        if byte < '0' || byte > '9' {
            return -1;
        }
    }
    let code = (line[offset] - '0') as i32 * 100
        + (line[offset + 1] - '0') as i32 * 10
        + (line[offset + 2] - '0');
    if code < 100 || code > 599 {
        return -1;
    }
    return code;
}

fn parse_status_line_code(line: const u8[:]) -> i32 {
    if line.len >= 12 && (line[..9] == "HTTP/1.0 " || line[..9] == "HTTP/1.1 ") {
        if line.len != 12 && line[12] != ' ' {
            return -1;
        }
        return parse_status_digits(line, 9);
    }
    if line.len >= 10 && (line[..7] == "HTTP/2 " || line[..7] == "HTTP/3 ") {
        if line.len != 10 && line[10] != ' ' {
            return -1;
        }
        return parse_status_digits(line, 7);
    }
    return -1;
}
