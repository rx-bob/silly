namespace silly_client;

import .errors;

const DEFAULT_UPSTREAM_HTTP3_RATIO: i64 = 0;
const DEFAULT_UPSTREAM_HTTP3_MAX_CONCURRENT_STREAMS: i64 = 100;
const MAX_UPSTREAM_HTTP3_CONCURRENT_STREAMS: i64 = 2147483647;

enum UpstreamHttp3Ecn {
    Inherit,
    Off,
    On,
}

struct UpstreamHttp3Options {
    ratio: i64 = -1,
    ecn: UpstreamHttp3Ecn = UpstreamHttp3Ecn.Inherit,
    max_concurrent_streams: i64 = 0,
}

struct ResolvedUpstreamHttp3 {
    ratio: i64 = DEFAULT_UPSTREAM_HTTP3_RATIO,
    ecn: bool = false,
    max_concurrent_streams: i64 = DEFAULT_UPSTREAM_HTTP3_MAX_CONCURRENT_STREAMS,
}

struct UpstreamHttp3ResolveResult {
    ok: bool,
    policy: ResolvedUpstreamHttp3 = ResolvedUpstreamHttp3 {
    },
    error: ClientError = ClientError.None,
}

struct UpstreamHttp3OverrideResult {
    ok: bool,
    policy: UpstreamHttp3Options = UpstreamHttp3Options {
    },
    error: ClientError = ClientError.None,
}

struct UpstreamHttp3Stats {
    sessions_live: i64 = 0,
    sessions_created: i64 = 0,
    streams_multiplexed: i64 = 0,
    h3_requests: i64 = 0,
    fallback_requests: i64 = 0,
    session_overflows: i64 = 0,
}

struct UpstreamHttp3StatsResult {
    ok: bool,
    stats: UpstreamHttp3Stats = UpstreamHttp3Stats {
    },
    error: ClientError = ClientError.None,
}

fn valid_http3_bounds(http3: UpstreamHttp3Options) -> bool {
    if http3.ratio < - 1 || http3.ratio > 100 {
        return false;
    }
    if http3.max_concurrent_streams < 0
        || http3.max_concurrent_streams > MAX_UPSTREAM_HTTP3_CONCURRENT_STREAMS {
            return false;
    }
    return true;
}

fn resolve_client_http3_options(http3: UpstreamHttp3Options) -> UpstreamHttp3ResolveResult {
    if !valid_http3_bounds(http3) {
        return UpstreamHttp3ResolveResult {
            ok: false,
            error: ClientError.Invalid,
            ..
        };
    }
    return UpstreamHttp3ResolveResult {
        ok: true,
        policy: ResolvedUpstreamHttp3 {
            ratio: if http3.ratio == -1 {
                DEFAULT_UPSTREAM_HTTP3_RATIO
            } else {
                http3.ratio
            },
            ecn: http3.ecn == UpstreamHttp3Ecn.On,
            max_concurrent_streams: if http3.max_concurrent_streams == 0 {
                DEFAULT_UPSTREAM_HTTP3_MAX_CONCURRENT_STREAMS
            } else {
                http3.max_concurrent_streams
            },
        },
        error: ClientError.None,
    };
}

fn resolve_override_http3_options(http3: UpstreamHttp3Options) -> UpstreamHttp3OverrideResult {
    if !valid_http3_bounds(http3) {
        return UpstreamHttp3OverrideResult {
            ok: false,
            error: ClientError.Invalid,
            ..
        };
    }
    return UpstreamHttp3OverrideResult {
        ok: true,
        policy: http3,
        error: ClientError.None,
    };
}

fn merge_http3_options(root: ResolvedUpstreamHttp3,
    override: UpstreamHttp3Options) -> ResolvedUpstreamHttp3 {
        return ResolvedUpstreamHttp3 {
            ratio: if override.ratio != -1 {
                override.ratio
            } else {
                root.ratio
            },
            ecn: match override.ecn {
                Inherit => root.ecn,
                Off => false,
                On => true,
            },
            max_concurrent_streams: if override.max_concurrent_streams != 0 {
                override.max_concurrent_streams
            } else {
                root.max_concurrent_streams
            },
        };
    }

fn has_http3_override(http3: UpstreamHttp3Options) -> bool {
    return http3.ratio != -1
        || http3.ecn != UpstreamHttp3Ecn.Inherit
        || http3.max_concurrent_streams != 0;
}

fn select_upstream_http3(is_https: bool, is_unix: bool, proxy_protocol: bool, ratio: i64,
    acc: i64&) -> bool {
        if ratio <= 0 || !is_https || is_unix || proxy_protocol {
            return false;
        }
        if ratio >= 100 {
            return true;
        }
        acc += ratio;
        if acc >= 100 {
            acc -= 100;
            return true;
        }
        return false;
    }
