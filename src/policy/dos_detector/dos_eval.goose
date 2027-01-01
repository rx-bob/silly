namespace silly;

import .dos_key;
import .dos_table;
import .dos_types;

fn dos_has_ctl_or_nul(bytes: const u8[:]) -> bool {
    var i: i64 = 0;
    while i < bytes.len {
        let b = bytes[i];
        if b == 0 || b == 10 || b == 13 {
            return true;
        }
        i += 1;
    }
    return false;
}

fn dos_is_framing_header(name: const u8[:]) -> bool {
    return header_name_equal(name, "Content-Length") || header_name_equal(name, "Transfer-Encoding");
}

fn dos_config_validate(cfg: DosDetectorConfig) -> DosError {
    if cfg.period_ms < 1 || cfg.period_ms > DOS_PERIOD_MS_MAX {
        return DosError.InvalidConfig;
    }
    if cfg.threshold < 1 || cfg.threshold > DOS_THRESHOLD_MAX {
        return DosError.InvalidConfig;
    }
    if cfg.ban_period_ms < 0 || cfg.ban_period_ms > DOS_BAN_PERIOD_MS_MAX {
        return DosError.InvalidConfig;
    }
    if cfg.cache_size < 1 || cfg.cache_size > DOS_CACHE_SIZE_MAX {
        return DosError.InvalidConfig;
    }
    if cfg.status_code < 400 || cfg.status_code > 599 {
        return DosError.InvalidConfig;
    }
    if cfg.headers.len > DOS_HEADERS_MAX || cfg.body.len > DOS_BODY_BYTES_MAX {
        return DosError.LimitExceeded;
    }
    var i: i64 = 0;
    while i < cfg.headers.len {
        let spec = cfg.headers[i];
        if !valid_header_name(spec.name) || !valid_header_value(spec.value) {
            return DosError.InvalidConfig;
        }
        if dos_has_ctl_or_nul(spec.name) || dos_has_ctl_or_nul(spec.value) {
            return DosError.InvalidConfig;
        }
        if dos_is_framing_header(spec.name) {
            return DosError.InvalidConfig;
        }
        i += 1;
    }
    return DosError.None;
}

fn dos_format_retry_after_seconds(retry_after_ms: i64, out: u8[..24]&) {
    out.clear();
    if retry_after_ms <= 0 {
        out.push('0');
        return;
    }
    var secs = (retry_after_ms - 1) / 1000 + 1;
    if secs < 1 {
        secs = 1;
    }
    var rev: u8[..24] = [];
    while secs > 0 {
        let digit = (secs % 10) as u8;
        rev.push('0' + digit);
        secs /= 10;
    }
    var i = rev.len;
    while i > 0 {
        i -= 1;
        out.push(rev[i]);
    }
}

fn dos_effective_status(cfg: DosDetectorConfig, decision: DosDecision) -> u16 {
    if cfg.status_code >= 400 && cfg.status_code <= 599 {
        return cfg.status_code;
    }
    if decision.status_code >= 400 && decision.status_code <= 599 {
        return decision.status_code;
    }
    return 403;
}

fn write_dos_response<A, S>(ctx: Context<A, S> & , cfg: DosDetectorConfig, decision: DosDecision) -> bool {
    let status = dos_effective_status(cfg, decision);
    if begin_response(ctx.response, status) != ResponseError.None {
        return false;
    }
    if cfg.retry_after && decision.retry_after_ms > 0 {
        var retry_buf: u8[..24] = [];
        dos_format_retry_after_seconds(decision.retry_after_ms, retry_buf);
        if add_header(ctx.response, "Retry-After", retry_buf) != ResponseError.None {
            return false;
        }
    }
    var has_content_type = false;
    var i: i64 = 0;
    while i < cfg.headers.len {
        let spec = cfg.headers[i];
        if header_name_equal(spec.name, "Content-Type") {
            has_content_type = true;
        }
        if add_header(ctx.response, spec.name, spec.value) != ResponseError.None {
            return false;
        }
        i += 1;
    }
    if cfg.body.len > 0 && !has_content_type {
        if add_header(ctx.response, "Content-Type", "text/plain; charset=utf-8") != ResponseError.None {
            return false;
        }
    }
    if cfg.body.len > 0 {
        if append_body(ctx.response, cfg.body) != ResponseError.None {
            return false;
        }
    }
    return prepare_response(ctx.response) == ResponseError.None;
}

fn dos_resolve_now_ms<A, S>(ctx: Context<A, S> & ) -> i64 {
    let offer .= ctx.informational_output;
    if offer != null && offer.dos_now_ms >= 0 {
        return offer.dos_now_ms;
    }
    return silly_transport::monotonic_ms().count;
}

fn dos_should_skip<A, S>(ctx: Context<A, S> & ) -> bool {
    let offer .= ctx.informational_output;
    return offer != null && offer.skip_dos;
}

fn apply_dos_detector<A, S>(
    ctx: Context<A, S> & ,
    cfg: DosDetectorConfig,
    table: DosCounterTable&,
    trusted: CompiledTrieAddr,
) -> DosResult {
    if dos_should_skip(ctx) {
        return DosResult.Continue;
    }
    let key = dos_resolve_client_key(ctx.request, client_addr(ctx), cfg.forwarded, trusted);
    let now_ms = dos_resolve_now_ms(ctx);
    let decision = dos_counting_evaluate(table, key, now_ms, cfg);
    if decision.outcome == DosOutcome.Allow {
        return DosResult.Continue;
    }
    write_dos_response(ctx, cfg, decision);
    return DosResult.Handled;
}

fn apply_dos_detector_with<A, S, Strategy, Callback>(
    ctx: Context<A, S> & ,
    cfg: DosDetectorConfig,
    table: DosCounterTable&,
    trusted: CompiledTrieAddr,
    strategy: Strategy,
    callback: Callback,
) -> DosResult {
    if dos_should_skip(ctx) {
        return DosResult.Continue;
    }
    let key = dos_resolve_client_key(ctx.request, client_addr(ctx), cfg.forwarded, trusted);
    let now_ms = dos_resolve_now_ms(ctx);
    let decision = strategy.dos_strategy_eval(ctx.request, key, now_ms, table);
    if decision.outcome == DosOutcome.Allow {
        return DosResult.Continue;
    }
    let handled = callback.handle(ctx, decision, key);
    if handled {
        return DosResult.Handled;
    }
    return DosResult.Continue;
}
