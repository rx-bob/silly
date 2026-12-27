namespace silly;

import std;

import .context;
import .endpoint;
import src.observability.access_log.telemetry;
import src.observability.access_log.types;

fn audit_sink<A, S>(ctx: Context<A, S> & ) -> CompletionData& {
    let sink = ctx.audit;
    guard sink else {
        fail_response(ctx.response, ResponseError.InvalidState);
        reject(ctx);
    }
    return sink;
}

fn audit_request_id<A, S>(ctx: Context<A, S> & , value: u8[:]) {
    let sink .= audit_sink(ctx);
    if value.len > sink.audit.request_id.cap {
        fail_response(ctx.response, ResponseError.OutputLimit);
        reject(ctx);
    }
    sink.audit.request_id.clear();
    sink.audit.request_id.append(value);
}

fn audit_data<A, S>(ctx: Context<A, S> & , value: u8[:]) {
    let sink .= audit_sink(ctx);
    if value.len > sink.audit.data.cap {
        fail_response(ctx.response, ResponseError.OutputLimit);
        reject(ctx);
    }
    sink.audit.data.clear();
    sink.audit.data.append(value);
}

fn audit_request_payload<A, S>(ctx: Context<A, S> & , cap: i64) {
    let sink .= audit_sink(ctx);
    if cap < 0 || cap > sink.audit.request_payload.cap {
        fail_response(ctx.response, ResponseError.InvalidLimits);
        reject(ctx);
    }
    match body_view(ctx.request) {
        Available value => {
            sink.audit.request_payload.clear();
            sink.audit.request_payload.append(value.bytes[..min(cap, value.bytes.len)]);
            sink.audit.request_truncated = value.bytes.len > cap;
        },
        _ => {
            fail_response(ctx.response, ResponseError.InvalidState);
            reject(ctx);
        },
    }
}

fn audit_response_payload<A, S>(ctx: Context<A, S> & , cap: i64) {
    let sink .= audit_sink(ctx);
    if cap < 0 || cap > sink.audit.response_payload.cap {
        fail_response(ctx.response, ResponseError.InvalidLimits);
        reject(ctx);
    }
    let bytes = ctx.response.output;
    sink.audit.response_payload.clear();
    sink.audit.response_payload.append(bytes[..min(cap, bytes.len)]);
    sink.audit.response_truncated = bytes.len > cap;
}

fn set_log_env<A, S>(ctx: Context<A, S> & , name: u8[:], value: u8[:]) {
    if (ctx.response.access_telemetry_mask & ACCESS_CAP_ENV_VARS) == 0 {
        return;
    }
    let offer = ctx.informational_output;
    guard offer else {
        return;
    }
    let env = offer.access_env;
    guard env else {
        return;
    }
    if name.len == 0 || env.count >= ACCESS_ENV_CAP
        || env.used_bytes + name.len + value.len > ACCESS_ENV_STORAGE_CAP {
            return;
    }
    let name_start = env.used_bytes;
    for i in name.len {
        env.storage[name_start + i] = name[i];
    }
    let val_start = name_start + name.len;
    for i in value.len {
        env.storage[val_start + i] = value[i];
    }
    env.entries[env.count] = AccessEnvEntry {
        name_start: name_start,
        name_bytes: name.len,
        val_start: val_start,
        val_bytes: value.len,
    };
    env.count += 1;
    env.used_bytes = val_start + value.len;
}

fn unset_log_env<A, S>(ctx: Context<A, S> & , name: u8[:]) {
    if (ctx.response.access_telemetry_mask & ACCESS_CAP_ENV_VARS) == 0 {
        return;
    }
    let offer = ctx.informational_output;
    guard offer else {
        return;
    }
    let env = offer.access_env;
    guard env else {
        return;
    }
    if name.len == 0 || env.count >= ACCESS_ENV_CAP
        || env.used_bytes + name.len > ACCESS_ENV_STORAGE_CAP {
            return;
    }
    let name_start = env.used_bytes;
    for i in name.len {
        env.storage[name_start + i] = name[i];
    }
    env.entries[env.count] = AccessEnvEntry {
        name_start: name_start,
        name_bytes: name.len,
        val_start: name_start + name.len,
        val_bytes: -1,
    };
    env.count += 1;
    env.used_bytes = name_start + name.len;
}
