namespace silly_client;

import silly from "../..";

import std;

import .expect_policy;
import .header_forwarding;
import .proxy_metadata;
import .proxy_types;
import .response;
import .transport;
import .types;
import silly;

fn proxy_step(state: ProxyTransfer&, event: silly::StreamEvent, out: silly::ChunkWriter&) -> silly::StreamStep {
    return proxy_step_with_policy(state, event, out, default_proxy_error, default_proxy_inspect);
}

fn proxy_expect_gate(state: ProxyTransfer&) -> bool {
    if !state.awaiting_continue && state.head_ready && (!state.expect_active || state.upload_finished) {
        return true;
    }
    let pre_status = snapshot(state.upstream, state.capture_timing);
    proxy_update_timing(state, pre_status);
    if !pre_status.ok || pre_status.status == ClientStatus.Failed {
        state.failure.error = pre_status.error;
        state.failure.phase = pre_status.phase;
        return false;
    }
    if state.expect_active {
        if pre_status.expect_state == ExpectUploadState.Continue
            || pre_status.expect_state == ExpectUploadState.TimedOut {
                state.awaiting_continue = false;
        } else if pre_status.expect_state == ExpectUploadState.Rejected
            || (pre_status.status_code >= 200 && state.awaiting_continue)
            || (pre_status.status_code >= 400 && !state.upload_finished) {
                state.awaiting_continue = false;
                state.upload_finished = true;
                state.input.clear();
                state.input_sent = 0;
        }
    }
    return true;
}

fn proxy_step_with_policy<F, I>(state: ProxyTransfer&, event: silly::StreamEvent,
    out: silly::ChunkWriter&) -> silly::StreamStep {
        if event == silly::StreamEvent.Cancelled {
            abandon(state.upstream);
            state.done = true;
            return silly::StreamStep.Done;
        }
        if !proxy_input(state, event) {
            abandon(state.upstream);
            return silly::StreamStep.Failed {
                reason: silly::StreamError.Input,
            };
        }
        if state.failed {
            return proxy_error_step(state, out);
        }
        if state.failure.error != ClientError.None {
            return proxy_failure(state, out, F);
        }
        if !proxy_expect_gate(state) {
            return proxy_failure(state, out, F);
        }
        if !state.awaiting_continue {
            let upload = proxy_upload(state);
            if upload != ClientError.None {
                state.failure.error = upload;
                return proxy_failure(state, out, F);
            }
        }
        if state.published && state.body_sent < state.body.len && out.bytes.len > 0 {
            return proxy_emit_owned(state, out);
        }
        let status = snapshot(state.upstream, state.capture_timing);
        proxy_update_timing(state, status);
        if status.ok && status.informational_pending > 0 {
            return proxy_forward_informational(state, out, F);
        }
        if !status.ok || status.status == ClientStatus.Failed {
            state.failure.error = status.error;
            state.failure.phase = status.phase;
            return proxy_failure(state, out, F);
        }
        if !state.head_ready {
            state.head = response(state.upstream);
            if state.head.informational_pending > 0 {
                return proxy_forward_informational(state, out, F);
            }
            if !state.head.ok {
                state.failure.error = state.head.error;
                return proxy_failure(state, out, F);
            }
            state.head_ready = state.head.ready;
        }
        if !state.head_ready || out.bytes.len == 0 {
            return proxy_wait(state);
        }
        if !state.published {
            return proxy_prepare(state, out, F, I);
        }
        return proxy_read_output(state, status, out, F);
    }

fn proxy_read_output<F>(state: ProxyTransfer&, status: ClientSnapshot, out: silly::ChunkWriter&) -> silly::StreamStep {
    let copied = read(state.upstream, out.bytes);
    if !copied.ok {
        state.failure.error = copied.error;
        return proxy_failure(state, out, F);
    }
    if copied.count > 0 {
        out.used = copied.count;
        return silly::StreamStep.Chunk {
            flush: false,
            next: proxy_wake(state),
        };
    }
    if status.status == ClientStatus.Complete {
        proxy_update_timing(state, status);
        let terminal = proxy_finish_trailers(state, out);
        if terminal != ClientError.None {
            state.failure.error = terminal;
            return proxy_failure(state, out, F);
        }
        abandon(state.upstream);
        state.done = true;
        return silly::StreamStep.Done;
    }
    return proxy_wait(state);
}

fn proxy_update_timing(state: ProxyTransfer&, status: ClientSnapshot) {
    if status.ok && status.http_version != ClientHttpVersion.Unknown {
        state.upstream_http_version = status.http_version;
    }
    if state.capture_timing && status.ok {
        state.proxy_timing = status.proxy_timing;
    }
}

fn proxy_forward_informational<F>(state: ProxyTransfer&, out: silly::ChunkWriter&) -> silly::StreamStep {
    let head = take_informational(state.upstream);
    if !head.ok {
        state.failure.error = head.error;
        return proxy_failure(state, out, F);
    }
    if !head.ready || head.status_code == 100 {
        return proxy_wait(state);
    }
    let forwarded = forward_response_headers(head);
    if forwarded.error != ClientError.None {
        state.failure.error = forwarded.error;
        return proxy_failure(state, out, F);
    }
    var fields: silly::HeaderView[..128] = [];
    for index in forwarded.fields.len {
        let field = forward_header(forwarded, index);
        fields.push(silly::HeaderView {
            name: field.name,
            value: field.value,
        });
    }
    let result = silly::informational(out, head.status_code, fields);
    match result {
        Accepted => {
        },
        Suppressed => {
        },
        Limit => {
            state.failure.error = ClientError.Limit;
        },
        Invalid => {
            state.failure.error = ClientError.Protocol;
        },
        Inactive => {
            state.failure.error = ClientError.Invalid;
        },
    }
    if state.failure.error != ClientError.None {
        return proxy_failure(state, out, F);
    }
    return proxy_wait(state);
}

fn proxy_input(state: ProxyTransfer&, event: silly::StreamEvent) -> bool {
    match event {
        Input chunk => {
            if !state.input_enabled || state.input_ended || state.input.len != 0 || chunk.bytes.len > state.input.cap {
                return false;
            }
            state.input.append(chunk.bytes);
        },
        InputEnd => {
            state.input_ended = true;
        },
        InputFailed _ => {
            return false;
        },
        _ => {
        },
    }
    return true;
}

fn proxy_upload(state: ProxyTransfer&) -> ClientError {
    if state.awaiting_continue || !state.input_enabled || state.upload_finished || state.upstream.token == 0 {
        return ClientError.None;
    }
    if state.input_sent < state.input.len {
        let copied = write_upload(state.upstream, state.input[state.input_sent..]);
        if !copied.ok {
            let status = snapshot(state.upstream, state.capture_timing);
            if status.ok && (status.status == ClientStatus.Complete
                || status.expect_state == ExpectUploadState.Rejected) {
                    state.awaiting_continue = false;
                    state.upload_finished = true;
                    state.input.clear();
                    state.input_sent = 0;
                    return ClientError.None;
            }
            state.failure.phase = status.phase;
            return copied.error;
        }
        state.input_sent += copied.count;
        if state.input_sent < state.input.len {
            return ClientError.None;
        }
        state.input.clear();
        state.input_sent = 0;
    }
    if state.input_ended {
        let ended = finish_upload(state.upstream);
        if !ended.ok {
            let status = snapshot(state.upstream, state.capture_timing);
            if !status.ok || (status.status != ClientStatus.Complete
                && status.expect_state != ExpectUploadState.Rejected) {
                    state.failure.phase = status.phase;
                    return ended.error;
            }
        }
        state.upload_finished = true;
    }
    return ClientError.None;
}

fn proxy_wake(state: ProxyTransfer&) -> silly::Wake {
    if state.awaiting_continue {
        return silly::Wake.After {
            delay_ms: state.poll_interval_ms,
        };
    }
    if state.input_enabled && !state.input_ended && !state.upload_finished && state.input.len == 0 {
        return silly::Wake.InputAfter {
            delay_ms: state.poll_interval_ms,
        };
    }
    return silly::Wake.After {
        delay_ms: state.poll_interval_ms,
    };
}

fn proxy_wait(state: ProxyTransfer&) -> silly::StreamStep {
    return silly::StreamStep.Wait {
        wake: proxy_wake(state),
    };
}

fn proxy_emit_owned(state: ProxyTransfer&, out: silly::ChunkWriter&) -> silly::StreamStep {
    let count = min(out.bytes.len, state.body.len - state.body_sent);
    if count <= 0 {
        return proxy_wait(state);
    }
    if !silly::append(out, state.body[state.body_sent..state.body_sent + count]) {
        return silly::StreamStep.Failed {
            reason: silly::StreamError.OutputLimit,
        };
    }
    state.body_sent += count;
    return silly::StreamStep.Chunk {
        flush: false,
        next: proxy_wake(state),
    };
}
