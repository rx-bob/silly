namespace silly;

import quill from "../../../vendors/quill";

import src.fastcgi.client.fastcgi_error;
import src.fastcgi.client.fastcgi_pool;
import src.fastcgi.client.fastcgi_response;
import src.fastcgi.client.fastcgi_types;
import src.fastcgi.wire.fastcgi_decode;
import src.fastcgi.wire.fastcgi_response_head;
import src.fastcgi.wire.fastcgi_wire_types;
import src.response.response;
import src.transport.transport;

fn fcgi_publish_head(state: FastCgiTransfer&, out: ChunkWriter&) -> bool {
    let metadata = out.metadata;
    guard metadata else {
        return false;
    }
    metadata.status = state.decoder.head.status_code;
    metadata.upstream = true;
    metadata.header_fields.clear();
    metadata.header_bytes.clear();
    metadata.trailer_count = 0;
    metadata.replace_headers = true;
    metadata.representation_length = if state.decoder.head.has_content_length {
        state.decoder.head.content_length
    } else {
        -1
    };
    state.content_length = metadata.representation_length;
    for i in 0..state.decoder.head.fields.len {
        let name = fcgi_head_field_name(state.decoder.head, i);
        let val = fcgi_head_field_value(state.decoder.head, i);
        if fcgi_eq_ci(name, "content-type") {
            metadata.content_type = val;
        } else if !fcgi_eq_ci(name, "content-length") {
            if metadata.header_fields.len < 128
                && metadata.header_bytes.len + name.len + val.len <= 8192 {
                    let n_off = metadata.header_bytes.len;
                    metadata.header_bytes.append(name);
                    let v_off = metadata.header_bytes.len;
                    metadata.header_bytes.append(val);
                    metadata.header_fields.push(HeaderField {
                        name_start: n_off,
                        name_bytes: name.len,
                        value_start: v_off,
                        value_bytes: val.len,
                    });
            }
        }
    }
    metadata.close = state.early_stopped;
    metadata.ready = true;
    state.published = true;
    state.head_done = true;
    return true;
}

fn fcgi_drain_rx_body(state: FastCgiTransfer&, out: ChunkWriter&) -> i64 {
    if state.is_head || state.rx_body_off >= state.rx_body.len {
        return 0;
    }
    let space = out.bytes.len - out.used;
    if space <= 0 {
        return 0;
    }
    let avail = state.rx_body[state.rx_body_off..];
    let take = if avail.len > space {
        space
    } else {
        avail.len
    };
    if take <= 0 {
        return 0;
    }
    let _ = out.append(avail[0..take]);
    state.body_bytes_sent += take;
    state.rx_body_off += take;
    if state.rx_body_off >= state.rx_body.len {
        state.rx_body.clear();
        state.rx_body_off = 0;
    }
    return take;
}

fn fcgi_process_decoder_outputs(state: FastCgiTransfer&, out: ChunkWriter&) -> bool {
    if state.decoder.stderr_buf.len > 0 {
        fastcgi_log_stderr_chunk(
            state.logger,
            state.stderr_buf,
            state.stderr_logged_bytes,
            state.decoder.stderr_buf[..],
        );
        state.decoder.stderr_buf.clear();
    }
    if state.decoder.end_request_seen {
        state.end_request_seen = true;
        state.protocol_status = state.decoder.protocol_status;
        if !state.stdin_eof_sent {
            state.stop_input = true;
            state.early_stopped = true;
            state.can_reuse = false;
        }
    }
    if !state.head_done && state.decoder.head.head_complete {
        if !fcgi_publish_head(state, out) {
            return false;
        }
    }
    if state.decoder.rx_body.len > 0 && !state.is_head {
        state.rx_body.append(state.decoder.rx_body[..]);
        state.decoder.rx_body.clear();
    }
    return true;
}

fn fcgi_pump_tx(state: FastCgiTransfer&, now: i64, pool: FastCgiPool&) -> FcgiError {
    if state.fd < 0 || state.tx_off >= state.tx_buf.len {
        return FcgiError.None;
    }
    let desc = silly_transport::Descriptor {
        fd: state.fd
    };
    let wr = silly_transport::write_parts(desc, state.tx_buf[state.tx_off..], "");
    if wr.status == silly_transport::IoStatus.Ready {
        if wr.count > 0 {
            state.tx_off += wr.count;
            state.last_activity_ms = now;
        }
        if state.tx_off >= state.tx_buf.len {
            state.tx_buf.clear();
            state.tx_off = 0;
        }
        return FcgiError.None;
    }
    if wr.status == silly_transport::IoStatus.WouldBlock || wr.status == silly_transport::IoStatus.Interrupted {
        return FcgiError.None;
    }
    if state.reused_conn && !state.retried_conn && !state.rx_any_bytes {
        fcgi_close_state_fd(state, pool);
        state.retried_conn = true;
        state.tx_off = 0;
        if fastcgi_connect_fresh(state, now) {
            return FcgiError.None;
        }
    }
    return FcgiError.WriteFailed;
}

fn fcgi_pump_rx(state: FastCgiTransfer&, out: ChunkWriter&, now: i64) -> FcgiError {
    if state.fd < 0 || state.end_request_seen || state.rx_body_off < state.rx_body.len {
        return FcgiError.None;
    }
    let desc = silly_transport::Descriptor {
        fd: state.fd
    };
    var buf: u8[4096] = [0; 4096];
    let rd = silly_transport::read(desc, buf);
    if rd.status == silly_transport::IoStatus.Ready && rd.count > 0 {
        state.rx_any_bytes = true;
        state.last_activity_ms = now;
        if !fcgi_decode_feed(state.decoder, buf[0..rd.count]) {
            return FcgiError.ProtocolError;
        }
        if !fcgi_process_decoder_outputs(state, out) {
            return FcgiError.InvalidHead;
        }
        return FcgiError.None;
    }
    if rd.status == silly_transport::IoStatus.WouldBlock || rd.status == silly_transport::IoStatus.Interrupted {
        return FcgiError.None;
    }
    if rd.status == silly_transport::IoStatus.Closed
        || (rd.status == silly_transport::IoStatus.Ready && rd.count == 0) {
            if !state.end_request_seen {
                return FcgiError.ProtocolError;
            }
            return FcgiError.None;
    }
    return FcgiError.ReadFailed;
}

fn fcgi_waiting_on_backend(state: FastCgiTransfer&) -> bool {
    if state.phase == FastCgiPhase.Connecting {
        return true;
    }
    if state.tx_off < state.tx_buf.len {
        return true;
    }
    if !state.head_done {
        return true;
    }
    if state.stdin_eof_sent && !state.end_request_seen {
        return true;
    }
    return false;
}

fn fcgi_next_wake(state: FastCgiTransfer&) -> Wake {
    if state.rx_body_off < state.rx_body.len {
        return Wake.Ready;
    }
    let can_accept_input = !state.stop_input && !state.stdin_eof_sent && (state.tx_buf.len + 8200 <= 24576);
    if can_accept_input {
        return Wake.InputAfter {
            delay_ms: state.poll_interval_ms,
        };
    }
    return Wake.After {
        delay_ms: state.poll_interval_ms,
    };
}

fn fcgi_handle_end_request(
    state: FastCgiTransfer&,
    out: ChunkWriter&,
    pool: FastCgiPool&,
    now: i64,
) -> StreamStep {
    if state.rx_body_off < state.rx_body.len {
        return StreamStep.Wait {
            wake: Wake.Ready,
        };
    }
    if !state.is_head && state.content_length >= 0 && state.body_bytes_sent != state.content_length {
        state.cl_mismatch = true;
        fcgi_close_state_fd(state, pool);
        fastcgi_flush_stderr(state.logger, state.stderr_buf);
        return fastcgi_publish_error(
            state,
            out,
            FcgiError.ProtocolError,
            state.published,
            state.input_ended,
        );
    }
    fastcgi_flush_stderr(state.logger, state.stderr_buf);
    fcgi_release_or_close(state, pool, now);
    state.phase = FastCgiPhase.Done;
    return StreamStep.Done;
}

fn fcgi_advance_connecting(
    state: FastCgiTransfer&,
    pool: FastCgiPool&,
    now: i64,
) -> i32 {
    if state.phase != FastCgiPhase.Connecting {
        return 0;
    }
    var fds: i32[1] = [state.fd];
    var interests: i32[1] = [silly_transport::WRITE];
    var events: i32[1] = [0];
    let pr = silly_transport::poll(fds, interests, events, 0);
    if pr.status == silly_transport::IoStatus.WouldBlock || pr.status == silly_transport::IoStatus.Interrupted {
        if (now - state.last_activity_ms) >= state.io_timeout_ms {
            fcgi_close_state_fd(state, pool);
            return -1;
        }
        return 1;
    }
    if pr.status != silly_transport::IoStatus.Ready {
        fcgi_close_state_fd(state, pool);
        return -2;
    }
    let ev = events[0];
    if (ev & silly_transport::ERROR) != 0 {
        fcgi_close_state_fd(state, pool);
        return -2;
    }
    if (ev & (silly_transport::WRITE | silly_transport::CLOSED)) == 0 {
        if (now - state.last_activity_ms) >= state.io_timeout_ms {
            fcgi_close_state_fd(state, pool);
            return -1;
        }
        return 1;
    }
    let desc = silly_transport::Descriptor {
        fd: state.fd
    };
    let fin = silly_transport::finish_connect(desc);
    if fin.status == silly_transport::IoStatus.Ready {
        state.phase = FastCgiPhase.Streaming;
        state.last_activity_ms = now;
        return 0;
    }
    if fin.status == silly_transport::IoStatus.WouldBlock || fin.status == silly_transport::IoStatus.Interrupted {
        if (now - state.last_activity_ms) >= state.io_timeout_ms {
            fcgi_close_state_fd(state, pool);
            return -1;
        }
        return 1;
    }
    fcgi_close_state_fd(state, pool);
    return -2;
}

fn fcgi_pump_io(
    state: FastCgiTransfer&,
    out: ChunkWriter&,
    pool: FastCgiPool&,
    now: i64,
) -> FcgiError {
    let tx_err = fcgi_pump_tx(state, now, pool);
    if tx_err != FcgiError.None {
        return tx_err;
    }
    if state.phase == FastCgiPhase.Connecting {
        return FcgiError.None;
    }
    return fcgi_pump_rx(state, out, now);
}

fn fcgi_handle_event(
    state: FastCgiTransfer&,
    event: StreamEvent,
    out: ChunkWriter&,
    pool: FastCgiPool&,
) -> i32 {
    match event {
        Cancelled => {
            if state.end_request_seen && !state.failed
                && (state.is_head || state.rx_body_off >= state.rx_body.len) {
                    fcgi_release_or_close(state, pool, silly_transport::monotonic_ms().count);
            } else {
                fcgi_close_state_fd(state, pool);
                state.failed = true;
            }
            fastcgi_flush_stderr(state.logger, state.stderr_buf);
            state.phase = FastCgiPhase.Done;
            return -1;
        },
        InputFailed => {
            fcgi_close_state_fd(state, pool);
            fastcgi_flush_stderr(state.logger, state.stderr_buf);
            state.failed = true;
            return -2;
        },
        Input chunk => {
            if !state.stop_input && !state.stdin_eof_sent {
                if !fcgi_append_stdin_bytes(state.tx_buf, state.request_id, chunk.bytes) {
                    fcgi_close_state_fd(state, pool);
                    fastcgi_flush_stderr(state.logger, state.stderr_buf);
                    state.failed = true;
                    return -2;
                }
            }
        },
        InputEnd => {
            if !state.stop_input && !state.stdin_eof_sent {
                if !fcgi_append_stdin_eof(state.tx_buf, state.request_id) {
                    fcgi_close_state_fd(state, pool);
                    fastcgi_flush_stderr(state.logger, state.stderr_buf);
                    state.failed = true;
                    return -2;
                }
                state.stdin_eof_sent = true;
                state.input_ended = true;
            }
        },
        Ready => {
        },
    }
    return 0;
}

fn fcgi_apply_early_stop(state: FastCgiTransfer&, out: ChunkWriter&) {
    if state.end_request_seen && !state.stdin_eof_sent {
        state.stop_input = true;
        state.early_stopped = true;
        state.can_reuse = false;
        state.tx_buf.clear();
        state.tx_off = 0;
        let metadata = out.metadata;
        if metadata {
            metadata.close = true;
        }
    }
}

fn fcgi_step_after_connect(
    state: FastCgiTransfer&,
    out: ChunkWriter&,
    pool: FastCgiPool&,
    now: i64,
) -> StreamStep {
    let drained = fcgi_drain_rx_body(state, out);
    if drained > 0 {
        return StreamStep.Chunk {
            flush: state.rx_body_off >= state.rx_body.len,
            next: fcgi_next_wake(state),
        };
    }

    if state.end_request_seen {
        if out.bytes.len == 0 {
            return StreamStep.Wait {
                wake: Wake.After {
                    delay_ms: state.poll_interval_ms,
                },
            };
        }
        return fcgi_handle_end_request(state, out, pool, now);
    }

    if fcgi_waiting_on_backend(state) && (now - state.last_activity_ms) >= state.io_timeout_ms {
        fcgi_close_state_fd(state, pool);
        fastcgi_flush_stderr(state.logger, state.stderr_buf);
        state.failed = true;
        return fastcgi_publish_error(state, out, FcgiError.Timeout, state.published, state.input_ended);
    }

    if out.bytes.len == 0 && state.rx_body_off < state.rx_body.len {
        return StreamStep.Wait {
            wake: Wake.After {
                delay_ms: state.poll_interval_ms,
            },
        };
    }
    return StreamStep.Wait {
        wake: fcgi_next_wake(state),
    };
}

fn fastcgi_step(
    state: FastCgiTransfer&,
    event: StreamEvent,
    out: ChunkWriter&,
    pool: FastCgiPool&,
) -> StreamStep {
    let ev_rc = fcgi_handle_event(state, event, out, pool);
    if ev_rc == -1 {
        return StreamStep.Failed {
            reason: StreamError.Transport,
        };
    } else if ev_rc == -2 {
        return fastcgi_publish_error(state, out, FcgiError.ReadFailed, state.published, state.input_ended);
    }

    let now = silly_transport::monotonic_ms().count;
    let conn_rc = fcgi_advance_connecting(state, pool, now);
    if conn_rc == 1 {
        return StreamStep.Wait {
            wake: fcgi_next_wake(state),
        };
    } else if conn_rc == -1 {
        return fastcgi_publish_error(state, out, FcgiError.Timeout, state.published, state.input_ended);
    } else if conn_rc == -2 {
        return fastcgi_publish_error(state, out, FcgiError.ConnectFailed, state.published, state.input_ended);
    }

    let was_published = state.published;
    if !state.failed && state.phase != FastCgiPhase.ErrorReply {
        let io_err = fcgi_pump_io(state, out, pool, now);
        if io_err != FcgiError.None {
            fcgi_close_state_fd(state, pool);
            fastcgi_flush_stderr(state.logger, state.stderr_buf);
            state.failed = true;
            return fastcgi_publish_error(state, out, io_err, state.published, state.input_ended);
        }
    }

    fcgi_apply_early_stop(state, out);
    if !was_published && state.published {
        return StreamStep.Wait {
            wake: Wake.Ready,
        };
    }
    return fcgi_step_after_connect(state, out, pool, now);
}

fn fastcgi_step(
    state: FastCgiTransfer&,
    event: StreamEvent,
    out: ChunkWriter&,
) -> StreamStep {
    state.keep_conn_requested = false;
    var pool = FastCgiPool {
    };
    return fastcgi_step(state, event, out, pool);
}
