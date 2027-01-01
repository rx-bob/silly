namespace silly;

import std;

import src.http.response.response_identity;
import src.http3.session.options;
import src.policy.throttle_response.throttle_h1;
import src.server.access_log.response_capture;
import src.server.connection.connection;
import src.server.core.server_loop;
import src.server.io.server_buffers;
import src.server.io.server_io;

fn write_connection(connection: Connection&, head: u8[:], body: u8[:], budget: i64) {
    var driver = NoState {
    };
    var hooks = HookState {
    };
    write_connection_observed(connection, head, body, budget, driver, hooks, no_server_observer);
}

fn append_h1_alt_svc_if_enabled(wire: u8[>..]&, cfg: http3::Http3ListenerConfig, is_tls: bool) -> bool {
    if !is_tls || !http3::http3_alt_svc_enabled(cfg) || wire.len < 2 {
        return false;
    }
    wire.resize(wire.len - 2, 0);
    let ok = http3::h3_maybe_append_alt_svc_line(cfg, is_tls, wire);
    wire.push('\r');
    wire.push('\n');
    return ok;
}

fn stage_reply(connection: Connection&, buffers: ConnectionBuffers, response: Response&,
    wire_options: ResponseWireOptions, cap: i64, stamp: i64 = -1) -> ResponseError {
        var wire: u8[>..] = [];
        if response.mode != ResponseBodyMode.Buffered {
            return ResponseError.InvalidState;
        }
        if response.output.len > buffers.body.len {
            return ResponseError.OutputLimit;
        }
        let throttle_now = if stamp >= 0 {
            stamp
        } else {
            connection.turn_ms
        };
        h1_apply_response_throttle(connection, buffers, response, wire_options.request_method, throttle_now);
        let plan = prepare_timed_h1_head(wire, response, wire_options, min(cap, buffers.head.len), connection, stamp);
        if plan.error != ResponseError.None {
            return plan.error;
        }
        if wire_options.http3_config != 0 {
            let cfg = http3::http3_config_from_handle(wire_options.http3_config);
            let _ = append_h1_alt_svc_if_enabled(wire, cfg, connection.tls_session != 0);
        }
        var terminal: u8[>..] = [];
        if plan.trailers {
            if plan.body_bytes > 0 {
                var prefix: u8[>..] = [];
                let prefix_error = write_chunk_prefix(prefix, plan.body_bytes, 18);
                if prefix_error != ResponseError.None {
                    return prefix_error;
                }
                wire.append(prefix);
            }
            let terminal_error = write_response_trailer_end(terminal,
                response.header_fields[response_head_count(response)..], response.header_bytes,
                min(cap, buffers.head.len) - wire.len - (if plan.body_bytes > 0 {
                    2
                } else {
                    0
                }));
            if terminal_error != ResponseError.None {
                return terminal_error;
            }
        }
        let error = commit_response(response);
        if error != ResponseError.None {
            return error;
        }
        copy_server_bytes(buffers.head, wire);
        connection.terminal_bytes = 0;
        connection.terminal_sent = 0;
        if plan.trailers {
            if plan.body_bytes > 0 {
                copy_server_bytes(buffers.head[wire.len..], "\r\n");
                connection.terminal_bytes = 2;
            }
            copy_server_bytes(buffers.head[wire.len + connection.terminal_bytes..], terminal);
            connection.terminal_bytes += terminal.len;
        }
        copy_server_bytes(buffers.body, response.output[..plan.body_bytes]);
        connection.completion.status = response.status;
        capture_http1_response_head_telemetry(buffers.hooks, connection, response, wire.len);
        connection.close_after_reply = plan.close;
        connection.head_bytes = wire.len;
        connection.body_bytes = plan.body_bytes;
        connection.head_sent = 0;
        connection.body_sent = 0;
        connection.phase = ConnectionPhase.Writing;
        return ResponseError.None;
    }

fn freeze_h1_timing(connection: Connection&, head: u8[:], status: WireStatus, stamp: i64 = -1) -> bool {
    if !connection.timing_pending || connection.timing.len == 0 || status != WireStatus.Complete {
        return false;
    }
    if connection.head_sent != connection.head_bytes || connection.body_sent != connection.body_bytes {
        return false;
    }
    connection.timing_pending = false;
    connection.timing[0].terminal_ms = if stamp >= 0 {
        stamp
    } else {
        timing_clock()
    };
    let late = timing_late(connection.timing[0]);
    let offset = connection.head_bytes + connection.terminal_bytes - 2;
    if late.len > 0 && offset >= connection.head_bytes && late.len + 19 <= connection.timing_cap - offset {
        var suffix: u8[>..] = [];
        append_wire_field(suffix, HeaderView {
            name: "Server-Timing",
            value: late,
        });
        suffix.append("\r\n");
        copy_server_bytes(head[offset..], suffix);
        connection.terminal_bytes += suffix.len - 2;
    }
    return true;
}

fn tls_observe_ready(connection: Connection&, generation: u64, events: i32) {
    if connection.generation == generation && connection.phase != ConnectionPhase.Free
        && connection.tls_want != 0 && (events & connection.tls_want) != 0 {
            connection.tls_ready = true;
    }
}

fn prepare_staged_wire<D>(driver: D&, request: const Request&, response: Response&,
    wire_options: ResponseWireOptions, options: ServerOptions, tunnel_accept: TunnelAccept) -> ResponseWireOptions {
        if tunnel_accept.selected && tunnel_accept.status == 101 {
            response.status = 101;
        }
        var staged_wire = wire_options;
        staged_wire.http3_config = options.http3_config;
        maybe_arm_deferred_stream_compressor(driver, request, response);
        return staged_wire;
    }

fn build_failure(connection: Connection&, buffers: ConnectionBuffers, options: ServerOptions,
    http_minor: i32 = 1) {
        connection.completion.status = 500;
        connection.close_after_reply = true;
        connection.head_bytes = 0;
        connection.terminal_bytes = 0;
        connection.terminal_sent = 0;
        connection.timing_pending = false;
        connection.body_bytes = 0;
        connection.head_sent = 0;
        connection.body_sent = 0;
        var fields: HeaderField[>..] = [];
        var headers: u8[>..] = [];
        var output: u8[>..] = [];
        var response = application_reply_response(options.limits, fields, headers, output);
        response.phase = ResponsePhase.Prepared;
        response.status = 500;
        var wire: u8[>..] = [];
        let cap = min(options.response_head_bytes_max, buffers.head.len);
        let wire_options = ResponseWireOptions {
            http_minor: http_minor,
            ..
        };
        if select_response_identity(response, buffers.identity, buffers.date_cache) == ResponseError.None {
            let plan = prepare_response_head(wire, response, wire_options, cap);
            if plan.error == ResponseError.None {
                copy_server_bytes(buffers.head, wire);
                connection.head_bytes = wire.len;
                connection.phase = ConnectionPhase.Writing;
                return;
            }
        }
        let minimal = str("HTTP/1.", http_minor,
            " 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        if minimal.len > cap {
            release_connection(connection);
            return;
        }
        copy_server_bytes(buffers.head, minimal);
        connection.head_bytes = minimal.len;
        connection.phase = ConnectionPhase.Writing;
    }
