namespace silly;

import std;

import src.http2.session.upgrade.upgrade;
import src.observability.status.counters;
import src.policy.header_rewrite.header_rewrite;
import src.policy.response_policy;
import src.policy.throttle_response.throttle_h1;
import src.server.access_log.capture;
import src.server.connection.connection;
import src.server.core.server_access_log;
import src.server.core.server_observer;
import src.server.core.server_options;
import src.server.io.server_body;
import src.server.io.server_buffers;
import src.server.io.server_head;
import src.server.io.server_reply_stage;
import src.server.policy.server_policy;
import src.server.policy.server_request_errors;

struct AdmittedHead {
    parsed: ParsedHead,
    fields: const HeaderView[:],
    admission: BodyAdmission,
}

fn read_connection<D, H, E, O>(connection: Connection&, buffers: ConnectionBuffers,
    options: ServerOptions, driver: D&, owner: H2OwnerStorage&) {
        if connection.phase == ConnectionPhase.ReadingBody {
            read_request_body(connection, buffers, options, driver, H, E, O);
            return;
        }
        if !read_staging(connection, buffers, options, E) {
            return;
        }
        consume_request_head(connection, buffers, options, driver, owner, H, E, O);
    }

fn read_staging<E>(connection: Connection&, buffers: ConnectionBuffers, options: ServerOptions) -> bool {
    if connection.staged_read < connection.staged_bytes {
        return true;
    }
    let result = connection_read(connection, buffers.staging);
    if result.status == silly_transport::IoStatus.Ready {
        connection.staged_read = 0;
        connection.staged_bytes = result.count;
        connection.staged_ms = connection.turn_ms;
        connection.received_bytes += result.count;
        return true;
    }
    if result.status == silly_transport::IoStatus.Closed {
        request_eof(connection, buffers, options, E);
    } else if result.status != silly_transport::IoStatus.WouldBlock
        && result.status != silly_transport::IoStatus.Interrupted {
            connection.completion.system_error = result.error;
            if connection.completion_pending {
                report_request_failure(connection, error_destination(options), "read_error", false, 0,
                    RequestFailureCodes {
                        system_error: result.error,
                        transport_code: connection.tls_failure_code,
                    });
            }
            release_connection(connection);
    }
    return false;
}

fn consume_request_head<D, H, E, O>(connection: Connection&, buffers: ConnectionBuffers,
    options: ServerOptions, driver: D&, owner: H2OwnerStorage&) {
        let space = buffers.input.len - connection.input_bytes;
        let count = min(space, connection.staged_bytes - connection.staged_read);
        copy_server_bytes(buffers.input[connection.input_bytes..],
            buffers.staging[connection.staged_read..connection.staged_read + count]);
        if count > 0 {
            if connection.input_bytes == 0 {
                consume_request_head_initialize_response_policy(connection, driver);
                if connection.timing.len > 0 {
                    connection.timing[0].accepted_ms = connection.accepted_ms;
                    connection.timing[0].request_ms = if connection.staged_ms >= 0 {
                        connection.staged_ms
                    } else {
                        connection.turn_ms
                    };
                }
                reset_slot_access_telemetry(buffers.hooks, connection.slot);
                start_access_capture(connection, driver);
                capture_http1_request_start_timing(buffers.hooks, connection);
                share_access_timing(connection);
                status_timing_begin(buffers.hooks.status_source, connection.slot, false, connection.generation,
                    connection.request_generation, if connection.timing.len > 0 {
                        connection.timing[0].request_ms
                    } else {
                        -1
                    });
            }
            connection.completion_pending = true;
        }
        connection.input_bytes += count;
        connection.staged_read += count;
        let scanned = scan_head(connection.scan, buffers.input[..connection.input_bytes], options.limits);
        snapshot_request(connection, buffers.input[..connection.input_bytes]);
        snapshot_access_line(connection, buffers.input[..connection.input_bytes]);
        if scanned == HeadResult.Complete {
            capture_http1_head_timing(buffers.hooks, connection);
            if connection.timing.len > 0 {
                connection.timing[0].head_ms = max(connection.turn_ms, connection.timing[0].request_ms);
            }
            status_h1_phase(buffers.hooks.status_source, connection, StatusPhaseSample {
                phase: 1,
                stamp: if connection.timing.len > 0 {
                    connection.timing[0].head_ms
                } else {
                    -1
                },
                ..
            });
            connection.staged_read -= connection.input_bytes - connection.scan.head_bytes;
            connection.input_bytes = connection.scan.head_bytes;
            begin_request_body(connection, buffers, options, driver, owner, H, E, O);
            if connection.phase == ConnectionPhase.ReadingBody {
                consume_request_body(connection, buffers, options, driver, H, E, O);
            }
        } else if scanned != HeadResult.NeedMore {
            request_head_error(connection, buffers, options, scanned, E);
        }
    }

fn begin_request_body<D, H, E, O>(connection: Connection&, buffers: ConnectionBuffers,
    options: ServerOptions, driver: D&, owner: H2OwnerStorage&) {
        var fields: HeaderView[>..] = [];
        var index: HeaderIndexEntry[>..] = [];
        let parsed = parse_head(buffers.input[..connection.scan.head_bytes], fields, index, options.limits);
        if parsed.result != HeadResult.Complete {
            request_head_error(connection, buffers, options, parsed.result, E);
            return;
        }
        connection.http_minor = parsed.http_minor;
        connection.close_after_reply = !request_persistent(fields, parsed.http_minor);
        let upgrade = h2c_reserve(owner, connection, buffers, options, H2UpgradeHead {
            parsed: parsed,
            fields: fields
        }, driver);
        if upgrade == H2UpgradeResult.Reserved {
            return;
        }
        if upgrade == H2UpgradeResult.Invalid {
            request_head_error(connection, buffers, options, HeadResult.BadRequest, E);
            return;
        }

        begin_http1_body(connection, buffers, options, H1ParsedHead {
            parsed: parsed,
            fields: fields,
            index: index
        }, driver, H, E, O);
    }

fn continue_request_body<D, H, E, O>(connection: Connection&, buffers: ConnectionBuffers,
    options: ServerOptions, head: AdmittedHead, driver: D&) {
        let parsed = head.parsed;
        let admission = head.admission;
        if admission.complete_response {
            if parsed.framing == BodyFraming.Chunked || parsed.content_length > 0
                || parsed.method == "CONNECT" {
                    connection.close_after_reply = true;
            }
            build_reply(connection, buffers, options, driver, H, E, O);
            return;
        }
        let expectation = request_expectation(head.fields);
        var status = admission.status;
        if status == 0 && expectation == 417 {
            status = 417;
        }
        var limits = options.body_limits;
        limits.bytes_max = admission.cap;
        connection.reader = new_body_reader(parsed.framing, parsed.content_length, limits);
        if status == 0 && connection.reader.status != BodyStatus.NeedInput
            && connection.reader.status != BodyStatus.Complete {
                status = body_status_code(connection.reader.status);
        }
        if status != 0 {
            if admission.status == 0 && expectation != 417 {
                request_body_error(connection, buffers, options, connection.reader.status, E);
            } else {
                request_error(connection, buffers, options, ResponseFailure {
                    kind: ResponseFailureKind.Admission,
                    status: status,
                    ..
                }, E);
            }
            return;
        }
        connection.streamed_input = admission.streamed;
        connection.stream_dispatch_pending = admission.streamed;
        connection.phase = ConnectionPhase.ReadingBody;
        if expectation == 100 && parsed.http_minor == 1 && connection.reader.status != BodyStatus.Complete {
            var interim: u8[>..] = [];
            const interim_fields: HeaderView[0] = [];
            let error = write_informational_head(interim, 100, interim_fields, parsed.http_minor, buffers.head.len);
            if error != ResponseError.None {
                build_failure(connection, buffers, options, parsed.http_minor);
                return;
            }
            copy_server_bytes(buffers.head, interim);
            connection.head_bytes = interim.len;
            connection.head_sent = 0;
            connection.body_bytes = 0;
            connection.phase = ConnectionPhase.Continue;
        } else if admission.streamed {
            connection.stream_dispatch_pending = false;
            build_reply(connection, buffers, options, driver, H, E, O);
        }
    }

fn read_request_body<D, H, E, O>(connection: Connection&, buffers: ConnectionBuffers,
    options: ServerOptions, driver: D&) {
        if connection.stream_dispatch_pending {
            connection.stream_dispatch_pending = false;
            build_reply(connection, buffers, options, driver, H, E, O);
            return;
        }
        if read_staging(connection, buffers, options, E) {
            consume_request_body(connection, buffers, options, driver, H, E, O);
        }
    }

fn consume_request_body<D, H, E, O>(connection: Connection&, buffers: ConnectionBuffers,
    options: ServerOptions, driver: D&) {
        let input = buffers.staging[connection.staged_read..connection.staged_bytes];
        let output = buffers.request[connection.request_bytes..];
        let result = read_body(connection.reader, input, output, options.work_bytes_per_turn);
        connection.staged_read += result.consumed;
        connection.request_bytes += result.produced;
        if result.status == BodyStatus.Complete {
            capture_http1_body_timing(buffers.hooks, connection);
            if connection.timing.len > 0 && connection.response_policy.server_timing != ServerTiming.Off {
                connection.timing[0].body_ms = max(connection.turn_ms, connection.timing[0].head_ms);
            }
            build_reply(connection, buffers, options, driver, H, E, O);
        } else if result.status != BodyStatus.NeedInput && result.status != BodyStatus.Progress {
            request_body_error(connection, buffers, options, result.status, E);
        }
    }

fn write_connection_observed<D, O>(connection: Connection&, head: u8[:], body: u8[:], budget: i64,
    driver: D&, hooks: HookState&) {
        if connection.informational.sent < connection.informational.used {
            let interim = write_pending_informational(connection, budget);
            if interim.status == WireStatus.Failed || interim.status == WireStatus.InvalidState {
                connection.completion.system_error = interim.system_error;
                finish_transfer(connection, driver, hooks, TransferOutcome.Cancelled, O);
                release_connection(connection);
            }
            return;
        }
        var cursor = WireCursor {
            prefix_sent: connection.head_sent,
            payload_sent: connection.body_sent,
            suffix_sent: connection.terminal_sent,
            ..
        };
        let parts = WireParts {
            prefix: head[..connection.head_bytes],
            payload: body[..connection.body_bytes],
            suffix: head[connection.head_bytes..connection.head_bytes + (if connection.timing_pending {
                0
            } else {
                connection.terminal_bytes
            })],
            ..
        };
        let eff_budget = h1_buffered_write_budget(connection, hooks, budget, connection.turn_ms);
        if eff_budget <= 0 {
            return;
        }
        let before = cursor;
        let result = if connection.tls_session == 0 {
            write_wire(connection.socket, cursor, parts, eff_budget)
        } else {
            write_tls_wire(connection, cursor, parts, eff_budget)
        };
        if result.count > 0 && connection.phase != ConnectionPhase.Continue {
            if !connection.response_started {
                status_h1_phase(hooks.status_source, connection, StatusPhaseSample {
                    phase: 4,
                    ..
                });
            }
            connection.response_started = true;
        }
        connection.completion.wire_bytes += result.count;
        account_access_payload(connection, before, cursor);
        connection.head_sent = cursor.prefix_sent;
        connection.body_sent = cursor.payload_sent;
        h1_buffered_consume(connection, hooks, before.payload_sent);
        connection.terminal_sent = cursor.suffix_sent;
        if freeze_h1_timing(connection, head, result.status) {
            return;
        }
        finish_connection_write(connection, result, driver, hooks, O);
    }

fn finish_connection_write<D, O>(connection: Connection&, result: WireWrite, driver: D&, hooks: HookState&) {
    if result.status == WireStatus.Complete {
        if connection.phase == ConnectionPhase.Continue {
            connection.phase = ConnectionPhase.ReadingBody;
            connection.head_bytes = 0;
            connection.head_sent = 0;
        } else if connection.phase != ConnectionPhase.Tunnel {
            finish_transfer(connection, driver, hooks, TransferOutcome.Delivered, O);
            if connection.close_after_reply || connection.draining {
                close_after_transfer(connection);
            } else {
                reset_connection(connection);
            }
        }
    } else if result.status == WireStatus.Failed || result.status == WireStatus.InvalidState {
        connection.completion.system_error = result.system_error;
        report_request_failure(connection, DiagnosticDestination {
            logger: hooks.error_logger,
            registry: hooks.access_log_registry,
            sink: hooks.error_log_sink,
        }, "write_error", false,
            if connection.response_started {
                connection.completion.status
            } else {
                0
            },
            RequestFailureCodes {
                system_error: result.system_error,
                transport_code: connection.tls_failure_code,
            });
        finish_transfer(connection, driver, hooks, TransferOutcome.Cancelled, O);
        release_connection(connection);
    }
}

fn tls_result(connection: Connection&, raw: i64) -> silly_transport::IoResult {
    connection.tls_ready = false;
    connection.tls_failure_code = if raw < - 3 {
        raw
    } else {
        0
    };
    if raw >= 0 {
        connection.tls_want = 0;
        return silly_transport::IoResult {
            status: silly_transport::IoStatus.Ready,
            count: raw,
            ..
        };
    }
    if raw == -1 || raw == -2 {
        connection.tls_want = if raw == -1 {
            silly_transport::READ
        } else {
            silly_transport::WRITE
        };
        return silly_transport::IoResult {
            status: silly_transport::IoStatus.WouldBlock,
            ..
        };
    }
    connection.tls_want = 0;
    return silly_transport::IoResult {
        status: if raw == -3 {
            silly_transport::IoStatus.Closed
        } else {
            silly_transport::IoStatus.SystemError
        },
        ..
    };
}

fn connection_read(connection: Connection&, output: u8[:]) -> silly_transport::IoResult {
    if connection.tls_session == 0 {
        return silly_transport::read(connection.socket, output);
    }
    let raw = silly_transport::silly_native_tls_read(connection.tls_provider, connection.tls_session, output);
    let result = tls_result(connection, raw);
    connection.tls_operation = if result.status == silly_transport::IoStatus.WouldBlock {
        1
    } else {
        0
    };
    return result;
}

fn write_tls_wire(connection: Connection&, cursor: WireCursor&, parts: WireParts, budget: i64) -> WireWrite {
    if wire_terminal(cursor.status) {
        return WireWrite {
            status: cursor.status,
            system_error: cursor.system_error,
            ..
        };
    }
    if budget < 0 || !valid_wire_cursor(cursor, parts) {
        cursor.status = WireStatus.InvalidState;
        return WireWrite {
            status: WireStatus.InvalidState,
            ..
        };
    }
    if wire_complete(cursor, parts) {
        return WireWrite {
            status: WireStatus.Complete,
            ..
        };
    }
    if budget <= 0 {
        return WireWrite {
            status: WireStatus.Blocked,
            ..
        };
    }
    if connection.tls_operation == 2 && connection.tls_want != 0 && !connection.tls_ready {
        return WireWrite {
            status: WireStatus.Blocked,
            ..
        };
    }
    if !prepare_tls_write(connection, cursor, parts, budget) {
        cursor.status = WireStatus.InvalidState;
        return WireWrite {
            status: cursor.status,
            ..
        };
    }
    let offer = wire_offer(cursor, parts, connection.tls_write_len);
    let size = connection.tls_write_len;
    let raw = silly_transport::silly_native_tls_write(connection.tls_provider, connection.tls_session,
        offer.first[..size]);
    let result = tls_result(connection, raw);
    connection.tls_operation = if result.status == silly_transport::IoStatus.WouldBlock {
        2
    } else {
        0
    };
    connection.tls_write_len = if result.status == silly_transport::IoStatus.WouldBlock {
        size
    } else {
        0
    };
    return apply_wire_write(cursor, parts, result, size);
}

fn close_after_transfer(connection: Connection&) {
    if connection.tls_session == 0 {
        release_connection(connection);
        return;
    }
    connection.phase = ConnectionPhase.Closing;
    drive_tls_close(connection);
}

fn drive_tls_close(connection: Connection&) {
    let raw = silly_transport::silly_native_tls_close(connection.tls_provider, connection.tls_session);
    if raw == -1 || raw == -2 {
        connection.tls_want = if raw == -1 {
            silly_transport::READ
        } else {
            silly_transport::WRITE
        };
    } else {
        release_connection(connection);
    }
}

fn prepare_tls_write(connection: Connection&, cursor: WireCursor, parts: WireParts, budget: i64) -> bool {
    if budget <= 0 || !valid_wire_cursor(cursor, parts) || wire_complete(cursor, parts) {
        return false;
    }
    let offer = wire_offer(cursor, parts, if connection.tls_write_len > 0 {
        connection.tls_write_len
    } else {
        budget
    });
    let size = if connection.tls_write_len > 0 {
        connection.tls_write_len
    } else {
        offer.first.len
    };
    if size <= 0 || size > offer.first.len {
        return false;
    }
    let identity = silly_transport::silly_native_tls_offer_identity(offer.first[..size]);
    let start = cursor.prefix_sent + cursor.payload_sent + cursor.suffix_sent;
    if connection.tls_write_len > 0 {
        return identity == connection.tls_write_identity && start == connection.tls_write_start;
    }
    connection.tls_write_len = size;
    connection.tls_write_frozen_len = size;
    connection.tls_write_identity = identity;
    connection.tls_write_start = start;
    connection.tls_operation = 2;
    return true;
}
