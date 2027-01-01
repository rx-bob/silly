namespace silly;

import std;

import src.observability.status.counters;
import src.policy.header_rewrite.header_rewrite;
import src.policy.throttle_response.throttle_h1;
import src.routing.error_doc.error_doc_stream;
import src.routing.reproxy.reproxy_buffered;
import src.routing.reproxy.reproxy_stream;
import src.routing.reproxy.reproxy_types;
import src.server.core.server_access_log;
import src.server.policy.server_request_errors;
import src.streaming.core.continuation;
import src.streaming.core.stream;
import src.streaming.core.stream_contract;
import src.streaming.core.stream_deadlines;
import src.streaming.core.stream_driver;
import src.streaming.core.stream_failure;
import src.streaming.core.stream_input;
import src.streaming.metadata.stream_metadata;

fn cancel_prefix_lookup<S>(slot: StreamSlot<S>&) {
    if slot.start.prefix_pending {
        close_file(slot.start.prefix_file);
        slot.start.prefix_pending = false;
        slot.start.prefix_resume = false;
        slot.start.prefix_index = PrefixIndexProbe {
        };
        slot.start.state = default<S>();
    }
}

fn cancel_stream_slot<S, F>(slot: StreamSlot<S>&) {
    cancel_prefix_lookup(slot);
    close_stream_compressor(slot.compressor);
    if slot.active {
        stream_cancel(slot.producer, slot.producer.continuation.key, F);
        clear_completion_trailers(slot.producer.continuation.metadata);
        if slot.retained_trailer_count > 0 {
            slot.retained_trailer_count = 0;
            slot.retained_headers.clear();
            slot.retained_fields.clear();
        }
        slot.active = false;
    }
    if slot.start.selected {
        var pending = Continuation<S> {
            key: TransferKey {
                owner: 0,
                slot: 0,
                connection_generation: 1,
                request_generation: 1,
            },
            state: slot.start.state,
            ..
        };
        slot.start.selected = false;
        cancel_continuation(pending, pending.key, F);
    }
}

fn finish_stream_connection<R, A, S, F, O>(driver: StreamDriver<R, A, S> & ,
    connection: Connection&, hooks: HookState&, outcome: TransferOutcome) {
        if connection.streamed_input && connection.reader.status != BodyStatus.Complete {
            connection.close_after_reply = true;
        }
        release_driver_error_doc(driver, driver.current, -1);
        release_driver_reproxy(driver, driver.current, -1);
        cancel_stream_slot(driver.slots[driver.current], F);
        finish_transfer(connection, driver, hooks, outcome, O);
        if outcome != TransferOutcome.Delivered {
            release_connection(connection);
        } else if connection.close_after_reply || connection.draining {
            close_after_transfer(connection);
        } else {
            reset_connection(connection);
        }
    }

fn connection_wire_write(connection: Connection&, cursor: WireCursor&, parts: WireParts, budget: i64) -> WireWrite {
    if connection.tls_session != 0 {
        return write_tls_wire(connection, cursor, parts, budget);
    }
    return write_wire(connection.socket, cursor, parts, budget);
}

fn stream_write_interest(connection: Connection&) -> i32 {
    return if connection.tls_operation == 2 {
        connection.tls_want
    } else {
        silly_transport::WRITE
    };
}

fn stream_socket_write<S>(slot: StreamSlot<S>&, connection: Connection&,
    head: u8[:], hooks: HookState&, budget: i64) -> WireWrite {
        if connection.head_sent < connection.head_bytes {
            var cursor = WireCursor {
                prefix_sent: connection.head_sent,
                ..
            };
            let result = connection_wire_write(connection, cursor, WireParts {
                prefix: head[..connection.head_bytes],
                ..
            }, budget);
            connection.head_sent = cursor.prefix_sent;
            if result.count > 0 {
                stream_commit(slot.producer, slot.producer.continuation.key);
            }
            return result;
        }
        if slot.ending {
            return connection_wire_write(connection, slot.cursor, WireParts {
                prefix: if slot.terminal_bytes > 0 {
                    head[..slot.terminal_bytes]
                } else {
                    "0\r\n\r\n"
                },
                ..
            }, budget);
        }
        if slot.compressor.active {
            return stream_write_compressed(slot, connection, hooks, budget);
        }
        return stream_write_chunk(slot, connection, hooks, budget);
    }

fn blocked_wire_write() -> WireWrite {
    return WireWrite {
        status: WireStatus.Blocked,
        ..
    };
}

fn start_stream_chunk<S>(slot: StreamSlot<S>&, length: i64) {
    if slot.chunk_started {
        return;
    }
    slot.prefix.clear();
    if slot.framing == ResponseFraming.Chunked {
        var prefix: u8[>..] = [];
        write_chunk_prefix(prefix, length, slot.prefix.cap);
        slot.prefix.append(prefix);
    }
    slot.cursor = WireCursor {
    };
    slot.chunk_started = true;
}

fn stream_throttled_write<S>(slot: StreamSlot<S>&, connection: Connection&, hooks: HookState&,
    payload: const u8[:], budget: i64) -> WireWrite {
        let parts = WireParts {
            prefix: slot.prefix,
            payload: payload,
            suffix: if slot.framing == ResponseFraming.Chunked {
                "\r\n"
            } else {
                ""
            },
        };
        let eff = h1_stream_write_budget(connection, hooks, slot.cursor, parts.prefix.len, parts.payload.len, budget);
        if eff <= 0 {
            return blocked_wire_write();
        }
        let before = slot.cursor;
        let result = connection_wire_write(connection, slot.cursor, parts, eff);
        account_access_payload(connection, before, slot.cursor);
        h1_stream_consume(connection, hooks, before.payload_sent, slot.cursor.payload_sent);
        return result;
    }

fn stream_write_compressed<S>(slot: StreamSlot<S>&, connection: Connection&, hooks: HookState&,
    budget: i64) -> WireWrite {
        if slot.compressor.out_sent >= slot.compressor.out_len {
            return blocked_wire_write();
        }
        start_stream_chunk(slot, slot.compressor.out_len);
        let result = stream_throttled_write(slot, connection, hooks, slot.compressor.out_buf[..slot.compressor.out_len],
            budget);
        if result.status == WireStatus.Complete {
            slot.compressor.out_len = 0;
            slot.compressor.out_sent = 0;
            slot.chunk_started = false;
        }
        return result;
    }

fn stream_write_chunk<S>(slot: StreamSlot<S>&, connection: Connection&, hooks: HookState&,
    budget: i64) -> WireWrite {
        let state .= slot.producer.continuation;
        if stream_pending_bytes(slot.producer) == 0 {
            return blocked_wire_write();
        }
        start_stream_chunk(slot, state.produced);
        let result = stream_throttled_write(slot, connection, hooks, state.chunk[..state.produced], budget);
        if result.status == WireStatus.Complete {
            if slot.fixed_remaining >= 0 {
                slot.fixed_remaining -= state.produced;
            }
            stream_acknowledge(slot.producer, state.key, state.produced);
            slot.chunk_started = false;
        }
        return result;
    }

fn service_stream<R, A, S, F, O>(driver: StreamDriver<R, A, S> & , connection: Connection&,
    buffers: ConnectionBuffers, options: ServerOptions, now: i64, events: i32) {
        let slot .= driver.slots[driver.current];
        let producer .= slot.producer;
        let expired = stream_timeout(slot, connection, options, now);
        if expired != TimeoutKind.None {
            connection.completion.timeout = expired;
            service_stream_report_timeout(connection, options, expired, producer.committed);
            if slot.input_enabled && !slot.input_ended && !producer.committed {
                fail_stream_input(slot, connection, now, F);
            } else {
                finish_stream_connection(driver, connection, buffers.hooks, TransferOutcome.Cancelled, F, O);
                return;
            }
        }
        if (events & (silly_transport::CLOSED | silly_transport::ERROR)) != 0 {
            report_request_failure(connection, error_destination(options), "write_error", false,
                connection.completion.status, RequestFailureCodes {
                });
            finish_stream_connection(driver, connection, buffers.hooks, TransferOutcome.Cancelled, F, O);
            return;
        }
        let was_writable = stream_wants_write(slot, connection);
        if connection.tls_operation != 2 {
            advance_stream_output(driver, connection, buffers, options, now, F);
            if !slot.active {
                return;
            }
        }
        if producer.render_error {
            report_request_failure(connection, error_destination(options), "producer_failure", true, 500,
                RequestFailureCodes {
                });
            release_driver_reproxy(driver, driver.current, -1);
            cancel_stream_slot(slot, F);
            render_stream_failure(connection, buffers, options, producer.continuation.failure);
            connection.active_ms = now;
            return;
        }
        if producer.close_required {
            report_request_failure(connection, error_destination(options), "producer_failure", true,
                connection.completion.status, RequestFailureCodes {
                });
            finish_stream_connection(driver, connection, buffers.hooks, TransferOutcome.Cancelled, F, O);
            return;
        }
        if connection.informational.sent == connection.informational.used
            && service_stream_commit(driver, connection, buffers, F, O) {
                return;
        }
        if !was_writable && stream_wants_write(slot, connection) {
            connection.active_ms = now;
        }
        service_stream_write(driver, connection, buffers, options, now, events, F, O);
    }

fn service_stream_write<R, A, S, F, O>(driver: StreamDriver<R, A, S> & , connection: Connection&,
    buffers: ConnectionBuffers, options: ServerOptions, now: i64, events: i32) {
        let slot .= driver.slots[driver.current];
        let producer .= slot.producer;
        if connection.informational.sent < connection.informational.used {
            if (events & stream_write_interest(connection)) != 0 {
                let interim = write_pending_informational(connection, options.work_bytes_per_turn);
                if interim.count > 0 {
                    connection.active_ms = now;
                }
                if interim.status == WireStatus.Failed || interim.status == WireStatus.InvalidState {
                    finish_stream_connection(driver, connection, buffers.hooks, TransferOutcome.Cancelled, F, O);
                }
            }
            return;
        }
        if !producer.commit_requested || (events & stream_write_interest(connection)) == 0
            || (connection.tls_operation == 1 && connection.tls_want == silly_transport::WRITE) {
                return;
        }
        let result = stream_socket_write(slot, connection, buffers.head, buffers.hooks, options.work_bytes_per_turn);
        connection.completion.wire_bytes += result.count;
        if result.count > 0 {
            if !connection.response_started {
                status_h1_phase(buffers.hooks.status_source, connection, StatusPhaseSample {
                    phase: 4,
                    ..
                });
            }
            connection.response_started = true;
            connection.active_ms = now;
        }
        if result.status == WireStatus.Failed || result.status == WireStatus.InvalidState {
            connection.completion.system_error = result.system_error;
            report_request_failure(connection, error_destination(options), "write_error", false,
                connection.completion.status, RequestFailureCodes {
                    system_error: result.system_error,
                    transport_code: connection.tls_failure_code,
                });
            finish_stream_connection(driver, connection, buffers.hooks, TransferOutcome.Cancelled, F, O);
        }
    }

fn service_stream_report_timeout(connection: Connection&, options: ServerOptions,
    expired: TimeoutKind, committed: bool) {
        report_request_failure(connection, error_destination(options),
            if expired == TimeoutKind.Write {
                "write_timeout"
            } else {
                "body_timeout"
            }, false,
            if committed {
                connection.completion.status
            } else {
                408
            }, RequestFailureCodes {
            });
    }

fn service_stream_commit<R, A, S, F, O>(driver: StreamDriver<R, A, S> & , connection: Connection&,
    buffers: ConnectionBuffers) -> bool {
        let slot .= driver.slots[driver.current];
        let producer .= slot.producer;
        let comp_done = !slot.compressor.active || (slot.compressor.finished
            && slot.compressor.out_sent == slot.compressor.out_len);
        if terminal(producer.continuation) && stream_pending_bytes(producer) == 0 && comp_done {
            close_stream_compressor(slot.compressor);
            producer.commit_requested = true;
            if connection.head_sent == connection.head_bytes {
                if slot.framing != ResponseFraming.Chunked || slot.ending {
                    if !slot.ending || slot.cursor.status == WireStatus.Complete {
                        finish_stream_connection(driver, connection, buffers.hooks, TransferOutcome.Delivered, F, O);
                        return true;
                    }
                } else {
                    let metadata .= producer.continuation.metadata;
                    if connection.slot >= 0 && connection.slot < buffers.hooks.access_telemetry.len
                        && ((connection.access_selection.fields & ACCESS_CAP_PROXY_ANY) != 0
                        || status_prometheus_active(buffers.hooks.status_source)) {
                            buffers.hooks.access_telemetry[connection.slot].proxy = metadata.proxy_telemetry;
                    }
                    if metadata.trailer_count > 0 || connection.timing_pending {
                        var ending: u8[>..] = [];
                        let error = write_response_trailer_end(ending,
                            metadata.header_fields[metadata.header_fields.len - metadata.trailer_count..],
                            metadata.header_bytes, buffers.head.len);
                        if error != ResponseError.None {
                            finish_stream_connection(driver, connection, buffers.hooks, TransferOutcome.Cancelled,
                                F, O);
                            return true;
                        }
                        if connection.timing_pending && connection.timing.len > 0 {
                            connection.timing_pending = false;
                            connection.timing[0].terminal_ms = timing_clock();
                            connection.timing[0].proxy = metadata.proxy_timing_completed;
                            let late = timing_late(connection.timing[0]);
                            if late.len > 0 && late.len + 17 <= buffers.head.len - ending.len
                                && metadata.header_fields.len + (if connection.timing_head_bytes > 0 {
                                    1
                                } else {
                                    0
                                }) < metadata.trailer_limit_count
                                && late.len + 13 <= metadata.trailer_limit_bytes
                                - metadata.header_bytes.len - connection.timing_head_bytes {
                                    ending.resize(ending.len - 2, 0);
                                    append_wire_field(ending, HeaderView {
                                        name: "Server-Timing",
                                        value: late,
                                    });
                                    ending.append("\r\n");
                                }
                        }
                        copy_server_bytes(buffers.head, ending);
                        slot.terminal_bytes = ending.len;
                    }
                    slot.ending = true;
                    slot.cursor = WireCursor {
                    };
                }
            }
        }
        return false;
    }

fn advance_stream_output<R, A, S, F>(driver: StreamDriver<R, A, S> & , connection: Connection&,
    buffers: ConnectionBuffers, options: ServerOptions, now: i64) {
        let slot .= driver.slots[driver.current];
        var offer = InformationalOffer {
            state: connection.informational,
            bytes: connection.informational_bytes,
            configured_fields: driver.lifecycle.plan.early_fields,
            configured_bytes: driver.lifecycle.plan.bytes,
            rewrite_early: header_rewrite_program(buffers.rewrite_plan, connection.rewrite_leaf,
                HeaderRewritePhase.Early),
        };
        let pending: InformationalOffer? = if slot.deferred {
            offer
        } else {
            null
        };
        if slot.deferred || !h1_stream_producer_paused(buffers.hooks, connection, now) {
            advance_stream_producer(slot, now, pending, F);
        }
        let producer .= slot.producer;
        if producer.render_error || producer.close_required {
            return;
        }
        if slot.deferred {
            if stream_pending_bytes(producer) != 0 || terminal(producer.continuation) {
                stream_failure_policy(producer);
                return;
            }
            if !producer.continuation.metadata.ready {
                return;
            }
            if intercept_h1_stream_reproxy(driver, slot, connection, buffers, options, F)
                != ReproxyStreamAction.PassThrough {
                    return;
            }
            if finalize_stream_head(driver, slot, connection, buffers) != ResponseError.None {
                stream_failure_policy(producer);
                return;
            }

            if slot.framing == ResponseFraming.None || slot.fixed_remaining == 0 {
                advance_stream_producer(slot, now, null, F);
            }
        }
        if slot.fixed_remaining >= 0 && (stream_pending_bytes(producer) > slot.fixed_remaining
            || (terminal(producer.continuation) && slot.fixed_remaining > 0)) {
                stream_failure_policy(producer);
                return;
        }
        if slot.compressor.active && slot.compressor.out_sent == slot.compressor.out_len
            && !slot.compressor.finished {
                if stream_pending_bytes(producer) > 0 {
                    let state .= producer.continuation;
                    let step = step_stream_compressor_input(
                        slot.compressor, state.chunk[..state.produced], false);
                    if !step.ok {
                        stream_failure_policy(producer);
                        return;
                    }
                    if step.chunk_fully_consumed {
                        stream_acknowledge(producer, state.key, state.produced);
                    }
                } else if producer.continuation.phase == ContinuationPhase.Completed {
                    if !step_stream_compressor_finish(slot.compressor) {
                        stream_failure_policy(producer);
                        return;
                    }
                }
        }
    }

fn advance_stream_producer<S, F>(slot: StreamSlot<S>&, now: i64, offer: InformationalOffer?) {
    let producer .= slot.producer;
    if !slot.deferred && (slot.framing == ResponseFraming.None
        || (slot.framing == ResponseFraming.Fixed && slot.fixed_remaining == 0)) {
            stream_cancel(producer, producer.continuation.key, F);
            producer.close_required = false;
            producer.commit_requested = true;
    } else if !slot.input_stepped && !slot.ending
        && (stream_pending_bytes(producer) == 0 || producer.duplex)
        && !terminal(producer.continuation) {
            stream_resume(producer, producer.continuation.key, StreamEvent.Ready, now, offer, F);
    }
}

fn render_stream_failure(connection: Connection&, buffers: ConnectionBuffers,
    options: ServerOptions, selected: StreamFailureResponse&) {
        if selected.selected {
            render_owned_stream_failure(selected, connection, buffers, options);
            return;
        }
        var failure = ResponseFailure {
            kind: ResponseFailureKind.HandlerFailure,
            error: ResponseError.Application,
            ..
        };
        if connection.completion.timeout != TimeoutKind.None {
            failure.kind = ResponseFailureKind.Timeout;
            failure.status = 408;
            failure.timeout = connection.completion.timeout;
        } else if connection.streamed_input && body_terminal(connection.reader.status)
            && connection.reader.status != BodyStatus.Complete {
                failure.kind = ResponseFailureKind.RequestBody;
                failure.status = body_status_code(connection.reader.status);
                failure.body_error = connection.reader.status;
        }
        render_reply(connection, buffers, options, ResponseWireOptions {
            http_minor: connection.http_minor,
            request_method: connection.completion.method,
            close: true,
            ..
        }, failure, default_response_error);
    }
