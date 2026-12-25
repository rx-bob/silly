namespace silly;

import std;

import src.observability.status.counters;
import src.response.response_errors;
import src.routing.reproxy.reproxy_types;
import src.server.policy.server_request_errors;
import src.streaming.core.continuation;
import src.streaming.core.stream;
import src.streaming.core.stream_contract;
import src.streaming.core.stream_driver;

fn stream_wants_input<S>(slot: StreamSlot<S>&) -> bool {
    return slot.input_enabled && !slot.input_failed
        && (slot.producer.continuation.phase == ContinuationPhase.Waiting
        || (slot.producer.duplex && slot.producer.continuation.phase == ContinuationPhase.Pending))
        && input_wake(slot.producer.continuation.wake);
}

fn stream_tls_input_pending(connection: Connection&) -> bool {
    return connection.tls_session != 0 && connection.tls_operation == 0
        && silly_transport::silly_native_tls_pending(connection.tls_provider, connection.tls_session) > 0;
}

fn stream_input_ready<S>(slot: StreamSlot<S>&, connection: Connection&) -> bool {
    return connection.tls_operation != 2 && stream_wants_input(slot) && (stream_tls_input_pending(connection)
        || connection.staged_read < connection.staged_bytes
        || body_terminal(connection.reader.status) || slot.input_eof || slot.input_ended);
}

fn fail_stream_input<S, F>(slot: StreamSlot<S>&, connection: Connection&, now: i64) {
    if slot.input_failed {
        return;
    }
    let wanted = stream_wants_input(slot);
    slot.input_failed = true;
    connection.close_after_reply = true;
    let producer .= slot.producer;
    if wanted {
        stream_resume(producer, producer.continuation.key, StreamEvent.InputFailed {
            reason: StreamError.Input,
        }, now, F);
        slot.input_stepped = true;
    }
    if !terminal(producer.continuation) {
        stream_fail(producer, producer.continuation.key, StreamError.Input, F);
    } else {
        stream_failure_policy(producer);
    }
}

struct StreamInputTurn {
    now: i64,
    events: i32,
    offer: InformationalOffer?,
    capture: ReproxySlot? = null,
}

fn read_stream_input<S, F>(slot: StreamSlot<S>&, connection: Connection&,
    buffers: ConnectionBuffers, options: ServerOptions, turn: StreamInputTurn) {
        if !stream_wants_input(slot) {
            return;
        }
        if slot.input_ended {
            stream_fail(slot.producer, slot.producer.continuation.key, StreamError.InvalidStep, F);
            return;
        }
        if connection.reader.status == BodyStatus.Complete {
            status_h1_phase(buffers.hooks.status_source, connection, StatusPhaseSample {
                phase: 2,
                stamp: if connection.timing.len > 0 {
                    connection.timing[0].body_ms
                } else {
                    -1
                },
                ..
            });
            slot.input_ended = true;
            slot.input_stepped = true;
            stream_resume(slot.producer, slot.producer.continuation.key, StreamEvent.InputEnd, turn.now, turn.offer, F);
            return;
        }
        if connection.staged_read == connection.staged_bytes && !slot.input_eof {
            let interest = if connection.tls_operation == 1 {
                connection.tls_want
            } else {
                silly_transport::READ
            };
            if (turn.events & (interest | silly_transport::CLOSED)) == 0 && !stream_tls_input_pending(connection) {
                return;
            }
            let read = connection_read(connection, buffers.staging);
            if read.status == silly_transport::IoStatus.Ready {
                connection.staged_read = 0;
                connection.staged_bytes = read.count;
                connection.staged_ms = turn.now;
                connection.received_bytes += read.count;
                if read.count > 0 {
                    connection.active_ms = turn.now;
                }
            } else if read.status == silly_transport::IoStatus.Closed {
                slot.input_eof = true;
                connection.close_after_reply = true;
            } else if read.status != silly_transport::IoStatus.WouldBlock
                && read.status != silly_transport::IoStatus.Interrupted {
                    connection.completion.system_error = read.error;
                    report_request_failure(connection, error_destination(options), "read_error", false,
                        connection.completion.status, RequestFailureCodes {
                            system_error: read.error,
                            transport_code: connection.tls_failure_code,
                        });
                    slot.input_eof = true;
            }
        }
        decode_stream_input(slot, connection, buffers, options, turn, F);
    }

fn decode_stream_input<S, F>(slot: StreamSlot<S>&, connection: Connection&,
    buffers: ConnectionBuffers, options: ServerOptions, turn: StreamInputTurn) {
        let now = turn.now;
        let offer = turn.offer;
        var decoded: u8[4096] = [0; 4096];
        let capacity = min(decoded.len, slot.producer.limits.pending_bytes_max);
        let result = read_body(connection.reader,
            buffers.staging[connection.staged_read..connection.staged_bytes],
            decoded[..capacity], options.work_bytes_per_turn);
        connection.staged_read += result.consumed;
        if result.status == BodyStatus.Complete {
            if connection.timing.len > 0 && connection.response_policy.server_timing != ServerTiming.Off
                && connection.timing[0].body_ms < 0 {
                    connection.timing[0].body_ms = now;
            }
            status_h1_phase(buffers.hooks.status_source, connection, StatusPhaseSample {
                phase: 2,
                stamp: if connection.timing.len > 0 {
                    connection.timing[0].body_ms
                } else {
                    -1
                },
                ..
            });
        }
        if body_terminal(result.status) && result.status != BodyStatus.Complete {
            var failure = ResponseFailure {
                kind: ResponseFailureKind.RequestBody,
                status: body_status_code(result.status),
                body_error: result.status,
                ..
            };
            status_generated(buffers.hooks.status_source, failure.status);
            report_response_failure(connection, error_destination(options), failure);
            fail_stream_input(slot, connection, now, F);
            return;
        }
        if result.produced > 0 {
            let cap = turn.capture;
            if cap && !cap.replay_body_overflow {
                if result.produced > REPROXY_REPLAY_BODY_MAX - cap.replay_body_len {
                    cap.replay_body_overflow = true;
                } else {
                    for i in result.produced {
                        cap.replay_body[cap.replay_body_len + i] = decoded[i];
                    }
                    cap.replay_body_len += result.produced;
                }
            }
            slot.input_stepped = true;
            stream_resume(slot.producer, slot.producer.continuation.key, StreamEvent.Input {
                bytes: decoded[..result.produced],
            }, now, offer, F);
        } else if slot.input_eof && connection.staged_read == connection.staged_bytes
            && connection.reader.status != BodyStatus.Complete {
                finish_body(connection.reader);
                var failure = ResponseFailure {
                    kind: ResponseFailureKind.RequestBody,
                    status: body_status_code(connection.reader.status),
                    body_error: connection.reader.status,
                    ..
                };
                status_generated(buffers.hooks.status_source, failure.status);
                report_response_failure(connection, error_destination(options), failure);
                fail_stream_input(slot, connection, now, F);
        } else if connection.reader.status == BodyStatus.Complete {
            slot.input_ended = true;
            slot.input_stepped = true;
            stream_resume(slot.producer, slot.producer.continuation.key, StreamEvent.InputEnd, now, offer, F);
        }
    }
