namespace silly_client;

import quill from "../../vendors/quill";
import silly from "../..";

import.errors;
import.native;
import.pool_scheduler;
import.request;
import.types;

fn start_client(options: ClientOptions = ClientOptions {
    }) -> ClientStartResult {
    let resolved = resolve_client_tls_options(options);
    if !resolved.ok {
        return ClientStartResult {
            ok: false,
            error: resolved.error,
            ..
        };
    }
    let tls_fields = pack_upstream_tls_fields(resolved.policy);
    let fields: i64[18] = [options.concurrency_max, options.queue_max,
        options.response_header_bytes_max, options.response_body_bytes_max,
        options.queue_timeout_ms, options.connect_timeout_ms, options.first_byte_timeout_ms,
        options.idle_timeout_ms, options.total_timeout_ms, options.poll_timeout_ms,
        options.request_header_bytes_max, options.request_body_bytes_max,
        tls_fields[0], tls_fields[1], tls_fields[2], tls_fields[3], tls_fields[4], tls_fields[5]];
    let result = silly_client_start(fields, resolved.policy.ca_file);
    var started = ClientStartResult {
        ok: result > 0,
        client: Client {
            epoch: if result > 0 {
                result
            } else {
                0
            }
        },
        error: if result < 0 {
            client_error(-result)
        } else {
            ClientError.None
        },
    };
    let logger = options.logger;
    if logger {
        started.client.logger = logger;
        started.client.has_logger = true;
    }
    return started;
}

fn submit(client: Client, url: u8[:]) -> ClientSubmitResult {
    return submit_request(client, url);
}

fn outbound_log(logger: const quill::Logger&, has_logger: bool, fields: i64[:], correlation: u8[:] = "") {
    if !has_logger || !quill::enabled(logger, quill::DEBUG) {
        return;
    }
    logger.debug("outbound attempt") {
        event =>
        event.int("status", fields[0]);
        event.int("error", fields[1]);
        event.int("phase", fields[2]);
        event.int("status_code", fields[3]);
        event.int("redirect_hop", fields[4]);
        if correlation.len > 0 {
            event.text("correlation", correlation);
        }
    }
}

fn outbound_failure(client: Client, error: i64, hops: i64, correlation: u8[:]) {
    if !client.has_logger || !quill::enabled(client.logger, quill::DEBUG) {
        return;
    }
    let fields: i64[5] = [3, error, 0, 0, hops];
    outbound_log(client.logger, true, fields, correlation);
}

fn claim_outbound(epoch: i64, token: i64, cancel: bool, logger: const quill::Logger&, has_logger: bool) -> bool {
    if !has_logger || !quill::enabled(logger, quill::DEBUG) {
        return silly_client_log_discard(epoch, token, if cancel {
                1
            } else {
                0
            }) > 0;
    }
    var fields: i64[5] = [0; 5];
    var correlation: u8[128] = [0; 128];
    let claimed = silly_client_log_claim(epoch, token, if cancel {
            1
        } else {
            0
        }, fields, correlation);
    if claimed <= 0 {
        return false;
    }
    outbound_log(logger, has_logger, fields, correlation[..claimed - 1]);
    return true;
}

fn snapshot(request: ClientRequest) -> ClientSnapshot {
    if request.pool_owned {
        service_pool_selection(request.epoch);
    }
    var fields: i64[10] = [0; 10];
    let result = silly_client_poll(request.epoch, request.token, fields);
    return snapshot_result(request, fields, result);
}

fn snapshot(request: ClientRequest, capture_timing: bool) -> ClientSnapshot {
    if !capture_timing {
        return snapshot(request);
    }
    if request.pool_owned {
        service_pool_selection(request.epoch);
    }
    var fields: i64[15] = [0; 15];
    let result = silly_client_poll(request.epoch, request.token, fields);
    return snapshot_result(request, fields, result);
}

fn snapshot_result(request: ClientRequest, fields: i64[:], result: i64) -> ClientSnapshot {
    if result < 0 {
        return ClientSnapshot {
            ok: false,
            error: client_error(-result),
            ..
        };
    }
    if fields[0] >= 2 && !request.proxy_owned {
        claim_outbound(request.epoch, request.token, false, request.logger, request.has_logger);
    }
    return ClientSnapshot {
        ok: true,
        status: match fields[0] {
            0 => ClientStatus.Queued,
            1 => ClientStatus.Active,
            2 => ClientStatus.Complete,
            _ => ClientStatus.Failed,
        },
        error: client_error(fields[1]),
        phase: match fields[2] {
            0 => ClientPhase.Queue,
            1 => ClientPhase.Connect,
            2 => ClientPhase.Response,
            3 => ClientPhase.Body,
            5 => ClientPhase.Upload,
            _ => ClientPhase.Complete,
        },
        native_code: fields[3],
        status_code: fields[4] as i32,
        pending_bytes: fields[5],
        received_bytes: fields[6],
        new_connections: fields[7],
        pauses: fields[8],
        informational_pending: fields[9],
        proxy_timing: silly::ProxyTimingFacts {
            start_ms: if fields.len >= 15 {
                fields[10]
            } else {
                -1
            },
            ready_ms: if fields.len >= 15 {
                fields[11]
            } else {
                -1
            },
            sent_ms: if fields.len >= 15 {
                fields[12]
            } else {
                -1
            },
            response_ms: if fields.len >= 15 {
                fields[13]
            } else {
                -1
            },
            complete_ms: if fields.len >= 15 {
                fields[14]
            } else {
                -1
            },
        },
    };
}

fn read(request: ClientRequest, output: u8[:]) -> ClientReadResult {
    return client_read_result(silly_client_read(request.epoch, request.token, output));
}

fn headers(request: ClientRequest, output: u8[:]) -> ClientReadResult {
    return client_read_result(silly_client_headers(request.epoch, request.token, output));
}

fn client_read_result(result: i64) -> ClientReadResult {
    return ClientReadResult {
        ok: result >= 0,
        count: if result >= 0 {
            result
        } else {
            0
        },
        error: if result < 0 {
            client_error(-result)
        } else {
            ClientError.None
        },
    };
}

fn cancel(request: ClientRequest) -> ClientOperation {
    return client_operation(silly_client_cancel(request.epoch, request.token));
}

fn release(request: ClientRequest&) -> ClientOperation {
    var code = silly_client_release(request.epoch, request.token);
    if code == -16 {
        claim_outbound(request.epoch, request.token, false, request.logger, request.has_logger);
        code = silly_client_release(request.epoch, request.token);
    }
    if code == -13 && request.proxy_owned {
        claim_outbound(request.epoch, request.token, false, request.logger, request.has_logger);
        silly_client_abandon(request.epoch, request.token);
    }
    let result = client_operation(code);
    if result.ok {
        request = ClientRequest {
        };
    }
    return result;
}

fn wake_descriptor(client: Client) -> i32 {
    let result = silly_client_wake_fd(client.epoch);
    return if result >= 0 {
        result as i32
    } else {
        -1
    };
}

fn drain_wake(client: Client) -> ClientOperation {
    return client_operation(silly_client_drain(client.epoch));
}

fn stop_client(client: Client) -> ClientOperation {
    return client_operation(silly_client_stop(client.epoch));
}

fn finish_client(client: Client&) -> ClientFinishResult {
    let ready = silly_client_finished_worker(client.epoch);
    if ready == 1 {
        while claim_outbound(client.epoch, 0, false, client.logger, client.has_logger) {
        }
    }
    let result = if ready == 1 {
        silly_client_finish(client.epoch)
    } else {
        ready
    };
    if result == 1 {
        client = Client {
        };
    }
    return ClientFinishResult {
        complete: result == 1,
        error: if result < 0 {
            client_error(-result)
        } else {
            ClientError.None
        },
    };
}

fn client_operation(result: i64) -> ClientOperation {
    return ClientOperation {
        ok: result >= 0,
        error: if result < 0 {
            client_error(-result)
        } else {
            ClientError.None
        },
    };
}

fn abandon(request: ClientRequest&) -> ClientOperation {
    if request.token == 0 {
        return ClientOperation {
            ok: true,
            ..
        };
    }
    claim_outbound(request.epoch, request.token, true, request.logger, request.has_logger);
    let result = client_operation(silly_client_abandon(request.epoch, request.token));
    if result.ok || result.error == ClientError.Stale {
        request = ClientRequest {
        };
    }
    return result;
}

fn upstream_tls_stats(client: Client) -> UpstreamTlsStatsResult {
    var fields: i64[6] = [0; 6];
    let result = silly_client_upstream_tls_stats(client.epoch, fields);
    if result < 0 {
        return UpstreamTlsStatsResult {
            ok: false,
            error: client_error(-result),
            ..
        };
    }
    return UpstreamTlsStatsResult {
        ok: true,
        stats: UpstreamTlsStats {
            cache_lookups: fields[0],
            cache_hits: fields[1],
            cache_misses: fields[2],
            cache_evictions: fields[3],
            cache_expiries: fields[4],
            entries_live: fields[5],
        },
        error: ClientError.None,
    };
}
