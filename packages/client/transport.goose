namespace silly_client;

import quill from "../../vendors/quill";
import silly from "../..";

import .errors;
import .expect_policy;
import .http2_policy;
import .native;
import .pool_scheduler;
import .request;
import .types;

fn start_client_native(options: ClientOptions, tls_fields: i64[:], h2_fields: i64[:],
    resolved_expect: UpstreamExpect, ca_file: u8[:]) -> i64 {
        if resolved_expect != UpstreamExpect.Off
            || options.expect_timeout_ms != DEFAULT_EXPECT_TIMEOUT_MS {
                let fields: i64[23] = [options.concurrency_max, options.queue_max,
                    options.response_header_bytes_max, options.response_body_bytes_max,
                    options.queue_timeout_ms, options.connect_timeout_ms, options.first_byte_timeout_ms,
                    options.idle_timeout_ms, options.total_timeout_ms, options.poll_timeout_ms,
                    options.request_header_bytes_max, options.request_body_bytes_max,
                    tls_fields[0], tls_fields[1], tls_fields[2], tls_fields[3], tls_fields[4], tls_fields[5],
                    h2_fields[0], h2_fields[1], h2_fields[2],
                    pack_client_expect_code(resolved_expect), options.expect_timeout_ms];
                return silly_client_start(fields, ca_file);
        }
        let fields: i64[21] = [options.concurrency_max, options.queue_max,
            options.response_header_bytes_max, options.response_body_bytes_max,
            options.queue_timeout_ms, options.connect_timeout_ms, options.first_byte_timeout_ms,
            options.idle_timeout_ms, options.total_timeout_ms, options.poll_timeout_ms,
            options.request_header_bytes_max, options.request_body_bytes_max,
            tls_fields[0], tls_fields[1], tls_fields[2], tls_fields[3], tls_fields[4], tls_fields[5],
            h2_fields[0], h2_fields[1], h2_fields[2]];
        return silly_client_start(fields, ca_file);
    }

fn start_client_error(error: ClientError) -> ClientStartResult {
    return ClientStartResult {
        ok: false,
        error: error,
        ..
    };
}

fn start_client(options: ClientOptions = ClientOptions {
}) -> ClientStartResult {
    let resolved = resolve_client_tls_options(options);
    if !resolved.ok {
        return start_client_error(resolved.error);
    }
    let resolved_http2 = resolve_client_http2_options(options.http2);
    if !resolved_http2.ok {
        return start_client_error(resolved_http2.error);
    }
    let resolved_http3 = resolve_client_http3_options(options.http3);
    if !resolved_http3.ok {
        return start_client_error(resolved_http3.error);
    }
    if resolved_http3.policy.ratio > 0 && silly_client_http3_supported() <= 0 {
        return start_client_error(ClientError.Unsupported);
    }
    if !valid_expect_timeout(options.expect_timeout_ms, false) {
        return start_client_error(ClientError.Invalid);
    }
    let resolved_expect = resolve_client_expect(options.expect);
    let tls_fields = pack_upstream_tls_fields(resolved.policy);
    let h2_fields = pack_resolved_http2_fields(resolved_http2.policy);
    let result = start_client_native(options, tls_fields, h2_fields, resolved_expect, resolved.policy.ca_file);
    var started = ClientStartResult {
        ok: result > 0,
        client: Client {
            epoch: if result > 0 {
                result
            } else {
                0
            },
            expect_default: resolved_expect,
            ..
        },
        error: if result < 0 {
            client_error(-result)
        } else {
            ClientError.None
        },
    };
    if result > 0 {
        let verify = if resolved.policy.verify_peer != UpstreamTlsVerify.Skip {
            1
        } else {
            0
        };
        h3_start_client(result, resolved_http3.policy, verify, resolved.policy.ca_file);
    }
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
    if (request.token & H3_TOKEN_BIT) != 0 {
        return h3_snapshot(request, false);
    }
    if request.pool_owned {
        service_pool_selection(request.epoch);
    }
    var fields: i64[17] = [0; 17];
    let result = silly_client_poll(request.epoch, request.token, fields);
    return snapshot_result(request, fields, result);
}

fn snapshot(request: ClientRequest, capture_timing: bool) -> ClientSnapshot {
    if (request.token & H3_TOKEN_BIT) != 0 {
        return h3_snapshot(request, capture_timing);
    }
    if !capture_timing {
        return snapshot(request);
    }
    if request.pool_owned {
        service_pool_selection(request.epoch);
    }
    var fields: i64[17] = [0; 17];
    let result = silly_client_poll(request.epoch, request.token, fields);
    return snapshot_result(request, fields, result);
}

fn snapshot_proxy_timing(fields: i64[:]) -> silly::ProxyTimingFacts {
    if fields.len < 15 {
        return silly::ProxyTimingFacts {
            start_ms: -1,
            ready_ms: -1,
            sent_ms: -1,
            response_ms: -1,
            complete_ms: -1,
        };
    }
    return silly::ProxyTimingFacts {
        start_ms: fields[10],
        ready_ms: fields[11],
        sent_ms: fields[12],
        response_ms: fields[13],
        complete_ms: fields[14],
    };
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
        http_version: if fields.len >= 16 {
            client_http_version_from_code(fields[15])
        } else {
            ClientHttpVersion.Unknown
        },
        expect_state: if fields.len >= 17 {
            expect_upload_state(fields[16])
        } else {
            ExpectUploadState.None
        },
        proxy_timing: snapshot_proxy_timing(fields),
    };
}

fn read(request: ClientRequest, output: u8[:]) -> ClientReadResult {
    if (request.token & H3_TOKEN_BIT) != 0 {
        return h3_read(request, output);
    }
    return client_read_result(silly_client_read(request.epoch, request.token, output));
}

fn headers(request: ClientRequest, output: u8[:]) -> ClientReadResult {
    if (request.token & H3_TOKEN_BIT) != 0 {
        return h3_headers(request, output);
    }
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
    if (request.token & H3_TOKEN_BIT) != 0 {
        return h3_cancel(request);
    }
    return client_operation(silly_client_cancel(request.epoch, request.token));
}

fn release(request: ClientRequest&) -> ClientOperation {
    if (request.token & H3_TOKEN_BIT) != 0 {
        return h3_release(request);
    }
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
    h3_stop_client(client.epoch);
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
        h3_finish_client(client.epoch);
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
    if (request.token & H3_TOKEN_BIT) != 0 {
        return h3_abandon(request);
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

fn register_quic_client_provider(ops: i64) -> i64 {
    return silly_client_quic_register(ops);
}

fn upstream_http2_supported() -> bool {
    return silly_client_http2_supported() > 0;
}

fn upstream_http2_stats(client: Client) -> UpstreamHttp2StatsResult {
    var fields: i64[6] = [0; 6];
    let result = silly_client_upstream_http2_stats(client.epoch, fields);
    if result < 0 {
        return UpstreamHttp2StatsResult {
            ok: false,
            error: client_error(-result),
            ..
        };
    }
    return UpstreamHttp2StatsResult {
        ok: true,
        stats: UpstreamHttp2Stats {
            sessions_live: fields[0],
            sessions_created: fields[1],
            streams_multiplexed: fields[2],
            h2_requests: fields[3],
            h1_fallbacks: fields[4],
            session_overflows: fields[5],
        },
        error: ClientError.None,
    };
}

fn contains_bytes(haystack: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 || haystack.len < needle.len {
        return false;
    }
    var i: i64 = 0;
    while i <= haystack.len - needle.len {
        if haystack[i..(i + needle.len)] == needle {
            return true;
        }
        i = i + 1;
    }
    return false;
}

fn resolve_cipher_bits(cipher: const u8[:]) -> i64 {
    if cipher.len == 0 {
        return 0;
    }
    if contains_bytes(cipher, "256") || contains_bytes(cipher, "CHACHA20") {
        return 256;
    }
    if contains_bytes(cipher, "128") {
        return 128;
    }
    if contains_bytes(cipher, "3DES") || contains_bytes(cipher, "DES-CBC3") {
        return 168;
    }
    return 0;
}

recursive fn proxy_telemetry(request: ClientRequest, out_text: u8[:]) -> ClientProxyTelemetry {
    if (request.token & H3_TOKEN_BIT) != 0 {
        return h3_proxy_telemetry(request, out_text);
    }
    var out_i64: i64[8] = [0; 8];
    let rc = silly_client_proxy_telemetry(request.epoch, request.token, out_i64, out_text);
    if rc <= 0 {
        return ClientProxyTelemetry {
            ok: false,
            ..
        };
    }
    let cap = out_text.len;
    let proto_len = if out_i64[5] >= 0 && out_i64[5] <= cap { out_i64[5] } else { 0 };
    let rem = cap - proto_len;
    let cipher_len = if out_i64[6] >= 0 && out_i64[6] <= rem { out_i64[6] } else { 0 };
    let proto = out_text[0..proto_len];
    let cipher = out_text[proto_len..(proto_len + cipher_len)];
    return ClientProxyTelemetry {
        ok: true,
        capture_bytes: (out_i64[7] & 1) != 0,
        capture_tls: (out_i64[7] & 2) != 0,
        req_header_bytes: out_i64[0],
        req_body_bytes: out_i64[1],
        resp_header_bytes: out_i64[2],
        resp_body_bytes: out_i64[3],
        tls_session_reused: out_i64[4] != 0,
        tls_protocol: proto,
        tls_cipher: cipher,
        tls_cipher_bits: resolve_cipher_bits(cipher),
    };
}
