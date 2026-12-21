namespace silly_client;

import .h3.client_codec;
import .h3.pool_bridge;
import .h3.session_pool;
import .h3.transport;
import .h3_slot_meta;
import .native;
import .request;
import .response;
import .transport;
import .types;
import transport;

fn h3_submit_store_request(
    idx: i64,
    slot_idx: i64,
    sess_id: i64,
    options: RequestOptions,
    req_hdrs: u8[:],
    capture_proxy_timing: bool = false,
    capture_proxy_bytes: bool = false,
    capture_proxy_tls: bool = false,
) {
    var rslot = h3_session_pool::H3RequestSlot {
        active: true,
        session_id: sess_id,
        upload_stream_mode: options.body_mode == ClientBodyMode.Stream,
        capture_proxy_timing: capture_proxy_timing,
        capture_proxy_bytes: capture_proxy_bytes,
        capture_proxy_tls: capture_proxy_tls,
        timing_start_ms: if capture_proxy_timing { silly::timing_clock() } else { -1 },
    };
    if req_hdrs.len <= 16384 {
        rslot.req_headers.append(req_hdrs);
    }
    if options.body_mode == ClientBodyMode.Buffered
        && options.body.len > 0
        && options.body.len <= 16384 {
            rslot.req_body.append(options.body);
    }
    g_h3_clients[idx].rt.reqs[slot_idx] = rslot;
}

fn h3_submit_open_or_reuse(
    idx: i64,
    pool_id: i64,
    member: i64,
    target: h3_session_pool::H3ResolvedTarget,
    options: RequestOptions,
    now_ms: i64,
) -> h3_session_pool::H3AcquireResult {
    let verify_peer: i64 = match options.tls.verify_peer {
        Skip => 0,
        Verify => 1,
        Inherit => g_h3_clients[idx].verify_peer,
    };
    let ca_file = if options.tls.ca_file.len > 0 {
        options.tls.ca_file
    } else {
        g_h3_clients[idx].ca_file[..]
    };
    let ecn = match options.http3.ecn {
        On => true,
        Off => false,
        Inherit => g_h3_clients[idx].policy.ecn,
    };
    let max_streams = if options.http3.max_concurrent_streams > 0 {
        options.http3.max_concurrent_streams
    } else {
        g_h3_clients[idx].policy.max_concurrent_streams
    };
    let key = h3_session_pool::h3_partition_key_new(
        pool_id, member, target.authority[..], verify_peer != 0,
        h3_session_pool::h3_ca_hash(ca_file), ecn);
    let acq = h3_session_pool::h3_session_acquire(
        g_h3_clients[idx].rt.table, key, max_streams, false, now_ms);
    g_h3_clients[idx].rt.table = acq.table;
    if !acq.ok || acq.reused {
        return acq;
    }
    let open_p = h3_session_pool::H3OpenSessionParams {
        verify_peer: verify_peer,
        ca_file: ca_file,
        ecn: ecn,
        now_ms: now_ms,
    };
    if !h3_session_pool::h3_open_session(g_h3_clients[idx].rt, acq.slot_id, target, open_p) {
        g_h3_clients[idx].rt.table = h3_session_pool::h3_session_release(
            g_h3_clients[idx].rt.table, acq.slot_id, false, 0, now_ms);
        return h3_session_pool::H3AcquireResult {
            ok: false,
            slot_id: -2,
            reused: false,
            overflowed: false,
            table: g_h3_clients[idx].rt.table,
        };
    }
    return acq;
}

fn h3_submit_ok_result(client: Client, pool_id: i64, slot_idx: i64, hops: i64) -> ClientSubmitResult {
    return ClientSubmitResult {
        ok: true,
        request: ClientRequest {
            pool_owned: pool_id != 0,
            epoch: client.epoch,
            token: slot_idx | H3_TOKEN_BIT,
            redirect_hops: hops,
            logger: client.logger,
            has_logger: client.has_logger,
            proxy_owned: client.proxy_owned,
        },
        error: ClientError.None,
    };
}

fn h3_submit(
    client: Client,
    url: u8[:],
    options: RequestOptions,
    headers: u8[:],
    admission: NativeSubmitOptions
) -> ClientSubmitResult {
    silly_client_quic_lock();
    let idx = h3_find_client(client.epoch);
    if idx < 0 {
        silly_client_quic_unlock();
        return h3_submit_error(ClientError.Invalid);
    }
    var target_url: u8[..2048] = [];
    var lease = h3_session_pool::h3_pool_lease_new(client.epoch, admission.pool);
    var member: i64 = 0;
    if admission.pool != 0 {
        if !h3_session_pool::h3_pool_reserve(lease, target_url) {
            silly_client_quic_unlock();
            return h3_submit_error(ClientError.Invalid);
        }
        member = lease.fields[0];
        h3_session_pool::h3_join_pool_url(target_url, url);
    } else if url.len <= 2048 {
        target_url.append(url);
    }
    let target = h3_session_pool::h3_parse_target(target_url[..]);
    let slot_idx = h3_find_free_request_slot(idx);
    if !target.ok || slot_idx < 0 {
        h3_session_pool::h3_pool_finish(lease, 1);
        silly_client_quic_unlock();
        return h3_submit_error(if !target.ok {
            ClientError.Invalid
        } else {
            ClientError.Limit
        });
    }
    let now_ms = silly_transport::monotonic_ms().count;
    let acq = h3_submit_open_or_reuse(idx, admission.pool, member, target, options, now_ms);
    if !acq.ok {
        h3_session_pool::h3_pool_finish(lease, 1);
        silly_client_quic_unlock();
        return h3_submit_error(if acq.slot_id == -2 {
            ClientError.Protocol
        } else {
            ClientError.Limit
        });
    }
    var req_hdrs: u8[>..] = [];
    let _ = h3_session_pool::h3_encode_request_headers(
        options.method, target.authority[..], target.path[..], headers, req_hdrs);
    h3_submit_store_request(idx, slot_idx, acq.slot_id, options, req_hdrs[..],
        admission.capture_proxy_timing, admission.capture_proxy_bytes,
        admission.capture_proxy_tls);
    h3_save_meta(
        g_h3_clients[idx].meta[slot_idx], client, target_url[..], options,
        H3SaveMetaAdmission {
            headers: headers,
            admission: admission,
            lease: lease
        });
    if admission.pool != 0 {
        g_h3_clients[idx].meta[slot_idx].pool_granted = h3_session_pool::h3_pool_grant(
            g_h3_clients[idx].meta[slot_idx].lease);
    }
    g_h3_clients[idx].rt.stats.requests_started += 1;
    h3_session_pool::h3_drive_io(g_h3_clients[idx].rt, now_ms);
    silly_client_quic_unlock();
    return h3_submit_ok_result(client, admission.pool, slot_idx, admission.hops);
}

recursive fn h3_snapshot(request: ClientRequest, capture_timing: bool) -> ClientSnapshot {
    let delegated = h3_delegated_request(request);
    if delegated.token != 0 {
        var fields: i64[17] = [0; 17];
        return snapshot_result(delegated, fields, silly_client_poll(delegated.epoch, delegated.token, fields));
    }
    silly_client_quic_lock();
    let idx = h3_find_client(request.epoch);
    let slot_idx = h3_slot_index(request.token);
    if idx < 0 || slot_idx < 0 || slot_idx >= H3_MAX_REQUESTS || !g_h3_clients[idx].rt.reqs[slot_idx].active {
        silly_client_quic_unlock();
        return ClientSnapshot {
            ok: false,
            error: ClientError.Invalid,
            ..
        };
    }
    h3_session_pool::h3_drive_io(g_h3_clients[idx].rt, silly_transport::monotonic_ms().count);
    if g_h3_clients[idx].rt.reqs[slot_idx].needs_fallback {
        let nat_tok = h3_delegate_fallback(idx, slot_idx);
        silly_client_quic_unlock();
        if nat_tok > 0 {
            let del = ClientRequest {
                pool_owned: request.pool_owned,
                epoch: request.epoch,
                token: nat_tok,
                redirect_hops: request.redirect_hops,
                logger: request.logger,
                has_logger: request.has_logger,
                proxy_owned: request.proxy_owned,
            };
            var fields: i64[17] = [0; 17];
            return snapshot_result(del, fields, silly_client_poll(del.epoch, del.token, fields));
        }
        return ClientSnapshot {
            ok: false,
            error: ClientError.Protocol,
            ..
        };
    }
    var snap = h3_snapshot_from_slot(g_h3_clients[idx].rt.reqs[slot_idx]);
    if capture_timing {
        let r .= g_h3_clients[idx].rt.reqs[slot_idx];
        snap.proxy_timing = silly::ProxyTimingFacts {
            start_ms: r.timing_start_ms,
            ready_ms: r.timing_ready_ms,
            sent_ms: r.timing_sent_ms,
            response_ms: r.timing_response_ms,
            complete_ms: r.timing_complete_ms,
        };
    }
    silly_client_quic_unlock();
    return snap;
}

recursive fn h3_read(request: ClientRequest, output: u8[:]) -> ClientReadResult {
    let delegated = h3_delegated_request(request);
    if delegated.token != 0 {
        return client_read_result(silly_client_read(delegated.epoch, delegated.token, output));
    }
    silly_client_quic_lock();
    let idx = h3_find_client(request.epoch);
    let slot_idx = h3_slot_index(request.token);
    if idx < 0 || slot_idx < 0 || slot_idx >= H3_MAX_REQUESTS || !g_h3_clients[idx].rt.reqs[slot_idx].active {
        silly_client_quic_unlock();
        return ClientReadResult {
            ok: false,
            error: ClientError.Invalid,
            ..
        };
    }
    h3_session_pool::h3_drive_io(g_h3_clients[idx].rt, silly_transport::monotonic_ms().count);
    let off = g_h3_clients[idx].rt.reqs[slot_idx].read_offset;
    let total = g_h3_clients[idx].rt.reqs[slot_idx].resp_body.len;
    var copied: i64 = 0;
    if off < total && output.len > 0 {
        copied = total - off;
        if copied > output.len {
            copied = output.len;
        }
        for i in 0..copied {
            output[i] = g_h3_clients[idx].rt.reqs[slot_idx].resp_body[off + i];
        }
        g_h3_clients[idx].rt.reqs[slot_idx].read_offset += copied;
    }
    silly_client_quic_unlock();
    return ClientReadResult {
        ok: true,
        count: copied,
        error: ClientError.None
    };
}

recursive fn h3_headers(request: ClientRequest, output: u8[:]) -> ClientReadResult {
    let delegated = h3_delegated_request(request);
    if delegated.token != 0 {
        return client_read_result(silly_client_headers(delegated.epoch, delegated.token, output));
    }
    silly_client_quic_lock();
    let idx = h3_find_client(request.epoch);
    let slot_idx = h3_slot_index(request.token);
    if idx < 0 || slot_idx < 0 || slot_idx >= H3_MAX_REQUESTS || !g_h3_clients[idx].rt.reqs[slot_idx].active {
        silly_client_quic_unlock();
        return ClientReadResult {
            ok: false,
            error: ClientError.Invalid,
            ..
        };
    }
    let len = g_h3_clients[idx].rt.reqs[slot_idx].resp_headers.len;
    let n = if len < output.len {
        len
    } else {
        output.len
    };
    for i in 0..n {
        output[i] = g_h3_clients[idx].rt.reqs[slot_idx].resp_headers[i];
    }
    silly_client_quic_unlock();
    return ClientReadResult {
        ok: true,
        count: n,
        error: ClientError.None
    };
}

recursive fn h3_response(request: ClientRequest) -> ClientResponse {
    let delegated = h3_delegated_request(request);
    if delegated.token != 0 {
        return response(delegated);
    }
    silly_client_quic_lock();
    let idx = h3_find_client(request.epoch);
    let slot_idx = h3_slot_index(request.token);
    if idx < 0 || slot_idx < 0 || slot_idx >= H3_MAX_REQUESTS || !g_h3_clients[idx].rt.reqs[slot_idx].active {
        silly_client_quic_unlock();
        return response_error(ClientError.Invalid);
    }
    h3_session_pool::h3_drive_io(g_h3_clients[idx].rt, silly_transport::monotonic_ms().count);
    let r = g_h3_clients[idx].rt.reqs[slot_idx];
    if r.decoder.phase == h3_session_pool::H3RespPhase.Failed {
        silly_client_quic_unlock();
        return response_error(ClientError.Protocol);
    }
    if !r.headers_ready {
        let info_pend = r.info_pending_count;
        silly_client_quic_unlock();
        return ClientResponse {
            informational_pending: info_pend,
            ..
        };
    }
    var raw: u8[16384] = [0; 16384];
    let n = r.resp_headers.len;
    for i in 0..n {
        raw[i] = r.resp_headers[i];
    }
    let status = r.status as i32;
    let info_pend = r.info_pending_count;
    silly_client_quic_unlock();
    var head = parse_client_response(raw[..n], status, false, false, false);
    head.informational_pending = info_pend;
    return head;
}

recursive fn h3_trailers(request: ClientRequest) -> ClientTrailers {
    let delegated = h3_delegated_request(request);
    if delegated.token != 0 {
        return trailers(delegated);
    }
    silly_client_quic_lock();
    let idx = h3_find_client(request.epoch);
    let slot_idx = h3_slot_index(request.token);
    if idx < 0 || slot_idx < 0 || slot_idx >= H3_MAX_REQUESTS {
        silly_client_quic_unlock();
        return ClientTrailers {
            ok: false,
            error: ClientError.Invalid,
            ..
        };
    }
    if !g_h3_clients[idx].rt.reqs[slot_idx].has_trailers {
        silly_client_quic_unlock();
        return ClientTrailers {
            ok: true,
            ready: true,
            ..
        };
    }
    var raw: u8[8192] = [0; 8192];
    let n = g_h3_clients[idx].rt.reqs[slot_idx].resp_trailers.len;
    for i in 0..n {
        raw[i] = g_h3_clients[idx].rt.reqs[slot_idx].resp_trailers[i];
    }
    silly_client_quic_unlock();
    return parse_client_trailers(raw[..n]);
}

recursive fn h3_take_informational(request: ClientRequest) -> ClientResponse {
    let delegated = h3_delegated_request(request);
    if delegated.token != 0 {
        return take_informational(delegated);
    }
    silly_client_quic_lock();
    let idx = h3_find_client(request.epoch);
    let slot_idx = h3_slot_index(request.token);
    if idx < 0
        || slot_idx < 0
        || slot_idx >= H3_MAX_REQUESTS
        || g_h3_clients[idx].rt.reqs[slot_idx].info_pending_count <= 0 {
            silly_client_quic_unlock();
            return ClientResponse {
            };
    }
    var raw: u8[8192] = [0; 8192];
    let n = h3_session_pool::h3_take_info_chunk(
        g_h3_clients[idx].rt.reqs[slot_idx].resp_info[..], g_h3_clients[idx].meta[slot_idx].info_offset, raw);
    g_h3_clients[idx].rt.reqs[slot_idx].info_pending_count -= 1;
    silly_client_quic_unlock();
    let crlf = find(raw[..n], "\r\n");
    let code = if crlf > 0 {
        parse_status_line_code(raw[..crlf])
    } else {
        0
    };
    return parse_client_response(raw[..n], code, false, false, true);
}

recursive fn h3_write_upload(request: ClientRequest, bytes: u8[:]) -> ClientReadResult {
    let delegated = h3_delegated_request(request);
    if delegated.token != 0 {
        return client_read_result(silly_client_upload(delegated.epoch, delegated.token, bytes));
    }
    silly_client_quic_lock();
    let idx = h3_find_client(request.epoch);
    let slot_idx = h3_slot_index(request.token);
    if idx < 0 || slot_idx < 0 || slot_idx >= H3_MAX_REQUESTS || !g_h3_clients[idx].rt.reqs[slot_idx].active {
        silly_client_quic_unlock();
        return ClientReadResult {
            ok: false,
            error: ClientError.Invalid,
            ..
        };
    }
    let avail = 16384 - g_h3_clients[idx].rt.reqs[slot_idx].req_body.len;
    let n = if bytes.len < avail {
        bytes.len
    } else {
        avail
    };
    if n > 0 {
        g_h3_clients[idx].rt.reqs[slot_idx].req_body.append(bytes[..n]);
    }
    h3_session_pool::h3_drive_io(g_h3_clients[idx].rt, silly_transport::monotonic_ms().count);
    silly_client_quic_unlock();
    return ClientReadResult {
        ok: true,
        count: n,
        error: ClientError.None
    };
}

recursive fn h3_finish_upload(request: ClientRequest) -> ClientOperation {
    let delegated = h3_delegated_request(request);
    if delegated.token != 0 {
        return client_operation(silly_client_upload_end(delegated.epoch, delegated.token));
    }
    silly_client_quic_lock();
    let idx = h3_find_client(request.epoch);
    let slot_idx = h3_slot_index(request.token);
    if idx >= 0 && slot_idx >= 0 && slot_idx < H3_MAX_REQUESTS && g_h3_clients[idx].rt.reqs[slot_idx].active {
        g_h3_clients[idx].rt.reqs[slot_idx].upload_eof = true;
        h3_session_pool::h3_drive_io(g_h3_clients[idx].rt, silly_transport::monotonic_ms().count);
    }
    silly_client_quic_unlock();
    return ClientOperation {
        ok: true,
        error: ClientError.None
    };
}

recursive fn h3_cancel(request: ClientRequest) -> ClientOperation {
    let delegated = h3_delegated_request(request);
    if delegated.token != 0 {
        return client_operation(silly_client_cancel(delegated.epoch, delegated.token));
    }
    return ClientOperation {
        ok: true,
        error: ClientError.None
    };
}

recursive fn h3_release(request: ClientRequest&) -> ClientOperation {
    let delegated = h3_delegated_request(request);
    if delegated.token != 0 {
        let res = client_operation(silly_client_release(delegated.epoch, delegated.token));
        if res.ok {
            h3_clear_slot(request.epoch, request.token);
            request = ClientRequest {
            };
        }
        return res;
    }
    return h3_finish_local(request);
}

recursive fn h3_proxy_telemetry(request: ClientRequest, out_text: u8[:]) -> ClientProxyTelemetry {
    let delegated = h3_delegated_request(request);
    if delegated.token != 0 {
        return proxy_telemetry(delegated, out_text);
    }
    silly_client_quic_lock();
    let idx = h3_find_client(request.epoch);
    let slot_idx = h3_slot_index(request.token);
    if idx < 0 || slot_idx < 0 || slot_idx >= H3_MAX_REQUESTS || !g_h3_clients[idx].rt.reqs[slot_idx].active {
        silly_client_quic_unlock();
        return ClientProxyTelemetry {
            ok: false,
            ..
        };
    }
    let r .= g_h3_clients[idx].rt.reqs[slot_idx];
    let want_bytes = r.capture_proxy_bytes;
    let want_tls = r.capture_proxy_tls;
    if !want_bytes && !want_tls {
        silly_client_quic_unlock();
        return ClientProxyTelemetry {
            ok: false,
            ..
        };
    }
    var res = ClientProxyTelemetry {
        ok: true,
        capture_bytes: want_bytes,
        capture_tls: want_tls,
        req_header_bytes: if want_bytes { r.req_header_bytes } else { 0 },
        req_body_bytes: if want_bytes { r.req_body_bytes } else { 0 },
        resp_header_bytes: if want_bytes { r.resp_header_bytes } else { 0 },
        resp_body_bytes: if want_bytes { r.resp_body_bytes } else { 0 },
        ..
    };
    if want_tls && r.session_id >= 0 {
        let eng = g_h3_clients[idx].rt.sess_engines[r.session_id];
        let conn_id = g_h3_clients[idx].rt.sess_conns[r.session_id];
        var out_i64: i64[8] = [0; 8];
        let rc = silly_quic::c_client_conn_telemetry(eng, conn_id, out_i64, out_text);
        if rc >= 0 {
            let cap = out_text.len;
            let proto_len = if out_i64[0] >= 0 && out_i64[0] <= cap { out_i64[0] } else { 0 };
            let rem = cap - proto_len;
            let cipher_len = if out_i64[1] >= 0 && out_i64[1] <= rem { out_i64[1] } else { 0 };
            let proto = out_text[0..proto_len];
            let cipher = out_text[proto_len..(proto_len + cipher_len)];
            res.tls_session_reused = out_i64[2] != 0;
            res.tls_protocol = proto;
            res.tls_cipher = cipher;
            res.tls_cipher_bits = if out_i64[3] > 0 { out_i64[3] } else { resolve_cipher_bits(cipher) };
        }
    }
    silly_client_quic_unlock();
    return res;
}

recursive fn h3_abandon(request: ClientRequest&) -> ClientOperation {
    let delegated = h3_delegated_request(request);
    if delegated.token != 0 {
        let res = client_operation(silly_client_abandon(delegated.epoch, delegated.token));
        if res.ok || res.error == ClientError.Stale {
            h3_clear_slot(request.epoch, request.token);
            request = ClientRequest {
            };
        }
        return res;
    }
    return h3_finish_local(request);
}
