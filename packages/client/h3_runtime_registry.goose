namespace silly_client;

import h3 from "./h3";

import .h3_slot_meta;
import .native;
import .request;
import .response;
import .transport;
import .types;
import transport;

fn h3_submit(client: Client, url: u8[:], options: RequestOptions, headers: u8[:],
    admission: NativeSubmitOptions) -> ClientSubmitResult {
        silly_client_quic_lock();
        let idx = h3_find_client(client.epoch);
        if idx < 0 {
            silly_client_quic_unlock();
            return ClientSubmitResult {
                ok: false,
                error: ClientError.Invalid,
                ..
            };
        }
        var target_url: u8[..2048] = [];
        var lease = h3_session_pool::h3_pool_lease_new(client.epoch, admission.pool);
        var member: i64 = 0;
        if admission.pool != 0 {
            if !h3_session_pool::h3_pool_reserve(lease, target_url) {
                silly_client_quic_unlock();
                return ClientSubmitResult {
                    ok: false,
                    error: ClientError.Invalid,
                    ..
                };
            }
            member = lease.fields[0];
            h3_session_pool::h3_join_pool_url(target_url, url);
        } else if url.len <= 2048 {
            target_url.append(url);
        }
        let target = h3_session_pool::h3_parse_target(target_url[..]);
        if !target.ok {
            h3_session_pool::h3_pool_finish(lease, 1);
            silly_client_quic_unlock();
            return ClientSubmitResult {
                ok: false,
                error: ClientError.Invalid,
                ..
            };
        }
        var slot_idx: i64 = -1;
        for i in 0..H3_MAX_REQUESTS {
            if !g_h3_clients[idx].rt.reqs[i].active {
                slot_idx = i;
                break;
            }
        }
        if slot_idx < 0 {
            h3_session_pool::h3_pool_finish(lease, 1);
            silly_client_quic_unlock();
            return ClientSubmitResult {
                ok: false,
                error: ClientError.Limit,
                ..
            };
        }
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
        let now_ms = silly_transport::monotonic_ms().count;
        let key = h3_session_pool::h3_partition_key_new(
            admission.pool, member, target.authority[..], verify_peer != 0, h3_session_pool::h3_ca_hash(ca_file), ecn);
        let acq = h3_session_pool::h3_session_acquire(g_h3_clients[idx].rt.table, key, max_streams, false, now_ms);
        g_h3_clients[idx].rt.table = acq.table;
        if !acq.ok {
            h3_session_pool::h3_pool_finish(lease, 1);
            silly_client_quic_unlock();
            return ClientSubmitResult {
                ok: false,
                error: ClientError.Limit,
                ..
            };
        }
        if !acq.reused && !h3_session_pool::h3_open_session(g_h3_clients[idx].rt, acq.slot_id, target, verify_peer, ca_file, ecn, now_ms) {
            g_h3_clients[idx].rt.table = h3_session_pool::h3_session_release(g_h3_clients[idx].rt.table, acq.slot_id, false, 0, now_ms);
            h3_session_pool::h3_pool_finish(lease, 1);
            silly_client_quic_unlock();
            return ClientSubmitResult {
                ok: false,
                error: ClientError.Protocol,
                ..
            };
        }
        var req_hdrs: u8[>..] = [];
        let _ = h3_session_pool::h3_encode_request_headers(options.method, target.authority[..], target.path[..], headers, req_hdrs);
        var rslot = h3_session_pool::H3RequestSlot {
            active: true,
            session_id: acq.slot_id,
            upload_stream_mode: options.body_mode == ClientBodyMode.Stream
        };
        if req_hdrs.len <= 16384 {
            rslot.req_headers.append(req_hdrs);
        }
        if options.body_mode == ClientBodyMode.Buffered && options.body.len > 0 && options.body.len <= 16384 {
            rslot.req_body.append(options.body);
        }
        g_h3_clients[idx].rt.reqs[slot_idx] = rslot;
        h3_save_meta(g_h3_clients[idx].meta[slot_idx], client, target_url[..], options, headers, admission, lease);
        if admission.pool != 0 {
            g_h3_clients[idx].meta[slot_idx].pool_granted = h3_session_pool::h3_pool_grant(g_h3_clients[idx].meta[slot_idx].lease);
        }
        g_h3_clients[idx].rt.stats.requests_started += 1;
        h3_session_pool::h3_drive_io(g_h3_clients[idx].rt, now_ms);
        silly_client_quic_unlock();
        return ClientSubmitResult {
            ok: true,
            request: ClientRequest {
                pool_owned: admission.pool != 0,
                epoch: client.epoch,
                token: slot_idx | H3_TOKEN_BIT,
                redirect_hops: admission.hops,
                logger: client.logger,
                has_logger: client.has_logger,
                proxy_owned: client.proxy_owned,
            },
            error: ClientError.None,
        };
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
    let r = g_h3_clients[idx].rt.reqs[slot_idx];
    let failed = r.decoder.phase == h3_session_pool::H3RespPhase.Failed;
    let done = r.decoder.phase == h3_session_pool::H3RespPhase.Done;
    let snap = ClientSnapshot {
        ok: !failed,
        status: if failed {
            ClientStatus.Failed
        } else if done {
            ClientStatus.Complete
        } else {
            ClientStatus.Active
        },
        error: if failed {
            ClientError.Protocol
        } else {
            ClientError.None
        },
        phase: if done {
            ClientPhase.Complete
        } else if r.headers_ready {
            ClientPhase.Body
        } else {
            ClientPhase.Response
        },
        status_code: r.status as i32,
        received_bytes: r.resp_body.len,
        informational_pending: r.info_pending_count,
        http_version: ClientHttpVersion.Http3,
        ..
    };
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
    if idx < 0 || slot_idx < 0 || slot_idx >= H3_MAX_REQUESTS || g_h3_clients[idx].rt.reqs[slot_idx].info_pending_count <= 0 {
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
