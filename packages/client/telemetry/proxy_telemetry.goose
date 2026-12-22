namespace silly_client;

import silly from "../../..";

import h3.transport;
import h3.transport_types;
import h3_slot_meta;
import native;
import proxy_types;
import types;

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

fn h3_slot_proxy_timing(r: h3_session_pool::H3RequestSlot) -> silly::ProxyTimingFacts {
    return silly::ProxyTimingFacts {
        start_ms: r.timing_start_ms,
        ready_ms: r.timing_ready_ms,
        sent_ms: r.timing_sent_ms,
        response_ms: r.timing_response_ms,
        complete_ms: r.timing_complete_ms,
    };
}

fn h3_fill_tls_telemetry(eng: i64, conn_id: i64, out_text: u8[:], res: ClientProxyTelemetry&) {
    var out_i64: i64[8] = [0; 8];
    let rc = h3_session_pool::silly_client_quic_conn_telemetry(eng, conn_id, out_i64, out_text);
    if rc < 0 {
        return;
    }
    let cap = out_text.len;
    let proto_len = if out_i64[0] >= 0 && out_i64[0] <= cap {
        out_i64[0]
    } else {
        0
    };
    let rem = cap - proto_len;
    let cipher_len = if out_i64[1] >= 0 && out_i64[1] <= rem {
        out_i64[1]
    } else {
        0
    };
    let proto = out_text[0..proto_len];
    let cipher = out_text[proto_len..(proto_len + cipher_len)];
    res.tls_session_reused = out_i64[2] != 0;
    res.tls_protocol = proto;
    res.tls_cipher = cipher;
    res.tls_cipher_bits = if out_i64[3] > 0 {
        out_i64[3]
    } else {
        resolve_cipher_bits(cipher)
    };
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
        req_header_bytes: if want_bytes {
            r.req_header_bytes
        } else {
            0
        },
        req_body_bytes: if want_bytes {
            r.req_body_bytes
        } else {
            0
        },
        resp_header_bytes: if want_bytes {
            r.resp_header_bytes
        } else {
            0
        },
        resp_body_bytes: if want_bytes {
            r.resp_body_bytes
        } else {
            0
        },
        ..
    };
    if want_tls && r.session_id >= 0 {
        let eng = g_h3_clients[idx].rt.sess_engines[r.session_id];
        let conn_id = g_h3_clients[idx].rt.sess_conns[r.session_id];
        h3_fill_tls_telemetry(eng, conn_id, out_text, res);
    }
    silly_client_quic_unlock();
    return res;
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
    let proto_len = if out_i64[5] >= 0 && out_i64[5] <= cap {
        out_i64[5]
    } else {
        0
    };
    let rem = cap - proto_len;
    let cipher_len = if out_i64[6] >= 0 && out_i64[6] <= rem {
        out_i64[6]
    } else {
        0
    };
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

fn proxy_set_upstream_protocol(out: silly::AccessProxyTelemetry&, ver: ClientHttpVersion) {
    let text: const u8[:] = match ver {
        Http10 => "HTTP/1.0",
        Http11 => "HTTP/1.1",
        Http2 => "HTTP/2.0",
        Http3 => "HTTP/3.0",
        Unknown => "",
    };
    if text.len == 0 {
        return;
    }
    out.active = true;
    let n = if text.len <= out.upstream_protocol.len {
        text.len
    } else {
        out.upstream_protocol.len
    };
    out.upstream_protocol_bytes = n;
    for i in n {
        out.upstream_protocol[i] = text[i];
    }
}

fn proxy_capture_telemetry(state: ProxyTransfer&, metadata: silly::StreamMetadata&) {
    if state.upstream.token == 0 {
        return;
    }
    var out = metadata.proxy_telemetry;
    if state.upstream_http_version != ClientHttpVersion.Unknown {
        proxy_set_upstream_protocol(out, state.upstream_http_version);
    }
    if state.capture_proxy_bytes || state.capture_proxy_tls {
        var text_buf: u8[256] = [0; 256];
        let tel = proxy_telemetry(state.upstream, text_buf);
        if tel.ok {
            out.active = true;
            if state.capture_proxy_bytes && tel.capture_bytes {
                out.req_header_bytes = tel.req_header_bytes;
                out.req_body_bytes = tel.req_body_bytes;
                out.resp_header_bytes = tel.resp_header_bytes;
                out.resp_body_bytes = tel.resp_body_bytes;
            }
            if state.capture_proxy_tls && tel.capture_tls {
                out.tls.active = true;
                out.tls.cipher_bits = tel.tls_cipher_bits;
                out.tls.session_reused = if tel.tls_session_reused {
                    1
                } else {
                    0
                };
                let proto_len = if tel.tls_protocol.len <= out.tls.protocol_version.len {
                    tel.tls_protocol.len
                } else {
                    out.tls.protocol_version.len
                };
                out.tls.protocol_version_bytes = proto_len;
                for i in proto_len {
                    out.tls.protocol_version[i] = tel.tls_protocol[i];
                }
                let cipher_len = if tel.tls_cipher.len <= out.tls.cipher.len {
                    tel.tls_cipher.len
                } else {
                    out.tls.cipher.len
                };
                out.tls.cipher_bytes = cipher_len;
                for i in cipher_len {
                    out.tls.cipher[i] = tel.tls_cipher[i];
                }
            }
        }
    }
    metadata.proxy_telemetry = out;
}
