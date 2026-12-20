namespace http3;

import src.http3.qpack.codec;
import src.http3.session.connection;
import src.http3.session.streams;
import src.http3.wire.frames;
import src.http3.wire.varints;
import src.request.forms.request;
import src.request.headers.header_index;
import src.request.headers.headers;
import src.runtime.execution.executor_types;
import src.server.proxy_protocol.types;

struct H3DecodedRequest {
    ok: bool = false,
    method: const u8[:] = "",
    target: const u8[:] = "",
    host: const u8[:] = "",
    scheme: const u8[:] = "https",
    http_version: silly::HttpVersion = silly::HttpVersion.Http3,
    tls: bool = true,
    body: const u8[:] = "",
}

fn h3_http_version_label(version: silly::HttpVersion) -> const u8[:] {
    if version == silly::HttpVersion.Http10 {
        return "HTTP/1.0";
    }
    if version == silly::HttpVersion.Http11 {
        return "HTTP/1.1";
    }
    if version == silly::HttpVersion.Http2 {
        return "HTTP/2";
    }
    return "HTTP/3";
}

fn h3_extract_request(session: H3ConnectionSession&, key: H3StreamKey,
    headers_out: silly::HeaderView[>..]&) -> H3DecodedRequest {
        if !h3_stream_current(session.streams, key) {
            return H3DecodedRequest {
            };
        }
        let req .= session.requests[key.slot];
        var method: const u8[:] = req.headers.buf[0..0];
        var target: const u8[:] = req.headers.buf[0..0];
        var host: const u8[:] = req.headers.buf[0..0];
        var scheme: const u8[:] = req.headers.buf[0..0];
        headers_out.resize(0, silly::HeaderView {
            name: "",
            value: "",
        });
        for i in req.headers.fields.len {
            let f = req.headers.fields[i];
            let name = req.headers.buf[f.name_off..f.name_off + f.name_len];
            let value = req.headers.buf[f.value_off..f.value_off + f.value_len];
            if name == ":method" {
                method = value;
            } else if name == ":path" {
                target = value;
            } else if name == ":authority" {
                host = value;
            } else if name == ":scheme" {
                scheme = value;
            } else {
                if name == "host" && host.len == 0 {
                    host = value;
                }
                headers_out.push(silly::HeaderView {
                    name: name,
                    value: value,
                });
            }
        }
        return H3DecodedRequest {
            ok: method.len > 0 && target.len > 0,
            method: method,
            target: target,
            host: host,
            scheme: scheme,
            http_version: silly::HttpVersion.Http3,
            tls: true,
            body: req.body,
        };
    }

fn h3_build_request(decoded: H3DecodedRequest, headers: const silly::HeaderView[:],
    header_index: const silly::HeaderIndexEntry[:],
    client_addr: silly::PeerAddress, dst_addr: silly::PeerAddress) -> silly::Request {
        return silly::Request {
            client_addr: client_addr,
            actual_peer_addr: client_addr,
            dst_addr: dst_addr,
            http_version: silly::HttpVersion.Http3,
            tls: decoded.tls,
            host: decoded.host,
            method: decoded.method,
            target: decoded.target,
            headers: headers,
            header_index: header_index,
            body_state: silly::RequestBody.Buffered {
                bytes: decoded.body,
            },
        };
    }

fn h3_build_exec_work(session: H3ConnectionSession&, key: H3StreamKey,
    listener_id: i64, client_addr: silly::PeerAddress, dst_addr: silly::PeerAddress,
    head: const u8[:]) -> silly::ExecWork {
        let req .= session.requests[key.slot];
        return silly::ExecWork {
            accepted_h2: false,
            listener_id: listener_id,
            client_addr: client_addr,
            actual_peer_addr: client_addr,
            dst_addr: dst_addr,
            tls: true,
            key: silly::TransferKey {
                owner: 0,
                slot: key.slot,
                connection_generation: key.connection_generation,
                request_generation: key.slot_generation,
                stream_id: key.stream_id,
            },
            head: head,
            body: req.body,
            ..
        };
    }

fn h3_append_varint(out: u8[>..]&, val: u64) {
    let encoded = http3_wire::encode_varint_bytes(val);
    for b in encoded {
        out.push(b);
    }
}

fn h3_encode_status_qpack(status: i64, qpack_buf: u8[..16384]&) {
    if status == 200 {
        http3_qpack::encode_qpack_indexed_static(25, qpack_buf);
    } else if status == 204 {
        http3_qpack::encode_qpack_indexed_static(26, qpack_buf);
    } else if status == 206 {
        http3_qpack::encode_qpack_indexed_static(27, qpack_buf);
    } else if status == 304 {
        http3_qpack::encode_qpack_indexed_static(28, qpack_buf);
    } else if status == 400 {
        http3_qpack::encode_qpack_indexed_static(29, qpack_buf);
    } else if status == 404 {
        http3_qpack::encode_qpack_indexed_static(31, qpack_buf);
    } else if status == 500 {
        http3_qpack::encode_qpack_indexed_static(33, qpack_buf);
    } else {
        var digits: u8[3] = [
            ((status / 100) % 10 + 48) as u8,
            ((status / 10) % 10 + 48) as u8,
            (status % 10 + 48) as u8,
        ];
        http3_qpack::encode_qpack_literal_name_ref_static(25, digits, qpack_buf);
    }
}

fn h3_encode_response_frames(status: i64, headers: const silly::HeaderView[:],
    body: const u8[:], trailers: const silly::HeaderView[:], out_wire: u8[>..]&) {
        out_wire.resize(0, 0);
        var qpack_buf: u8[..16384] = [];
        http3_qpack::encode_qpack_prefix(qpack_buf);
        h3_encode_status_qpack(status, qpack_buf);
        for h in headers {
            http3_qpack::encode_qpack_literal(h.name, h.value, qpack_buf);
        }
        h3_append_varint(out_wire, http3_wire::FRAME_HEADERS);
        h3_append_varint(out_wire, qpack_buf.len as u64);
        for b in qpack_buf {
            out_wire.push(b);
        }
        if body.len > 0 {
            h3_append_varint(out_wire, http3_wire::FRAME_DATA);
            h3_append_varint(out_wire, body.len as u64);
            for b in body {
                out_wire.push(b);
            }
        }
        if trailers.len > 0 {
            var tr_buf: u8[..16384] = [];
            http3_qpack::encode_qpack_prefix(tr_buf);
            for t in trailers {
                http3_qpack::encode_qpack_literal(t.name, t.value, tr_buf);
            }
            h3_append_varint(out_wire, http3_wire::FRAME_HEADERS);
            h3_append_varint(out_wire, tr_buf.len as u64);
            for b in tr_buf {
                out_wire.push(b);
            }
        }
    }

fn h3_apply_response(session: H3ConnectionSession&, key: H3StreamKey,
    status: i64, headers: const silly::HeaderView[:], body: const u8[:],
    out_wire: u8[>..]&) -> bool {
        if !h3_stream_current(session.streams, key) {
            return false;
        }
        h3_encode_response_frames(status, headers, body, silly::EMPTY_REQUEST_HEADERS, out_wire);
        h3_stream_close(session.streams, session.conn, key);
        return true;
    }

struct H3ResponseTarget {
    session: H3ConnectionSession&,
    key: H3StreamKey,
}

fn h3_apply_response_with_trailers(
    target: H3ResponseTarget,
    status: i64,
    headers: const silly::HeaderView[:],
    body: const u8[:],
    trailers: const silly::HeaderView[:],
    out_wire: u8[>..]&
) -> bool {
    if !h3_stream_current(target.session.streams, target.key) {
        return false;
    }
    h3_encode_response_frames(status, headers, body, trailers, out_wire);
    h3_stream_close(target.session.streams, target.session.conn, target.key);
    return true;
}
