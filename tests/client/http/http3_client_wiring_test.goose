import client from "../../../packages/client";
import h3 from "../../../packages/client/h3";
import quill from "../../../vendors/quill";
import silly from "../../../";

fn test_client_options_http3_validation() {
    let bad = silly_client::start_client(silly_client::ClientOptions {
        http3: silly_client::UpstreamHttp3Options {
            ratio: 101,
            ..
        },
        ..
    });
    assert(!bad.ok);
    assert(bad.error == silly_client::ClientError.Invalid);

    let zero = silly_client::start_client(silly_client::ClientOptions {
        http3: silly_client::UpstreamHttp3Options {
            ratio: 0,
            ..
        },
        ..
    });
    assert(zero.ok);
    let st = silly_client::upstream_http3_stats(zero.client);
    assert(st.ok);
    assert(st.stats.h3_requests == 0);
    assert(st.stats.sessions_created == 0);
    var c = zero.client;
    let _ = silly_client::stop_client(c);
    while !silly_client::finish_client(c).complete {
    }
}

fn test_request_options_http3_validation() {
    let started = silly_client::start_client(silly_client::ClientOptions {
        ..
    });
    assert(started.ok);
    let bad_req = silly_client::submit_request(started.client, "https://example.com/", silly_client::RequestOptions {
        http3: silly_client::UpstreamHttp3Options {
            ratio: 101,
            ..
        },
        ..
    });
    assert(!bad_req.ok);
    assert(bad_req.error == silly_client::ClientError.Invalid);
    var c = started.client;
    let _ = silly_client::stop_client(c);
    let _ = silly_client::finish_client(c);
}

fn test_invalid_client_http3_stats() {
    let st = silly_client::upstream_http3_stats(silly_client::Client {
    });
    assert(!st.ok);
    assert(st.error == silly_client::ClientError.Invalid);
}

fn test_h3_dynamic_qpack_and_peer_uni_streams() {
    var ctrl = http3_wire::Http3ControlState {
        ..
    };
    var qdec = http3_qpack::QpackDecoder {
        ..
    };
    http3_qpack::qpack_decoder_init(qdec, 4);
    var qtbl = http3_qpack::QpackDynamicTable {
        ..
    };
    http3_qpack::qpack_table_init(qtbl, 4096);
    var dec = h3_session_pool::h3_resp_decoder_new(0, 16384);

    var enc_stream: u8[>..] = [];
    enc_stream.push(0x02);
    enc_stream.push(0x3f);
    enc_stream.push(0xe1);
    enc_stream.push(0x1f);
    enc_stream.push(0x45);
    for b in "x-dyn" {
        enc_stream.push(b);
    }
    enc_stream.push(0x02);
    for b in "ok" {
        enc_stream.push(b);
    }
    var uni_q = h3_session_pool::h3_peer_uni_stream_new(7, 16384);
    assert(h3_session_pool::h3_peer_uni_stream_feed(uni_q, ctrl, qdec, qtbl, enc_stream[..]));

    var resp_wire: u8[>..] = [0x01, 0x04, 0x02, 0x00, 0xd9, 0x80];
    var out = h3_session_pool::H3ResponseOutput {
        ..
    };
    assert(h3_session_pool::h3_resp_decoder_feed(dec, qdec, qtbl, resp_wire[..], out));
    assert(out.has_final_headers);
    let expected = "HTTP/3 200\r\nx-dyn: ok\r\n\r\n";
    assert(out.final_headers.len == expected.len);
    for i in expected.len {
        assert(out.final_headers[i] == expected[i]);
    }

    var ctrl_stream: u8[>..] = [];
    ctrl_stream.push(0x00);
    let sf = http3_wire::encode_local_settings(8192);
    for i in sf.len {
        ctrl_stream.push(sf[i]);
    }
    ctrl_stream.push(http3_wire::FRAME_GOAWAY as u8);
    ctrl_stream.push(0x01);
    ctrl_stream.push(0x04);
    var uni_c = h3_session_pool::h3_peer_uni_stream_new(3, 16384);
    assert(h3_session_pool::h3_peer_uni_stream_feed(uni_c, ctrl, qdec, qtbl, ctrl_stream[..]));
    assert(ctrl.settings_received);
    assert(ctrl.has_goaway);
    assert(ctrl.last_goaway_id == 4);

    var uni_dup = h3_session_pool::h3_peer_uni_stream_new(11, 16384);
    var dup_bytes: u8[1] = [0x00];
    assert(!h3_session_pool::h3_peer_uni_stream_feed(uni_dup, ctrl, qdec, qtbl, dup_bytes[..]));
    assert(uni_dup.error_code == http3_wire::H3_STREAM_CREATION_ERROR);
}

fn main() {
    test_client_options_http3_validation();
    test_request_options_http3_validation();
    test_invalid_client_http3_stats();
    test_h3_dynamic_qpack_and_peer_uni_streams();
}
