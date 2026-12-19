namespace http3_session_test;

import quill from "../../vendors/quill";
import silly from "../..";

fn encode_get_headers() -> u8[..16384] {
    var buf: u8[..16384] = [];
    http3_qpack::encode_qpack_prefix(buf);
    http3_qpack::encode_qpack_indexed_static(17, buf); // :method GET
    http3_qpack::encode_qpack_indexed_static(1, buf);  // :path /
    http3_qpack::encode_qpack_indexed_static(23, buf); // :scheme https
    http3_qpack::encode_qpack_literal_name_ref_static(0, "example.com", buf); // :authority
    return buf;
}

fn test_stream_ids_and_stale_generation() {
    var session = http3::H3ConnectionSession {
    };
    http3::h3_session_init(session, 0, 1, 2, 64, 16384);

    // Non-client-bidi IDs rejected
    let bad1 = http3::h3_session_open_request(session, 1);
    assert(bad1.slot == -1);
    let bad2 = http3::h3_session_open_request(session, 2);
    assert(bad2.slot == -1);

    // Valid client bidi IDs 0 and 4
    let k0 = http3::h3_session_open_request(session, 0);
    assert(k0.slot >= 0);
    assert(http3::h3_stream_current(session.streams, k0));

    // Non-monotone ID rejected
    let dup = http3::h3_session_open_request(session, 0);
    assert(dup.slot == -1);

    let k4 = http3::h3_session_open_request(session, 4);
    assert(k4.slot >= 0);

    // max_streams == 2 cap enforced
    let k8_cap = http3::h3_session_open_request(session, 8);
    assert(k8_cap.slot == -1);

    // Close k0, reuse slot for stream 8, verify stale k0 is rejected
    assert(http3::h3_stream_close(session.streams, session.conn, k0));
    assert(!http3::h3_stream_current(session.streams, k0));

    let k8 = http3::h3_session_open_request(session, 8);
    assert(k8.slot == k0.slot);
    assert(k8.slot_generation > k0.slot_generation);
    assert(!http3::h3_stream_current(session.streams, k0));
    assert(http3::h3_stream_current(session.streams, k8));
}

fn test_framing_guards_and_executor_roundtrip() {
    var session = http3::H3ConnectionSession {
    };
    http3::h3_session_init(session, 1, 1, 10, 8, 16384);

    let k0 = http3::h3_session_open_request(session, 0);
    assert(k0.slot >= 0);

    // DATA before HEADERS -> H3_ERR_FRAME_UNEXPECTED
    let data_early = http3::h3_session_on_bidi_frame(session, k0, http3_wire::FRAME_DATA, "hi", false);
    assert(!data_early.ok);
    assert(data_early.error_code == http3::H3_ERR_FRAME_UNEXPECTED);

    // Valid HEADERS
    let qpack_hdrs = encode_get_headers();
    let hdr_res = http3::h3_session_on_bidi_frame(session, k0, http3_wire::FRAME_HEADERS, qpack_hdrs, false);
    assert(hdr_res.ok);
    assert(!hdr_res.ready_for_exec);

    // Oversized body (> 8 bytes) -> H3_ERR_REQUEST_CANCELLED / 413
    let big_res = http3::h3_session_on_bidi_frame(session, k0, http3_wire::FRAME_DATA, "123456789", true);
    assert(!big_res.ok);
    assert(big_res.error_code == http3::H3_ERR_REQUEST_CANCELLED);
    assert(big_res.http_status == 413);

    // Valid stream 4 with small body + FIN
    let k4 = http3::h3_session_open_request(session, 4);
    assert(k4.slot >= 0);
    let h4 = http3::h3_session_on_bidi_frame(session, k4, http3_wire::FRAME_HEADERS, qpack_hdrs, false);
    assert(h4.ok);
    let d4 = http3::h3_session_on_bidi_frame(session, k4, http3_wire::FRAME_DATA, "hello", true);
    assert(d4.ok);
    assert(d4.ready_for_exec);

    var hdrs_out: silly::HeaderView[>..] = [];
    let decoded = http3::h3_extract_request(session, k4, hdrs_out);
    assert(decoded.ok);
    assert(decoded.method == "GET");
    assert(decoded.target == "/");
    assert(decoded.host == "example.com");
    assert(decoded.http_version == silly::HttpVersion.Http3);
    assert(http3::h3_http_version_label(decoded.http_version) == "HTTP/3");

    let peer = silly::PeerAddress {
    };
    let req = http3::h3_build_request(decoded, hdrs_out, silly::EMPTY_HEADER_INDEX, peer, peer);
    assert(req.http_version == silly::HttpVersion.Http3);
    assert(req.tls);

    let work = http3::h3_build_exec_work(session, k4, 0, peer, peer, qpack_hdrs);
    assert(work.key.stream_id == 4);
    assert(work.key.request_generation == k4.slot_generation);
    assert(work.tls);

    var wire_out: u8[>..] = [];
    assert(http3::h3_apply_response(session, k4, 200, silly::EMPTY_REQUEST_HEADERS, "ok", wire_out));
    assert(wire_out.len > 0);

    // Stale key (slot_generation and connection_generation mismatch) cannot apply response
    assert(!http3::h3_apply_response(session, k4, 200, silly::EMPTY_REQUEST_HEADERS, "stale", wire_out));
    var bad_conn_key = k4;
    bad_conn_key.connection_generation = 999;
    assert(!http3::h3_apply_response(session, bad_conn_key, 200, silly::EMPTY_REQUEST_HEADERS, "stale", wire_out));
}

fn run_echo_handler(req: silly::Request) -> const u8[:] {
    assert(req.http_version == silly::HttpVersion.Http3);
    return req.target;
}

fn test_multiplexed_concurrent_get_post_and_handler() {
    var session = http3::H3ConnectionSession {
    };
    http3::h3_session_init(session, 2, 1, 10, 65536, 16384);
    let peer = silly::PeerAddress {
    };
    let qpack_hdrs = encode_get_headers();

    // Open 3 concurrent client bidi streams: 0, 4, 8
    let s0 = http3::h3_session_open_request(session, 0);
    let s4 = http3::h3_session_open_request(session, 4);
    let s8 = http3::h3_session_open_request(session, 8);
    assert(s0.slot >= 0 && s4.slot >= 0 && s8.slot >= 0);

    // Interleave frames across streams
    assert(http3::h3_session_on_bidi_frame(session, s0, http3_wire::FRAME_HEADERS, qpack_hdrs, true).ready_for_exec);
    assert(http3::h3_session_on_bidi_frame(session, s4, http3_wire::FRAME_HEADERS, qpack_hdrs, false).ok);
    assert(http3::h3_session_on_bidi_frame(session, s8, http3_wire::FRAME_HEADERS, qpack_hdrs, false).ok);
    assert(http3::h3_session_on_bidi_frame(session, s4, http3_wire::FRAME_DATA, "body-4", true).ready_for_exec);
    assert(http3::h3_session_on_bidi_frame(session, s8, http3_wire::FRAME_DATA, "body-8", true).ready_for_exec);

    var h0: silly::HeaderView[>..] = [];
    let d0 = http3::h3_extract_request(session, s0, h0);
    let r0 = http3::h3_build_request(d0, h0, silly::EMPTY_HEADER_INDEX, peer, peer);
    let resp0 = run_echo_handler(r0);
    assert(resp0 == "/");

    var h4: silly::HeaderView[>..] = [];
    let d4 = http3::h3_extract_request(session, s4, h4);
    let r4 = http3::h3_build_request(d4, h4, silly::EMPTY_HEADER_INDEX, peer, peer);
    assert(run_echo_handler(r4) == "/");

    var h8: silly::HeaderView[>..] = [];
    let d8 = http3::h3_extract_request(session, s8, h8);
    assert(d8.body == "body-8");

    var wire_out: u8[>..] = [];
    let trailers: silly::HeaderView[1] = [silly::HeaderView { name: "x-done", value: "1" }];
    assert(http3::h3_apply_response_with_trailers(session, s0, 200, silly::EMPTY_REQUEST_HEADERS, "ok0", trailers, wire_out));
    assert(http3::h3_apply_response(session, s4, 200, silly::EMPTY_REQUEST_HEADERS, "ok4", wire_out));
    assert(http3::h3_apply_response(session, s8, 200, silly::EMPTY_REQUEST_HEADERS, "ok8", wire_out));
}

fn::main() {
    http3_session_test::test_stream_ids_and_stale_generation();
    http3_session_test::test_framing_guards_and_executor_roundtrip();
    http3_session_test::test_multiplexed_concurrent_get_post_and_handler();
}
