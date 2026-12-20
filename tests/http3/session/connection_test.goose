namespace http3_connection_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

fn make_min_headers() -> u8[>..] {
    var out: u8[>..] = [];
    // QPACK encoded minimal field section: :method GET, :path /
    out.push(0x00);
    out.push(0x00);
    out.push(0xd1);
    out.push(0xc1);
    return out;
}

fn test_lazy_slot_growth_and_lookup() {
    var session = http3::H3ConnectionSession {
    };
    http3::h3_session_init(session, 0, 1, 100, 65536, 16384);
    assert(session.requests.len == 0);

    let k0 = http3::h3_session_open_request(session, 0);
    assert(k0.slot == 0);
    assert(session.requests.len == 1);

    let found0 = http3::h3_session_lookup_stream(session, 0);
    assert(found0.slot == k0.slot);
    assert(found0.stream_id == 0);

    let missing = http3::h3_session_lookup_stream(session, 4);
    assert(missing.slot < 0);

    http3::h3_stream_close(session.streams, session.conn, k0);
    let closed_lookup = http3::h3_session_lookup_stream(session, 0);
    assert(closed_lookup.slot < 0);

    let k4 = http3::h3_session_open_request(session, 4);
    assert(k4.slot == 0);
    assert(session.requests.len == 1);
}

fn test_body_cap_clamp_rejection() {
    var session = http3::H3ConnectionSession {
    };
    http3::h3_session_init(session, 0, 1, 10, 1048576, 16384);
    let key = http3::h3_session_open_request(session, 0);
    assert(key.slot >= 0);

    let hdrs = make_min_headers();
    let hres = http3::h3_session_on_bidi_frame(
        session, key, http3_wire::FRAME_HEADERS, hdrs[0..hdrs.len], false
    );
    assert(hres.ok);

    var chunk: u8[>..] = [];
    for i in 40000 {
        chunk.push(0x61);
    }
    let d1 = http3::h3_session_on_bidi_frame(
        session, key, http3_wire::FRAME_DATA, chunk[0..chunk.len], false
    );
    assert(d1.ok);

    let d2 = http3::h3_session_on_bidi_frame(
        session, key, http3_wire::FRAME_DATA, chunk[0..chunk.len], true
    );
    assert(!d2.ok);
    assert(d2.error_code == http3::H3_ERR_REQUEST_CANCELLED);
    assert(d2.http_status == 413);
}

fn test_goaway_varint_roundtrip() {
    let cutoffs = [0, 4, 64, 256, 16384];
    for cutoff in cutoffs {
        var encoded: u8[>..] = [];
        http3::h3_drain_encode_goaway(cutoff, encoded);

        var dec = http3_wire::FrameDecoder {
        };
        let step = http3_wire::frame_decoder_step(dec, encoded[0..encoded.len]);
        assert(step.status == http3_wire::FrameDecodeStatus.Frame);
        assert(step.header.kind == http3_wire::FRAME_GOAWAY);

        var ctrl = http3_wire::Http3ControlState {
        };
        let cres = http3_wire::control_handle_goaway(ctrl, step.payload[0..step.payload.len]);
        assert(cres.ok);
        assert(ctrl.has_goaway);
        assert(ctrl.last_goaway_id == (cutoff as u64));
    }
}

fn test_drain_zero_timeout_no_forced_expiry() {
    var session = http3::H3ConnectionSession {
    };
    http3::h3_session_init(session, 0, 1, 10, 65536, 16384);
    let key = http3::h3_session_open_request(session, 0);
    assert(key.slot >= 0);

    var drain = http3::H3DrainState {
    };
    let cutoff = http3::h3_drain_begin(drain, session, 1000, 0);
    assert(cutoff == 4);
    assert(drain.graceful_timeout_ms == 0);

    assert(!http3::h3_drain_tick(drain, session, 999999));
    assert(!drain.closed);

    http3::h3_stream_close(session.streams, session.conn, key);
    assert(!http3::h3_drain_has_pending_expired(drain, session, 1, 999999));
    assert(!drain.closed);

    assert(http3::h3_drain_has_pending_expired(drain, session, 0, 999999));
    assert(drain.closed);
}

fn::main() {
    http3_connection_test::test_lazy_slot_growth_and_lookup();
    http3_connection_test::test_body_cap_clamp_rejection();
    http3_connection_test::test_goaway_varint_roundtrip();
    http3_connection_test::test_drain_zero_timeout_no_forced_expiry();
}
