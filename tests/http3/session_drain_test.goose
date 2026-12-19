namespace http3_drain_test;

import quill from "../../vendors/quill";
import silly from "../..";

fn::main() {
    http3_drain_test::test_goaway_monotonicity_and_cutoff();
    http3_drain_test::test_sibling_reset_isolation();
    http3_drain_test::test_graceful_drain_tick();
    http3_drain_test::test_idle_timeout_and_poll_cap();
    http3_drain_test::test_alt_svc_toggle();
    http3_drain_test::test_configure_and_driver_dispatch();
}

fn test_goaway_monotonicity_and_cutoff() {
    var session = http3::H3ConnectionSession {
    };
    http3::h3_session_init(session, 0, 1, 16, 65536, 16384);
    let k0 = http3::h3_session_open_request(session, 0);
    assert(k0.slot >= 0);
    let k4 = http3::h3_session_open_request(session, 4);
    assert(k4.slot >= 0);

    var drain = http3::H3DrainState {
    };
    let cutoff1 = http3::h3_drain_begin(drain, session, 1000, 5000);
    assert(cutoff1 == 8);
    assert(http3::h3_drain_accept_or_reject(drain, 4).ok);
    let rej = http3::h3_drain_accept_or_reject(drain, 8);
    assert(!rej.ok);
    assert(rej.error_code == http3::H3_ERR_REQUEST_REJECTED);

    // Repeated GOAWAY must be monotone non-increasing
    session.conn.highest_bidi_id = 12;
    let cutoff2 = http3::h3_drain_begin(drain, session, 1100, 5000);
    assert(cutoff2 == 8);
}

fn test_sibling_reset_isolation() {
    var session = http3::H3ConnectionSession {
    };
    http3::h3_session_init(session, 0, 1, 16, 65536, 16384);
    let k0 = http3::h3_session_open_request(session, 0);
    let k4 = http3::h3_session_open_request(session, 4);
    assert(session.streams.active == 2);

    assert(http3::h3_driver_reset_stream(session, k0));
    assert(!http3::h3_driver_reset_stream(session, k0));
    assert(session.streams.active == 1);
    assert(!http3::h3_stream_current(session.streams, k0));
    assert(http3::h3_stream_current(session.streams, k4));
}

fn test_graceful_drain_tick() {
    var session = http3::H3ConnectionSession {
    };
    http3::h3_session_init(session, 0, 1, 16, 65536, 16384);
    let k0 = http3::h3_session_open_request(session, 0);
    var drain = http3::H3DrainState {
    };
    let _ = http3::h3_drain_begin(drain, session, 1000, 5000);
    assert(!http3::h3_drain_tick(drain, session, 2000));
    assert(http3::h3_driver_reset_stream(session, k0));
    assert(http3::h3_drain_tick(drain, session, 2000));
    assert(drain.closed);
    assert(drain.close_error_code == http3::H3_ERR_NO_ERROR);
}

fn test_idle_timeout_and_poll_cap() {
    var owner = http3::H3OwnerStorage {
    };
    let disabled_cfg = http3::default_http3_listener_config();
    http3::h3_owner_init(owner, disabled_cfg, -1, 1000);
    assert(!owner.initialized);
    assert(http3::h3_driver_next_poll_timeout_ms(owner, 100, 1000) == 100);

    var cfg = http3::default_http3_listener_config();
    cfg.enabled = true;
    cfg.idle_timeout_ms = 50;
    http3::h3_owner_init(owner, cfg, 7, 1000);
    owner.last_activity_ms.push(1000);
    http3::h3_driver_recompute_expiry(owner);
    assert(http3::h3_driver_next_poll_timeout_ms(owner, 100, 1020) == 30);
    assert(!http3::h3_driver_check_idle(owner, 0, 1049));
    assert(http3::h3_driver_check_idle(owner, 0, 1050));
}

fn test_alt_svc_toggle() {
    var cfg = http3::default_http3_listener_config();
    var out: u8[>..] = [];
    assert(!http3::http3_alt_svc_header_value(cfg, out));
    cfg.enabled = true;
    cfg.port = 443;
    assert(!http3::http3_alt_svc_header_value(cfg, out));
    cfg.advertise_alt_svc = true;
    assert(http3::http3_alt_svc_header_value(cfg, out));
    assert(out == "h3=\":443\"; ma=86400");

    var line: u8[>..] = [];
    assert(!http3::h3_maybe_append_alt_svc_line(cfg, false, line));
    assert(line.len == 0);
    assert(http3::h3_maybe_append_alt_svc_line(cfg, true, line));
    assert(line == "Alt-Svc: h3=\":443\"; ma=86400\r\n");

    var h1_wire: u8[>..] = [];
    for b in "HTTP/1.1 200 OK\r\n\r\n" {
        h1_wire.push(b);
    }
    assert(silly::append_h1_alt_svc_if_enabled(h1_wire, cfg, true));
    assert(h1_wire == "HTTP/1.1 200 OK\r\nAlt-Svc: h3=\":443\"; ma=86400\r\n\r\n");

    let decoded_cfg = http3::http3_config_from_handle(443);
    assert(decoded_cfg.enabled && decoded_cfg.advertise_alt_svc && decoded_cfg.port == 443);
    let zero_cfg = http3::http3_config_from_handle(0);
    assert(!zero_cfg.enabled);
}

fn test_configure_and_driver_dispatch() {
    var slot: i64 = 0;
    http3::configure_http3_listener(slot, 42);
    assert(slot == 42);

    var owner = http3::H3OwnerStorage {
    };
    http3::h3_driver_loop_tick(owner, 0, false, 1000);
    assert(!owner.initialized);

    var cfg = http3::default_http3_listener_config();
    cfg.enabled = true;
    cfg.idle_timeout_ms = 100;
    http3::h3_owner_init(owner, cfg, 9, 1000);
    owner.last_activity_ms.push(1000);
    owner.drains.push(http3::H3DrainState {
    });
    assert(http3::h3_driver_dispatch_event(owner, 1, 0, 0, 1010));
    assert(http3::h3_driver_dispatch_event(owner, 4, 0, 0, 1020));
    assert(http3::h3_driver_dispatch_event(owner, 5, 0, 4, 1030));
    assert(http3::h3_driver_dispatch_event(owner, 6, 0, 0, 1040));
    assert(owner.drains[0].closed);

    var session = http3::H3ConnectionSession {
    };
    http3::h3_session_init(session, 0, 1, 16, 65536, 16384);
    let k0 = http3::h3_session_open_request(session, 0);
    let k4 = http3::h3_session_open_request(session, 4);
    assert(http3::h3_driver_dispatch_stream_event(owner, session, k0, http3::H3_EV_STREAM_RESET, 0, 1050));
    assert(!http3::h3_stream_current(session.streams, k0));
    assert(http3::h3_stream_current(session.streams, k4));
}
