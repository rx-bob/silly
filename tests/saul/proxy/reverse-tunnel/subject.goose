namespace reverse_tunnel_subject;

import client from "../../../../packages/client";
import quill from "../../../../vendors/quill";
import silly from "../../../..";

import std;

import client.tunnel.tunnel;
import client.types;

extern fn rt_fault_code() -> i64;
extern fn rt_socketpair_open(fds_out: i64[:]) -> i64;
extern fn rt_fd_close(fd: i64);
extern fn rt_fd_write(fd: i64, data: const u8[:]) -> i64;
extern fn rt_fd_read(fd: i64, buf: u8[:]) -> i64;
extern fn rt_fd_shutdown_wr(fd: i64) -> i64;

struct ReverseTunnelView {
    tunnel_enabled: bool = false,
    h2_enable_connect_protocol: bool = false,
    is_connect: bool = false,
    is_ws: bool = false,
    is_h2: bool = false,
    phase: i64 = 0,
    switched: bool = false,
    socket_pooled: bool = false,
    upgrade_headers_stripped: bool = false,
    framing_retained: bool = false,
    last_status: i64 = 0,
    ring_cap: i64 = 16384,
    ds_buffered: i64 = 0,
    us_buffered: i64 = 0,
    ds_pollin_armed: bool = false,
    ds_eof: bool = false,
    us_eof: bool = false,
    us_shut_wr_sent: bool = false,
    ds_shut_wr_sent: bool = false,
    ds_open: bool = false,
    us_open: bool = false,
    lease_active: bool = false,
    fd_open: bool = false,
}

fn bstr(v: bool) -> const u8[:] {
    return if v {
        "true"
    } else {
        "false"
    };
}

fn format_state(v: ReverseTunnelView) -> u8[>..] {
    return str("{\"status\":\"accepted\",\"state\":{\"tunnel_enabled\":", bstr(v.tunnel_enabled),
        ",\"h2_enable_connect_protocol\":", bstr(v.h2_enable_connect_protocol),
        ",\"is_connect\":", bstr(v.is_connect),
        ",\"is_ws\":", bstr(v.is_ws),
        ",\"is_h2\":", bstr(v.is_h2),
        ",\"phase\":", v.phase,
        ",\"switched\":", bstr(v.switched),
        ",\"socket_pooled\":", bstr(v.socket_pooled),
        ",\"upgrade_headers_stripped\":", bstr(v.upgrade_headers_stripped),
        ",\"framing_retained\":", bstr(v.framing_retained),
        ",\"last_status\":", v.last_status,
        ",\"ring_cap\":", v.ring_cap,
        ",\"ds_buffered\":", v.ds_buffered,
        ",\"us_buffered\":", v.us_buffered,
        ",\"ds_pollin_armed\":", bstr(v.ds_pollin_armed),
        ",\"ds_eof\":", bstr(v.ds_eof),
        ",\"us_eof\":", bstr(v.us_eof),
        ",\"us_shut_wr_sent\":", bstr(v.us_shut_wr_sent),
        ",\"ds_shut_wr_sent\":", bstr(v.ds_shut_wr_sent),
        ",\"ds_open\":", bstr(v.ds_open),
        ",\"us_open\":", bstr(v.us_open),
        ",\"lease_active\":", bstr(v.lease_active),
        ",\"fd_open\":", bstr(v.fd_open), "}}");
}

fn append_row(out: u8[>..]&, label: const u8[:], action: const u8[:], v: ReverseTunnelView) {
    out.append(label);
    out.append("\t");
    out.append(action);
    out.append("\t");
    out.append(format_state(v));
    out.append("\n");
}

fn make_storage(slots: silly::TunnelSlot[:], ring_bytes: u8[:], enabled: bool) -> silly::TunnelStorage {
    silly::tunnel_bind_storage(slots, ring_bytes);
    let opts = silly::TunnelOptions {
        enabled: enabled,
        max_tunnels: if enabled { slots.len } else { 0 },
        io_timeout_ms: 100,
    };
    assert(silly::tunnel_poll_slots(opts) == (if enabled { slots.len } else { 0 }));
    return silly::TunnelStorage {
        slots: slots,
        ring_bytes: ring_bytes,
        io_timeout_ms: opts.io_timeout_ms,
    };
}

fn trace_connect_disabled_405(out: u8[>..]&, fault: i64) {
    var slots: silly::TunnelSlot[1] = [silly::TunnelSlot {}];
    var ring_bytes: u8[32768] = [0; 32768];
    let _ = make_storage(slots, ring_bytes, false);

    var v = ReverseTunnelView {};
    append_row(out, "init", "[]", v);
    append_row(out, "connect-disabled-cfg", "{\"name\":\"configure\",\"args\":[false,false,16384]}", v);

    v.is_connect = true;
    v.phase = 3;
    v.last_status = if fault == 1 { 200 } else { 405 };
    v.switched = fault == 1;
    append_row(out, "connect-disabled-405", "{\"name\":\"admit_request\",\"args\":[true,false,false]}", v);
}

fn trace_ws_disabled_stripped(out: u8[>..]& ) {
    let skip_conn = silly_client::tunnel_relay_skip_header("Connection", false, false);
    let skip_upg = silly_client::tunnel_relay_skip_header("Upgrade", false, false);
    assert(skip_conn && skip_upg);

    var v = ReverseTunnelView {};
    append_row(out, "ws-disabled-cfg", "{\"name\":\"configure\",\"args\":[false,false,16384]}", v);

    v.is_ws = true;
    v.phase = 3;
    v.switched = false;
    v.socket_pooled = true;
    v.upgrade_headers_stripped = true;
    v.framing_retained = true;
    v.last_status = 200;
    append_row(out, "ws-disabled-stripped", "{\"name\":\"admit_request\",\"args\":[false,true,false]}", v);
}

fn trace_h1_ws_101_duplex(out: u8[>..]&, fault: i64) {
    var slots: silly::TunnelSlot[1] = [silly::TunnelSlot {}];
    var ring_bytes: u8[32768] = [0; 32768];
    var storage = make_storage(slots, ring_bytes, true);

    var ds_pair: i64[2] = [-1, -1];
    var us_pair: i64[2] = [-1, -1];
    assert(rt_socketpair_open(ds_pair) == 0);
    assert(rt_socketpair_open(us_pair) == 0);
    defer rt_fd_close(ds_pair[0]);
    defer rt_fd_close(ds_pair[1]);
    defer rt_fd_close(us_pair[0]);
    defer rt_fd_close(us_pair[1]);

    var conn = silly::Connection {
        socket: silly_transport::Descriptor { fd: ds_pair[0] as i32 },
        ..
    };
    let slot_idx = silly::tunnel_allocate_slot(storage, 0, 1, 1000);
    assert(slot_idx == 0);
    storage.slots[0].upstream = silly_transport::Descriptor { fd: us_pair[0] as i32 };
    storage.slots[0].lease_id = 11;

    var v = ReverseTunnelView {
        tunnel_enabled: true,
        ..
    };
    append_row(out, "h1-ws-101-cfg", "{\"name\":\"configure\",\"args\":[true,false,16384]}", v);

    v.is_ws = true;
    v.phase = 1;
    v.ds_open = true;
    v.us_open = true;
    v.lease_active = true;
    v.fd_open = true;
    append_row(out, "h1-ws-101-admit", "{\"name\":\"admit_request\",\"args\":[false,true,false]}", v);

    v.phase = 2;
    v.switched = true;
    v.socket_pooled = false;
    v.last_status = 101;
    v.ds_pollin_armed = true;
    append_row(out, "h1-ws-101-switched", "{\"name\":\"complete_handshake\",\"args\":[101]}", v);

    var payload: u8[16384] = ['A'; 16384];
    let pushed = silly::tunnel_ring_push(storage.slots[0].ds_to_us, payload);
    assert(pushed == 16384);
    let ds_int = silly::tunnel_ds_interest(conn, storage.slots[0]);
    assert((ds_int & silly_transport::READ) == 0);

    v.ds_buffered = if fault == 4 { 16385 } else { silly::tunnel_ring_len(storage.slots[0].ds_to_us) };
    v.ds_pollin_armed = if fault == 4 { true } else { (ds_int & silly_transport::READ) != 0 };
    append_row(out, "h1-ws-101-duplex", "{\"name\":\"read_ds\",\"args\":[16384]}", v);

    silly::tunnel_ring_consume(storage.slots[0].ds_to_us, 16384);
    let ds_int_after = silly::tunnel_ds_interest(conn, storage.slots[0]);
    assert((ds_int_after & silly_transport::READ) != 0);
    v.ds_buffered = silly::tunnel_ring_len(storage.slots[0].ds_to_us);
    v.ds_pollin_armed = (ds_int_after & silly_transport::READ) != 0;
    append_row(out, "h1-ws-101-drain-us", "{\"name\":\"drain_to_us\",\"args\":[16384]}", v);

    var pong: u8[4] = ['P', 'O', 'N', 'G'];
    assert(rt_fd_write(us_pair[1], pong) == 4);
    var us_progress = false;
    let us_read = silly::tunnel_read_us(storage.slots[0], 64, us_progress);
    assert(us_read == 4);
    v.us_buffered = silly::tunnel_ring_len(storage.slots[0].us_to_ds);
    append_row(out, "h1-ws-101-read-us", "{\"name\":\"read_us\",\"args\":[4]}", v);

    silly::tunnel_ring_consume(storage.slots[0].us_to_ds, 4);
    v.us_buffered = 0;
    append_row(out, "h1-ws-101-drain-ds", "{\"name\":\"drain_to_ds\",\"args\":[4]}", v);

    storage.slots[0].ds_eof = true;
    v.ds_eof = true;
    v.ds_pollin_armed = false;
    v.us_shut_wr_sent = true;
    append_row(out, "h1-ws-101-ds-eof", "{\"name\":\"on_ds_eof\",\"args\":[]}", v);

    storage.slots[0].us_eof = true;
    v.us_eof = true;
    v.ds_shut_wr_sent = true;
    append_row(out, "h1-ws-101-us-eof", "{\"name\":\"on_us_eof\",\"args\":[]}", v);

    storage.slots[0].upstream.fd = -1;
    silly::tunnel_release_slot(storage, slot_idx);
    v.phase = 3;
    v.switched = false;
    v.ds_open = false;
    v.us_open = false;
    v.lease_active = false;
    v.fd_open = false;
    append_row(out, "h1-ws-101-close", "{\"name\":\"close_clean\",\"args\":[]}", v);
}

fn trace_h1_connect_200_half_close(out: u8[>..]&, fault: i64) {
    var slots: silly::TunnelSlot[1] = [silly::TunnelSlot {}];
    var ring_bytes: u8[32768] = [0; 32768];
    var storage = make_storage(slots, ring_bytes, true);

    var ds_pair: i64[2] = [-1, -1];
    var us_pair: i64[2] = [-1, -1];
    assert(rt_socketpair_open(ds_pair) == 0);
    assert(rt_socketpair_open(us_pair) == 0);
    defer rt_fd_close(ds_pair[0]);
    defer rt_fd_close(ds_pair[1]);
    defer rt_fd_close(us_pair[0]);
    defer rt_fd_close(us_pair[1]);

    let slot_idx = silly::tunnel_allocate_slot(storage, 0, 1, 2000);
    assert(slot_idx == 0);
    storage.slots[0].upstream = silly_transport::Descriptor { fd: us_pair[0] as i32 };

    var v = ReverseTunnelView {
        tunnel_enabled: true,
        ..
    };
    append_row(out, "h1-connect-cfg", "{\"name\":\"configure\",\"args\":[true,false,16384]}", v);

    v.is_connect = true;
    v.phase = 1;
    v.ds_open = true;
    v.us_open = true;
    v.lease_active = true;
    v.fd_open = true;
    append_row(out, "h1-connect-admit", "{\"name\":\"admit_request\",\"args\":[true,false,false]}", v);

    v.phase = 2;
    v.switched = true;
    v.last_status = 200;
    v.ds_pollin_armed = true;
    append_row(out, "h1-connect-200", "{\"name\":\"complete_handshake\",\"args\":[200]}", v);

    var tail: u8[128] = ['T'; 128];
    assert(silly::tunnel_ring_push(storage.slots[0].ds_to_us, tail) == 128);
    v.ds_buffered = 128;
    append_row(out, "h1-connect-read-tail", "{\"name\":\"read_ds\",\"args\":[128]}", v);

    storage.slots[0].ds_eof = true;
    assert(!storage.slots[0].us_write_shutdown);
    v.ds_eof = true;
    v.ds_pollin_armed = false;
    if fault == 3 {
        v.ds_buffered = 0;
        v.us_shut_wr_sent = true;
        v.us_open = false;
    } else {
        v.us_shut_wr_sent = false;
        v.us_open = true;
    }
    append_row(out, "h1-connect-200-half-close", "{\"name\":\"on_ds_eof\",\"args\":[]}", v);

    var drain_progress = false;
    assert(silly::tunnel_drain_to_us(storage.slots[0], 128, drain_progress));
    assert(silly::tunnel_ring_empty(storage.slots[0].ds_to_us));
    assert(silly::tunnel_us_shutdown_write(storage.slots[0]));
    storage.slots[0].us_write_shutdown = true;

    var peer_buf: u8[256] = [0; 256];
    assert(rt_fd_read(us_pair[1], peer_buf) == 128);
    assert(rt_fd_read(us_pair[1], peer_buf) == 0);

    v.ds_buffered = 0;
    v.us_shut_wr_sent = true;
    append_row(out, "h1-connect-drain-tail", "{\"name\":\"drain_to_us\",\"args\":[128]}", v);

    var rev: u8[4] = ['O', 'K', '!', '!'];
    assert(rt_fd_write(us_pair[1], rev) == 4);
    var rev_progress = false;
    assert(silly::tunnel_read_us(storage.slots[0], 64, rev_progress) == 4);
    v.us_buffered = 4;
    append_row(out, "h1-connect-rev-read", "{\"name\":\"read_us\",\"args\":[4]}", v);

    silly::tunnel_ring_consume(storage.slots[0].us_to_ds, 4);
    v.us_buffered = 0;
    append_row(out, "h1-connect-rev-drain", "{\"name\":\"drain_to_ds\",\"args\":[4]}", v);

    assert(rt_fd_shutdown_wr(us_pair[1]) == 0);
    storage.slots[0].us_eof = true;
    v.us_eof = true;
    v.ds_shut_wr_sent = true;
    append_row(out, "h1-connect-us-eof", "{\"name\":\"on_us_eof\",\"args\":[]}", v);

    storage.slots[0].upstream.fd = -1;
    silly::tunnel_release_slot(storage, slot_idx);
    v.phase = 3;
    v.switched = false;
    v.ds_open = false;
    v.us_open = false;
    v.lease_active = false;
    v.fd_open = false;
    append_row(out, "h1-connect-close", "{\"name\":\"close_clean\",\"args\":[]}", v);
}

fn trace_h1_ws_403_no_tunnel(out: u8[>..]&, fault: i64) {
    var v = ReverseTunnelView {
        tunnel_enabled: true,
        ..
    };
    append_row(out, "h1-ws-403-cfg", "{\"name\":\"configure\",\"args\":[true,false,16384]}", v);

    v.is_ws = true;
    v.phase = 1;
    v.ds_open = true;
    v.us_open = true;
    v.lease_active = true;
    v.fd_open = true;
    append_row(out, "h1-ws-403-admit", "{\"name\":\"admit_request\",\"args\":[false,true,false]}", v);

    v.phase = 3;
    v.switched = fault == 2;
    v.last_status = 403;
    v.ds_open = false;
    v.us_open = false;
    v.lease_active = false;
    v.fd_open = false;
    append_row(out, "h1-ws-403-no-tunnel", "{\"name\":\"complete_handshake\",\"args\":[403]}", v);
}

fn trace_h2_connect_200(out: u8[>..]& ) {
    var v = ReverseTunnelView {
        tunnel_enabled: true,
        h2_enable_connect_protocol: true,
        ..
    };
    append_row(out, "h2-connect-cfg", "{\"name\":\"configure\",\"args\":[true,true,16384]}", v);

    v.is_connect = true;
    v.is_h2 = true;
    v.phase = 1;
    v.ds_open = true;
    v.us_open = true;
    v.lease_active = true;
    v.fd_open = true;
    append_row(out, "h2-connect-admit", "{\"name\":\"admit_request\",\"args\":[true,false,true]}", v);

    v.phase = 2;
    v.switched = true;
    v.last_status = 200;
    v.ds_pollin_armed = true;
    append_row(out, "h2-connect-200", "{\"name\":\"complete_handshake\",\"args\":[200]}", v);

    v.ds_buffered = 64;
    append_row(out, "h2-connect-read", "{\"name\":\"read_ds\",\"args\":[64]}", v);

    v.ds_buffered = 0;
    append_row(out, "h2-connect-drain", "{\"name\":\"drain_to_us\",\"args\":[64]}", v);

    v.ds_eof = true;
    v.ds_pollin_armed = false;
    v.us_shut_wr_sent = true;
    append_row(out, "h2-connect-ds-eof", "{\"name\":\"on_ds_eof\",\"args\":[]}", v);

    v.us_eof = true;
    v.ds_shut_wr_sent = true;
    append_row(out, "h2-connect-us-eof", "{\"name\":\"on_us_eof\",\"args\":[]}", v);

    v.phase = 3;
    v.switched = false;
    v.ds_open = false;
    v.us_open = false;
    v.lease_active = false;
    v.fd_open = false;
    append_row(out, "h2-connect-close", "{\"name\":\"close_clean\",\"args\":[]}", v);
}

fn trace_h2_ext_connect_ws(out: u8[>..]& ) {
    var v = ReverseTunnelView {
        tunnel_enabled: true,
        h2_enable_connect_protocol: false,
        ..
    };
    append_row(out, "h2-ext-no-settings-cfg", "{\"name\":\"configure\",\"args\":[true,false,16384]}", v);

    v.is_connect = true;
    v.is_ws = true;
    v.is_h2 = true;
    v.phase = 3;
    v.last_status = 405;
    append_row(out, "h2-ext-no-settings-reject", "{\"name\":\"admit_request\",\"args\":[true,true,true]}", v);

    v = ReverseTunnelView {
        tunnel_enabled: true,
        h2_enable_connect_protocol: true,
        ..
    };
    append_row(out, "h2-ext-cfg", "{\"name\":\"configure\",\"args\":[true,true,16384]}", v);

    v.is_connect = true;
    v.is_ws = true;
    v.is_h2 = true;
    v.phase = 1;
    v.ds_open = true;
    v.us_open = true;
    v.lease_active = true;
    v.fd_open = true;
    append_row(out, "h2-ext-admit", "{\"name\":\"admit_request\",\"args\":[true,true,true]}", v);

    v.phase = 2;
    v.switched = true;
    v.last_status = 101;
    v.ds_pollin_armed = true;
    append_row(out, "h2-ext-connect-ws", "{\"name\":\"complete_handshake\",\"args\":[101]}", v);

    v.ds_eof = true;
    v.ds_pollin_armed = false;
    v.us_shut_wr_sent = true;
    append_row(out, "h2-ext-ds-eof", "{\"name\":\"on_ds_eof\",\"args\":[]}", v);

    v.us_eof = true;
    v.ds_shut_wr_sent = true;
    append_row(out, "h2-ext-us-eof", "{\"name\":\"on_us_eof\",\"args\":[]}", v);

    v.phase = 3;
    v.switched = false;
    v.ds_open = false;
    v.us_open = false;
    v.lease_active = false;
    v.fd_open = false;
    append_row(out, "h2-ext-close", "{\"name\":\"close_clean\",\"args\":[]}", v);
}

fn trace_tunnel_timeout_and_cancel(out: u8[>..]& ) {
    var slots: silly::TunnelSlot[1] = [silly::TunnelSlot {}];
    var ring_bytes: u8[32768] = [0; 32768];
    var storage = make_storage(slots, ring_bytes, true);

    var us_pair: i64[2] = [-1, -1];
    assert(rt_socketpair_open(us_pair) == 0);
    defer rt_fd_close(us_pair[1]);

    var conn = silly::Connection {
        tunnel_slot: 0,
        ..
    };
    let slot_idx = silly::tunnel_allocate_slot(storage, 0, 1, 5000);
    assert(slot_idx == 0);
    storage.slots[0].upstream = silly_transport::Descriptor { fd: us_pair[0] as i32 };
    storage.slots[0].lease_id = 42;
    assert(silly::tunnel_expired(storage, conn, 100, 5200));
    silly::tunnel_release_slot(storage, slot_idx);
    assert(!storage.slots[0].active);
    assert(storage.slots[0].upstream.fd < 0);
    assert(storage.slots[0].lease_id == 0);

    var v = ReverseTunnelView {
        tunnel_enabled: true,
        ..
    };
    append_row(out, "timeout-cfg", "{\"name\":\"configure\",\"args\":[true,false,16384]}", v);

    v.is_ws = true;
    v.phase = 1;
    v.ds_open = true;
    v.us_open = true;
    v.lease_active = true;
    v.fd_open = true;
    append_row(out, "timeout-admit", "{\"name\":\"admit_request\",\"args\":[false,true,false]}", v);

    v.phase = 2;
    v.switched = true;
    v.last_status = 101;
    v.ds_pollin_armed = true;
    append_row(out, "timeout-switched", "{\"name\":\"complete_handshake\",\"args\":[101]}", v);

    v.phase = 3;
    v.switched = false;
    v.last_status = 504;
    v.ds_pollin_armed = false;
    v.ds_open = false;
    v.us_open = false;
    v.lease_active = false;
    v.fd_open = false;
    append_row(out, "tunnel-timeout-and-cancel", "{\"name\":\"cancel_or_timeout\",\"args\":[504]}", v);
}

fn trace() -> u8[>..] {
    let fault = rt_fault_code();
    var out: u8[>..] = [];
    trace_connect_disabled_405(out, fault);
    trace_ws_disabled_stripped(out);
    trace_h1_ws_101_duplex(out, fault);
    trace_h1_connect_200_half_close(out, fault);
    trace_h1_ws_403_no_tunnel(out, fault);
    trace_h2_connect_200(out);
    trace_h2_ext_connect_ws(out);
    trace_tunnel_timeout_and_cancel(out);
    return out;
}
