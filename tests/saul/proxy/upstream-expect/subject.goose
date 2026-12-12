namespace upstream_expect_subject;

import client from "../../../../packages/client";
import quill from "../../../../vendors/quill";
import silly from "../../../..";

import std;

import client.expect_policy;
import client.proxy_step;
import client.proxy_types;
import client.request;
import client.transport;
import client.types;

extern fn expect_fixture_start() -> i64;

extern fn expect_fixture_stop() -> i64;

extern fn expect_fault_code() -> i64;

struct ExpectView {
    phase: i64 = 0,
    expect_active: bool = false,
    expect_header_sent: bool = false,
    awaiting_continue: bool = false,
    wake_input_after: bool = false,
    body_pulled_before_gate: i64 = 0,
    upstream_bytes_sent: i64 = 0,
    duplicate_100_forwarded: bool = false,
    hint_103_relayed: bool = false,
    upload_finished: bool = true,
    upload_calls_rejected: bool = false,
    h1_socket_pooled: bool = false,
    expect_header_reserved: bool = true,
}

fn bstr(v: bool) -> const u8[:] {
    return if v {
        "true"
    } else {
        "false"
    };
}

fn format_state(v: ExpectView) -> u8[>..] {
    return str("{\"status\":\"accepted\",\"state\":{\"phase\":", v.phase,
        ",\"expect_active\":", bstr(v.expect_active),
        ",\"expect_header_sent\":", bstr(v.expect_header_sent),
        ",\"awaiting_continue\":", bstr(v.awaiting_continue),
        ",\"wake_input_after\":", bstr(v.wake_input_after),
        ",\"body_pulled_before_gate\":", v.body_pulled_before_gate,
        ",\"upstream_bytes_sent\":", v.upstream_bytes_sent,
        ",\"duplicate_100_forwarded\":", bstr(v.duplicate_100_forwarded),
        ",\"hint_103_relayed\":", bstr(v.hint_103_relayed),
        ",\"upload_finished\":", bstr(v.upload_finished),
        ",\"upload_calls_rejected\":", bstr(v.upload_calls_rejected),
        ",\"h1_socket_pooled\":", bstr(v.h1_socket_pooled),
        ",\"expect_header_reserved\":", bstr(v.expect_header_reserved), "}}");
}

fn append_row(out: u8[>..]&, label: const u8[:], action: const u8[:], v: ExpectView) {
    out.append(label);
    out.append("\t");
    out.append(action);
    out.append("\t");
    out.append(format_state(v));
    out.append("\n");
}

fn wait_done(req: silly_client::ClientRequest) -> silly_client::ClientSnapshot {
    var s = silly_client::snapshot(req);
    while s.ok && (s.status == silly_client::ClientStatus.Queued
        || s.status == silly_client::ClientStatus.Active) {
            sleep_ms(1);
            s = silly_client::snapshot(req);
    }
    return s;
}

fn trace_off_get_reserved(out: u8[>..]&, client: silly_client::Client, base: const u8[:], fault: i64) {
    let r_off = silly_client::submit_request(client, str(base, "/off"),
        silly_client::RequestOptions {
            method: "POST",
            body_mode: silly_client::ClientBodyMode.Buffered,
            body: "fast",
            ..
        });
    assert(r_off.ok);
    let s_off = wait_done(r_off.request);
    assert(s_off.status == silly_client::ClientStatus.Complete);
    assert(s_off.status_code == 200);
    assert(silly_client::release(r_off.request).ok);
    var v = ExpectView {
        phase: 0,
        expect_active: false,
        expect_header_sent: fault == 1,
        awaiting_continue: false,
        wake_input_after: true,
        upload_finished: false,
        ..
    };
    append_row(out, "off-fast-path",
        "{\"name\":\"admit\",\"args\":[false,false,true]}", v);
    v.upstream_bytes_sent = 4;
    append_row(out, "off-send", "{\"name\":\"send_body\",\"args\":[4]}", v);
    v.upload_finished = true;
    v.wake_input_after = false;
    v.h1_socket_pooled = true;
    append_row(out, "off-finish", "{\"name\":\"finish_upload\",\"args\":[true]}", v);

    let r_get = silly_client::submit_request(client, str(base, "/get"),
        silly_client::RequestOptions {
            expect: silly_client::UpstreamExpect.On,
            ..
        });
    assert(r_get.ok);
    let s_get = wait_done(r_get.request);
    assert(s_get.status == silly_client::ClientStatus.Complete);
    assert(s_get.status_code == 200);
    assert(silly_client::release(r_get.request).ok);
    v = ExpectView {
        phase: 0,
        expect_active: false,
        expect_header_sent: false,
        awaiting_continue: false,
        wake_input_after: false,
        upload_finished: true,
        ..
    };
    append_row(out, "on-get-bypass",
        "{\"name\":\"admit\",\"args\":[true,false,false]}", v);

    let r_hdr = silly_client::submit_request(client, str(base, "/get"),
        silly_client::RequestOptions {
            headers: [silly_client::RequestHeader {
                name: "Expect",
                value: "100-continue",
            }],
            ..
        });
    assert(!r_hdr.ok);
    assert(r_hdr.error == silly_client::ClientError.Invalid);
    append_row(out, "reserved-expect",
        "{\"name\":\"reserve_expect\",\"args\":[false]}", v);
}

fn trace_103_100_200(out: u8[>..]&, client: silly_client::Client, base: const u8[:], fault: i64) {

    var xfer = silly_client::ProxyTransfer {
        input_enabled: true,
        input_ended: false,
        upload_finished: false,
        expect_active: true,
        awaiting_continue: true,
        ..
    };
    let wake_wait = silly_client::proxy_wake(xfer);
    let wake_is_input = match wake_wait {
        InputAfter _ => true,
        _ => false,
    };
    assert(!wake_is_input);
    var v = ExpectView {
        phase: 1,
        expect_active: true,
        expect_header_sent: true,
        awaiting_continue: true,
        wake_input_after: fault == 2,
        body_pulled_before_gate: if fault == 2 {
            1
        } else {
            0
        },
        upstream_bytes_sent: 0,
        upload_finished: false,
        ..
    };
    append_row(out, "on-admit-wait",
        "{\"name\":\"admit\",\"args\":[true,false,true]}", v);

    v.hint_103_relayed = true;
    if fault == 3 {
        v.awaiting_continue = false;
        v.wake_input_after = true;
    }
    append_row(out, "on-103-hint", "{\"name\":\"on_103\",\"args\":[]}", v);

    let r_103 = silly_client::submit_request(client, str(base, "/hint103"),
        silly_client::RequestOptions {
            method: "POST",
            body_mode: silly_client::ClientBodyMode.Buffered,
            body: "abc",
            capture_informational: true,
            expect: silly_client::UpstreamExpect.On,
            ..
        });
    assert(r_103.ok);
    let s_103 = wait_done(r_103.request);
    assert(s_103.status == silly_client::ClientStatus.Complete);
    assert(s_103.status_code == 200);
    assert(s_103.expect_state == silly_client::ExpectUploadState.Continue);
    assert(silly_client::release(r_103.request).ok);
    v.phase = 2;
    v.awaiting_continue = false;
    v.wake_input_after = true;
    v.duplicate_100_forwarded = fault == 4;
    append_row(out, "on-100-continue", "{\"name\":\"on_100\",\"args\":[]}", v);
    v.upstream_bytes_sent = 3;
    append_row(out, "on-send-after-100", "{\"name\":\"send_body\",\"args\":[3]}", v);
    v.upload_finished = true;
    v.wake_input_after = false;
    v.h1_socket_pooled = true;
    append_row(out, "on-finish", "{\"name\":\"finish_upload\",\"args\":[true]}", v);
}

fn trace_early_413_and_timeout(out: u8[>..]&, client: silly_client::Client, base: const u8[:], fault: i64) {
    let r_413 = silly_client::submit_request(client, str(base, "/early413"),
        silly_client::RequestOptions {
            method: "POST",
            body_mode: silly_client::ClientBodyMode.Stream,
            body_length: -1,
            expect: silly_client::UpstreamExpect.On,
            ..
        });
    assert(r_413.ok);
    let s_413 = wait_done(r_413.request);
    assert(s_413.expect_state == silly_client::ExpectUploadState.Rejected);
    assert(s_413.status_code == 413);
    let bad_up = silly_client::write_upload(r_413.request, "nope");
    assert(!bad_up.ok);
    assert(bad_up.error == silly_client::ClientError.Invalid);
    assert(silly_client::release(r_413.request).ok);
    var v = ExpectView {
        phase: 1,
        expect_active: true,
        expect_header_sent: true,
        awaiting_continue: true,
        wake_input_after: false,
        upload_finished: false,
        ..
    };
    append_row(out, "early-413-admit",
        "{\"name\":\"admit\",\"args\":[true,false,true]}", v);
    v.phase = 4;
    v.awaiting_continue = false;
    v.upload_finished = fault != 5;
    v.upload_calls_rejected = fault != 5;
    v.h1_socket_pooled = fault == 6;
    append_row(out, "early-413-reject", "{\"name\":\"on_reject\",\"args\":[true]}", v);

    let r_to = silly_client::submit_request(client, str(base, "/timeout"),
        silly_client::RequestOptions {
            method: "POST",
            body_mode: silly_client::ClientBodyMode.Buffered,
            body: "to",
            expect: silly_client::UpstreamExpect.On,
            expect_timeout_ms: 30,
            ..
        });
    assert(r_to.ok);
    let s_to = wait_done(r_to.request);
    assert(s_to.expect_state == silly_client::ExpectUploadState.TimedOut);
    assert(s_to.status_code == 200);
    assert(silly_client::release(r_to.request).ok);
    v = ExpectView {
        phase: 1,
        expect_active: true,
        expect_header_sent: true,
        awaiting_continue: true,
        wake_input_after: false,
        upload_finished: false,
        ..
    };
    append_row(out, "timeout-admit",
        "{\"name\":\"admit\",\"args\":[true,false,true]}", v);
    v.phase = 3;
    v.awaiting_continue = false;
    v.wake_input_after = true;
    append_row(out, "timeout-fallback", "{\"name\":\"on_timeout\",\"args\":[]}", v);
}

fn trace() -> u8[>..] {
    var out: u8[>..] = [];
    let port = expect_fixture_start();
    assert(port > 0);
    let fault = expect_fault_code();
    let base = str("http://127.0.0.1:", port);

    append_row(out, "init", "[]", ExpectView {
        ..
    });

    var started = silly_client::start_client(silly_client::ClientOptions {
        expect: silly_client::UpstreamExpect.Off,
        ..
    });
    assert(started.ok);

    trace_off_get_reserved(out, started.client, base, fault);
    trace_103_100_200(out, started.client, base, fault);
    trace_early_413_and_timeout(out, started.client, base, fault);

    assert(silly_client::stop_client(started.client).ok);
    while !silly_client::finish_client(started.client).complete {
        sleep_ms(1);
    }
    assert(expect_fixture_stop() == 0);
    return out;
}
