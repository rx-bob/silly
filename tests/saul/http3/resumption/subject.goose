namespace http3_resumption_subject;

import silly from "../../../..";

import std;

import silly.src.http3.resumption.ticket;

extern fn h3_resumption_fault_code() -> i64;

struct ResumptionView {
    resumption_enabled: bool = true,
    allow_early_data: bool = false,
    ticket_valid: bool = false,
    key_epoch: i64 = 1,
    prev_key_valid: bool = false,
    tp_compat: bool = true,
    resumed_1rtt: bool = false,
    early_data_accepted: bool = false,
    ticket_renewed: bool = false,
    full_handshake: bool = false,
    http_status: i64 = 0,
    last_action_ok: bool = true,
}

fn bstr(v: bool) -> const u8[:] {
    return if v {
        "true"
    } else {
        "false"
    };
}

fn eq_str(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len {
        return false;
    }
    for i in a.len {
        if a[i] != b[i] {
            return false;
        }
    }
    return true;
}

fn format_state(v: ResumptionView) -> u8[>..] {
    return str("{\"status\":\"accepted\",\"state\":{\"resumption_enabled\":", bstr(v.resumption_enabled),
        ",\"allow_early_data\":", bstr(v.allow_early_data),
        ",\"ticket_valid\":", bstr(v.ticket_valid),
        ",\"key_epoch\":", v.key_epoch,
        ",\"prev_key_valid\":", bstr(v.prev_key_valid),
        ",\"tp_compat\":", bstr(v.tp_compat),
        ",\"resumed_1rtt\":", bstr(v.resumed_1rtt),
        ",\"early_data_accepted\":", bstr(v.early_data_accepted),
        ",\"ticket_renewed\":", bstr(v.ticket_renewed),
        ",\"full_handshake\":", bstr(v.full_handshake),
        ",\"http_status\":", v.http_status,
        ",\"last_action_ok\":", bstr(v.last_action_ok), "}}");
}

fn append_row(out: u8[>..]&, label: const u8[:], action: const u8[:], v: ResumptionView) {
    out.append(label);
    out.append("\t");
    out.append(action);
    out.append("\t");
    out.append(format_state(v));
    out.append("\n");
}

fn view_from_decision(
    policy: http3::Http3ResumptionPolicy,
    epoch: i64,
    prev_valid: bool,
    tp_compat: bool,
    d: http3::H3ResumptionDecision,
) -> ResumptionView {
    let full = d == http3::H3ResumptionDecision.FullHandshake;
    let early = d == http3::H3ResumptionDecision.Resume0Rtt
        || d == http3::H3ResumptionDecision.Resume0RttRenew;
    let renew = d == http3::H3ResumptionDecision.Resume1RttRenew
        || d == http3::H3ResumptionDecision.Resume0RttRenew;
    return ResumptionView {
        resumption_enabled: policy.enabled,
        allow_early_data: policy.allow_early_data,
        ticket_valid: false,
        key_epoch: 1,
        prev_key_valid: false,
        tp_compat: tp_compat,
        resumed_1rtt: !full,
        early_data_accepted: early,
        ticket_renewed: renew,
        full_handshake: full,
        http_status: 0,
        last_action_ok: true,
    };
}

fn make_key(tag: u8) -> u8[16] {
    var k: u8[16] = [tag; 16];
    return k;
}

fn make_secret(tag: u8) -> u8[32] {
    var s: u8[32] = [tag; 32];
    return s;
}

fn trace_resumption_cases(out: u8[>..]&, fault: i64) {
    let p_off = http3::Http3ResumptionPolicy {
        enabled: false,
        allow_early_data: true,
        ticket_lifetime_s: 3600,
        max_tickets: 4,
    };
    var d_off = http3::h3_resumption_evaluate(
        p_off, http3::TicketSelectKind.Current, true, true, true);
    if fault == 1 {
        d_off = http3::H3ResumptionDecision.Resume0Rtt;
    }
    append_row(out, "resumption-off", "{\"name\":\"evaluate_resumption\",\"args\":[true,false,false,true,true,true]}",
        view_from_decision(p_off, 1, false, true, d_off));

    var ring = http3::Http3TicketKeyRing {
    };
    http3::h3_ticket_ring_init(ring, 4000);
    let n1 = make_key(1);
    let c1 = make_secret(11);
    let m1 = make_secret(12);
    assert(http3::h3_ticket_ring_rotate(ring, n1, c1, m1, 0));
    let n2 = make_key(2);
    let c2 = make_secret(21);
    let m2 = make_secret(22);
    assert(http3::h3_ticket_ring_rotate(ring, n2, c2, m2, 1000));

    let sel_prev = http3::h3_ticket_ring_select(ring, 1500, n1, false);
    assert(sel_prev == http3::TicketSelectKind.PreviousRenew);
    let p_1rtt = http3::Http3ResumptionPolicy {
        enabled: true,
        allow_early_data: false,
        ticket_lifetime_s: 3600,
        max_tickets: 4,
    };
    var d_prev = http3::h3_resumption_evaluate(p_1rtt, sel_prev, true, true, true);
    if fault == 5 {
        d_prev = http3::H3ResumptionDecision.Resume1Rtt;
    }
    append_row(out, "policy-1rtt", "{\"name\":\"set_policy\",\"args\":[true,false]}", ResumptionView {
        resumption_enabled: true,
        allow_early_data: false,
        full_handshake: true,
    });
    append_row(out, "rotated-prev-key", "{\"name\":\"evaluate_resumption\",\"args\":[false,true,false,true,true,true]}",
        view_from_decision(p_1rtt, ring.epoch, true, true, d_prev));
    trace_expired_and_tp(out, fault, ring, n1, p_1rtt);
}

fn trace_expired_and_tp(
    out: u8[>..]&,
    fault: i64,
    ring: http3::Http3TicketKeyRing,
    n1: u8[16],
    p_1rtt: http3::Http3ResumptionPolicy,
) {
    let sel_exp = http3::h3_ticket_ring_select(ring, 6000, n1, false);
    assert(sel_exp == http3::TicketSelectKind.None);
    let p_0rtt = http3::Http3ResumptionPolicy {
        enabled: true,
        allow_early_data: true,
        ticket_lifetime_s: 3600,
        max_tickets: 4,
    };
    var d_exp = http3::h3_resumption_evaluate(p_0rtt, sel_exp, true, true, true);
    if fault == 3 {
        d_exp = http3::H3ResumptionDecision.Resume1Rtt;
    }
    append_row(out, "policy-0rtt", "{\"name\":\"set_policy\",\"args\":[true,true]}", ResumptionView {
        resumption_enabled: true,
        allow_early_data: true,
        ticket_valid: false,
        key_epoch: 1,
        prev_key_valid: false,
        resumed_1rtt: true,
        ticket_renewed: true,
    });
    append_row(out, "expired-prev-key", "{\"name\":\"evaluate_resumption\",\"args\":[false,true,true,true,true,true]}",
        view_from_decision(p_0rtt, ring.epoch, false, true, d_exp));
    trace_tp_and_ed_off(out, fault, p_0rtt, p_1rtt);
}

fn trace_tp_and_ed_off(
    out: u8[>..]&,
    fault: i64,
    p_0rtt: http3::Http3ResumptionPolicy,
    p_1rtt: http3::Http3ResumptionPolicy,
) {
    let saved = http3::H3SavedTransportParams {
        initial_max_streams_bidi: 100
    };
    let decreased = http3::H3SavedTransportParams {
        initial_max_streams_bidi: 50
    };
    let tp_ok = http3::h3_tp_0rtt_compatible(saved, decreased);
    assert(!tp_ok);
    var d_tp = http3::h3_resumption_evaluate(
        p_0rtt, http3::TicketSelectKind.Current, true, true, tp_ok);
    if fault == 2 {
        d_tp = http3::H3ResumptionDecision.Resume0Rtt;
    }
    append_row(out, "decreased-tp", "{\"name\":\"evaluate_resumption\",\"args\":[true,false,false,true,true,false]}",
        view_from_decision(p_0rtt, 1, false, tp_ok, d_tp));

    let d_ed_off = http3::h3_resumption_evaluate(
        p_1rtt, http3::TicketSelectKind.Current, true, true, true);
    append_row(out, "policy-ed-off", "{\"name\":\"set_policy\",\"args\":[true,false]}", ResumptionView {
        resumption_enabled: true,
        allow_early_data: false,
        ticket_valid: false,
        tp_compat: false,
        resumed_1rtt: true,
    });
    append_row(out, "early-data-off", "{\"name\":\"evaluate_resumption\",\"args\":[true,false,false,true,true,true]}",
        view_from_decision(p_1rtt, 1, false, true, d_ed_off));
}

fn trace_early_data_cases(out: u8[>..]&, fault: i64) {
    let p_0rtt = http3::Http3ResumptionPolicy {
        enabled: true,
        allow_early_data: true,
        ticket_lifetime_s: 3600,
        max_tickets: 4,
    };
    let v_get = http3::h3_early_data_classify_method(p_0rtt, "GET", true);
    assert(v_get == http3::H3EarlyDataVerdict.Allow);
    append_row(out, "policy-0rtt-ed", "{\"name\":\"set_policy\",\"args\":[true,true]}", ResumptionView {
        resumption_enabled: true,
        allow_early_data: true,
        ticket_valid: false,
        resumed_1rtt: true,
    });
    append_row(out, "safe-0rtt-get", "{\"name\":\"classify_early_data\",\"args\":[true,true]}", ResumptionView {
        resumption_enabled: true,
        allow_early_data: true,
        ticket_valid: false,
        resumed_1rtt: true,
        early_data_accepted: false,
        http_status: 200,
        last_action_ok: true,
    });

    var v_post = http3::h3_early_data_classify_method(p_0rtt, "POST", true);
    if fault == 4 {
        v_post = http3::H3EarlyDataVerdict.Allow;
    }
    let allowed = v_post == http3::H3EarlyDataVerdict.Allow;
    append_row(out, "unsafe-0rtt-post", "{\"name\":\"classify_early_data\",\"args\":[true,false]}", ResumptionView {
        resumption_enabled: true,
        allow_early_data: true,
        ticket_valid: false,
        resumed_1rtt: true,
        early_data_accepted: false,
        http_status: if allowed {
            200
        } else {
            425
        },
        last_action_ok: allowed,
    });
}

fn trace() -> u8[>..] {
    let fault = h3_resumption_fault_code();
    assert(fault >= 0);
    var out = str("");
    append_row(out, "init", "[]", ResumptionView {
    });
    append_row(out, "policy-off", "{\"name\":\"set_policy\",\"args\":[false,true]}", ResumptionView {
        resumption_enabled: false,
        allow_early_data: true,
    });
    trace_resumption_cases(out, fault);
    trace_early_data_cases(out, fault);
    return out;
}
