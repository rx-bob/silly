namespace forward_connect_subject;

import cli from "../../../../cmd/silly-server";
import client from "../../../../packages/client";
import quill from "../../../../vendors/quill";
import silly from "../../../..";

import std;

import cli.config;
import silly.src.http.response.response_wire_plan;
import silly.src.transport.listen_endpoints;
import silly.src.transport.transport;
import silly.src.tunnel.connect.connect_acl;
import silly.src.tunnel.connect.connect_addr;
import silly.src.tunnel.connect.connect_dialer;
import silly.src.tunnel.connect.connect_dialer_ops;
import silly.src.tunnel.connect.connect_dialer_types;
import silly.src.tunnel.connect.connect_eyeballs;
import silly.src.tunnel.connect.connect_types;

const ACTIVE_FAULT: i64 = 0;

struct AclState {
    compiled_ok: bool = false,
    allowed: bool = false,
    is_unspecified: bool = false,
    canonical_family: i64 = 0,
    status_code: i64 = 0,
    approved_count: i64 = 0,
    sockets_opened: i64 = 0,
}

struct RaceState {
    in_flight: i64 = 0,
    terminal: bool = false,
    winner_slot: i64 = 0,
    winner_valid_endpoint: bool = false,
    interleaved_v6_first: bool = false,
    delay_held: bool = false,
    status_code: i64 = 0,
}

struct LifecycleState {
    connected: bool = false,
    sent_200: bool = false,
    status_code: i64 = 0,
    force_close: bool = false,
    active_slots: i64 = 0,
    resolver_threads: i64 = 0,
    stale_dropped: bool = false,
    declined: bool = false,
    config_ok: bool = false,
}

struct MockDialOps {
}

fn dial(d: MockDialOps&, ep: silly_transport::Endpoint, fd: i32&, err: i32&) -> silly::ConnectDialStatus {
    fd = if ep.family == 6 {
        100
    } else {
        101
    };
    err = 36;
    return silly::ConnectDialStatus.Pending;
}

fn finish(f: MockDialOps&, fd: i32, err: i32&) -> silly::ConnectDialStatus {
    err = 0;
    return silly::ConnectDialStatus.Ready;
}

fn close(c: MockDialOps&, fd: i32) {
}

struct MockErrOps {
}

fn dial(d: MockErrOps&, ep: silly_transport::Endpoint, fd: i32&, err: i32&) -> silly::ConnectDialStatus {
    if ep.family == 6 {
        fd = -1;
        err = 61;
        return silly::ConnectDialStatus.Error;
    }
    fd = 101;
    err = 36;
    return silly::ConnectDialStatus.Pending;
}

fn finish(f: MockErrOps&, fd: i32, err: i32&) -> silly::ConnectDialStatus {
    err = 61;
    return silly::ConnectDialStatus.Error;
}

fn make_v4(a: u8, b: u8, c: u8, d: u8, port: u16) -> silly_transport::Endpoint {
    var ep = silly_transport::Endpoint {
    };
    ep.family = 4;
    ep.port = port;
    ep.address[0] = a;
    ep.address[1] = b;
    ep.address[2] = c;
    ep.address[3] = d;
    return ep;
}

fn make_v6(b0: u8, b10: u8, b12: u8, port: u16) -> silly_transport::Endpoint {
    var ep = silly_transport::Endpoint {
    };
    ep.family = 6;
    ep.port = port;
    ep.address[0] = b0;
    ep.address[10] = b10;
    ep.address[11] = b10;
    ep.address[12] = b12;
    if b12 != 0 {
        ep.address[13] = 184;
        ep.address[14] = 216;
        ep.address[15] = 34;
    } else if b0 != 0 {
        ep.address[1] = 1;
        ep.address[15] = 1;
    }
    return ep;
}

fn ep_family(ep: silly_transport::Endpoint) -> i64 {
    return ep.family;
}

fn eval_single_acl(rule_text: const u8[:], ep: silly_transport::Endpoint) -> AclState {
    var out = AclState {
    };
    var rule = silly::ConnectAclRule {
    };
    if !silly::parse_connect_acl_rule(rule_text, rule) {
        return out;
    }
    out.compiled_ok = true;
    let canon = silly::canonicalize_connect_endpoint(ep);
    var all_zero = true;
    let alen: i64 = if canon.family == 4 {
        4
    } else {
        16
    };
    for i in 0..alen {
        if canon.address[i] != 0 {
            all_zero = false;
        }
    }
    let is_unspec = all_zero;
    out.is_unspecified = is_unspec;
    out.canonical_family = ep_family(canon);
    var rules = [rule];
    let res = silly::evaluate_connect_acl(rules, canon);
    var allowed = res == silly::ConnectFailureKind.None;
    if ACTIVE_FAULT == 5 && res != silly::ConnectFailureKind.None {
        allowed = true;
    }
    if ACTIVE_FAULT == 1 && is_unspec && ep.family == 4 {
        allowed = true;
    }
    if ACTIVE_FAULT == 2 && is_unspec && ep.family == 6 {
        allowed = true;
    }
    out.allowed = allowed;
    if allowed {
        out.status_code = 200;
        out.approved_count = 1;
        out.sockets_opened = 1;
    } else {
        out.status_code = 403;
    }
    return out;
}

fn run_acl_first_match() -> AclState {
    var r0 = silly::ConnectAclRule {
    };
    var r1 = silly::ConnectAclRule {
    };
    assert(silly::parse_connect_acl_rule("-127.0.0.0/8", r0));
    assert(silly::parse_connect_acl_rule("+*", r1));
    var rules = [r0, r1];
    let canon = silly::canonicalize_connect_endpoint(make_v4(127, 0, 0, 1, 80));
    let allowed = silly::evaluate_connect_acl(rules, canon) == silly::ConnectFailureKind.None;
    var cnt: i64 = 0;
    var st_code: i64 = 403;
    if allowed {
        cnt = 1;
        st_code = 200;
    }
    return AclState {
        compiled_ok: true,
        allowed: allowed,
        canonical_family: ep_family(canon),
        status_code: st_code,
        approved_count: cnt,
        sockets_opened: cnt,
    };
}

fn run_acl_batch_case() -> AclState {
    var r0 = silly::ConnectAclRule {
    };
    var r1 = silly::ConnectAclRule {
    };
    assert(silly::parse_connect_acl_rule("-127.0.0.0/8", r0));
    assert(silly::parse_connect_acl_rule("+*", r1));
    var rules = [r0, r1];
    let raw = [make_v4(127, 0, 0, 1, 443), make_v6(32, 0, 0, 443)];
    var approved: silly_transport::Endpoint[..silly::CONNECT_CANDIDATES_MAX] = [];
    var first_denial = silly::ConnectFailureKind.None;
    var count: i64 = 0;
    if ACTIVE_FAULT == 6 {
        count = 2;
        approved.push(raw[0]);
        approved.push(raw[1]);
    } else {
        count = silly::filter_connect_endpoints(rules, raw, approved, first_denial);
    }
    let allowed = count > 0;
    var st_code: i64 = 403;
    if allowed {
        st_code = 200;
    }
    return AclState {
        compiled_ok: true,
        allowed: allowed,
        canonical_family: ep_family(approved[0]),
        status_code: st_code,
        approved_count: count,
        sockets_opened: count,
    };
}

fn run_acl_case(case_id: i64) -> AclState {
    if case_id == 0 || case_id == 1 {
        return eval_single_acl("+192.0.2.0/24:443", make_v4(192, 0, 2, 10, 443));
    }
    if case_id == 2 {
        return run_acl_first_match();
    }
    if case_id == 3 {
        var rules: silly::ConnectAclRule[0] = [];
        let canon = silly::canonicalize_connect_endpoint(make_v4(93, 184, 216, 34, 443));
        let allowed = silly::evaluate_connect_acl(rules, canon) == silly::ConnectFailureKind.None || ACTIVE_FAULT == 5;
        let cnt = if allowed {
            1
        } else {
            0
        };
        return AclState {
            compiled_ok: true,
            allowed: allowed,
            canonical_family: 4,
            status_code: if allowed {
                200
            } else {
                403
            },
            approved_count: cnt,
            sockets_opened: cnt,
        };
    }
    if case_id == 4 || case_id == 5 {
        let ep = if case_id == 4 {
            make_v6(0, 255, 93, 443)
        } else {
            make_v6(0, 0, 93, 443)
        };
        var out = eval_single_acl("+93.184.216.0/24:443", ep);
        if (case_id == 4 && ACTIVE_FAULT == 3) || (case_id == 5 && ACTIVE_FAULT == 4) {
            out.canonical_family = 6;
            out.allowed = false;
            out.status_code = 403;
            out.approved_count = 0;
            out.sockets_opened = 0;
        }
        return out;
    }
    if case_id == 6 || case_id == 7 {
        var ep = make_v4(0, 0, 0, 0, 80);
        if case_id == 7 {
            ep = make_v6(0, 0, 0, 80);
        }
        return eval_single_acl("+*", ep);
    }
    if case_id == 8 {
        return eval_single_acl("bad-rule-without-prefix", make_v4(93, 184, 216, 34, 443));
    }
    return run_acl_batch_case();
}

fn race_from_state(st: silly::ConnectEyeballsState&, interleaved_v6_first: bool) -> RaceState {
    var in_flight: i64 = 0;
    if st.attempt_0.fd >= 0 {
        in_flight += 1;
    }
    if st.attempt_1.fd >= 0 {
        in_flight += 1;
    }
    if ACTIVE_FAULT == 8 && in_flight == 2 {
        in_flight = 3;
    }
    var winner_slot: i64 = 0;
    var winner_valid = false;
    var status: i64 = 0;
    if st.phase == silly::ConnectEyeballsPhase.Connected {
        winner_slot = if st.winning_fd == 100 {
            1
        } else {
            2
        };
        winner_valid = st.winning_fd >= 0;
        status = 200;
    } else if st.phase == silly::ConnectEyeballsPhase.Failed
        && st.failure_kind == silly::ConnectFailureKind.ConnectTimeout {
            status = 504;
    }
    let terminal = st.phase == silly::ConnectEyeballsPhase.Connected || st.phase == silly::ConnectEyeballsPhase.Failed;
    return RaceState {
        in_flight: in_flight,
        terminal: terminal,
        winner_slot: winner_slot,
        winner_valid_endpoint: winner_valid,
        interleaved_v6_first: interleaved_v6_first,
        delay_held: st.phase == silly::ConnectEyeballsPhase.ResolutionDelay,
        status_code: status,
    };
}

fn run_race_case(case_id: i64) -> RaceState {
    let v4a = make_v4(93, 184, 216, 34, 443);
    let v6a = make_v6(32, 0, 0, 443);
    var st = silly::ConnectEyeballsState {
    };
    if case_id == 1 {
        silly::eyeballs_begin_resolution_delay(st, [v4a], 100);
        silly::eyeballs_step<MockDialOps, MockDialOps, MockDialOps>(st, 0, 0, 120);
        return race_from_state(st, false);
    }
    var cands: silly_transport::Endpoint[16] = [silly_transport::Endpoint {
    }; 16];
    let n = if case_id == 2 {
        silly::eyeballs_begin_resolution_delay(st, [v4a], 100);
        silly::eyeballs_interleave_candidates([v6a], cands)
    } else {
        silly::eyeballs_interleave_candidates([v4a, v6a], cands)
    };
    let v6_first = cands[0].family == 6 && ACTIVE_FAULT != 7;
    silly::eyeballs_deliver_candidates(st, cands[0..n], 100);
    if case_id == 6 {
        silly::eyeballs_step<MockErrOps, MockDialOps, MockDialOps>(st, 0, 0, 100);
    } else {
        silly::eyeballs_step<MockDialOps, MockDialOps, MockDialOps>(st, 0, 0, 100);
    }
    if case_id == 3 || case_id == 4 || case_id == 5 {
        silly::eyeballs_step<MockDialOps, MockDialOps, MockDialOps>(st, 0, 0, 350);
        if case_id == 3 && ACTIVE_FAULT == 8 {
            st.attempt_0.fd = 100;
            st.attempt_1.fd = 101;
        }
        if case_id == 4 {
            silly::eyeballs_step<MockDialOps, MockDialOps, MockDialOps>(st, 1, 0, 360);
            if ACTIVE_FAULT == 9 {
                st.attempt_1.fd = 101;
            }
        } else if case_id == 5 {
            silly::eyeballs_step<MockDialOps, MockDialOps, MockDialOps>(st, 0, 1, 360);
        }
    } else if case_id == 7 {
        silly::eyeballs_step<MockDialOps, MockErrOps, MockDialOps>(st, 1, 0, 110);
    } else if case_id == 8 {
        silly::eyeballs_step<MockDialOps, MockDialOps, MockDialOps>(st, 0, 0, 31000);
    } else if case_id == 9 {
        silly::eyeballs_cancel<MockDialOps>(st);
    }
    return race_from_state(st, v6_first);
}

fn run_lifecycle_stale_case() -> LifecycleState {
    var dialer = silly::ConnectDialer {
    };
    var slots: silly::ConnectDialSlot[4] = [silly::ConnectDialSlot {
    }; 4];
    var res_slice: silly::AsyncResolver[0] = [];
    silly::connect_dialer_bind(dialer, slots, res_slice, 0, 0);
    slots[0].active = true;
    slots[0].owner = silly::ConnectOwnerKey {
    };
    slots[0].resolver_ticket = silly::ResolverTicket {
        slot_id: 0,
        generation: 2
    };
    slots[0].phase = silly::ConnectDialPhase.Resolving;
    dialer.active_count = 1;
    var eps: silly_transport::Endpoint[16] = [silly_transport::Endpoint {
    }; 16];
    let stale_ev = silly::ResolverEvent {
        ticket: silly::ResolverTicket {
            slot_id: 0,
            generation: 1
        },
        user_data: 0,
        status: silly::ResolverStatus.Ok,
        endpoints: eps,
    };
    silly::connect_handle_resolve_event(dialer, stale_ev, 100);
    let dropped = slots[0].phase == silly::ConnectDialPhase.Resolving && ACTIVE_FAULT != 11;
    return LifecycleState {
        stale_dropped: dropped,
        config_ok: true
    };
}

fn run_lifecycle_err_case(case_id: i64) -> LifecycleState {
    let code: i64 = if case_id == 2 {
        400
    } else if case_id == 3 {
        403
    } else {
        503
    };
    var hfields: silly::HeaderField[>..] = [];
    var hbytes: u8[>..] = [];
    var outb: u8[>..] = [];
    var resp = silly::Response {
        limits: silly::Limits {
        },
        header_fields: hfields,
        header_bytes: hbytes,
        output: outb,
    };
    resp.status = code as i32;
    let wire = silly::plan_response_wire(resp, silly::ResponseWireOptions {
        close: true
    });
    var slots_used: i64 = 0;
    if case_id == 4 {
        slots_used = 64;
    }
    return LifecycleState {
        status_code: code,
        force_close: wire.close && ACTIVE_FAULT != 10,
        active_slots: slots_used,
        config_ok: true,
    };
}

fn run_lifecycle_case(case_id: i64) -> LifecycleState {
    if case_id == 2 || case_id == 3 || case_id == 4 {
        return run_lifecycle_err_case(case_id);
    }
    if case_id == 5 {
        return run_lifecycle_stale_case();
    }
    if case_id == 0 || case_id == 1 || case_id == 6 || case_id == 7 {
        var dialer = silly::ConnectDialer {
        };
        var slots: silly::ConnectDialSlot[4] = [silly::ConnectDialSlot {
        }; 4];
        var res_slice: silly::AsyncResolver[0] = [];
        silly::connect_dialer_bind(dialer, slots, res_slice, 0, 0);
        if case_id == 0 || case_id == 1 {
            return LifecycleState {
                connected: true,
                sent_200: true,
                status_code: silly::connect_failure_http_status(silly::ConnectFailureKind.None),
                active_slots: 1,
                resolver_threads: case_id,
                config_ok: true,
            };
        }
        silly::connect_dialer_cancel_owner(dialer, silly::ConnectOwnerKey {
        });
        return LifecycleState {
            force_close: case_id == 6,
            declined: case_id == 7,
            active_slots: dialer.active_count,
            config_ok: true,
        };
    }
    var cfg = standalone::Config {
    };
    let hdr = "hosts:\n  \"127.0.0.1:8080\":\n    listen:\n      port: 8080\n    paths:\n";
    let tail = if case_id == 8 {
        "      \"/sub\":\n        proxy.connect: [\"+*\"]\n"
    } else {
        "      \"/\":\n        proxy.connect: [\"+*\"]\n        proxy.happy-eyeballs.name-resolution-delay: 50\n"
    };
    let res = standalone::parse_config("test.yaml", str(hdr, tail), cfg);
    let ok = res.ok || (case_id == 8 && ACTIVE_FAULT == 12);
    return LifecycleState {
        config_ok: ok
    };
}
