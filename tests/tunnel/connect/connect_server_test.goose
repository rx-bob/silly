import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

fn test_non_2xx_connect_closes_h1() {
    var fields: silly::HeaderField[>..] = [];
    var headers: u8[>..] = [];
    var output: u8[>..] = [];
    var response = silly::application_reply_response(silly::ServerOptions {
    }.limits, fields, headers, output);
    let _ = silly::begin_response(response, 403);
    let _ = silly::prepare_response(response);
    let plan = silly::plan_response_wire(response, silly::ResponseWireOptions {
        http_minor: 1,
        request_method: "CONNECT",
        ..
    });
    assert(plan.close);
}

fn test_h2_classic_connect_rejects_content_length() {
    var pseudo = silly::H2PseudoFields {
        method: true,
        authority: true,
        parsed: silly::ParsedHead {
            method: "CONNECT",
            authority: "127.0.0.1:443",
            ..
        },
        ..
    };
    let framing_with_cl = silly::FramingFields {
        length_seen: true,
        length: 5,
        ..
    };
    let head = silly::h2_finish_pseudo(pseudo, framing_with_cl, 32, false);
    assert(head.parsed.method.len == 0);
}

fn run_connect_endpoint(ctx: silly::Context<i64, silly::NoStream> & , policy: silly::ConnectPolicy) {
    let _ = silly::forward_connect(ctx, policy);
}

fn test_forward_connect_405_and_503() {
    var fields: silly::HeaderField[>..] = [];
    var headers: u8[>..] = [];
    var output: u8[>..] = [];
    var response = silly::application_reply_response(silly::ServerOptions {
    }.limits, fields, headers, output);
    let req = silly::Request {
        method: "GET",
        target: "/",
        ..
    };
    var app_val: i64 = 0;
    var ctx = silly::Context<i64, silly::NoStream> {
        app: app_val,
        request: req,
        response: response,
        ..
    };
    let policy = silly::ConnectPolicy {
        ..
    };
    silly::endpoint(ctx, policy, run_connect_endpoint);
    assert(ctx.response.status == 405);

    var fields2: silly::HeaderField[>..] = [];
    var headers2: u8[>..] = [];
    var output2: u8[>..] = [];
    var response2 = silly::application_reply_response(silly::ServerOptions {
    }.limits, fields2, headers2, output2);
    let req2 = silly::Request {
        method: "CONNECT",
        target: "127.0.0.1:443",
        ..
    };
    var ctx2 = silly::Context<i64, silly::NoStream> {
        app: app_val,
        request: req2,
        response: response2,
        ..
    };
    silly::endpoint(ctx2, policy, run_connect_endpoint);
    assert(ctx2.response.status == 503);
}

const TEST_ALLOW_ALL_RULES: silly::ConnectAclRule[1] = [silly::ConnectAclRule {
    action: silly::ConnectAclAction.Allow,
    family: silly::ConnectAclFamily.Any,
    prefix_len: 0,
    port_min: 0,
    port_max: 65535,
}];

fn test_connect_acl_and_400_and_fallthrough() {
    var dialer = silly::ConnectDialer {
        ..
    };
    var slots: silly::ConnectDialSlot[4] = [silly::ConnectDialSlot {
        ..
    }; 4];
    var resolvers: silly::AsyncResolver[0] = [];
    silly::connect_dialer_bind(dialer, slots, resolvers, 0, 0);
    var tunnels = silly::TunnelStorage {
        connect_dialer: dialer,
        ..
    };
    var fields: silly::HeaderField[>..] = [];
    var headers: u8[>..] = [];
    var output: u8[>..] = [];
    var response = silly::application_reply_response(silly::ServerOptions {
    }.limits, fields, headers, output);
    var info_state = silly::InformationalOutput {
        ..
    };
    var offer_bytes: u8[0] = [];
    var offer = silly::InformationalOffer {
        state: info_state,
        bytes: offer_bytes,
        ..
    };
    var conn = silly::Connection {
        turn_ms: 100,
        generation: 1,
        request_generation: 1,
        slot: 0,
        ..
    };
    silly::bind_connect_offer_h1(offer, tunnels, conn);

    var app_val: i64 = 0;
    let policy = silly::ConnectPolicy {
        rules: TEST_ALLOW_ALL_RULES,
        decline_non_connect: true,
        ..
    };

    let req_unspec = silly::Request {
        method: "CONNECT",
        target: "0.0.0.0:443",
        ..
    };
    var ctx_unspec = silly::Context<i64, silly::NoStream> {
        app: app_val,
        request: req_unspec,
        response: response,
        informational_output: offer,
        ..
    };
    silly::endpoint(ctx_unspec, policy, run_connect_endpoint);
    assert(ctx_unspec.response.status == 403);
    let plan_403 = silly::plan_response_wire(ctx_unspec.response, silly::ResponseWireOptions {
        http_minor: 1,
        request_method: "CONNECT",
        ..
    });
    assert(plan_403.close);
    test_connect_400(offer);
    test_connect_v6_unspec(offer);
}

fn test_connect_v6_unspec(offer: silly::InformationalOffer) {
    var app_val: i64 = 0;
    let policy = silly::ConnectPolicy {
        rules: TEST_ALLOW_ALL_RULES,
        decline_non_connect: true,
        ..
    };

    var fields_v6: silly::HeaderField[>..] = [];
    var headers_v6: u8[>..] = [];
    var output_v6: u8[>..] = [];
    var resp_v6 = silly::application_reply_response(silly::ServerOptions {
    }.limits, fields_v6, headers_v6, output_v6);
    let req_v6 = silly::Request {
        method: "CONNECT",
        target: "[::]:443",
        ..
    };
    var ctx_v6 = silly::Context<i64, silly::NoStream> {
        app: app_val,
        request: req_v6,
        response: resp_v6,
        informational_output: offer,
        ..
    };
    silly::endpoint(ctx_v6, policy, run_connect_endpoint);
    assert(ctx_v6.response.status == 403);
}

fn test_connect_400(offer: silly::InformationalOffer) {
    var app_val: i64 = 0;
    let policy = silly::ConnectPolicy {
        rules: TEST_ALLOW_ALL_RULES,
        decline_non_connect: true,
        ..
    };

    var fields_bad: silly::HeaderField[>..] = [];
    var headers_bad: u8[>..] = [];
    var output_bad: u8[>..] = [];
    var resp_bad = silly::application_reply_response(silly::ServerOptions {
    }.limits, fields_bad, headers_bad, output_bad);
    let req_bad = silly::Request {
        method: "CONNECT",
        target: "not-a-host-port",
        ..
    };
    var ctx_bad = silly::Context<i64, silly::NoStream> {
        app: app_val,
        request: req_bad,
        response: resp_bad,
        informational_output: offer,
        ..
    };
    silly::endpoint(ctx_bad, policy, run_connect_endpoint);
    assert(ctx_bad.response.status == 400);
}

fn test_connect_fallthrough_and_status() {
    var app_val: i64 = 0;
    let policy = silly::ConnectPolicy {
        rules: TEST_ALLOW_ALL_RULES,
        decline_non_connect: true,
        ..
    };

    var fields_get: silly::HeaderField[>..] = [];
    var headers_get: u8[>..] = [];
    var output_get: u8[>..] = [];
    var resp_get = silly::application_reply_response(silly::ServerOptions {
    }.limits, fields_get, headers_get, output_get);
    let req_get = silly::Request {
        method: "GET",
        target: "/",
        ..
    };
    var ctx_get = silly::Context<i64, silly::NoStream> {
        app: app_val,
        request: req_get,
        response: resp_get,
        prefix_attempt: true,
        ..
    };
    silly::endpoint(ctx_get, policy, run_connect_endpoint);
    assert(ctx_get.attempt_disposition == silly::AttemptDisposition.Declined);

    assert(silly::connect_failure_http_status(silly::ConnectFailureKind.UpstreamConnectRefused) == 502);
    assert(silly::connect_failure_http_status(silly::ConnectFailureKind.ConnectTimeout) == 504);
}

fn test_connect_loopback_and_cancel() {
    var dialer = silly::ConnectDialer {
        ..
    };
    var slots: silly::ConnectDialSlot[4] = [silly::ConnectDialSlot {
        ..
    }; 4];
    var resolvers: silly::AsyncResolver[0] = [];
    silly::connect_dialer_bind(dialer, slots, resolvers, 0, 0);
    let owner = silly::ConnectOwnerKey {
        is_h2: false,
        owner_slot: 1,
        conn_gen: 1,
        req_gen: 1,
    };
    silly::connect_dialer_cancel_owner(dialer, owner);
    assert(silly::connect_dialer_find_owner(dialer, owner) == -1);

    let lst = silly_transport::listen("127.0.0.1", 0, 16);
    assert(lst.status == silly_transport::IoStatus.Ready);
    var lfd = lst.descriptor;
    let bound_port = silly_transport::local_port(lfd).count;
    assert(bound_port > 0);
    silly_transport::close(lfd);

    var target_buf: u8[..32] = [];
    target_buf.append("127.0.0.1:");
    var port_tmp: u8[..16] = [];
    var p = bound_port;
    while p > 0 {
        port_tmp.push(('0' as i32 + (p % 10)) as u8);
        p /= 10;
    }
    var i = port_tmp.len - 1;
    while i >= 0 {
        target_buf.push(port_tmp[i]);
        i -= 1;
    }

    let policy = silly::ConnectPolicy {
        rules: TEST_ALLOW_ALL_RULES,
        ..
    };
    let res = silly::connect_dialer_start(dialer, owner, target_buf[..], policy, 100);
    if !res.parked {
        assert(!res.outcome.ok);
        assert(silly::connect_outcome_http_status(res.outcome) == 502);
    } else {
        silly::connect_dialer_cancel_owner(dialer, owner);
        assert(silly::connect_dialer_find_owner(dialer, owner) == -1);
    }
}

fn main() {
    test_non_2xx_connect_closes_h1();
    test_h2_classic_connect_rejects_content_length();
    test_forward_connect_405_and_503();
    test_connect_acl_and_400_and_fallthrough();
    test_connect_fallthrough_and_status();
    test_connect_loopback_and_cancel();
}
