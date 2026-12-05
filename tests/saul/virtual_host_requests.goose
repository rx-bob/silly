// VirtualHostRequest Saul replay against parse_head, effective_host_context,
// host_select, body_admission, dispatch_route, and reset_connection.
namespace virtual_host_requests;

import saul from "../../../saul.goose";
import silly from "../../";

import.virtual_host_replay;

struct DispatchApp {
    called: bool = false,
    dispatched_scope: i64 = -1,
    dispatched_route_id: i64 = -1,
}

struct RequestState {
    published: bool = true,
    listener: i64 = 0,
    head_valid: bool = false,
    has_sel: bool = false,
    sel_scope: i64 = 0,
    has_adm: bool = false,
    adm_scope: i64 = 0,
    has_disp: bool = false,
    disp_scope: i64 = 0,
    status: i64 = 0,
}

struct ValidDispatchCase {
    listener: i64,
    raw_head: const u8[:],
    has_def: bool,
    def_scope: i64,
    expected_scope: i64,
    expected_cap: i64,
}

fn dispatch_handler(ctx: silly::Context<DispatchApp, silly::NoStream> & ,
    route: virtual_host_replay::TestAction) {
    ctx.app.called = true;
    ctx.app.dispatched_scope = ctx.request.host_selection.scope;
    ctx.app.dispatched_route_id = ctx.request.route_id;
    let body = match route {
        Health => {
            "ok"
        },
        Upload => {
            "uploaded"
        },
        Admin => {
            "admin"
        },
        Ipv6 => {
            "ipv6"
        },
    };
    if silly::respond_text(ctx, 200, body) != silly::ResponseError.None {
        return;
    }
}

fn req_state_json(st: RequestState) -> u8[>..] {
    return str("{\"published\":", virtual_host_replay::bool_text(st.published),
        ",\"listener\":", st.listener,
        ",\"head_valid\":", virtual_host_replay::bool_text(st.head_valid),
        ",\"selected_scope\":", virtual_host_replay::option_nat_json(st.has_sel, st.sel_scope),
        ",\"admitted_scope\":", virtual_host_replay::option_nat_json(st.has_adm, st.adm_scope),
        ",\"dispatched_scope\":", virtual_host_replay::option_nat_json(st.has_disp, st.disp_scope),
        ",\"status\":", st.status, "}");
}

fn run_dispatched_request(plan: silly::RoutePlan<virtual_host_replay::TestAction>&,
    req: silly::Request) -> i64 {
    var app = DispatchApp {
    };
    var resp_fields: silly::HeaderField[>..] = [];
    var resp_headers: u8[>..] = [];
    var resp_buf: u8[>..] = [];
    var resp = silly::Response {
        limits: silly::Limits {
        },
        header_fields: resp_fields,
        header_bytes: resp_headers,
        output: resp_buf,
        ..
    };
    var ctx = silly::Context<DispatchApp, silly::NoStream> {
        request: req,
        response: resp,
        app: app,
        ..
    };
    silly::dispatch_route(plan, ctx, dispatch_handler);
    assert(app.called);
    assert(resp.status == 200);
    return virtual_host_replay::logical_scope_id(silly::host_scope_name(plan, app.dispatched_scope));
}

fn replay_select_step(replay: i64, plan: silly::RoutePlan<virtual_host_replay::TestAction>&,
    dc: ValidDispatchCase, hctx: silly::HostContext) -> i64 {
    let sel_args = str(virtual_host_replay::option_nat_json(!dc.has_def, dc.expected_scope), ",",
        virtual_host_replay::option_nat_json(dc.has_def, dc.def_scope));
    virtual_host_replay::begin_action(replay, "select", "select", sel_args);
    let sel = silly::host_select(plan, hctx);
    let lscope = virtual_host_replay::logical_scope_id(silly::host_scope_name(plan, sel.scope));
    assert(lscope == dc.expected_scope);
    virtual_host_replay::finish_action(replay, "select", req_state_json(RequestState {
            listener: dc.listener,
            head_valid: true,
            has_sel: true,
            sel_scope: lscope,
            ..
        }));
    return lscope;
}

fn replay_admit_step(replay: i64, plan: silly::RoutePlan<virtual_host_replay::TestAction>&,
    dc: ValidDispatchCase, parsed: silly::ParsedHead, hctx: silly::HostContext) -> silly::BodyAdmission {
    virtual_host_replay::begin_action(replay, "admit", "admit", "");
    let adm = silly::body_admission(plan, parsed, 4096, hctx);
    assert(adm.status == 0);
    assert(adm.route_result == silly::RouteMatchResult.Matched);
    assert(adm.cap == dc.expected_cap);
    assert(parsed.framing != silly::BodyFraming.Fixed || parsed.content_length <= adm.cap);
    let adm_scope = virtual_host_replay::logical_scope_id(silly::host_scope_name(plan, adm.host.scope));
    virtual_host_replay::finish_action(replay, "admit", req_state_json(RequestState {
            listener: dc.listener,
            head_valid: true,
            has_sel: true,
            sel_scope: dc.expected_scope,
            has_adm: true,
            adm_scope: adm_scope,
            ..
        }));
    return adm;
}

fn replay_valid_dispatch(replay: i64, plan: silly::RoutePlan<virtual_host_replay::TestAction>&,
    dc: ValidDispatchCase) {
    let limits = silly::Limits {
    };
    var fields: silly::HeaderView[>..] = [];
    var index: silly::HeaderIndexEntry[>..] = [];
    virtual_host_replay::begin_action(replay, "valid_head", "valid_head", "");
    let parsed = silly::parse_head(dc.raw_head, fields, index, limits);
    assert(parsed.result == silly::HeadResult.Complete);
    virtual_host_replay::finish_action(replay, "valid_head", req_state_json(RequestState {
            listener: dc.listener,
            head_valid: true,
            ..
        }));

    let hctx = silly::effective_host_context(parsed, dc.listener, false);
    let lscope = replay_select_step(replay, plan, dc, hctx);
    let adm = replay_admit_step(replay, plan, dc, parsed, hctx);
    let adm_scope = virtual_host_replay::logical_scope_id(silly::host_scope_name(plan, adm.host.scope));

    let req = silly::Request {
        listener_id: dc.listener,
        host: hctx.authority,
        host_selection: adm.host,
        route_id: adm.route_id,
        method: parsed.method,
        target: parsed.target,
        headers: fields,
        header_index: index,
        ..
    };
    virtual_host_replay::begin_action(replay, "dispatch", "dispatch", "");
    let disp_scope = run_dispatched_request(plan, req);
    assert(disp_scope == dc.expected_scope);
    virtual_host_replay::finish_action(replay, "dispatch", req_state_json(RequestState {
            listener: dc.listener,
            head_valid: true,
            has_sel: true,
            sel_scope: lscope,
            has_adm: true,
            adm_scope: adm_scope,
            has_disp: true,
            disp_scope: disp_scope,
            status: 200,
        }));
}

fn replay_upload_limits(replay0: i64, plan: silly::RoutePlan<virtual_host_replay::TestAction>&,
    conn: silly::Connection&) {
    let limits = silly::Limits {
    };
    virtual_host_replay::begin_action(replay0, "req_next_upload_ok", "next_request", "");
    silly::reset_connection(conn);
    assert(conn.host_selection.status == silly::HostSelectStatus.Unmatched);
    virtual_host_replay::finish_action(replay0, "req_next_upload_ok", req_state_json(RequestState {
            ..
        }));
    replay_valid_dispatch(replay0, plan, ValidDispatchCase {
            listener: 0,
            raw_head: "POST /upload HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 16\r\n\r\n",
            has_def: false,
            def_scope: 0,
            expected_scope: 10,
            expected_cap: 16,
        });

    virtual_host_replay::begin_action(replay0, "req_next_upload_413", "next_request", "");
    silly::reset_connection(conn);
    virtual_host_replay::finish_action(replay0, "req_next_upload_413", req_state_json(RequestState {
            ..
        }));
    var f_over: silly::HeaderView[>..] = [];
    var i_over: silly::HeaderIndexEntry[>..] = [];
    virtual_host_replay::begin_action(replay0, "req_upload_413_head", "valid_head", "");
    let p_over = silly::parse_head(
        "POST /upload HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 32\r\n\r\n",
        f_over, i_over, limits);
    assert(p_over.result == silly::HeadResult.Complete);
    virtual_host_replay::finish_action(replay0, "req_upload_413_head", req_state_json(RequestState {
            head_valid: true,
            ..
        }));
    virtual_host_replay::begin_action(replay0, "req_upload_413_select", "select",
        str(virtual_host_replay::option_nat_json(true, 10), ",", virtual_host_replay::option_nat_json(false, 0)));
    let h_over = silly::effective_host_context(p_over, conn.listener_id, false);
    let adm_over = silly::body_admission(plan, p_over, 4096, h_over);
    assert(adm_over.status == 0);
    assert(adm_over.cap == 16);
    assert(p_over.framing == silly::BodyFraming.Fixed);
    assert(p_over.content_length > adm_over.cap);
    let s_over = virtual_host_replay::logical_scope_id(silly::host_scope_name(plan, adm_over.host.scope));
    assert(s_over == 10);
    virtual_host_replay::finish_action(replay0, "req_upload_413_select", req_state_json(RequestState {
            head_valid: true,
            has_sel: true,
            sel_scope: s_over,
            ..
        }));

    virtual_host_replay::begin_action(replay0, "req_next_web_upload", "next_request", "");
    silly::reset_connection(conn);
    virtual_host_replay::finish_action(replay0, "req_next_web_upload", req_state_json(RequestState {
            ..
        }));
    replay_valid_dispatch(replay0, plan, ValidDispatchCase {
            listener: 0,
            raw_head: "POST /upload HTTP/1.1\r\nHost: web.example.com\r\nContent-Length: 32\r\n\r\n",
            has_def: false,
            def_scope: 0,
            expected_scope: 20,
            expected_cap: 64,
        });
}

fn replay_route_miss_and_421(replay0: i64, plan: silly::RoutePlan<virtual_host_replay::TestAction>&,
    conn: silly::Connection&) {
    let limits = silly::Limits {
    };
    virtual_host_replay::begin_action(replay0, "req_next_2", "next_request", "");
    silly::reset_connection(conn);
    assert(conn.host_selection.status == silly::HostSelectStatus.Unmatched);
    virtual_host_replay::finish_action(replay0, "req_next_2", req_state_json(RequestState {
            ..
        }));

    var f3: silly::HeaderView[>..] = [];
    var i3: silly::HeaderIndexEntry[>..] = [];
    virtual_host_replay::begin_action(replay0, "req_web_valid_head", "valid_head", "");
    let p3 = silly::parse_head("GET /missing HTTP/1.1\r\nHost: web.example.com\r\n\r\n", f3, i3, limits);
    assert(p3.result == silly::HeadResult.Complete);
    virtual_host_replay::finish_action(replay0, "req_web_valid_head", req_state_json(RequestState {
            head_valid: true,
            ..
        }));
    virtual_host_replay::begin_action(replay0, "req_web_select", "select",
        str(virtual_host_replay::option_nat_json(true, 20), ",", virtual_host_replay::option_nat_json(false, 0)));
    let h3 = silly::effective_host_context(p3, conn.listener_id, false);
    let sel3 = silly::host_select(plan, h3);
    assert(sel3.status == silly::HostSelectStatus.MatchedBinding);
    let ls3 = virtual_host_replay::logical_scope_id(silly::host_scope_name(plan, sel3.scope));
    virtual_host_replay::finish_action(replay0, "req_web_select", req_state_json(RequestState {
            head_valid: true,
            has_sel: true,
            sel_scope: ls3,
            ..
        }));
    virtual_host_replay::begin_action(replay0, "req_web_miss", "route_miss", "");
    let adm3 = silly::body_admission(plan, p3, 4096, h3);
    assert(adm3.status == 404);
    assert(adm3.route_result == silly::RouteMatchResult.NotFound);
    virtual_host_replay::finish_action(replay0, "req_web_miss", req_state_json(RequestState {
            head_valid: true,
            has_sel: true,
            sel_scope: ls3,
            status: 404,
        }));

    virtual_host_replay::begin_action(replay0, "req_next_3", "next_request", "");
    silly::reset_connection(conn);
    virtual_host_replay::finish_action(replay0, "req_next_3", req_state_json(RequestState {
            ..
        }));
    var f4: silly::HeaderView[>..] = [];
    var i4: silly::HeaderIndexEntry[>..] = [];
    virtual_host_replay::begin_action(replay0, "req_unknown_valid_head", "valid_head", "");
    let p4 = silly::parse_head("GET /admin HTTP/1.1\r\nHost: admin.internal\r\n\r\n", f4, i4, limits);
    assert(p4.result == silly::HeadResult.Complete);
    virtual_host_replay::finish_action(replay0, "req_unknown_valid_head", req_state_json(RequestState {
            head_valid: true,
            ..
        }));
    virtual_host_replay::begin_action(replay0, "req_unknown_421", "select",
        str(virtual_host_replay::option_nat_json(false, 0), ",", virtual_host_replay::option_nat_json(false, 0)));
    let h4 = silly::effective_host_context(p4, conn.listener_id, false);
    let sel4 = silly::host_select(plan, h4);
    let adm4 = silly::body_admission(plan, p4, 4096, h4);
    assert(sel4.status == silly::HostSelectStatus.Unmatched);
    assert(adm4.status == 421);
    virtual_host_replay::finish_action(replay0, "req_unknown_421", req_state_json(RequestState {
            head_valid: true,
            status: 421,
            ..
        }));
}

fn replay_listener0_requests(bundle: i64, plan: silly::RoutePlan<virtual_host_replay::TestAction>&) {
    let limits = silly::Limits {
    };
    let replay0 = saul::replay_start(bundle, "VirtualHostRequest");
    assert(replay0 != 0);
    defer saul::replay_free(replay0);
    virtual_host_replay::begin_init(replay0, "req_listener0", "[true,0]", req_state_json(RequestState {
            ..
        }));

    var f1: silly::HeaderView[>..] = [];
    var i1: silly::HeaderIndexEntry[>..] = [];
    virtual_host_replay::begin_action(replay0, "req_invalid_head", "invalid_head", "");
    let p1 = silly::parse_head("GET /health HTTP/1.1\r\n\r\n", f1, i1, limits);
    assert(p1.result != silly::HeadResult.Complete);
    virtual_host_replay::finish_action(replay0, "req_invalid_head", req_state_json(RequestState {
            status: 400,
            ..
        }));

    var conn = silly::Connection {
        listener_id: 0,
        phase: silly::ConnectionPhase.Writing,
        host_selection: silly::HostSelection {
            status: silly::HostSelectStatus.MatchedBinding,
            scope: 1,
            binding_id: 0,
        },
        ..
    };
    virtual_host_replay::begin_action(replay0, "req_next_1", "next_request", "");
    silly::reset_connection(conn);
    assert(conn.host_selection.status == silly::HostSelectStatus.Unmatched);
    assert(conn.host_selection.scope == -1);
    assert(conn.listener_id == 0);
    virtual_host_replay::finish_action(replay0, "req_next_1", req_state_json(RequestState {
            ..
        }));

    replay_valid_dispatch(replay0, plan, ValidDispatchCase {
            listener: 0,
            raw_head: "GET /health HTTP/1.1\r\nHost: API.EXAMPLE.COM.\r\n\r\n",
            has_def: false,
            def_scope: 0,
            expected_scope: 10,
            expected_cap: 4096,
        });
    replay_upload_limits(replay0, plan, conn);
    replay_route_miss_and_421(replay0, plan, conn);
}

fn verify_vhost_requests(bundle: i64) {
    var entries: silly::RouteEntry<virtual_host_replay::TestAction>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<virtual_host_replay::TestAction> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.host("api") {
        api =>
        api.bind_host(0, "api", "api.example.com");
        api.get("/health", virtual_host_replay::TestAction.Health);
        api.post("/upload", virtual_host_replay::TestAction.Upload, silly::RouteOptions {
                body_bytes_max: 16,
                ..
            });
    };
    router.host("web") {
        web =>
        web.bind_host(0, "web", "web.example.com");
        web.get("/health", virtual_host_replay::TestAction.Health);
        web.post("/upload", virtual_host_replay::TestAction.Upload, silly::RouteOptions {
                body_bytes_max: 64,
                ..
            });
    };
    router.host("admin") {
        admin =>
        admin.bind_host(1, "admin", "admin.internal");
        admin.get("/admin", virtual_host_replay::TestAction.Admin);
    };
    router.bind_default_host(1, "admin");

    var plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);

    replay_listener0_requests(bundle, plan);

    let replay1 = saul::replay_start(bundle, "VirtualHostRequest");
    assert(replay1 != 0);
    defer saul::replay_free(replay1);
    virtual_host_replay::begin_init(replay1, "req_listener1", "[true,1]", req_state_json(RequestState {
            listener: 1,
            ..
        }));
    replay_valid_dispatch(replay1, plan, ValidDispatchCase {
            listener: 1,
            raw_head: "GET /admin HTTP/1.1\r\nHost: unknown.example.org\r\n\r\n",
            has_def: true,
            def_scope: 30,
            expected_scope: 30,
            expected_cap: 4096,
        });
    print("virtual host request replay passed");
}
