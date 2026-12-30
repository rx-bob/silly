import quill from "../../../vendors/quill";
import silly from "../../../";

fn make_req(method: u8[:], target: u8[:]) -> silly::Request {
    return silly::Request {
        method: method,
        target: target,
    };
}

fn make_req_hdrs(method: u8[:], target: u8[:], hdrs: const silly::HeaderView[:]) -> silly::Request {
    return silly::Request {
        method: method,
        target: target,
        headers: hdrs,
    };
}

fn make_peer_v4(a: u8, b: u8, c: u8, d: u8) -> silly::PeerAddress {
    var raw: u8[..16] = [a, b, c, d];
    return silly::PeerAddress {
        family: silly::PeerFamily.Ipv4,
        origin: silly::PeerOrigin.OsPeer,
        raw: raw,
    };
}

fn test_first_match_and_fallthrough() {
    var policy = silly::AclPolicy {
    };
    silly::allow(policy, [silly::acl_when_path_exact("/health")]);
    silly::deny(policy, [silly::acl_when_path_prefix("/health")]);
    assert(policy.error == silly::AclError.None);

    let view = silly::acl_policy_view(policy);
    let peer = make_peer_v4(127, 0, 0, 1);

    let d1 = silly::evaluate_acl(make_req("GET", "/health?v=1"), peer, view);
    assert(d1.outcome == silly::AclOutcome.Allow);
    assert(d1.matched_rule == 0);

    let d2 = silly::evaluate_acl(make_req("GET", "/health/live"), peer, view);
    assert(d2.outcome == silly::AclOutcome.Handled);
    assert(d2.action == silly::AclAction.Deny);
    assert(d2.matched_rule == 1);

    let d3 = silly::evaluate_acl(make_req("GET", "/other"), peer, view);
    assert(d3.outcome == silly::AclOutcome.FallThrough);
    assert(d3.matched_rule == -1);
}

fn test_all_actions_and_predicates() {
    var policy = silly::AclPolicy {
    };
    silly::redirect(policy, 301, "/new", [silly::acl_when_path_exact("/old")]);
    silly::respond(
        policy,
        200,
        "ok",
        [silly::AclHeaderSpec {
            name: "X-Custom",
            value: "1"
        }],
        [silly::acl_when_method("GET, HEAD"), silly::acl_when_path_exact("/ping")]
    );
    silly::use_handler(policy, 42, [silly::acl_when_user_agent_contains("Bot", true)]);
    silly::deny(policy, [silly::acl_when_path_prefix("/admin", true)]);
    assert(policy.error == silly::AclError.None);

    let view = silly::acl_policy_view(policy);
    let peer = make_peer_v4(10, 0, 0, 1);

    let d1 = silly::evaluate_acl(make_req("GET", "/old"), peer, view);
    assert(d1.action == silly::AclAction.Redirect);
    assert(d1.status == 301);
    assert(d1.location == "/new");

    let d2 = silly::evaluate_acl(make_req("HEAD", "/ping"), peer, view);
    assert(d2.action == silly::AclAction.Respond);
    assert(d2.status == 200);
    assert(d2.body == "ok");
    assert(d2.headers.len == 1);

    var hdrs: silly::HeaderView[..8] = [silly::HeaderView {
        name: "User-Agent",
        value: "Googlebot/2.1"
    }];
    let d3 = silly::evaluate_acl(make_req_hdrs("GET", "/admin/panel", hdrs), peer, view);
    assert(d3.action == silly::AclAction.Use);
    assert(d3.handler_id == 42);

    let d4 = silly::evaluate_acl(make_req("GET", "/public"), peer, view);
    assert(d4.action == silly::AclAction.Deny);
}

fn test_header_multi_occurrence_and_addr() {
    var policy = silly::AclPolicy {
    };
    silly::set_trusted_proxies(policy, ["10.0.0.0/8"]);
    silly::allow(policy, [
        silly::acl_when_addr_cidr(["192.168.1.0/24"]),
        silly::acl_when_direct_addr(["10.0.0.0/8"]),
        silly::acl_when_header("X-Tag", "vip", silly::AclStringMatch.Exact, true)
        ]);
    assert(policy.error == silly::AclError.None);

    let view = silly::acl_policy_view(policy);
    let peer = make_peer_v4(10, 0, 0, 5);
    var hdrs: silly::HeaderView[..8] = [
        silly::HeaderView {
            name: "X-Forwarded-For",
            value: "192.168.1.50"
        },
        silly::HeaderView {
            name: "X-Tag",
            value: "guest"
        },
        silly::HeaderView {
            name: "x-tag",
            value: "VIP"
        }
    ];
    let d1 = silly::evaluate_acl(make_req_hdrs("GET", "/", hdrs), peer, view);
    assert(d1.outcome == silly::AclOutcome.Allow);
}

fn test_validation_errors() {
    var p1 = silly::AclPolicy {
    };
    silly::allow(p1, [silly::acl_when_addr_cidr(["999.0.0.0/8"])]);
    assert(p1.error == silly::AclError.InvalidCidr);

    var p2 = silly::AclPolicy {
    };
    silly::redirect(p2, 200, "/x", silly::acl_unconditional());
    assert(p2.error == silly::AclError.InvalidStatus);

    var p3 = silly::AclPolicy {
    };
    silly::redirect(p3, 302, "", silly::acl_unconditional());
    assert(p3.error == silly::AclError.InvalidLocation);

    var p4 = silly::AclPolicy {
    };
    silly::allow(p4, [silly::acl_when_path_exact("no-leading-slash")]);
    assert(p4.error == silly::AclError.InvalidPath);

    var p5 = silly::AclPolicy {
    };
    silly::allow(p5, [silly::acl_when_method("GET, ")]);
    assert(p5.error == silly::AclError.InvalidMethod);

    var p6 = silly::AclPolicy {
    };
    silly::respond(p6, 200, "x", [silly::AclHeaderSpec {
        name: "Content-Length",
        value: "1"
    }], silly::acl_unconditional());
    assert(p6.error == silly::AclError.InvalidHeader);

    var p7 = silly::AclPolicy {
    };
    silly::respond(p7, 199, "x", silly::EMPTY_ACL_HEADERS, silly::acl_unconditional());
    assert(p7.error == silly::AclError.InvalidStatus);

    var p8 = silly::AclPolicy {
    };
    silly::redirect(p8, 302, "/ok\r\nX-Inject: 1", silly::acl_unconditional());
    assert(p8.error == silly::AclError.InvalidLocation);

    var p9 = silly::AclPolicy {
    };
    silly::respond(
        p9,
        200,
        "x",
        [silly::AclHeaderSpec {
            name: "X-Bad",
            value: "a\nb"
        }],
        silly::acl_unconditional()
    );
    assert(p9.error == silly::AclError.InvalidHeader);
}

fn test_validation_limits() {
    var p10 = silly::AclPolicy {
    };
    var ri: i64 = 0;
    while ri < silly::ACL_RULES_PER_SCOPE_MAX + 1 {
        silly::allow(p10, silly::acl_unconditional());
        ri += 1;
    }
    assert(p10.error == silly::AclError.RuleLimit);

    var p11 = silly::AclPolicy {
    };
    var preds: silly::AclPredicateSpec[..17] = [];
    var pi: i64 = 0;
    while pi < 17 {
        preds.push(silly::acl_when_path_exact("/x"));
        pi += 1;
    }
    silly::allow(p11, preds);
    assert(p11.error == silly::AclError.PredicateLimit);

    var p12 = silly::AclPolicy {
    };
    var big_body: u8[>..] = [];
    var bi: i64 = 0;
    while bi < 4097 {
        big_body.push(65);
        bi += 1;
    }
    silly::respond(p12, 200, big_body, silly::EMPTY_ACL_HEADERS, silly::acl_unconditional());
    assert(p12.error == silly::AclError.StorageLimit);
}

fn acl_use_cb(ctx: silly::Context<i64, silly::NoStream> & , handler_id: i64) -> bool {
    if handler_id == 10 {
        silly::respond_empty(ctx, 204);
        return true;
    }
    return false;
}

fn make_ctx(req: const silly::Request&, resp: silly::Response&, app: i64&) -> silly::Context<i64, silly::NoStream> {
    return silly::Context<i64, silly::NoStream> {
        request: req,
        response: resp,
        app: app,
    };
}

fn test_ufcs_and_apply_acl() {
    var policy = silly::AclPolicy {
    };
    policy.add_trusted_proxy("10.0.0.0/8");
    policy.allow([silly::acl_when_path_exact("/allow")]);
    policy.deny([silly::acl_when_path_exact("/deny")]);
    policy.redirect(302, "/dest", [silly::acl_when_path_exact("/redir")]);
    policy.respond(201, "hi", silly::EMPTY_ACL_HEADERS, [silly::acl_when_path_exact("/resp-default")]);
    policy.respond(
        200,
        "",
        [silly::AclHeaderSpec {
            name: "Content-Type",
            value: "application/json"
        }],
        [silly::acl_when_path_exact("/resp-empty")]
    );
    policy.use_handler(10, [silly::acl_when_path_exact("/use-handle")]);
    policy.use_handler(20, [silly::acl_when_path_exact("/use-decline")]);
    assert(policy.error == silly::AclError.None);

    let view = policy.view();
    var fields: silly::HeaderField[>..] = [];
    var hbytes: u8[>..] = [];
    var out: u8[>..] = [];
    var resp = silly::Response {
        limits: silly::Limits {
        },
        header_fields: fields,
        header_bytes: hbytes,
        output: out,
    };

    var app: i64 = 0;
    let r_allow = make_req("GET", "/allow");
    var ctx_allow = make_ctx(r_allow, resp, app);
    assert(silly::apply_acl(ctx_allow, view) == silly::AclResult.Continue);

    let r_fall = make_req("GET", "/unknown");
    var ctx_fall = make_ctx(r_fall, resp, app);
    assert(silly::apply_acl(ctx_fall, view) == silly::AclResult.Continue);

    let r_deny = make_req("GET", "/deny");
    var ctx_deny = make_ctx(r_deny, resp, app);
    assert(silly::apply_acl(ctx_deny, view) == silly::AclResult.Handled);
    assert(ctx_deny.response.status == 403);
}

fn test_apply_acl_responses() {
    var policy = silly::AclPolicy {
    };
    policy.redirect(302, "/dest", [silly::acl_when_path_exact("/redir")]);
    policy.respond(201, "hi", silly::EMPTY_ACL_HEADERS, [silly::acl_when_path_exact("/resp-default")]);
    policy.respond(
        200,
        "",
        [silly::AclHeaderSpec {
            name: "Content-Type",
            value: "application/json"
        }],
        [silly::acl_when_path_exact("/resp-empty")]
    );
    let view = policy.view();

    var fields: silly::HeaderField[>..] = [];
    var hbytes: u8[>..] = [];
    var out: u8[>..] = [];

    var app: i64 = 0;
    var resp_redir = silly::Response {
        limits: silly::Limits {
        },
        header_fields: fields,
        header_bytes: hbytes,
        output: out,
    };
    let r_redir = make_req("GET", "/redir");
    var ctx_redir = make_ctx(r_redir, resp_redir, app);
    assert(silly::apply_acl(ctx_redir, view) == silly::AclResult.Handled);
    assert(ctx_redir.response.status == 302);

    var fields1: silly::HeaderField[>..] = [];
    var hbytes1: u8[>..] = [];
    var out1: u8[>..] = [];
    var resp_r1 = silly::Response {
        limits: silly::Limits {
        },
        header_fields: fields1,
        header_bytes: hbytes1,
        output: out1,
    };
    let r_resp1 = make_req("GET", "/resp-default");
    var ctx_resp1 = make_ctx(r_resp1, resp_r1, app);
    assert(silly::apply_acl(ctx_resp1, view) == silly::AclResult.Handled);

    var fields2: silly::HeaderField[>..] = [];
    var hbytes2: u8[>..] = [];
    var out2: u8[>..] = [];
    var resp_r2 = silly::Response {
        limits: silly::Limits {
        },
        header_fields: fields2,
        header_bytes: hbytes2,
        output: out2,
    };
    let r_resp2 = make_req("GET", "/resp-empty");
    var ctx_resp2 = make_ctx(r_resp2, resp_r2, app);
    assert(silly::apply_acl(ctx_resp2, view) == silly::AclResult.Handled);
}

fn test_apply_acl_use() {
    var policy = silly::AclPolicy {
    };
    policy.use_handler(10, [silly::acl_when_path_exact("/use-handle")]);
    policy.use_handler(20, [silly::acl_when_path_exact("/use-decline")]);
    let view = policy.view();

    var fields: silly::HeaderField[>..] = [];
    var hbytes: u8[>..] = [];
    var out: u8[>..] = [];

    var app: i64 = 0;
    var resp_u1 = silly::Response {
        limits: silly::Limits {
        },
        header_fields: fields,
        header_bytes: hbytes,
        output: out,
    };
    let r_use1 = make_req("GET", "/use-handle");
    var ctx_use1 = make_ctx(r_use1, resp_u1, app);
    assert(silly::apply_acl_with(ctx_use1, view, acl_use_cb) == silly::AclResult.Handled);
    assert(ctx_use1.response.status == 204);

    var resp_u2 = silly::Response {
        limits: silly::Limits {
        },
        header_fields: fields,
        header_bytes: hbytes,
        output: out,
    };
    let r_use2 = make_req("GET", "/use-decline");
    var ctx_use2 = make_ctx(r_use2, resp_u2, app);
    assert(silly::apply_acl_with(ctx_use2, view, acl_use_cb) == silly::AclResult.Continue);
}

fn main() {
    test_first_match_and_fallthrough();
    test_all_actions_and_predicates();
    test_header_multi_occurrence_and_addr();
    test_validation_errors();
    test_validation_limits();
    test_ufcs_and_apply_acl();
    test_apply_acl_responses();
    test_apply_acl_use();
    print("ACL acl_policy_test passed");
}
