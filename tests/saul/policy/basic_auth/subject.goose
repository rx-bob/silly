namespace basic_auth_subject;

import silly from "../../../..";

import std;

const ACTIVE_FAULT: i64 = 0;

struct HtpasswdVerifyState {
    parsed_ok: bool = true,
    verified: bool = false,
    dummy_apr1_ran: bool = false,
    rejected_o1: bool = false,
    user_count: i64 = 0,
}

struct HtPathGuardState {
    is_ht: bool = false,
    status: i64 = 200,
    creds_valid: bool = false,
}

struct BasicAuthPolicyState {
    status: i64 = 200,
    challenge_sent: bool = false,
    remote_user_set: bool = false,
    auth_checked: bool = false,
    downstream_ran: bool = false,
}

struct Route {
    tag: i32 = 0,
}

struct App {
    handled: i32 = 0,
    last_user: u8[..128] = [],
    last_type: u8[..16] = [],
}

fn handle(ctx: silly::Context<App, silly::NoStream> & , route: Route) {
    ctx.app.handled += 1;
    let ru = silly::remote_user(ctx);
    ctx.app.last_user.clear();
    for b in ru.value {
        ctx.app.last_user.push(b);
    }
    let at = silly::auth_type(ctx);
    ctx.app.last_type.clear();
    for b in at.value {
        ctx.app.last_type.push(b);
    }
    ctx.response.status = 200;
}

fn cleanup(app: App&, outcome: silly::HandlerOutcome) {
}

fn bstr(v: bool) -> const u8[:] {
    if v {
        return "true";
    }
    return "false";
}

fn htpasswd_verify_snapshot(s: HtpasswdVerifyState&) -> u8[>..] {
    return str(
        "{\"status\":\"accepted\",\"state\":{\"parsed_ok\":",
        bstr(s.parsed_ok),
        ",\"verified\":",
        bstr(s.verified),
        ",\"dummy_apr1_ran\":",
        bstr(s.dummy_apr1_ran),
        ",\"rejected_o1\":",
        bstr(s.rejected_o1),
        ",\"user_count\":",
        s.user_count,
        "}}"
    );
}

fn ht_path_guard_snapshot(s: HtPathGuardState&) -> u8[>..] {
    return str(
        "{\"status\":\"accepted\",\"state\":{\"is_ht\":",
        bstr(s.is_ht),
        ",\"status\":",
        s.status,
        ",\"creds_valid\":",
        bstr(s.creds_valid),
        "}}"
    );
}

fn basic_auth_policy_snapshot(s: BasicAuthPolicyState&) -> u8[>..] {
    return str(
        "{\"status\":\"accepted\",\"state\":{\"status\":",
        s.status,
        ",\"challenge_sent\":",
        bstr(s.challenge_sent),
        ",\"remote_user_set\":",
        bstr(s.remote_user_set),
        ",\"auth_checked\":",
        bstr(s.auth_checked),
        ",\"downstream_ran\":",
        bstr(s.downstream_ran),
        "}}"
    );
}

fn make_apr1_htpasswd(user: const u8[:], pass: const u8[:], salt: const u8[:]) -> u8[>..] {
    var digest: u8[22] = [0; 22];
    silly::apr1_hash(pass, salt, digest);
    var out: u8[>..] = [];
    for b in user {
        out.push(b);
    }
    for b in ":$apr1$" {
        out.push(b);
    }
    for b in salt {
        out.push(b);
    }
    out.push('$');
    for i in 22 {
        out.push(digest[i]);
    }
    out.push('\n');
    return out;
}

fn verify_ht_entry(
    s: HtpasswdVerifyState&,
    ht: const u8[:],
    user: const u8[:],
    pass: const u8[:]
) {
    let auth = silly::parse_htpasswd_bytes(ht);
    s.parsed_ok = auth.error == silly::BasicAuthError.None;
    s.user_count = auth.user_count;
    var dummy = false;
    s.verified = silly::verify_htpasswd_credentials(auth.store.entries, auth.store.names, user, pass, dummy);
    s.dummy_apr1_ran = dummy;
}

fn run_htpasswd_oversized(s: HtpasswdVerifyState&) {
    let auth = silly::parse_htpasswd_bytes("bob:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n");
    s.parsed_ok = auth.error == silly::BasicAuthError.None;
    s.user_count = auth.user_count;
    var big: u8[>..] = [];
    for b in "Basic " {
        big.push(b);
    }
    for _ in 1100 {
        big.push('A');
    }
    var headers: silly::HeaderView[..] = [..4];
    headers.push(silly::HeaderView {
        name: "Authorization",
        value: big,
    });
    let req = silly::Request {
        method: "GET",
        target: "/",
        headers: headers,
    };
    let dec = silly::evaluate_basic_auth(req, auth);
    s.verified = dec.outcome == silly::BasicAuthOutcome.Allow;
    s.rejected_o1 = dec.outcome == silly::BasicAuthOutcome.Challenge;
    if ACTIVE_FAULT == 7 {
        s.rejected_o1 = false;
        s.verified = true;
    }
}

fn run_htpasswd_verify_case(s: HtpasswdVerifyState&, case_id: i64) -> bool {
    s.parsed_ok = true;
    s.verified = false;
    s.dummy_apr1_ran = false;
    s.rejected_o1 = false;
    s.user_count = 0;

    if case_id == 0 {
        verify_ht_entry(s, make_apr1_htpasswd("alice", "secret", "sillyslt"), "alice", "secret");
        return true;
    }
    if case_id == 1 {
        verify_ht_entry(s, make_apr1_htpasswd("alice", "secret", "sillyslt"), "alice", "wrong");
        if ACTIVE_FAULT == 1 {
            s.verified = true;
        }
        return true;
    }
    if case_id == 2 {
        verify_ht_entry(s, "bob:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n", "bob", "password");
        return true;
    }
    if case_id == 3 {
        verify_ht_entry(s, "bob:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n", "bob", "wrong");
        if ACTIVE_FAULT == 2 {
            s.verified = true;
        }
        return true;
    }
    if case_id == 4 {
        verify_ht_entry(
            s,
            make_apr1_htpasswd("alice", "pass:with:colons", "sillyslt"),
            "alice",
            "pass:with:colons"
        );
        return true;
    }
    if case_id == 5 {
        verify_ht_entry(s, "# comment\r\n\r\n  \t \nbob:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n", "bob", "password");
        return true;
    }
    if case_id == 6 {
        let auth = silly::parse_htpasswd_bytes("alice:$2y$10$abcdefghijklmnopqrstuu\n");
        s.parsed_ok = auth.error == silly::BasicAuthError.None;
        s.user_count = auth.user_count;
        return true;
    }
    if case_id == 7 {
        verify_ht_entry(s, "bob:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n", "unknown", "pw");
        if ACTIVE_FAULT == 3 {
            s.dummy_apr1_ran = false;
        }
        return true;
    }
    if case_id == 8 {
        run_htpasswd_oversized(s);
        return true;
    }
    return false;
}

fn run_ht_path_guard_case(s: HtPathGuardState&, case_id: i64) -> bool {
    s.creds_valid = case_id == 6;
    var path: const u8[:] = "/public/index.html";
    if case_id == 0 {
        path = "/.htaccess";
    } else if case_id == 1 {
        path = "/.htpasswd";
    } else if case_id == 2 {
        path = "/dir/.htaccess";
    } else if case_id == 3 {
        path = "/.HTACCESS";
    } else if case_id == 4 {
        path = "/a/../.htaccess";
    } else if case_id == 5 {
        path = "/%2ehtpasswd";
    } else if case_id == 6 {
        path = "/.htpasswd";
    } else if case_id == 7 {
        path = "/public/index.html";
    } else if case_id == 8 {
        path = "/.well-known/acme-challenge";
    } else {
        return false;
    }

    s.is_ht = silly::is_ht_protected_path(path);
    s.status = if s.is_ht {
        404
    } else {
        200
    };
    if ACTIVE_FAULT == 4 && case_id == 6 {
        s.is_ht = false;
        s.status = 200;
    }
    if ACTIVE_FAULT == 5 && case_id == 5 {
        s.is_ht = false;
        s.status = 200;
    }
    return true;
}

fn dispatch_router(
    plan: silly::RoutePlan<Route>&,
    target: const u8[:],
    auth_header: const u8[:],
    skip_auth: bool,
    out_app: App&,
    out_challenge: bool&
) -> i32 {
    var headers: silly::HeaderView[..] = [..8];
    headers.push(silly::HeaderView {
        name: "Host",
        value: "example.com",
    });
    if auth_header.len > 0 {
        headers.push(silly::HeaderView {
            name: "Authorization",
            value: auth_header,
        });
    }
    var req = silly::Request {
        method: "GET",
        target: target,
        headers: headers,
    };
    var hf: silly::HeaderField[>..] = [];
    var hb: u8[>..] = [];
    var out: u8[>..] = [];
    var res = silly::Response {
        limits: silly::Limits {
        },
        header_fields: hf,
        header_bytes: hb,
        output: out,
        ..
    };
    var app_val = App {
    };
    var info_state = silly::InformationalOutput {
    };
    var info_bytes: u8[>..] = [];
    var info_offer = silly::InformationalOffer {
        state: info_state,
        bytes: info_bytes,
        informational_active: false,
        skip_auth: skip_auth,
    };
    var ctx = silly::Context<App, silly::NoStream> {
        request: req,
        response: res,
        app: app_val,
        informational_output: info_offer,
        ..
    };
    silly::dispatch_route_with_cleanup(plan, ctx, handle, cleanup);
    out_app = ctx.app;
    out_challenge = false;
    for h in ctx.response.header_fields {
        let hname = ctx.response.header_bytes[h.name_start..h.name_start + h.name_bytes];
        if silly::header_name_equal(hname, "WWW-Authenticate") {
            out_challenge = true;
        }
    }
    return ctx.response.status;
}

fn setup_public_scope(r: silly::Router<Route>&) {
    silly::basic_auth_off(r);
    silly::get(r, "/open", Route {
        tag: 2,
    });
}

fn setup_acl_deny_scope(r: silly::Router<Route>&) {
    silly::acl_deny(
        r,
        [
        silly::AclPredicateSpec {
            kind: silly::AclPredicateKind.Path,
            match_mode: silly::AclStringMatch.Prefix,
            value: "/acl-deny",
        },
        ],
        403
    );
    silly::get(r, "/x", Route {
        tag: 3,
    });
}

fn setup_acl_bypass_scope(r: silly::Router<Route>&) {
    let ht = "bob:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n";
    silly::basic_auth_off(r);
    silly::acl_allow(
        r,
        [
        silly::AclPredicateSpec {
            kind: silly::AclPredicateKind.Path,
            match_mode: silly::AclStringMatch.Prefix,
            value: "/acl-bypass",
        },
        ]
    );
    silly::acl_basic_auth(r, "ACL", ht);
    silly::get(r, "/x", Route {
        tag: 4,
    });
}

fn setup_host_scope(r: silly::Router<Route>&) {
    silly::get(r, "/private", Route {
        tag: 1,
    });
    silly::scope(r, "/public", setup_public_scope);
    silly::scope(r, "/acl-deny", setup_acl_deny_scope);
    silly::scope(r, "/acl-bypass", setup_acl_bypass_scope);
    silly::get(r, "/.htpasswd", Route {
        tag: 5,
    });
}

fn dispatch_policy_case(
    plan: silly::RoutePlan<Route>&,
    case_id: i64,
    s: BasicAuthPolicyState&
) -> bool {
    let valid_auth = "Basic Ym9iOnBhc3N3b3Jk";
    var app = App {
    };
    var challenge = false;

    if case_id == 0 {
        s.status = dispatch_router(plan, "/private", "", false, app, challenge);
        s.auth_checked = true;
    } else if case_id == 1 {
        s.status = dispatch_router(plan, "/private", "Bearer tok", false, app, challenge);
        s.auth_checked = true;
    } else if case_id == 2 {
        s.status = dispatch_router(plan, "/private", "Basic !!!", false, app, challenge);
        s.auth_checked = true;
    } else if case_id == 3 {
        s.status = dispatch_router(plan, "/private", valid_auth, false, app, challenge);
        s.auth_checked = true;
    } else if case_id == 4 {
        s.status = dispatch_router(plan, "/public/open", "", false, app, challenge);
        s.auth_checked = false;
    } else if case_id == 5 {
        s.status = dispatch_router(plan, "/acl-deny/x", "", false, app, challenge);
        s.auth_checked = false;
    } else if case_id == 6 {
        s.status = dispatch_router(plan, "/acl-bypass/x", "", false, app, challenge);
        s.auth_checked = false;
    } else if case_id == 7 {
        s.status = dispatch_router(plan, "/private", "", true, app, challenge);
        s.auth_checked = false;
    } else if case_id == 8 {
        s.status = dispatch_router(plan, "/.htpasswd", valid_auth, false, app, challenge);
        s.auth_checked = false;
    } else {
        return false;
    }

    s.challenge_sent = challenge;
    s.remote_user_set = app.last_user.len > 0;
    s.downstream_ran = app.handled > 0;

    if ACTIVE_FAULT == 6 && (case_id == 0 || case_id == 1 || case_id == 2) {
        s.remote_user_set = true;
    }
    if ACTIVE_FAULT == 8 && case_id == 6 {
        s.status = 401;
        s.auth_checked = true;
        s.downstream_ran = false;
    }
    if ACTIVE_FAULT == 9 && case_id == 7 {
        s.status = 401;
        s.auth_checked = true;
        s.downstream_ran = false;
    }
    return true;
}

fn run_basic_auth_policy_case(s: BasicAuthPolicyState&, case_id: i64) -> bool {
    var entries: silly::RouteEntry<Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    let ht = "bob:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n";
    silly::basic_auth(router, "Restricted", ht);
    setup_host_scope(router);
    var plan = silly::prepare(router);
    return dispatch_policy_case(plan, case_id, s);
}
