namespace test_basic_auth_eval;

import quill from "../../../vendors/quill";
import silly from "../../..";

import std;

fn bytes_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len {
        return false;
    }
    var i: i64 = 0;
    while i < a.len {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    return true;
}

fn bytes_contains(hay: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 {
        return true;
    }
    if hay.len < needle.len {
        return false;
    }
    var i: i64 = 0;
    while i <= hay.len - needle.len {
        if bytes_eq(hay[i..(i + needle.len)], needle) {
            return true;
        }
        i += 1;
    }
    return false;
}

fn make_request(target: const u8[:], headers: const silly::HeaderView[:]) -> silly::Request {
    return silly::Request {
        method: "GET",
        target: target,
        headers: headers,
    };
}

fn make_header(name: const u8[:], value: const u8[:]) -> silly::HeaderView {
    return silly::HeaderView {
        name: name,
        value: value,
    };
}

fn test_apr1_and_sha1() {
    var apr1_digest: u8[22] = [0; 22];
    silly::apr1_hash("secret", "sillyslt", apr1_digest);
    var ht_buf: u8[..256] = [];
    let prefix = "alice:$apr1$sillyslt$";
    var i: i64 = 0;
    while i < prefix.len {
        ht_buf.push(prefix[i]);
        i += 1;
    }
    i = 0;
    while i < 22 {
        ht_buf.push(apr1_digest[i]);
        i += 1;
    }
    let suffix = "\nbob:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n";
    i = 0;
    while i < suffix.len {
        ht_buf.push(suffix[i]);
        i += 1;
    }
    let auth = silly::parse_htpasswd_bytes(ht_buf);
    assert(auth.error == silly::BasicAuthError.None);

    var hdrs1: silly::HeaderView[..64] = [];
    hdrs1.push(make_header("Authorization", "Basic YWxpY2U6c2VjcmV0"));
    let d1 = silly::evaluate_basic_auth(make_request("/index.html", hdrs1), auth);
    assert(d1.outcome == silly::BasicAuthOutcome.Allow);
    assert(d1.status == 200);
    assert(bytes_eq(d1.username, "alice"));

    var hdrs2: silly::HeaderView[..64] = [];
    hdrs2.push(make_header("authorization", "basic Ym9iOnBhc3N3b3Jk"));
    let d2 = silly::evaluate_basic_auth(make_request("/private", hdrs2), auth);
    assert(d2.outcome == silly::BasicAuthOutcome.Allow);
    assert(bytes_eq(d2.username, "bob"));
}

fn test_colon_in_password() {
    var ctx = silly::Sha1State {
    };
    silly::sha1_init(ctx);
    silly::sha1_update(ctx, "pass:word");
    var sha_raw: u8[20] = [0; 20];
    silly::sha1_final(ctx, sha_raw);

    var e_colon = silly::HtpasswdEntry {
    };
    e_colon.username_off = 0;
    e_colon.username_len = 3;
    e_colon.kind = silly::BasicAuthHashKind.Sha1;
    var i: i64 = 0;
    while i < 20 {
        e_colon.digest[i] = sha_raw[i];
        i += 1;
    }
    e_colon.digest_len = 20;
    var auth_colon = silly::CompiledHtpasswd {
    };
    auth_colon.store.entries.push(e_colon);
    auth_colon.store.names.push('b');
    auth_colon.store.names.push('o');
    auth_colon.store.names.push('b');
    auth_colon.user_count = 1;

    var hdrs3: silly::HeaderView[..64] = [];
    hdrs3.push(make_header("Authorization", "Basic Ym9iOnBhc3M6d29yZA=="));
    let d3 = silly::evaluate_basic_auth(make_request("/api", hdrs3), auth_colon);
    assert(d3.outcome == silly::BasicAuthOutcome.Allow);
    assert(bytes_eq(d3.username, "bob"));
}

fn test_malformed_duplicate_oversized_and_ht_override() {
    let auth = silly::parse_htpasswd_bytes("bob:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n");
    assert(auth.error == silly::BasicAuthError.None);

    var hdrs_ht: silly::HeaderView[..64] = [];
    hdrs_ht.push(make_header("Authorization", "Basic Ym9iOnBhc3N3b3Jk"));
    let d_ht = silly::evaluate_basic_auth(make_request("/.htaccess", hdrs_ht), auth);
    assert(d_ht.outcome == silly::BasicAuthOutcome.DenyHtPath);
    assert(d_ht.status == 404);
    assert(d_ht.username.len == 0);

    var hdrs_dup: silly::HeaderView[..64] = [];
    hdrs_dup.push(make_header("Authorization", "Basic Ym9iOnBhc3N3b3Jk"));
    hdrs_dup.push(make_header("Authorization", "Basic Ym9iOnBhc3N3b3Jk"));
    let d_dup = silly::evaluate_basic_auth(make_request("/ok", hdrs_dup), auth);
    assert(d_dup.outcome == silly::BasicAuthOutcome.Challenge);
    assert(d_dup.status == 401);

    var hdrs_bearer: silly::HeaderView[..64] = [];
    hdrs_bearer.push(make_header("Authorization", "Bearer token123"));
    let d_bearer = silly::evaluate_basic_auth(make_request("/ok", hdrs_bearer), auth);
    assert(d_bearer.outcome == silly::BasicAuthOutcome.Challenge);

    var big_val: u8[..1040] = [];
    let p = "Basic ";
    var i: i64 = 0;
    while i < p.len {
        big_val.push(p[i]);
        i += 1;
    }
    i = 0;
    while i < 1025 {
        big_val.push('A');
        i += 1;
    }
    var hdrs_big: silly::HeaderView[..64] = [];
    hdrs_big.push(make_header("Authorization", big_val));
    let d_big = silly::evaluate_basic_auth(make_request("/ok", hdrs_big), auth);
    assert(d_big.outcome == silly::BasicAuthOutcome.Challenge);

    var hdrs_empty_u: silly::HeaderView[..64] = [];
    hdrs_empty_u.push(make_header("Authorization", "Basic OnBhc3N3b3Jk"));
    let d_empty = silly::evaluate_basic_auth(make_request("/ok", hdrs_empty_u), auth);
    assert(d_empty.outcome == silly::BasicAuthOutcome.Challenge);

    var hdrs_ctrl_u: silly::HeaderView[..64] = [];
    hdrs_ctrl_u.push(make_header("Authorization", "Basic YQpiOnBhc3N3b3Jk"));
    let d_ctrl = silly::evaluate_basic_auth(make_request("/ok", hdrs_ctrl_u), auth);
    assert(d_ctrl.outcome == silly::BasicAuthOutcome.Challenge);
}

fn test_dummy_apr1_and_middleware() {
    let auth = silly::parse_htpasswd_bytes("bob:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n");
    var dummy_ran = false;
    let ok = silly::verify_htpasswd_credentials(auth.store.entries, auth.store.names, "unknown", "pw", dummy_ran);
    assert(!ok);
    assert(dummy_ran);

    var app: i64 = 0;
    var fields1: silly::HeaderField[>..] = [];
    var hbytes1: u8[>..] = [];
    var out1: u8[>..] = [];
    var resp1 = silly::Response {
        limits: silly::Limits {
        },
        header_fields: fields1,
        header_bytes: hbytes1,
        output: out1,
    };
    var hdrs1: silly::HeaderView[..64] = [];
    var req1 = make_request("/secret", hdrs1);
    var ctx1 = silly::Context<i64, silly::NoStream> {
        request: req1,
        response: resp1,
        app: app,
    };
    let terminated1 = silly::apply_basic_auth_middleware(ctx1, auth, "My Realm");
    assert(terminated1);

    var fields2: silly::HeaderField[>..] = [];
    var hbytes2: u8[>..] = [];
    var out2: u8[>..] = [];
    var resp2 = silly::Response {
        limits: silly::Limits {
        },
        header_fields: fields2,
        header_bytes: hbytes2,
        output: out2,
    };
    var hdrs2: silly::HeaderView[..64] = [];
    hdrs2.push(make_header("Authorization", "Basic Ym9iOnBhc3N3b3Jk"));
    var req2 = make_request("/secret", hdrs2);
    var ctx2 = silly::Context<i64, silly::NoStream> {
        request: req2,
        response: resp2,
        app: app,
    };
    let terminated2 = silly::apply_basic_auth_middleware(ctx2, auth, "My Realm");
    assert(!terminated2);

    var hdrs_ows: silly::HeaderView[..64] = [];
    hdrs_ows.push(make_header("Authorization", " Basic Ym9iOnBhc3N3b3Jk"));
    let req_ows = make_request("/secret", hdrs_ows);
    let dec_ows = silly::evaluate_basic_auth(req_ows, auth);
    assert(dec_ows.outcome == silly::BasicAuthOutcome.Allow);
    assert(dec_ows.status == 200);
}

fn::main() {
    test_basic_auth_eval::test_apr1_and_sha1();
    test_basic_auth_eval::test_colon_in_password();
    test_basic_auth_eval::test_malformed_duplicate_oversized_and_ht_override();
    test_basic_auth_eval::test_dummy_apr1_and_middleware();
    print("basic_auth eval tests passed\n");
}
