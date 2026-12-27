import quill from "../../../vendors/quill";
import silly from "../../..";

fn test_pool_lifecycle() {
    var pool: silly::ReproxySlot[silly::REPROXY_POOL_MAX] = [silly::ReproxySlot {
    }; silly::REPROXY_POOL_MAX];
    var active: i64 = 0;
    let s1 = silly::reproxy_pool_acquire(pool, active, 3, -1);
    assert(s1 >= 0);
    assert(active == 1);
    assert(silly::reproxy_pool_find(pool, 3, -1) == s1);

    let s2 = silly::reproxy_pool_acquire(pool, active, 4, 7);
    assert(s2 >= 0);
    assert(s2 != s1);
    assert(active == 2);
    assert(silly::reproxy_pool_find(pool, 4, 7) == s2);

    silly::reproxy_pool_release(pool, active, 3, -1);
    assert(active == 1);
    assert(silly::reproxy_pool_find(pool, 3, -1) == -1);

    silly::reproxy_pool_release(pool, active, 4, 7);
    assert(active == 0);
    assert(silly::reproxy_pool_find(pool, 4, 7) == -1);
}

fn test_multi_hop_cookies_and_502() {
    var slot = silly::ReproxySlot {
    };
    var f1: silly::HeaderField[>..] = [];
    var hb1: u8[>..] = [];
    var out1: u8[>..] = [];
    var r1 = silly::Response {
        limits: silly::Limits {
        },
        phase: silly::ResponsePhase.Prepared,
        header_fields: f1,
        header_bytes: hb1,
        output: out1,
        ..
    };
    silly::add_header(r1, "Set-Cookie", "hop1=1; Path=/");
    silly::add_header(r1, "X-Reproxy-URL", "/hop2");
    silly::snapshot_reproxy_set_cookies(slot, r1);
    assert(slot.cookie_count == 1);

    var f2: silly::HeaderField[>..] = [];
    var hb2: u8[>..] = [];
    var out2: u8[>..] = [];
    var r2 = silly::Response {
        limits: silly::Limits {
        },
        phase: silly::ResponsePhase.Prepared,
        header_fields: f2,
        header_bytes: hb2,
        output: out2,
        ..
    };
    silly::add_header(r2, "Set-Cookie", "hop2=2; Path=/");
    silly::snapshot_reproxy_set_cookies(slot, r2);
    assert(slot.cookie_count == 2);

    silly::build_reproxy_502_response(r2);
    assert(r2.status == 502);
    assert(r2.output == "Bad Gateway");
    silly::merge_reproxy_set_cookies(slot, r2);
    assert(r2.header_fields.len == 2);
}

fn test_stream_metadata_strip_and_cookies() {
    var meta = silly::StreamMetadata {
    };
    let n1 = "X-Reproxy-URL";
    let v1 = "/target";
    meta.header_bytes.append(n1);
    meta.header_bytes.append(v1);
    meta.header_fields.push(silly::HeaderField {
        name_start: 0,
        name_bytes: n1.len,
        value_start: n1.len,
        value_bytes: v1.len,
    });
    let n2 = "Set-Cookie";
    let v2 = "sid=abc";
    let ns2 = meta.header_bytes.len;
    meta.header_bytes.append(n2);
    let vs2 = meta.header_bytes.len;
    meta.header_bytes.append(v2);
    meta.header_fields.push(silly::HeaderField {
        name_start: ns2,
        name_bytes: n2.len,
        value_start: vs2,
        value_bytes: v2.len,
    });

    var slot = silly::ReproxySlot {
    };
    silly::snapshot_reproxy_set_cookies(slot, meta);
    assert(slot.cookie_count == 1);

    var url_buf: u8[silly::REPROXY_URL_BYTES_MAX] = [0; silly::REPROXY_URL_BYTES_MAX];
    var url_len: i64 = 0;
    assert(silly::find_and_strip_reproxy_url(meta, url_buf, url_len));
    assert(url_buf[..url_len] == "/target");
    assert(meta.header_fields.len == 1);
}

fn main() {
    test_pool_lifecycle();
    test_multi_hop_cookies_and_502();
    test_stream_metadata_strip_and_cookies();
}
