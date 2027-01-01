import quill from "../../../vendors/quill";
import silly from "../../..";

fn test_parse_x_traffic_valid() {
    let p1 = silly::parse_x_traffic("1");
    assert(p1.valid);
    assert(p1.rate_bps == 1);
    let p2 = silly::parse_x_traffic("1024");
    assert(p2.valid);
    assert(p2.rate_bps == 1024);
    let p3 = silly::parse_x_traffic(" 65536\t");
    assert(p3.valid);
    assert(p3.rate_bps == 65536);
    let p4 = silly::parse_x_traffic("10737418240");
    assert(p4.valid);
    assert(p4.rate_bps == 10737418240);
}

fn test_parse_x_traffic_invalid() {
    assert(!silly::parse_x_traffic("").valid);
    assert(!silly::parse_x_traffic(" ").valid);
    assert(!silly::parse_x_traffic("0").valid);
    assert(!silly::parse_x_traffic("-1").valid);
    assert(!silly::parse_x_traffic("+100").valid);
    assert(!silly::parse_x_traffic("100kb").valid);
    assert(!silly::parse_x_traffic("100.5").valid);
    assert(!silly::parse_x_traffic("100, 200").valid);
    assert(!silly::parse_x_traffic("100\r\n").valid);
    assert(!silly::parse_x_traffic("10737418241").valid);
    assert(!silly::parse_x_traffic("99999999999999999999").valid);
}

fn test_extract_and_strip_single_and_trailers() {
    var fields: silly::HeaderField[>..] = [];
    var hbytes: u8[>..] = [];
    var out: u8[>..] = [];
    var resp = silly::Response {
        limits: silly::Limits {
        },
        header_fields: fields,
        header_bytes: hbytes,
        output: out,
        ..
    };
    assert(silly::begin_response(resp, 200) == silly::ResponseError.None);
    assert(silly::add_header(resp, "Content-Type", "text/plain") == silly::ResponseError.None);
    assert(silly::add_header(resp, "x-traffic", " 4096 ") == silly::ResponseError.None);
    assert(silly::add_header(resp, "X-Keep", "yes") == silly::ResponseError.None);
    assert(silly::add_trailer(resp, "X-Checksum", "abc") == silly::ResponseError.None);

    let res = silly::extract_and_strip_x_traffic(resp);
    assert(res.found);
    assert(res.valid);
    assert(res.rate_bps == 4096);
    assert(res.stripped_count == 1);
    assert(silly::response_head_count(resp) == 2);
    assert(resp.trailer_count == 1);
    assert(resp.header_fields.len == 3);
}

fn test_extract_and_strip_duplicate_and_invalid() {
    var fields: silly::HeaderField[>..] = [];
    var hbytes: u8[>..] = [];
    var out: u8[>..] = [];
    var resp = silly::Response {
        limits: silly::Limits {
        },
        header_fields: fields,
        header_bytes: hbytes,
        output: out,
        ..
    };
    assert(silly::begin_response(resp, 200) == silly::ResponseError.None);
    assert(silly::add_header(resp, "X-Traffic", "1024") == silly::ResponseError.None);
    assert(silly::add_header(resp, "X-TRAFFIC", "2048") == silly::ResponseError.None);
    assert(silly::add_header(resp, "X-Keep", "1") == silly::ResponseError.None);

    let res = silly::extract_and_strip_x_traffic(resp);
    assert(res.found);
    assert(!res.valid);
    assert(res.rate_bps == 0);
    assert(res.stripped_count == 2);
    assert(silly::response_head_count(resp) == 1);
}

fn test_token_bucket_precision_and_safety() {
    var slot = silly::ThrottleSlot {
    };
    silly::throttle_slot_arm(slot, 1, 1000, 1, 0);
    assert(slot.active);
    assert(slot.tokens == 1);
    assert(slot.rem_milli == 0);
    silly::throttle_slot_consume(slot, 1);
    assert(slot.tokens == 0);
    assert(silly::throttle_slot_wait_ms(slot, 10) == 1000);

    for step in 4 {
        silly::throttle_slot_refill(slot, 1000 + (step + 1) * 200);
        assert(slot.tokens == 0);
    }
    assert(slot.rem_milli == 800);
    assert(silly::throttle_slot_wait_ms(slot, 10) == 200);
    silly::throttle_slot_refill(slot, 2000);
    assert(slot.tokens == 1);
    assert(slot.rem_milli == 0);

    silly::throttle_slot_consume(slot, 1);
    silly::throttle_slot_refill(slot, 1500);
    assert(slot.tokens == 0);
    assert(slot.last_ms == 2000);
    assert(silly::throttle_slot_wait_ms(slot, 10) >= 1);

    silly::throttle_slot_arm(slot, 10000, 5000, 2, 3);
    assert(slot.tokens == 1000);
    silly::throttle_slot_consume(slot, 1000);
    assert(silly::throttle_slot_wait_ms(slot, 50) == 5);
    silly::throttle_slot_refill(slot, 5000 + 600000);
    assert(slot.tokens == 1000);

    silly::throttle_slot_arm(slot, silly::THROTTLE_RATE_MAX, 100, 3, 4);
    assert(slot.tokens == silly::THROTTLE_BURST_CAP_BYTES);
    silly::throttle_slot_consume(slot, slot.tokens);
    assert(silly::throttle_slot_wait_ms(slot, 4096) >= 1);
    silly::throttle_slot_refill(slot, 100 + 600000);
    assert(slot.tokens == silly::THROTTLE_BURST_CAP_BYTES);

    silly::throttle_slot_release(slot);
    assert(!slot.active);
    assert(slot.rate_bps == 0);
    assert(slot.tokens == 0);
}

fn test_router_inheritance_and_storage_demand() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.throttle_response();
    router.get("/root", 1);
    router.scope("/internal") {
        internal =>
            internal.throttle_response_off();
        internal.get("/metrics", 2);
        internal.scope("/slow") {
            slow =>
                slow.throttle_response();
            slow.get("/export", 3);
        };
    };
    var plan = router.prepare();
    assert(silly::plan_throttle_response_enabled(plan));
    assert(silly::throttle_h1_slot_count(plan, 64) == 64);
    assert(silly::throttle_h2_slot_count(plan, 128) == 128);
    let view = silly::header_rewrite_view(plan);
    let leaf_root = silly::header_rewrite_leaf(plan, 0, 0, "/root");
    let leaf_metrics = silly::header_rewrite_leaf(plan, 0, 1, "/internal/metrics");
    let leaf_export = silly::header_rewrite_leaf(plan, 0, 2, "/internal/slow/export");
    assert(silly::throttle_response_leaf_enabled(view, leaf_root));
    assert(!silly::throttle_response_leaf_enabled(view, leaf_metrics));
    assert(silly::throttle_response_leaf_enabled(view, leaf_export));

    var entries2: silly::RouteEntry<i64>[>..] = [];
    var segments2: silly::RouteSegment[>..] = [];
    var bytes2: u8[>..] = [];
    var router2 = silly::Router<i64> {
        entries: entries2,
        segments: segments2,
        bytes: bytes2,
        ..
    };
    router2.get("/plain", 1);
    var plan2 = router2.prepare();
    assert(!silly::plan_throttle_response_enabled(plan2));
    assert(silly::throttle_h1_slot_count(plan2, 64) == 0);
    assert(silly::throttle_h2_slot_count(plan2, 128) == 0);
}

fn main() {
    test_parse_x_traffic_valid();
    test_parse_x_traffic_invalid();
    test_extract_and_strip_single_and_trailers();
    test_extract_and_strip_duplicate_and_invalid();
    test_token_bucket_precision_and_safety();
    test_router_inheritance_and_storage_demand();
}
