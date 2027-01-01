import quill from "../../../vendors/quill";
import silly from "../../..";

struct ReqOutcome {
    status: i32,
    app: i64,
    has_retry_after: bool,
}

fn base_dos_cfg() -> silly::DosDetectorConfig {
    return silly::DosDetectorConfig {
        period_ms: 10000,
        threshold: 2,
        ban_period_ms: 30000,
        cache_size: 16,
        forwarded: false,
        status_code: 429,
        retry_after: true,
        headers: [],
        body: "rate limited",
    };
}

fn dispatch_handler(ctx: silly::Context<i64, silly::NoStream> & , action: i64) {
    ctx.app += 1;
    let _ = silly::begin_response(ctx.response, 200);
    let _ = silly::prepare_response(ctx.response);
}

fn dispatch_complete(app: i64&, outcome: silly::HandlerOutcome) {
}

fn run_route_req(
    plan: silly::RoutePlan<i64>&,
    worker: silly::DosWorkerState&,
    now_ms: i64,
    target: const u8[:],
    skip_dos: bool,
    prefix_resume: bool
) -> ReqOutcome {
    var app: i64 = 0;
    var fields: silly::HeaderField[>..] = [];
    var headers: u8[>..] = [];
    var output: u8[>..] = [];
    var resp = silly::Response {
        limits: silly::Limits {
        },
        header_fields: fields,
        header_bytes: headers,
        output: output,
        ..
    };
    var req = silly::Request {
        method: "GET",
        target: target,
    };
    var info_state = silly::InformationalOutput {
    };
    var info_bytes: u8[256] = [0; 256];
    var offer = silly::InformationalOffer {
        state: info_state,
        bytes: info_bytes,
        skip_dos: skip_dos,
    };
    silly::bind_dos_worker_state(offer, worker, now_ms);
    var pending = silly::StreamStart<silly::NoStream> {
        prefix_resume: prefix_resume,
    };
    var ctx = silly::Context<i64, silly::NoStream> {
        request: req,
        response: resp,
        app: app,
        informational_output: offer,
        stream_start: if prefix_resume {
            pending
        } else {
            null
        },
    };
    silly::dispatch_route(plan, ctx, dispatch_handler);
    var has_retry_after = false;
    if headers.len > 0 {
        var i: i64 = 0;
        while i + 11 <= headers.len {
            if headers[i..i + 11] == "Retry-After" {
                has_retry_after = true;
                break;
            }
            i += 1;
        }
    }
    return ReqOutcome {
        status: resp.status,
        app: app,
        has_retry_after: has_retry_after,
    };
}

fn off_scope(r: silly::Router<i64>&) {
    silly::dos_detector_off<i64>(r);
    r.get("/", 2);
}

fn test_inheritance_and_off() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    silly::dos_detector(router, base_dos_cfg());
    router.get("/inherited", 1);
    let plan = router.prepare();
    var tables: silly::DosTableMeta[4] = [default<silly::DosTableMeta>(); 4];
    var slots: silly::DosSlot[64] = [default<silly::DosSlot>(); 64];
    var worker = silly::dos_worker_state_for_plan(plan, 100, tables, slots);

    let r1 = run_route_req(plan, worker, 1000, "/inherited", false, false);
    assert(r1.status == 200);
    assert(r1.app == 1);
    let r2 = run_route_req(plan, worker, 1001, "/inherited", false, false);
    assert(r2.status == 200);
    assert(r2.app == 1);
    let r3 = run_route_req(plan, worker, 1002, "/inherited", false, false);
    assert(r3.status == 429);
    assert(r3.app == 0);
    assert(r3.has_retry_after);

    var off_entries: silly::RouteEntry<i64>[>..] = [];
    var off_segments: silly::RouteSegment[>..] = [];
    var off_bytes: u8[>..] = [];
    var off_router = silly::Router<i64> {
        entries: off_entries,
        segments: off_segments,
        bytes: off_bytes,
        ..
    };
    silly::dos_detector(off_router, base_dos_cfg());
    silly::dos_detector_off(off_router);
    off_router.get("/off/", 2);
    let off_plan = off_router.prepare();
    var off_tables: silly::DosTableMeta[4] = [default<silly::DosTableMeta>(); 4];
    var off_slots: silly::DosSlot[64] = [default<silly::DosSlot>(); 64];
    var off_worker = silly::dos_worker_state_for_plan(off_plan, 101, off_tables, off_slots);
    let r_off = run_route_req(off_plan, off_worker, 1003, "/off/", false, false);
    assert(r_off.status == 200);
    assert(r_off.app == 1);
}

fn test_acl_allow_bypass_and_basic_auth_order() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    silly::dos_detector(router, base_dos_cfg());
    silly::basic_auth(router, "realm", "user:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=");
    router.get("/allow", 1);
    router.get("/protected", 2);
    let plan = router.prepare();
    var tables: silly::DosTableMeta[4] = [default<silly::DosTableMeta>(); 4];
    var slots: silly::DosSlot[64] = [default<silly::DosSlot>(); 64];
    var worker = silly::dos_worker_state_for_plan(plan, 200, tables, slots);

    let p1 = run_route_req(plan, worker, 3000, "/protected", false, false);
    assert(p1.status == 401);
    let p2 = run_route_req(plan, worker, 3001, "/protected", false, false);
    assert(p2.status == 401);
    let p3 = run_route_req(plan, worker, 3002, "/protected", false, false);
    assert(p3.status == 429);
}

fn test_skip_dos_and_prefix_resume() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    silly::dos_detector(router, base_dos_cfg());
    router.get("/err", 1);
    let plan = router.prepare();
    var tables: silly::DosTableMeta[4] = [default<silly::DosTableMeta>(); 4];
    var slots: silly::DosSlot[64] = [default<silly::DosSlot>(); 64];
    var worker = silly::dos_worker_state_for_plan(plan, 300, tables, slots);

    var i: i64 = 0;
    while i < 4 {
        let r_skip = run_route_req(plan, worker, 4000 + i, "/err", true, false);
        assert(r_skip.status == 200);
        assert(r_skip.app == 1);
        let r_resume = run_route_req(plan, worker, 4010 + i, "/err", false, true);
        assert(r_resume.status == 200);
        assert(r_resume.app == 1);
        i += 1;
    }
}

fn test_independent_workers() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    silly::dos_detector(router, base_dos_cfg());
    router.get("/w", 1);
    let plan = router.prepare();
    var t1: silly::DosTableMeta[4] = [default<silly::DosTableMeta>(); 4];
    var s1: silly::DosSlot[64] = [default<silly::DosSlot>(); 64];
    var w1 = silly::dos_worker_state_for_plan(plan, 1, t1, s1);
    var t2: silly::DosTableMeta[4] = [default<silly::DosTableMeta>(); 4];
    var s2: silly::DosSlot[64] = [default<silly::DosSlot>(); 64];
    var w2 = silly::dos_worker_state_for_plan(plan, 2, t2, s2);

    assert(run_route_req(plan, w1, 5000, "/w", false, false).status == 200);
    assert(run_route_req(plan, w1, 5001, "/w", false, false).status == 200);
    assert(run_route_req(plan, w1, 5002, "/w", false, false).status == 429);

    assert(run_route_req(plan, w2, 5003, "/w", false, false).status == 200);
    assert(run_route_req(plan, w2, 5004, "/w", false, false).status == 200);
    assert(run_route_req(plan, w2, 5005, "/w", false, false).status == 429);
}

fn test_disabled_plan_storage() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.get("/plain", 1);
    let plan = router.prepare();
    let demand = silly::driver_dos_detector_storage(plan);
    assert(demand.slots == 0);
    assert(demand.bytes == 0);
}

fn main() {
    test_inheritance_and_off();
    test_acl_allow_bypass_and_basic_auth_order();
    test_skip_dos_and_prefix_resume();
    test_independent_workers();
    test_disabled_plan_storage();
}
