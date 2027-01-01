import quill from "../../../vendors/quill";
import silly from "../../..";

fn test_status_modules_masks_disjoint() {
    let masks: i64[14] = [
        silly::ROUTE_STATUS_MODULES_MASK,
        silly::ROUTE_THROTTLE_RESPONSE_ENABLED_BIT,
        silly::ROUTE_DOS_DETECTOR_ENABLED_BIT,
        silly::ROUTE_BASIC_AUTH_ENABLED_BIT,
        silly::ROUTE_ACL_ENABLED_BIT,
        silly::ROUTE_MAX_DELEGATIONS_MASK << silly::ROUTE_MAX_DELEGATIONS_SHIFT,
        silly::ROUTE_MAX_DELEGATIONS_SET_BIT,
        silly::ROUTE_MAX_REPROCESSES_MASK << silly::ROUTE_MAX_REPROCESSES_SHIFT,
        silly::ROUTE_MAX_REPROCESSES_SET_BIT,
        silly::ROUTE_REMOTE_REPROXY_HANDLER_BIT,
        silly::ROUTE_REPROXY_ENABLED_BIT,
        silly::ROUTE_ERROR_DOC_ENABLED_BIT,
        silly::ROUTE_REDIRECT_ENABLED_BIT,
        silly::ROUTE_COMPRESSION_ENABLED_BIT
    ];
    for i in 14 {
        assert(masks[i] != 0);
        for j in(i + 1)..14 {
            assert((masks[i] & masks[j]) == 0);
        }
    }
    assert((silly::ROUTE_ALLOW_CONNECT_BIT & silly::ROUTE_THROTTLE_RESPONSE_ENABLED_BIT) == 0);
    assert((silly::ROUTE_ALLOW_CONNECT_BIT & silly::ROUTE_DOS_DETECTOR_ENABLED_BIT) == 0);
    assert((silly::ROUTE_ALLOW_CONNECT_BIT & silly::ROUTE_BASIC_AUTH_ENABLED_BIT) == 0);
}

fn test_max_delegations_no_policy_collision() {
    let values: i64[7] = [0, 1, 2, 3, 5, 63, 64];
    for i in 7 {
        var entries: silly::RouteEntry<i64>[>..] = [];
        var segments: silly::RouteSegment[>..] = [];
        var bytes: u8[>..] = [];
        var router = silly::Router<i64> {
            entries: entries,
            segments: segments,
            bytes: bytes,
            ..
        };
        router.max_delegations(values[i]);
        router.get("/a", 1);
        var plan = router.prepare();
        assert(!silly::plan_basic_auth_enabled(plan));
        assert(!silly::plan_dos_detector_enabled(plan));
        assert(!silly::plan_acl_enabled(plan));
        assert((plan.status_modules & silly::ROUTE_THROTTLE_RESPONSE_ENABLED_BIT) == 0);
        assert(silly::plan_max_delegations(plan) == values[i]);
    }
}

fn test_full_bitfield_coexistence() {
    var entries: silly::RouteEntry<i64>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<i64> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.max_delegations(63);
    router.max_reprocesses(64);
    router.reproxy(true);
    router.compress(silly::CompressionOptions {
        enabled: true,
        gzip: true,
        ..
    });
    router.acl_allow([]);
    router.dos_detector(silly::DosDetectorConfig {
        period_ms: 10000,
        threshold: 10,
        ban_period_ms: 30000,
        cache_size: 16,
        forwarded: false,
        status_code: 429,
        retry_after: false,
        headers: [],
        body: "",
    });
    router.error_doc(404, "/404");
    router.get("/ok", 1);
    var plan = router.prepare();
    let extra = silly::ROUTE_THROTTLE_RESPONSE_ENABLED_BIT | silly::ROUTE_BASIC_AUTH_ENABLED_BIT;
    plan.status_modules = plan.status_modules | extra;
    assert(silly::plan_max_delegations(plan) == 63);
    assert(silly::plan_max_reprocesses(plan) == 64);
    assert(silly::plan_acl_enabled(plan));
    assert(silly::plan_basic_auth_enabled(plan));
    assert(silly::plan_dos_detector_enabled(plan));
    assert((plan.status_modules & silly::ROUTE_THROTTLE_RESPONSE_ENABLED_BIT) != 0);
    assert((plan.status_modules & silly::ROUTE_REPROXY_ENABLED_BIT) != 0);
    assert((plan.status_modules & silly::ROUTE_ERROR_DOC_ENABLED_BIT) != 0);
    assert((plan.status_modules & silly::ROUTE_COMPRESSION_ENABLED_BIT) != 0);
}

fn main() {
    test_status_modules_masks_disjoint();
    test_max_delegations_no_policy_collision();
    test_full_bitfield_coexistence();
}
