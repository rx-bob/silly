namespace silly;

import .dos_router;
import .dos_table;
import .dos_types;
import src.policy.acl.acl_types;
import src.routing.types.route_types;

fn evaluate(table: DosCounterTable&, key: DosClientKey, now_ms: i64, cfg: DosDetectorConfig) -> DosDecision {
    return dos_counting_evaluate(table, key, now_ms, cfg);
}

fn reset(table: DosCounterTable&) {
    dos_counter_table_reset(table);
}

fn dos_detector<R>(router: Router<R>&, cfg: DosDetectorConfig) {
    dos_detector_router(router, cfg);
}

fn dos_detector_off<R>(router: Router<R>&) {
    dos_detector_off_router(router);
}

fn acl_dos_detector<R>(
    router: Router<R>&,
    cfg: DosDetectorConfig,
    predicates: const AclPredicateSpec[:] = EMPTY_ACL_PREDICATES
) {
    acl_dos_detector_router(router, cfg, predicates);
}
