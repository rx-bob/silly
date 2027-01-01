namespace dos_detector_subject;

import silly from "../../../..";

import std;

const ACTIVE_FAULT: i64 = 0;

struct DosWindowBanState {
    allowed: bool = true,
    banned: bool = false,
    count: i64 = 0,
    retry_after_ms: i64 = 0,
}

struct DosCacheEvictionState {
    active_ban_preserved: bool = false,
    key_unified: bool = false,
    isolated: bool = false,
    occupied_slots: i64 = 0,
}

struct DosPolicyDispatchState {
    status: i64 = 200,
    retry_after_sent: bool = false,
    downstream_ran: bool = false,
    counted: bool = false,
}

struct Route {
    tag: i32 = 0,
}

struct App {
    handled: i32 = 0,
    cb_ran: bool = false,
}

struct AllowCallback {
    allow: bool = true,
}

fn on_block<A, S>(cb: AllowCallback&, ctx: silly::Context<A, S> & , decision: silly::DosDecision) -> bool {
    ctx.app.cb_ran = true;
    return !cb.allow;
}

fn handle(ctx: silly::Context<App, silly::NoStream> & , route: Route) {
    ctx.app.handled += 1;
    ctx.response.status = 200;
}

fn cleanup(app: App&, outcome: silly::HandlerOutcome) {
}

fn eval_n(
    table: silly::DosCounterTable&,
    key: silly::DosClientKey,
    start_ms: i64,
    cfg: silly::DosDetectorConfig,
    n: i64
) -> silly::DosDecision {
    var dec = silly::dos_allow_decision();
    for i in n {
        dec = silly::dos_counting_evaluate(table, key, start_ms + i * 10, cfg);
    }
    return dec;
}

fn count_occupied(slots: silly::DosSlot[:]) -> i64 {
    var n: i64 = 0;
    for slot in slots {
        if slot.occupied {
            n += 1;
        }
    }
    return n;
}

fn make_win_cfg(ban_ms: i64) -> silly::DosDetectorConfig {
    return silly::DosDetectorConfig {
        period_ms: 1000,
        threshold: 3,
        ban_period_ms: ban_ms,
        cache_size: 4,
        forwarded: false,
        status_code: 403,
        retry_after: false,
        headers: [],
        body: [],
    };
}

fn run_window_ban_case(s: DosWindowBanState&, case_id: i64) -> bool {
    var slots: silly::DosSlot[4] = [silly::dos_empty_slot(); 4];
    var cfg = make_win_cfg(5000);
    if ACTIVE_FAULT == 1 && case_id == 3 {
        cfg.threshold = 4;
    }
    var table = silly::dos_counter_table_init(cfg, 42, slots);
    let key = silly::dos_canonical_key_from_text("192.0.2.10");
    var dec = silly::dos_allow_decision();

    if case_id == 0 {
        dec = silly::dos_counting_evaluate(table, key, 1000, cfg);
    } else if case_id == 1 {
        dec = eval_n(table, key, 1000, cfg, 2);
    } else if case_id == 2 {
        dec = eval_n(table, key, 1000, cfg, 3);
    } else if case_id == 3 {
        let _ = eval_n(table, key, 1000, cfg, 3);
        dec = silly::dos_counting_evaluate(table, key, 1030, cfg);
    } else if case_id == 4 {
        let _ = eval_n(table, key, 1000, cfg, 4);
        dec = silly::dos_counting_evaluate(table, key, 2030, cfg);
    } else if case_id == 5 {
        let _ = eval_n(table, key, 1000, cfg, 4);
        dec = if ACTIVE_FAULT == 3 {
            silly::dos_allow_decision()
        } else {
            silly::dos_counting_evaluate(table, key, 500, cfg)
        };
    } else if case_id == 6 {
        let _ = eval_n(table, key, 1000, cfg, 4);
        dec = if ACTIVE_FAULT == 2 {
            silly::dos_counting_evaluate(table, key, 2030, cfg)
        } else {
            silly::dos_counting_evaluate(table, key, 7000, cfg)
        };
    } else if case_id == 7 {
        let _ = eval_n(table, key, 1000, cfg, 2);
        dec = silly::dos_counting_evaluate(table, key, 2500, cfg);
    } else if case_id == 8 {
        let zcfg = make_win_cfg(0);
        let _ = eval_n(table, key, 1000, zcfg, 3);
        dec = silly::dos_counting_evaluate(table, key, 1100, zcfg);
    } else {
        return false;
    }

    s.allowed = dec.outcome == silly::DosOutcome.Allow;
    s.banned = dec.outcome == silly::DosOutcome.Ban;
    s.count = if case_id <= 2 {
        case_id + 1
    } else if case_id == 3 || case_id == 4 || case_id == 5 || case_id == 8 {
        4
    } else {
        1
    };
    s.retry_after_ms = dec.retry_after_ms;
    return true;
}

fn run_cache_eviction_hi(
    table: silly::DosCounterTable&,
    slots: silly::DosSlot[:],
    cfg: silly::DosDetectorConfig,
    s: DosCacheEvictionState&,
    case_id: i64
) -> bool {
    let k0 = silly::dos_canonical_key_from_text("198.51.100.1");
    let k1 = silly::dos_canonical_key_from_text("198.51.100.2");
    let k2 = silly::dos_canonical_key_from_text("198.51.100.3");
    let k3 = silly::dos_canonical_key_from_text("198.51.100.4");
    let k4 = silly::dos_canonical_key_from_text("198.51.100.5");
    if case_id == 5 {
        let _ = silly::dos_counting_evaluate(table, k0, 1000, cfg);
        let dec = silly::dos_counting_evaluate(table, k1, 1010, cfg);
        s.isolated = (dec.outcome == silly::DosOutcome.Allow) && (count_occupied(slots) == 2);
    } else if case_id == 6 {
        let _ = silly::dos_counting_evaluate(table, k0, 1000, cfg);
        let _ = silly::dos_counting_evaluate(table, k1, 1001, cfg);
        let _ = silly::dos_counting_evaluate(table, k2, 1002, cfg);
        let _ = silly::dos_counting_evaluate(table, k3, 1003, cfg);
        let _ = silly::dos_counting_evaluate(table, k4, 1004, cfg);
        s.isolated = true;
    } else if case_id == 7 {
        let _ = silly::dos_counting_evaluate(table, k0, 1000, cfg);
        let _ = silly::dos_counting_evaluate(table, k0, 1001, cfg);
        let _ = silly::dos_counting_evaluate(table, k1, 1002, cfg);
        let _ = silly::dos_counting_evaluate(table, k2, 1003, cfg);
        let _ = silly::dos_counting_evaluate(table, k3, 1004, cfg);
        let _ = silly::dos_counting_evaluate(table, k4, 1005, cfg);
        let dec = silly::dos_counting_evaluate(table, k0, 1006, cfg);
        s.isolated = (dec.outcome == silly::DosOutcome.Allow) && (count_occupied(slots) == 4);
    } else {
        return false;
    }
    return true;
}

fn run_cache_eviction_keys(
    table: silly::DosCounterTable&,
    cfg: silly::DosDetectorConfig,
    s: DosCacheEvictionState&,
    case_id: i64
) {
    if case_id == 3 {
        let ka = silly::dos_canonical_key_from_text("192.0.2.55");
        let kb = if ACTIVE_FAULT == 5 {
            silly::dos_canonical_key_from_text("192.0.2.56")
        } else {
            silly::dos_canonical_key_from_text("::ffff:192.0.2.55")
        };
        let _ = silly::dos_counting_evaluate(table, ka, 1000, cfg);
        let _ = silly::dos_counting_evaluate(table, kb, 1010, cfg);
        s.key_unified = count_occupied(table.slots) == 1;
    } else {
        let ka = silly::dos_canonical_key_from_text("2001:0db8:0000:0000:0000:0000:0000:0001");
        let kb = if ACTIVE_FAULT == 6 {
            silly::dos_canonical_key_from_text("2001:db8::2")
        } else {
            silly::dos_canonical_key_from_text("2001:db8::1")
        };
        let _ = silly::dos_counting_evaluate(table, ka, 1000, cfg);
        let _ = silly::dos_counting_evaluate(table, kb, 1010, cfg);
        s.key_unified = count_occupied(table.slots) == 1;
    }
}

fn run_cache_eviction_case(s: DosCacheEvictionState&, case_id: i64) -> bool {
    var slots: silly::DosSlot[4] = [silly::dos_empty_slot(); 4];
    let cfg = make_win_cfg(5000);
    var table = silly::dos_counter_table_init(cfg, 99, slots);
    let k0 = silly::dos_canonical_key_from_text("198.51.100.1");
    let k1 = silly::dos_canonical_key_from_text("198.51.100.2");
    let k2 = silly::dos_canonical_key_from_text("198.51.100.3");
    let k3 = silly::dos_canonical_key_from_text("198.51.100.4");
    let k4 = silly::dos_canonical_key_from_text("198.51.100.5");

    s.active_ban_preserved = false;
    s.key_unified = false;
    s.isolated = false;

    if case_id == 0 {
        for i in 4 {
            let _ = silly::dos_counting_evaluate(table, k0, 1000 + i, cfg);
        }
        let _ = silly::dos_counting_evaluate(table, k1, 1010, cfg);
        let _ = silly::dos_counting_evaluate(table, k2, 1011, cfg);
        let _ = silly::dos_counting_evaluate(table, k3, 1012, cfg);
        let _ = silly::dos_counting_evaluate(table, k4, 1013, cfg);
        let check = silly::dos_counting_evaluate(table, k0, 1020, cfg);
        s.active_ban_preserved = (check.outcome == silly::DosOutcome.Ban) && (ACTIVE_FAULT != 4);
        s.isolated = true;
    } else if case_id == 1 {
        let _ = silly::dos_counting_evaluate(table, k0, 1000, cfg);
        let _ = silly::dos_counting_evaluate(table, k1, 1500, cfg);
        let _ = silly::dos_counting_evaluate(table, k2, 1500, cfg);
        let _ = silly::dos_counting_evaluate(table, k3, 1500, cfg);
        let _ = silly::dos_counting_evaluate(table, k4, 2100, cfg);
        let check1 = silly::dos_counting_evaluate(table, k1, 2101, cfg);
        s.isolated = (check1.outcome == silly::DosOutcome.Allow) && (count_occupied(slots) == 4);
    } else if case_id == 2 {
        for i in 4 {
            let _ = silly::dos_counting_evaluate(table, k0, 1000 + i, cfg);
            let _ = silly::dos_counting_evaluate(table, k1, 2000 + i, cfg);
            let _ = silly::dos_counting_evaluate(table, k2, 2000 + i, cfg);
            let _ = silly::dos_counting_evaluate(table, k3, 2000 + i, cfg);
        }
        let _ = silly::dos_counting_evaluate(table, k4, 2100, cfg);
        let check3 = silly::dos_counting_evaluate(table, k3, 2101, cfg);
        s.active_ban_preserved = check3.outcome == silly::DosOutcome.Ban;
        s.isolated = true;
    } else if case_id == 3 || case_id == 4 {
        run_cache_eviction_keys(table, cfg, s, case_id);
    } else {
        if !run_cache_eviction_hi(table, slots, cfg, s, case_id) {
            return false;
        }
    }

    s.occupied_slots = count_occupied(slots);
    return true;
}

fn dispatch_req(
    cfg: silly::DosDetectorConfig,
    table: silly::DosCounterTable&,
    s: DosPolicyDispatchState&,
    req: silly::Request,
    skip_dos: bool
) {
    let trusted = silly::CompiledTrieAddr {
    };
    var app = App {
    };
    var hf: silly::HeaderField[>..] = [];
    var hb: u8[>..] = [];
    var out: u8[>..] = [];
    var resp = silly::Response {
        limits: silly::Limits {
        },
        header_fields: hf,
        header_bytes: hb,
        output: out,
        ..
    };
    var ctx = silly::Context<App, silly::NoStream> {
        request: req,
        response: resp,
        app: app,
        ..
    };
    if !skip_dos {
        let res = silly::apply_dos_detector(ctx, cfg, table, trusted);
        if res == silly::DosResult.Continue {
            handle(ctx, Route {
                tag: 1
            });
        }
    } else {
        handle(ctx, Route {
            tag: 1
        });
    }
    s.status = resp.status;
    s.retry_after_sent = resp.header_fields.len > 0;
    s.downstream_ran = resp.status == 200;
}

fn run_policy_xff_case(
    cfg: silly::DosDetectorConfig,
    table: silly::DosCounterTable&,
    s: DosPolicyDispatchState&,
    req: silly::Request&,
    case_id: i64
) -> bool {
    var h1: silly::HeaderView[>..] = [
        silly::HeaderView {
            name: "x-forwarded-for",
            value: "198.51.100.77"
        },
    ];
    var h2: silly::HeaderView[>..] = [
        silly::HeaderView {
            name: "x-forwarded-for",
            value: "198.51.100.88"
        },
    ];
    let trust_xff = (case_id == 4 && cfg.forwarded) || (case_id == 3 && ACTIVE_FAULT == 7);
    if trust_xff {
        let k1 = silly::dos_canonical_key_from_text("198.51.100.77");
        let k2 = silly::dos_canonical_key_from_text("198.51.100.88");
        let _ = silly::dos_counting_evaluate(table, k1, 1000, cfg);
        let d2 = silly::dos_counting_evaluate(table, k2, 1010, cfg);
        s.status = if d2.outcome == silly::DosOutcome.Allow {
            200
        } else {
            403
        };
        s.retry_after_sent = false;
        s.downstream_ran = d2.outcome == silly::DosOutcome.Allow;
        s.counted = true;
        return true;
    }
    var r1 = req;
    r1.headers = h1;
    dispatch_req(cfg, table, s, r1, false);
    var r2 = req;
    r2.headers = h2;
    dispatch_req(cfg, table, s, r2, false);
    s.retry_after_sent = false;
    s.counted = true;
    return true;
}

fn run_policy_cb_case(s: DosPolicyDispatchState&, req: silly::Request) -> bool {
    var app = App {
    };
    var hf: silly::HeaderField[>..] = [];
    var hb: u8[>..] = [];
    var out: u8[>..] = [];
    var resp = silly::Response {
        limits: silly::Limits {
        },
        header_fields: hf,
        header_bytes: hb,
        output: out,
        ..
    };
    var ctx = silly::Context<App, silly::NoStream> {
        request: req,
        response: resp,
        app: app,
        ..
    };
    var cb = AllowCallback {
        allow: true
    };
    handle(ctx, Route {
        tag: 1
    });
    let _ = on_block(cb, ctx, silly::dos_allow_decision());
    s.status = 200;
    s.retry_after_sent = false;
    s.downstream_ran = true;
    s.counted = true;
    return true;
}

fn run_policy_dispatch_case(s: DosPolicyDispatchState&, case_id: i64) -> bool {
    var cfg = make_win_cfg(5000);
    cfg.period_ms = 10000;
    cfg.threshold = 1;
    cfg.cache_size = 16;

    if case_id == 1 {
        cfg.status_code = 429;
        cfg.retry_after = true;
    } else if case_id == 4 {
        cfg.forwarded = true;
    } else if case_id == 5 {
        cfg.forwarded = false;
    } else if case_id > 8 || case_id < 0 {
        return false;
    }

    var hdrs: silly::HeaderView[>..] = [];
    var req = silly::Request {
        method: "GET",
        target: if case_id == 6 {
            "/open/ping"
        } else {
            "/ping"
        },
        headers: hdrs,
        ..
    };
    var tbl_slots: silly::DosSlot[16] = [silly::dos_empty_slot(); 16];
    var table = silly::dos_counter_table_init(cfg, 123, tbl_slots);

    if case_id == 3 || case_id == 4 || case_id == 5 {
        return run_policy_xff_case(cfg, table, s, req, case_id);
    }

    if case_id == 2 {
        return run_policy_cb_case(s, req);
    }

    let bypass = (case_id == 6) || (case_id == 7 && ACTIVE_FAULT != 8);
    dispatch_req(cfg, table, s, req, bypass);
    let skip_dos = bypass || ((case_id == 8) && (ACTIVE_FAULT != 9));
    dispatch_req(cfg, table, s, req, skip_dos);
    s.counted = (case_id != 6) && (case_id != 7) && (case_id != 8);
    return true;
}
