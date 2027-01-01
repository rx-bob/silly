import quill from "../../../vendors/quill";
import silly from "../../..";

fn make_req(method: const u8[:], target: const u8[:]) -> silly::Request {
    return silly::Request {
        method: method,
        target: target,
    };
}

fn make_ctx(req: const silly::Request&, resp: silly::Response&, app: i64&) -> silly::Context<i64, silly::NoStream> {
    return silly::Context<i64, silly::NoStream> {
        request: req,
        response: resp,
        app: app,
    };
}

fn base_cfg() -> silly::DosDetectorConfig {
    return silly::DosDetectorConfig {
        period_ms: 10000,
        threshold: 2,
        ban_period_ms: 30000,
        cache_size: 16,
        forwarded: false,
        status_code: 403,
        retry_after: false,
        headers: [],
        body: "",
    };
}

fn init_slots(cfg: silly::DosDetectorConfig, slots: silly::DosSlot[>..]&) -> silly::DosCounterTable {
    let demand = silly::dos_table_meta_init(cfg.cache_size, 42);
    var i: i64 = 0;
    while i < demand.total_slots {
        slots.push(silly::dos_empty_slot());
        i += 1;
    }
    return silly::dos_counter_table_init(cfg, 42, slots);
}

fn test_config_validation() {
    var cfg = base_cfg();
    assert(silly::dos_config_validate(cfg) == silly::DosError.None);

    cfg.period_ms = 0;
    assert(silly::dos_config_validate(cfg) == silly::DosError.InvalidConfig);
    cfg.period_ms = 86400001;
    assert(silly::dos_config_validate(cfg) == silly::DosError.InvalidConfig);
    cfg = base_cfg();

    cfg.threshold = 0;
    assert(silly::dos_config_validate(cfg) == silly::DosError.InvalidConfig);
    cfg.threshold = 1000001;
    assert(silly::dos_config_validate(cfg) == silly::DosError.InvalidConfig);
    cfg = base_cfg();

    cfg.ban_period_ms = -1;
    assert(silly::dos_config_validate(cfg) == silly::DosError.InvalidConfig);
    cfg.ban_period_ms = 604800001;
    assert(silly::dos_config_validate(cfg) == silly::DosError.InvalidConfig);
    cfg = base_cfg();

    cfg.cache_size = 0;
    assert(silly::dos_config_validate(cfg) == silly::DosError.InvalidConfig);
    cfg.cache_size = 16385;
    assert(silly::dos_config_validate(cfg) == silly::DosError.InvalidConfig);
    cfg = base_cfg();

    cfg.status_code = 399;
    assert(silly::dos_config_validate(cfg) == silly::DosError.InvalidConfig);
    cfg.status_code = 600;
    assert(silly::dos_config_validate(cfg) == silly::DosError.InvalidConfig);
    cfg = base_cfg();

    cfg.headers = [silly::DosHeaderSpec {
        name: "X-Test\r\n",
        value: "1",
    }];
    assert(silly::dos_config_validate(cfg) == silly::DosError.InvalidConfig);

    cfg.headers = [silly::DosHeaderSpec {
        name: "Bad Header",
        value: "1",
    }];
    assert(silly::dos_config_validate(cfg) == silly::DosError.InvalidConfig);

    cfg.headers = [silly::DosHeaderSpec {
        name: "Content-Length",
        value: "10",
    }];
    assert(silly::dos_config_validate(cfg) == silly::DosError.InvalidConfig);

    cfg.headers = [silly::DosHeaderSpec {
        name: "transfer-encoding",
        value: "chunked",
    }];
    assert(silly::dos_config_validate(cfg) == silly::DosError.InvalidConfig);
}

fn test_retry_after_format() {
    var out: u8[..24] = [];
    silly::dos_format_retry_after_seconds(0, out);
    assert(out == "0");

    silly::dos_format_retry_after_seconds(1, out);
    assert(out == "1");

    silly::dos_format_retry_after_seconds(999, out);
    assert(out == "1");

    silly::dos_format_retry_after_seconds(1000, out);
    assert(out == "1");

    silly::dos_format_retry_after_seconds(1001, out);
    assert(out == "2");

    silly::dos_format_retry_after_seconds(250000, out);
    assert(out == "250");
}

fn test_default_403_and_allow() {
    let cfg = base_cfg();
    var slots: silly::DosSlot[>..] = [];
    var table = init_slots(cfg, slots);
    let trusted = silly::CompiledTrieAddr {
    };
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
    let req_get = make_req("GET", "/");
    var ctx1 = make_ctx(req_get, resp1, app);
    assert(silly::apply_dos_detector(ctx1, cfg, table, trusted) == silly::DosResult.Continue);
    assert(resp1.phase == silly::ResponsePhase.Empty);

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
    let req_get2 = make_req("GET", "/");
    var ctx2 = make_ctx(req_get2, resp2, app);
    assert(silly::apply_dos_detector(ctx2, cfg, table, trusted) == silly::DosResult.Continue);
    assert(resp2.phase == silly::ResponsePhase.Empty);

    var fields3: silly::HeaderField[>..] = [];
    var hbytes3: u8[>..] = [];
    var out3: u8[>..] = [];
    var resp3 = silly::Response {
        limits: silly::Limits {
        },
        header_fields: fields3,
        header_bytes: hbytes3,
        output: out3,
    };
    let req_get3 = make_req("GET", "/");
    var ctx3 = make_ctx(req_get3, resp3, app);
    assert(silly::apply_dos_detector(ctx3, cfg, table, trusted) == silly::DosResult.Handled);
    assert(resp3.status == 403);
}

fn test_custom_429_retry_after_headers_body() {
    var cfg = base_cfg();
    cfg.threshold = 1;
    cfg.status_code = 429;
    cfg.retry_after = true;
    cfg.headers = [silly::DosHeaderSpec {
        name: "X-Rate-Limit",
        value: "blocked",
    }];
    cfg.body = "too many requests";
    var slots: silly::DosSlot[>..] = [];
    var table = init_slots(cfg, slots);
    let trusted = silly::CompiledTrieAddr {
    };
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
    let req_get = make_req("GET", "/");
    var ctx1 = make_ctx(req_get, resp1, app);
    assert(silly::apply_dos_detector(ctx1, cfg, table, trusted) == silly::DosResult.Continue);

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
    let req_get2 = make_req("GET", "/");
    var ctx2 = make_ctx(req_get2, resp2, app);
    assert(silly::apply_dos_detector(ctx2, cfg, table, trusted) == silly::DosResult.Handled);
    assert(resp2.status == 429);
    assert(resp2.header_fields.len >= 3);
    assert(resp2.output == "too many requests");
}

struct SkipHeadStrategy {
}

fn dos_strategy_eval(
    s: SkipHeadStrategy,
    req: silly::Request,
    key: silly::DosClientKey,
    now_ms: i64,
    table: silly::DosCounterTable&,
) -> silly::DosDecision {
    if req.method == "HEAD" {
        return silly::dos_allow_decision();
    }
    var cfg = base_cfg();
    cfg.threshold = 1;
    return table.evaluate(key, now_ms, cfg);
}

struct CustomHandleCb {
}

fn handle<A, S>(
    s: CustomHandleCb,
    ctx: silly::Context<A, S> & ,
    decision: silly::DosDecision,
    key: silly::DosClientKey,
) -> bool {
    return silly::respond_bytes(ctx, 503, "busy") == silly::ResponseError.None;
}

struct CustomFallthroughCb {
}

fn handle<A, S>(
    s: CustomFallthroughCb,
    ctx: silly::Context<A, S> & ,
    decision: silly::DosDecision,
    key: silly::DosClientKey,
) -> bool {
    return false;
}

fn test_custom_strategy_and_callback() {
    var cfg = base_cfg();
    cfg.threshold = 1;
    var slots: silly::DosSlot[>..] = [];
    var table = init_slots(cfg, slots);
    let trusted = silly::CompiledTrieAddr {
    };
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
    let req_get = make_req("GET", "/");
    var ctx1 = make_ctx(req_get, resp1, app);
    let r1 = silly::apply_dos_detector_with(ctx1, cfg, table, trusted, SkipHeadStrategy {
    }, CustomHandleCb {
    });
    assert(r1 == silly::DosResult.Continue);

    var fields_h: silly::HeaderField[>..] = [];
    var hbytes_h: u8[>..] = [];
    var out_h: u8[>..] = [];
    var resp_head = silly::Response {
        limits: silly::Limits {
        },
        header_fields: fields_h,
        header_bytes: hbytes_h,
        output: out_h,
    };
    let req_head = make_req("HEAD", "/");
    var ctx_head = make_ctx(req_head, resp_head, app);
    let r_head = silly::apply_dos_detector_with(ctx_head, cfg, table, trusted, SkipHeadStrategy {
    }, CustomHandleCb {
    });
    assert(r_head == silly::DosResult.Continue);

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
    let req_get2 = make_req("GET", "/");
    var ctx2 = make_ctx(req_get2, resp2, app);
    let r2 = silly::apply_dos_detector_with(ctx2, cfg, table, trusted, SkipHeadStrategy {
    }, CustomHandleCb {
    });
    assert(r2 == silly::DosResult.Handled);
    assert(resp2.status == 503);
}

fn test_custom_callback_fallthrough() {
    var cfg = base_cfg();
    cfg.threshold = 1;
    var slots: silly::DosSlot[>..] = [];
    var table = init_slots(cfg, slots);
    let trusted = silly::CompiledTrieAddr {
    };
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
    let req_get = make_req("GET", "/");
    var ctx1 = make_ctx(req_get, resp1, app);
    let r1 = silly::apply_dos_detector_with(ctx1, cfg, table, trusted, SkipHeadStrategy {
    }, CustomFallthroughCb {
    });
    assert(r1 == silly::DosResult.Continue);

    var fields3: silly::HeaderField[>..] = [];
    var hbytes3: u8[>..] = [];
    var out3: u8[>..] = [];
    var resp3 = silly::Response {
        limits: silly::Limits {
        },
        header_fields: fields3,
        header_bytes: hbytes3,
        output: out3,
    };
    let req_get3 = make_req("GET", "/");
    var ctx3 = make_ctx(req_get3, resp3, app);
    let r3 = silly::apply_dos_detector_with(ctx3, cfg, table, trusted, SkipHeadStrategy {
    }, CustomFallthroughCb {
    });
    assert(r3 == silly::DosResult.Continue);
    assert(resp3.phase == silly::ResponsePhase.Empty);
}

fn test_table_reset_and_reallow() {
    var cfg = base_cfg();
    cfg.threshold = 1;
    var slots: silly::DosSlot[>..] = [];
    var table = init_slots(cfg, slots);
    let trusted = silly::CompiledTrieAddr {
    };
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
    let req_get = make_req("GET", "/");
    var ctx1 = make_ctx(req_get, resp1, app);
    let r1 = silly::apply_dos_detector_with(ctx1, cfg, table, trusted, SkipHeadStrategy {
    }, CustomHandleCb {
    });
    assert(r1 == silly::DosResult.Continue);

    table.reset();
    var fields4: silly::HeaderField[>..] = [];
    var hbytes4: u8[>..] = [];
    var out4: u8[>..] = [];
    var resp4 = silly::Response {
        limits: silly::Limits {
        },
        header_fields: fields4,
        header_bytes: hbytes4,
        output: out4,
    };
    let req_get4 = make_req("GET", "/");
    var ctx4 = make_ctx(req_get4, resp4, app);
    let r4 = silly::apply_dos_detector_with(ctx4, cfg, table, trusted, SkipHeadStrategy {
    }, CustomHandleCb {
    });
    assert(r4 == silly::DosResult.Continue);
}

fn test_skip_dos_bypass() {
    var cfg = base_cfg();
    cfg.threshold = 1;
    var slots: silly::DosSlot[>..] = [];
    var table = init_slots(cfg, slots);
    let trusted = silly::CompiledTrieAddr {
    };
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
    let req_get = make_req("GET", "/");
    var ctx1 = make_ctx(req_get, resp1, app);
    assert(silly::apply_dos_detector(ctx1, cfg, table, trusted) == silly::DosResult.Continue);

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
    var info_state = silly::InformationalOutput {
    };
    var info_buf: u8[>..] = [];
    var offer = silly::InformationalOffer {
        state: info_state,
        bytes: info_buf,
        skip_dos: true,
    };
    let req_get2 = make_req("GET", "/");
    var ctx2 = make_ctx(req_get2, resp2, app);
    ctx2.informational_output .= offer;
    assert(silly::apply_dos_detector(ctx2, cfg, table, trusted) == silly::DosResult.Continue);
    assert(resp2.phase == silly::ResponsePhase.Empty);
}

fn main() {
    test_config_validation();
    test_retry_after_format();
    test_default_403_and_allow();
    test_custom_429_retry_after_headers_body();
    test_skip_dos_bypass();
    test_custom_strategy_and_callback();
    test_custom_callback_fallthrough();
    test_table_reset_and_reallow();
    print("dos_eval_test passed\n");
}
