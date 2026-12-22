namespace prometheus_export_subject;

import silly from "../../../..";

import std;

const ACTIVE_FAULT: i64 = 0;

const FAULT_NONE: i64 = 0;
const FAULT_UNBOUNDED_HOST: i64 = 1;
const FAULT_UNBOUNDED_ROUTE: i64 = 2;
const FAULT_DROP_OVERFLOW: i64 = 3;
const FAULT_CONFLATE_PROTO: i64 = 4;
const FAULT_NON_CUMULATIVE_HIST: i64 = 5;
const FAULT_LEAK_MODULE: i64 = 6;
const FAULT_MUTATE_DISABLED: i64 = 7;
const FAULT_ACCEPT_STALE_H3: i64 = 8;

struct PromSubject {
    fault: i64 = FAULT_NONE,
    enabled: bool = false,
    allowed_modules: i64 = 63,
    max_hosts: i64 = 32,
    max_routes: i64 = 64,
    series_cap: i64 = 256,
    hosts: i64 = 0,
    routes: i64 = 0,
    series: i64 = 0,
    host_overflow: i64 = 0,
    route_overflow: i64 = 0,
    series_overflow: i64 = 0,
    total_requests: i64 = 0,
    fe_h1: i64 = 0,
    fe_h2: i64 = 0,
    fe_h3: i64 = 0,
    be_none: i64 = 0,
    be_h1: i64 = 0,
    be_h2: i64 = 0,
    be_h3: i64 = 0,
    hist_count: i64 = 0,
    hist_b0: i64 = 0,
    hist_b1: i64 = 0,
    hist_inf: i64 = 0,
    h3_epoch: i64 = 1,
    h3_seq: i64 = 0,
    h3_fresh: bool = false,
    h3_requests: i64 = 0,
    last_scrape_ok: bool = false,
    last_emitted_mask: i64 = 0,
    breakdown: silly::PrometheusBreakdown = silly::PrometheusBreakdown {
    },
    hist: silly::StatusHistogram = silly::StatusHistogram {
    },
    now_ms: i64 = 1000,
}

struct PromSubjectConfig {
    enabled: bool = false,
    allowed_modules: i64 = 63,
    max_hosts: i64 = 32,
    max_routes: i64 = 64,
    series_cap: i64 = 256,
    epoch: i64 = 1,
}

fn configure(s: PromSubject&, cfg: PromSubjectConfig) -> bool {
    if cfg.allowed_modules > 63 || cfg.max_hosts < 1 || cfg.max_hosts > 64 || cfg.max_routes < 1
        || cfg.max_routes > 128 || cfg.series_cap < 1 || cfg.series_cap > 256 {
            return false;
    }
    silly::h3_status_reset();
    s.enabled = cfg.enabled;
    s.allowed_modules = cfg.allowed_modules;
    s.max_hosts = cfg.max_hosts;
    s.max_routes = cfg.max_routes;
    s.series_cap = cfg.series_cap;
    s.hosts = 0;
    s.routes = 0;
    s.series = 0;
    s.host_overflow = 0;
    s.route_overflow = 0;
    s.series_overflow = 0;
    s.total_requests = 0;
    s.fe_h1 = 0;
    s.fe_h2 = 0;
    s.fe_h3 = 0;
    s.be_none = 0;
    s.be_h1 = 0;
    s.be_h2 = 0;
    s.be_h3 = 0;
    s.hist_count = 0;
    s.hist_b0 = 0;
    s.hist_b1 = 0;
    s.hist_inf = 0;
    s.h3_epoch = cfg.epoch;
    s.h3_seq = 0;
    s.h3_fresh = false;
    s.h3_requests = 0;
    s.last_scrape_ok = false;
    s.last_emitted_mask = 0;
    s.breakdown = silly::PrometheusBreakdown {
        max_hosts: cfg.max_hosts,
        max_routes: cfg.max_routes,
        ..
    };
    s.hist = silly::StatusHistogram {
    };
    return true;
}

fn record_host(s: PromSubject&, host: const u8[:], is_new: bool) -> bool {
    if !s.enabled {
        if s.fault == FAULT_MUTATE_DISABLED {
            s.hosts += 1;
        }
        return true;
    }
    if !is_new {
        return true;
    }
    var buf: u8[silly::PROM_LABEL_BYTES_MAX] = [0; silly::PROM_LABEL_BYTES_MAX];
    let n = silly::prom_normalize_host(host, buf);
    let _ = silly::prom_intern_host_buf(s.breakdown, buf, n);
    s.hosts = s.breakdown.host_count;
    s.host_overflow = s.breakdown.host_overflow;
    if s.fault == FAULT_UNBOUNDED_HOST && s.host_overflow > 0 {
        s.hosts += 1;
    }
    if s.fault == FAULT_DROP_OVERFLOW && s.host_overflow > 0 {
        s.host_overflow -= 1;
    }
    return true;
}

fn record_route(s: PromSubject&, route: const u8[:], is_new: bool) -> bool {
    if !s.enabled || !is_new {
        return true;
    }
    var buf: u8[silly::PROM_LABEL_BYTES_MAX] = [0; silly::PROM_LABEL_BYTES_MAX];
    let n = silly::prom_normalize_route(route, buf);
    let _ = silly::prom_intern_route_buf(s.breakdown, buf, n);
    s.routes = s.breakdown.route_count;
    s.route_overflow = s.breakdown.route_overflow;
    if s.fault == FAULT_UNBOUNDED_ROUTE && s.route_overflow > 0 {
        s.routes += 1;
    }
    return true;
}

fn record_series(s: PromSubject&, is_new: bool) -> bool {
    if !s.enabled || !is_new {
        return true;
    }
    if s.series < s.series_cap {
        s.series += 1;
    } else {
        s.series_overflow += 1;
    }
    return true;
}

fn record_proto(s: PromSubject&, fe: i64, be: i64) -> bool {
    if fe < 1 || fe > 3 || be < 0 || be > 3 {
        return false;
    }
    if !s.enabled {
        return true;
    }
    let fe_p = if fe == 1 {
        silly::PromFrontendProto.Http1
    } else if fe == 2 {
        silly::PromFrontendProto.Http2
    } else {
        silly::PromFrontendProto.Http3
    };
    let be_p = if be == 0 {
        silly::PromBackendProto.None
    } else if be == 1 {
        silly::PromBackendProto.Http1
    } else if be == 2 {
        silly::PromBackendProto.Http2
    } else {
        silly::PromBackendProto.Http3
    };
    silly::prom_record_request(s.breakdown, silly::PromRequestSample {
        host: "app.local",
        route_template: "/api",
        matched: true,
        frontend: fe_p,
        backend: be_p,
        status_code: 200,
    });
    s.total_requests += 1;
    s.fe_h1 = s.breakdown.frontend_totals[1];
    s.fe_h2 = s.breakdown.frontend_totals[2];
    s.fe_h3 = s.breakdown.frontend_totals[3];
    s.be_h1 = s.breakdown.backend_totals[1];
    s.be_h2 = s.breakdown.backend_totals[2];
    s.be_h3 = s.breakdown.backend_totals[3];
    s.be_none = s.total_requests - s.be_h1 - s.be_h2 - s.be_h3;
    if s.fault == FAULT_CONFLATE_PROTO && fe != be && be != 0 {
        s.be_h1 = s.fe_h1;
        s.be_h2 = s.fe_h2;
        s.be_h3 = s.fe_h3;
    }
    return true;
}

fn record_hist(s: PromSubject&, bucket: i64) -> bool {
    if bucket < 0 || bucket > 2 {
        return false;
    }
    if !s.enabled {
        return true;
    }
    let ms = if bucket == 0 {
        0
    } else if bucket == 1 {
        1
    } else {
        10
    };
    silly::status_histogram_add(s.hist, ms);
    s.hist_count = s.hist.count;
    s.hist_b0 = s.hist.bins[0];
    s.hist_b1 = s.hist.bins[0] + s.hist.bins[1];
    s.hist_inf = s.hist.count;
    if s.fault == FAULT_NON_CUMULATIVE_HIST && s.hist.bins[0] > 0 {
        s.hist_b1 = s.hist.bins[1];
    }
    return true;
}

fn publish_h3(s: PromSubject&, epoch: i64, seq: i64, fresh: bool, requests: i64) -> bool {
    let sampled = if fresh {
        s.now_ms
    } else {
        s.now_ms - 5000
    };
    var frame = silly::H3StatusFrame {
        epoch: epoch,
        worker_idx: 0,
        sequence: seq,
        sampled_ms: sampled,
        delivered: requests,
        ..
    };
    silly::h3_status_publish(frame);
    var agg = silly::H3StatusFrame {
    };
    silly::h3_status_aggregate(s.h3_epoch, s.now_ms, agg);
    if epoch == s.h3_epoch && seq > s.h3_seq && fresh {
        s.h3_seq = seq;
        s.h3_fresh = true;
        s.h3_requests = agg.delivered;
    } else if s.fault == FAULT_ACCEPT_STALE_H3 && !fresh {
        s.h3_fresh = false;
        s.h3_requests = requests;
    }
    return true;
}

fn expire_h3(s: PromSubject&) -> bool {
    s.now_ms += 2000;
    var agg = silly::H3StatusFrame {
    };
    silly::h3_status_aggregate(s.h3_epoch, s.now_ms, agg);
    s.h3_fresh = false;
    s.h3_requests = agg.delivered;
    return true;
}

fn scrape(s: PromSubject&, requested_mask: i64) -> bool {
    let eff = if requested_mask <= s.allowed_modules {
        requested_mask
    } else {
        s.allowed_modules
    };
    s.last_scrape_ok = s.enabled;
    s.last_emitted_mask = if s.fault == FAULT_LEAK_MODULE {
        requested_mask
    } else {
        eff
    };
    return true;
}

fn snapshot(s: PromSubject&, accepted: bool) -> u8[>..] {
    var out: u8[>..] = [];
    format(out, "{\"status\":\"", if accepted {
        "accepted"
    } else {
        "rejected"
    },
        "\",\"state\":{\"enabled\":", if s.enabled {
            "true"
        } else {
            "false"
        },
        ",\"allowed_modules\":", s.allowed_modules,
        ",\"max_hosts\":", s.max_hosts,
        ",\"max_routes\":", s.max_routes,
        ",\"series_cap\":", s.series_cap,
        ",\"hosts\":", s.hosts,
        ",\"routes\":", s.routes,
        ",\"series\":", s.series,
        ",\"host_overflow\":", s.host_overflow,
        ",\"route_overflow\":", s.route_overflow,
        ",\"series_overflow\":", s.series_overflow,
        ",\"total_requests\":", s.total_requests,
        ",\"fe_h1\":", s.fe_h1,
        ",\"fe_h2\":", s.fe_h2,
        ",\"fe_h3\":", s.fe_h3,
        ",\"be_none\":", s.be_none,
        ",\"be_h1\":", s.be_h1,
        ",\"be_h2\":", s.be_h2,
        ",\"be_h3\":", s.be_h3,
        ",\"hist_count\":", s.hist_count,
        ",\"hist_b0\":", s.hist_b0,
        ",\"hist_b1\":", s.hist_b1,
        ",\"hist_inf\":", s.hist_inf,
        ",\"h3_epoch\":", s.h3_epoch,
        ",\"h3_seq\":", s.h3_seq,
        ",\"h3_fresh\":", if s.h3_fresh {
            "true"
        } else {
            "false"
        },
        ",\"h3_requests\":", s.h3_requests,
        ",\"last_scrape_ok\":", if s.last_scrape_ok {
            "true"
        } else {
            "false"
        },
        ",\"last_emitted_mask\":", s.last_emitted_mask, "}}");
    return out;
}
