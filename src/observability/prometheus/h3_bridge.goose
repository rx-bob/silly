namespace silly;

import std;

import src.observability.prometheus.cardinality;
import src.observability.status.types;

const H3_STATUS_WORKERS_MAX = 16;

struct H3StatusFrame {
    epoch: i64 = 0,
    worker_idx: i64 = 0,
    sequence: i64 = 0,
    sampled_ms: i64 = -1,
    connections: i64 = 0,
    handshaking: i64 = 0,
    established: i64 = 0,
    closing: i64 = 0,
    open_streams: i64 = 0,
    running_streams: i64 = 0,
    streaming_streams: i64 = 0,
    pending_streams: i64 = 0,
    draining: i64 = 0,
    delivered: i64 = 0,
    cancelled: i64 = 0,
    generated_4xx: i64 = 0,
    generated_5xx: i64 = 0,
    h3_selected: i64 = 0,
    failed_handshakes: i64 = 0,
    resumed_sessions: i64 = 0,
    zero_rtt_accepted: i64 = 0,
    zero_rtt_rejected: i64 = 0,
    migrations_succeeded: i64 = 0,
    migrations_failed: i64 = 0,
    key_updates: i64 = 0,
    retry_issued: i64 = 0,
    retry_rejected: i64 = 0,
    breakdown: PrometheusBreakdown = PrometheusBreakdown {
    },
}

struct H3StatusMessage {
    frame: H3StatusFrame = H3StatusFrame {
    },
}

struct UpstreamStatsSnapshot {
    active: bool = false,
    h2_sessions_live: i64 = 0,
    h2_requests_total: i64 = 0,
    h3_sessions_live: i64 = 0,
    h3_requests_total: i64 = 0,
    tls_cache_hits: i64 = 0,
    tls_cache_misses: i64 = 0,
}

struct UpstreamStatsMessage {
    snapshot: UpstreamStatsSnapshot = UpstreamStatsSnapshot {
    },
}

var g_h3_status_frames: H3StatusFrame[H3_STATUS_WORKERS_MAX] = [H3StatusFrame {
}; H3_STATUS_WORKERS_MAX];
var g_upstream_stats: UpstreamStatsSnapshot = UpstreamStatsSnapshot {
};

fn h3_status_init_mailboxes() {
    qlimit<H3StatusMessage>(H3_STATUS_WORKERS_MAX * 2);
    qlimit<UpstreamStatsMessage>(2);
}

fn h3_status_publish(frame: H3StatusFrame) {
    if !qput(H3StatusMessage {
        frame: frame,
    }) {
        let _,
        _ = qpoll<H3StatusMessage>();
        let _ = qput(H3StatusMessage {
            frame: frame,
        });
    }
}

fn h3_status_drain() {
    for _ in H3_STATUS_WORKERS_MAX * 4 {
        let msg, ok = qpoll<H3StatusMessage>();
        if !ok {
            break;
        }
        let idx = msg.frame.worker_idx;
        if idx >= 0 && idx < H3_STATUS_WORKERS_MAX {
            let current .= g_h3_status_frames[idx];
            if msg.frame.epoch != current.epoch || msg.frame.sequence > current.sequence {
                current = msg.frame;
            }
        }
    }
}

fn h3_status_frame_fresh(frame: const H3StatusFrame&, epoch: i64, now_ms: i64) -> bool {
    if frame.sequence <= 0 || frame.epoch != epoch {
        return false;
    }
    let age = status_age(now_ms, frame.sampled_ms);
    return age >= 0 && age <= STATUS_FRESH_MS;
}

fn h3_status_aggregate(epoch: i64, now_ms: i64, out: H3StatusFrame&) {
    h3_status_drain();
    out = H3StatusFrame {
    };
    for i in H3_STATUS_WORKERS_MAX {
        let f .= g_h3_status_frames[i];
        if !h3_status_frame_fresh(f, epoch, now_ms) {
            continue;
        }
        out.connections = status_add(out.connections, f.connections);
        out.handshaking = status_add(out.handshaking, f.handshaking);
        out.established = status_add(out.established, f.established);
        out.closing = status_add(out.closing, f.closing);
        out.open_streams = status_add(out.open_streams, f.open_streams);
        out.running_streams = status_add(out.running_streams, f.running_streams);
        out.streaming_streams = status_add(out.streaming_streams, f.streaming_streams);
        out.pending_streams = status_add(out.pending_streams, f.pending_streams);
        out.draining = status_add(out.draining, f.draining);
        out.delivered = status_add(out.delivered, f.delivered);
        out.cancelled = status_add(out.cancelled, f.cancelled);
        out.generated_4xx = status_add(out.generated_4xx, f.generated_4xx);
        out.generated_5xx = status_add(out.generated_5xx, f.generated_5xx);
        out.h3_selected = status_add(out.h3_selected, f.h3_selected);
        out.failed_handshakes = status_add(out.failed_handshakes, f.failed_handshakes);
        out.resumed_sessions = status_add(out.resumed_sessions, f.resumed_sessions);
        out.zero_rtt_accepted = status_add(out.zero_rtt_accepted, f.zero_rtt_accepted);
        out.zero_rtt_rejected = status_add(out.zero_rtt_rejected, f.zero_rtt_rejected);
        out.migrations_succeeded = status_add(out.migrations_succeeded, f.migrations_succeeded);
        out.migrations_failed = status_add(out.migrations_failed, f.migrations_failed);
        out.key_updates = status_add(out.key_updates, f.key_updates);
        out.retry_issued = status_add(out.retry_issued, f.retry_issued);
        out.retry_rejected = status_add(out.retry_rejected, f.retry_rejected);
        prom_merge_breakdown(out.breakdown, f.breakdown);
    }
}

fn h3_status_reset() {
    for _ in H3_STATUS_WORKERS_MAX * 4 {
        let _, ok = qpoll<H3StatusMessage>();
        if !ok {
            break;
        }
    }
    for i in H3_STATUS_WORKERS_MAX {
        g_h3_status_frames[i] = H3StatusFrame {
        };
    }
}

fn upstream_stats_publish(snap: UpstreamStatsSnapshot) {
    if !qput(UpstreamStatsMessage {
        snapshot: snap,
    }) {
        let _,
        _ = qpoll<UpstreamStatsMessage>();
        let _ = qput(UpstreamStatsMessage {
            snapshot: snap,
        });
    }
}

fn upstream_stats_get() -> UpstreamStatsSnapshot {
    for _ in 4 {
        let msg, ok = qpoll<UpstreamStatsMessage>();
        if !ok {
            break;
        }
        g_upstream_stats = msg.snapshot;
    }
    return g_upstream_stats;
}
