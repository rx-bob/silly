namespace standalone;

import tls from "../../../packages/tls";

import std;

import tls.ocsp;

const OCSP_JOB_TIMEOUT_MS = 30000;

enum OcspJobResult {
    Success,
    Temporary,
    Permanent,
}

struct OcspLease {
    token: i64 = 0,
    next_ms: i64 = 0,
    failures: i64 = 0,
    stopped: bool = false,
}

fn ocsp_due(lease: OcspLease, now: i64) -> bool {
    return !lease.stopped && lease.token == 0 && now >= 0 && now >= lease.next_ms;
}

fn ocsp_admit(lease: OcspLease&, now: i64, token: i64, active: i64, cap: i64) -> bool {
    if token <= 0 || active < 0 || active >= cap || !ocsp_due(lease, now) {
        return false;
    }
    lease.token = token;
    return true;
}

struct OcspCompletion {
    released: bool = false,
    clear: bool = false,
}

fn ocsp_complete(lease: OcspLease&, token: i64, result: OcspJobResult,
    now: i64, interval_ms: i64, max_failures: i64) -> OcspCompletion {
    if token <= 0 || token != lease.token {
        return OcspCompletion {
        };
    }
    lease.token = 0;
    if now < 0 || interval_ms <= 0 || interval_ms > 9223372036854775807 - now {
        lease.stopped = true;
    } else {
        lease.next_ms = now + interval_ms;
    }
    if result == OcspJobResult.Success {
        lease.failures = 0;
    } else if result == OcspJobResult.Permanent {
        lease.stopped = true;
    } else if lease.failures < 9223372036854775807 {
        lease.failures += 1;
    }
    return OcspCompletion {
        released: true,
        clear: lease.stopped || lease.failures > max_failures,
    };
}
