namespace silly;

import src.http2.session.connection;
import src.server.connection.connection_deadlines;

// A bounded allowance makes ordinary cancellation cheap; a normal delivery
// replenishes one unit. Once armed, a delay is not extended by later signals.
const H2_DELAY_ALLOWANCE = 4;

struct H2AdmissionDelay {
    allowance: i64 = H2_DELAY_ALLOWANCE,
    started_ms: i64 = -1,
}

fn h2_delay_active(session: H2ConnectionState&) -> bool {
    return session.limits.dos_delay_ms > 0 && session.admission_delay.started_ms >= 0;
}

fn h2_delay_note_cancel(session: H2ConnectionState&, now: i64) {
    if session.limits.dos_delay_ms == 0 || h2_delay_active(session) {
        return;
    }
    let delay .= session.admission_delay;
    delay.allowance = max(0, delay.allowance - 1);
    if delay.allowance == 0 {
        delay.started_ms = now;
    }
}

fn h2_delay_note_delivery(session: H2ConnectionState&) {
    if session.limits.dos_delay_ms > 0 && !h2_delay_active(session) {
        session.admission_delay.allowance = min(H2_DELAY_ALLOWANCE, session.admission_delay.allowance + 1);
    }
}

fn h2_delay_tick(session: H2ConnectionState&, now: i64) {
    if h2_delay_active(session)
        && timeout_elapsed(now, session.admission_delay.started_ms, session.limits.dos_delay_ms) {
        session.admission_delay.started_ms = -1;
        session.admission_delay.allowance = H2_DELAY_ALLOWANCE;
    }
}

fn h2_delay_wait(session: H2ConnectionState&, now: i64) -> i64 {
    return if h2_delay_active(session) {
        timeout_remaining(now, session.admission_delay.started_ms, session.limits.dos_delay_ms)
    } else {
        -1
    };
}

fn h2_delay_peer_cancel(session: H2ConnectionState&, request: H2RequestSlot&, now: i64) {
    if !request.cancelled && request.head_valid && !request.response_started {
        h2_delay_note_cancel(session, now);
    }
}
