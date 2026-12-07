namespace silly;

import src.http2.session.connection;
import src.http2.session.drain.types;
import src.server.connection.connection_deadlines;

fn h2_begin_drain(owner: H2OwnerStorage&, session: H2ConnectionState&, now: i64) {
    if session.generation == 0 || session.failed || session.drain_phase != H2DrainPhase.Open {
        return;
    }
    session.drain_requested_ms = max(now, 0);
    session.drain_phase = H2DrainPhase.AnnouncementPending;
    if session.write_progress_ms < 0 {
        session.write_progress_ms = now;
    }
}

fn h2_drain_tick(session: H2ConnectionState&, now: i64) {
    if session.failed {
        return;
    }
    if session.drain_phase == H2DrainPhase.AnnouncementWait
        && timeout_elapsed(now, session.drain_announcement_ms, H2_DRAIN_ANNOUNCEMENT_MS) {
        session.drain_cutoff = session.acted_stream_id;
        session.drain_cutoff_frozen = true;
        session.drain_phase = H2DrainPhase.FinalPending;
        if session.write_progress_ms < 0 {
            session.write_progress_ms = now;
        }
    }
    if session.drain_phase == H2DrainPhase.HalfClosed
        && session.limits.graceful_shutdown_timeout_ms > 0
        && timeout_elapsed(now, session.drain_half_close_ms, session.limits.graceful_shutdown_timeout_ms) {
        session.drain_phase = H2DrainPhase.Expired;
    }
}

fn h2_queue_drain_control(session: H2ConnectionState&) {
    if session.failed {
        return;
    }
    if session.drain_phase == H2DrainPhase.AnnouncementPending {
        let last = h2_u32(H2_MAX_CREDIT);
        let error = h2_u32(0);
        var payload: u8[..8] = [];
        payload.append(last);
        payload.append(error);
        if h2_control(session, 7, 0, 0, payload) {
            session.drain_phase = H2DrainPhase.AnnouncementQueued;
        }
    } else if session.drain_phase == H2DrainPhase.FinalPending {
        let last = h2_u32(session.drain_cutoff);
        let error = h2_u32(0);
        var payload: u8[..8] = [];
        payload.append(last);
        payload.append(error);
        if h2_control(session, 7, 0, 0, payload) {
            session.drain_phase = H2DrainPhase.FinalQueued;
        }
    }
}

fn h2_drain_accept(session: H2ConnectionState&, stream_id: i64) {
    if stream_id <= 0 || stream_id > H2_MAX_CREDIT
        || (session.drain_cutoff_frozen && stream_id > session.drain_cutoff) {
        return;
    }
    session.acted_stream_id = max(session.acted_stream_id, stream_id);
}

fn h2_drain_refuses(session: H2ConnectionState&, stream_id: i64) -> bool {
    return session.drain_cutoff_frozen && stream_id > session.drain_cutoff;
}
