namespace http2_drain_subject;

import silly from "../../../../";

import std;

struct DrainView {
    session: silly::H2ConnectionState&,
    now: i64,
}

fn phase_code(phase: silly::H2DrainPhase) -> i64 {
    return match phase {
        Open => {
            0
        },
        AnnouncementPending => {
            1
        },
        AnnouncementQueued => {
            2
        },
        AnnouncementWait => {
            2
        },
        FinalPending => {
            3
        },
        FinalQueued => {
            3
        },
        HalfClosed => {
            4
        },
        Expired => {
            5
        },
    };
}

fn snapshot(view: DrainView) -> u8[>..] {
    let session .= view.session;
    return str("{\"status\":\"accepted\",\"state\":{\"phase\":", phase_code(session.drain_phase),
        ",\"timeout\":", session.limits.graceful_shutdown_timeout_ms,
        ",\"acted\":", session.acted_stream_id,
        ",\"parsed\":", session.streams.highest,
        ",\"cutoff\":", session.drain_cutoff,
        ",\"last_advertised\":", session.last_goaway_stream_id,
        ",\"frozen\":", session.drain_cutoff_frozen,
        ",\"announcement_at\":", max(0, session.drain_announcement_ms),
        ",\"half_close_at\":", max(0, session.drain_half_close_ms),
        ",\"announcements\":", if session.drain_phase == silly::H2DrainPhase.Open {
            0
        } else {
            1
        },
        ",\"finals\":", if phase_code(session.drain_phase) >= 4 {
            1
        } else {
            0
        },
        ",\"terminal\":", session.drain_phase == silly::H2DrainPhase.Expired,
        ",\"now\":", view.now, "}}"
    );
}

fn append(output: u8[>..]&, label: u8[:], action: u8[:], view: DrainView) {
    format(output, label, "\t", action, "\t", snapshot(view), "\n");
}

fn commit_control(owner: silly::H2OwnerStorage&, session: silly::H2ConnectionState&, now: i64,
    short_write: bool) {
    assert(silly::h2_next_control(owner, session));
    let offer .= session.offer;
    if short_write {
        assert(silly::h2_offer_progress(offer, 5) >= 0);
        assert(session.drain_phase == silly::H2DrainPhase.AnnouncementQueued);
    }
    assert(silly::h2_offer_progress(offer, offer.length - offer.sent) >= 0);
    silly::h2_commit_control_progress(owner, session, offer, now);
}

fn trace() -> u8[>..] {
    var session = silly::H2ConnectionState {
        generation: 1,
        limits: silly::Http2Limits {
            graceful_shutdown_timeout_ms: 50,
            ..
        },
        ..
    };
    session.streams.highest = 3;
    session.acted_stream_id = 3;
    var owner = silly::H2OwnerStorage {
    };
    var output: u8[>..] = [];
    var now: i64 = 0;
    var view = DrainView {
        session: session,
        now: now,
    };
    append(output, "init", "[]", view);

    silly::h2_begin_drain(owner, session, now);
    append(output, "begin", "{\"name\":\"begin\",\"args\":[]}", view);

    now = 20;
    view.now = now;
    silly::h2_drain_accept(session, 5);
    session.streams.highest = 5;
    append(output, "accept", "{\"name\":\"accept\",\"args\":[5,20]}", view);

    silly::h2_queue_drain_control(session);
    commit_control(owner, session, 100, true);
    now = 100;
    view.now = now;
    append(output, "announce-commit", "{\"name\":\"commit_announcement\",\"args\":[100]}",
        view);

    now = 1100;
    view.now = now;
    silly::h2_drain_tick(session, now);
    append(output, "freeze", "{\"name\":\"tick\",\"args\":[1100]}", view);

    now = 1110;
    view.now = now;
    silly::h2_queue_drain_control(session);
    assert(silly::h2_drain_refuses(session, 7));
    session.streams.highest = 7;
    assert(silly::h2_control_code(session, 3, 7, 7));
    append(output, "post-cutoff", "{\"name\":\"accept\",\"args\":[7,1110]}",
        view);

    commit_control(owner, session, 1120, false);
    now = 1120;
    view.now = now;
    append(output, "final-commit", "{\"name\":\"commit_final\",\"args\":[1120]}",
        view);

    now = 1170;
    view.now = now;
    silly::h2_drain_tick(session, now);
    append(output, "expiry", "{\"name\":\"tick\",\"args\":[1170]}", view);
    return output;
}
