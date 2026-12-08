namespace h2_drain_test;

import quill from "../../../../vendors/quill";
import silly from "../../../..";

fn::main() {
    var session = silly::H2ConnectionState {
        generation: 1,
        limits: silly::Http2Limits {
            graceful_shutdown_timeout_ms: 5000,
            ..
        },
        acted_stream_id: 7,
        ..
    };
    var owner = silly::H2OwnerStorage {
    };
    silly::h2_begin_drain(owner, session, 10);
    silly::h2_begin_drain(owner, session, 11);
    assert(session.drain_phase == silly::H2DrainPhase.AnnouncementPending);
    assert(session.write_progress_ms == 10);
    silly::h2_queue_drain_control(session);
    assert(session.drain_phase == silly::H2DrainPhase.AnnouncementQueued);
    assert(session.control_count == 1);
    let announcement .= session.controls[0];
    assert(announcement.kind == 7);
    assert(announcement.bytes[0] == 127);
    assert(announcement.bytes[1] == 255);
    assert(announcement.bytes[2] == 255);
    assert(announcement.bytes[3] == 255);
    var offer = silly::H2WriteOffer {
    };
    offer.bytes[3] = 7;
    silly::h2_commit_control_progress(owner, session, offer, 100);
    assert(session.drain_phase == silly::H2DrainPhase.AnnouncementWait);
    silly::h2_drain_tick(session, 1099);
    assert(session.drain_phase == silly::H2DrainPhase.AnnouncementWait);
    session.write_progress_ms = -1;
    silly::h2_drain_tick(session, 1100);
    assert(session.drain_phase == silly::H2DrainPhase.FinalPending);
    assert(session.drain_cutoff_frozen);
    assert(session.drain_cutoff == 7);
    assert(session.write_progress_ms == 1100);
    silly::h2_queue_drain_control(session);
    assert(session.drain_phase == silly::H2DrainPhase.FinalQueued);
    assert(session.control_count == 2);
    let final .= session.controls[1];
    assert(final.bytes[0] == 0);
    assert(final.bytes[1] == 0);
    assert(final.bytes[2] == 0);
    assert(final.bytes[3] == 7);
    offer.bytes[3] = 7;
    silly::h2_commit_control_progress(owner, session, offer, 1120);
    assert(session.drain_phase == silly::H2DrainPhase.HalfClosed);
    silly::h2_drain_tick(session, 6119);
    assert(session.drain_phase == silly::H2DrainPhase.HalfClosed);
    silly::h2_drain_tick(session, 6120);
    assert(session.drain_phase == silly::H2DrainPhase.Expired);
    h2_drain_test::disabled_timeout();
}

fn disabled_timeout() {
    var session = silly::H2ConnectionState {
        generation: 1,
        limits: silly::Http2Limits {
            graceful_shutdown_timeout_ms: 0,
            ..
        },
        drain_phase: silly::H2DrainPhase.HalfClosed,
        drain_half_close_ms: 10,
        ..
    };
    silly::h2_drain_tick(session, 0x7fffffffffffffff);
    assert(session.drain_phase == silly::H2DrainPhase.HalfClosed);
    var failed = silly::H2ConnectionState {
        generation: 1,
        drain_phase: silly::H2DrainPhase.FinalPending,
        failed: true,
        ..
    };
    silly::h2_queue_drain_control(failed);
    assert(failed.control_count == 0);
}
