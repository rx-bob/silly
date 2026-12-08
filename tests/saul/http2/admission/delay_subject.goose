namespace http2_delay_subject;

import silly from "../../../../";

import std;

fn project(session: silly::H2ConnectionState&, sibling: silly::H2ConnectionState&, now: i64) -> u8[>..] {
    let active = silly::h2_delay_active(session);
    let deadline = if active {
        now + silly::h2_delay_wait(session, now)
    } else {
        0
    };
    return str("{\"status\":\"accepted\",\"state\":{\"enabled\":", session.limits.dos_delay_ms > 0,
        ",\"allowance\":", session.admission_delay.allowance, ",\"active\":", active,
        ",\"deadline\":", deadline, ",\"pending\":", session.pending_keys.len > 0,
        ",\"running\":", session.running_requests, ",\"sibling_allowance\":",
        sibling.admission_delay.allowance, ",\"now\":", now, "}}");
}

fn trace() -> u8[>..] {
    var session = silly::H2ConnectionState {
    };
    session.admission_delay.allowance = 1;
    var sibling = silly::H2ConnectionState {
    };
    var requests: silly::H2RequestSlot[1] = [silly::H2RequestSlot {
        }];
    var slots: silly::H2StreamSlot[1] = [silly::H2StreamSlot {
        }];
    var owner = silly::H2OwnerStorage {
        requests: requests,
        ..
    };
    silly::h2_stream_owner_init(owner.streams, slots);
    let key = silly::h2_stream_open(owner.streams, session.streams, 0, 1, 1);
    var hooks = silly::HookState {
    };
    var turn = silly::H2Turn {
        options: silly::ServerOptions {
        },
        hooks: hooks,
        now: 10,
        ..
    };
    var output: u8[>..] = [];
    format(output, "init\t[]\t", project(session, sibling, 0), "\n");
    silly::h2_delay_note_cancel(session, 10);
    format(output, "signal\t{\"name\":\"signal\",\"args\":[10]}\t", project(session, sibling, 10), "\n");
    assert(!silly::h2_reserve_dispatch(owner, session, key, turn, false));
    format(output, "queue\t{\"name\":\"queue\",\"args\":[]}\t", project(session, sibling, 10), "\n");
    silly::h2_delay_note_cancel(session, 20);
    format(output, "fixed\t{\"name\":\"signal\",\"args\":[20]}\t", project(session, sibling, 20), "\n");
    silly::h2_delay_tick(session, 109);
    format(output, "early\t{\"name\":\"tick\",\"args\":[109]}\t", project(session, sibling, 109), "\n");
    assert(!silly::h2_pending_ready(owner, session));
    format(output, "blocked\t{\"name\":\"dispatch\",\"args\":[]}\t", project(session, sibling, 109), "\n");
    silly::h2_delay_tick(session, 110);
    format(output, "deadline\t{\"name\":\"tick\",\"args\":[110]}\t", project(session, sibling, 110), "\n");
    assert(silly::h2_pending_ready(owner, session));
    turn.now = 110;
    assert(silly::h2_reserve_dispatch(owner, session, key, turn, false));
    format(output, "dispatch\t{\"name\":\"dispatch\",\"args\":[]}\t", project(session, sibling, 110), "\n");
    silly::h2_release_permits(session, owner.requests[key.slot]);
    silly::h2_delay_note_delivery(session);
    format(output, "deliver\t{\"name\":\"deliver\",\"args\":[]}\t", project(session, sibling, 110), "\n");
    return output;
}
