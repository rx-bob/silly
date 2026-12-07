namespace h2_delay_test;

import quill from "../../../../vendors/quill";
import silly from "../../../..";

fn::main() {
    h2_delay_test::classified_event();
    h2_delay_test::virtual_deadline();
}

fn classified_event() {
    var session = silly::H2ConnectionState {
    };
    var request = silly::H2RequestSlot {
        head_valid: true,
        ..
    };
    silly::h2_delay_peer_cancel(session, request, 10);
    assert(session.admission_delay.allowance == 3);
    assert(!silly::h2_delay_active(session));
    request.cancelled = true;
    silly::h2_delay_peer_cancel(session, request, 10);
    assert(session.admission_delay.allowance == 3);
    silly::h2_delay_note_delivery(session);
    assert(session.admission_delay.allowance == 4);
    session.limits.dos_delay_ms = 0;
    request.cancelled = false;
    silly::h2_delay_peer_cancel(session, request, 20);
    assert(session.admission_delay.allowance == 4);
    assert(!silly::h2_delay_active(session));
}

fn virtual_deadline() {
    var connections: silly::Connection[1] = [silly::Connection {
            h2_active: true,
            generation: 1,
            slot: 0,
            phase: silly::ConnectionPhase.Reading,
            active_ms: 10,
            ..
        }];
    var sessions: silly::H2ConnectionState[1] = [silly::H2ConnectionState {
            generation: 1,
            ..
        }];
    var requests: silly::H2RequestSlot[1] = [silly::H2RequestSlot {
        }];
    var slots: silly::H2StreamSlot[1] = [silly::H2StreamSlot {
        }];
    var bytes: u8[0] = [];
    var poll: i32[0] = [];
    var hooks = silly::HookState {
    };
    var storage = silly::ServerStorage {
        connections: connections,
        input: bytes,
        head: bytes,
        body: bytes,
        request: bytes,
        staging: bytes,
        fds: poll,
        interests: poll,
        events: poll,
        hooks: hooks,
        http2: silly::H2OwnerStorage {
            connections: sessions,
            requests: requests,
            ..
        },
        ..
    };
    assert_deadline(storage, slots);
}

fn assert_deadline(storage: silly::ServerStorage&, slots: silly::H2StreamSlot[:]) {
    let hooks .= storage.hooks;
    let owner .= storage.http2;
    let session .= owner.connections[0];
    silly::h2_stream_owner_init(owner.streams, slots);
    let key = silly::h2_stream_open(owner.streams, session.streams, 0, 1, 1);
    silly::h2_track_open(session, key);
    silly::h2_stream_end(owner.streams, session.streams, key, true);
    // Seed abstract allowance rather than generating a traffic pattern.
    session.admission_delay.allowance = 1;
    silly::h2_delay_note_cancel(session, 10);
    let options = silly::ServerOptions {
        poll_timeout_ms: 1000,
        ..
    };
    var turn = silly::H2Turn {
        options: options,
        hooks: hooks,
        now: 10,
        ..
    };
    assert(!silly::h2_reserve_dispatch(owner, session, key, turn, false));
    assert(silly::server_poll_deadline(storage, options, 10) == 100);
    assert(silly::server_poll_deadline(storage, options, 109) == 1);
    assert(!silly::owner_input_pending(storage, 0));
    assert(silly::server_connection_timeout(storage, options, 0, 110) == silly::TimeoutKind.None);
    assert(silly::owner_input_pending(storage, 0));
    assert(session.admission_delay.allowance == 4);
    turn.now = 110;
    assert(silly::h2_reserve_dispatch(owner, session, key, turn, false));
    assert(!silly::owner_input_pending(storage, 0));
    assert(session.running_requests == 1);
    var driver = silly::NoState {
    };
    silly::h2_complete_request(owner, session, key, driver, hooks, silly::TransferOutcome.Cancelled,
        silly::no_server_observer);
    assert(session.admission_delay.allowance == 4);
    assert(owner.streams.active == 0);
}
