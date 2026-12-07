namespace http2_windows_subject;

import silly from "../../../../";

import std;

struct TraceState {
    connection: silly::H2Window = silly::H2Window {
    },
    stream0: silly::H2StreamSlot = silly::H2StreamSlot {
        key: silly::H2StreamKey {
            stream_id: 1,
            ..
        },
        phase: silly::H2StreamPhase.Open,
    },
    stream1: silly::H2StreamSlot = silly::H2StreamSlot {
        key: silly::H2StreamKey {
            stream_id: 3,
            ..
        },
        phase: silly::H2StreamPhase.Open,
    },
    offer: silly::H2WriteOffer = silly::H2WriteOffer {
    },
    initial_size: i64 = 8,
    selected: i64 = 0,
    accepted: bool = false,
    output: u8[>..] = [],
}

fn projected_send(window: silly::H2Window) -> i64 {
    return if window.send < 0 {
        0
    } else {
        window.send
    };
}

fn projected_debt(window: silly::H2Window) -> i64 {
    return if window.send < 0 {
        0 - window.send
    } else {
        0
    };
}

fn snapshot(state: TraceState&) -> u8[>..] {
    return str(
        "{\"status\":\"accepted\",\"state\":{\"connection_send\":", state.connection.send,
        ",\"initial_size\":", state.initial_size,
        ",\"stream0_send\":", projected_send(state.stream0.window),
        ",\"stream0_debt\":", projected_debt(state.stream0.window),
        ",\"stream1_send\":", projected_send(state.stream1.window),
        ",\"stream1_debt\":", projected_debt(state.stream1.window),
        ",\"offer_open\":", !silly::h2_offer_empty(state.offer),
        ",\"offer_bytes\":", state.offer.length,
        ",\"offer_sent\":", state.offer.sent,
        ",\"payload_sent\":", state.offer.payload_sent,
        ",\"last_selected\":", state.selected,
        ",\"last_accepted\":", state.accepted,
        "}}"
    );
}

fn append_event(state: TraceState&, label: u8[:], action: u8[:]) {
    format(state.output, label, "\t", action, "\t", snapshot(state), "\n");
}

fn trace_offer(state: TraceState&, label: u8[:], stream: i64, pending: i64) {
    var payload: u8[16384] = [0; 16384];
    let credit = if stream == 0 {
        silly::h2_data_credit(state.connection, state.stream0.window, pending, 16384)
    } else {
        silly::h2_data_credit(state.connection, state.stream1.window, pending, 16384)
    };
    state.selected = credit;
    state.accepted = false;
    if credit > 0 {
        if stream == 0 {
            state.accepted = silly::h2_offer_data(
                state.offer,
                state.connection,
                state.stream0,
                payload[..credit],
                false
            );
        } else {
            state.accepted = silly::h2_offer_data(
                state.offer,
                state.connection,
                state.stream1,
                payload[..credit],
                false
            );
        }
    }
    let action = str("{\"name\":\"offer\",\"args\":[", stream, ",", pending, ",16384]}");
    append_event(state, label, action);
}

fn trace_progress(state: TraceState&, label: u8[:], count: i64) {
    let payload_progress = silly::h2_offer_progress(state.offer, count);
    assert(payload_progress >= 0);
    let action = str("{\"name\":\"progress\",\"args\":[", count, "]}");
    append_event(state, label, action);
}

fn trace() -> u8[>..] {
    var state = TraceState {
    };
    state.connection.send = 5;
    state.stream0.window.send = 8;
    state.stream1.window.send = 8;
    append_event(state, "init", "[]");

    assert(silly::h2_window_rebase(state.stream0.window, state.initial_size, 2));
    assert(silly::h2_window_rebase(state.stream1.window, state.initial_size, 2));
    state.initial_size = 2;
    state.accepted = true;
    state.selected = 0;
    append_event(state, "rebase-small", "{\"name\":\"rebase\",\"args\":[0,8,2]}");
    trace_offer(state, "first-offer", 0, 5);
    trace_progress(state, "header-progress", 7);
    state.accepted = silly::h2_offer_data(state.offer, state.connection, state.stream0, "x", false);
    append_event(state, "retry-pending", "{\"name\":\"retry\",\"args\":[0,1]}");
    trace_progress(state, "body-progress", 4);

    assert(silly::h2_window_rebase(state.stream0.window, state.initial_size, 0));
    assert(silly::h2_window_rebase(state.stream1.window, state.initial_size, 0));
    state.initial_size = 0;
    state.accepted = true;
    state.selected = 0;
    append_event(state, "negative-setting-delta", "{\"name\":\"rebase\",\"args\":[0,2,0]}");
    state.accepted = silly::h2_window_update(state.stream0.window, 1);
    state.selected = 0;
    append_event(state, "stream-credit-one", "{\"name\":\"update\",\"args\":[1,1]}");
    state.accepted = silly::h2_window_update(state.stream0.window, 1);
    append_event(state, "stream-credit-two", "{\"name\":\"update\",\"args\":[1,1]}");
    assert(silly::h2_window_rebase(state.stream0.window, state.initial_size, 8));
    assert(silly::h2_window_rebase(state.stream1.window, state.initial_size, 8));
    state.initial_size = 8;
    state.accepted = true;
    state.selected = 0;
    append_event(state, "restore-setting", "{\"name\":\"rebase\",\"args\":[0,0,8]}");

    trace_offer(state, "stream-one-first", 1, 10);
    trace_progress(state, "stream-one-progress", state.offer.length);
    trace_offer(state, "aggregate-block", 1, 1);
    state.accepted = silly::h2_window_update(state.connection, 2);
    state.selected = 0;
    append_event(state, "connection-credit", "{\"name\":\"update\",\"args\":[0,2]}");
    trace_offer(state, "aggregate-resume", 1, 2);
    trace_progress(state, "aggregate-progress", state.offer.length);
    return copy(state.output);
}

fn receive_snapshot(window: silly::H2Window&, sibling: silly::H2Window&, target: i64, retained: i64) -> u8[>..] {
    return str("{\"status\":\"accepted\",\"state\":{\"available\":", max(0, window.receive),
        ",\"debt\":", max(0, -window.receive), ",\"sibling\":", sibling.receive,
        ",\"pending\":", window.grant_pending, ",\"offered\":", window.grant_offered,
        ",\"target\":", target, ",\"retained\":", retained, "}}");
}

fn receive_trace() -> u8[>..] {
    var window = silly::H2Window {
        receive: 4,
        ..
    };
    var sibling = silly::H2Window {
        receive: 4,
        ..
    };
    var output: u8[>..] = [];
    var retained = 0;
    var target = 4;
    format(output, "init\t[]\t", receive_snapshot(window, sibling, target, retained), "\n");
    assert(silly::h2_receive_stream_data(window, 3));
    retained = 2;
    silly::h2_receive_target(window, target, retained);
    format(output, "receive\t{\"name\":\"receive\",\"args\":[3,2]}\t",
        receive_snapshot(window, sibling, target, retained), "\n");
    let amount = silly::h2_receive_offer(window);
    format(output, "offer\t{\"name\":\"receive_offer\",\"args\":[]}\t",
        receive_snapshot(window, sibling, target, retained), "\n");
    retained -= 1;
    silly::h2_receive_target(window, target, retained);
    format(output, "consume\t{\"name\":\"consume\",\"args\":[1]}\t",
        receive_snapshot(window, sibling, target, retained), "\n");
    assert(silly::h2_receive_commit(window, amount));
    format(output, "commit\t{\"name\":\"commit\",\"args\":[]}\t",
        receive_snapshot(window, sibling, target, retained), "\n");
    assert(!silly::h2_receive_commit(window, amount));

    receive_trace_grace(output, sibling);
    return output;
}

fn receive_trace_grace(output: u8[>..]&, sibling: silly::H2Window) {
    var window = silly::H2Window {
        receive: 4,
        ..
    };
    var retained = 0;
    var target = 4;
    format(output, "init\t[]\t", receive_snapshot(window, sibling, target, retained), "\n");
    assert(silly::h2_receive_stream_data(window, 3));
    retained = 3;
    silly::h2_receive_target(window, target, retained);
    format(output, "grace\t{\"name\":\"receive\",\"args\":[3,3]}\t",
        receive_snapshot(window, sibling, target, retained), "\n");
    target = 2;
    silly::h2_receive_rebase(window, 4, target);
    silly::h2_receive_target(window, target, retained);
    format(output, "reduced\t{\"name\":\"receive_reduce\",\"args\":[2]}\t",
        receive_snapshot(window, sibling, target, retained), "\n");
    retained -= 1;
    silly::h2_receive_target(window, target, retained);
    format(output, "grace-consume\t{\"name\":\"consume\",\"args\":[1]}\t",
        receive_snapshot(window, sibling, target, retained), "\n");
    let grant = silly::h2_receive_offer(window);
    var offer = silly::H2WriteOffer {
    };
    assert(silly::h2_offer_start(offer, 8, 0, 1, silly::h2_u32(grant)));
    format(output, "grace-offer\t{\"name\":\"receive_offer\",\"args\":[]}\t",
        receive_snapshot(window, sibling, target, retained), "\n");
    assert(silly::h2_offer_progress(offer, 5) == 0);
    format(output, "grace-retry\t{\"name\":\"receive_retry\",\"args\":[]}\t",
        receive_snapshot(window, sibling, target, retained), "\n");
    assert(silly::h2_offer_progress(offer, 8) == 0);
    assert(silly::h2_offer_empty(offer));
    assert(silly::h2_receive_commit(window, grant));
    format(output, "grace-commit\t{\"name\":\"commit\",\"args\":[]}\t",
        receive_snapshot(window, sibling, target, retained), "\n");
    retained = 0;
    silly::h2_receive_target(window, target, retained);
    format(output, "discard\t{\"name\":\"consume\",\"args\":[2]}\t",
        receive_snapshot(window, sibling, target, retained), "\n");
    let refill = silly::h2_receive_offer(window);
    format(output, "refill\t{\"name\":\"receive_offer\",\"args\":[]}\t",
        receive_snapshot(window, sibling, target, retained), "\n");
    assert(silly::h2_receive_commit(window, refill));
    format(output, "final-refill\t{\"name\":\"commit\",\"args\":[]}\t",
        receive_snapshot(window, sibling, target, retained), "\n");
}
