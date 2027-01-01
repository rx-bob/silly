import quill from "../../../vendors/quill";
import silly from "../../..";

fn test_h1_buffered_pacing_and_tls_retry() {
    var slots: silly::ThrottleSlot[2] = [silly::ThrottleSlot {
    }; 2];
    var hooks = silly::HookState {
        throttle_h1: slots,
        ..
    };
    var conn = silly::Connection {
        turn_ms: 1000,
        generation: 10,
        request_generation: 1,
        slot: 0,
        phase: silly::ConnectionPhase.Writing,
        head_bytes: 64,
        body_bytes: 4096,
        head_sent: 0,
        body_sent: 0,
        ..
    };
    silly::throttle_slot_arm(hooks.throttle_h1[0], 10000, 1000, 10, 1);

    assert(silly::h1_buffered_write_budget(conn, hooks, 16384, 1000) == 16384);
    conn.head_sent = 64;

    let b1 = silly::h1_buffered_write_budget(conn, hooks, 16384, 1000);
    assert(b1 == 1000);
    conn.body_sent = 1000;
    silly::h1_buffered_consume(conn, hooks, 0);
    assert(silly::h1_throttle_write_paused(hooks, conn));
    assert(silly::h1_buffered_write_budget(conn, hooks, 16384, 1000) == 0);
    assert(silly::h1_throttle_wait_ms(hooks, conn, 1000) >= 1);
    assert(!silly::h1_throttle_due(hooks, conn, 1000));

    conn.tls_operation = 2;
    conn.tls_write_len = 512;
    assert(silly::h1_buffered_write_budget(conn, hooks, 16384, 1000) == 16384);
    conn.tls_operation = 0;
    conn.tls_write_len = 0;

    assert(silly::h1_throttle_due(hooks, conn, 1050));
    assert(silly::h1_buffered_write_budget(conn, hooks, 16384, 1050) == 500);
}

fn test_h1_stream_pacing_backpressure_and_keepalive_scrub() {
    var slots: silly::ThrottleSlot[2] = [silly::ThrottleSlot {
    }; 2];
    var hooks = silly::HookState {
        throttle_h1: slots,
        ..
    };
    var conn = silly::Connection {
        turn_ms: 2000,
        generation: 20,
        request_generation: 2,
        slot: 1,
        phase: silly::ConnectionPhase.Writing,
        head_bytes: 32,
        head_sent: 32,
        ..
    };
    silly::throttle_slot_arm(hooks.throttle_h1[1], 5000, 2000, 20, 2);

    var cursor = silly::WireCursor {
        prefix_sent: 0,
        payload_sent: 0,
        suffix_sent: 0,
        ..
    };
    assert(silly::h1_stream_write_budget(conn, hooks, cursor, 6, 4096, 16384) == 506);
    cursor.prefix_sent = 6;
    assert(silly::h1_stream_write_budget(conn, hooks, cursor, 6, 4096, 16384) == 500);
    silly::h1_stream_consume(conn, hooks, 0, 500);
    assert(silly::h1_stream_throttle_paused(hooks, conn));
    assert(silly::h1_stream_producer_paused(hooks, conn, 2000));
    assert(silly::h1_stream_wait_ms(hooks, conn, 3596, 2000) >= 1);
    assert(!silly::h1_stream_due(hooks, conn, 2000));

    assert(!silly::h1_stream_producer_paused(hooks, conn, 2100));
    assert(silly::h1_stream_due(hooks, conn, 2100));

    conn.request_generation = 3;
    assert(!silly::h1_stream_throttle_paused(hooks, conn));
    assert(silly::h1_stream_write_budget(conn, hooks, cursor, 6, 4096, 16384) == 16384);

    silly::h1_release_throttle(hooks, 1);
    assert(!hooks.throttle_h1[1].active);
}

fn main() {
    test_h1_buffered_pacing_and_tls_retry();
    test_h1_stream_pacing_backpressure_and_keepalive_scrub();
}
