import quill from "../../../vendors/quill";
import silly from "../../..";

fn test_h2_multiplexed_no_hol_and_backpressure() {
    var slots: silly::ThrottleSlot[2] = [silly::ThrottleSlot {
    }; 2];
    var hooks = silly::HookState {
        throttle_h2: slots,
        ..
    };
    let k1 = silly::H2StreamKey {
        slot: 0,
        stream_id: 1,
        connection_slot: 0,
        connection_generation: 5,
        slot_generation: 1,
    };
    let k3 = silly::H2StreamKey {
        slot: 1,
        stream_id: 3,
        connection_slot: 0,
        connection_generation: 5,
        slot_generation: 1,
    };
    silly::throttle_slot_arm(hooks.throttle_h2[0], 10000, 1000, 5, 1);

    var req1 = silly::H2RequestSlot {
        response_count: 8192,
        response_sent: 0,
        header_sent: 0,
        header_started: true,
        ..
    };
    var req3 = silly::H2RequestSlot {
        response_count: 8192,
        response_sent: 0,
        header_sent: 0,
        header_started: true,
        ..
    };

    assert(silly::h2_throttle_stream_can_send(hooks.throttle_h2, k1, req1, 1000));
    assert(silly::h2_throttle_stream_can_send(hooks.throttle_h2, k3, req3, 1000));
    assert(silly::h2_throttle_data_limit(hooks.throttle_h2, k1, 16384, 1000) == 1000);
    assert(silly::h2_throttle_data_limit(hooks.throttle_h2, k3, 16384, 1000) == 16384);

    silly::h2_throttle_consume(hooks.throttle_h2, k1, 1000);
    assert(!silly::h2_throttle_stream_can_send(hooks.throttle_h2, k1, req1, 1000));
    assert(silly::h2_throttle_stream_can_send(hooks.throttle_h2, k3, req3, 1000));
    assert(silly::h2_throttle_producer_paused(hooks.throttle_h2, k1, 1000));
    assert(!silly::h2_throttle_producer_paused(hooks.throttle_h2, k3, 1000));

    assert(silly::h2_throttle_stream_can_send(hooks.throttle_h2, k1, req1, 1050));
    assert(!silly::h2_throttle_producer_paused(hooks.throttle_h2, k1, 1050));
    assert(silly::h2_throttle_data_limit(hooks.throttle_h2, k1, 16384, 1050) == 500);

    let k1_reused = silly::H2StreamKey {
        slot: 0,
        stream_id: 5,
        connection_slot: 0,
        connection_generation: 5,
        slot_generation: 2,
    };
    assert(silly::h2_throttle_data_limit(hooks.throttle_h2, k1_reused, 16384, 1050) == 16384);

    silly::h2_release_throttle(hooks, 0);
    assert(!hooks.throttle_h2[0].active);
}

fn main() {
    test_h2_multiplexed_no_hol_and_backpressure();
}
