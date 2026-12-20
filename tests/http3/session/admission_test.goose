namespace http3_admission_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

fn make_key(slot: i64, gen: u64, stream_id: i64) -> http3::H3StreamKey {
    return http3::H3StreamKey {
        connection_slot: 0,
        connection_generation: 1,
        stream_id: stream_id,
        slot: slot,
        slot_generation: gen,
    };
}

fn test_permits_and_bypass() {
    var adm = http3::H3AdmissionState {
    };
    var limits = http3::H3FlowLimits {
    };
    limits.max_concurrent_streaming_requests = 1;
    limits.max_running_requests = 4;
    http3::h3_admission_init(adm, limits);

    let k0 = make_key(0, 1, 0);
    let k1 = make_key(1, 1, 4);
    let k2 = make_key(2, 1, 8);
    let k3 = make_key(3, 1, 12);

    // Acquire streaming permit on k0; duplicate acquire is idempotent.
    assert(http3::h3_acquire_permits(adm, k0, true));
    assert(adm.running_requests == 1);
    assert(adm.streaming_requests == 1);
    assert(http3::h3_acquire_permits(adm, k0, true));
    assert(adm.running_requests == 1);
    assert(adm.streaming_requests == 1);

    // Second streaming request k1 is blocked by streaming cap and enqueued.
    assert(!http3::h3_acquire_permits(adm, k1, true));
    http3::h3_enqueue_pending(adm, k1, true);

    // Third streaming request k2 and regular request k3 are enqueued.
    http3::h3_enqueue_pending(adm, k2, true);
    http3::h3_enqueue_pending(adm, k3, false);

    // Regular request k3 bypasses blocked streaming requests k1 and k2.
    let next1 = http3::h3_next_pending(adm);
    assert(next1.slot == 3);
    assert(http3::h3_acquire_permits(adm, next1, false));
    assert(adm.running_requests == 2);
    assert(adm.streaming_requests == 1);

    // Release k0 streaming permit; k1 (FIFO) is now eligible ahead of k2.
    http3::h3_release_permits(adm, k0);
    // Duplicate release is idempotent.
    http3::h3_release_permits(adm, k0);
    assert(adm.running_requests == 1);
    assert(adm.streaming_requests == 0);

    let next2 = http3::h3_next_pending(adm);
    assert(next2.slot == 1);
}

fn test_coupled_credit_batching() {
    var adm = http3::H3AdmissionState {
    };
    var limits = http3::H3FlowLimits {
    };
    limits.input_window_size = 262144;
    limits.max_streams_bidi = 100;
    http3::h3_admission_init(adm, limits);
    assert(adm.limits.conn_window_size == 1048576);

    let k0 = make_key(0, 1, 0);
    http3::h3_credit_on_recv(adm, k0, 100000);
    assert(adm.permits[0].retained_bytes == 100000);
    assert(adm.conn_retained_bytes == 100000);

    // Unconsumed bytes yield zero credit grant.
    let g0 = http3::h3_credit_take_grant(adm, k0, false);
    assert(g0.stream_delta == 0);
    assert(g0.conn_delta == 0);

    // Consume below threshold (131072): no non-forced grant yet.
    http3::h3_credit_on_consume(adm, k0, 100000);
    let g1 = http3::h3_credit_take_grant(adm, k0, false);
    assert(g1.stream_delta == 0);
    assert(g1.conn_delta == 0);

    // Receive and consume enough to cross input_window_size / 2 (131072).
    http3::h3_credit_on_recv(adm, k0, 40000);
    http3::h3_credit_on_consume(adm, k0, 40000);
    let g2 = http3::h3_credit_take_grant(adm, k0, false);
    assert(g2.stream_delta == 140000);
    assert(g2.conn_delta == 140000);
    assert(adm.permits[0].credit_owed == 0);
    assert(adm.conn_credit_owed == 0);
}

fn test_close_refunds_conn_credit() {
    var adm = http3::H3AdmissionState {
    };
    http3::h3_admission_init(adm, http3::H3FlowLimits {
    });

    let k0 = make_key(0, 1, 0);
    assert(http3::h3_acquire_permits(adm, k0, false));
    http3::h3_credit_on_recv(adm, k0, 65536);
    http3::h3_credit_on_consume(adm, k0, 16384);

    // Close/reset stream with 49152 unconsumed retained bytes.
    http3::h3_admission_release(adm, k0);
    assert(adm.permits[0].retained_bytes == 0);
    assert(adm.permits[0].credit_owed == 0);
    assert(adm.conn_retained_bytes == 0);
    assert(adm.conn_credit_owed == 65536);

    // Dead stream never receives MAX_STREAM_DATA, while conn_credit_owed is granted.
    let g = http3::h3_credit_take_grant(adm, k0, true);
    assert(g.stream_delta == 0);
    assert(g.conn_delta == 65536);
}

fn test_worker_quota_partitioning() {
    var t: i64 = 1;
    while t <= 4 {
        let res = http3::h3_compute_worker_reservation(256, 65, t, true);
        assert(res.tcp_max_conns == 256);
        assert(res.quic_conn_cap == 65);
        assert(res.effective_workers == t);
        var sum: i64 = 0;
        var i: i64 = 0;
        while i < res.effective_workers {
            let q = http3::h3_worker_conn_quota(i, res.effective_workers, res.quic_conn_cap);
            assert(q >= 1);
            sum += q;
            i += 1;
        }
        assert(sum == 65);
        t += 1;
    }

    // Non-reuseport fallback forces effective_workers == 1 and full quota on worker 0.
    let fallback = http3::h3_compute_worker_reservation(256, 200, 4, false);
    assert(fallback.tcp_max_conns == 256);
    assert(fallback.quic_conn_cap == 128);
    assert(fallback.effective_workers == 1);
    assert(http3::h3_worker_conn_quota(0, fallback.effective_workers, fallback.quic_conn_cap) == 128);
}

fn::main() {
    http3_admission_test::test_permits_and_bypass();
    http3_admission_test::test_coupled_credit_batching();
    http3_admission_test::test_close_refunds_conn_credit();
    http3_admission_test::test_worker_quota_partitioning();
}
