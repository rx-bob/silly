import quill from "../../../vendors/quill";
import silly from "../../..";

struct MockSim {
    next_fd: i32 = 100,
    open_count: i32 = 0,
    closed_fds: i32[32] = [0; 32],
    closed_count: i64 = 0,
    dial_calls: i64 = 0,
    sync_ready_at: i64 = -1,
    sync_error_at: i64 = -1,
    async_error_fd: i32 = -1,
}

var g_sim: MockSim = MockSim {
};

fn reset_sim() {
    g_sim = MockSim {
    };
}

struct MockDial {
}

fn dial(d: MockDial, ep: silly_transport::Endpoint, fd_out: i32&, err_out: i32&) -> silly::ConnectDialStatus {
    let call_idx = g_sim.dial_calls;
    g_sim.dial_calls += 1;
    if g_sim.sync_error_at == call_idx {
        err_out = 61;
        return silly::ConnectDialStatus.Error;
    }
    let fd = g_sim.next_fd;
    g_sim.next_fd += 1;
    g_sim.open_count += 1;
    assert(g_sim.open_count <= 2);
    fd_out = fd;
    if g_sim.sync_ready_at == call_idx {
        return silly::ConnectDialStatus.Ready;
    }
    return silly::ConnectDialStatus.Pending;
}

struct MockFinish {
}

fn finish(f: MockFinish, fd: i32, err_out: i32&) -> silly::ConnectDialStatus {
    if fd == g_sim.async_error_fd {
        err_out = 61;
        return silly::ConnectDialStatus.Error;
    }
    return silly::ConnectDialStatus.Ready;
}

struct MockClose {
}

fn close(c: MockClose, fd: i32) {
    g_sim.open_count -= 1;
    if g_sim.closed_count < 32 {
        g_sim.closed_fds[g_sim.closed_count] = fd;
        g_sim.closed_count += 1;
    }
}

fn make_v4(a: u8, b: u8, c: u8, d: u8, port: i32) -> silly_transport::Endpoint {
    var ep = silly_transport::Endpoint {
        family: 4,
        port: port,
        scope: 0,
    };
    ep.address[0] = a;
    ep.address[1] = b;
    ep.address[2] = c;
    ep.address[3] = d;
    return ep;
}

fn make_v6(last_byte: u8, port: i32) -> silly_transport::Endpoint {
    var ep = silly_transport::Endpoint {
        family: 6,
        port: port,
        scope: 0,
    };
    ep.address[0] = 0x20;
    ep.address[1] = 0x01;
    ep.address[15] = last_byte;
    return ep;
}

fn test_interleaving_and_dedup() {
    let v6_a = make_v6(1, 443);
    let v6_b = make_v6(2, 443);
    let v4_a = make_v4(192, 0, 2, 1, 443);
    let v4_b = make_v4(192, 0, 2, 2, 443);
    let v4_c = make_v4(192, 0, 2, 3, 443);
    var input: silly_transport::Endpoint[6] = [v6_a, v6_b, v4_a, v4_b, v4_c, v6_a];
    var out: silly_transport::Endpoint[16] = [silly_transport::Endpoint {
    }; 16];
    let n = silly::eyeballs_interleave_candidates(input, out);
    assert(n == 5);
    assert(silly::eyeballs_endpoint_equal(out[0], v6_a));
    assert(silly::eyeballs_endpoint_equal(out[1], v4_a));
    assert(silly::eyeballs_endpoint_equal(out[2], v6_b));
    assert(silly::eyeballs_endpoint_equal(out[3], v4_b));
    assert(silly::eyeballs_endpoint_equal(out[4], v4_c));
}

fn test_resolution_delay_vs_early_v6() {
    reset_sim();
    var st = silly::ConnectEyeballsState {
    };
    var v4_only: silly_transport::Endpoint[1] = [make_v4(192, 0, 2, 1, 443)];
    silly::eyeballs_begin_resolution_delay(st, v4_only, 1000);
    assert(st.phase == silly::ConnectEyeballsPhase.ResolutionDelay);
    assert(silly::eyeballs_next_deadline_ms(st) == 1050);

    assert(!silly::eyeballs_step<MockDial, MockFinish, MockClose>(st, 0, 0, 1049));
    assert(g_sim.dial_calls == 0);

    assert(!silly::eyeballs_step<MockDial, MockFinish, MockClose>(st, 0, 0, 1050));
    assert(st.phase == silly::ConnectEyeballsPhase.Racing);
    assert(g_sim.dial_calls == 1);
    assert(g_sim.open_count == 1);

    reset_sim();
    var st2 = silly::ConnectEyeballsState {
    };
    silly::eyeballs_begin_resolution_delay(st2, v4_only, 2000);
    var both: silly_transport::Endpoint[2] = [make_v4(192, 0, 2, 1, 443), make_v6(1, 443)];
    silly::eyeballs_deliver_candidates(st2, both, 2010);
    assert(st2.phase == silly::ConnectEyeballsPhase.Racing);
    assert(!silly::eyeballs_step<MockDial, MockFinish, MockClose>(st2, 0, 0, 2010));
    assert(g_sim.dial_calls == 1);
    assert(st2.attempt_0.endpoint.family == 6);
}

fn test_stagger_and_winner_closes_loser() {
    reset_sim();
    var st = silly::ConnectEyeballsState {
    };
    var eps: silly_transport::Endpoint[3] = [
        make_v6(1, 443),
        make_v4(192, 0, 2, 1, 443),
        make_v6(2, 443),
    ];
    silly::eyeballs_deliver_candidates(st, eps, 1000);
    assert(!silly::eyeballs_step<MockDial, MockFinish, MockClose>(st, 0, 0, 1000));
    assert(g_sim.dial_calls == 1);
    assert(st.attempt_0.active);
    assert(!st.attempt_1.active);
    assert(silly::eyeballs_next_deadline_ms(st) == 1250);

    assert(!silly::eyeballs_step<MockDial, MockFinish, MockClose>(st, 0, 0, 1250));
    assert(g_sim.dial_calls == 2);
    assert(st.attempt_0.active);
    assert(st.attempt_1.active);
    assert(g_sim.open_count == 2);
    assert(silly::eyeballs_next_deadline_ms(st) == 31000);

    assert(silly::eyeballs_step<MockDial, MockFinish, MockClose>(st, 0, 1, 1260));
    assert(st.phase == silly::ConnectEyeballsPhase.Connected);
    assert(st.winning_fd == 101);
    assert(g_sim.open_count == 1);
    assert(g_sim.closed_count == 1);
    assert(g_sim.closed_fds[0] == 100);
    assert(silly::eyeballs_next_deadline_ms(st) == -1);

    reset_sim();
    var st0 = silly::ConnectEyeballsState {
    };
    silly::eyeballs_deliver_candidates(st0, eps, 2000);
    assert(!silly::eyeballs_step<MockDial, MockFinish, MockClose>(st0, 0, 0, 2000));
    assert(!silly::eyeballs_step<MockDial, MockFinish, MockClose>(st0, 0, 0, 2250));
    assert(g_sim.open_count == 2);
    assert(silly::eyeballs_step<MockDial, MockFinish, MockClose>(st0, 1, 0, 2260));
    assert(st0.phase == silly::ConnectEyeballsPhase.Connected);
    assert(st0.winning_fd == 100);
    assert(g_sim.open_count == 1);
    assert(g_sim.closed_count == 1);
    assert(g_sim.closed_fds[0] == 101);
}

fn test_sync_and_async_error_immediate_fallback() {
    reset_sim();
    g_sim.sync_error_at = 0;
    g_sim.sync_ready_at = 1;
    var st = silly::ConnectEyeballsState {
    };
    var eps: silly_transport::Endpoint[2] = [make_v6(1, 443), make_v4(192, 0, 2, 1, 443)];
    silly::eyeballs_deliver_candidates(st, eps, 1000);
    assert(silly::eyeballs_step<MockDial, MockFinish, MockClose>(st, 0, 0, 1000));
    assert(st.phase == silly::ConnectEyeballsPhase.Connected);
    assert(g_sim.dial_calls == 2);
    assert(st.winning_fd == 100);

    reset_sim();
    g_sim.async_error_fd = 100;
    var st2 = silly::ConnectEyeballsState {
    };
    silly::eyeballs_deliver_candidates(st2, eps, 1000);
    assert(!silly::eyeballs_step<MockDial, MockFinish, MockClose>(st2, 0, 0, 1000));
    assert(g_sim.dial_calls == 1);
    assert(!silly::eyeballs_step<MockDial, MockFinish, MockClose>(st2, 1, 0, 1010));
    assert(g_sim.dial_calls == 2);
    assert(g_sim.open_count == 1);
    assert(st2.attempt_0.active);
    assert(st2.attempt_0.fd == 101);

    reset_sim();
    g_sim.async_error_fd = 100;
    var st3 = silly::ConnectEyeballsState {
    };
    var eps3: silly_transport::Endpoint[3] = [
        make_v6(1, 443),
        make_v4(192, 0, 2, 1, 443),
        make_v6(2, 443),
    ];
    silly::eyeballs_deliver_candidates(st3, eps3, 1000);
    assert(!silly::eyeballs_step<MockDial, MockFinish, MockClose>(st3, 0, 0, 1000));
    assert(!silly::eyeballs_step<MockDial, MockFinish, MockClose>(st3, 0, 0, 1250));
    assert(g_sim.dial_calls == 2);
    assert(g_sim.open_count == 2);
    assert(!silly::eyeballs_step<MockDial, MockFinish, MockClose>(st3, 1, 0, 1260));
    assert(g_sim.dial_calls == 3);
    assert(g_sim.open_count == 2);
    assert(st3.attempt_0.active);
    assert(st3.attempt_0.fd == 102);
    assert(st3.attempt_1.active);
    assert(st3.attempt_1.fd == 101);
}

fn test_timeout_and_cancel() {
    reset_sim();
    var st = silly::ConnectEyeballsState {
    };
    var eps: silly_transport::Endpoint[2] = [make_v6(1, 443), make_v4(192, 0, 2, 1, 443)];
    silly::eyeballs_deliver_candidates(st, eps, 1000);
    assert(!silly::eyeballs_step<MockDial, MockFinish, MockClose>(st, 0, 0, 1000));
    assert(silly::eyeballs_step<MockDial, MockFinish, MockClose>(st, 0, 0, 31000));
    assert(st.phase == silly::ConnectEyeballsPhase.Failed);
    assert(st.failure_kind == silly::ConnectFailureKind.ConnectTimeout);
    assert(g_sim.open_count == 0);

    reset_sim();
    var st2 = silly::ConnectEyeballsState {
    };
    silly::eyeballs_deliver_candidates(st2, eps, 1000);
    assert(!silly::eyeballs_step<MockDial, MockFinish, MockClose>(st2, 0, 0, 1000));
    assert(!silly::eyeballs_step<MockDial, MockFinish, MockClose>(st2, 0, 0, 1250));
    assert(g_sim.open_count == 2);
    silly::eyeballs_cancel<MockClose>(st2);
    assert(st2.phase == silly::ConnectEyeballsPhase.Failed);
    assert(st2.failure_kind == silly::ConnectFailureKind.Cancelled);
    assert(g_sim.open_count == 0);
    silly::eyeballs_cancel<MockClose>(st2);
    assert(g_sim.open_count == 0);
}

fn main() {
    test_interleaving_and_dedup();
    test_resolution_delay_vs_early_v6();
    test_stagger_and_winner_closes_loser();
    test_sync_and_async_error_immediate_fallback();
    test_timeout_and_cancel();
}
