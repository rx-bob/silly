namespace cgi_bridge_test;

import quill from "../../vendors/quill";
import silly from "../..";
import silly_cgi from "../../cmd/silly-cgi";

import std;

fn test_pool_cap_and_accept_gate() {
    var pool = standalone::CgiPool {
    };
    standalone::cgi_pool_init(pool, 2, false);
    assert(!standalone::cgi_pool_accept_paused(pool));
    assert(!pool.socket_owned);

    pool.active_workers = 2;
    assert(standalone::cgi_pool_accept_paused(pool));

    pool.active_workers = 1;
    assert(!standalone::cgi_pool_accept_paused(pool));

    pool.draining = true;
    assert(standalone::cgi_pool_accept_paused(pool));
}

fn test_waiter_fifo_promotion() {
    var pool = standalone::CgiPool {
    };
    standalone::cgi_pool_init(pool, 1, true);
    assert(pool.socket_owned);

    let s0 = standalone::cgi_pool_alloc_slot(pool);
    pool.slots[s0].phase = standalone::CgiSlotPhase.ReadingRequest;
    let s1 = standalone::cgi_pool_alloc_slot(pool);
    assert(s0 == 0);
    assert(s1 == 1);

    pool.slots[s0].phase = standalone::CgiSlotPhase.WaitingWorker;
    pool.slots[s0].wait_seq = 10;
    pool.slots[s1].phase = standalone::CgiSlotPhase.WaitingWorker;
    pool.slots[s1].wait_seq = 5;

    assert(standalone::cgi_pool_next_waiter(pool) == s1);
    pool.slots[s1].phase = standalone::CgiSlotPhase.Running;
    assert(standalone::cgi_pool_next_waiter(pool) == s0);
}

fn test_keepalive_and_idle_eviction() {
    var pool = standalone::CgiPool {
    };
    standalone::cgi_pool_init(pool, 64, false);

    for i in 0..standalone::CGI_MAX_SLOTS {
        let idx = standalone::cgi_pool_alloc_slot(pool);
        assert(idx == i);
        pool.slots[idx].phase = standalone::CgiSlotPhase.ReadingRequest;
        pool.open_conns += 1;
    }
    assert(standalone::cgi_pool_accept_paused(pool));
    assert(standalone::cgi_pool_alloc_slot(pool) == -1);

    standalone::cgi_slot_reset_for_keepalive(pool.slots[5], pool);
    standalone::cgi_slot_reset_for_keepalive(pool.slots[2], pool);
    assert(pool.slots[5].phase == standalone::CgiSlotPhase.KeepAliveIdle);
    assert(pool.slots[2].phase == standalone::CgiSlotPhase.KeepAliveIdle);

    let evicted = standalone::cgi_pool_alloc_slot(pool);
    assert(evicted == 5);
}

fn test_terminating_and_free() {
    var pool = standalone::CgiPool {
    };
    standalone::cgi_pool_init(pool, 4, false);
    assert(!standalone::cgi_pool_has_terminating(pool));

    let s0 = standalone::cgi_pool_alloc_slot(pool);
    pool.slots[s0].phase = standalone::CgiSlotPhase.Terminating;
    assert(standalone::cgi_pool_has_terminating(pool));

    standalone::cgi_slot_free(pool.slots[s0], pool);
    assert(pool.slots[s0].phase == standalone::CgiSlotPhase.Free);
    assert(!standalone::cgi_pool_has_terminating(pool));
}

fn::main() {
    cgi_bridge_test::test_pool_cap_and_accept_gate();
    cgi_bridge_test::test_waiter_fifo_promotion();
    cgi_bridge_test::test_keepalive_and_idle_eviction();
    cgi_bridge_test::test_terminating_and_free();
    write_stdout("cgi_bridge_test: ok\n");
}
