import cli from "../../../cmd/silly-server";
import quic from "../../../packages/quic";
import quill from "../../../vendors/quill";
import silly from "../../..";

import cli.http3.conns;
import cli.http3.dispatch;
import quic.provider;
import silly.src.http3.session.drain;
import silly.src.http3.session.options;

fn test_multi_conn_table() {
    var table = standalone::H3ConnTable {
    };
    standalone::h3_conn_table_init(table, 2);
    assert(table.conn_quota == 2);
    assert(table.active_count == 0);

    let cfg = http3::default_http3_listener_config();
    var out_pkt: u8[2048] = [0; 2048];
    let io1 = standalone::H3IoTarget {
        provider: silly_quic_provider::QuicEngineVtable {
            handle: 0,
        },
        udp_fd: -1,
        conn_id: 101,
    };
    let s1 = standalone::h3_conn_table_open(table, io1, cfg, 1000, out_pkt);
    assert(s1 >= 0);
    table.slots[s1].peer[0] = 0x0a;
    table.slots[s1].peer[1] = 0x01;

    let io2 = standalone::H3IoTarget {
        provider: silly_quic_provider::QuicEngineVtable {
            handle: 0,
        },
        udp_fd: -1,
        conn_id: 202,
    };
    let s2 = standalone::h3_conn_table_open(table, io2, cfg, 2000, out_pkt);
    assert(s2 >= 0);
    assert(s2 != s1);
    table.slots[s2].peer[0] = 0x0a;
    table.slots[s2].peer[1] = 0x02;

    assert(standalone::h3_conn_table_find(table, 101) == s1);
    assert(standalone::h3_conn_table_find(table, 202) == s2);
    assert(table.slots[s1].peer[1] == 0x01);
    assert(table.slots[s2].peer[1] == 0x02);
    assert(table.active_count == 2);

    let io3 = standalone::H3IoTarget {
        provider: silly_quic_provider::QuicEngineVtable {
            handle: 0,
        },
        udp_fd: -1,
        conn_id: 303,
    };
    assert(standalone::h3_conn_table_open(table, io3, cfg, 2000, out_pkt) == -1);

    let sweep_target = standalone::H3DispatchTarget {
        provider: silly_quic_provider::QuicEngineVtable {
            handle: 0,
        },
        udp_fd: -1,
        peer: table.slots[s1].peer,
        local: table.slots[s1].local,
        out_pkt: out_pkt,
    };
    let closed = standalone::h3_conn_table_sweep_idle(table, sweep_target, 1600, 500);
    assert(closed == 1);
    assert(standalone::h3_conn_table_find(table, 101) == -1);
    assert(standalone::h3_conn_table_find(table, 202) == s2);
    assert(table.active_count == 1);

    standalone::h3_conn_table_close(table, s2);
    assert(table.active_count == 0);
}

fn test_continuation_chunks() {
    var table = standalone::H3ConnTable {
    };
    standalone::h3_conn_table_init(table, 2);
    let cfg = http3::default_http3_listener_config();
    var out_pkt: u8[2048] = [0; 2048];
    let io = standalone::H3IoTarget {
        provider: silly_quic_provider::QuicEngineVtable {
            handle: 0,
        },
        udp_fd: -1,
        conn_id: 11,
    };
    let s = standalone::h3_conn_table_open(table, io, cfg, 100, out_pkt);
    assert(s >= 0);
    let target = standalone::H3DispatchTarget {
        provider: silly_quic_provider::QuicEngineVtable {
            handle: 0,
        },
        udp_fd: -1,
        peer: table.slots[s].peer,
        local: table.slots[s].local,
        out_pkt: out_pkt,
    };

    let hdr_chunk: u8[4] = [0x01, 0x02, 0x00, 0x00];
    let chunk1: u8[3] = [0x00, 0x04, 't'];
    let chunk2: u8[3] = ['e', 's', 't'];
    standalone::h3_dispatch_stream_event(table, 11, target, standalone::H3StreamEvent {
        ev_type: silly_quic::QUIC_EV_STREAM_DATA,
        stream_id: 0,
        data: hdr_chunk,
        now_ms: 105,
    });
    standalone::h3_dispatch_stream_event(table, 11, target, standalone::H3StreamEvent {
        ev_type: silly_quic::QUIC_EV_STREAM_DATA,
        stream_id: 0,
        data: chunk1,
        now_ms: 110,
    });
    let key = standalone::h3_conn_lookup_stream(table, s, 0);
    assert(key.slot >= 0);
    assert(table.stream_slots[key.slot].body_len == 0);

    standalone::h3_dispatch_stream_event(table, 11, target, standalone::H3StreamEvent {
        ev_type: silly_quic::QUIC_EV_STREAM_DATA,
        stream_id: 0,
        data: chunk2,
        now_ms: 120,
    });
    assert(table.stream_slots[key.slot].body_len == 4);
    assert(table.slots[s].open_bidi_count == 1);
}

fn test_reset_and_max_data_refund() {
    var table = standalone::H3ConnTable {
    };
    standalone::h3_conn_table_init(table, 2);
    var cfg = http3::default_http3_listener_config();
    cfg.input_window_size = 1000;
    cfg.max_concurrent_streaming_requests = 1;
    var out_pkt: u8[2048] = [0; 2048];
    let io = standalone::H3IoTarget {
        provider: silly_quic_provider::QuicEngineVtable {
            handle: 0,
        },
        udp_fd: -1,
        conn_id: 22,
    };
    let s = standalone::h3_conn_table_open(table, io, cfg, 100, out_pkt);
    assert(s >= 0);
    let target = standalone::H3DispatchTarget {
        provider: silly_quic_provider::QuicEngineVtable {
            handle: 0,
        },
        udp_fd: -1,
        peer: table.slots[s].peer,
        local: table.slots[s].local,
        out_pkt: out_pkt,
    };

    let c0: u8[2] = [0x00, 0x01];
    standalone::h3_dispatch_stream_event(table, 22, target, standalone::H3StreamEvent {
        ev_type: silly_quic::QUIC_EV_STREAM_DATA,
        stream_id: 0,
        data: c0,
        now_ms: 110,
    });
    assert(table.slots[s].streaming_requests == 1);
    assert(table.slots[s].running_requests == 1);

    let c4: u8[4] = [0x00, 0x02, 'a', 'b'];
    standalone::h3_dispatch_stream_event(table, 22, target, standalone::H3StreamEvent {
        ev_type: silly_quic::QUIC_EV_STREAM_DATA,
        stream_id: 4,
        data: c4,
        now_ms: 120,
    });
    let k4 = standalone::h3_conn_lookup_stream(table, s, 4);
    assert(k4.slot >= 0);
    assert(table.stream_slots[k4.slot].permit.pending);
    assert(table.slots[s].conn_retained_bytes == 4);

    standalone::h3_dispatch_stream_event(table, 22, target, standalone::H3StreamEvent {
        ev_type: silly_quic::QUIC_EV_STREAM_RESET,
        stream_id: 4,
        data: "",
        now_ms: 130,
    });
    assert(standalone::h3_conn_lookup_stream(table, s, 4).slot == -1);
    assert(table.slots[s].conn_retained_bytes == 0);
    assert(table.slots[s].conn_credit_owed == 0);
    assert(table.slots[s].open_bidi_count == 1);
}

fn test_goaway_and_reject() {
    var table = standalone::H3ConnTable {
    };
    standalone::h3_conn_table_init(table, 2);
    let cfg = http3::default_http3_listener_config();
    var out_pkt: u8[2048] = [0; 2048];
    let io = standalone::H3IoTarget {
        provider: silly_quic_provider::QuicEngineVtable {
            handle: 0,
        },
        udp_fd: -1,
        conn_id: 33,
    };
    let s = standalone::h3_conn_table_open(table, io, cfg, 100, out_pkt);
    assert(s >= 0);
    table.slots[s].control_stream_id = 3;
    let target = standalone::H3DispatchTarget {
        provider: silly_quic_provider::QuicEngineVtable {
            handle: 0,
        },
        udp_fd: -1,
        peer: table.slots[s].peer,
        local: table.slots[s].local,
        out_pkt: out_pkt,
    };

    let c0: u8[2] = [0x00, 0x01];
    standalone::h3_dispatch_stream_event(table, 33, target, standalone::H3StreamEvent {
        ev_type: silly_quic::QUIC_EV_STREAM_DATA,
        stream_id: 0,
        data: c0,
        now_ms: 110,
    });
    standalone::h3_dispatch_goaway(table.slots[s], target, 200, 5000);
    assert(table.slots[s].drain.goaway_sent);
    assert(table.slots[s].drain.draining);
    assert(table.slots[s].drain.goaway_cutoff_id == 4);
    assert(http3::h3_drain_should_reject(table.slots[s].drain, 4));
    assert(!http3::h3_drain_should_reject(table.slots[s].drain, 0));
}

fn main() {
    test_multi_conn_table();
    test_continuation_chunks();
    test_reset_and_max_data_refund();
    test_goaway_and_reject();
    print("E3.S1 unit tests passed\n");
}
