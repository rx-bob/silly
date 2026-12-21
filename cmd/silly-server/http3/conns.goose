namespace standalone;

import quic from "../../../packages/quic";
import silly from "../../..";

import access_log.h3_access;
import quic.provider;
import silly.src.http3.qpack.decoder;
import silly.src.http3.qpack.encoder;
import silly.src.http3.qpack.table;
import silly.src.http3.resumption.key_update;
import silly.src.http3.resumption.migration;
import silly.src.http3.session.admission;
import silly.src.http3.session.connection;
import silly.src.http3.session.drain;
import silly.src.http3.session.options;
import silly.src.http3.session.streams;
import silly.src.http3.wire.control;
import silly.src.http3.wire.frames;
import silly.src.http3.wire.priority;
import silly.src.http3.wire.settings;

/// Per-stream state, persistent FrameDecoder, and permit in H3ConnTable (non-resizable).
struct H3ConnStreamEntry {
    occupied: bool = false,
    conn_slot: i64 = -1,
    stream_id: i64 = -1,
    generation: u64 = 0,
    dec: http3_wire::FrameDecoder = http3_wire::frame_decoder_new(16384),
    permit: http3::H3StreamPermit = http3::H3StreamPermit {
    },
    headers_received: bool = false,
    is_head: bool = false,
    body_len: i64 = 0,
    qpack_blocked: bool = false,
    qpack_ric: u64 = 0,
    fin_received: bool = false,
    req_path: u8[..256] = [],
    req_priority: http3_wire::H3Priority = http3_wire::H3Priority {
    },
    blocked_headers_off: i64 = 0,
    blocked_headers_len: i64 = 0,
    pending_data: u8[..4096] = [],
    ready_to_stage: bool = false,
    received_in_0rtt: bool = false,
    early_rejected_425: bool = false,
    req_method: u8[16] = [0; 16],
    req_method_len: i64 = 0,
}

struct H3StreamLoc {
    slot_idx: i64,
    key: http3::H3StreamKey,
}

struct H3ResponseBuf {
    active: bool = false,
    conn_id: i64 = 0,
    stream_id: i64 = 0,
    key: http3::H3StreamKey = http3::H3StreamKey {
        slot: -1,
        slot_generation: 0,
    },
    offset: i64 = 0,
    len: i64 = 0,
    data: u8[65792] = [0; 65792],
}

/// Per-connection metadata slot in H3ConnTable (non-resizable).
struct H3ConnSlot {
    active: bool = false,
    conn_id: i64 = 0,
    control_stream_id: i64 = -1,
    peer: u8[20] = [0; 20],
    local: u8[20] = [0; 20],
    last_activity_ms: i64 = 0,
    max_streams: i64 = http3::H3_MAX_STREAMS,
    open_bidi_count: i64 = 0,
    last_peer_bidi_id: i64 = -4,
    next_stream_gen: u64 = 1,
    body_bytes_max: i64 = 65536,
    field_section_max: u64 = 16384,
    conn: http3::H3StreamConnection = http3::H3StreamConnection {
    },
    control: http3_wire::Http3ControlState = http3_wire::Http3ControlState {
    },
    drain: http3::H3DrainState = http3::H3DrainState {
    },
    control_dec: http3_wire::FrameDecoder = http3_wire::frame_decoder_new(16384),
    limits: http3::H3FlowLimits = http3::H3FlowLimits {
    },
    running_requests: i64 = 0,
    streaming_requests: i64 = 0,
    conn_retained_bytes: i64 = 0,
    conn_credit_owed: i64 = 0,
    qpack_enc_stream_id: i64 = -1,
    qpack_dec_stream_id: i64 = -1,
    qpack_encoder_cap: i64 = 4096,
    qpack_decoder_cap: i64 = 4096,
    qpack_blocked_streams: i64 = 16,
    peer_uni_ids: i64[..16] = [],
    peer_uni_types: u64[..16] = [],
    early_data_phase: bool = false,
    resumed: bool = false,
    early_data_accepted: bool = false,
    migration: http3::H3MigrationState = http3::H3MigrationState {
    },
    key_update: http3::H3KeyUpdateState = http3::H3KeyUpdateState {
    },
}

/// Bounded per-worker table of active HTTP/3 connections and lazy stream pools.
root struct H3ConnTable {
    slots: H3ConnSlot[>..] = [],
    free_list: i64[>..] = [],
    conn_quota: i64 = 0,
    active_count: i64 = 0,
    stream_slots: H3ConnStreamEntry[>..] = [],
    stream_free_list: i64[>..] = [],
    blocked_headers_buf: u8[>..] = [],
    docroot_path: u8[..256] = [],
    resp_bufs: H3ResponseBuf[>..] = [],
    resumption_policy: http3::Http3ResumptionPolicy = http3::Http3ResumptionPolicy {
    },
    key_update_policy: http3::Http3KeyUpdatePolicy = http3::Http3KeyUpdatePolicy {
    },
    access: H3AccessState = H3AccessState {
    },
}

/// Initialize H3ConnTable preallocated to conn_quota with an O(1) free list.
fn h3_conn_table_init(table: H3ConnTable&, conn_quota: i64) {
    let cap = if conn_quota > 0 {
        conn_quota
    } else {
        1
    };
    table.conn_quota = cap;
    table.active_count = 0;
    table.slots.resize(0, H3ConnSlot {
    });
    table.free_list.resize(0, 0);
    table.stream_slots.resize(0, H3ConnStreamEntry {
    });
    table.stream_free_list.resize(0, 0);
    table.blocked_headers_buf = [];
    for i in cap {
        table.slots.push(H3ConnSlot {
        });
    }
    var idx = cap - 1;
    while idx >= 0 {
        table.free_list.push(idx);
        idx = idx - 1;
    }
}

/// Find an active connection slot index by conn_id, or -1 if not found.
fn h3_conn_table_find(table: H3ConnTable&, conn_id: i64) -> i64 {
    if conn_id <= 0 {
        return -1;
    }
    for i in table.slots.len {
        if table.slots[i].active && table.slots[i].conn_id == conn_id {
            return i;
        }
    }
    return -1;
}

/// Lookup an open bidirectional stream for conn_slot by stream_id.
fn h3_conn_lookup_stream(table: H3ConnTable&, conn_slot: i64, stream_id: i64) -> http3::H3StreamKey {
    for i in table.stream_slots.len {
        let st = table.stream_slots[i];
        if st.occupied && st.conn_slot == conn_slot && st.stream_id == stream_id {
            return http3::H3StreamKey {
                slot: i,
                slot_generation: st.generation,
            };
        }
    }
    return http3::H3StreamKey {
        slot: -1,
        slot_generation: 0,
    };
}

/// Open a lazy H3ConnStreamEntry for conn_slot and stream_id.
fn h3_conn_open_stream(table: H3ConnTable&, conn_slot: i64, stream_id: i64) -> http3::H3StreamKey {
    if conn_slot < 0 || conn_slot >= table.slots.len || !table.slots[conn_slot].active {
        return http3::H3StreamKey {
            slot: -1,
            slot_generation: 0,
        };
    }
    if table.slots[conn_slot].open_bidi_count >= table.slots[conn_slot].max_streams {
        return http3::H3StreamKey {
            slot: -1,
            slot_generation: 0,
        };
    }
    var idx: i64 = -1;
    for i in table.stream_slots.len {
        if !table.stream_slots[i].occupied {
            idx = i;
            break;
        }
    }
    if idx < 0 {
        idx = table.stream_slots.len;
        table.stream_slots.push(H3ConnStreamEntry {
        });
    }
    let gen = table.slots[conn_slot].next_stream_gen;
    table.slots[conn_slot].next_stream_gen = gen + 1;
    table.slots[conn_slot].open_bidi_count = table.slots[conn_slot].open_bidi_count + 1;
    let dec_cap = max(16384, table.slots[conn_slot].field_section_max as i64);
    table.stream_slots[idx] = H3ConnStreamEntry {
        occupied: true,
        conn_slot: conn_slot,
        stream_id: stream_id,
        generation: gen,
        dec: http3_wire::frame_decoder_new(dec_cap),
        permit: http3::H3StreamPermit {
            generation: gen,
            active: true,
        },
    };
    h3_access_reset_slot(table.access, idx, silly_transport::monotonic_ms().count * 1000);
    return http3::H3StreamKey {
        slot: idx,
        slot_generation: gen,
    };
}

/// Close a stream entry and return it to stream_free_list.
fn h3_conn_close_stream(table: H3ConnTable&, key: http3::H3StreamKey) {
    if key.slot < 0 || key.slot >= table.stream_slots.len {
        return;
    }
    if !table.stream_slots[key.slot].occupied
        || table.stream_slots[key.slot].generation != key.slot_generation {
            return;
    }
    let conn_slot = table.stream_slots[key.slot].conn_slot;
    table.stream_slots[key.slot].occupied = false;
    table.stream_slots[key.slot].conn_slot = -1;
    table.stream_slots[key.slot].stream_id = -1;
    h3_access_clear_slot(table.access, key.slot);
    if conn_slot >= 0 && conn_slot < table.slots.len
        && table.slots[conn_slot].open_bidi_count > 0 {
            table.slots[conn_slot].open_bidi_count = table.slots[conn_slot].open_bidi_count - 1;
    }
}

/// Open server control (0x00), QPACK encoder (0x02), and QPACK decoder (0x03) uni streams.
fn h3_open_conn_uni_streams(table: H3ConnTable&, idx: i64, io: H3IoTarget,
    cfg: http3::Http3ListenerConfig, blocked_cap: i64, out_pkt: u8[:]) {
        let target = H3DispatchTarget {
            provider: io.provider,
            udp_fd: io.udp_fd,
            peer: table.slots[idx].peer,
            local: table.slots[idx].local,
            out_pkt: out_pkt,
        };
        let uni_id = silly_quic_provider::provider_open_uni_stream(io.provider, io.conn_id);
        if uni_id >= 0 {
            table.slots[idx].control_stream_id = uni_id;
            let settings_frame = http3_wire::encode_local_settings_full(
                cfg.max_field_section_size,
                cfg.qpack_decoder_table_capacity as u64,
                blocked_cap as u64,
            );
            var ctrl_buf: u8[>..] = [0x00];
            for b in settings_frame {
                ctrl_buf.push(b);
            }
            h3_flush_uni_stream(target, io.conn_id, uni_id, ctrl_buf);
        }
        let enc_id = silly_quic_provider::provider_open_uni_stream(io.provider, io.conn_id);
        if enc_id >= 0 {
            table.slots[idx].qpack_enc_stream_id = enc_id;
            let enc_hdr: u8[1] = [0x02];
            h3_flush_uni_stream(target, io.conn_id, enc_id, enc_hdr);
        }
        let dec_id = silly_quic_provider::provider_open_uni_stream(io.provider, io.conn_id);
        if dec_id >= 0 {
            table.slots[idx].qpack_dec_stream_id = dec_id;
            let dec_hdr: u8[1] = [0x03];
            h3_flush_uni_stream(target, io.conn_id, dec_id, dec_hdr);
        }
    }

/// Open a connection slot, capture peer/local addresses, init limits/control, and send SETTINGS.
fn h3_conn_table_open(table: H3ConnTable&, io: H3IoTarget, cfg: http3::Http3ListenerConfig,
    now_ms: i64, out_pkt: u8[:]) -> i64 {
        if table.free_list.len == 0 {
            return -1;
        }
        let idx = table.free_list[table.free_list.len - 1];
        table.free_list.pop();
        let max_streams = min(cfg.max_streams, http3::H3_MAX_STREAMS);
        let dec_cap = max(16384, cfg.max_field_section_size as i64);
        let limits = http3::H3FlowLimits {
            max_streams_bidi: max_streams,
            input_window_size: cfg.input_window_size,
            conn_window_size: http3::h3_derive_conn_window_size(max_streams, cfg.input_window_size),
            max_concurrent_streaming_requests: cfg.max_concurrent_streaming_requests,
            max_running_requests: cfg.max_running_requests,
            max_quic_connections: cfg.max_connections,
            num_quic_threads: cfg.num_quic_threads,
        };
        let blocked_cap = min(cfg.qpack_blocked_streams, max_streams);
        table.slots[idx] = H3ConnSlot {
            active: true,
            conn_id: io.conn_id,
            control_stream_id: -1,
            last_activity_ms: now_ms,
            max_streams: max_streams,
            body_bytes_max: 65536,
            field_section_max: cfg.max_field_section_size,
            control_dec: http3_wire::frame_decoder_new(dec_cap),
            limits: limits,
            qpack_encoder_cap: cfg.qpack_encoder_table_capacity,
            qpack_decoder_cap: cfg.qpack_decoder_table_capacity,
            qpack_blocked_streams: blocked_cap,
        };
        // QPACK decoder/encoder/tables initialized per-worker in quic_runtime_loop.
        let _ = silly_quic_provider::provider_conn_addrs(
            io.provider, io.conn_id, table.slots[idx].peer, table.slots[idx].local);
        h3_open_conn_uni_streams(table, idx, io, cfg, blocked_cap, out_pkt);
        table.active_count = table.active_count + 1;
        return idx;
    }

/// Release all active streams, clear slot state, and return the slot to the free list.
fn h3_conn_table_close(table: H3ConnTable&, idx: i64) {
    if idx < 0 || idx >= table.slots.len || !table.slots[idx].active {
        return;
    }
    for i in table.stream_slots.len {
        let st = table.stream_slots[i];
        if st.occupied && st.conn_slot == idx {
            let key = http3::H3StreamKey {
                slot: i,
                slot_generation: st.generation,
            };
            h3_conn_close_stream(table, key);
        }
    }
    table.slots[idx].active = false;
    table.slots[idx].conn_id = 0;
    table.slots[idx].control_stream_id = -1;
    table.slots[idx].qpack_enc_stream_id = -1;
    table.slots[idx].qpack_dec_stream_id = -1;
    table.slots[idx].running_requests = 0;
    table.slots[idx].streaming_requests = 0;
    table.slots[idx].conn_retained_bytes = 0;
    table.slots[idx].conn_credit_owed = 0;
    table.free_list.push(idx);
    if table.active_count > 0 {
        table.active_count = table.active_count - 1;
    }
}

/// Sweep idle connections whose last_activity_ms exceeded idle_timeout_ms.
fn h3_conn_table_sweep_idle(table: H3ConnTable&, target: H3DispatchTarget,
    now_ms: i64, idle_timeout_ms: i64) -> i64 {
        if idle_timeout_ms <= 0 {
            return 0;
        }
        var closed: i64 = 0;
        for i in table.slots.len {
            if table.slots[i].active && (now_ms - table.slots[i].last_activity_ms) >= idle_timeout_ms {
                let conn_id = table.slots[i].conn_id;
                let n = silly_quic_provider::provider_close_conn(
                    target.provider, conn_id, 0, target.out_pkt);
                if n > 0 {
                    let _ = silly_quic::udp_send(
                        target.udp_fd, target.out_pkt[..n], table.slots[i].peer, table.slots[i].local);
                }
                let conn_target = H3DispatchTarget {
                    provider: target.provider,
                    udp_fd: target.udp_fd,
                    peer: table.slots[i].peer,
                    local: table.slots[i].local,
                    out_pkt: target.out_pkt,
                };
                h3_flush_conn_pkts(conn_target, conn_id);
                h3_conn_table_close(table, i);
                closed = closed + 1;
            }
        }
        return closed;
    }
