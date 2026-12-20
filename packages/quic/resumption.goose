namespace silly_quic;

struct QuicStreamTarget {
    conn_id: i64,
    stream_id: i64,
    fin: bool,
}

extern fn c_engine_set_resumption_policy(
    handle: i64,
    enabled: i64,
    allow_early_data: i64,
    max_tickets: i64,
    lifetime_s: i64,
) -> i64 = "silly_quic_engine_set_resumption_policy";

extern fn c_engine_set_ticket_keys(
    handle: i64,
    keys_bytes: const u8[:],
    key_count: i64,
    scope_digest: const u8[:],
) -> i64 = "silly_quic_engine_set_ticket_keys";

extern fn c_engine_set_migration_policy(
    handle: i64,
    active_migration_enabled: i64,
    active_cid_limit: i64,
) -> i64 = "silly_quic_engine_set_migration_policy";

extern fn c_engine_initiate_key_update(
    handle: i64,
    conn_id: i64,
) -> i64 = "silly_quic_engine_initiate_key_update";

extern fn c_engine_write_pkt_path(
    handle: i64,
    conn_id: i64,
    out_pkt: u8[:],
    out_path: u8[:],
) -> i64 = "silly_quic_engine_write_pkt_path";

extern fn c_engine_write_stream_path(
    handle: i64,
    meta: i64[:],
    data: const u8[:],
    out_pkt: u8[:],
    out_path: u8[:],
) -> i64 = "silly_quic_engine_write_stream_path";

extern fn c_engine_write_stream_chunk_path(
    handle: i64,
    meta: i64[:],
    data: const u8[:],
    out_pkt: u8[:],
    out_path: u8[:],
) -> i64 = "silly_quic_engine_write_stream_chunk_path";

/// Configure TLS session resumption and 0-RTT early-data policy on the engine.
fn engine_set_resumption_policy(
    handle: i64,
    enabled: i64,
    allow_early_data: i64,
    max_tickets: i64,
    lifetime_s: i64,
) -> i64 {
    return c_engine_set_resumption_policy(handle, enabled, allow_early_data, max_tickets, lifetime_s);
}

/// Install session ticket encryption/decryption keys and scope digest on the engine.
fn engine_set_ticket_keys(
    handle: i64,
    keys_bytes: const u8[:],
    key_count: i64,
    scope_digest: const u8[:],
) -> i64 {
    return c_engine_set_ticket_keys(handle, keys_bytes, key_count, scope_digest);
}

/// Configure active connection migration and active_connection_id_limit on the engine.
fn engine_set_migration_policy(
    handle: i64,
    active_migration_enabled: i64,
    active_cid_limit: i64,
) -> i64 {
    return c_engine_set_migration_policy(handle, active_migration_enabled, active_cid_limit);
}

/// Initiate a QUIC 1-RTT key phase update on an established connection.
fn engine_initiate_key_update(handle: i64, conn_id: i64) -> i64 {
    return c_engine_initiate_key_update(handle, conn_id);
}

/// Write a QUIC packet and encode the 40-byte [peer20 | local20] path addresses.
fn engine_write_pkt_path(
    handle: i64,
    conn_id: i64,
    out_pkt: u8[:],
    out_path: u8[:],
) -> i64 {
    return c_engine_write_pkt_path(handle, conn_id, out_pkt, out_path);
}

/// Write a QUIC stream packet and encode the 40-byte [peer20 | local20] path addresses.
fn engine_write_stream_path(
    handle: i64,
    target: QuicStreamTarget,
    data: const u8[:],
    out_pkt: u8[:],
    out_path: u8[:],
) -> i64 {
    var fin_i64: i64 = 0;
    if target.fin {
        fin_i64 = 1;
    }
    let meta: i64[3] = [target.conn_id, target.stream_id, fin_i64];
    return c_engine_write_stream_path(handle, meta, data, out_pkt, out_path);
}

/// Write a QUIC stream chunk and encode the 40-byte [peer20 | local20] path addresses.
fn engine_write_stream_chunk_path(
    handle: i64,
    target: QuicStreamTarget,
    data: const u8[:],
    out_pkt: u8[:],
    out_meta: i64[:],
    out_path: u8[:],
) -> i64 {
    var fin_i64: i64 = 0;
    if target.fin {
        fin_i64 = 1;
    }
    let meta: i64[4] = [target.conn_id, target.stream_id, fin_i64, 0];
    let n: i64 = c_engine_write_stream_chunk_path(handle, meta, data, out_pkt, out_path);
    out_meta[0] = meta[2];
    out_meta[1] = meta[3];
    return n;
}
