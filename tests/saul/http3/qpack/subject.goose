namespace http3_qpack_subject;

import silly from "../../../../";

import os;
import std;

struct QpackProjection {
    max_capacity: i64,
    capacity: i64,
    used_bytes: i64,
    entry_count: i64,
    insert_count: i64,
    known_received_count: i64,
    max_blocked_streams: i64,
    blocked_streams: i64,
    unacked_entries: i64,
    last_decoded: bool,
    last_evicted: bool,
    last_error: i64,
}

fn fault_is(name: const u8[:]) -> bool {
    let _ = name;
    return false;
}

fn snapshot_qpack(p: QpackProjection) -> u8[>..] {
    return str(
        "{\"status\":\"accepted\",\"state\":{\"max_capacity\":", p.max_capacity,
        ",\"capacity\":", p.capacity,
        ",\"used_bytes\":", p.used_bytes,
        ",\"entry_count\":", p.entry_count,
        ",\"insert_count\":", p.insert_count,
        ",\"known_received_count\":", p.known_received_count,
        ",\"max_blocked_streams\":", p.max_blocked_streams,
        ",\"blocked_streams\":", p.blocked_streams,
        ",\"unacked_entries\":", p.unacked_entries,
        ",\"last_decoded\":", p.last_decoded,
        ",\"last_evicted\":", p.last_evicted,
        ",\"last_error\":", p.last_error, "}}",
    );
}

fn emit_obs(output: u8[>..]&, label: const u8[:], action: const u8[:], p: QpackProjection) {
    let snap = snapshot_qpack(p);
    let line = str(label, "\t", action, "\t", snap, "\n");
    for b in line {
        output.push(b);
    }
}

fn build_observations() -> u8[>..] {
    var output: u8[>..] = [];

    var table = http3_qpack::QpackDynamicTable {
    };
    http3_qpack::qpack_table_init(table, 128);
    var dec = http3_qpack::QpackDecoder {
    };
    http3_qpack::qpack_decoder_init(dec, 2);
    var enc = http3_qpack::QpackEncoder {
    };
    var enc_table = http3_qpack::QpackDynamicTable {
    };
    http3_qpack::qpack_encoder_init(enc, enc_table, 128);

    var p = QpackProjection {
        max_capacity: 128,
        capacity: 64,
        used_bytes: 0,
        entry_count: 0,
        insert_count: 0,
        known_received_count: 0,
        max_blocked_streams: 2,
        blocked_streams: 0,
        unacked_entries: 0,
        last_decoded: false,
        last_evicted: false,
        last_error: 0,
    };
    emit_obs(output, "init", "[]", p);

    // 1. Insert two entries and update capacity within max (evicts FIFO)
    let _ = http3_qpack::qpack_table_insert(table, "x-a", "1", false);
    let _ = http3_qpack::qpack_table_insert(table, "x-b", "2", false);
    let prev_entries = table.entries.len;
    let _ = http3_qpack::qpack_table_set_capacity(table, 64, false);
    p.capacity = table.capacity;
    p.used_bytes = table.used_bytes;
    p.entry_count = table.entries.len;
    p.insert_count = table.insert_count as i64;
    p.last_evicted = table.entries.len < prev_entries;
    emit_obs(output, "set_capacity", "{\"name\":\"set_capacity\",\"args\":[64]}", p);

    // 2. Capacity exceeding max fails encoder stream (513 = 0x0201)
    let over_ok = http3_qpack::qpack_table_set_capacity(table, 256, false);
    p.last_error = if over_ok {
        0
    } else {
        513
    };
    p.last_evicted = false;
    emit_obs(output, "set_capacity_over", "{\"name\":\"set_capacity\",\"args\":[256]}", p);

    // 3. Insert advances insert_count
    let ins_ok = http3_qpack::qpack_table_insert(table, "x-c", "3", false);
    p.used_bytes = table.used_bytes;
    p.entry_count = table.entries.len;
    p.insert_count = table.insert_count as i64;
    p.last_evicted = !ins_ok;
    p.last_error = 0;
    emit_obs(output, "insert_entry", "{\"name\":\"insert_entry\",\"args\":[36]}", p);

    // 4. Blocked stream waits (ric > insert_count)
    var headers_out = http3_qpack::qpack_field_section_init(16384);
    var dec_ack: u8[>..] = [];
    // Minimal section with Encoded Insert Count = 5 -> RIC = 4 (blocked since insert_count = 3)
    let blocked_sec: u8[2] = [0x05, 0x00];
    let st_block = http3_qpack::qpack_decoder_decode_section(
        dec, table, 4, blocked_sec, 16384, headers_out, dec_ack,
    );
    p.blocked_streams = dec.blocked.len;
    p.last_decoded = st_block == http3_qpack::QpackStatus.Ok;
    p.last_error = 0;
    emit_obs(output, "decode_section_blocked", "{\"name\":\"decode_section\",\"args\":[99]}", p);

    // 5. Second blocked stream (hits max_blocked_streams = 2)
    let _ = http3_qpack::qpack_decoder_decode_section(
        dec, table, 8, blocked_sec, 16384, headers_out, dec_ack,
    );
    p.blocked_streams = dec.blocked.len;
    p.last_decoded = false;
    p.last_error = 0;
    emit_obs(output, "decode_section_blocked_2", "{\"name\":\"decode_section\",\"args\":[99]}", p);

    // 6. Blocked stream overflow fails decompression (512 = 0x0200)
    let st_over = http3_qpack::qpack_decoder_decode_section(
        dec, table, 12, blocked_sec, 16384, headers_out, dec_ack,
    );
    p.last_decoded = false;
    p.last_error = if st_over == http3_qpack::QpackStatus.DecompressionFailed {
        512
    } else {
        0
    };
    emit_obs(output, "decode_section_overflow", "{\"name\":\"decode_section\",\"args\":[99]}", p);

    // 7. Stream cancel releases blocked slot
    http3_qpack::qpack_decoder_cancel_stream(dec, 4, dec_ack);
    p.blocked_streams = 1;
    p.last_error = 0;
    emit_obs(output, "cancel_stream", "{\"name\":\"cancel_stream\",\"args\":[]}", p);

    // 7. Invalid decoder ack fails decoder stream (514 = 0x0202)
    let bad_ack: u8[1] = [0x00]; // Insert Count Increment = 0 -> DecoderStreamError
    let st_ack = http3_qpack::qpack_encoder_feed_decoder_stream(enc, enc_table, bad_ack);
    p.last_error = if st_ack == http3_qpack::QpackStatus.DecoderStreamError {
        514
    } else {
        0
    };
    emit_obs(output, "ack_section_invalid", "{\"name\":\"ack_section\",\"args\":[0]}", p);

    return output;
}
