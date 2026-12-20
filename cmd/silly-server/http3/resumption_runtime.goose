namespace standalone;

import quic from "../../../packages/quic";
import silly from "../../..";

import http3.conns;
import quic.provider;
import silly.src.http3.resumption.ticket;

struct H3ResumptionState {
    ring: http3::Http3TicketKeyRing = http3::Http3TicketKeyRing {
    },
    policy: http3::Http3ResumptionPolicy = http3::Http3ResumptionPolicy {
    },
    scope_digest: u8[32] = [0; 32],
    last_tick_ms: i64 = 0,
    store_file: bool = false,
    ticket_path: u8[..256] = [],
    service_uid: i64 = 0,
}

fn h3_load_ticket_file(
    path: const u8[:],
    service_uid: i64,
    lifetime_s: i64,
    ring: http3::Http3TicketKeyRing&,
) -> bool {
    if path.len == 0 {
        return false;
    }
    var buf: u8[16385] = [0; 16385];
    let n = silly_ticket_file_read(path, buf, service_uid);
    if n <= 0 {
        silly_ticket_file_cleanse(buf);
        return false;
    }
    let lms = if lifetime_s > 0 {
        lifetime_s * 1000
    } else {
        3600000
    };
    http3::h3_ticket_ring_init(ring, lms);
    var rec = TicketFileRecord {
    };
    var pos: i64 = 0;
    while pos < n && ring.count < 8 {
        var end = pos;
        while end < n && buf[end] != '\n' {
            end = end + 1;
        }
        var start = pos;
        while start < end && (buf[start] == ' ' || buf[start] == '-') {
            start = start + 1;
        }
        if start < end && buf[start] != '#' {
            let _ = ticket_file_field(buf, start, end, rec);
            if rec.seen[0] && rec.seen[3] && rec.key_length >= 64 {
                let idx = ring.count;
                ring.keys[idx].active = true;
                for j in 16 {
                    ring.keys[idx].name[j] = buf[rec.name_start + j];
                }
                for j in 32 {
                    ring.keys[idx].cipher[j] = buf[rec.key_start + j];
                    ring.keys[idx].mac[j] = buf[rec.key_start + 32 + j];
                }
                ring.keys[idx].start_ms = if rec.not_before >= 0 {
                    rec.not_before * 1000
                } else {
                    0
                };
                ring.keys[idx].issue_end_ms = if rec.not_after >= 0 {
                    rec.not_after * 1000
                } else {
                    lms
                };
                ring.keys[idx].accept_end_ms = ring.keys[idx].issue_end_ms;
                ring.count = idx + 1;
                rec = TicketFileRecord {
                };
            }
        }
        pos = end + 1;
    }
    silly_ticket_file_cleanse(buf);
    return ring.count > 0;
}

fn h3_pack_u64_le(buf: u8[:], off: i64, val: i64) {
    var v = val as u64;
    for i in 8 {
        buf[off + i] = (v & 0xff) as u8;
        v = v >> 8;
    }
}

fn h3_pack_ticket_ring(ring: http3::Http3TicketKeyRing, out_buf: u8[:]) -> i64 {
    let count = if ring.count > 8 {
        8
    } else if ring.count < 0 {
        0
    } else {
        ring.count
    };
    for i in count {
        let base = i * 104;
        for j in 16 {
            out_buf[base + j] = ring.keys[i].name[j];
        }
        for j in 32 {
            out_buf[base + 16 + j] = ring.keys[i].cipher[j];
            out_buf[base + 48 + j] = ring.keys[i].mac[j];
        }
        h3_pack_u64_le(out_buf, base + 80, ring.keys[i].start_ms);
        h3_pack_u64_le(out_buf, base + 88, ring.keys[i].issue_end_ms);
        h3_pack_u64_le(out_buf, base + 96, ring.keys[i].accept_end_ms);
    }
    return count;
}

fn h3_mix_digest_bytes(digest: u8[:], data: const u8[:], seed: i64) {
    var h = (seed as u64) ^ 0x9e3779b97f4a7c15;
    for i in data.len {
        h = (h ^ data[i]) * 0x100000001b3;
        let idx = (i + seed) % 32;
        digest[idx] = digest[idx] ^ ((h ^ (h >> 32)) as u8);
    }
    digest[seed % 32] = digest[seed % 32] ^ ((data.len & 0xff) as u8);
}

fn h3_compute_scope_digest(
    address: const u8[:],
    port: i64,
    cert_path: const u8[:],
    key_path: const u8[:],
    policy: http3::Http3ResumptionPolicy,
    out_digest: u8[:],
) {
    for i in 32 {
        out_digest[i] = ((i * 37 + 17) & 0xff) as u8;
    }
    h3_mix_digest_bytes(out_digest, address, 1);
    var pbuf: u8[8] = [0; 8];
    h3_pack_u64_le(pbuf, 0, port);
    h3_mix_digest_bytes(out_digest, pbuf, 5);
    h3_mix_digest_bytes(out_digest, cert_path, 9);
    h3_mix_digest_bytes(out_digest, key_path, 13);
    var fbuf: u8[16] = [0; 16];
    fbuf[0] = if policy.enabled {
        1
    } else {
        0
    };
    fbuf[1] = if policy.allow_early_data {
        1
    } else {
        0
    };
    fbuf[2] = (policy.max_tickets & 0xff) as u8;
    h3_pack_u64_le(fbuf, 3, policy.ticket_lifetime_s & 0xffffffffff);
    h3_mix_digest_bytes(out_digest, fbuf, 19);
}

fn h3_rotate_ring_random(ring: http3::Http3TicketKeyRing&, now_ms: i64) -> bool {
    var name: u8[16] = [0; 16];
    var cipher: u8[32] = [0; 32];
    var mac: u8[32] = [0; 32];
    let ok = silly_quic::c_rand_bytes(name) == 0
        && silly_quic::c_rand_bytes(cipher) == 0
        && silly_quic::c_rand_bytes(mac) == 0;
    let rotated = if ok {
        http3::h3_ticket_ring_rotate(ring, name, cipher, mac, now_ms)
    } else {
        false
    };
    for i in 16 {
        name[i] = 0;
    }
    for i in 32 {
        cipher[i] = 0;
        mac[i] = 0;
    }
    return rotated;
}

fn h3_push_ticket_keys(
    provider: silly_quic_provider::QuicEngineVtable,
    ring: http3::Http3TicketKeyRing,
    scope_digest: const u8[:],
) {
    var packed: u8[832] = [0; 832];
    let count = h3_pack_ticket_ring(ring, packed);
    let _ = silly_quic_provider::provider_set_ticket_keys(
        provider, packed[0..count * 104], count, scope_digest);
    for i in 832 {
        packed[i] = 0;
    }
}

fn h3_resumption_init_shared(
    lifetime_s: i64,
    now_ms: i64,
    out_keys: u8[:],
    out_count: i64&,
) {
    var ring = http3::Http3TicketKeyRing {
    };
    let lms = if lifetime_s > 0 {
        lifetime_s * 1000
    } else {
        3600000
    };
    http3::h3_ticket_ring_init(ring, lms);
    let _ = h3_rotate_ring_random(ring, now_ms);
    out_count = h3_pack_ticket_ring(ring, out_keys);
    http3::h3_ticket_ring_zero(ring);
}

fn h3_unpack_u64_le(buf: const u8[:], off: i64) -> i64 {
    var v: u64 = 0;
    var i = 7;
    while i >= 0 {
        v = (v << 8) | buf[off + i];
        i = i - 1;
    }
    return v as i64;
}

fn h3_unpack_ticket_ring(keys_buf: const u8[:], count: i64, lifetime_s: i64, ring: http3::Http3TicketKeyRing&) {
    let lms = if lifetime_s > 0 {
        lifetime_s * 1000
    } else {
        3600000
    };
    http3::h3_ticket_ring_init(ring, lms);
    let n = if count > 8 {
        8
    } else if count < 0 {
        0
    } else {
        count
    };
    for i in n {
        let base = i * 104;
        ring.keys[i].active = true;
        for j in 16 {
            ring.keys[i].name[j] = keys_buf[base + j];
        }
        for j in 32 {
            ring.keys[i].cipher[j] = keys_buf[base + 16 + j];
            ring.keys[i].mac[j] = keys_buf[base + 48 + j];
        }
        ring.keys[i].start_ms = h3_unpack_u64_le(keys_buf, base + 80);
        ring.keys[i].issue_end_ms = h3_unpack_u64_le(keys_buf, base + 88);
        ring.keys[i].accept_end_ms = h3_unpack_u64_le(keys_buf, base + 96);
    }
    ring.count = n;
    if n > 0 {
        ring.current_start_ms = ring.keys[0].start_ms;
    }
}

struct H3ResumptionSeedSpec {
    address: const u8[:],
    port: i64,
    cert_path: const u8[:],
    key_path: const u8[:],
    policy: http3::Http3ResumptionPolicy,
    store_file: bool = false,
    ticket_path: const u8[:] = "",
    service_uid: i64 = 0,
}

struct H3SharedTicketSeed {
    keys: u8[832] = [0; 832],
    count: i64 = 0,
    scope_digest: u8[32] = [0; 32],
}

fn h3_resumption_worker_seed(spec: H3ResumptionSeedSpec) -> H3SharedTicketSeed {
    var seed = H3SharedTicketSeed {
    };
    h3_compute_scope_digest(
        spec.address, spec.port, spec.cert_path, spec.key_path, spec.policy, seed.scope_digest);
    if spec.policy.enabled {
        if spec.store_file {
            var ring = http3::Http3TicketKeyRing {
            };
            if h3_load_ticket_file(spec.ticket_path, spec.service_uid, spec.policy.ticket_lifetime_s, ring) {
                seed.count = h3_pack_ticket_ring(ring, seed.keys);
                http3::h3_ticket_ring_zero(ring);
                return seed;
            }
        }
        h3_resumption_init_shared(
            spec.policy.ticket_lifetime_s, silly_transport::monotonic_ms().count,
            seed.keys, seed.count);
    }
    return seed;
}

fn h3_resumption_zero_seed(seed: H3SharedTicketSeed&) {
    for ki in 832 {
        seed.keys[ki] = 0;
    }
}

fn h3_resumption_setup(
    provider: silly_quic_provider::QuicEngineVtable,
    policy: http3::Http3ResumptionPolicy,
    initial_keys: const u8[:],
    initial_key_count: i64,
    scope_digest: const u8[:],
    now_ms: i64,
) -> H3ResumptionState {
    let _ = silly_quic_provider::provider_set_resumption_policy(
        provider,
        if policy.enabled {
            1
        } else {
            0
        },
        if policy.allow_early_data {
            1
        } else {
            0
        },
        policy.max_tickets,
        policy.ticket_lifetime_s,
    );
    var state = H3ResumptionState {
        policy: policy,
        last_tick_ms: now_ms,
    };
    for i in 32 {
        state.scope_digest[i] = scope_digest[i];
    }
    if policy.enabled {
        h3_unpack_ticket_ring(initial_keys, initial_key_count, policy.ticket_lifetime_s, state.ring);
        h3_push_ticket_keys(provider, state.ring, state.scope_digest);
    }
    return state;
}

fn h3_classify_0rtt_request(table: H3ConnTable&, key: http3::H3StreamKey) {
    if !table.stream_slots[key.slot].received_in_0rtt {
        return;
    }
    let mlen = table.stream_slots[key.slot].req_method_len;
    let verdict = http3::h3_early_data_classify_method(
        table.resumption_policy,
        table.stream_slots[key.slot].req_method[0..mlen],
        true,
    );
    if verdict == http3::H3EarlyDataVerdict.Reject425 {
        table.stream_slots[key.slot].early_rejected_425 = true;
    }
}

fn h3_resumption_tick(
    state: H3ResumptionState&,
    provider: silly_quic_provider::QuicEngineVtable,
    now_ms: i64,
) {
    if !state.policy.enabled {
        return;
    }
    let interval = if state.store_file {
        1000
    } else {
        500
    };
    if now_ms - state.last_tick_ms < interval {
        return;
    }
    state.last_tick_ms = now_ms;
    if state.store_file {
        if h3_load_ticket_file(
            state.ticket_path[..], state.service_uid, state.policy.ticket_lifetime_s, state.ring) {
                h3_push_ticket_keys(provider, state.ring, state.scope_digest);
            }
        return;
    }
    if http3::h3_ticket_ring_rotation_due(state.ring, now_ms) {
        if h3_rotate_ring_random(state.ring, now_ms) {
            h3_push_ticket_keys(provider, state.ring, state.scope_digest);
        }
    }
}
