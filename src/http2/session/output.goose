namespace silly;

import src.http2.session.streams;
import src.http2.session.windows;
import src.http2.wire.frames;
import src.policy.throttle_response.throttle_h2;
import src.policy.throttle_response.throttle_types;
import src.tunnel.tunnel_h2;
import src.tunnel.tunnel_types;

const H2_FRAME_PAYLOAD = 16384;

struct H2WriteOffer {
    bytes: u8[H2_FRAME_PAYLOAD + 9] = [0; H2_FRAME_PAYLOAD + 9],
    length: i64 = 0,
    sent: i64 = 0,
    payload_sent: i64 = 0,
    data: bool = false,
    informational: bool = false,
    stream: H2StreamKey = H2StreamKey {
    },
    end_stream: bool = false,
}

fn h2_offer_empty(offer: H2WriteOffer&) -> bool {
    return offer.sent == offer.length;
}

fn h2_offer_start(offer: H2WriteOffer&, kind: u8, flags: u8, id: i64, payload: u8[:]) -> bool {
    if !h2_offer_empty(offer) || payload.len > H2_FRAME_PAYLOAD || id < 0 || id > H2_MAX_CREDIT {
        return false;
    }
    offer.length = payload.len + 9;
    offer.sent = 0;
    offer.payload_sent = 0;
    offer.data = kind == 0;
    offer.informational = false;
    offer.end_stream = (flags & 1) != 0;
    offer.stream = H2StreamKey {
    };
    let encoded = http2_wire::encode_frame_header_bytes(offer.bytes[..9], http2_wire::FrameHeader {
        payload_bytes: payload.len,
        kind: kind,
        flags: flags,
        stream_id: id,
    });
    if encoded != http2_wire::FrameError.None {
        offer.length = 0;
        return false;
    }
    for index in payload.len {
        offer.bytes[9 + index] = payload[index];
    }
    return true;
}

fn h2_offer_data(offer: H2WriteOffer&, connection: H2Window&, stream: H2StreamSlot&,
    payload: u8[:], end_stream: bool) -> bool {
        if stream.phase == H2StreamPhase.Free || stream.phase == H2StreamPhase.HalfClosedLocal
            || !h2_offer_empty(offer) || payload.len > H2_FRAME_PAYLOAD
            || !h2_reserve_data(connection, stream.window, payload.len) {
                return false;
        }
        let started = h2_offer_start(offer, 0, if end_stream {
            1
        } else {
            0
        }, stream.key.stream_id, payload);
        assert(started);
        offer.stream = stream.key;
        return true;
    }

fn h2_offer_tunnel_data(offer: H2WriteOffer&, connection: H2Window&, stream: H2StreamSlot&,
    ring: TunnelRing&, amount: i64, end_stream: bool) -> bool {
        if stream.phase == H2StreamPhase.Free || stream.phase == H2StreamPhase.HalfClosedLocal
            || !h2_offer_empty(offer) || amount < 0 || amount > H2_FRAME_PAYLOAD
            || amount > tunnel_ring_len(ring) || !h2_reserve_data(connection, stream.window, amount) {
                return false;
        }
        let flags: u8 = if end_stream {
            1
        } else {
            0
        };
        let started = h2_offer_start(offer, 0, flags, stream.key.stream_id, "");
        assert(started);
        let encoded = http2_wire::encode_frame_header_bytes(offer.bytes[..9], http2_wire::FrameHeader {
            payload_bytes: amount,
            kind: 0,
            flags: flags,
            stream_id: stream.key.stream_id,
        });
        assert(encoded == http2_wire::FrameError.None);
        let first = tunnel_ring_readable_first(ring);
        let first_len = min(first.len, amount);
        for index in first_len {
            offer.bytes[9 + index] = first[index];
        }
        let second_len = amount - first_len;
        if second_len > 0 {
            let second = tunnel_ring_readable_second(ring);
            for index in second_len {
                offer.bytes[9 + first_len + index] = second[index];
            }
        }
        offer.length = amount + 9;
        offer.stream = stream.key;
        tunnel_ring_consume(ring, amount);
        return true;
    }

fn h2_offer_progress(offer: H2WriteOffer&, count: i64) -> i64 {
    if count < 0 || count > offer.length - offer.sent {
        return -1;
    }
    offer.sent += count;
    let before = offer.payload_sent;
    if offer.data {
        offer.payload_sent = max(0, offer.sent - 9);
    }
    return offer.payload_sent - before;
}

fn h2_schedule_slot(owner: H2OwnerStorage&, session: H2ConnectionState&, index: i64,
    throttle: ThrottleSlot[:] = EMPTY_THROTTLE_SLOTS, now: i64 = -1) -> bool {
        let stream .= owner.streams.slots[index];
        let request .= owner.requests[index];
        if request.informational.scheduled < request.informational.used {
            return h2_schedule_informational(session, request.informational, stream.key,
                h2_informational_payload(owner, index));
        }
        let head_end = request.header_block.len - request.terminal_bytes;
        if !request.header_started || request.header_sent < head_end {
            return h2_schedule_response_head(session, request, stream.key, head_end);
        }
        if stream.mode == H2StreamMode.Tunnel {
            return h2_tunnel_schedule_slot(owner, session, stream);
        }
        if request.timing_pending && request.output_finished && request.response_sent == request.response_count {
            h2_freeze_timing(request, session.settings.max_header_list_size);
            if request.terminal_bytes == 0 {
                let started = h2_offer_start(session.offer, 1, 5, stream.key.stream_id, "");
                if started {
                    session.offer.stream = stream.key;
                }
                return started;
            }
        }
        if request.terminal_bytes > 0 && request.output_finished && request.response_sent == request.response_count {
            return h2_schedule_trailer_block(session, request, stream.key, head_end);
        }
        let credit = h2_data_credit(session.window, stream.window, request.response_count - request.response_sent,
            min(session.settings.max_frame_size, H2_FRAME_PAYLOAD));
        let amount = if credit > 0 {
            h2_throttle_data_limit(throttle, stream.key, credit, now)
        } else {
            0
        };
        if amount <= 0 {
            if request.stream_output && request.output_finished && request.response_sent == request.response_count {
                return h2_offer_data(session.offer, session.window, stream, "", true);
            }
            return false;
        }
        let payload = h2_response_payload(owner, index);
        let start = request.response_sent - request.response_base;
        let offered = h2_offer_data(session.offer, session.window, stream,
            payload[start..start + amount],
            request.output_finished && request.terminal_bytes == 0
            && !request.timing_pending
            && request.response_sent + amount == request.response_count);
        if offered {
            h2_throttle_consume(throttle, stream.key, amount);
        }
        return offered;
    }

fn h2_schedule_response_head(session: H2ConnectionState&, request: H2RequestSlot&,
    key: H2StreamKey, head_end: i64) -> bool {
        let first = !request.header_started;
        let amount = min(min(session.settings.max_frame_size, H2_FRAME_PAYLOAD),
            head_end - request.header_sent);
        let end = request.header_sent + amount == head_end;
        var flags: u8 = if end {
            4
        } else {
            0
        };
        if first && request.output_finished && request.response_count == 0 && request.terminal_bytes == 0
            && !request.timing_pending {
                flags |= 1;
        }
        if !h2_offer_start(session.offer, if first {
            1
        } else {
            9
        }, flags, key.stream_id,
            request.header_block[request.header_sent..request.header_sent + amount]) {
                return false;
            }
        session.offer.stream = key;
        session.offer.end_stream = end && request.output_finished
            && request.response_count == 0 && request.terminal_bytes == 0
            && !request.timing_pending;
        request.header_started = true;
        request.header_sent += amount;
        session.output_continuation = if end {
            H2StreamKey {
            }
        } else {
            key
        };
        return true;
    }

fn h2_schedule_trailer_block(session: H2ConnectionState&, request: H2RequestSlot&,
    key: H2StreamKey, head_end: i64) -> bool {
        let first = request.header_sent == head_end;
        if first && request.terminal_header_list > session.settings.max_header_list_size {
            h2_fail(session, 11);
            return false;
        }
        let amount = min(min(session.settings.max_frame_size, H2_FRAME_PAYLOAD),
            request.header_block.len - request.header_sent);
        let end = request.header_sent + amount == request.header_block.len;
        var flags: u8 = if end {
            4
        } else {
            0
        };
        if first {
            flags |= 1;
        }
        if !h2_offer_start(session.offer, if first {
            1
        } else {
            9
        }, flags,
            key.stream_id, request.header_block[request.header_sent..request.header_sent + amount]) {
                return false;
            }
        session.offer.stream = key;
        session.offer.end_stream = end;
        request.header_sent += amount;
        session.output_continuation = if end {
            H2StreamKey {
            }
        } else {
            key
        };
        return true;
    }

fn h2_schedule_informational(session: H2ConnectionState&, target: InformationalOutput&, key: H2StreamKey,
    bytes: u8[:]) -> bool {
        let block_end = target.ends[target.block_index];
        let first = target.block_index == 0 && target.scheduled == 0
            || target.block_index > 0 && target.scheduled == target.ends[target.block_index - 1];
        let amount = min(min(session.settings.max_frame_size, H2_FRAME_PAYLOAD), block_end - target.scheduled);
        let end = target.scheduled + amount == block_end;
        if !h2_offer_start(session.offer, if first {
            1
        } else {
            9
        },
            if end {
                4
            } else {
                0
            }, key.stream_id, bytes[target.scheduled..target.scheduled + amount]) {
                return false;
            }
        session.offer.stream = key;
        session.offer.informational = true;
        target.scheduled += amount;
        if end {
            target.block_index += 1;
        }
        session.output_continuation = if end {
            H2StreamKey {
            }
        } else {
            key
        };
        return true;
    }

fn h2_output_ready(owner: H2OwnerStorage&, session: H2ConnectionState&,
    throttle: ThrottleSlot[:] = EMPTY_THROTTLE_SLOTS, now: i64 = -1) -> bool {
        return session.failed || !h2_offer_empty(session.offer) || session.control_count > 0
            || session.drain_phase == H2DrainPhase.AnnouncementPending
            || session.drain_phase == H2DrainPhase.FinalPending
            || session.output_continuation.slot >= 0
            || h2_throttle_session_has_ready(owner, session, throttle, now)
            || h2_credit_ready(owner, session);
    }

fn h2_schedule_output(owner: H2OwnerStorage&, session: H2ConnectionState&,
    throttle: ThrottleSlot[:] = EMPTY_THROTTLE_SLOTS, now: i64 = -1) -> bool {
        if !h2_offer_empty(session.offer) {
            return true;
        }
        if session.output_continuation.slot >= 0 {
            if !h2_stream_current(owner.streams, session.output_continuation) {
                h2_fail(session, 2);
                return false;
            }
            return h2_schedule_slot(owner, session, session.output_continuation.slot, throttle, now);
        }
        if h2_next_control(owner, session) {
            return true;
        }
        if session.failed {
            return false;
        }
        if h2_next_credit(owner, session) {
            return true;
        }
        var idx: i64 = 0;
        while idx < session.ready_keys.len {
            let key = session.ready_keys[idx];
            if !h2_stream_current(owner.streams, key) {
                h2_remove_key(session.ready_keys, key);
                continue;
            }
            if !h2_throttle_stream_can_send(throttle, key, owner.requests[key.slot], now) {
                idx += 1;
                continue;
            }
            h2_remove_key(session.ready_keys, key);
            if h2_slot_ready(owner, session, key.slot)
                && h2_schedule_slot(owner, session, key.slot, throttle, now) {
                    return true;
            }
        }
        return false;
    }
