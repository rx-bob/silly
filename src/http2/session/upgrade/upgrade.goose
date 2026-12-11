namespace silly;

import src.http.core.http_headers;
import src.http2.hpack.hpack;
import src.http2.session.connection;
import src.http2.session.driver;
import src.http2.session.frame_events;
import src.http2.session.requests;
import src.http2.session.responses;
import src.http2.wire.frames;
import src.http2.wire.settings;
import src.observability.status.counters;
import src.server.core.server_options;
import src.server.io.server_io;

enum H2UpgradeResult {
    Fallback,
    Invalid,
    Reserved,
}

const H2C_SWITCH_REPLY = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n";

fn h2c_has_token(value: u8[:], token: u8[:]) -> bool {
    var start = 0;
    for end in value.len + 1 {
        if end < value.len && value[end] != ',' {
            continue;
        }
        if header_name_equal(trim_http_space(value[start..end]), token) {
            return true;
        }
        start = end + 1;
    }
    return false;
}

fn h2c_connection_token(fields: HeaderView[:], token: u8[:]) -> bool {
    for field in fields {
        if header_name_equal(field.name, "connection") && h2c_has_token(field.value, token) {
            return true;
        }
    }
    return false;
}

fn h2c_connection_fields_valid(fields: HeaderView[:]) -> bool {
    for field in fields {
        if !header_name_equal(field.name, "connection") {
            continue;
        }
        var start = 0;
        for end in field.value.len + 1 {
            if end < field.value.len && field.value[end] != ',' {
                continue;
            }
            let token = trim_http_space(field.value[start..end]);
            if token.len > 0 && !valid_header_name(token) {
                return false;
            }
            start = end + 1;
        }
    }
    return true;
}

fn h2c_base64_digit(byte: u8) -> i64 {
    if byte >= 'A' && byte <= 'Z' {
        return byte - 'A';
    }
    if byte >= 'a' && byte <= 'z' {
        return byte - 'a' + 26;
    }
    if byte >= '0' && byte <= '9' {
        return byte - '0' + 52;
    }
    if byte == '-' {
        return 62;
    }
    if byte == '_' {
        return 63;
    }
    return -1;
}

fn h2c_header_settings(value: u8[:], settings: http2_wire::ConnectionSettings&) -> bool {
    // SETTINGS consists of six-byte records, so canonical base64url
    // is naturally unpadded and consists of eight-character groups.
    if value.len % 8 != 0 || value.len / 4 > http2_wire::DEFAULT_MAX_FRAME_BYTES / 3 {
        return false;
    }
    var payload: u8[..16384] = [];
    for group in value.len / 4 {
        var word: i64 = 0;
        for offset in 4 {
            let digit = h2c_base64_digit(value[group * 4 + offset]);
            if digit < 0 {
                return false;
            }
            word = (word << 6) | digit;
        }
        payload.push((word >> 16) as u8);
        payload.push(((word >> 8) & 255) as u8);
        payload.push((word & 255) as u8);
    }
    let result = http2_wire::apply_settings(settings, payload, 0);
    if result.error != http2_wire::FrameError.None {
        return false;
    }
    // The 101 acknowledges the header, not the required first wire SETTINGS.
    settings.peer_settings_ack_pending -= 1;
    return true;
}

fn h2c_request_fields(parsed: ParsedHead, fields: HeaderView[:], decoded: hpack::HpackFields&) -> bool {
    if !h2_add_response_field(decoded, ":method", parsed.method) {
        return false;
    }
    let authority = if parsed.authority.len > 0 {
        parsed.authority
    } else {
        parsed.host
    };
    if !h2_add_response_field(decoded, ":authority", authority) {
        return false;
    }
    if parsed.method != "CONNECT" {
        var path: u8[>..] = [];
        if parsed.target_form == TargetForm.Absolute {
            let prefix = if parsed.target_scheme == TargetScheme.Https {
                8
            } else {
                7
            };
            let target = parsed.target[prefix + parsed.authority.len..];
            if target.len == 0 || target[0] != '/' {
                path.append("/");
            }
            path.append(target);
        } else {
            path.append(parsed.target);
        }
        if !h2_add_response_field(decoded, ":scheme", if parsed.target_scheme == TargetScheme.Https {
                "https"
            } else {
                "http"
            })
            || !h2_add_response_field(decoded, ":path", path) {
            return false;
        }
    }
    for field in fields {
        if header_name_equal(field.name, "host") || header_name_equal(field.name, "connection")
            || header_name_equal(field.name, "upgrade")
            || header_name_equal(field.name, "http2-settings") || header_name_equal(field.name, "keep-alive")
            || header_name_equal(field.name, "proxy-connection") || header_name_equal(field.name, "transfer-encoding")
            || header_name_equal(field.name, "te") || header_name_equal(field.name, "trailer")
            || h2c_connection_token(fields, field.name) {
            continue;
        }
        if !h2_add_response_field(decoded, field.name, trim_http_space(field.value)) {
            return false;
        }
    }
    return h2_request_head(decoded).parsed.result == HeadResult.Complete;
}

struct H2UpgradeHead {
    parsed: ParsedHead,
    fields: HeaderView[:],
}

fn h2c_decode_head(head: H2UpgradeHead, settings: http2_wire::ConnectionSettings&,
    decoded: hpack::HpackFields&) -> H2UpgradeResult {
    let fields = head.fields;
    let parsed = head.parsed;
    var requested = false;
    var settings_count = 0;
    var settings_index = -1;
    for index in fields.len {
        let field = fields[index];
        if header_name_equal(field.name, "upgrade") && h2c_has_token(field.value, "h2c") {
            requested = true;
        }
        if header_name_equal(field.name, "http2-settings") {
            settings_count += 1;
            settings_index = index;
        }
    }
    if !requested {
        return H2UpgradeResult.Fallback;
    }
    if settings_count != 1 || !h2c_connection_fields_valid(fields)
        || !h2c_connection_token(fields, "upgrade")
        || !h2c_connection_token(fields, "http2-settings")
        || !h2c_header_settings(trim_http_space(fields[settings_index].value), settings) {
        return H2UpgradeResult.Invalid;
    }
    if !h2c_request_fields(parsed, fields, decoded) {
        return H2UpgradeResult.Invalid;
    }
    return H2UpgradeResult.Reserved;
}

fn h2c_init_session(session: H2ConnectionState&, connection: Connection&,
    settings: http2_wire::ConnectionSettings) {
    session = H2ConnectionState {
        generation: connection.generation,
        limits: connection.http2_limits,
        settings: settings,
        streams: H2StreamConnection {
            slot: connection.slot,
            generation: connection.generation,
            max_streams: connection.http2_limits.max_streams,
            initial_send: settings.initial_window_size,
            ..
        },
        endpoint_cache: connection.endpoint_cache,
        ..
    };
}

fn h2c_reserve<D>(owner: H2OwnerStorage&, connection: Connection&, buffers: ConnectionBuffers,
    options: ServerOptions, head: H2UpgradeHead, driver: D&) -> H2UpgradeResult {
    if !connection.h2_allowed || !connection.allow_h2c_upgrade || connection.tls_provider != 0
        || connection.draining || head.parsed.http_minor != 1 || head.parsed.framing != BodyFraming.None
        || find_header(head.fields, "upgrade") < 0 {
        return H2UpgradeResult.Fallback;
    }
    var settings = http2_wire::ConnectionSettings {
    };
    var decoded = hpack::HpackFields {
    };
    let result = h2c_decode_head(head, settings, decoded);
    if result != H2UpgradeResult.Reserved {
        return result;
    }
    if connection.slot < 0 || connection.slot >= owner.connections.len
        || owner.streams.free_slots.len == 0 {
        return H2UpgradeResult.Fallback;
    }
    let session .= owner.connections[connection.slot];
    if session.generation != 0 {
        return H2UpgradeResult.Fallback;
    }
    h2c_init_session(session, connection, settings);
    let key = h2_stream_open(owner.streams, session.streams, connection.slot, connection.generation, 1);
    if key.slot < 0 {
        session.generation = 0;
        return H2UpgradeResult.Fallback;
    }
    let request .= owner.requests[key.slot];
    reset_h2_request_slot(request);
    status_h2_from_header(buffers.hooks.status_source, connection, key, true);
    status_timing_phase(buffers.hooks.status_source, key.slot, true, key.slot_generation, 1, StatusPhaseSample {
            phase: 2,
            ..
        });
    request.headers = decoded;
    if request.timing.len > 0 && connection.timing.len > 0 {
        request.timing[0] = connection.timing[0];
        request.timing[0].body_ms = request.timing[0].head_ms;
    }
    if !h2_prepare_request(request, connection, options, driver) {
        h2_stream_release(owner.streams, session.streams, key);
        session.generation = 0;
        return H2UpgradeResult.Invalid;
    }
    session.acted_stream_id = 1;
    h2_track_open(session, key);
    h2_observe_lease(owner, session, connection, key, buffers.hooks);
    h2_stream_end(owner.streams, session.streams, key, true);
    connection.completion_pending = false;
    connection.h2_upgrading = true;
    connection.phase = ConnectionPhase.Writing;
    connection.head_bytes = H2C_SWITCH_REPLY.len;
    connection.head_sent = 0;
    connection.body_bytes = 0;
    connection.body_sent = 0;
    return H2UpgradeResult.Reserved;
}

fn h2c_commit<D, H, E, O>(owner: H2OwnerStorage&, connection: Connection&, turn: H2Turn&, driver: D&) {
    let session .= owner.connections[connection.slot];
    if !connection.h2_upgrading || connection.phase != ConnectionPhase.Reading
        || connection.input_bytes != http2_wire::HTTP2_PREFACE.len + 1 {
        return;
    }
    let key = h2_stream_find(owner.streams, connection.slot, connection.generation, 1);
    if key.slot < 0 {
        h2_close_connection(owner, connection, driver, turn.hooks, O);
        return;
    }
    connection.h2_upgrading = false;
    connection.h2_active = true;
    connection.phase = ConnectionPhase.Reading;
    connection.input_bytes = 0;
    connection.active_ms = turn.now;
    h2_queue_initial_settings(session);
    let request .= owner.requests[key.slot];
    if !h2_dispatch_request(owner, session, key, turn, driver,
        request.admission.streamed && driver_streaming(driver), H, E, O) {
        h2_reset_request(owner, session, 1, 1, driver, turn.hooks, O);
    }
}

fn h2c_progress<D, H, E, O>(owner: H2OwnerStorage&, connection: Connection&, turn: H2Turn&, driver: D&) {
    if (turn.events & (silly_transport::CLOSED | silly_transport::ERROR)) != 0 {
        h2_close_connection(owner, connection, driver, turn.hooks, O);
        return;
    }
    if connection.phase == ConnectionPhase.Writing {
        var cursor = WireCursor {
            prefix_sent: connection.head_sent,
            ..
        };
        let result = write_wire(connection.socket, cursor, WireParts {
                prefix: H2C_SWITCH_REPLY,
                ..
            },
            turn.options.work_bytes_per_turn);
        connection.head_sent = cursor.prefix_sent;
        if result.count > 0 {
            connection.active_ms = turn.now;
        }
        if result.status == WireStatus.Complete {
            connection.phase = ConnectionPhase.Reading;
            connection.input_bytes = 1;
            connection.active_ms = turn.now;
            sync_connection_phase(connection, turn.now);
        } else if result.status == WireStatus.Failed || result.status == WireStatus.InvalidState {
            h2_close_connection(owner, connection, driver, turn.hooks, O);
        }
        return;
    }
    if connection.staged_read == connection.staged_bytes {
        let result = connection_read(connection, turn.staging);
        if result.status == silly_transport::IoStatus.Ready {
            connection.staged_read = 0;
            connection.staged_bytes = result.count;
            connection.staged_ms = turn.now;
            if result.count > 0 {
                connection.active_ms = turn.now;
            }
        } else if result.status != silly_transport::IoStatus.WouldBlock
            && result.status != silly_transport::IoStatus.Interrupted {
            h2_close_connection(owner, connection, driver, turn.hooks, O);
            return;
        }
    }
    while connection.staged_read < connection.staged_bytes {
        let offset = connection.input_bytes - 1;
        if turn.staging[connection.staged_read] != http2_wire::HTTP2_PREFACE[offset] {
            h2_close_connection(owner, connection, driver, turn.hooks, O);
            return;
        }
        connection.input_bytes += 1;
        connection.staged_read += 1;
        if connection.input_bytes - 1 == http2_wire::HTTP2_PREFACE.len {
            h2c_commit(owner, connection, turn, driver, H, E, O);
            return;
        }
    }
}
