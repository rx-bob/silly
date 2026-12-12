namespace silly;

import src.observability.access_log.types;
import src.policy.response_policy_types;
import src.server.proxy_protocol.types;

enum ConnectionPhase {
    Free,
    ProxyHeader,
    Handshake,
    Closing,
    Reading,
    ReadingBody,
    Continue,
    Writing,
    Executing,
    Tunnel,
}

struct Connection {
    listener_id: i64 = 0,
    accepted_ms: i64 = 0,
    turn_ms: i64 = -1,
    staged_ms: i64 = -1,
    timing: TimingFacts[:] = EMPTY_TIMING_FACTS,
    timing_pending: bool = false,
    timing_head_bytes: i64 = 0,
    timing_cap: i64 = 0,
    h2_allowed: bool = false,
    allow_h2c_upgrade: bool = false,
    h2_upgrading: bool = false,
    h2_detecting: bool = false,
    h2_active: bool = false,
    http2_limits: Http2Limits = Http2Limits {
    },
    tls_provider: i64 = 0,
    tls_session: i64 = 0,
    tls_protocol: i64 = 0,
    tls_scope_guard: bool = false,
    tls_failure_code: i64 = 0,
    tls_want: i32 = 0,
    tls_operation: i32 = 0,
    tls_write_len: i64 = 0,
    tls_write_identity: i64 = 0,
    tls_write_frozen_len: i64 = 0,
    tls_write_start: i64 = 0,
    tls_ready: bool = false,
    socket: silly_transport::Descriptor = silly_transport::Descriptor {
    },
    client_addr: PeerAddress = PeerAddress {
    },
    actual_peer_addr: PeerAddress = PeerAddress {
    },
    dst_addr: PeerAddress = PeerAddress {
    },
    endpoint_cache: EndpointCache = EndpointCache {
    },
    generation: u64 = 0,
    poll_generation: u64 = 0,
    request_generation: u64 = 1,
    slot: i64 = -1,
    tunnel_slot: i64 = -1,
    execution_lane: i64 = -1,
    execution_deadline: i64 = -1,
    phase: ConnectionPhase = ConnectionPhase.Free,
    scan: HeadScan = HeadScan {
    },
    input_bytes: i64 = 0,
    request_bytes: i64 = 0,
    streamed_input: bool = false,
    stream_dispatch_pending: bool = false,
    staged_bytes: i64 = 0,
    staged_read: i64 = 0,
    received_bytes: i64 = 0,
    http_minor: i32 = 1,
    close_after_reply: bool = true,
    reader: BodyReader = BodyReader {
    },
    head_bytes: i64 = 0,
    body_bytes: i64 = 0,
    head_sent: i64 = 0,
    terminal_bytes: i64 = 0,
    terminal_sent: i64 = 0,
    body_sent: i64 = 0,
    active_ms: i64 = 0,
    phase_started_ms: i64 = 0,
    timed_phase: ConnectionPhase = ConnectionPhase.Free,
    draining: bool = false,
    completion: CompletionData = CompletionData {
    },
    host_selection: HostSelection = HostSelection {
    },
    completion_pending: bool = false,
    response_started: bool = false,
    access_payload_bytes: i64 = 0,
    access_started_us: i64 = -1,
    access_method_bytes: i64 = 0,
    access_line_bytes: i64 = 0,
    access_authority_start: i64 = 0,
    access_authority_bytes: i64 = 0,
    access_header_count: i64 = 0,
    access_selection: AccessLogSelection = AccessLogSelection {
    },
    access_peer: u8[..64] = [],
    access_timestamp: u8[..64] = [],
    first_request_failure: u8[..40] = [],
    response_policy: FlatResponsePolicyState = FlatResponsePolicyState {
    },
    rewrite_leaf: i64 = -1,
    rewrite_failed: bool = false,
    informational_bytes: u8[:] = EMPTY_INFORMATIONAL_STORAGE,
    informational: InformationalOutput = InformationalOutput {
    },
}

fn release_connection(connection: Connection&) {
    if connection.phase == ConnectionPhase.Executing {
        connection.completion.execution = ExecutionOutcome.Abandoned;
    }
    if connection.tls_session != 0 {
        let session = connection.tls_session;
        connection.tls_session = 0;
        silly_transport::silly_native_tls_release(connection.tls_provider, session);
    }
    connection.tls_scope_guard = false;
    connection.h2_active = false;
    connection.h2_detecting = false;
    connection.h2_allowed = false;
    connection.h2_upgrading = false;
    silly_transport::close(connection.socket);
    connection.tunnel_slot = -1;
    connection.phase = ConnectionPhase.Free;
}

fn available_connection(connections: Connection[:]) -> i64 {
    for index in connections.len {
        if connections[index].phase == ConnectionPhase.Free && connections[index].generation < 0xffffffffffffffff {
            return index;
        }
    }
    return -1;
}

fn reset_connection(connection: Connection&) {
    if connection.request_generation == 0xffffffffffffffff {
        release_connection(connection);
        return;
    }
    let next = Connection {
        listener_id: connection.listener_id,
        accepted_ms: connection.accepted_ms,
        h2_allowed: connection.h2_allowed,
        allow_h2c_upgrade: connection.allow_h2c_upgrade,
        http2_limits: connection.http2_limits,
        tls_provider: connection.tls_provider,
        tls_session: connection.tls_session,
        tls_protocol: connection.tls_protocol,
        tls_scope_guard: connection.tls_scope_guard,
        socket: connection.socket,
        client_addr: connection.client_addr,
        actual_peer_addr: connection.actual_peer_addr,
        dst_addr: connection.dst_addr,
        endpoint_cache: connection.endpoint_cache,
        generation: connection.generation,
        request_generation: connection.request_generation + 1,
        slot: connection.slot,
        phase: ConnectionPhase.Reading,
        staged_bytes: connection.staged_bytes,
        staged_read: connection.staged_read,
        active_ms: connection.active_ms,
        ..
    };
    let staged_ms = connection.staged_ms;
    let timing = connection.timing;
    reset_timing(timing);
    connection = next;
    connection.staged_ms = staged_ms;
    connection.timing = timing;
}

fn request_persistent(fields: HeaderView[:], minor: i32) -> bool {
    var keep = minor == 1;
    var close = false;
    for field in fields {
        if !header_name_equal(field.name, "Connection") {
            continue;
        }
        var start: i64 = 0;
        for end in field.value.len + 1 {
            if end < field.value.len && field.value[end] != ',' {
                continue;
            }
            let token = trim_http_space(field.value[start..end]);
            if token.len != 0 {
                if !valid_header_name(token) || header_name_equal(token, "close") {
                    close = true;
                }
                if header_name_equal(token, "keep-alive") {
                    keep = true;
                }
            }
            start = end + 1;
        }
    }
    return keep && !close;
}

fn owner_ready_event(connection: Connection&, events: i32) -> i32 {
    return if connection.phase != ConnectionPhase.Free && connection.poll_generation == connection.generation {
        events
    } else {
        0
    };
}
