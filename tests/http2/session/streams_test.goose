namespace h2_streams_test;

import quill from "../../../vendors/quill";
import silly from "../../..";

fn::main() {
    var owner = silly::H2StreamOwner {
    };
    var slots: silly::H2StreamSlot[2] = [silly::H2StreamSlot {
        }; 2];
    silly::h2_stream_owner_init(owner, slots);
    var connection = silly::H2StreamConnection {
    };
    let first = silly::h2_stream_open(owner, connection, 1, 1, 1);
    let second = silly::h2_stream_open(owner, connection, 1, 1, 3);
    assert(owner.active == 2);
    assert(silly::h2_stream_current(owner, first));
    assert(!silly::h2_stream_end(owner, connection, second, true));
    assert(silly::h2_stream_end(owner, connection, second, false));
    assert(silly::h2_stream_current(owner, first));
    let third = silly::h2_stream_open(owner, connection, 1, 1, 5);
    assert(third.slot == second.slot);
    assert(!silly::h2_stream_release(owner, connection, second));
    assert(silly::h2_stream_release(owner, connection, third));
    assert(silly::h2_stream_release(owner, connection, first));
    assert(owner.active == 0);
    assert(connection.highest == 5);
    var replacement = silly::H2StreamConnection {
    };
    let new_key = silly::h2_stream_open(owner, replacement, 1, 2, 1);
    assert(silly::h2_stream_current(owner, new_key));
    assert(!silly::h2_stream_release(owner, replacement, first));
    assert(silly::h2_stream_release(owner, replacement, new_key));

    h2_streams_test::default_limits();
    h2_streams_test::custom_limits();
    h2_streams_test::listener_policy();
    h2_streams_test::clock_boundary();
}

fn default_limits() {
    var options = silly::ServerOptions {
        protocols: silly::ListenerProtocols.Http1AndHttp2 {
        },
        ..
    };
    assert(silly::valid_server_options(options));
    assert(silly::server_http2_stream_capacity(options) == 2);
    assert(silly::server_http2_input_window_capacity(options) == silly::H2_INITIAL_CREDIT);
    let defaults = silly::protocol_http2_limits(options.protocols);
    assert(defaults.graceful_shutdown_timeout_ms == 0);
    assert(defaults.dos_delay_ms == 100);
    assert(silly::protocol_allow_h2c_upgrade(options.protocols));
    assert(silly::protocol_http2_limits(silly::ListenerProtocols.Http1).graceful_shutdown_timeout_ms == 0);
    assert(!silly::protocol_allow_h2c_upgrade(silly::ListenerProtocols.Http1));
    options.buffer_bytes_max = 280 * 1024 * 1024;
    assert(!silly::valid_server_options(options));
    options.protocols = silly::ListenerProtocols.Http1;
    assert(silly::valid_server_options(options));
    assert(!silly::server_http2_enabled(options));

}

fn custom_limits() {
    var sizing = silly::ServerOptions {
        protocols: silly::ListenerProtocols.Http1,
        limits: silly::Limits {
            body_bytes_max: 4096,
            ..
        },
        connections_max: 1,
        accepts_per_turn: 1,
        ..
    };
    sizing.listener_protocols[0] = silly::ListenerProtocols.Http1AndHttp2 {
        allow_h2c_upgrade: false,
        limits: silly::Http2Limits {
            max_streams: 4,
            max_running_requests: 4,
            max_streaming_requests: 3,
            input_window_bytes: 131072,
            graceful_shutdown_timeout_ms: 5000,
            dos_delay_ms: 0,
            ..
        },
    };
    sizing.listener_protocols[1] = silly::ListenerProtocols.Http1AndHttp2 {
        limits: silly::Http2Limits {
            max_streams: 7,
            input_window_bytes: 2097152,
            ..
        },
    };
    assert(silly::server_http2_stream_capacity(sizing) == 7);
    assert(silly::server_http2_input_window_capacity(sizing) == 2097152);
    assert(silly::server_http2_request_bytes(sizing) == 2097152);
    assert(silly::protocol_http2_limits(sizing.listener_protocols[0]).max_running_requests == 4);
    let exact = sizing.limits.head_bytes_max + sizing.response_head_bytes_max
        + sizing.limits.output_bytes_max + sizing.limits.body_bytes_max
        + silly::server_read_bytes(sizing) + silly::RESPONSE_TRAILER_OWNER_BYTES
        + silly::INFORMATIONAL_OWNER_DESCRIPTOR_BYTES + silly::TIMING_OWNER_DESCRIPTOR_BYTES
        + silly::h2_buffer_bytes(sizing);
    sizing.buffer_bytes_max = exact;
    assert(silly::valid_server_options(sizing));
    sizing.buffer_bytes_max = exact - 1;
    assert(!silly::valid_server_options(sizing));
    h2_streams_test::invalid_intervals(sizing, exact);
    h2_streams_test::large_reservation(sizing);
}

fn listener_policy() {
    var options = silly::ServerOptions {
        protocols: silly::ListenerProtocols.Http1,
        ..
    };
    options.listener_protocols[0] = silly::ListenerProtocols.Http1AndHttp2 {
        allow_h2c_upgrade: false,
        limits: silly::Http2Limits {
            max_running_requests: 4,
            graceful_shutdown_timeout_ms: 5000,
            dos_delay_ms: 0,
            ..
        },
    };
    options.listener_protocols[1] = silly::ListenerProtocols.Http1AndHttp2 {
        limits: silly::Http2Limits {
            ..
        },
    };
    assert(silly::protocol_http2_limits(options.listener_protocols[0]).graceful_shutdown_timeout_ms == 5000);
    assert(silly::protocol_http2_limits(options.listener_protocols[1]).graceful_shutdown_timeout_ms == 0);
    assert(!silly::protocol_allow_h2c_upgrade(options.listener_protocols[0]));
    assert(silly::protocol_allow_h2c_upgrade(options.listener_protocols[1]));
}

fn clock_boundary() {
    assert(!silly::checked_buffer_add(0x7fffffffffffffff, 1).ok);
    assert(!silly::checked_buffer_mul(0x7fffffffffffffff, 2).ok);
    assert(silly::timeout_remaining(0x7fffffffffffffff, 0x7ffffffffffffffa, 10) == 5);
    assert(silly::timeout_elapsed(0x7fffffffffffffff, 0, 10));
}

fn invalid_intervals(sizing: silly::ServerOptions, exact: i64) {
    var invalid = sizing;
    invalid.buffer_bytes_max = exact;
    invalid.listener_protocols[0] = silly::ListenerProtocols.Http1AndHttp2 {
        limits: silly::Http2Limits {
            max_streams: 257,
            ..
        },
    };
    assert(!silly::valid_server_options(invalid));

    var invalid_interval = sizing;
    invalid_interval.buffer_bytes_max = exact;
    invalid_interval.listener_protocols[0] = silly::ListenerProtocols.Http1AndHttp2 {
        limits: silly::Http2Limits {
            graceful_shutdown_timeout_ms: -1,
            ..
        },
    };
    assert(!silly::valid_server_options(invalid_interval));
    invalid_interval.listener_protocols[0] = silly::ListenerProtocols.Http1AndHttp2 {
        limits: silly::Http2Limits {
            dos_delay_ms: -1,
            ..
        },
    };
    assert(!silly::valid_server_options(invalid_interval));
}

fn large_reservation(sizing: silly::ServerOptions) {
    var large = sizing;
    large.listener_protocols[0] = silly::ListenerProtocols.Http1AndHttp2 {
        limits: silly::Http2Limits {
            max_streams: 100,
            max_running_requests: 100,
            max_streaming_requests: 1,
            input_window_bytes: 16 * 1024 * 1024,
            ..
        },
    };
    large.listener_protocols[1] = silly::ListenerProtocols.Http1;
    large.limits.body_bytes_max = 16 * 1024 * 1024;
    large.buffer_bytes_max = silly::server_required_buffer_bytes(large).bytes;
    assert(silly::valid_server_options(large));
}
