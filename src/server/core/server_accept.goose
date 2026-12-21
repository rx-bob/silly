namespace silly;

import std;

import src.observability.server_timing.timing;
import src.observability.status.counters;
import src.observability.status.snapshot;
import src.runtime.lifecycle.lifecycle_types;
import src.server.connection.connection;
import src.server.connection.server_errors;
import src.server.core.server_http2_options;
import src.server.core.server_options;

struct AcceptedSocket {
    index: i64,
    descriptor: silly_transport::Descriptor,
    now: i64,
    listener_id: i64 = 0,
}

fn handshake_slot_available(connections: Connection[:], limit: i64) -> bool {
    var used: i64 = 0;
    for &connection in connections {
        if connection.phase == ConnectionPhase.Handshake || connection.phase == ConnectionPhase.ProxyHeader {
            used += 1;
        }
    }
    return used < limit;
}

fn accept_connections(connections: Connection[:], listener: silly_transport::Descriptor,
    options: ServerOptions, now: i64, status: StatusSource? = null, listener_id: i64 = 0) -> silly_transport::IoResult {
        var accepted_count: i64 = 0;
        for attempt in options.accepts_per_turn {
            let index = available_connection(connections);
            if index < 0 {
                break;
            }
            let result = silly_transport::accept(listener);
            if result.status != silly_transport::IoStatus.Ready {
                return silly_transport::IoResult {
                    status: result.status,
                    error: result.error,
                    count: accepted_count,
                    ..
                };
            }
            accepted_count += 1;
            install_accepted_connection(connections, AcceptedSocket {
                index: index,
                descriptor: result.descriptor,
                now: now,
                listener_id: listener_id,
            }, options, status);
        }
        return silly_transport::IoResult {
            status: silly_transport::IoStatus.Ready,
            count: accepted_count,
            ..
        };
    }

fn accept_connections_with_hooks(connections: Connection[:], listener: silly_transport::Descriptor,
    options: ServerOptions, now: i64, hooks: HookState&, listener_id: i64 = 0) -> silly_transport::IoResult {
        var accepted_count: i64 = 0;
        for attempt in options.accepts_per_turn {
            let index = available_connection(connections);
            if index < 0 {
                break;
            }
            let result = silly_transport::accept(listener);
            if result.status != silly_transport::IoStatus.Ready {
                return silly_transport::IoResult {
                    status: result.status,
                    error: result.error,
                    count: accepted_count,
                    ..
                };
            }
            accepted_count += 1;
            hooks.next_connection_id += 1;
            if index < hooks.access_telemetry.len {
                hooks.access_telemetry[index].connection_id = hooks.next_connection_id as i64;
                hooks.access_telemetry[index].tls = AccessTlsTelemetry {
                };
            }
            install_accepted_connection(connections, AcceptedSocket {
                index: index,
                descriptor: result.descriptor,
                now: now,
                listener_id: listener_id,
            }, options, hooks.status_source);
        }
        return silly_transport::IoResult {
            status: silly_transport::IoStatus.Ready,
            count: accepted_count,
            ..
        };
    }

fn install_accepted_connection(connections: Connection[:], accepted: AcceptedSocket,
    options: ServerOptions, status: StatusSource?) {
        let index = accepted.index;
        let descriptor = accepted.descriptor;
        let now = accepted.now;
        let listener_id = accepted.listener_id;
        let provider = listener_tls_provider_for(options, listener_id);
        let tls_ctx = listener_tls_context_for(options, listener_id);
        let proxy_enabled = listener_proxy_protocol_enabled(options, listener_id);
        let protocols = listener_protocols_for(options, listener_id);
        if (provider != 0 || proxy_enabled) && !handshake_slot_available(connections, options.handshakes_max) {
            status_failed_handshake(status);
            handshake_failure(error_destination(options), "capacity", 0);
            var excess = descriptor;
            silly_transport::close(excess);
            return;
        }
        var session: i64 = 0;
        if provider != 0 && !proxy_enabled {
            session = silly_transport::create_tls_session(provider, tls_ctx, descriptor.fd);
            if session == 0 {
                status_failed_handshake(status);
                handshake_failure(error_destination(options), "session_create", 0);
                var failed = descriptor;
                silly_transport::close(failed);
                return;
            }
        }
        let timing = connections[index].timing;
        reset_timing(timing);
        let phase = if proxy_enabled {
            ConnectionPhase.ProxyHeader
        } else if session == 0 {
            ConnectionPhase.Reading
        } else {
            ConnectionPhase.Handshake
        };
        connections[index] = Connection {
            listener_id: listener_id,
            accepted_ms: now,
            h2_allowed: h2_listener(protocols),
            allow_h2c_upgrade: protocol_allow_h2c_upgrade(protocols),
            h2_detecting: h2_listener(protocols) && provider == 0,
            http2_limits: protocol_http2_limits(protocols),
            tls_provider: provider,
            tls_session: session,
            socket: descriptor,
            endpoint_cache: EndpointCache {
                socket: descriptor,
            },
            generation: connections[index].generation + 1,
            phase: phase,
            active_ms: now,
            ..
        };
        connections[index].timing = timing;
        if !proxy_enabled && session == 0 {
            status_plain_setup(status, now);
        }
    }

fn accept_listener_step(storage: ServerStorage&, options: ServerOptions, listener: silly_transport::Descriptor,
    draining: bool, now: i64) -> ServerResult {
        if !draining && (storage.events[0] & (silly_transport::CLOSED | silly_transport::ERROR)) != 0 {
            return ServerResult {
                ok: false,
                error: ServerError.Listen,
                message: "listener failed",
                ..
            };
        }
        if !draining && (storage.events[0] & silly_transport::READ) != 0 {
            let accepted = accept_connections_with_hooks(storage.connections, listener, options, now, storage.hooks);
            if accepted.status != silly_transport::IoStatus.Ready
                && accepted.status != silly_transport::IoStatus.WouldBlock
                && accepted.status != silly_transport::IoStatus.Interrupted {
                    return ServerResult {
                        ok: false,
                        error: ServerError.Accept,
                        message: "accept failed",
                        system_error: accepted.error,
                    };
            }
        }
        return ServerResult {
            ok: true,
            ..
        };
    }
