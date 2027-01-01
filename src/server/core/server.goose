namespace silly;

import quill from "../../../vendors/quill";

import std;

import src.http.response.response_identity;
import src.http2.session.connection;
import src.http2.session.driver;
import src.observability.status.counters;
import src.observability.status.options;
import src.observability.status.snapshot;
import src.observability.status.types;
import src.policy.throttle_response.throttle_router;
import src.policy.throttle_response.throttle_types;
import src.server.connection.connection;
import src.server.connection.server_errors;
import src.server.core.server_access_log;
import src.server.core.server_loop;
import src.server.core.server_observer;
import src.server.core.server_options;
import src.server.io.server_buffers;
import src.tunnel.connect.connect_dialer;
import src.tunnel.tunnel_slots;
import src.tunnel.tunnel_types;

fn run_server<H>(options: ServerOptions, listener: silly_transport::Descriptor,
    wake: silly_transport::Descriptor) -> ServerResult {
        return run_server_with_errors(options, listener, wake, H, default_response_error);
    }

fn run_server_with_errors<H, E>(options: ServerOptions, listener: silly_transport::Descriptor,
    wake: silly_transport::Descriptor) -> ServerResult {
        var driver = NoState {
        };
        return run_server_state_with_errors(options, listener, wake, driver, E) {
            state,
            ctx =>
                if ctx.request.method != "GET" {
                    empty_reply(ctx, 501);
            } else {
                H(ctx);
            }
        };
    }

fn run_server_state<D, H>(options: ServerOptions, listener: silly_transport::Descriptor,
    wake: silly_transport::Descriptor, driver: D&) -> ServerResult {
        return run_server_state_with_errors(options, listener, wake, driver, default_response_error, H);
    }

fn run_server_state_with_errors<D, E, H>(options: ServerOptions, listener: silly_transport::Descriptor,
    wake: silly_transport::Descriptor, driver: D&) -> ServerResult {
        return run_server_state_with_observer(options, listener, wake, driver, E, H, no_server_observer);
    }

fn run_server_state_with_observer<D, E, H, O>(options: ServerOptions, listener: silly_transport::Descriptor,
    wake: silly_transport::Descriptor, driver: D&) -> ServerResult {
        var resolved = options;
        let outer = !resolved.log_resolved;
        let owned = resolve_server_log(resolved);
        let result = run_server_resolved_state_with_observer(resolved, listener, wake, driver, E, H, O);
        finish_server_log(resolved, result, outer, owned);
        return result;
    }

fn run_server_resolved_state_with_observer<D, E, H, O>(options: ServerOptions, listener: silly_transport::Descriptor,
    wake: silly_transport::Descriptor, driver: D&) -> ServerResult {
        var owned_listener = listener;
        var owned_wake = wake;
        let tls_fit = silly_transport::silly_native_tls_inventory_fits(
            server_tls_provider(options), options.connections_max);
        if options.error_log_system_error != 0 || !valid_server_options(options)
            || tls_fit == 0 || listener.fd < 0 || wake.fd < 0 || listener.fd == wake.fd {
                silly_transport::close(owned_listener);
                if owned_wake.fd != listener.fd {
                    silly_transport::close(owned_wake);
                }
                return startup_server_options_failure(options);
        }
        var resolved = options;
        let access = prepare_direct_access(resolved, driver);
        defer close_local_access_registry(options.access_log_registry == 0, resolved.access_log_registry);
        if !access.ok {
            silly_transport::close(owned_listener);
            silly_transport::close(owned_wake);
            return access;
        }
        var hooks = HookState {
        };
        observe_server(driver, hooks, ServerEvent.Start, O);
        if hooks.failure != HookResult.Ok {
            observe_server(driver, hooks, ServerEvent.Stop, O);
            silly_transport::close(owned_listener);
            silly_transport::close(owned_wake);
            return hook_server_result(hooks);
        }
        return run_server_storage(resolved, owned_listener, owned_wake, driver, hooks, E, H, O);
    }

fn run_server_storage<D, E, H, O>(options: ServerOptions, listener: silly_transport::Descriptor,
    wake: silly_transport::Descriptor, driver: D&, hooks: HookState&) -> ServerResult {
        fn drive_loop(storage: ServerStorage&, settings: ServerOptions, incoming: silly_transport::Descriptor,
            control: silly_transport::Descriptor, state: D&) -> ServerResult {
                return server_loop(storage, settings, incoming, control, state, H, E, O);
            }
        return run_server_storage_loop(options, listener, wake, driver, hooks, E, H, O, drive_loop);
    }

fn run_server_storage_loop<D, E, H, O, Loop>(options: ServerOptions, listener: silly_transport::Descriptor,
    wake: silly_transport::Descriptor, driver: D&, hooks: HookState&) -> ServerResult {
        var listeners: silly_transport::Descriptor[1] = [listener];
        fn single_loop(storage: ServerStorage&, settings: ServerOptions, incoming: silly_transport::Descriptor[:],
            control: silly_transport::Descriptor, state: D&) -> ServerResult {
                return Loop(storage, settings, incoming[0], control, state);
            }
        return run_server_storage_set_loop(options, listeners, wake, driver, hooks, E, H, O, single_loop);
    }

fn run_server_storage_set_loop<D, E, H, O, Loop>(options: ServerOptions,
    listeners: silly_transport::Descriptor[:], wake: silly_transport::Descriptor,
    driver: D&, hooks: HookState&) -> ServerResult {
        return run_owned_server_storage_set_loop(options, listeners, wake, driver, hooks, O, Loop);
    }

fn run_owned_server_storage_set_loop<D, O, Loop>(options: ServerOptions, listeners: silly_transport::Descriptor[:],
    wake: silly_transport::Descriptor, driver: D&, hooks: HookState&) -> ServerResult {
        if !server_http2_enabled(options) {
            h2_observe_storage(options, 0, 0, 0, 0);
            var empty = H2OwnerStorage {
            };
            return run_owner_status_storage(options, listeners, wake, driver, hooks, empty, O, Loop);
        }
        let h2_connections_count = options.connections_max;
        let h2_stream_count = server_http2_stream_capacity(options);
        var h2_connections: H2ConnectionState[..] = [..h2_connections_count];
        h2_connections.resize(h2_connections_count, H2ConnectionState {
        });
        var h2_requests: H2RequestSlot[..] = [..h2_stream_count];
        h2_requests.resize(h2_stream_count, H2RequestSlot {
        });
        let timing_count = if options.server_timing_enabled {
            h2_stream_count
        } else {
            0
        };
        var timing: TimingFacts[..] = [..timing_count];
        timing.resize(timing_count, TimingFacts {
        });
        observe_timing_storage(options, true, timing.len);
        for index in timing_count {
            h2_requests[index].timing = timing[index..index + 1];
        }
        let h2_request_count = h2_stream_count * server_http2_request_bytes(options);
        var h2_request: u8[..] = [..h2_request_count];
        h2_request.resize(h2_request_count, 0);
        let h2_response_count = h2_stream_count * max(options.limits.output_bytes_max, CONTINUATION_CHUNK_BYTES);
        var h2_response: u8[..] = [..h2_response_count];
        h2_response.resize(h2_response_count, 0);
        let h2_informational_count = h2_stream_count * server_h2_informational_capacity(options);
        var h2_informational: u8[..] = [..h2_informational_count];
        h2_informational.resize(h2_informational_count, 0);
        var h2_stream_slots: H2StreamSlot[..] = [..h2_stream_count];
        h2_stream_slots.resize(h2_stream_count, H2StreamSlot {
        });
        var h2_stream_owner = H2StreamOwner {
        };
        h2_stream_owner_init(h2_stream_owner, h2_stream_slots);
        h2_observe_storage(options, h2_connections_count, h2_stream_count, h2_request_count, h2_response_count);
        var http2 = H2OwnerStorage {
            connections: h2_connections,
            requests: h2_requests,
            request_payload: h2_request,
            response_payload: h2_response,
            informational_payload: h2_informational,
            test_observations: if options.http2_test_observations {
                128
            } else {
                0
            },
            streams: copy(h2_stream_owner),
            ..
        };
        return run_owner_status_storage(options, listeners, wake, driver, hooks, http2, O, Loop);
    }

fn init_owned_tunnels(tunnels: TunnelStorage&, tunnel_slots: TunnelSlot[:], tunnel_rings: u8[:],
    io_timeout_ms: i64) {
        tunnel_bind_storage(tunnel_slots, tunnel_rings);
        tunnels = TunnelStorage {
            slots: tunnel_slots,
            ring_bytes: tunnel_rings,
            io_timeout_ms: io_timeout_ms,
        };
    }

fn owner_has_telemetry<D>(access: AccessLogPlan, driver: D&) -> bool {
    return access.declarations.len > 0 && ((access.fields & ACCESS_CAP_ANY_TELEMETRY) != 0
        || ((access.fields & ACCESS_FIELD_U) != 0 && driver_basic_auth_enabled(driver)));
}

fn run_owned_http1_storage<D, O, Loop>(options: ServerOptions, listeners: silly_transport::Descriptor[:],
    wake: silly_transport::Descriptor, driver: D&, hooks: HookState&, http2: H2OwnerStorage) -> ServerResult {
        let access = driver_access_plan(driver);
        let has_telem = owner_has_telemetry(access, driver);
        var access_telemetry: AccessTelemetry[..] = [..owner_telemetry_count(has_telem, options.connections_max)];
        var h2_access_telemetry: AccessTelemetry[..] = [..owner_telemetry_count(has_telem, http2.requests.len)];
        init_owner_telemetry(access_telemetry, h2_access_telemetry);
        var access_render_bytes: u8[..] = [..access.formats.len * ACCESS_LOG_RECORD_MAX];
        access_render_bytes.resize(access_render_bytes.cap, 0);
        let header_slots = access_header_slots(options, access.fields);
        var access_headers: HeaderField[..] = [..options.connections_max * header_slots];
        access_headers.resize(access_headers.cap, default<HeaderField>());
        let connection_count = options.connections_max;
        var connections: Connection[..] = [..connection_count];
        connections.resize(connection_count, default<Connection>());
        var timing: TimingFacts[..] = [..owner_timing_count(options)];
        timing.resize(timing.cap, default<TimingFacts>());
        bind_owner_timing(connections, timing, options);
        var input: u8[..] = [..connection_count * options.limits.head_bytes_max];
        var informational: u8[..] = [..connection_count * server_h1_informational_capacity(options)];
        var head: u8[..] = [..connection_count * options.response_head_bytes_max];
        var body: u8[..] = [..connection_count * options.limits.output_bytes_max];
        init_zero_buffers(input, head, body);
        var request: u8[..] = [..connection_count * options.limits.body_bytes_max];
        var staging: u8[..] = [..connection_count * server_read_bytes(options)];
        init_zero_buffers(informational, request, staging);
        let tunnel_slots_count = tunnel_poll_slots(options.tunnel);
        var tunnel_slots: TunnelSlot[..] = [..tunnel_slots_count];
        var tunnel_rings: u8[..] = [..tunnel_slots_count * 2 * TUNNEL_RING_CAP];
        var tunnels = default<TunnelStorage>();
        init_tunnel_arrays(tunnels, tunnel_slots, tunnel_rings, options.tunnel.io_timeout_ms);
        var connect_slots: ConnectDialSlot[..] = [..min(tunnel_slots_count, 32)];
        var connect_resolver: AsyncResolver[..] = [..owner_telemetry_count(tunnel_slots_count > 0, 1)];
        let tunnel_base = connection_count + listeners.len + 1;
        let extra_connect_poll = connect_poll_extra_slots(connect_slots.cap, tunnel_base + tunnel_slots_count);
        var fds: i32[..] = [..min(silly_transport::POLL_MAX, tunnel_base + tunnel_slots_count + extra_connect_poll)];
        var interests: i32[..] = [..fds.cap];
        var events: i32[..] = [..fds.cap];
        init_connect_dialer(tunnels, connect_slots, connect_resolver,
            tunnel_base + tunnel_slots_count, extra_connect_poll);
        init_poll_arrays(fds, interests, events);
        var serving_hooks = hooks;
        bind_access_hooks(serving_hooks, input, access_headers, access_render_bytes, access_telemetry,
            h2_access_telemetry);
        serving_hooks.access_head_stride = options.limits.head_bytes_max;
        serving_hooks.access_header_stride = header_slots;
        var storage = ServerStorage {
            connections: connections,
            informational: informational,
            input: input,
            head: head,
            body: body,
            request: request,
            staging: staging,
            fds: fds,
            interests: interests,
            events: events,
            hooks: serving_hooks,
            access_headers: access_headers,
            access_header_slots: header_slots,
            tunnel_poll_base: tunnel_base,
            tunnels: tunnels,
            http2: copy(http2),
            ..
        };
        storage.http2.tunnels .= storage.tunnels;
        return run_owner_loop(storage, options, listeners, wake, driver, O, Loop);
    }

fn init_owner_telemetry(a: AccessTelemetry[..]&, b: AccessTelemetry[..]&) {
    a.resize(a.cap, default<AccessTelemetry>());
    b.resize(b.cap, default<AccessTelemetry>());
}

fn init_zero_buffers(a: u8[..]&, b: u8[..]&, c: u8[..]&) {
    a.resize(a.cap, 0);
    b.resize(b.cap, 0);
    c.resize(c.cap, 0);
}

fn init_tunnel_arrays(tunnels: TunnelStorage&, tunnel_slots: TunnelSlot[..]&,
    tunnel_rings: u8[..]&, io_timeout_ms: i64) {
        tunnel_slots.resize(tunnel_slots.cap, default<TunnelSlot>());
        tunnel_rings.resize(tunnel_rings.cap, 0);
        init_owned_tunnels(tunnels, tunnel_slots, tunnel_rings, io_timeout_ms);
    }

fn init_connect_dialer(tunnels: TunnelStorage&, connect_slots: ConnectDialSlot[..]&,
    connect_resolver: AsyncResolver[..]&, dialer_poll_base: i64, extra_connect_poll: i64) {
        connect_slots.resize(connect_slots.cap, default<ConnectDialSlot>());
        connect_resolver.resize(connect_resolver.cap, default<AsyncResolver>());
        connect_dialer_bind(tunnels.connect_dialer, connect_slots, connect_resolver,
            dialer_poll_base, extra_connect_poll);
    }

fn init_poll_arrays(fds: i32[..]&, interests: i32[..]&, events: i32[..]&) {
    fds.resize(fds.cap, -1);
    interests.resize(fds.cap, 0);
    events.resize(fds.cap, 0);
}

fn owner_telemetry_count(enabled: bool, count: i64) -> i64 {
    return if enabled {
        count
    } else {
        0
    };
}

fn bind_access_hooks(serving_hooks: HookState&, input: u8[:], access_headers: HeaderField[:],
    access_render_bytes: u8[:], access_telemetry: AccessTelemetry[:], h2_access_telemetry: AccessTelemetry[:]) {
        serving_hooks.access_input = input;
        serving_hooks.access_header_fields = access_headers;
        serving_hooks.access_render_bytes = access_render_bytes;
        serving_hooks.access_telemetry = access_telemetry;
        serving_hooks.h2_access_telemetry = h2_access_telemetry;
    }

fn owner_timing_count(options: ServerOptions) -> i64 {
    return if options.server_timing_enabled {
        options.connections_max
    } else {
        0
    };
}

fn bind_owner_timing(connections: Connection[:], timing: TimingFacts[:], options: ServerOptions) {
    observe_timing_storage(options, false, timing.len);
    for index in timing.len {
        connections[index].timing = timing[index..index + 1];
    }
}

fn run_owner_status_storage<D, O, Loop>(options: ServerOptions, listeners: silly_transport::Descriptor[:],
    wake: silly_transport::Descriptor, driver: D&, hooks: HookState&, http2: H2OwnerStorage&) -> ServerResult {
        var date_cache: ResponseDateCache[1] = [ResponseDateCache {
        }];
        var owner = copy(http2);
        owner.date_cache = date_cache;
        owner.identity = options.response_identity;
        let dos_demand = driver_dos_detector_storage(driver);
        var dos_tables: DosTableMeta[..] = [..dos_demand.bytes];
        dos_tables.resize(dos_demand.bytes, default<DosTableMeta>());
        var dos_slots: DosSlot[..] = [..dos_demand.slots];
        dos_slots.resize(dos_demand.slots, default<DosSlot>());
        let seed_mix = dos_worker_seed() ^ (options.status_owner as u64);
        init_dos_worker_tables(driver, dos_tables, dos_slots, seed_mix);
        var serving_hooks = hooks;
        serving_hooks.dos_tables = dos_tables;
        serving_hooks.dos_slots = dos_slots;
        let th1_n = throttle_h1_slot_count(driver, options.connections_max);
        var th1: ThrottleSlot[..] = [..th1_n];
        th1.resize(th1_n, default<ThrottleSlot>());
        let th2_n = throttle_h2_slot_count(driver, owner.requests.len);
        var th2: ThrottleSlot[..] = [..th2_n];
        th2.resize(th2_n, default<ThrottleSlot>());
        serving_hooks.throttle_h1 = th1;
        serving_hooks.throttle_h2 = th2;
        let demand = status_storage_demand(options, owner.requests.len);
        if demand.sources == 0 {
            return run_owned_http1_storage(options, listeners, wake, driver, serving_hooks, copy(owner), O, Loop);
        }
        var status: StatusSource[..] = [..demand.sources];
        status.resize(demand.sources, StatusSource {
        });
        var h1_timing: StatusTiming[..] = [..demand.h1_ages];
        h1_timing.resize(demand.h1_ages, StatusTiming {
        });
        var h2_timing: StatusTiming[..] = [..demand.h2_ages];
        h2_timing.resize(demand.h2_ages, StatusTiming {
        });
        var h1_phases: StatusPhaseTimes[..] = [..demand.h1_phases];
        h1_phases.resize(demand.h1_phases, StatusPhaseTimes {
        });
        var h2_phases: StatusPhaseTimes[..] = [..demand.h2_phases];
        h2_phases.resize(demand.h2_phases, StatusPhaseTimes {
        });
        var prom_breakdown: PrometheusBreakdown[..] = [..demand.prometheus_tables];
        prom_breakdown.resize(demand.prometheus_tables, PrometheusBreakdown {
        });
        {
            let source .= status[0];
            source.modules = options.status_modules;
            source.duration_stats = options.status_duration_stats;
            source.owner = options.status_owner;
            source.expected = options.status_expected;
            source.listener_count = options.status_listener_count;
            source.epoch = options.status_epoch;
            source.started = if options.status_started >= 0 {
                options.status_started
            } else {
                status_clock()
            };
            source.h1_timing = h1_timing;
            source.h2_timing = h2_timing;
            source.h1_phases = h1_phases;
            source.h2_phases = h2_phases;
            source.prom_breakdown = prom_breakdown;
            serving_hooks.status_source .= source;
        }
        return run_owned_http1_storage(options, listeners, wake, driver, serving_hooks, copy(owner), O, Loop);
    }

fn run_owner_loop<D, O, Loop>(storage: ServerStorage&, options: ServerOptions,
    listeners: silly_transport::Descriptor[:], wake: silly_transport::Descriptor, driver: D&) -> ServerResult {
        var owned_listeners = listeners;
        var owned_wake = wake;
        let serving_hooks .= storage.hooks;
        serving_hooks.logger = options.resolved_logger;
        serving_hooks.error_logger = options.resolved_error_logger;
        serving_hooks.log_owner = log_driver_routes(options.resolved_logger, driver);
        serving_hooks.access_log_registry = options.access_log_registry;
        serving_hooks.access_sink_ids = options.access_sink_ids;
        serving_hooks.error_log_sink = options.error_log_sink;
        if serving_hooks.status_source != null {
            status_tick(storage, options, status_clock());
        }
        let result = Loop(storage, options, owned_listeners, owned_wake, driver);
        for index in storage.connections.len {
            h2_cancel_connection(storage.http2, index, driver, serving_hooks, O);
            let connection .= storage.connections[index];
            finish_transfer(connection, driver, serving_hooks, TransferOutcome.Cancelled, O);
            tunnel_close_connection(storage.tunnels, connection);
        }
        connect_dialer_shutdown(storage.tunnels.connect_dialer);
        observe_server(driver, serving_hooks, ServerEvent.Stop, O);
        close_server_listener_set(owned_listeners);
        silly_transport::close(owned_wake);
        return if serving_hooks.failure == HookResult.Ok {
            result
        } else {
            hook_server_result(serving_hooks)
        };
    }

fn close_server_listener_set(listeners: silly_transport::Descriptor[:]) {
    for index in listeners.len {
        let fd = listeners[index].fd;
        for later in listeners.len {
            if later > index && listeners[later].fd == fd {
                listeners[later].fd = -1;
            }
        }
        silly_transport::close(listeners[index]);
    }
}

fn serve_buffered<H>(options: ServerOptions) -> ServerResult {
    return serve_buffered_with_errors(options, H, default_response_error);
}

fn serve_buffered_with_errors<H, E>(options: ServerOptions) -> ServerResult {
    var resolved = options;
    let outer = !resolved.log_resolved;
    let owned = resolve_server_log(resolved);
    let result = serve_buffered_resolved_with_errors(resolved, H, E);
    finish_server_log(resolved, result, outer, owned);
    return result;
}

fn serve_buffered_resolved_with_errors<H, E>(options: ServerOptions) -> ServerResult {
    if options.error_log_system_error != 0 || !valid_server_options(options) {
        return startup_server_options_failure(options);
    }
    var listener = silly_transport::listen(options.address, options.port, 128);
    if listener.status != silly_transport::IoStatus.Ready {
        return ServerResult {
            ok: false,
            error: ServerError.Listen,
            stage: ServerStage.Startup,
            message: "listen failed",
            system_error: listener.error,
        };
    }
    var wake = silly_transport::wake_pair();
    if wake.status != silly_transport::IoStatus.Ready {
        silly_transport::close(listener.descriptor);
        return ServerResult {
            ok: false,
            error: ServerError.Wake,
            stage: ServerStage.Startup,
            message: "wake failed",
            system_error: wake.error,
        };
    }
    let result = run_server_with_errors(options, listener.descriptor, wake.reader, H, E);
    silly_transport::close(wake.writer);
    return result;
}
