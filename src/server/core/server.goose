namespace silly;

import quill from "../../../vendors/quill";

import std;

import src.server.connection.connection;
import src.server.connection.server_errors;
import src.server.core.server_access_log;
import src.server.core.server_loop;
import src.server.core.server_observer;
import src.server.core.server_options;
import src.server.io.server_buffers;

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
    if options.error_log_system_error != 0 || !valid_server_options(options)
        || silly_transport::silly_native_tls_inventory_fits(options.tls_provider, options.connections_max) == 0
        || listener.fd < 0 || wake.fd < 0 || listener.fd == wake.fd {
        silly_transport::close(owned_listener);
        if owned_wake.fd != listener.fd {
            silly_transport::close(owned_wake);
        }
        return ServerResult {
            ok: false,
            error: if options.error_log_system_error != 0 {
                ServerError.AccessLogSink
            } else {
                ServerError.InvalidOptions
            },
            stage: ServerStage.Startup,
            message: if options.error_log_system_error != 0 {
                "cannot initialize error log pipe"
            } else {
                "invalid server options"
            },
            system_error: options.error_log_system_error,
            ..
        };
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
    return run_owned_server_storage_loop(options, listener, wake, driver, hooks, O, Loop);
}

fn run_owned_server_storage_loop<D, O, Loop>(options: ServerOptions, listener: silly_transport::Descriptor,
    wake: silly_transport::Descriptor, driver: D&, hooks: HookState&) -> ServerResult {
    var owned_listener = listener;
    var owned_wake = wake;
    let access = driver_access_plan(driver);
    var access_render_bytes: u8[>..] = [];
    access_render_bytes.resize(access.formats.len * ACCESS_LOG_RECORD_MAX, 0);
    var access_headers: HeaderField[>..] = [];
    let header_slots = access_header_slots(options, access.fields);
    access_headers.resize(options.connections_max * header_slots, HeaderField {
            name_start: 0,
            name_bytes: 0,
            value_start: 0,
            value_bytes: 0,
        });
    var connections: Connection[>..] = [];
    var input: u8[>..] = [];
    var head: u8[>..] = [];
    var body: u8[>..] = [];
    var request: u8[>..] = [];
    var staging: u8[>..] = [];
    var fds: i32[>..] = [];
    var interests: i32[>..] = [];
    var events: i32[>..] = [];
    connections.resize(options.connections_max, Connection {
        });
    input.resize(options.connections_max * options.limits.head_bytes_max, 0);
    head.resize(options.connections_max * options.response_head_bytes_max, 0);
    body.resize(options.connections_max * options.limits.output_bytes_max, 0);
    request.resize(options.connections_max * options.limits.body_bytes_max, 0);
    staging.resize(options.connections_max * server_read_bytes(options), 0);
    fds.resize(options.connections_max + 2, -1);
    interests.resize(options.connections_max + 2, 0);
    events.resize(options.connections_max + 2, 0);
    var serving_hooks = hooks;
    serving_hooks.access_input = input;
    serving_hooks.access_head_stride = options.limits.head_bytes_max;
    serving_hooks.access_header_fields = access_headers;
    serving_hooks.access_header_stride = header_slots;
    serving_hooks.access_render_bytes = access_render_bytes;
    var storage = ServerStorage {
        connections: connections,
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
        ..
    };
    return run_owner_loop(storage, options, owned_listener, owned_wake, driver, O, Loop);
}

fn run_owner_loop<D, O, Loop>(storage: ServerStorage&, options: ServerOptions,
    listener: silly_transport::Descriptor, wake: silly_transport::Descriptor, driver: D&) -> ServerResult {
    var owned_listener = listener;
    var owned_wake = wake;
    let serving_hooks .= storage.hooks;
    serving_hooks.logger = options.resolved_logger;
    serving_hooks.error_logger = options.resolved_error_logger;
    serving_hooks.log_owner = log_driver_routes(options.resolved_logger, driver);
    serving_hooks.access_log_registry = options.access_log_registry;
    serving_hooks.access_sink_ids = options.access_sink_ids;
    serving_hooks.error_log_sink = options.error_log_sink;
    let result = Loop(storage, options, owned_listener, owned_wake, driver);
    for &connection in storage.connections {
        finish_transfer(connection, driver, serving_hooks, TransferOutcome.Cancelled, O);
        release_connection(connection);
    }
    observe_server(driver, serving_hooks, ServerEvent.Stop, O);
    silly_transport::close(owned_listener);
    silly_transport::close(owned_wake);
    return if serving_hooks.failure == HookResult.Ok {
        result
    } else {
        hook_server_result(serving_hooks)
    };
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
        return ServerResult {
            ok: false,
            error: if options.error_log_system_error != 0 {
                ServerError.AccessLogSink
            } else {
                ServerError.InvalidOptions
            },
            stage: ServerStage.Startup,
            message: if options.error_log_system_error != 0 {
                "cannot initialize error log pipe"
            } else {
                "invalid server options"
            },
            system_error: options.error_log_system_error,
            ..
        };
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
