namespace silly;

import quill from "../../../vendors/quill";

import std;

import src.server.connection.server_errors;
import src.server.core.server_access_log;
import src.streaming.core.stream_context;
import src.streaming.core.stream_contract;
import src.streaming.core.stream_driver;
import src.streaming.stream_flow.stream_loop;
import src.streaming.stream_flow.stream_transport;

fn serve<R, A, S, D, H, F, L>(options: ServerOptions, app: A&) -> ServerResult {
    var resolved = options;
    let outer = !resolved.log_resolved;
    let owned = resolve_server_log(resolved);
    let result = serve_resolved<R, A, S>(resolved, app, D, H, F, L);
    finish_server_log(resolved, result, outer, owned);
    return result;
}

fn serve_resolved<R, A, S, D, H, F, L>(options: ServerOptions, app: A&) -> ServerResult {
    if options.error_log_system_error != 0 || !valid_server_options(options) {
        return startup_server_options_failure(options);
    }
    var entries: RouteEntry<R>[>..] = [];
    var segments: RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = Router<R> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        limits: options.route_limits,
        ..
    };
    D(router, app);
    let plan = prepare(router);
    if plan.issue.error != RouteError.None {
        return route_failure(plan.issue);
    }
    var listener = silly_transport::listen(options.address, options.port, 128);
    if listener.status != silly_transport::IoStatus.Ready {
        return ServerResult {
            ok: false,
            error: ServerError.Listen,
            stage: ServerStage.Startup,
            message: "listen failed",
            system_error: listener.error,
            ..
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
            ..
        };
    }
    let result = run_prepared_stream_server<R, A, S>(options, listener.descriptor, wake.reader, plan, app, H, F, L);
    silly_transport::close(wake.writer);
    return result;
}

fn run_prepared_stream_server<R, A, S, H, F, L>(options: ServerOptions,
    listener: silly_transport::Descriptor, wake: silly_transport::Descriptor,
    plan: RoutePlan<R>, app: A&) -> ServerResult {
    var resolved = options;
    let outer = !resolved.log_resolved;
    let owned = resolve_server_log(resolved);
    let result = run_prepared_resolved_stream_server<R, A, S>(resolved, listener, wake, plan, app, H, F, L);
    finish_server_log(resolved, result, outer, owned);
    return result;
}

fn run_prepared_resolved_stream_server<R, A, S, H, F, L>(options: ServerOptions,
    listener: silly_transport::Descriptor, wake: silly_transport::Descriptor,
    plan: RoutePlan<R>, app: A&) -> ServerResult {
    var owned_listener = listener;
    var owned_wake = wake;
    var resolved = options;
    resolved.status_modules = plan.status_modules;
    resolved.status_duration_stats = plan.status_duration_stats;
    resolved.server_timing_enabled = plan.server_timing_enabled;
    let ready = validate_stream_entry(resolved, owned_listener, owned_wake, plan.issue);
    if !ready.ok {
        return ready;
    }
    let extra = if server_http2_enabled(options) {
        server_http2_stream_capacity(options)
    } else {
        0
    };
    let count = options.connections_max + extra;
    var slots: StreamSlot<S>[..] = [..count];
    slots.resize(count, StreamSlot<S> {
        });
    var driver = StreamDriver<R, A, S> {
        lifecycle: LifecycleDriver<R,
        A> {
            plan: plan,
            app: app,
            ..
        },
        slots: slots,
        ..
    };
    fn dispatch(state: StreamDriver<R, A, S> & , ctx: BufferedContext&) {
        let slot .= state.slots[state.current];
        if slot.active {
            cancel_stream_slot(slot, F);
        }
        dispatch_stream_route(state, ctx, H);
    }

    fn observe(state: StreamDriver<R, A, S> & , event: ServerEvent) -> HookResult {
        return observe_stream_lifecycle(state, event, F, L);
    }

    fn drive_loop(storage: ServerStorage&, settings: ServerOptions, incoming: silly_transport::Descriptor,
        control: silly_transport::Descriptor, state: StreamDriver<R, A, S> & ) -> ServerResult {
        let result = stream_server_loop(storage, settings, incoming, control, state, dispatch, F, observe);
        for &slot in state.slots {
            cancel_stream_slot(slot, F);
        }
        return result;
    }
    let access = prepare_direct_access(resolved, driver);
    defer close_local_access_registry(options.access_log_registry == 0, resolved.access_log_registry);
    if !access.ok {
        silly_transport::close(owned_listener);
        silly_transport::close(owned_wake);
        return access;
    }
    var hooks = HookState {
    };
    observe_server(driver, hooks, ServerEvent.Start, observe);
    if hooks.failure != HookResult.Ok {
        observe_server(driver, hooks, ServerEvent.Stop, observe);
        silly_transport::close(owned_listener);
        silly_transport::close(owned_wake);
        return hook_server_result(hooks);
    }
    return run_server_storage_loop(resolved, owned_listener, owned_wake, driver, hooks,
        default_response_error, dispatch, observe, drive_loop);
}

fn validate_stream_entry(options: ServerOptions, listener: silly_transport::Descriptor,
    wake: silly_transport::Descriptor, issue: RouteIssue) -> ServerResult {
    var owned_listener = listener;
    var owned_wake = wake;
    if options.error_log_system_error != 0 || !valid_server_options(options)
        || silly_transport::silly_native_tls_inventory_fits(server_tls_provider(options), options.connections_max) == 0
        || listener.fd < 0 || wake.fd < 0 || listener.fd == wake.fd
        || issue.error != RouteError.None {
        silly_transport::close(owned_listener);
        if listener.fd != wake.fd {
            silly_transport::close(owned_wake);
        }
        return ServerResult {
            ok: false,
            error: if options.error_log_system_error != 0 {
                ServerError.AccessLogSink
            } else if issue.error != RouteError.None {
                ServerError.Routes
            } else {
                ServerError.InvalidOptions
            },
            stage: ServerStage.Startup,
            message: "invalid stream server or route declarations",
            system_error: options.error_log_system_error,
            route_issue: issue,
            ..
        };
    }
    return ServerResult {
        ok: true,
        ..
    };
}

fn dispatch_stream_route<R, A, S, H>(driver: StreamDriver<R, A, S> & , ctx: BufferedContext&) {
    let slot .= driver.slots[driver.current];
    if !slot.start.prefix_resume {
        slot.start = StreamStart<S> {
        };
    }
    var typed = Context<A, S> {
        request: ctx.request,
        response: ctx.response,
        app: driver.lifecycle.app,
        informational_output: ctx.informational_output,
        stream_start: slot.start,
        audit: ctx.audit,
        logger: ctx.logger,
        route_captures: ctx.route_captures,
        status_source: ctx.status_source,
    };
    dispatch_route(driver.lifecycle.plan, typed, H);
    if slot.start.selected && slot.start.defer_headers {
        informational_enabled(typed);
    }
}

fn observe_stream_lifecycle<R, A, S, F, L>(driver: StreamDriver<R, A, S> & ,
    event: ServerEvent) -> HookResult {
    if event == ServerEvent.Stop {
        for &slot in driver.slots {
            cancel_stream_slot(slot, F);
        }
    }
    return observe_lifecycle(driver.lifecycle, event, L);
}
