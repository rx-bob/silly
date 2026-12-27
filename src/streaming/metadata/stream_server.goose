namespace silly;

import quill from "../../../vendors/quill";

import std;

import src.routing.error_doc.error_doc_types;
import src.routing.reproxy.reproxy_types;
import src.server.connection.server_errors;
import src.server.core.server_access_log;
import src.streaming.core.stream_context;
import src.streaming.core.stream_contract;
import src.streaming.core.stream_driver;
import src.streaming.stream_flow.stream_loop;
import src.streaming.stream_flow.stream_transport;
import src.transport.listen_endpoints;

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
        var listeners: silly_transport::Descriptor[1] = [listener];
        return run_prepared_stream_server_set<R, A, S>(options, listeners, wake, plan, app, H, F, L);
    }

fn take_stream_listener_set(listeners: silly_transport::Descriptor[:]) -> silly_transport::Descriptor[..] {
    var owned_listeners: silly_transport::Descriptor[..] = [..listeners.len];
    owned_listeners.resize(listeners.len, silly_transport::Descriptor {
    });
    for index in listeners.len {
        owned_listeners[index] = listeners[index];
        listeners[index].fd = -1;
    }
    return owned_listeners;
}

fn run_prepared_stream_server_set<R, A, S, H, F, L>(options: ServerOptions,
    listeners: silly_transport::Descriptor[:], wake: silly_transport::Descriptor,
    plan: RoutePlan<R>, app: A&) -> ServerResult {
        return run_controlled_stream_server_set<R, A, S>(options, listeners, wake, false, plan, app, H, F, L);
    }

fn run_controlled_stream_server_set<R, A, S, H, F, L>(options: ServerOptions,
    listeners: silly_transport::Descriptor[:], wake: silly_transport::Descriptor, managed: bool,
    plan: RoutePlan<R>, app: A&) -> ServerResult {
        var owned_listeners = take_stream_listener_set(listeners);
        var resolved = options;
        let outer = !resolved.log_resolved;
        let owned = resolve_server_log(resolved);
        let result = run_controlled_resolved_stream_server_set<R, A, S>(resolved, owned_listeners, wake, managed,
            plan, app, H, F, L);
        finish_server_log(resolved, result, outer, owned);
        return result;
    }

fn run_prepared_resolved_stream_server_set<R, A, S, H, F, L>(options: ServerOptions,
    listeners: silly_transport::Descriptor[:], wake: silly_transport::Descriptor,
    plan: RoutePlan<R>, app: A&) -> ServerResult {
        return run_controlled_resolved_stream_server_set<R, A, S>(options, listeners, wake, false, plan, app, H, F, L);
    }

fn stream_slot_count(options: ServerOptions) -> i64 {
    let extra = if server_http2_enabled(options) {
        server_http2_stream_capacity(options)
    } else {
        0
    };
    return options.connections_max + extra;
}

fn error_doc_pool_cap<R>(plan: RoutePlan<R>) -> i64 {
    return if plan_error_docs_enabled(plan) {
        ERROR_DOC_POOL_MAX
    } else {
        0
    };
}

fn reproxy_pool_cap<R>(plan: RoutePlan<R>) -> i64 {
    return if plan_reproxy_enabled(plan) {
        REPROXY_POOL_MAX
    } else {
        0
    };
}

fn resolve_stream_server_options<R>(options: ServerOptions, plan: RoutePlan<R>) -> ServerOptions {
    var resolved = options;
    resolved.status_modules = plan.status_modules & ROUTE_STATUS_MODULES_MASK;
    resolved.status_duration_stats = plan.status_duration_stats;
    resolved.server_timing_enabled = plan.server_timing_enabled;
    return resolved;
}

fn run_controlled_resolved_stream_server_set<R, A, S, H, F, L>(options: ServerOptions,
    listeners: silly_transport::Descriptor[:], wake: silly_transport::Descriptor, managed: bool,
    plan: RoutePlan<R>, app: A&) -> ServerResult {
        var owned_listeners = listeners;
        var owned_wake = wake;
        var resolved = resolve_stream_server_options(options, plan);
        let ready = validate_stream_entry_set(resolved, owned_listeners, owned_wake, plan.issue);
        if !ready.ok {
            return ready;
        }
        let count = stream_slot_count(options);
        var slots: StreamSlot<S>[..] = [..count];
        slots.resize(count, default<StreamSlot<S>>());
        let ed_count = error_doc_pool_cap(plan);
        var error_docs: ErrorDocSlot[..] = [..ed_count];
        error_docs.resize(ed_count, default<ErrorDocSlot>());
        let rp_count = reproxy_pool_cap(plan);
        var reproxies: ReproxySlot[..] = [..rp_count];
        reproxies.resize(rp_count, default<ReproxySlot>());
        var driver = StreamDriver<R, A, S> {
            lifecycle: LifecycleDriver<R,
            A> {
                plan: plan,
                app: app,
                ..
            },
            slots: slots,
            error_docs: error_docs,
            reproxies: reproxies,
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

        fn drive_loop(storage: ServerStorage&, settings: ServerOptions, incoming: silly_transport::Descriptor[:],
            control: silly_transport::Descriptor, state: StreamDriver<R, A, S> & ) -> ServerResult {
                let result = controlled_stream_loop(
                    storage, settings, incoming, control, managed, state, dispatch, F, observe);
                for &slot in state.slots {
                    cancel_stream_slot(slot, F);
                }
                return result;
            }
        let access = prepare_direct_access(resolved, driver);
        defer close_local_access_registry(options.access_log_registry == 0, resolved.access_log_registry);
        if !access.ok {
            close_server_listener_set(owned_listeners);
            silly_transport::close(owned_wake);
            return access;
        }
        var hooks = default<HookState>();
        observe_server(driver, hooks, ServerEvent.Start, observe);
        if hooks.failure != HookResult.Ok {
            observe_server(driver, hooks, ServerEvent.Stop, observe);
            close_server_listener_set(owned_listeners);
            silly_transport::close(owned_wake);
            return hook_server_result(hooks);
        }
        return run_server_storage_set_loop(resolved, owned_listeners, owned_wake, driver, hooks,
            default_response_error, dispatch, observe, drive_loop);
    }

fn validate_stream_entry_set(options: ServerOptions, listeners: silly_transport::Descriptor[:],
    wake: silly_transport::Descriptor, issue: RouteIssue) -> ServerResult {
        var owned_listeners = listeners;
        var owned_wake = wake;
        var invalid = listeners.len <= 0 || listeners.len > silly_transport::ENDPOINT_MAX
            || !stream_poll_capacity_valid(options.connections_max, listeners.len);
        for index in listeners.len {
            if listeners[index].fd < 0 || listeners[index].fd == wake.fd {
                invalid = true;
            }
            for previous in index {
                if listeners[previous].fd == listeners[index].fd {
                    invalid = true;
                }
            }
        }
        if options.error_log_system_error != 0 || !valid_server_options(options)
            || silly_transport::silly_native_tls_inventory_fits(
            server_tls_provider(options), options.connections_max) == 0
            || wake.fd < 0 || invalid
            || issue.error != RouteError.None {
                var wake_alias = false;
                for index in listeners.len {
                    if listeners[index].fd == wake.fd {
                        wake_alias = true;
                    }
                }
                close_server_listener_set(owned_listeners);
                if !wake_alias {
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

fn stream_poll_capacity_valid(connection_count: i64, listener_count: i64) -> bool {
    return connection_count > 0 && listener_count > 0 && listener_count <= silly_transport::ENDPOINT_MAX
        && connection_count <= silly_transport::POLL_MAX - listener_count - 1;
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
        endpoint_cache: ctx.endpoint_cache,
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
