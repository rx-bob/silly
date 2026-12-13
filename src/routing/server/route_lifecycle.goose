namespace silly;

import quill from "../../../vendors/quill";

import std;

import src.routing.router.router;
import src.routing.server.route_server;
import src.routing.types.route_plan;
import src.routing.types.route_types;
import src.server.connection.server_errors;
import src.server.core.server_access_log;

fn route_completion<R, A>(driver: LifecycleDriver<R, A> & , data: CompletionData) -> Completion<R> {
    var route: CompletionRoute<R> = CompletionRoute<R>.Unavailable {
    };
    if data.selection == CompletionSelection.Matched && data.route_id >= 0 && data.route_id < driver.plan.entries.len {
        let entry = driver.plan.entries[data.route_id];
        let action = data.prefix_action_id;
        route = CompletionRoute<R>.Application {
            route: if entry.is_prefix && action >= entry.prefix_action_start
                && action - entry.prefix_action_start < entry.prefix_action_count {
                    driver.plan.prefix_actions[action]
            } else {
                entry.action
            },
        };
    } else if data.selection == CompletionSelection.Generated {
        route = CompletionRoute<R>.Generated {
        };
    } else if data.selection == CompletionSelection.NotFound {
        route = CompletionRoute<R>.NotFound {
        };
    }
    return Completion<R> {
        route: route,
        data: data,
    };
}

fn observe_lifecycle<R, A, L>(driver: LifecycleDriver<R, A> & , event: ServerEvent) -> HookResult {
    match event {
        Start => {
            return L(driver.app, Lifecycle<R>.Start {
                owner: driver.owner,
            });
        },
        HandlerFinished done => {
            return L(driver.app, Lifecycle<R>.HandlerFinished {
                completion: route_completion(driver, done.completion),
            });
        },
        TransferFinished done => {
            return L(driver.app, Lifecycle<R>.TransferFinished {
                completion: route_completion(driver, done.completion),
            });
        },
        Stop => {
            return L(driver.app, Lifecycle<R>.Stop {
                owner: driver.owner,
            });
        },
    }
}

fn dispatch_lifecycle_route<R, A, H>(driver: LifecycleDriver<R, A> & , ctx: BufferedContext&) {
    var typed = Context<A, NoStream> {
        request: ctx.request,
        response: ctx.response,
        app: driver.app,
        status_source: ctx.status_source,
        informational_output: ctx.informational_output,
        stream_start: ctx.stream_start,
        audit: ctx.audit,
        logger: ctx.logger,
        route_captures: ctx.route_captures,
        endpoint_cache: ctx.endpoint_cache,
    };
    dispatch_route(driver.plan, typed, H);
}

fn run_prepared_server_with_lifecycle<R, A, H, L>(options: ServerOptions,
    listener: silly_transport::Descriptor, wake: silly_transport::Descriptor,
    plan: RoutePlan<R>, app: A&) -> ServerResult {
        return run_prepared_server_with_lifecycle_and_errors(options, listener, wake, plan, app,
            H, L, default_response_error);
    }

fn run_prepared_server_with_lifecycle_and_errors<R, A, H, L, E>(options: ServerOptions,
    listener: silly_transport::Descriptor, wake: silly_transport::Descriptor,
    plan: RoutePlan<R>, app: A&) -> ServerResult {
        var resolved = options;
        let outer = !resolved.log_resolved;
        let owned = resolve_server_log(resolved);
        let result = run_prepared_resolved_server_with_lifecycle_and_errors(resolved, listener, wake, plan, app, H, L, E);
        finish_server_log(resolved, result, outer, owned);
        return result;
    }

fn run_prepared_resolved_server_with_lifecycle_and_errors<R, A, H, L, E>(options: ServerOptions,
    listener: silly_transport::Descriptor, wake: silly_transport::Descriptor,
    plan: RoutePlan<R>, app: A&) -> ServerResult {
        if plan.issue.error != RouteError.None {
            var owned_listener = listener;
            var owned_wake = wake;
            silly_transport::close(owned_listener);
            if listener.fd != wake.fd {
                silly_transport::close(owned_wake);
            }
            return route_failure(plan.issue);
        }
        var driver = LifecycleDriver<R, A> {
            plan: plan,
            app: app,
            ..
        };
        fn dispatch(routes: LifecycleDriver<R, A> & , ctx: BufferedContext&) {
            dispatch_lifecycle_route(routes, ctx, H);
        }

        fn observe(routes: LifecycleDriver<R, A> & , event: ServerEvent) -> HookResult {
            return observe_lifecycle(routes, event, L);
        }
        var settings = options;
        settings.status_modules = plan.status_modules & ROUTE_STATUS_MODULES_MASK;
        settings.status_duration_stats = plan.status_duration_stats;
        settings.server_timing_enabled = plan.server_timing_enabled;
        return run_server_state_with_observer(settings, listener, wake, driver, E, dispatch, observe);
    }

fn serve<R, A, D, H, L>(options: ServerOptions, app: A&) -> ServerResult {
    return serve_with_lifecycle_and_errors<R>(options, app, D, H, L, default_response_error);
}

fn serve_with_lifecycle_and_errors<R, A, D, H, L, E>(options: ServerOptions, app: A&) -> ServerResult {
    var resolved = options;
    let outer = !resolved.log_resolved;
    let owned = resolve_server_log(resolved);
    let result = serve_resolved_with_lifecycle_and_errors<R>(resolved, app, D, H, L, E);
    finish_server_log(resolved, result, outer, owned);
    return result;
}

fn serve_resolved_with_lifecycle_and_errors<R, A, D, H, L, E>(options: ServerOptions, app: A&) -> ServerResult {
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
    return serve_prepared_with_lifecycle_and_errors(options, plan, app, H, L, E);
}

fn serve_prepared_with_lifecycle<R, A, H, L>(options: ServerOptions, plan: RoutePlan<R>, app: A&) -> ServerResult {
    return serve_prepared_with_lifecycle_and_errors(options, plan, app, H, L, default_response_error);
}

fn serve_prepared_with_lifecycle_and_errors<R, A, H, L, E>(options: ServerOptions,
    plan: RoutePlan<R>, app: A&) -> ServerResult {
        var resolved = options;
        let outer = !resolved.log_resolved;
        let owned = resolve_server_log(resolved);
        let result = serve_prepared_resolved_with_lifecycle_and_errors(resolved, plan, app, H, L, E);
        finish_server_log(resolved, result, outer, owned);
        return result;
    }

fn serve_prepared_resolved_with_lifecycle_and_errors<R, A, H, L, E>(options: ServerOptions,
    plan: RoutePlan<R>, app: A&) -> ServerResult {
        if options.error_log_system_error != 0 || !valid_server_options(options) {
            return startup_server_options_failure(options);
        }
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
        let result = run_prepared_server_with_lifecycle_and_errors(options, listener.descriptor,
            wake.reader, plan, app, H, L, E);
        silly_transport::close(wake.writer);
        return result;
    }
