namespace silly;

import quill from "../../../vendors/quill";

import std;

import src.routing.router.router;
import src.routing.server.route_driver;
import src.routing.server.route_server;
import src.routing.types.route_plan;
import src.routing.types.route_types;
import src.server.connection.server_errors;
import src.server.core.server_access_log;

fn serve<R, A, D, H>(options: ServerOptions, app: A&) -> ServerResult {
    return serve_with_cleanup_and_errors<R>(options, app, D, H, endpoint_cleanup, default_response_error);
}

fn serve_with_cleanup<R, A, D, H, C>(options: ServerOptions, app: A&) -> ServerResult {
    return serve_with_cleanup_and_errors<R>(options, app, D, H, C, default_response_error);
}

fn serve_with_errors<R, A, D, H, E>(options: ServerOptions, app: A&) -> ServerResult {
    return serve_with_cleanup_and_errors<R>(options, app, D, H, endpoint_cleanup, E);
}

fn serve_with_cleanup_and_errors<R, A, D, H, C, E>(options: ServerOptions, app: A&) -> ServerResult {
    var resolved = options;
    let outer = !resolved.log_resolved;
    let owned = resolve_server_log(resolved);
    let result = serve_resolved_with_cleanup_and_errors<R>(resolved, app, D, H, C, E);
    finish_server_log(resolved, result, outer, owned);
    return result;
}

fn serve_resolved_with_cleanup_and_errors<R, A, D, H, C, E>(options: ServerOptions, app: A&) -> ServerResult {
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
    return serve_prepared_with_cleanup_and_errors(options, plan, app, H, C, E);
}

fn serve_prepared<R, A, H>(options: ServerOptions, plan: RoutePlan<R>, app: A&) -> ServerResult {
    return serve_prepared_with_cleanup_and_errors(options, plan, app, H, endpoint_cleanup, default_response_error);
}

fn serve_prepared_with_cleanup<R, A, H, C>(options: ServerOptions,
    plan: RoutePlan<R>, app: A&) -> ServerResult {
        return serve_prepared_with_cleanup_and_errors(options, plan, app, H, C, default_response_error);
    }

fn serve_prepared_with_errors<R, A, H, E>(options: ServerOptions, plan: RoutePlan<R>, app: A&) -> ServerResult {
    return serve_prepared_with_cleanup_and_errors(options, plan, app, H, endpoint_cleanup, E);
}

fn serve_prepared_with_cleanup_and_errors<R, A, H, C, E>(options: ServerOptions,
    plan: RoutePlan<R>, app: A&) -> ServerResult {
        var resolved = options;
        let outer = !resolved.log_resolved;
        let owned = resolve_server_log(resolved);
        let result = serve_prepared_resolved_with_cleanup_and_errors(resolved, plan, app, H, C, E);
        finish_server_log(resolved, result, outer, owned);
        return result;
    }

fn serve_prepared_resolved_with_cleanup_and_errors<R, A, H, C, E>(options: ServerOptions,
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
        let result = run_prepared_server_with_cleanup_and_errors(options, listener.descriptor,
            wake.reader, plan, app, H, C, E);
        silly_transport::close(wake.writer);
        return result;
    }

fn run_prepared_server<R, A, H>(options: ServerOptions, listener: silly_transport::Descriptor,
    wake: silly_transport::Descriptor, plan: RoutePlan<R>, app: A&) -> ServerResult {
        return run_prepared_server_with_cleanup_and_errors(options, listener, wake, plan, app,
            H, endpoint_cleanup, default_response_error);
    }

fn run_prepared_server_with_cleanup<R, A, H, C>(options: ServerOptions, listener: silly_transport::Descriptor,
    wake: silly_transport::Descriptor, plan: RoutePlan<R>, app: A&) -> ServerResult {
        return run_prepared_server_with_cleanup_and_errors(options, listener, wake, plan, app,
            H, C, default_response_error);
    }

fn run_prepared_server_with_errors<R, A, H, E>(options: ServerOptions, listener: silly_transport::Descriptor,
    wake: silly_transport::Descriptor, plan: RoutePlan<R>, app: A&) -> ServerResult {
        return run_prepared_server_with_cleanup_and_errors(options, listener, wake, plan, app,
            H, endpoint_cleanup, E);
    }

fn run_prepared_server_with_cleanup_and_errors<R, A, H, C, E>(options: ServerOptions,
    listener: silly_transport::Descriptor, wake: silly_transport::Descriptor,
    plan: RoutePlan<R>, app: A&) -> ServerResult {
        var resolved = options;
        let outer = !resolved.log_resolved;
        let owned = resolve_server_log(resolved);
        let result = run_prepared_resolved_server_with_cleanup_and_errors(resolved, listener, wake, plan, app, H, C, E);
        finish_server_log(resolved, result, outer, owned);
        return result;
    }

fn run_prepared_resolved_server_with_cleanup_and_errors<R, A, H, C, E>(options: ServerOptions,
    listener: silly_transport::Descriptor, wake: silly_transport::Descriptor,
    plan: RoutePlan<R>, app: A&) -> ServerResult {
        var driver = RouteDriver<R, A> {
            plan: plan,
            app: app,
        };
        if plan.issue.error != RouteError.None {
            var owned_listener = listener;
            var owned_wake = wake;
            silly_transport::close(owned_listener);
            if listener.fd != wake.fd {
                silly_transport::close(owned_wake);
            }
            return route_failure(plan.issue);
        }
        var settings = options;
        settings.status_modules = plan.status_modules & ROUTE_STATUS_MODULES_MASK;
        settings.status_duration_stats = plan.status_duration_stats;
        settings.server_timing_enabled = plan.server_timing_enabled;
        return run_server_state_with_errors(settings, listener, wake, driver, E) {
            routes,
            ctx => dispatch_state_route(routes, ctx, H, C)
        };
    }

fn dispatch_state_route<R, A, H, C>(driver: RouteDriver<R, A> & , ctx: BufferedContext&) {
    var typed = Context<A, NoStream> {
        request: ctx.request,
        response: ctx.response,
        app: driver.app,
        status_source: ctx.status_source,
        informational_output: ctx.informational_output,
        audit: ctx.audit,
        logger: ctx.logger,
        route_captures: ctx.route_captures,
        stream_start: ctx.stream_start,
        endpoint_cache: ctx.endpoint_cache,
    };
    dispatch_route_with_cleanup(driver.plan, typed, H, C);
}
