namespace silly;

import std;

import src.observability.access_log.types;
import src.observability.status.publication;
import src.routing.types.access_log_plan;
import src.routing.types.route_plan;
import src.runtime.execution.execution_types;
import src.runtime.execution.executor_types;
import src.runtime.lifecycle.lifecycle_driver;
import src.runtime.lifecycle.lifecycle_types;
import src.runtime.worker.worker;
import src.runtime.worker.worker_message;
import src.runtime.worker.worker_options;
import src.server.core.server_access_log;

fn run_runtime_worker<R, C, I, D, H, L>(start: WorkerStart, seed: C) {
    run_runtime_worker_with_errors<R>(start, seed, I, D, H, L, default_response_error);
}

fn run_runtime_worker_with_errors<R, C, I, D, H, L, E>(start: WorkerStart, seed: C) {
    let owner = start.owner;
    var app = I(seed, Owner {
        id: start.owner
    });
    let options = worker_server_options(start.options);
    let result = if owner == 0 {
        runtime_local_routes<IoOwner0, R>(options, start, app, D, H, L, E)
    } else if owner == 1 {
        runtime_local_routes<IoOwner1, R>(options, start, app, D, H, L, E)
    } else if owner == 2 {
        runtime_local_routes<IoOwner2, R>(options, start, app, D, H, L, E)
    } else {
        runtime_local_routes<IoOwner3, R>(options, start, app, D, H, L, E)
    };

    publish_worker_report(start.report_wake, worker_report(owner, result));
}

fn runtime_local_routes<Tag, R, A, D, H, L, E>(options: ServerOptions,
    start: WorkerStart, app: A&) -> ServerResult {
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
        var plan = prepare(router);
        var settings = options;
        var prepared = validate_runtime_plan(plan, settings, start);
        if prepared.ok {
            prepared = prepare_runtime_status<Tag>(settings, plan, start);
        }
        if !prepared.ok {
            return runtime_plan_stop<R>(start, app, prepared, L);
        }
        var driver = LifecycleDriver<R, A> {
            plan: plan,
            app: app,
            control_epoch: start.control_epoch,
            executor: ExecutorOwner {
                control_epoch: start.control_epoch,
                options: start.executor,
                owner: start.owner,
                lane_writers: start.lane_writers,
                ..
            },
            owner: Owner {
                id: start.owner
            },
        };
        fn dispatch(routes: LifecycleDriver<R, A> & , ctx: BufferedContext&) {
            dispatch_lifecycle_route(routes, ctx, H);
        }

        fn observe(routes: LifecycleDriver<R, A> & , event: ServerEvent) -> HookResult {
            let result = observe_lifecycle(routes, event, L);
            if event == ServerEvent.Start && result == HookResult.Ok {
                publish_worker_report(start.report_wake, WorkerReport {
                    owner: routes.owner.id,
                    ready: true,
                    ok: true,
                    ..
                });
            }
            return result;
        }
        return run_worker_state<Tag>(settings, silly_transport::Descriptor {
            fd: start.wake
        }, driver, E, dispatch, observe);
    }

fn runtime_plan_stop<R, A, L>(start: WorkerStart, app: A&, prepared: ServerResult) -> ServerResult {
    var control = silly_transport::Descriptor {
        fd: start.wake
    };
    var result = prepared;
    result.hook_failure = L(app, Lifecycle<R>.Stop {
        owner: Owner {
            id: start.owner
        }
    });
    silly_transport::close(control);
    return result;
}

fn prepare_runtime_status<Tag, R>(settings: ServerOptions&, plan: RoutePlan<R>&, start: WorkerStart) -> ServerResult {
    settings.server_timing_enabled = plan.server_timing_enabled;
    settings.status_owner = start.owner;
    settings.status_expected = start.owner_count;
    settings.status_listener_count = start.listener_count;
    settings.status_epoch = start.control_epoch;
    publish_worker_report(start.report_wake, WorkerReport {
        owner: start.owner,
        status_prepared: true,
        ok: true,
        status_modules: plan.status_modules& ROUTE_STATUS_MODULES_MASK,
        status_duration_stats: plan.status_duration_stats,
        server_timing_enabled: plan.server_timing_enabled,
        ..
    });
    if !status_policy_wait<Tag>(settings, start.control_epoch) {
        settings.status_modules = 0;
        settings.status_duration_stats = false;
    }
    if !valid_server_options(settings) || !access_owner_storage_valid(settings, plan.access_log) {
        return ServerResult {
            ok: false,
            stage: ServerStage.Startup,
            error: ServerError.InvalidOptions,
            message: "status storage budget exceeded",
            ..
        };
    }
    return ServerResult {
        ok: true,
        ..
    };
}

fn validate_runtime_plan<R>(plan: RoutePlan<R>&, options: ServerOptions&, start: WorkerStart) -> ServerResult {
    if plan.issue.error == RouteError.None {
        plan.issue = runtime_execution_issue(plan, start.executor);
    }
    if plan.issue.error == RouteError.None {
        plan.issue = runtime_host_issue(plan, start.listener_count);
    }
    if plan.issue.error != RouteError.None {
        return route_failure(plan.issue);
    }
    if !access_owner_storage_valid(options, plan.access_log) {
        return ServerResult {
            ok: false,
            error: ServerError.InvalidOptions,
            stage: ServerStage.Startup,
            message: "access header storage limit exceeded",
            ..
        };
    }
    return open_access_log_sinks(plan.access_log, options);
}

fn open_access_log_sinks(plan: const AccessLogPlan&, options: ServerOptions&) -> ServerResult {
    return open_access_log_sinks_with(plan, options, silly_transport::access_log_sink_open);
}

fn open_access_log_sinks_with<Open>(plan: const AccessLogPlan&, options: ServerOptions&) -> ServerResult {
    let registry = options.access_log_registry;
    if plan.declarations.len == 0 {
        return ServerResult {
            ok: true,
            ..
        };
    }
    if registry == 0 {
        return ServerResult {
            ok: false,
            error: ServerError.AccessLogSink,
            stage: ServerStage.Startup,
            message: "access log registry is unavailable",
            system_error: 12,
            ..
        };
    }
    for id in plan.declarations.len {
        let path = access_log_path(plan, id);
        let sink = Open(registry, path);
        if sink == 0 {
            return ServerResult {
                ok: false,
                error: ServerError.AccessLogSink,
                stage: ServerStage.Startup,
                message: "cannot open access log destination",
                system_error: silly_transport::access_log_registry_error(registry),
                route_issue: RouteIssue {
                    access_log_directive: id,
                    ..
                },
                ..
            };
        }
        options.access_sink_ids[id] = sink;
    }
    return ServerResult {
        ok: true,
        ..
    };
}

fn runtime_execution_issue<R>(plan: RoutePlan<R>, options: ExecutorOptions) -> RouteIssue {
    for index in plan.entries.len {
        let configured = match plan.entries[index].options.execution {
            Inline => true,
            Inherit => false,
            Lane selected => selected.index >= 0 && selected.index < options.lanes,
            Serialized selected => options.lanes > 0 && valid_serialized_name(selected.lane)
                && selected.lane == options.serialized_name,
        };
        if !configured {
            return RouteIssue {
                error: RouteError.UnsupportedOptions,
                route_id: index,
                ..
            };
        }
    }
    return RouteIssue {
    };
}

fn runtime_execution_issue<R>(plan: RoutePlan<R>, lanes: i64) -> RouteIssue {
    return runtime_execution_issue(plan, ExecutorOptions {
        lanes: lanes,
        ..
    });
}

fn runtime_host_issue<R>(plan: RoutePlan<R>, listener_count: i64) -> RouteIssue {
    if listener_count <= 0 || listener_count > HOST_LISTENERS_MAX {
        return RouteIssue {
            error: RouteError.InvalidListener,
            ..
        };
    }
    for binding in plan.host_bindings {
        if binding.listener_id < 0 || binding.listener_id >= listener_count {
            return RouteIssue {
                error: RouteError.InvalidListener,
                ..
            };
        }
    }
    for listener_id in listener_count..HOST_LISTENERS_MAX {
        let idx = plan.host_listeners[listener_id];
        if idx.has_default || idx.binding_count > 0 {
            return RouteIssue {
                error: RouteError.InvalidListener,
                ..
            };
        }
    }
    return RouteIssue {
    };
}
