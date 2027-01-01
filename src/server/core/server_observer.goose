namespace silly;

import std;

import src.observability.status.counters;
import src.policy.throttle_response.throttle_h1;
import src.server.connection.connection;
import src.server.connection.server_errors;
import src.server.core.server_access_log;
import src.server.core.server_options;

fn no_server_observer<D>(driver: D&, event: ServerEvent) -> HookResult {
    return HookResult.Ok;
}

fn observe_server<D, O>(driver: D&, hooks: HookState&, event: ServerEvent) {
    let result = O(driver, event);
    if hooks.failure == HookResult.Ok && result != HookResult.Ok {
        hooks.failure = result;
        hooks.failure_stage = if event == ServerEvent.Start {
            ServerStage.Startup
        } else if event == ServerEvent.Stop {
            ServerStage.Shutdown
        } else {
            ServerStage.Service
        };
    }
}

fn hook_server_result(hooks: HookState&) -> ServerResult {
    return ServerResult {
        ok: false,
        error: ServerError.Hook,
        stage: hooks.failure_stage,
        message: "lifecycle hook failed",
        hook_failure: hooks.failure,
        ..
    };
}

fn snapshot_request(connection: Connection&, input: u8[:]) {
    if connection.scan.request_line_end < 0 || connection.completion.method.len != 0 {
        return;
    }
    let line = parse_request_line(input[..connection.scan.request_line_end]);
    if line.result != HeadResult.Complete {
        return;
    }
    connection.completion.method.clear();
    connection.completion.method.append(line.method[..min(line.method.len, connection.completion.method.cap)]);
    connection.completion.method_truncated = line.method.len > connection.completion.method.cap;
    connection.completion.target.clear();
    connection.completion.target.append(line.target[..min(line.target.len, connection.completion.target.cap)]);
    connection.completion.target_truncated = line.target.len > connection.completion.target.cap;
}

fn finish_transfer<D, O>(connection: Connection&, driver: D&, hooks: HookState&, outcome: TransferOutcome) {
    finish_transfer_with(connection, driver, hooks, outcome, O, enqueue_access_record);
}

fn finish_transfer_with<D, O, Q>(connection: Connection&, driver: D&, hooks: HookState&, outcome: TransferOutcome) {
    h1_release_throttle(hooks, connection.slot);
    if !connection.completion_pending {
        return;
    }
    if connection.phase == ConnectionPhase.Executing && outcome == TransferOutcome.Cancelled {
        connection.completion.execution = ExecutionOutcome.Abandoned;
    }
    connection.completion_pending = false;
    connection.completion.transfer = outcome;
    status_transfer(hooks, outcome);
    status_timing_finish(hooks.status_source, connection.slot, false, connection.generation,
        connection.request_generation, outcome);
    if status_prometheus_active(hooks.status_source) {
        var backend = PromBackendProto.None;
        if connection.slot >= 0 && connection.slot < hooks.access_telemetry.len {
            let p .= hooks.access_telemetry[connection.slot].proxy;
            if p.active && p.upstream_protocol_bytes > 0 {
                backend = prom_backend_from_text(p.upstream_protocol[..p.upstream_protocol_bytes]);
            }
        }
        let head = access_head(connection, hooks);
        let authority_start = connection.access_authority_start;
        let authority_end = authority_start + connection.access_authority_bytes;
        let host: const u8[:] = if authority_start >= 0 && authority_end <= head.len {
            head[authority_start..authority_end]
        } else {
            ""
        };
        let matched = connection.completion.selection == CompletionSelection.Matched;
        status_record_prometheus_request(hooks.status_source, PromRequestSample {
            host: host,
            route_template: if matched {
                connection.completion.target
            } else {
                ""
            },
            matched: matched,
            frontend: PromFrontendProto.Http1,
            backend: backend,
            status_code: connection.completion.status as i64,
        });
    }
    emit_access_records(connection, driver, hooks, Q);
    access_record(hooks.logger, connection.completion, hooks.log_owner, connection.response_started);
    observe_server(driver, hooks, ServerEvent.TransferFinished {
        completion: connection.completion,
    }, O);
}

fn access_record(logger: const quill::Logger&, data: const CompletionData&, owner: i64, started: bool) {
    guard quill::enabled(logger, quill::INFO) else {
        return;
    }
    logger.info("http access") {
        event =>
            event.text("method", data.method);
        if data.http2 {
            event.text("protocol", "HTTP/2");
        }
        if owner >= 0 {
            event.int("inventory_id", owner);
        }
        if data.selection == CompletionSelection.Matched {
            event.int("route_id", data.route_id);
        } else {
            let category = match data.selection {
                Generated => "generated",
                NotFound => "not_found",
                _ => "unavailable",
            };
            event.text("selection", category);
        }
        event.int("status", if started {
            data.status as i64
        } else {
            0
        });
        event.int("wire_bytes", data.wire_bytes);
        event.text("outcome", if data.transfer == TransferOutcome.Delivered {
            "delivered"
        } else {
            "cancelled"
        });
        if data.audit.request_id.len > 0 {
            event.text("request_id", data.audit.request_id);
        }
    };
}

fn route_inventory<R>(logger: const quill::Logger&, plan: RoutePlan<R>&, owner: i64) {
    guard quill::enabled(logger, quill::INFO) else {
        return;
    }
    for id in plan.entries.len {
        logger.info("http route") {
            event =>
                if owner >= 0 {
                    event.int("inventory_id", owner);
            }
            event.int("route_id", id);
            event.text("method", route_method(plan, id));
            event.text("route_path", route_path(plan, id));
        };
    }
}

fn log_driver_routes(logger: const quill::Logger&, driver: NoState&) -> i64 {
    return -1;
}

fn log_driver_routes<R>(logger: const quill::Logger&, plan: RoutePlan<R>&) -> i64 {
    route_inventory(logger, plan, -1);
    return -1;
}

fn log_driver_routes<R, A>(logger: const quill::Logger&, driver: RouteDriver<R, A> & ) -> i64 {
    route_inventory(logger, driver.plan, -1);
    return -1;
}

fn log_driver_routes<R, A>(logger: const quill::Logger&, driver: LifecycleDriver<R, A> & ) -> i64 {
    if driver.control_epoch == 0 {
        route_inventory(logger, driver.plan, -1);
        return -1;
    }
    guard quill::enabled(logger, quill::INFO) else {
        return -1;
    }
    var key: u8[>..] = [];
    for id in driver.plan.entries.len {
        let method = route_method(driver.plan, id);
        let path = route_path(driver.plan, id);
        format(key, method.len, ":", method, path.len, ":", path);
    }
    let inventory = silly_control_inventory(driver.control_epoch, driver.owner.id, key);
    if inventory == driver.owner.id {
        route_inventory(logger, driver.plan, inventory);
    }
    return inventory;
}

fn log_driver_routes<R, A, S>(logger: const quill::Logger&, driver: StreamDriver<R, A, S> & ) -> i64 {
    return log_driver_routes(logger, driver.lifecycle);
}
