namespace silly;

import quill from "../../../vendors/quill";

import std;

import src.runtime.execution.executor_types;
import src.server.connection.connection;
import src.server.io.server_body;
import src.server.policy.server_request_errors;

fn execution_status(outcome: ExecutionOutcome) -> i32 {
    return match outcome {
        InputLimit => 413,
        OutputLimit => 500,
        Deadline => 504,
        _ => 503,
    };
}

fn queue_execution(driver: NoState&, connection: Connection&, buffers: ConnectionBuffers) -> ExecutionOutcome {
    return ExecutionOutcome.Unavailable;
}

fn queue_execution<R>(driver: RoutePlan<R>&, connection: Connection&,
    buffers: ConnectionBuffers) -> ExecutionOutcome {
    return ExecutionOutcome.Unavailable;
}

fn queue_execution<R, A>(driver: RouteDriver<R, A> & , connection: Connection&,
    buffers: ConnectionBuffers) -> ExecutionOutcome {
    return ExecutionOutcome.Unavailable;
}

fn queue_execution<R, A>(driver: LifecycleDriver<R, A> & , connection: Connection&,
    buffers: ConnectionBuffers) -> ExecutionOutcome {
    let executor .= driver.executor;
    if connection.scan.head_bytes > executor.options.head_bytes_max
        || connection.request_bytes > executor.options.body_bytes_max {
        return ExecutionOutcome.InputLimit;
    }
    let clock = silly_transport::monotonic_ms();
    if clock.status != silly_transport::IoStatus.Ready
        || executor.options.task_timeout_ms > 0x7fffffffffffffff - clock.count {
        return ExecutionOutcome.Unavailable;
    }
    connection.execution_deadline = clock.count + executor.options.task_timeout_ms;
    let work = ExecWork {
        listener_id: connection.listener_id,
        host_selection: connection.host_selection,
        key: TransferKey {
            owner: executor.owner,
            slot: connection.slot,
            connection_generation: connection.generation,
            request_generation: connection.request_generation,
        },
        lane: connection.execution_lane,
        deadline_ms: connection.execution_deadline,
        head: buffers.input[..connection.scan.head_bytes],
        body: buffers.request[..connection.request_bytes],
        completion: connection.completion,
        response_policy: FlatResponsePolicyState {
            emit_request_errors: connection.response_policy.emit_request_errors,
            server_timing: connection.response_policy.server_timing,
            error: connection.response_policy.error,
            error_policy: connection.response_policy.error_policy,
            cors: connection.response_policy.cors,
            allow: connection.response_policy.allow,
            method_not_allowed: connection.response_policy.method_not_allowed,
        },
        rewrite_leaf: connection.response_policy.rewrite_leaf,
        close_after_reply: connection.close_after_reply,
        timing: timing_snapshot(connection.timing),
    };
    return submit_executor(executor, work);
}

fn read_executing(connection: Connection&, staging: u8[:], events: i32, budget: i64,
    destination: DiagnosticDestination) {
    if (events & (silly_transport::CLOSED | silly_transport::ERROR)) != 0 {
        if connection.completion_pending {
            report_request_failure(connection, destination, "read_error", false, connection.completion.status,
                RequestFailureCodes {
                });
        }
        release_connection(connection);
        return;
    }
    let interest = if connection.tls_operation == 1 && connection.tls_want != 0 {
        connection.tls_want
    } else {
        silly_transport::READ
    };
    if (events & interest) == 0 {
        return;
    }
    if connection.staged_read > 0 {
        let remaining = connection.staged_bytes - connection.staged_read;
        for index in remaining {
            staging[index] = staging[index + connection.staged_read];
        }
        connection.staged_bytes = remaining;
        connection.staged_read = 0;
    }
    let cap = min(budget, staging.len - connection.staged_bytes);
    if cap <= 0 {
        return;
    }
    let result = connection_read(connection,
        staging[connection.staged_bytes..connection.staged_bytes + cap]);
    if result.status == silly_transport::IoStatus.Ready {
        if connection.staged_bytes == 0 {
            connection.staged_ms = connection.turn_ms;
        }
        connection.staged_bytes += result.count;
    } else if result.status != silly_transport::IoStatus.WouldBlock
        && result.status != silly_transport::IoStatus.Interrupted {
        connection.completion.system_error = result.error;
        if connection.completion_pending {
            report_request_failure(connection, destination, "read_error", false, connection.completion.status,
                RequestFailureCodes {
                    system_error: result.error,
                    transport_code: connection.tls_failure_code,
                });
        }
        release_connection(connection);
    }
}

fn driver_control_epoch(driver: NoState&) -> i64 {
    return 0;
}

fn driver_control_epoch<R>(driver: RoutePlan<R>&) -> i64 {
    return 0;
}

fn driver_control_epoch<R, A>(driver: RouteDriver<R, A> & ) -> i64 {
    return 0;
}

fn driver_control_epoch<R, A>(driver: LifecycleDriver<R, A> & ) -> i64 {
    return driver.control_epoch;
}

fn permit_inline(driver: NoState&) -> bool {
    return true;
}

fn permit_inline<R>(driver: RoutePlan<R>&) -> bool {
    return true;
}

fn permit_inline<R, A>(driver: RouteDriver<R, A> & ) -> bool {
    return true;
}

fn permit_inline<R, A>(driver: LifecycleDriver<R, A> & ) -> bool {
    return driver.owner.lane >= 0 || runtime_control_admit(driver.control_epoch);
}
