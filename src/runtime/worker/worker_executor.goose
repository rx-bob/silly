namespace silly;

import std;

import src.observability.status.counters;
import src.policy.header_rewrite.header_rewrite;
import src.runtime.core.runtime_control;
import src.runtime.execution.executor_types;
import src.runtime.lifecycle.lifecycle_driver;
import src.server.io.server_buffers;

fn drain_executor_results<Tag, E>(storage: ServerStorage&, options: ServerOptions, driver: NoState&, now: i64) -> bool {
    return false;
}

fn drain_executor_results<Tag, R, E>(storage: ServerStorage&, options: ServerOptions,
    driver: RoutePlan<R>&, now: i64) -> bool {
    return false;
}

fn drain_executor_results<Tag, R, A, E>(storage: ServerStorage&, options: ServerOptions,
    driver: RouteDriver<R, A> & , now: i64) -> bool {
    return false;
}

fn drain_executor_results<Tag, R, A, E>(storage: ServerStorage&, options: ServerOptions,
    driver: LifecycleDriver<R, A> & , now: i64) -> bool {
    if driver.executor.options.lanes == 0 {
        return false;
    }
    for index in options.dispatches_per_turn {
        let reply, present = qpoll<ExecReply<Tag>>();
        if !present {
            return false;
        }

        if driver.executor.outstanding <= 0 {
            continue;
        }
        if !reply.informational {
            driver.executor.outstanding -= 1;
        }
        apply_executor_reply(storage, options, driver.executor, reply, now, driver.plan, E);
    }
    return true;
}

fn expire_worker_h2_executions<E>(storage: ServerStorage&, options: ServerOptions,
    driver: NoState&, now: i64) {
}

fn expire_worker_h2_executions<R, E>(storage: ServerStorage&, options: ServerOptions,
    driver: RoutePlan<R>&, now: i64) {
}

fn expire_worker_h2_executions<R, A, E>(storage: ServerStorage&, options: ServerOptions,
    driver: RouteDriver<R, A> & , now: i64) {
}

fn expire_worker_h2_executions<R, A, E>(storage: ServerStorage&, options: ServerOptions,
    driver: LifecycleDriver<R, A> & , now: i64) {
    if driver.executor.options.lanes > 0 {
        expire_h2_executions(storage, options, now, driver.plan, E);
    }
}

fn execution_key(connection: Connection&, owner: i64) -> TransferKey {
    return TransferKey {
        owner: owner,
        slot: connection.slot,
        connection_generation: connection.generation,
        request_generation: connection.request_generation,
    };
}

fn apply_executor_reply<Tag, E, R>(storage: ServerStorage&, options: ServerOptions,
    owner: ExecutorOwner&, reply: ExecReply<Tag>, now: i64, plan: RoutePlan<R>&) -> bool {
    if reply.key.stream_id > 0 {
        return apply_h2_executor_reply(storage, options, owner, reply, now, plan, E);
    }
    if reply.key.owner != owner.owner || reply.key.slot < 0 || reply.key.slot >= storage.connections.len {
        return false;
    }
    let connection .= storage.connections[reply.key.slot];
    if connection.phase != ConnectionPhase.Executing
        || !key_equal(execution_key(connection, owner.owner), reply.key) {
        return false;
    }
    let buffers = connection_buffers(storage, options, reply.key.slot, header_rewrite_view(plan));
    if reply.informational {
        if now >= connection.execution_deadline {
            return false;
        }
        return retain_lane_informational(connection.informational, buffers.informational, reply.head);
    }
    var outcome = reply.outcome;
    let fits = reply.head.len <= buffers.head.len && reply.body.len <= buffers.body.len;
    if !fits {
        outcome = ExecutionOutcome.OutputLimit;
    }
    if now >= connection.execution_deadline {
        outcome = ExecutionOutcome.Deadline;
    }
    if reply.head.len == 0 && outcome == ExecutionOutcome.Completed {
        outcome = ExecutionOutcome.Unavailable;
    }
    let previous_wire = connection.completion.wire_bytes;
    connection.completion = reply.completion;
    connection.completion.wire_bytes = previous_wire;
    connection.completion.execution = outcome;
    if outcome == ExecutionOutcome.Deadline {
        connection.completion.timeout = TimeoutKind.Execution;
    }
    if outcome == ExecutionOutcome.Abandoned && owner.control_epoch > 0
        && runtime_control_stage(owner.control_epoch) != 0 {
        release_connection(connection);
        return true;
    }

    let rendered_error = outcome == ExecutionOutcome.OutputLimit && reply.outcome == outcome
        && reply.head.len > 0 && fits && now < connection.execution_deadline;
    if outcome != ExecutionOutcome.Completed && !rendered_error {
        request_error(connection, buffers, options, ResponseFailure {
                timeout: connection.completion.timeout,
                kind: if outcome == ExecutionOutcome.Deadline {
                    ResponseFailureKind.Timeout
                } else {
                    ResponseFailureKind.Admission
                },
                status: execution_status(outcome),
                rewrite_failed: reply.rewrite_failed,
                ..
            }, E);
        return true;
    }
    if rendered_error {
        status_generated(storage.hooks.status_source, execution_status(outcome));
    }
    stage_executor_reply(connection, buffers, reply, now);
    return true;
}

fn stage_executor_reply<Tag>(connection: Connection&, buffers: ConnectionBuffers, reply: ExecReply<Tag>, now: i64) {
    copy_server_bytes(buffers.head, reply.head);
    copy_server_bytes(buffers.body, reply.body);
    connection.head_bytes = reply.head.len - reply.terminal_bytes;
    connection.terminal_bytes = reply.terminal_bytes;
    if connection.timing.len > 0 {
        connection.timing[0] = reply.timing;
    }
    connection.timing_pending = reply.timing_pending;
    connection.timing_cap = reply.timing_cap;
    connection.terminal_sent = 0;
    connection.body_bytes = reply.body.len;
    connection.head_sent = 0;
    connection.body_sent = 0;
    connection.close_after_reply = reply.close_after_reply;
    connection.active_ms = now;
    connection.phase = ConnectionPhase.Writing;
}
