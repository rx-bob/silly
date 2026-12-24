namespace silly;

import std;

import src.http.response.response_identity;
import src.policy.header_rewrite.header_rewrite;
import src.policy.response_policy;
import src.policy.response_policy_types;
import src.routing.redirect.redirect_dispatch;
import src.routing.redirect.redirect_types;
import src.runtime.execution.executor_types;
import src.runtime.lifecycle.lifecycle_driver;
import src.runtime.worker.worker_options;

struct LaneReply {
    key: TransferKey,
    informational: bool = false,
    rewrite_failed: bool = false,
    outcome: ExecutionOutcome = ExecutionOutcome.Completed,
    head: u8[..16384] = [],
    body: u8[..65536] = [],
    completion: CompletionData = CompletionData {
    },
    close_after_reply: bool = true,
    header_list_bytes: i64 = 0,
    terminal_bytes: i64 = 0,
    terminal_header_list: i64 = 0,
    timing: TimingFacts = TimingFacts {
    },
    timing_pending: bool = false,
    timing_cap: i64 = 0,
}

fn execute_lane_work<R, A, H, L, E>(start: LaneStart, work: ExecWork,
    driver: LifecycleDriver<R, A> & , hooks: HookState&, date_cache: ResponseDateCache[:]) -> LaneReply {
        if !lane_work_matches(start, work, driver.plan) {
            return LaneReply {
                key: work.key,
                outcome: ExecutionOutcome.Unavailable,
                completion: work.completion,
                ..
            };
        }
        if work.key.stream_id > 0 {
            let options = lane_server_options(start);
            return execute_h2_lane_work(start, work, driver, hooks, options, date_cache, H, L, E);
        }
        return execute_h1_lane_work(start, work, driver, hooks, date_cache, H, L, E);
    }

fn init_lane_connection(start: LaneStart, work: ExecWork) -> Connection {
    var connection = Connection {
        listener_id: work.listener_id,
        tls_provider: if work.tls {
            1
        } else {
            0
        },
        client_addr: work.client_addr,
        actual_peer_addr: work.actual_peer_addr,
        dst_addr: work.dst_addr,
        request_bytes: work.body.len,
        close_after_reply: work.close_after_reply,
        completion: work.completion,
        host_selection: work.host_selection,
        response_policy: work.response_policy,
        rewrite_leaf: work.rewrite_leaf,
        ..
    };
    connection.informational.lane_key = work.key;
    connection.informational.lane_wake = start.owner_writers[work.key.owner];
    connection.completion.execution = ExecutionOutcome.Completed;
    return connection;
}

fn execute_h1_lane_work<R, A, H, L, E>(start: LaneStart, work: ExecWork, driver: LifecycleDriver<R, A> & ,
    hooks: HookState&, date_cache: ResponseDateCache[:]) -> LaneReply {
        let options = lane_server_options(start);
        var head: u8[16384] = [0; 16384];
        var body: u8[65536] = [0; 65536];
        var staging: u8[1] = [0];
        var connection = init_lane_connection(start, work);
        var timing: TimingFacts[1] = [work.timing];
        if work.response_policy.server_timing != ServerTiming.Off {
            connection.timing = timing;
        }
        scan_head(connection.scan, work.head, options.limits);
        var input = work.head;
        var request = work.body;
        let buffers = ConnectionBuffers {
            input: input,
            head: head[..start.options.response_head_bytes_max],
            body: body[..start.options.response_body_bytes_max],
            request: request,
            staging: staging,
            hooks: hooks,
            identity: options.response_identity,
            date_cache: date_cache,
            rewrite_plan: header_rewrite_view(driver.plan),
        };
        fn dispatch(state: LifecycleDriver<R, A> & , ctx: BufferedContext&) {
            dispatch_lifecycle_route(state, ctx, H);
            if ctx.response.error == ResponseError.OutputLimit || ctx.response.error == ResponseError.HeaderBytesLimit {
                let audit = ctx.audit;
                if audit {
                    audit.execution = ExecutionOutcome.OutputLimit;
                }
            }
        }

        fn observe(state: LifecycleDriver<R, A> & , event: ServerEvent) -> HookResult {
            return observe_lifecycle(state, event, L);
        }
        let outcome = build_lane_response(connection, buffers, options, driver, dispatch, observe, E);
        return LaneReply {
            key: work.key,
            rewrite_failed: connection.rewrite_failed,
            outcome: outcome,
            head: head[..connection.head_bytes + connection.terminal_bytes],
            body: body[..connection.body_bytes],
            completion: connection.completion,
            close_after_reply: connection.close_after_reply,
            terminal_bytes: connection.terminal_bytes,
            timing: timing_snapshot(connection.timing),
            timing_pending: connection.timing_pending,
            timing_cap: connection.timing_cap,
        };
    }

fn lane_response_policy<R>(flat: FlatResponsePolicyState, plan: RoutePlan<R>&, leaf: i64) -> ResponsePolicyState {
    return full_response_policy(flat, plan, leaf);
}

fn lane_server_options(start: LaneStart) -> ServerOptions {
    var options = worker_server_options(start.server);
    options.limits.head_bytes_max = start.options.head_bytes_max;
    options.limits.body_bytes_max = start.options.body_bytes_max;
    options.limits.output_bytes_max = start.options.response_body_bytes_max;
    options.response_head_bytes_max = min(options.response_head_bytes_max, start.options.response_head_bytes_max);
    return options;
}

fn build_lane_response<D, H, O, E>(connection: Connection&, buffers: ConnectionBuffers,
    options: ServerOptions, driver: D&) -> ExecutionOutcome {
        var fields: HeaderView[>..] = [];
        var index: HeaderIndexEntry[>..] = [];
        let parsed = parse_head(buffers.input, fields, index, options.limits);
        if parsed.result != HeadResult.Complete {
            return ExecutionOutcome.InputLimit;
        }
        var resolved = RedirectResolved {
        };
        let eff_parsed = resolve_h1_dispatch_head(
            driver, connection.listener_id, connection.tls_provider != 0, parsed, resolved);
        connection.http_minor = parsed.http_minor;
        let request = Request {
            server_timing: connection.response_policy.server_timing,
            listener_id: connection.listener_id,
            client_addr: connection.client_addr,
            actual_peer_addr: connection.actual_peer_addr,
            dst_addr: connection.dst_addr,
            http_version: if parsed.http_minor == 0 {
                HttpVersion.Http10
            } else {
                HttpVersion.Http11
            },
            tls: connection.tls_provider != 0,
            host: driver_selected_host(driver, connection.host_selection),
            host_selection: connection.host_selection,
            route_id: connection.completion.route_id,
            raw_suffix_start: connection.completion.raw_suffix_start,
            method: eff_parsed.method,
            target: eff_parsed.target,
            headers: fields,
            header_index: index,
            body_framing: parsed.framing,
            body_state: RequestBody.Buffered {
                bytes: buffers.request
            },
            ..
        };
        let wire = ResponseWireOptions {
            http_minor: parsed.http_minor,
            request_method: eff_parsed.method,
            close: connection.close_after_reply,
            ..
        };
        let failure = application_reply(connection, buffers, options, request, wire, driver, H, O);
        if buffers.hooks.failure != HookResult.Ok {
            return ExecutionOutcome.Unavailable;
        }
        if failure.error != ResponseError.None {
            render_reply(connection, buffers, options, wire, failure, E);
        }
        return if failure.error == ResponseError.OutputLimit || failure.error == ResponseError.HeaderBytesLimit
            || failure.error == ResponseError.HeaderCountLimit {
                ExecutionOutcome.OutputLimit
        } else {
            ExecutionOutcome.Completed
        };
    }

fn lane_work_matches<R>(start: LaneStart, work: ExecWork, plan: RoutePlan<R>) -> bool {
    if plan.issue.error != RouteError.None
        || work.completion.selection != CompletionSelection.Matched
        || work.completion.route_id < 0 || work.completion.route_id >= plan.entries.len
        || work.host_selection.status == HostSelectStatus.Unmatched
        || work.host_selection.scope < 0 || work.host_selection.scope >= plan.host_scopes.len {
            return false;
    }
    let entry = plan.entries[work.completion.route_id];
    if entry.scope != work.host_selection.scope {
        return false;
    }
    return match entry.options.execution {
        Inherit => false,
        Inline => false,
        Lane lane => lane.index == start.lane && work.lane == start.lane,
        Serialized selected => start.lane == 0 && work.lane == 0
            && selected.lane == start.options.serialized_name && valid_serialized_name(selected.lane),
    };
}
