namespace silly;

import src.http.response.response_identity;
import src.http2.hpack.hpack;
import src.http2.session.connection;
import src.http2.session.requests;
import src.http2.session.responses;
import src.observability.status.counters;
import src.policy.header_rewrite.header_rewrite;
import src.policy.response_policy;
import src.routing.redirect.redirect_dispatch;
import src.routing.redirect.redirect_types;
import src.runtime.execution.executor;
import src.runtime.execution.executor_response;
import src.runtime.execution.executor_types;

fn h2_queue_execution(driver: NoState&, owner: H2OwnerStorage&, session: H2ConnectionState&,
    key: H2StreamKey) -> ExecutionOutcome {
        return ExecutionOutcome.Unavailable;
    }

fn h2_queue_execution<R>(driver: RoutePlan<R>&, owner: H2OwnerStorage&, session: H2ConnectionState&,
    key: H2StreamKey) -> ExecutionOutcome {
        return ExecutionOutcome.Unavailable;
    }

fn h2_queue_execution<R, A>(driver: RouteDriver<R, A> & , owner: H2OwnerStorage&, session: H2ConnectionState&,
    key: H2StreamKey) -> ExecutionOutcome {
        return ExecutionOutcome.Unavailable;
    }

fn h2_queue_execution<R, A, S>(driver: StreamDriver<R, A, S> & , owner: H2OwnerStorage&, session: H2ConnectionState&,
    key: H2StreamKey) -> ExecutionOutcome {
        return ExecutionOutcome.Unavailable;
    }

fn h2_queue_execution<R, A>(driver: LifecycleDriver<R, A> & , owner: H2OwnerStorage&, session: H2ConnectionState&,
    key: H2StreamKey) -> ExecutionOutcome {
        if !h2_stream_current(owner.streams, key) || key.connection_generation != session.generation {
            return ExecutionOutcome.Abandoned;
        }
        let request .= owner.requests[key.slot];
        let executor .= driver.executor;
        if request.headers.bytes.len > executor.options.head_bytes_max
            || request.request_count > executor.options.body_bytes_max {
                return ExecutionOutcome.InputLimit;
        }
        var encoded: u8[..H2_HEADER_BLOCK_MAX] = [];
        if hpack::encode(request.headers, encoded, -1) != hpack::HpackResult.Ok
            || encoded.len > executor.options.head_bytes_max {
                return ExecutionOutcome.InputLimit;
        }
        let clock = silly_transport::monotonic_ms();
        if clock.status != silly_transport::IoStatus.Ready
            || executor.options.task_timeout_ms > 0x7fffffffffffffff - clock.count {
                return ExecutionOutcome.Unavailable;
        }
        request.execution_deadline = clock.count + executor.options.task_timeout_ms;
        let body = h2_request_payload(owner, key.slot);
        let work = ExecWork {
            accepted_h2: true,
            listener_id: request.completion.listener_id,
            client_addr: request.client_addr,
            actual_peer_addr: request.actual_peer_addr,
            dst_addr: request.dst_addr,
            tls: request.tls,
            host_selection: request.admission.host,
            key: TransferKey {
                owner: executor.owner,
                slot: key.slot,
                connection_generation: key.connection_generation,
                request_generation: key.slot_generation,
                stream_id: key.stream_id,
            },
            lane: request.admission.execution_lane,
            deadline_ms: request.execution_deadline,
            head: encoded,
            body: body[..request.request_count],
            completion: request.completion,
            response_policy: FlatResponsePolicyState {
                emit_request_errors: request.policy.emit_request_errors,
                server_timing: request.policy.server_timing,
                error: request.policy.error,
                error_policy: request.policy.error_policy,
                cors: request.policy.cors,
                allow: request.policy.allow,
                method_not_allowed: request.policy.method_not_allowed,
            },
            rewrite_leaf: request.rewrite_leaf,
            peer_header_list_limit: session.settings.max_header_list_size,
            close_after_reply: false,
            timing: timing_snapshot(request.timing),
        };
        return submit_executor(executor, work);
    }

struct H2LaneResponse {
    date_cache: ResponseDateCache[:] = EMPTY_RESPONSE_DATE_CACHE,
    options: ServerOptions,
    hooks: HookState&,
    policy: ResponsePolicyState,
    request_env: RequestEnvView = RequestEnvView {
    },
    peer_limit: i64,
    head_limit: i64,
    body_limit: i64,
    wake: i32,
}

fn execute_h2_lane_work<R, A, H, L, E>(start: LaneStart, work: ExecWork, driver: LifecycleDriver<R, A> & ,
    hooks: HookState&, options: ServerOptions, date_cache: ResponseDateCache[:]) -> LaneReply {
        var reply = LaneReply {
            key: work.key,
            completion: work.completion,
            close_after_reply: false,
            timing: work.timing,
            ..
        };
        var decoder = hpack::HpackDecoder {
        };
        var decoded = hpack::HpackFields {
        };
        if hpack::decode(decoder, work.head, decoded) != hpack::HpackResult.Ok {
            reply.outcome = ExecutionOutcome.InputLimit;
            return reply;
        }
        let parsed = h2_request_head(decoded).parsed;
        if parsed.result != HeadResult.Complete {
            reply.outcome = ExecutionOutcome.InputLimit;
            return reply;
        }
        var cookie: u8[>..] = [];
        var views: HeaderView[>..] = [];
        h2_request_views(decoded, parsed, cookie, views);
        let index = h2_request_index(views);
        var resolved = RedirectResolved {
        };
        let eff_parsed = resolve_h1_dispatch_head(
            driver, work.listener_id, work.tls, parsed, resolved);
        let request = Request {
            server_timing: work.response_policy.server_timing,
            listener_id: work.listener_id,
            client_addr: work.client_addr,
            actual_peer_addr: work.actual_peer_addr,
            dst_addr: work.dst_addr,
            http_version: HttpVersion.Http2,
            tls: work.tls,
            host: driver_selected_host(driver, work.host_selection),
            host_selection: work.host_selection,
            route_id: work.completion.route_id,
            raw_suffix_start: work.completion.raw_suffix_start,
            method: eff_parsed.method,
            target: eff_parsed.target,
            headers: views,
            header_index: index,
            body_framing: parsed.framing,
            body_state: RequestBody.Buffered {
                bytes: work.body
            },
        };
        return h2_lane_response(driver, request, reply, H2LaneResponse {
            options: options,
            hooks: hooks,
            date_cache: date_cache,
            policy: lane_response_policy(work.response_policy, driver.plan, work.rewrite_leaf),
            request_env: request_env_view(driver.plan, work.rewrite_leaf),
            peer_limit: work.peer_header_list_limit,
            head_limit: start.options.response_head_bytes_max,
            body_limit: start.options.response_body_bytes_max,
            wake: start.owner_writers[work.key.owner],
        }, H, L, E);
    }

fn lane_informational(lane: H2LaneResponse, key: TransferKey) -> InformationalOutput {
    return InformationalOutput {
        cap: min(lane.head_limit, lane.options.response_head_bytes_max),
        count_max: lane.options.limits.header_count_max,
        bytes_max: lane.options.limits.header_bytes_max,
        line_max: lane.options.limits.header_line_bytes_max,
        policy: lane.options.send_informational,
        http2: true,
        peer_limit: lane.peer_limit,
        lane_wake: lane.wake,
        lane_key: key,
        ..
    };
}

fn h2_lane_response<R, A, H, L, E>(driver: LifecycleDriver<R, A> & , request: Request, initial: LaneReply,
    lane: H2LaneResponse) -> LaneReply {
        var reply = initial;
        var fields: HeaderField[>..] = [];
        var headers: u8[>..] = [];
        var output: u8[>..] = [];
        var response = Response {
            limits: lane.options.limits,
            header_fields: fields,
            header_bytes: headers,
            output: output,
        };
        var interim = lane_informational(lane, reply.key);
        var offer = InformationalOffer {
            state: interim,
            bytes: EMPTY_INFORMATIONAL_STORAGE,
            rewrite_early: lane.policy.rewrite_early,
            request_env: lane.request_env,
        };
        var ctx = Context<A, NoStream> {
            request: request,
            response: response,
            app: driver.app,
            informational_output: offer,
            audit: reply.completion,
            logger: lane.options.resolved_logger,
        };
        dispatch_route(driver.plan, ctx, H);
        reply.completion.status = response.status;
        reply.completion.handler_outcome = handler_outcome(response, RouteSelection.Matched);
        reply.completion.handler_ran = true;
        reply.completion.execution = ExecutionOutcome.Completed;
        fn observe(state: LifecycleDriver<R, A> & , event: ServerEvent) -> HookResult {
            return observe_lifecycle(state, event, L);
        }
        observe_server(driver, lane.hooks, ServerEvent.HandlerFinished {
            completion: reply.completion
        }, observe);
        var failure = response_failure(response);
        if failure.error != ResponseError.None {
            if failure.error == ResponseError.OutputLimit || failure.error == ResponseError.HeaderBytesLimit
                || failure.error == ResponseError.HeaderCountLimit {
                    reply.outcome = ExecutionOutcome.OutputLimit;
            }
            response.header_fields.clear();
            response.trailer_count = 0;
            response.header_bytes.clear();
            response.output.clear();
            response.phase = ResponsePhase.Empty;
            response.error = ResponseError.None;
            failure.method = reply.completion.method;
            failure.target.append(reply.completion.target);
            E(response, failure);
        }
        if response_failure(response).error != ResponseError.None
            || apply_response_policy(response, lane.policy) != ResponseError.None {
                reply.outcome = ExecutionOutcome.Unavailable;
                return reply;
        }
        if apply_header_rewrite(response, lane.policy.rewrite_final) != ResponseError.None {
            reply.rewrite_failed = true;
            reply.outcome = ExecutionOutcome.Unavailable;
            return reply;
        }
        if select_response_identity(response, lane.options.response_identity, lane.date_cache) != ResponseError.None
            || maybe_compress_buffered_response(driver, request, response) != ResponseError.None {
                reply.outcome = ExecutionOutcome.OutputLimit;
                return reply;
        }
        return encode_h2_lane_response(response, request.method, reply, lane);
    }

fn encode_h2_lane_response(response: Response&, method: u8[:], initial: LaneReply, lane: H2LaneResponse) -> LaneReply {
    var reply = initial;
    var encoded: u8[..H2_HEADER_BLOCK_MAX] = [];
    var timing: TimingFacts[1] = [reply.timing];
    let plan = h2_encode_timed_response(response, ResponseWireOptions {
        request_method: method,
        ..
    }, encoded, timing, H2TimingOptions {
        peer_limit: lane.peer_limit,
        mode: lane.policy.server_timing,
        cap: lane.head_limit,
        ..
    });
    reply.timing = timing[0];
    if plan.error != ResponseError.None || encoded.len > lane.head_limit
        || plan.body_bytes > lane.body_limit || plan.body_bytes < 0 {
            reply.outcome = ExecutionOutcome.OutputLimit;
            return reply;
    }
    reply.head.append(encoded);
    reply.header_list_bytes = plan.header_list_bytes;
    reply.terminal_bytes = plan.terminal_bytes;
    reply.terminal_header_list = plan.terminal_header_list;
    reply.timing_pending = plan.timing_pending;
    reply.timing_cap = lane.head_limit;
    reply.body.append(response.output[..plan.body_bytes]);
    reply.completion.status = response.status;
    return reply;
}

struct H2ExecutionFailure {
    outcome: ExecutionOutcome,
    source: StatusSource?,
    rewrite_failed: bool = false,
}

fn h2_execution_failure<R, E>(owner: H2OwnerStorage&, session: H2ConnectionState&, key: H2StreamKey,
    options: ServerOptions, plan: RoutePlan<R>&, facts: H2ExecutionFailure) -> bool {
        let outcome = facts.outcome;
        let source = facts.source;
        status_generated(source, execution_status(outcome));
        let request .= owner.requests[key.slot];
        var fields: HeaderField[>..] = [];
        var headers: u8[>..] = [];
        var output: u8[>..] = [];
        var response = Response {
            limits: options.limits,
            header_fields: fields,
            header_bytes: headers,
            output: output,
        };
        let failure = ResponseFailure {
            kind: if outcome == ExecutionOutcome.Deadline {
                ResponseFailureKind.Timeout
            } else {
                ResponseFailureKind.Admission
            },
            status: execution_status(outcome),
            timeout: request.completion.timeout,
            method: request.completion.method,
            target: request.completion.target,
            ..
        };
        E(response, failure);
        let status = execution_status(outcome);
        let response_policy = full_response_policy(request.policy, plan, request.rewrite_leaf);
        if response_failure(response).error == ResponseError.None
            && apply_response_policy(response, response_policy) == ResponseError.None {
                let rewrite_error = if facts.rewrite_failed {
                    ResponseError.None
                } else {
                    apply_header_rewrite(response, response_policy.rewrite_final)
                };
                if rewrite_error == ResponseError.None
                    && select_response_identity(response, owner.identity, owner.date_cache) == ResponseError.None {
                        if h2_stage_buffered_response(owner, session, key, response, request.completion.method,
                            H2StageTiming {
                                cap: options.response_head_bytes_max, ..
                            }) {
                                return true;
                            }
                }
        }
        return h2_minimal_error(owner, session, key, options, status);
    }

fn apply_h2_executor_reply<Tag, R, E>(storage: ServerStorage&, options: ServerOptions, executor: ExecutorOwner&,
    reply: ExecReply<Tag>, now: i64, plan: RoutePlan<R>&) -> bool {
        if reply.key.owner != executor.owner || reply.key.slot < 0 || reply.key.slot >= storage.http2.requests.len {
            return false;
        }
        let key = storage.http2.streams.slots[reply.key.slot].key;
        if !h2_stream_current(storage.http2.streams, key) || key.stream_id != reply.key.stream_id
            || key.connection_generation != reply.key.connection_generation
            || key.slot_generation != reply.key.request_generation {
                return false;
        }
        let request .= storage.http2.requests[key.slot];
        let session .= storage.http2.connections[key.connection_slot];
        if request.cancelled
            || request.completion.execution != ExecutionOutcome.Queued {
                return false;
        }
        if reply.informational {
            if now >= request.execution_deadline {
                return false;
            }
            if reply.header_list_bytes > session.settings.max_header_list_size {
                h2_abort_executor_response(storage.http2, session, key);
                return false;
            }
            let retained = retain_lane_informational(request.informational, h2_informational_payload(storage.http2,
                key.slot), reply.head, reply.header_list_bytes);
            if retained {
                h2_mark_ready(storage.http2, session, key);
            }
            return retained;
        }
        var outcome = reply.outcome;
        let target = h2_response_payload(storage.http2, key.slot);
        let fits = reply.head.len <= request.header_block.cap && reply.body.len <= target.len
            && reply.header_list_bytes <= session.settings.max_header_list_size
            && reply.terminal_header_list <= session.settings.max_header_list_size;
        if now >= request.execution_deadline {
            outcome = ExecutionOutcome.Deadline;
        } else if !fits {
            outcome = ExecutionOutcome.OutputLimit;
        }
        let previous_wire = request.completion.wire_bytes;
        request.completion = reply.completion;
        request.completion.wire_bytes = previous_wire;
        request.completion.execution = outcome;
        if outcome == ExecutionOutcome.Deadline {
            request.completion.timeout = TimeoutKind.Execution;
        }
        let rendered = outcome == ExecutionOutcome.OutputLimit && reply.outcome == outcome && fits
            && reply.head.len > 0 && now < request.execution_deadline;
        if reply.head.len == 0 || (outcome != ExecutionOutcome.Completed && !rendered) {
            if !h2_execution_failure(storage.http2, session, key, options, plan, H2ExecutionFailure {
                outcome: outcome,
                source: storage.hooks.status_source,
                rewrite_failed: reply.rewrite_failed,
            }, E) {
                h2_abort_executor_response(storage.http2, session, key);
            }
            return true;
        }
        if rendered {
            status_generated(storage.hooks.status_source, execution_status(outcome));
        }
        retain_h2_executor_reply(request, target, reply);
        h2_mark_ready(storage.http2, session, key);
        return true;
    }

fn retain_h2_executor_reply<Tag>(request: H2RequestSlot&, target: u8[:], reply: ExecReply<Tag>) {
    request.header_block.append(reply.head);
    copy_server_bytes(target, reply.body);
    request.response_count = reply.body.len;
    request.response_header_list = reply.header_list_bytes;
    request.terminal_bytes = reply.terminal_bytes;
    request.terminal_header_list = reply.terminal_header_list;
    if request.timing.len > 0 {
        request.timing[0] = reply.timing;
    }
    request.timing_pending = reply.timing_pending;
    request.timing_cap = reply.timing_cap;
    request.response_ready = true;
}

fn h2_abort_executor_response(owner: H2OwnerStorage&, session: H2ConnectionState&, key: H2StreamKey) {
    owner.requests[key.slot].cancelled = true;
    h2_remove_key(session.ready_keys, key);
    if !h2_control_code(session, 3, key.stream_id, 2) {
        h2_fail(session, 2);
    }
}

fn expire_h2_executions<R, E>(storage: ServerStorage&, options: ServerOptions, now: i64, plan: RoutePlan<R>&) {
    for index in storage.http2.streams.active_slots {
        let stream .= storage.http2.streams.slots[index];
        let request .= storage.http2.requests[index];
        if stream.phase == H2StreamPhase.Free || request.cancelled
            || request.completion.execution != ExecutionOutcome.Queued
            || now < request.execution_deadline {
                continue;
        }
        request.completion.execution = ExecutionOutcome.Deadline;
        request.completion.timeout = TimeoutKind.Execution;
        let session .= storage.http2.connections[stream.key.connection_slot];
        if !h2_execution_failure(storage.http2, session, stream.key, options, plan, H2ExecutionFailure {
            outcome: ExecutionOutcome.Deadline,
            source: storage.hooks.status_source,
            ..
        }, E) {
            h2_abort_executor_response(storage.http2, session, stream.key);
        }
    }
}
