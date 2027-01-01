namespace silly;

import src.http2.session.connection;
import src.http2.session.responses;
import src.http2.session.streaming;
import src.routing.redirect.redirect_dispatch;
import src.routing.redirect.redirect_types;
import src.routing.reproxy.reproxy_buffered;
import src.streaming.core.stream_driver;
import src.streaming.stream_flow.stream_transport;
import src.tunnel.connect.connect_dialer;
import src.tunnel.connect.connect_dialer_types;
import src.tunnel.connect.connect_handler;

fn park_h2_prefix_reply(driver: NoState&, owner: H2OwnerStorage&, key: H2StreamKey, turn: H2Turn&) -> bool {
    return false;
}

fn park_h2_prefix_reply<R>(driver: RoutePlan<R>&, owner: H2OwnerStorage&, key: H2StreamKey, turn: H2Turn&) -> bool {
    return false;
}

fn park_h2_prefix_reply<R, A>(driver: RouteDriver<R, A> & , owner: H2OwnerStorage&,
    key: H2StreamKey, turn: H2Turn&) -> bool {
        return false;
    }

fn park_h2_prefix_reply<R, A>(driver: LifecycleDriver<R, A> & , owner: H2OwnerStorage&,
    key: H2StreamKey, turn: H2Turn&) -> bool {
        return false;
    }

fn park_h2_prefix_reply<R, A, S>(driver: StreamDriver<R, A, S> & , owner: H2OwnerStorage&,
    key: H2StreamKey, turn: H2Turn&) -> bool {
        let slot .= driver.slots[driver.current];
        if !slot.start.prefix_pending {
            return false;
        }
        slot.prefix_generation = key.connection_generation;
        slot.prefix_request_generation = key.slot_generation;
        slot.prefix_poll_at = turn.now + 1;
        owner.requests[key.slot].stream_dispatched = true;
        if !h2_stream_producer_active(owner.streams, key.slot) {
            owner.streams.producer_active.push(key.slot);
        }
        return true;
    }

fn h2_prefix_poll_ready<S>(slot: StreamSlot<S>&, now: i64) -> bool {
    if now < slot.prefix_poll_at {
        return false;
    }
    if !slot.start.prefix_index.retrying {
        let result = file_status(slot.start.prefix_file);
        if result.status == FileStatus.Pending {
            slot.prefix_poll_at = now + 1;
            return false;
        }
    }
    return true;
}

fn h2_cancel_connect_owner(tunnels: TunnelStorage?, key: H2StreamKey) {
    if tunnels {
        connect_dialer_cancel_owner(tunnels.connect_dialer, ConnectOwnerKey {
            is_h2: true,
            owner_slot: key.slot,
            conn_gen: key.connection_generation,
            req_gen: key.slot_generation,
        });
    }
}

fn h2_cancel_stale_prefix<R, A, S, F>(storage: ServerStorage&, driver: StreamDriver<R, A, S> & ,
    slot: StreamSlot<S>&, key: H2StreamKey, index: i64, limit: i64) {
        h2_cancel_connect_owner(storage.tunnels, key);
        release_driver_reproxy(driver, limit + index, key.stream_id);
        cancel_stream_slot(slot, F);
        h2_remove_producer(storage.http2.streams, index);
    }

fn service_h2_pending_prefix<R, A, S, H, F, O>(storage: ServerStorage&, options: ServerOptions,
    driver: StreamDriver<R, A, S> & , index: i64, now: i64) {
        let slot .= driver.slots[options.connections_max + index];
        let key = storage.http2.streams.slots[index].key;
        let request .= storage.http2.requests[index];
        if !h2_stream_current(storage.http2.streams, key)
            || !prefix_lookup_current(slot, key.connection_generation, key.slot_generation) || request.cancelled {
                h2_cancel_stale_prefix(storage, driver, slot, key, index, options.connections_max, F);
                return;
        }
        let connect_state = h2_connect_prefix_ready(storage.tunnels.connect_dialer, key);
        if connect_state == 1 || (connect_state == 0 && !h2_prefix_poll_ready(slot, now)) {
            return;
        }
        let session .= storage.http2.connections[key.connection_slot];
        let head = h2_request_head(request.headers, session.limits.enable_connect_protocol);
        let parsed = head.parsed;
        var cookie: u8[>..] = [];
        var views: HeaderView[>..] = [];
        h2_request_views(request.headers, parsed, cookie, views);
        let header_index = h2_request_index(views);
        let body = h2_request_payload(storage.http2, index);
        var resolved = RedirectResolved {
        };
        let eff_parsed = resolve_h1_dispatch_head(
            driver, request.completion.listener_id, request.tls, parsed, resolved);
        let app_request = Request {
            server_timing: request.policy.server_timing,
            listener_id: request.completion.listener_id,
            client_addr: request.client_addr,
            actual_peer_addr: request.actual_peer_addr,
            dst_addr: request.dst_addr,
            http_version: HttpVersion.Http2,
            tls: request.tls,
            host: driver_selected_host(driver, request.admission.host),
            host_selection: request.admission.host,
            route_id: request.admission.route_id,
            raw_suffix_start: request.admission.raw_suffix_start,
            method: eff_parsed.method,
            target: eff_parsed.target,
            headers: views,
            header_index: header_index,
            body_framing: parsed.framing,
            body_state: RequestBody.Buffered {
                bytes: body[..request.request_count]
            },
            ..
        };
        var turn = H2Turn {
            options: options,
            hooks: storage.hooks,
            now: now,
            ..
        };
        h2_remove_producer(storage.http2.streams, index);
        slot.start.prefix_resume = true;
        if !h2_application_reply(storage.http2, session, turn, driver, H2ApplicationRequest {
            key: key,
            request: app_request,
            streaming_input: false,
            queued_outcome: ExecutionOutcome.None,
            endpoint_cache: session.endpoint_cache,
        }, H, default_response_error, O) {
            release_driver_reproxy(driver, options.connections_max + index, key.stream_id);
            cancel_stream_slot(slot, F);
            h2_reset_request(storage.http2, session, key.stream_id, 2, driver, storage.hooks, O);
        } else {
            h2_mark_ready(storage.http2, session, key);
        }
    }

fn h2_stream_after_timer<S>(slot: StreamSlot<S>&) -> bool {
    if terminal(slot.producer.continuation) {
        return false;
    }
    return match slot.producer.continuation.wake {
        After _ => true,
        _ => false,
    };
}

fn cancel_h2_prefix_reply<O>(owner: H2OwnerStorage&, key: H2StreamKey,
    driver: NoState&, hooks: HookState&) {
    }

fn cancel_h2_prefix_reply<R, O>(owner: H2OwnerStorage&, key: H2StreamKey,
    driver: RoutePlan<R>&, hooks: HookState&) {
    }

fn cancel_h2_prefix_reply<R, A, O>(owner: H2OwnerStorage&, key: H2StreamKey,
    driver: RouteDriver<R, A> & , hooks: HookState&) {
    }

fn cancel_h2_prefix_reply<R, A, O>(owner: H2OwnerStorage&, key: H2StreamKey,
    driver: LifecycleDriver<R, A> & , hooks: HookState&) {
    }

fn cancel_h2_prefix_reply<R, A, S, O>(owner: H2OwnerStorage&, key: H2StreamKey,
    driver: StreamDriver<R, A, S> & , hooks: HookState&) {
        let slot_index = driver.slots.len - owner.requests.len + key.slot;
        h2_cancel_connect_owner(owner.tunnels, key);
        release_driver_reproxy(driver, slot_index, key.stream_id);
        let slot .= driver.slots[slot_index];
        if !prefix_lookup_current(slot, key.connection_generation, key.slot_generation) {
            return;
        }
        cancel_prefix_lookup(slot);
        let completion .= owner.requests[key.slot].completion;
        completion.handler_outcome = HandlerOutcome.Failed {
            error: ResponseError.Transport
        };
        observe_server(driver, hooks, ServerEvent.HandlerFinished {
            completion: completion
        }, O);
    }
