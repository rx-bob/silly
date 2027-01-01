namespace silly;

import src.http.response.response_identity;
import src.http.response.response_wire_types;
import src.http2.session.connection;
import src.http2.session.response.encoding;
import src.policy.header_rewrite.header_rewrite;
import src.policy.response_policy_headers;
import src.policy.response_policy_types;
import src.policy.throttle_response.throttle_h2;
import src.request.headers.headers;
import src.response.response;
import src.runtime.lifecycle.lifecycle_types;
import src.streaming.core.stream_driver;
import src.streaming.metadata.stream_metadata;

struct H2StreamHeadInput {
    now: i64 = 0,
    throttle_enabled: bool = false,
    slot_index: i64 = -1,
    conn_gen: u64 = 0,
    stream_gen: u64 = 0,
    response_policy: ResponsePolicyState = ResponsePolicyState {
    },
}

fn h2_finalize_stream_head<S>(slot: StreamSlot<S>&, request: H2RequestSlot&, session: H2ConnectionState&,
    owner: H2OwnerStorage&, head_in: H2StreamHeadInput, hooks: HookState&) -> bool {
        let metadata = slot.producer.continuation.metadata;
        var fields: HeaderField[>..] = [];
        var bytes: u8[>..] = [];
        var output: u8[>..] = [];
        var response = Response {
            limits: slot.retained_limits,
            header_fields: fields,
            header_bytes: bytes,
            output: output,
            phase: ResponsePhase.Prepared,
            status: metadata.status,
            mode: ResponseBodyMode.Stream,
            ..
        };
        var options = ResponseWireOptions {
            request_method: slot.request_method,
            stream_length: metadata.representation_length,
            ..
        };
        if restore_stream_headers(slot, response) != ResponseError.None
            || apply_response_policy(response, head_in.response_policy) != ResponseError.None
            || apply_header_rewrite(response, head_in.response_policy.rewrite_final) != ResponseError.None {
                return false;
        }
        h2_apply_response_throttle(hooks, head_in.throttle_enabled, H2ThrottleArm {
            slot_index: head_in.slot_index,
            conn_gen: head_in.conn_gen,
            stream_gen: head_in.stream_gen,
            method: slot.request_method,
            now_ms: head_in.now,
        }, response);
        if slot.request_method == "HEAD" || metadata.status == 304 {
            options.representation_length = metadata.representation_length;
        }
        if request.timing.len > 0 && request.policy.server_timing != ServerTiming.Off {
            request.timing[0].proxy = metadata.proxy_timing_early;
        }
        if select_response_identity(response, owner.identity, owner.date_cache, metadata.upstream)
            != ResponseError.None {
                return false;
        }
        let comp_options = ResponseWireOptions {
            request_method: if slot.request_method == "HEAD" {
                "HEAD"
            } else {
                "GET"
            },
            stream_length: options.stream_length,
            representation_length: options.representation_length,
            ..
        };
        if activate_stream_compressor(slot.compressor, response, comp_options,
            metadata.mime_compressible_known, metadata.mime_compressible) != ResponseError.None {
                return false;
            }
        if slot.compressor.active {
            options.stream_length = -1;
        }
        let plan = h2_encode_timed_response(response, options, request.header_block, request.timing, H2TimingOptions {
            peer_limit: session.settings.max_header_list_size,
            mode: request.policy.server_timing,
            cap: slot.retained_cap,
            ..
        });
        return h2_commit_stream_head(slot, request, response, plan);
    }

fn h2_commit_stream_head<S>(slot: StreamSlot<S>&, request: H2RequestSlot&,
    response: Response&, plan: H2TimedResponsePlan) -> bool {
        let metadata = slot.producer.continuation.metadata;
        request.timing_pending = plan.timing_pending;
        request.timing_head_bytes = plan.timing_head_bytes;
        request.timing_cap = slot.retained_cap;
        if plan.error != ResponseError.None || request.header_block.len > slot.retained_cap {
            return false;
        }
        slot.fixed_remaining = plan.body_bytes;
        slot.trailers_eligible = plan.trailers_eligible;
        if !retain_completion_metadata(slot, response) {
            return false;
        }
        slot.deferred = false;
        request.response_ready = true;
        request.response_header_list = plan.header_list_bytes;
        request.output_finished = plan.body_bytes == 0 && !slot.trailers_eligible;
        request.completion.status = metadata.status;
        return true;
    }
