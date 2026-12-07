namespace silly;

import quill from "../../../../vendors/quill";

import std;

import src.http.response.wire_transfer;
import src.http2.session.connection;
import src.http2.session.output;
import src.http2.session.streams;
import src.runtime.lifecycle.lifecycle_types;
import src.server.connection.connection;
import src.server.core.server_options;
import src.transport.transport;

struct H2OfferTrace {
    cursor: i64,
    retry: bool,
    identity: i64,
    start: i64,
    length: i64,
}

fn h2_observe_storage(options: ServerOptions, connections: i64, streams: i64, request: i64, response: i64) {
    if options.http2_test_observations && quill::enabled(options.resolved_logger, quill::INFO) {
        options.resolved_logger.info("h2 test storage") {
            event =>
            event.int("connection_slots", connections);
            event.int("stream_slots", streams);
            event.int("request_bytes", request);
            event.int("response_bytes", response);
        };
    }
}

fn h2_observe_lease(owner: H2OwnerStorage&, session: H2ConnectionState&, connection: Connection&,
    key: H2StreamKey, hooks: HookState&) {
    if owner.test_observations <= 0 {
        return;
    }
    owner.test_observations -= 1;
    hooks.logger.info("h2 test lease") {
        event =>
        event.int("connection_slot", key.connection_slot);
        event.text("connection_generation", str(key.connection_generation));
        event.int("stream_id", key.stream_id);
        event.int("stream_slot", key.slot);
        event.text("stream_generation", str(key.slot_generation));
        event.int("active", owner.streams.active);
        event.int("descriptor", connection.socket.fd);
        event.int("tls_session", connection.tls_session);
        event.int("table", silly_transport::silly_native_tls_offer_identity(session.hpack.table_bytes));
        event.int("request", silly_transport::silly_native_tls_offer_identity(h2_request_payload(owner, key.slot)));
        event.int("response", silly_transport::silly_native_tls_offer_identity(h2_response_payload(owner, key.slot)));
    };
}

fn h2_observe_admission(owner: H2OwnerStorage&, session: H2ConnectionState&, key: H2StreamKey, hooks: HookState&) {
    if owner.test_observations <= 0 {
        return;
    }
    owner.test_observations -= 1;
    let request .= owner.requests[key.slot];
    hooks.logger.info("h2 test admission") {
        event =>
        event.int("stream_id", key.stream_id);
        event.int("running", session.running_requests);
        event.int("streaming", session.streaming_requests);
        event.int("pending", session.pending_keys.len);
        event.int("input_retained", request.request_count - request.input_delivered);
        event.int("input_reserved", h2_request_payload(owner, key.slot).len);
        event.int("output_reserved", h2_response_payload(owner, key.slot).len);
    };
}

fn h2_observe_terminal(owner: H2OwnerStorage&, key: H2StreamKey, request: H2RequestSlot&, hooks: HookState&) {
    if owner.test_observations <= 0 {
        return;
    }
    owner.test_observations -= 1;
    hooks.logger.info("h2 test terminal") {
        event =>
        event.int("connection_slot", key.connection_slot);
        event.text("connection_generation", str(key.connection_generation));
        event.int("stream_id", key.stream_id);
        event.int("stream_slot", key.slot);
        event.text("stream_generation", str(key.slot_generation));
        event.int("handler", if request.completion.handler_ran {
                1
            } else {
                0
            });
        event.text("outcome", if request.completion.transfer == TransferOutcome.Delivered {
                "delivered"
            } else {
                "cancelled"
            });
        event.int("status", request.completion.status);
        event.int("payload", request.response_sent);
    };
}

fn h2_observe_offer(owner: H2OwnerStorage&, connection: Connection&, offer: H2WriteOffer&,
    result: WireWrite, trace: H2OfferTrace, hooks: HookState&) {
    if owner.test_observations <= 0 || connection.tls_session == 0
        || (!trace.retry && result.status != WireStatus.Blocked) {
        return;
    }
    owner.test_observations -= 1;
    hooks.logger.info("h2 test offer") {
        event =>
        event.int("stream_id", offer.stream.stream_id);
        event.int("offer", silly_transport::silly_native_tls_offer_identity(offer.bytes));
        event.int("before", trace.cursor);
        event.int("after", offer.sent);
        event.int("frozen_identity", if trace.retry {
                trace.identity
            } else {
                connection.tls_write_identity
            });
        event.int("frozen_start", if trace.retry {
                trace.start
            } else {
                connection.tls_write_start
            });
        event.int("frozen_length", if trace.retry {
                trace.length
            } else {
                connection.tls_write_frozen_len
            });
        event.int("retry", if trace.retry {
                1
            } else {
                0
            });
        event.int("blocked", if result.status == WireStatus.Blocked {
                1
            } else {
                0
            });
    };
}
