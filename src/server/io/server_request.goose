namespace silly;

import std;

import src.http.parser.http_parser;
import src.request.forms.request;
import src.server.connection.connection;
import src.server.core.server_executor;
import src.server.core.server_loop;

fn build_buffered_request<D>(connection: Connection&, buffers: ConnectionBuffers, parsed: ParsedHead,
    fields: HeaderView[:], index: HeaderIndexEntry[:], driver: D&) -> Request {
    return Request {
        server_timing: connection.response_policy.server_timing,
        access_telemetry_mask: connection.access_selection.fields,
        listener_id: connection.listener_id,
        client_addr: if connection.client_addr.origin != PeerOrigin.None {
            connection.client_addr
        } else {
            connection.endpoint_cache.client_addr
        },
        actual_peer_addr: if connection.actual_peer_addr.origin != PeerOrigin.None {
            connection.actual_peer_addr
        } else {
            connection.endpoint_cache.actual_peer_addr
        },
        dst_addr: if connection.dst_addr.family != PeerFamily.Unspecified {
            connection.dst_addr
        } else {
            connection.endpoint_cache.dst_addr
        },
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
        method: parsed.method,
        target: parsed.target,
        headers: fields,
        header_index: index,
        body_framing: parsed.framing,
        body_state: if connection.streamed_input {
            RequestBody.Streamed
        } else {
            RequestBody.Buffered {
                bytes: buffers.request[..connection.request_bytes],
            }
        },
        ..
    };
}
