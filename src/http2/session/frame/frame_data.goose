namespace silly;

import src.http2.session.connection;
import src.http2.session.requests;
import src.tunnel.tunnel_h2;

struct H2StageDataChunk {
    body: u8[:],
    data: const u8[:],
    payload_bytes: i64,
}

fn h2_stage_received_data(owner: H2OwnerStorage&, request: H2RequestSlot&,
    stream: H2StreamSlot&, session: H2ConnectionState&, chunk: H2StageDataChunk) -> bool {
        let amount = chunk.data.len;
        if chunk.payload_bytes < amount {
            return false;
        }
        if !request.discard_body && (request.stream_input || request.pending_streaming) {
            if request.input_delivered == request.request_count {
                request.input_delivered = 0;
                request.request_count = 0;
            } else if amount > chunk.body.len - request.request_count && request.input_delivered > 0 {
                let retained = request.request_count - request.input_delivered;
                for offset in retained {
                    chunk.body[offset] = chunk.body[request.input_delivered + offset];
                }
                request.request_count = retained;
                request.input_delivered = 0;
            }
            if amount > chunk.body.len - request.request_count {
                return false;
            }
            copy_server_bytes(chunk.body[request.request_count..], chunk.data);
            request.request_count += amount;
            h2_update_stream_credit(session, stream, request);
            h2_tunnel_restore_connection_credit(owner, session);
            return true;
        }
        if !request.admission.streamed && !request.discard_body {
            if amount > chunk.body.len - request.request_count {
                return false;
            }
            copy_server_bytes(chunk.body[request.request_count..], chunk.data);
            request.request_count += amount;
        }
        h2_update_stream_credit(session, stream, request);
        h2_tunnel_restore_connection_credit(owner, session);
        return true;
    }
