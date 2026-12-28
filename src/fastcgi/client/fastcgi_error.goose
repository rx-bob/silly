namespace silly;

import quill from "../../../vendors/quill";

import src.fastcgi.client.fastcgi_types;
import src.fastcgi.wire.fastcgi_wire_types;
import src.response.response;

const FCGI_STDERR_LOG_CAP: i64 = 65536;

fn fcgi_error_status(err: FcgiError) -> i32 {
    if err == FcgiError.Timeout {
        return 504;
    }
    return 502;
}

fn fcgi_error_body(err: FcgiError) -> const u8[:] {
    if err == FcgiError.Timeout {
        return "Gateway Timeout";
    }
    return "Bad Gateway";
}

fn fastcgi_publish_error(
    state: FastCgiTransfer&,
    out: ChunkWriter&,
    err: FcgiError,
    published: bool,
    input_ended: bool,
) -> StreamStep {
    state.error = err;
    state.phase = FastCgiPhase.ErrorReply;
    if published {
        return StreamStep.Failed {
            reason: StreamError.Transport,
        };
    }
    let metadata = out.metadata;
    guard metadata else {
        return StreamStep.Failed {
            reason: StreamError.InvalidStep,
        };
    }
    let status = fcgi_error_status(err);
    let body = fcgi_error_body(err);
    metadata.status = status;
    metadata.upstream = false;
    metadata.header_fields.clear();
    metadata.header_bytes.clear();
    metadata.trailer_count = 0;
    metadata.content_type = "text/plain; charset=utf-8";
    metadata.replace_headers = true;
    metadata.close = !input_ended;
    metadata.representation_length = body.len;
    metadata.ready = true;
    state.published = true;
    state.head_done = true;
    state.end_request_seen = true;
    state.failed = true;
    state.rx_body.clear();
    state.rx_body_off = 0;
    if !state.is_head {
        state.rx_body.append(body);
    }
    return StreamStep.Wait {
        wake: Wake.Ready,
    };
}

fn fastcgi_log_stderr_chunk(
    logger: const quill::Logger&,
    line_buf: u8[..1024]&,
    logged_bytes: i64&,
    chunk: const u8[:],
) {
    if !quill::enabled(logger, quill::ERROR) {
        return;
    }
    for i in 0..chunk.len {
        if logged_bytes >= FCGI_STDERR_LOG_CAP {
            return;
        }
        let b = chunk[i];
        if b == '\n' || b == '\r' {
            if line_buf.len > 0 {
                quill::deliver(logger, quill::ERROR, line_buf[..], "");
                line_buf.clear();
            }
            logged_bytes += 1;
        } else {
            if line_buf.len >= 1024 {
                quill::deliver(logger, quill::ERROR, line_buf[..], "");
                line_buf.clear();
            }
            line_buf.push(b);
            logged_bytes += 1;
        }
    }
}

fn fastcgi_flush_stderr(
    logger: const quill::Logger&,
    line_buf: u8[..1024]&,
) {
    if line_buf.len == 0 {
        return;
    }
    if quill::enabled(logger, quill::ERROR) {
        quill::deliver(logger, quill::ERROR, line_buf[..], "");
    }
    line_buf.clear();
}
