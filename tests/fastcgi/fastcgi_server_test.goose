import quill from "../../vendors/quill";
import silly from "../..";

import std;

fn test_error_synthesis() {
    var state = silly::FastCgiTransfer {
        logger: quill::new(quill::Config {
            ..
        }),
        ..
    };
    var meta = silly::StreamMetadata {
        ..
    };
    var out_buf: u8[64] = [0; 64];
    var out = silly::ChunkWriter {
        bytes: out_buf[..],
        metadata: meta,
        ..
    };
    let step1 = silly::fastcgi_publish_error(state, out, silly::FcgiError.Timeout, false, true);
    match step1 {
        Wait => {
        },
        Done => assert(false),
        Chunk => assert(false),
        Failed => assert(false),
    }
    assert(meta.status == 504);

    let step2 = silly::fastcgi_publish_error(state, out, silly::FcgiError.ReadFailed, true, true);
    match step2 {
        Failed err => assert(err.reason == silly::StreamError.Transport),
        Done => assert(false),
        Wait => assert(false),
        Chunk => assert(false),
    }
}

fn test_stderr_logging_cap() {
    let logger = quill::new(quill::Config {
        ..
    });
    var line_buf: u8[..1024] = [];
    var logged: i64 = 0;
    silly::fastcgi_log_stderr_chunk(logger, line_buf, logged, "hello\nworld\n");
    silly::fastcgi_flush_stderr(logger, line_buf);
    assert(line_buf.len == 0);
}

fn test_step_cancelled_and_early_stop() {
    var pool = silly::FastCgiPool {
        ..
    };
    var state = silly::FastCgiTransfer {
        fd: -1,
        keep_conn_requested: true,
        keepalive_timeout_ms: 5000,
        logger: quill::new(quill::Config {
            ..
        }),
        ..
    };
    var meta = silly::StreamMetadata {
        ..
    };
    var out_buf: u8[64] = [0; 64];
    var out = silly::ChunkWriter {
        bytes: out_buf[..],
        metadata: meta,
        ..
    };
    let s1 = silly::fastcgi_step(state, silly::StreamEvent.Cancelled, out, pool);
    match s1 {
        Failed err => assert(err.reason == silly::StreamError.Transport),
        Done => assert(false),
        Wait => assert(false),
        Chunk => assert(false),
    }
    assert(state.failed);

    var state2 = silly::FastCgiTransfer {
        phase: silly::FastCgiPhase.Streaming,
        fd: -1,
        keepalive_timeout_ms: 5000,
        keep_conn_requested: true,
        logger: quill::new(quill::Config {
            ..
        }),
        stdin_eof_sent: false,
        published: true,
        end_request_seen: true,
        ..
    };
    let s2 = silly::fastcgi_step(state2, silly::StreamEvent.Ready, out, pool);
    match s2 {
        Done => {
        },
        Wait => assert(false),
        Chunk => assert(false),
        Failed => assert(false),
    }
    assert(state2.stop_input);
    assert(state2.early_stopped);
    assert(meta.close);
}

fn main() {
    test_error_synthesis();
    test_stderr_logging_cap();
    test_step_cancelled_and_early_stop();
    print("fastcgi_server_test: all passed\n");
}
