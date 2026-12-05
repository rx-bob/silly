// Optional server TLS provider. Contexts are immutable after preparation; sessions
// are owned by one I/O thread. The caller retains ownership of the descriptor.
// OpenSSL server defaults apply, with TLS 1.2 as the minimum protocol version.
namespace silly_tls;

extern fn silly_tls_context_create(chain: const u8[:], key: const u8[:]) -> i64;

extern fn silly_tls_context_free(context: i64);

extern fn silly_tls_session_create(context: i64, fd: i32) -> i64;

extern fn silly_tls_session_free(session: i64);

extern fn silly_tls_handshake(session: i64) -> i64;

extern fn silly_tls_read(session: i64, output: u8[:]) -> i64;

extern fn silly_tls_write(session: i64, input: const u8[:]) -> i64;

extern fn silly_tls_close(session: i64) -> i64;

extern fn silly_tls_pending(session: i64) -> i64;

extern fn silly_tls_alpn(session: i64) -> i64;

struct Context {
    handle: i64 = 0
}
struct Session {
    handle: i64 = 0
}
enum Status {
    Complete,
    WantRead,
    WantWrite,
    Closed,
    Fatal
}
enum Protocol {
    FallbackHttp1,
    NegotiatedHttp1
}
struct Result {
    status: Status,
    count: i64 = 0
}

// A zero handle reports an invalid or unreadable certificate/key pair. No key
// material or filesystem paths are returned in this startup diagnostic.
fn prepare(chain: const u8[:], key: const u8[:]) -> Context {
    return Context {
        handle: silly_tls_context_create(chain, key)
    };
}

fn free_context(context: Context&) {
    silly_tls_context_free(context.handle);
    context.handle = 0;
}

fn create_session(context: Context, fd: i32) -> Session {
    return Session {
        handle: silly_tls_session_create(context.handle, fd)
    };
}

fn free_session(session: Session&) {
    silly_tls_session_free(session.handle);
    session.handle = 0;
}

fn result(value: i64) -> Result {
    return Result {
        status: if value > 0 {
            Status.Complete
        } else if value == -1 {
            Status.WantRead
        } else if value == -2 {
            Status.WantWrite
        } else if value == -3 {
            Status.Closed
        } else {
            Status.Fatal
        },
        count: if value > 0 {
            value
        } else {
            0
        }
    };
}

fn handshake(session: Session) -> Result {
    return result(silly_tls_handshake(session.handle));
}

fn read(session: Session, output: u8[:]) -> Result {
    return result(silly_tls_read(session.handle, output));
}

// Retry a suspended write with the same bytes and length.
fn write(session: Session, input: const u8[:]) -> Result {
    return result(silly_tls_write(session.handle, input));
}

fn close(session: Session) -> Result {
    return result(silly_tls_close(session.handle));
}

fn pending(session: Session) -> i64 {
    return silly_tls_pending(session.handle);
}

// Inspect only after a successful handshake.
fn protocol(session: Session) -> Protocol {
    return if silly_tls_alpn(session.handle) == 1 {
        Protocol.NegotiatedHttp1
    } else {
        Protocol.FallbackHttp1
    };
}

// Static dispatch table lets core invoke this provider without linking it directly.
extern fn silly_tls_dispatch() -> i64;

fn dispatch() -> i64 {
    return silly_tls_dispatch();
}
