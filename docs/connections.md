# Connection persistence and early errors

E2.S4 makes buffered HTTP requests persistent. HTTP/1.1 reuses connections by default;
HTTP/1.0 requires a `keep-alive` Connection token. Comma-separated and repeated Connection
fields are case-insensitive. `close` wins over `keep-alive` across all fields. Invalid
token syntax disables reuse; empty list elements are ignored. The wire writer emits
`Connection: keep-alive` for persistent HTTP/1.0 and `Connection: close` when closing.

## Bounded sequential processing

Each connection has separate, nonmoving slabs for head input, body input, socket staging,
response head and response payload. A socket read fills staging only after previous bytes
are consumed. Head parsing copies only up to the head cap and retains everything after
the terminator in staging. Body decoding consumes exactly its framing; later request bytes
remain queued. Staging may be larger than the head slab without overflowing it.

Queued bytes count against the existing `min(body_read_bytes_max, work_bytes_per_turn)`
staging allocation and `buffer_bytes_max`. The server does not read ahead while writing a
response. Further input stays subject to socket backpressure; no unbounded request queue
or concurrent pipelined handler dispatch is introduced.

A final response must completely finish writing before the next request is parsed and
handled. Request/handler/renderer borrows have ended before reset. Only descriptor,
generation, activity time and unread staging offsets survive; method/header views, captures,
body decoder, response status, metadata, payload lengths and send cursors are rebuilt.
The response framing plan can also require close. Queued bytes trigger immediate service
without waiting for new socket readability, including bytes already read with a prior body.

## Unread bodies and early replies

Buffered application handlers run only after the full bounded body has been decoded.
An auth guard or early application response may therefore reuse the connection: unread
application-level body bytes cannot become another request. No handler reads partial body
storage, and no implicit drain runs after a handler returns.

Generated OPTIONS/405 replies happen before `100 Continue`. They can reuse a bodyless
request, but a chunked or positive-length body forces close without draining. Route admission,
unsupported expectations, body limits and parser failures likewise render then close.
Ambiguous framing always closes; bytes following a rejected body never dispatch.
Closing with unread kernel input can cause a TCP reset and truncate response delivery;
this server does not add a lingering drain for input sent after a close request.

## Error rendering and transport boundaries

The configured `ResponseFailure` renderer now receives `RequestHead`, `RequestBody`,
`Admission` and `Timeout` kinds, in addition to application/serialization failures.
`head_error` and `body_error` carry typed parser outcomes. `transport_status` identifies
input EOF (`Closed`) when truncation is reported; `system_error` is reserved transport
metadata. Parser failures may leave `error == ResponseError.None`: inspect `kind` and
the corresponding parser field, not only the response-builder error.

These errors use fresh response owners and force close even if the renderer changes the
status or payload. A valid request line preserves HTTP version and HEAD response semantics.
Before a valid request line exists, errors use HTTP/1.1. Renderer failure falls back once
to an empty 500/close response, without recursive rendering.

EOF with no partial request closes quietly. EOF during a head or body may render 400
truncation while the peer's read side is still open. Inactivity during partial input may
render 408; idle keep-alive connections close quietly. A final response already in progress,
a blocked interim response, or a fatal socket read/write failure closes directly: the
server cannot safely emit a second envelope. No renderer is invoked for fatal transport
errors where write safety is unknown. Idle timeout also bounds attempts to send errors.

See `tests/http/http_connection_test.goose` for persistence and reset contracts and existing
HTTP head/body/response socket fixtures for malformed input and explicit-close behavior.
`tests/http/http_connection_errors_test.goose` checks half-close truncation, partial-input
timeouts, quiet idle close and renderer fallback.

### TLS handshake admission

Each owner checks its handshake count before creating a session. The default
limit is one handshake with a ten-second absolute deadline. An owner closes
excess accepted sockets within its accept budget. Slot reuse, provider errors
and expiry return capacity. Completing the handshake starts HTTP timing.

A TLS-enabled owner reserves 1 MiB per connection in addition to the Goose
slabs, including established connections. The OpenSSL adapter installs memory
callbacks during its first context preparation. Prepare the first server
context before another component initializes OpenSSL. Preparation fails if the
provider already owns incompatible callbacks. The callbacks charge allocations
during session creation, handshake, reads, writes and closure to that session.
The charge includes allocation headers and both live blocks during reallocation.
A block retains its account until freed, including when another thread frees it.
A process-wide pool reuses idle accounts on subsequent connections. Retained
blocks consume the next session’s allowance until OpenSSL frees them. For the
fixed production limit the pool grows only at the peak number of concurrent
sessions across listeners. Before admission, a new owner trims empty idle
accounts and checks that the remaining historical accounts fit its reservation. Session structure and account storage come out of the same allowance. Exhausting
the allowance returns an allocation failure to OpenSSL. The context disables
server session caching and renegotiation. Shared context/certificate storage,
allocator bookkeeping outside the requested blocks, thread stacks and kernel
socket buffers are outside this per-session allocation limit.

### TLS retry verification

Run `scripts/verify-tls-retry.sh` with sibling checkouts of `libsaul` and
`saul.goose`, or set `SAUL_DIR` and `SAUL_GOOSE_DIR` to their paths. It builds
and runs the kernel proof, a broken-model control, the compiled Goose replay,
and a disposable cursor mutation that must produce a mismatch. The replay
uses the native provider table and inspects the actual bytes offered to it.

The enumerated domain has a four-byte binary payload; start offsets 0, 1, and
2; each positive success count up to the remaining offer; and both alternating
read/write/read and write/read/write sequences. Each wait includes unrelated
and repeated readiness. Eighteen success/cancellation traces and six provider
failure traces exercise late wakeups; a separate case rejects an over-count.
The generation gate is checked with a stale and a current poll generation.
The test prints the input parameters before each trace, so the first failure
identifies its independently reproducible case: rerun the command with
`TLS_RETRY_TRACE=<id>` to select it. This finite replay is not a
proof of arbitrary production executions. The inductive proof is separate;
real sockets establish provider and integration behavior. Neither establishes
fairness or eventual readiness for a silent peer.

## HTTPS listeners

Import `silly/tls` only in applications that serve HTTPS. The package builds its
native adapter and requires OpenSSL development headers and `libssl`/`libcrypto`.
On macOS with Homebrew OpenSSL, set `CPATH` and `LIBRARY_PATH` to its `include`
and `lib` directories when building. Core-only applications retain their POSIX link dependencies.

Prepare one context from a PEM certificate chain and its matching PEM private
key before starting the listener. Preparation returns a zero handle for invalid
or unreadable input; the diagnostic does not include key material. OpenSSL server
defaults apply, with TLS 1.2 as the minimum. The context must outlive the server
and can be released after all sessions have stopped.

```goose
import silly from "../silly";
import tls from "../silly/tls";

fn serve_https<H>() -> silly::ServerResult {
    var context = silly_tls::prepare("server-chain.pem", "server-key.pem");
    assert(context.handle != 0);
    let options = silly::ServerOptions {
        tls_provider: silly_tls::dispatch(), tls_context: context.handle,
        address: "127.0.0.1", port: 8443,
        handshake_timeout_ms: 10000, handshakes_max: 2,
        ..
    };
    let result = silly::serve_buffered(options, H);
    silly_tls::free_context(context);
    return result;
}
```

The server selects `http/1.1` whenever the client offers that protocol, independent of
its position in the ALPN list. No ALPN extension falls back to HTTP/1; an offer
without `http/1.1` fails with `no_application_protocol`. This listener does not
negotiate HTTP/2. Handshake slots and the absolute timeout are per owner; size
`buffer_bytes_max` for the TLS allocation allowance as well as HTTP slabs.

The reference fixture uses the same public provider and the prepared streaming
entry point. From the repository root, generate disposable certificates and run
the verified HTTPS fixture in debug and optimized modes with:

```sh
goose build scripts/check.goose --offline -o /tmp/silly-check
/tmp/silly-check --group external --mode both
SAUL_DIR=/path/to/libsaul SAUL_GOOSE_DIR=/path/to/saul.goose scripts/verify-tls-retry.sh
```

The retry command checks the model and production replay. The live fixture
verifies its CA and `localhost`, fetches `/` and `/download` over one TLS
session, and overlaps a stalled peer.

The external checks also exercise verified fixed and chunked duplex uploads,
follow-on requests, waiting and cancellation, and a slow TLS reader against a
multi-chunk response. The retry replay covers offsets 0–2, positive short writes,
both readiness orders, cancellation and provider failure; it is finite test
evidence alongside the separate model proof and real socket fixtures.

A terminal inbound handshake failure emits a single DEBUG record with cause `closed`, `transport` or `timeout` and a provider return code when available. Pre-HTTP failures have no access record. Retryable readiness has no logging side effect.
