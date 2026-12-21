# Optional HTTP/HTTPS client transport

E9.S1 adds an explicitly imported package:

```goose
import silly_client from "../packages/client";
```

`packages/client/client.build` compiles the single native adapter translation unit and links
zlib. On macOS it also links `libcurl`. On Linux it loads `libcurl.so.4` on demand, after
giving any linked Silly TLS provider an opportunity to install its OpenSSL memory-budget
allocator. This avoids eager initialization by libcurl's indirect dependencies before
the allocator is ready. A host that already initialized OpenSSL can still prevent TLS
budget installation; the TLS provider continues to reject such initialization rather than
silently removing the budget. The core `silly` package does neither. The core consumer executable was
built and run on macOS arm64; `otool -L` showed only `libSystem.B.dylib`.

The transport supports arbitrary token methods, buffered and streamed binary uploads,
structured final headers, explicit content decoding and streaming proxy composition. Redirects are never followed automatically, environment proxy settings are ignored,
and only HTTP/HTTPS URLs are admitted. There is no curl subprocess in request handling.

## Ownership and API

`start_client(ClientOptions)` returns `ClientStartResult`. One process-wide pool may
be active; a second start returns `ClientError.Busy`. Every request is identified by
an epoch/token `ClientRequest`; no callback retains a Goose pointer. `submit(client,
url)` synchronously copies the bounded URL, then returns immediately after admission.
The CA filename is copied when the client starts. URL and CA strings are limited to
4096 bytes and reject embedded control bytes.

The native worker alone configures easy handles, advances the multi handle and runs
foreign callbacks. The multi handle retains eligible upstream connections across
requests. Total, per-host and cached connection counts are limited by
`concurrency_max`; a completed request does not force its connection closed. DNS and
TLS-session caches are disabled to avoid additional cross-request cache growth; an
already-open eligible HTTP connection can still be reused.

Use `snapshot(request)` to inspect `Queued`, `Active`, `Complete` or `Failed`, typed
error and phase, final HTTP status, pending/received byte counts, connection creation
and pause counts. HTTP status is available after completion. `read(request, output)`
copies up to the available body bytes; a successful zero count means no data is
currently buffered, so inspect the snapshot to distinguish pending from completion.
A completed request can still have unread bytes. Transport failure discards buffered
bytes and subsequent reads return the typed error.

`headers(request, output)` atomically copies the retained raw final response header
block. Interim blocks and trailers are excluded; the cumulative byte budget still
counts every received block and trailer. A short destination returns `Limit` without
a partial copy. `response(request)` provides the normalized structured view described
below.


### Optional informational response capture

Set `RequestOptions.capture_informational` to true at submission to retain complete
upstream 100–199 heads, except 101 (which remains unsupported). The default is false.
Use `snapshot(request).informational_pending` for the count of available blocks,
then `take_informational(request)` to destructively retrieve the oldest block.
The result is an owned `ClientResponse`: `ok && ready` indicates a block and
`status_code`, `fields` and `response_header` provide its contents in arrival order.
An empty FIFO yields `ok && !ready`; an exhausted failed transfer returns its typed
error. Header views borrow the returned block rather than the request slot.
Completed blocks remain available after the final head becomes ready and until
taken, cancelled or released; they never alter `response(request)` or its
`interim_count`. No final-response decoding or metadata filtering applies to
captured blocks.

The FIFO holds at most 16 completed unread blocks. Its raw payload shares the
cumulative `response_header_bytes_max` budget with final heads and trailers
(each callback's bytes count once). A burst exceeding the descriptor cap fails
the transfer with `ClientError.Limit` without overwriting previous blocks.
On macOS arm64 the native slot grows from 139856 to 139880 bytes (24 bytes);
retained capture allocations are bounded by 16384 raw bytes and 16 descriptors
of 16 bytes each per active/retained slot, excluding allocator overhead.
No capture payload is copied or allocated on the ordinary no-capture path;
even an enabled request that receives no informational head allocates none.
The existing notification descriptor signals new complete blocks without an
extra empty-queue poll.

## Proxy Server-Timing capture

`proxy_response` reads the downstream request's prepared Server-Timing policy.
When that policy is Off, it does not install curl debug callbacks or read timing
milestones; an upstream `Server-Timing` field or trailer remains ordinary forwarded
metadata. On and Enforce opt the request into five bounded monotonic timestamps in
its native slot. The core has no dependency on this optional client package.

The provider records backend transfer start before connection setup, readiness from
libcurl's pre-request callback after DNS/TCP/TLS or connection reuse, the first final
response head (interim 100/103 heads do not count), and successful network completion.
The generated list uses these six durations when both endpoints were observed in
order:

- `proxy.idle`: downstream request start to backend transfer start.
- `proxy.connect`: backend transfer start to request readiness.
- `proxy.request`: request readiness to the observed end of the outbound request.
- `proxy.process`: observed request-send end to the first final response head.
- `proxy.response`: final response head to successful backend transfer completion.
- `proxy.total`: request readiness to successful backend transfer completion.

These are provider-observed transfer phases; downstream body consumption and trailer
transmission are not included in the backend completion boundary.
Request-send end uses the last outgoing `CURLINFO_HEADER_OUT` or `CURLINFO_DATA_OUT`
event once a final response establishes request completion. The callback reads only
the event type and monotonic timestamp; it does not inspect or copy header or body
bytes. This is a provider-observed send boundary, not a socket-write acknowledgment.
Early final responses during an unfinished upload therefore omit the send endpoint.
Incomplete, failed, or unordered endpoint pairs are omitted.

Silly accepts libcurl 7.85 or newer. `CURLINFO_POSTTRANSFER_TIME_T`, which could
provide a different send milestone, starts in 8.10, so capture does not depend on
it. The inspected local provider is libcurl 8.7.1 and uses the callback path. Proxy
response and total trailer durations end at successful upstream network completion;
downstream body drain and trailer delivery happen later and do not extend them.
All facts are copied from the token/epoch-checked client slot into bounded stream
metadata before the slot is released.

`cancel(request)` requests worker-owned cancellation. Keep the request handle until
its snapshot becomes terminal, then call `release(request)`. Release rejects live
requests with `Busy`, invalidates the caller's handle on success, and explicitly
discards unread bytes. Copied stale handles cannot name a later reused slot.

## Resource and scheduling bounds

Default `ClientOptions` values are:

| Option | Default | Bounds/meaning |
| --- | --- | --- |
| `concurrency_max` | 4 | 1–64 active requests/connections |
| `queue_max` | 16 | 0–(64 minus concurrency); additional retained slots |
| `response_header_bytes_max` | 16384 | 1–16384 cumulative raw header bytes |
| `response_body_bytes_max` | 67108864 | Positive total delivered body byte cap; decoded bytes in automatic mode |
| `request_header_bytes_max` | 16384 | 1–16384 copied request header bytes |
| `request_body_bytes_max` | 67108864 | Positive total admitted upload byte cap |
| `queue_timeout_ms` | 30000 | Time from admission while queued |
| `connect_timeout_ms` | 10000 | DNS, connection and TLS setup budget |
| `first_byte_timeout_ms` | 30000 | Established connection to response bytes |
| `idle_timeout_ms` | 30000 | Response/consumer inactivity, including a stalled consumer |
| `total_timeout_ms` | 0 | Optional admission-to-completion deadline; zero disables it |
| `poll_timeout_ms` | 100 | 1–1000; worker poll ceiling |
| `ca_file` | empty | System trust by default; optional application-selected CA file |

Queue, connect, first-byte and idle deadlines are positive and at most `INT_MAX`
milliseconds. A nonzero total deadline has the same maximum. Worker polling clips
its wait to the nearest applicable deadline and libcurl's own timer.

Capacity is `concurrency_max + queue_max`, at most 64 slots. Queued, active and
unreleased terminal requests all occupy slots. Saturation returns `Capacity` without
an unbounded queue. Request methods are capped at 32 bytes and header count at 128. Buffered upload
admission copies at most 65536 bytes; streamed upload admission uses a 16384-byte
pending window within that fixed native upload storage.

Each slot has one native body staging buffer of `CURL_MAX_WRITE_SIZE` (16384 bytes in
the selected build), fixed URL storage, bounded request/response header storage and a fixed upload buffer. Consumers may read
one byte at a time. A second incoming callback pauses before consuming any bytes while
the prior stage remains unread; libcurl replays that callback after capacity returns.
Libcurl can retain the paused callback chunk in addition to the native stage. No
whole response is accumulated by the adapter, and the configured total body limit
still applies across every resumed callback. By default, upstream requests use
HTTP/1.1 (`UpstreamHttp2Options.ratio: 0`); when upstream HTTP/2 is enabled,
each paused stream invokes `CURLPAUSE_RECV` independently on its easy handle so
other streams on the same HTTP/2 connection continue making progress. See libcurl's
[pause contract](https://curl.se/libcurl/c/curl_easy_pause.html).

## Runtime integration and shutdown

`wake_descriptor(client)` returns a borrowed, nonblocking descriptor suitable for the
existing `silly_transport::poll` set. Never close that descriptor yourself. On wake,
call `drain_wake(client)` **before** inspecting all tracked request snapshots and
consuming available data. Notifications are coalescible hints, not one event per
request; inspect all tracked requests after every wake. This order prevents clearing
a notification after inspecting the state it was meant to announce. Consume pending
data or retain application interest until it has been drained; a partial read need
not generate another notification.

Native submission, consumption and cancellation wake the multi poll without running
foreign callbacks on the application thread. Snapshots and bounded copies use a short
native mutex; network progress and resolver/TLS cleanup run outside it on the worker.

`stop_client(client)` closes admission and requests cancellation of queued/active
requests. `finish_client(client)` returns `complete:false` until the native owner has
finished cleanup. Preserve the client handle and all shutdown ownership while it is
incomplete. A successful finish closes the notification descriptors, invalidates the
client handle and all remaining request handles, and permits a new pool epoch. Do not
poll a borrowed wake descriptor concurrently with its owner's successful finish.

## TLS, DNS and errors

HTTPS defaults to verified certificate-chain and hostname checks
(`UpstreamTlsVerify.Verify`) and a bounded LRU+TTL TLS session cache
(`UpstreamTlsSessionCacheMode.Enabled`, default `capacity: 4096`,
`lifetime_seconds: 86400`). Configure `ClientOptions.tls`, `RequestOptions.tls`,
or `ProxyOptions.tls` (`UpstreamTlsOptions`) to override peer verification
(`UpstreamTlsVerify.Skip` opts out of `CURLOPT_SSL_VERIFYPEER` and
`CURLOPT_SSL_VERIFYHOST`), set a per-route/per-request `ca_file` (falling back
to the client-wide `ca_file` or system trust store), or tune/disable
`session_cache` (`UpstreamTlsSessionCache`). Conflicting non-empty
`ClientOptions.ca_file` and `ClientOptions.tls.ca_file`, or invalid `Enabled`
bounds (`capacity` outside `1..1048576` or `lifetime_seconds` outside
`1..315360000`), fail with `ClientError.Invalid`.

Idle `BackendPool` keepalive sockets are partitioned by `(verify_peer, ca_file)`
so unverified or alternate-CA sockets are never leased to differently verified
requests. Session resumption caches are partitioned by `(verify_peer, ca_file,
cache_mode, capacity, lifetime, scope, scope_id)` and keyed by canonical
`https://host:port` origin, with zero lookups or heap allocation on
`UpstreamTlsSessionCacheMode.Disabled` or non-HTTPS requests. Inspect live
counters via `upstream_tls_stats(client) -> UpstreamTlsStatsResult`
(`cache_lookups`, `cache_hits`, `cache_misses`, `cache_evictions`,
`cache_expiries`, `entries_live`).

## Upstream HTTP/2 sessions

By default, `ClientOptions.http2`, `RequestOptions.http2`, and
`ProxyOptions.http2` (`UpstreamHttp2Options`) resolve to `ratio: 0`,
`force_cleartext: UpstreamHttp2Cleartext.Off`, and `max_concurrent_streams: 100`,
keeping `CURL_HTTP_VERSION_1_1` with zero session-table allocation or lookup.
Setting `ratio` (`0..100`) enables deterministic Bresenham sampling on `https://`
(`CURL_HTTP_VERSION_2TLS`, with automatic ALPN fallback to `HTTP/1.1` when the
origin does not negotiate `h2`); cleartext `http://` uses HTTP/2 prior
knowledge (`CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE`) only when `ratio == 100` and
`force_cleartext == UpstreamHttp2Cleartext.Force` (failing with
`ClientError.Reset` / HTTP `502` on HTTP/1.1-only servers without silent
downgrade). `start_client` and request submission fail with
`ClientError.Unsupported` when `ratio > 0` and the linked libcurl lacks
`CURL_VERSION_HTTP2` or `nghttp2` (`upstream_http2_supported() -> bool`).

Active HTTP/2 requests are grouped onto lazily allocated, bounded
`client_h2_session` `CURLSH` boxes partitioned by `(backend, member_or_origin,
tls_verify_id, force_cleartext)` and excluding `proxy_protocol: true`. Each
session caps in-flight streams at `min(policy.max_concurrent_streams,
peer_max_streams)` and overflows excess concurrency onto additional sessions;
`ClientSnapshot.http_version` (`ClientHttpVersion.{Unknown, Http10, Http11,
Http2, Http3}`) reports the negotiated version, and `upstream_http2_stats(client) ->
UpstreamHttp2StatsResult` exposes `sessions_live`, `sessions_created`,
`streams_multiplexed`, `h2_requests`, `h1_fallbacks`, and `session_overflows`.
Because `libcurl < 8.12` supports one `CURLOPT_SHARE` per easy handle, active
HTTP/2 sessions use per-session `CURLSH` (`CURL_LOCK_DATA_CONNECT |
CURL_LOCK_DATA_SSL_SESSION`) and `keepalive: 0` retires idle sessions
immediately on completion.

## Upstream HTTP/3 sessions

By default, `ClientOptions.http3`, `RequestOptions.http3`, and
`ProxyOptions.http3` (`UpstreamHttp3Options`) resolve to `ratio: 0` (sentinels
`-1` for `ratio`, `UpstreamHttp3Ecn.Inherit` for `ecn`, and `0` for
`max_concurrent_streams`), `ecn: false` (`UpstreamHttp3Ecn.Off`), and
`max_concurrent_streams: 100` (valid non-zero range `1..2147483647`). Setting
`ratio` (`0..100`) enables deterministic Bresenham sampling on eligible `https://`
targets (excluding Unix-domain sockets and `proxy_protocol: true`). `start_client`
and request submission fail with `ClientError.Unsupported` when `ratio > 0` and
no QUIC client provider is registered (`upstream_http3_supported() -> bool`,
backed by `register_quic_client_provider(ops: i64) -> i64`).

When both `http3` and `http2` are configured, HTTP/3 Bresenham sampling is
evaluated first; if HTTP/3 is not selected, HTTP/2 sampling runs as usual.
`UpstreamHttp3Ecn.{Inherit, Off, On}` controls ECN marking on the QUIC
transport. Each upstream HTTP/3 session caps in-flight streams at
`max_concurrent_streams` and overflows excess concurrency onto additional
sessions. If an HTTP/3 attempt fails before response commitment, it falls back
to HTTP/2 (when `http2.ratio > 0` and `upstream_http2_supported()`) or HTTP/1.1;
errors after commitment terminate the stream without fallback.
`ClientSnapshot.http_version` reports `ClientHttpVersion.Http3` when negotiated,
and `upstream_http3_stats(client) -> UpstreamHttp3StatsResult` exposes
`UpstreamHttp3Stats` (`sessions_live`, `sessions_created`, `streams_multiplexed`,
`h3_requests`, `fallback_requests`, `session_overflows`). Rank 47/48 complete
Phase 5 telemetry/Prometheus export.

```goose
// Direct client usage:
let client = start_client(ClientOptions {
    http3: UpstreamHttp3Options {
        ratio: 50,
        ecn: UpstreamHttp3Ecn.On,
        max_concurrent_streams: 100,
    },
    ..
});
let req = submit_with(client, "https://upstream.example/api", RequestOptions {
    http3: UpstreamHttp3Options {
        ratio: 100,
        ..
    },
    ..
});

// Reverse proxy usage:
proxy_response(ctx, client, "https://upstream.example/api", ProxyOptions {
    http3: UpstreamHttp3Options {
        ratio: 100,
        ecn: UpstreamHttp3Ecn.On,
        max_concurrent_streams: 200,
    },
    ..
});
```

## Upstream Expect (`100-continue`)

By default, `ClientOptions.expect` resolves to `UpstreamExpect.Off` (with
`expect_timeout_ms: 1000`), and `RequestOptions.expect` / `ProxyOptions.expect`
default to `UpstreamExpect.Inherit` (`expect_timeout_ms: -1`), keeping all
requests on the zero-overhead fast path (`Expect:` suppressed). Setting
`UpstreamExpect.On` (with `expect_timeout_ms` in `1..300000`) enables
`Expect: 100-continue` with `CURLOPT_EXPECT_100_TIMEOUT_MS` on both HTTP/1.1 and
HTTP/2 (`h2` and `h2c`), while automatically bypassing `Off`, `HEAD`,
`ClientBodyMode.None`, empty `Buffered` (`""`), and zero-length `Stream`
(`body_length == 0`) requests.

During `ExpectUploadState.Waiting`, `ProxyTransfer.awaiting_continue` keeps
`proxy_wake` returning `Wake.After` (halting downstream `read_stream_input` /
`h2_stream_input` without disabling `input_enabled`), so `0` downstream body
bytes are read or sent upstream before `100 Continue` or `expect_timeout_ms`
(`ExpectUploadState.TimedOut`). Interim `103 Early Hints` before `100` are
relayed without releasing the upload, and upstream `100 Continue` is consumed
internally by `proxy_forward_informational` so no duplicate `100` is emitted
downstream. On early (`>= 200` while waiting) or mid-stream (`>= 400` pre-EOF)
rejection, `ExpectUploadState.Rejected` aborts the upload, rejects
`write_upload` / `finish_upload` with `ClientError.Invalid`, excludes aborted
HTTP/1.1 sockets from keepalive pooling (`backend_remember`), and leaves HTTP/2
sibling streams unaffected. `"Expect"` remains reserved in `request_header_valid`
and `HeaderRewritePolicy.UpstreamRequest`.

Startup requires libcurl 7.85.0 or newer with SSL and asynchronous DNS support.
The inspected macOS build is libcurl 8.7.1, SecureTransport/LibreSSL, with
asynchronous threaded DNS and thread-safe global initialization. Note that
macOS LibreSSL libcurl resumes TLS 1.2 session tickets while skipping TLS 1.3
PSK resumption; Linux OpenSSL 3+ supports both. Unsupported builds fail
explicitly instead of silently blocking the application owner on synchronous
resolution.

`ClientError` distinguishes `Dns`, `Connect`, `Tls`, `Timeout`, `Cancelled`, `Reset`,
`Limit`, `Protocol`, and resource/lifecycle errors. `ClientPhase` identifies queue,
connection, upload, response wait or body activity when a failure occurs. `native_code`
retains the underlying curl result where one exists. Application deadline or explicit
cancellation failures need not have a native curl error code.

Connection timeout covers DNS and protocol handshakes, as specified by
[libcurl](https://curl.se/libcurl/c/CURLOPT_CONNECTTIMEOUT_MS.html). Total timeout may
be disabled for a long-lived stream; finite phase/idle deadlines and all storage,
queue and connection caps remain in force.

## Methods and request bodies

`submit(client, url)` remains the raw GET shorthand. Use
`submit_request(client, url, RequestOptions)` for the extended surface:

```goose
const fields = [silly_client::RequestHeader {name: "Content-Type", value: "application/octet-stream"}];
let result = silly_client::submit_request(client, url, silly_client::RequestOptions {
    method: "PATCH",
    headers: fields,
    body_mode: silly_client::ClientBodyMode.Buffered,
    body: binary_bytes,
    ..
});
```

Methods are validated HTTP tokens. Header order and duplicate fields are retained;
empty values are sent as empty fields. Names and values reject injection bytes.
The adapter owns `Content-Length`, `Transfer-Encoding`, `Trailer`, `Connection`,
`Expect` and `Upgrade`; applications cannot inject competing framing. `Host` and
`Authorization` remain explicit application choices. All supplied bytes are copied
before admission returns. HTTP error statuses remain successful transport results,
with their original status and binary body; no JSON or text envelope is introduced.

`ClientBodyMode.None` sends no body. `Buffered` copies the supplied bytes, uses their
exact binary length, and is capped at 65536 bytes plus the configured total upload
limit. `Stream` accepts no initial body; `body_length >= 0` declares an exact length,
while `-1` selects chunked HTTP/1.1 upload. HEAD rejects upload modes and uses curl's
bodyless request operation rather than merely changing the method string.

For streaming, call `write_upload(request, bytes)` and advance only by its returned
count. Partial acceptance is normal; zero means backpressure. Retry on wake or retained
capacity. `finish_upload(request)` marks EOF after all bytes have been admitted and
rejects a declared-length mismatch. Known-length uploads also complete their read side
once the declared bytes have been supplied. Attempts to exceed the declared or
configured total length fail explicitly. An early final response may end the request
before the application has produced all bytes; inspect the terminal snapshot and stop
feeding it.

Upload starvation pauses curl's send side, while a full response stage pauses only
its receive side. The worker preserves the other pause flag when resuming one side,
so streamed upload and download can make progress independently. Upload activity uses
the idle budget; after the final upload bytes have been handed to curl, the first-byte
response budget begins. The optional overall deadline still includes queued/upload time.

## Final response views and decoding

`response(request)` returns an owned `ClientResponse`. `ready:false` means no complete
final header block yet; a transport failure before that point returns its typed error.
Once ready, metadata remains inspectable even if a subsequent body transfer fails;
`snapshot` remains the authority for transfer completion/error.

The response owns up to 128 ordered field offsets and 16384 header bytes.
`response_header(response, index)` yields a borrowed name/value view for ordered
iteration, including duplicates. `get_header(response, name)` performs an ASCII
case-insensitive first-match lookup and returns `HeaderValue {present, value}`.
`content_type(response)` is the optional Content-Type lookup. These views borrow the
response owner; do not retain them beyond that owner's lifetime or mutation.

`status_code`, `interim_count`, `decoded`, `bodyless` and `kind` expose classification.
Interim 100/103 blocks never replace final response headers. HEAD, 204 and 304 produce
no body. Recognized redirect statuses are 301, 302, 303, 307 and 308. Raw final headers
remain available through `headers`; malformed structured fields or excessive field
counts fail the structured view instead of returning a partial parse.

`ContentDecoding.Raw` is the default. HTTP transfer framing is still decoded: chunk
markers are not application bytes. An explicit request `Accept-Encoding` is passed
through unchanged and compressed response bytes remain compressed.
`ContentDecoding.Automatic` asks for `gzip, deflate` and enables the adapter's incremental zlib decoder;
a simultaneous custom Accept-Encoding is rejected. Curl still removes transfer framing, but automatic content decompression is disabled
inside curl: the adapter validates gzip/deflate completion and integrity itself.
A fixed 16384-byte compressed stage feeds a separate 16384-byte decoded stage; each
must drain before more data is accepted. The response body cap applies to decoded
bytes. Unsupported, truncated or malformed compression is a typed `Decoding` error.

Normalized fields always omit `Transfer-Encoding` and `Trailer`, since callers see
neither chunk framing nor trailer fields in the initial head. A non-bodyless transfer-coded response
also drops Content-Length. When content decoding changes the representation, its
Content-Encoding and compressed Content-Length are omitted. HEAD/304 representation
Content-Encoding and Content-Length are preserved because no body was transformed.
Other fields retain their order and values. Transfer and content decoding are separate
operations; curl's [transfer decoding option](https://curl.se/libcurl/c/CURLOPT_HTTP_TRANSFER_DECODING.html)
describes the framing step.

`collect(request, output, limit, work_bytes = 16384)` is an optional nonblocking
consumer. Each call copies at most `work_bytes` (1–16384) and returns Pending,
Complete or Failed. It never allocates past the caller's declared total limit.
Exceeding that limit requests cancellation and returns `Limit`; retain the request
until terminal and release it normally. Already copied bytes remain caller-owned.
Complete means all response bytes have been consumed, not merely that curl stopped.

## Explicit redirect policy

`redirect_url(request, output)` resolves the retained Location against the request URL
without starting another connection. It accepts only HTTP/HTTPS targets, rejects
ambiguous or over-limit Location values, and leaves authorization decisions to the
caller. A short output owner returns `Limit`.

After draining the redirect response, the application may validate or rewrite that
URL and call `follow_redirect(client, parent, approved_url, fresh_options, max_hops)`.
The parent must be a completed recognized redirect. The helper defaults to five hops
and accepts a finite maximum from 1 through 16. The returned request retains the hop
count; the original request remains separately owned and must still be released.

No method, header, authorization, custom Host or body is inherited from the parent.
Default fresh options therefore make a GET; preserving a 307/308 method/body requires
an explicit new request description. A streamed body is never implicitly rewound or
replayed. This deliberately avoids curl auto-follow behavior that can forward custom
headers or preserve custom methods unexpectedly. See curl's [redirect behavior](https://curl.se/libcurl/c/CURLOPT_FOLLOWLOCATION.html).

## Verification

`tests/client_transport_test.sh` creates temporary local CA/server certificates and
starts a local HTTP/HTTPS fixture, then builds/runs the transport suite in Debug and
O2. Each mode uses an isolated native build cache so libcurl adapter C code is
compiled with the selected optimization too. Test tooling may invoke OpenSSL/Ruby; client request handling never invokes a
subprocess. Fixtures exercise HTTP/TLS success, untrusted and mismatched certificates,
connection reuse, DNS/connect/reset failures, delayed responses, limits, tiny-buffer
pause/resume, cancellation and bounded pool saturation. `tests/client_http_test.sh`
adds method/header/binary upload coverage, simultaneous upload/download pauses,
interim and bodyless responses, compression and decoded limits, collection caps and
explicit redirect handling. `tests/client/client_response_test.goose` exercises structured
metadata normalization and limits without a network fixture. Platform claims apply only
to the environment actually exercised; Linux remains a supported implementation target.

## Proxy composition

Add `import proxy from "../packages/client";` alongside the client and core imports to opt into
server composition. `proxy_response(ctx, ProxyOptions)` admits an upstream request and selects a deferred,
duplex server stream. The context's stream state is `ProxyTransfer`; its callback calls
`proxy_step(state, event, out)` or `proxy_step_with_policy(state, event, out, map_error,
inspect)`. Register upload routes with `RouteOptions {body: BodyMode.Streamed, ..}`.
Use `ProxyOptions.headers` for optional overrides (`headers: []` is explicit).
`ProxyOptions.keepalive_timeout_ms` defaults to 2,000 and accepts 0 through
2,147,483,647 milliseconds. It controls how long a completed HTTP/1 upstream
connection remains eligible for reuse; expiry is inclusive, and physical
closure can happen earlier under cache pressure or shutdown. It is independent
of `ClientOptions.idle_timeout_ms`, which applies while a transfer is active.
Setting it to zero disables reuse. `ProxyOptions.forward_close_connection`
defaults to false and, when true, closes an HTTP/1 downstream connection after
a final upstream response explicitly requests `Connection: close`. It does not
close an HTTP/2 session. Both values are selected per proxy action, so routes
can share a pool with different policies.

An embedded proxy can select the same policy per call:

```goose
return silly_client::proxy_response(ctx, silly_client::ProxyOptions {
    client: ctx.app.client,
    target_url: "http://127.0.0.1:8001/v1",
    keepalive_timeout_ms: 750,
    forward_close_connection: true,
    ..
});
```

The optional client package owns its native source and `curl`/`z` linkage in
[its manifest](../packages/client/client.build). Programs importing both core and the
client do not repeat those entries; core-only consumers remain free of those dependencies.

### Reverse Tunnelling and WebSocket Upgrades (`proxy_tunnel`)

For `CONNECT` and `Upgrade: websocket` requests, `silly_client::proxy_tunnel(ctx, ProxyOptions)`
dials an upstream backend via the pool lease bridge, performs the upstream HTTP/1.1
`CONNECT` or `Upgrade: websocket` handshake, and hands the connected upstream
descriptor to `silly::accept_tunnel`.

- `ProxyOptions.tunnel` (`TunnelPolicy.Off` default, or `TunnelPolicy.On`) records
  the route's tunnel policy, and `ProxyOptions.tunnel_io_timeout_ms` (`1` through
  `2,147,483,647`, default `30000`) bounds both the upstream tunnel handshake and
  downstream/upstream duplex relay I/O.
- `is_tunnel_request(ctx.request)` matches HTTP/1.1 `CONNECT`, HTTP/1.1 `GET` with
  `Connection: Upgrade` / `Upgrade: websocket`, HTTP/2 `CONNECT`, and HTTP/2 Extended
  `CONNECT` (`:protocol: websocket`).
- **Upstream HTTP/2 CONNECT compatibility gap**: while downstream accepts HTTP/1.1
  and HTTP/2 `CONNECT` / Extended `CONNECT` (`:protocol: websocket`), `proxy_tunnel`
  currently dials upstream backends over HTTP/1.1 (plain TCP or TLS) and does not
  open upstream HTTP/2 `CONNECT` streams.
Buffered routes retain their existing body limit; proxying does not silently collect
streamed uploads. See [the Portal listener](../examples/reference/files_and_portal.goose) for
composition with static files, explicit client startup, and shutdown.

`ProxyOptions.client` and `target_url` are application choices. `proxy_target(out,
base, path, query)` joins an approved HTTP/HTTPS base and selected path without parsing
or reordering query bytes. Target selection, prefix rewriting, allowlists, credentials,
status policy and audit logging belong to the application. Redirects remain responses;
the proxy never follows them automatically. Incoming method and binary body bytes are
preserved. Ordered header overrides use `ProxyOptions.headers`, and compiled
upstream header/cookie rules use `ProxyOptions.header_rules` (or route-scoped
`ctx.upstream_headers`), running after forwarding metadata (`Via`,
`X-Forwarded-For`, `X-Forwarded-Proto`) with `Host`, `Authorization`, hop-by-hop,
`Connection`-nominated tokens, and `Automatic` `Accept-Encoding` protected.

Authorization defaults to removal (`ProxyAuthorization.None`); `Incoming` explicitly
forwards it, and `Override` uses `authorization_value`. Host defaults to the target URL
(`ProxyHost.Target`); `Incoming` and `Override` are explicit alternatives. Forwarding
removes standard hop-by-hop fields and every field nominated by Connection on either
side. The server regenerates response framing. Raw content decoding is the default;
`ContentDecoding.Automatic` changes representation bytes and removes stale encoding
and length metadata. Duplicate end-to-end headers, redirects and HTTP error response
bodies remain intact.

By default (`LocationRewriteMode.Auto`), `proxy_response` rewrites final-response
`Location` headers whose scheme, host (including default-port and IPv6 equivalence),
and upstream base path match the selected upstream (or preserved forwarded host) back
to the client-facing scheme, public authority, and `Context.mount_prefix` (or explicit
`ProxyOptions.location_rewrite` overrides), leaving relative, non-HTTP, malformed,
and unrelated-origin redirects verbatim and performing zero URL parses when no
`Location` header is present. Set `LocationRewriteOptions.mode` to
`LocationRewriteMode.Disabled` to leave `Location` untouched, or call
`rewrite_location(location, LocationRewriteTarget { ... })` directly for explicit
application-side rewriting.

The default proxy also relays eligible upstream informational sections before the final
response. It enables upstream capture at submission only if the actual downstream
transport and server selector permit informational output and the first matching
`No-Early-Hints` value does not opt out. Local Expect admission remains independent:
upstream 100 is consumed, never forwarded; 101 remains unsupported. Each producer
step consumes at most one completed block and yields. Standard hop-by-hop fields
and all Connection-nominated fields are filtered using the same forwarding path as
the final response, before applying the server's 103-only route fields and suppressing
an empty 103. End-to-end values (including duplicates) retain their order; final
representation metadata and inspection hooks are not applied to 1xx.
The existing response/snapshot availability facts keep informational blocks ahead
of the final even when curl receives both in one worker turn, without an extra
native poll for an empty FIFO. Informational output is not final commitment:
a later upstream failure may still select its usual mapped final error.

The default `inspection_bytes_max:0` streams responses with bounded staging and gives
the inspection callback metadata plus an empty body slice. A positive value explicitly
requests complete-body inspection, capped at 32768 bytes; overflow becomes a typed
upstream failure before publishing response metadata. The callback receives
`ProxyInspection`, a mutable owned `ClientResponse`, and borrowed body bytes. Returning
zero preserves the status; returning 200–599 replaces it. The callback runs once before
publication. `ProxyOptions.tag` carries an application correlation value to inspection
and failure hooks. Body views must not escape the callback.

The error hook receives `ProxyFailure {error, phase, tag}` and returns a bounded
`ProxyErrorResponse {status, body, content_type}`. Defaults are 504 for timeout and 502
for other upstream failures. The mapped failure remains available until the first final-head wire write, including a failure
after metadata selection while the first output chunk is pending. After that commitment,
failure terminates the downstream stream; it cannot produce a second status or append
an error envelope. Incoming body framing failures and downstream transport
failures use the server's normal stream cancellation/error policy.

Backpressure is independent in both directions. One residual upload chunk (at most
4096 bytes) waits for the native upload window. One server output chunk (configured by
`pending_bytes_max`, 1–4096) waits for downstream acknowledgement. The optional
inspection buffer has a fixed 32768-byte storage ceiling. Timed wakeups continue while
a downstream chunk is pending, allowing uploads, EOF and upstream failures to progress.
`poll_interval_ms` is 1–1000, default 1; the proxy uses these server timer wakeups rather
than adding the client's descriptor to the listener poll set. Native network progress
still runs only on the client worker. An early response while the inbound body remains
unfinished explicitly closes the downstream connection after its response.

`abandon(request)` relinquishes a client handle immediately and requests cancellation
of live work. The native worker retains and cleans active curl/decoder ownership before
reclaiming the slot. Completed requests discard unread bytes immediately. It is suitable
for one-shot stream cancellation callbacks; unlike `cancel` followed by `release`, no
later callback is needed to finish request cleanup. Client shutdown ownership remains
with the application.

### Consumer-selected Accept suppression

`RequestOptions.suppress_default_accept` and `ProxyOptions.suppress_default_accept`
default to false. When true and no explicit Accept field remains, the client suppresses
libcurl's default `Accept: */*`. An explicit empty Accept still sends an empty field;
an explicit nonempty Accept is preserved. The internal suppression directive consumes
one header slot and counts against request header bytes. Portal uses this public option
for its source behavior. See [Portal/MCP examples](promptnook_outbound.md).

### Outbound attempt logging

Set `ClientOptions.logger` to a borrowed Quill logger to receive one DEBUG summary per outbound attempt. A server-backed proxy uses the active request logger when available. `outbound attempt` includes the client status, error and phase codes, HTTP status code when known, and zero-based redirect hop. The optional `RequestOptions.correlation` field accepts up to 128 bytes. Only supply a value suitable for the log destination. URLs, headers, upstream response text and bodies are excluded.

The standalone client observes completion on a terminal snapshot, release, abandon or final client shutdown. Proxy cleanup owns its attempt summary. For DEBUG proxy requests, the client can retain up to 4,096 terminal summaries across early client shutdown until their proxies clean up. When this storage is full or allocation fails, the request proceeds. Its diagnostic can still be emitted while its native slot is live and can be lost if the client finishes first. Keep the standalone logger live until the client has finished and all callers using its handles have returned. INFO keeps ordinary inbound access logging enabled and suppresses outbound summaries.


## Upstream completion fields

`silly_client::trailers(request)` returns an independently owned structured
ClientTrailers result. It is pending until successful native completion, even
if `response(request)` is already ready. At completion an empty trailer
section is ready and valid, and unread payload may still remain. Iterate
ordered values with `trailer_header(result, index)` or perform a
case-insensitive first-match lookup with `get_trailer(result, name)`.
Failure, cancellation and stale tokens never expose partial completion fields.
The request can be read repeatedly until release or abandon.

The worker keeps trailer bytes in the unused suffix of the original 16384-byte
raw header buffer. Interim, final and trailer callbacks share the configured
cumulative limit. The Goose view parses terminal fields only after success;
raw `headers` continues to return only the final initial head.

The reverse proxy relays eligible terminal fields from its HTTP/1.1 and HTTP/2
upstreams, including duplicate extension fields, on eligible downstream
HTTP/1.1 and HTTP/2 responses. Connection-specific and connection-nominated
fields are omitted. Transformation can invalidate integrity fields, so decoded
responses conservatively preserve only explicitly understood completion metadata.

### Named backend pools

Register an owned origin pool at startup and keep its epoch-scoped handle in the
application. The registration result is typed; a failure does not publish a
partial declaration. The default balancer is consecutive weighted round robin:

```goose
const origins = [
    silly_client::Backend { url: "http://127.0.0.1:8001/v1", .. },
    silly_client::Backend { url: "http://127.0.0.1:8002/other", weight: 2 },
];
let api = silly_client::register_backend_pool(client, "api", origins);
```

Bind the successful `api.pool` handle to a streamed prefix route and call
`proxy_response(ctx, silly_client::ProxyOptions { client: ctx.app.client,
pool: ctx.app.api, .. })`. The configured origin path joins the raw suffix of
the selected route and retains the original query delimiter and bytes. For
ordinary non-prefix routes the entire raw request path is used. Specify exactly
one of `pool` and `target_url`. Explicit targets and ordinary
`submit_request` do not use pool scheduling.

Weights are integers 1 through 256. `BackendBalancer.LeastConn` compares
leased connections divided by weight, with declaration order breaking ties.
Idle tickets belong to the named pool and member and only become a reused
connection after the provider verifies the actual socket identity. A verified
idle acquisition does not advance round robin. Fresh connection choices advance
the cursor; for weights 1 and 2 the cold sequence is A, B, B, A, B, B.

The native worker retains the one admitted slot and upload window across known
DNS/TCP failures that happened before the pre-request grant. TLS failures,
HTTP responses, timeouts and errors after the grant do not select another
member. No delivery retry is allowed after a grant, irrespective of method.
The existing deadline and bounded streaming contracts apply.

Setup bounds: 64 names per client, 64 members per pool, 1024 members total,
64 name bytes, 4096 bytes per base and 256 KiB combined copied name/URL bytes.
Registration validates HTTP(S) authorities and ports and rejects embedded
credentials and base queries/fragments. Pool handles expire when their client
epoch ends. Different named pools, even with overlapping origins, have isolated
provider connection caches. At most three times the configured concurrency
managed proxy TCP sockets may be live (including idle connections and
simultaneous dial candidates); idle tickets are bounded by the same cap.
Each retained connection has its own provider cache handle and deadline.
The worker can retire it without interrupting an active sibling, and may
evict idle connections early under cache pressure.

Provider identity is checked by a generation-tagged socket and both numeric
endpoints at the pre-request callback. A cache miss consumes the stale hint
before any HTTP permission or fresh balancing. The minimum libcurl version
remains 7.85. The selected member prefix and raw suffix are composed per
attempt; the native selector carries primitive weights and leases, not URLs
or route tables.

The bounded selector uses at most 64 member visits per fresh choice and at
most 64 distinct fresh attempts per admitted request. Normal round robin
visits one member; idle cache work is bounded by the provider socket cap.
Explicit-target proxies use separate origin ownership with the same
lifetime rules, without looking up named declarations or invoking their
selector. Ordinary `submit_request` uses its own client reuse policy.

Fully populated named registration storage is bounded by the declared
name/URL limit, at most 1,088 terminators, 64 pool records and five
bounded arrays for at most 1,024 members. The explicit-origin cache has
at most 64 owner records and bounded URL storage. Allocator and opaque
curl provider overhead are additional. A suffix slab is allocated only
for a client with a registered pool, at 4,097 bytes per admitted slot
(262,208 maximum). Ordinary streaming retains the existing 16 KiB
native upload window, not a replay buffer. See the
[measured provider storage and counter evidence](../tests/client/proxy/backend_pool/measurements.md).

Unix origins (rank 32), forwarding metadata, redirect rewriting,
upstream HTTP/2 stream limits and tunnel shutdown remain separate
roadmap work. At rank 40, the full phase 4 integration should
exercise weighted pools, origin removal before connection, survivor reuse,
one non-replayable upload delivery, external redirects/forwarding metadata,
HTTP/2 limits and tunnel shutdown together.
