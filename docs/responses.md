# Buffered response helpers

E5.S1 implements the response forms in `examples/reference/responses.goose`. Import `silly` and
call them inside a checked endpoint. Successful helpers prepare a response and return
normally; they do not imply transport delivery. Failures stop the endpoint through the
existing guard boundary. Every helper rejects a second response, including an attempt
after a response was already prepared. Failed partial output remains uncommitted and the
configured error renderer handles it using fresh storage.

| Helper | Output |
| --- | --- |
| `ctx.text(status, payload)` | Exact bytes; `text/plain; charset=utf-8` |
| `ctx.html(status) { out => ... }` | Direct bounded HTML; `text/html; charset=utf-8` |
| `ctx.json_bytes(status, payload)` | Existing opaque JSON contract; `application/json`, caller owns validity |
| `ctx.empty(status)` | Empty body, no Content-Type |
| `ctx.bytes(status, payload, options)` | Exact arbitrary bytes, including NUL; metadata optional |
| `ctx.redirect(status, location)` | Empty body and Location; no Content-Type |
| `ctx.attachment(status, payload, metadata)` | Copied bytes with validated attachment disposition |

The local-error alternatives `respond_text`, `respond_empty`, `respond_bytes`,
`respond_redirect`, `respond_attachment` and `respond_json_bytes` return `ResponseError`
without exiting the endpoint. They are usable outside a guarded callback. The guarded
HTML callback has no pretend local-error equivalent: writer operations themselves may
exit the endpoint. Existing response wire rules still govern HEAD, 204, 205 and 304.

## HTML contexts and ownership

`EndpointWriter` is passed to the static HTML callback immediately. It borrows response
storage and a callback-local scope token. The compiler rejects retaining it in longer-lived
application state. Implementation uses the `HtmlWriter<Response>` alias to defer guard
specialization until an endpoint call; application code can name `EndpointWriter`.

Use `silly::append(out, trusted_markup)` for literal markup. The trust decision is explicit;
no escaping or UTF-8 normalization occurs. Use the namespaced call because built-in
`.append` syntax shadows custom writer methods in the current compiler.

`html_text(out, value)` escapes `&`, `<` and `>` for ordinary HTML data/RCDATA text.
`html_attribute(out, value)` additionally escapes both quotes and TAB/LF/CR as character
references. Write the surrounding single or double quotes yourself. These operations do
not secure script, CSS, event-handler, URL, comment, attribute-name or unquoted-attribute
contexts. URL authorization and URI encoding remain application responsibilities.

Escaped text must be valid UTF-8. NUL, DEL and other C0 controls except TAB/LF/CR reject
with `ResponseError.Application`; `html_valid_text` exposes the same validation for input
handling before application state changes. Both escaping functions append spans/entities
directly to response-owned output, without a whole-document temporary. Output caps include
expanded entities. All writer operations enforce the response preparation phase and cap;
on overflow, execution stops before subsequent callback/handler statements.

## Metadata rules

`BodyOptions { content_type: "", charset: "", content_disposition: "" }` omits all optional
metadata. A content type must be a bare token/token MIME type. Charset is a separate token
and requires a content type. Content-Disposition is application-provided printable ASCII.
All supplied metadata rejects control bytes, including TAB and DEL, and is copied into
bounded response owners. Nothing infers JSON media type for binary or empty responses.

`Attachment { filename, content_type: "application/octet-stream", charset: "" }` constructs
`attachment; filename="..."`. Names must be nonempty ASCII basenames, excluding `.` / `..`,
path separators and controls. Double quotes are escaped inside the quoted value. Unicode
filenames and `filename*` encoding are not supported by this helper. Passing an empty
content type deliberately omits it. Metadata lengths are checked before allocating composed
charset/disposition strings, then common header count/byte limits are enforced.

Redirect accepts 301, 302, 303, 307 or 308. Location must be nonempty visible ASCII without
spaces or controls; callers encode URI characters as needed. This prevents header injection
but does not choose trusted redirect destinations. Response status, output cap and common
metadata checks apply consistently to every helper.

## Runnable form and checks

Build `examples/web.goose` and open `http://127.0.0.1:8083/`. GET displays a form whose
prefilled value uses quoted-attribute escaping. POST decodes bounded URL-encoded input,
validates a nonempty UTF-8 name, copies it into demo-owned state and redirects with 303.
The result page escapes the name as HTML text. Invalid names leave previous demo state
unchanged. This is an in-memory, single-owner demonstration, not durable user storage.

`tests/support/web_server_test.goose` runs the real example handlers through GET, POST, redirect,
escaped result and form prefill on one persistent socket with short writes. It includes
quotes, script-shaped input, ampersands, NUL and invalid UTF-8. `tests/response/html_test.goose`
covers contexts, limits and guard exits; its lifetime negative rejects escaped writers.
`tests/response/responses_test.goose` covers binary bytes, optional metadata, injection, exact
capacity boundaries and duplicate-response rejection through helpers.

## Optional completion metadata

A prepared handler response may own ordered trailer fields:

```goose
fn finished(ctx: Context&) {
    ctx.text(200, "ok");
    ctx.trailer("X-Job-Result", "ready");
}
```

`ctx.trailer(name, value)` uses the same error-propagation convention as the
ordinary response helpers. The fallible `silly::add_trailer(response, name,
value)` and `silly::declare_trailer(response, name)` return `ResponseError`.
A declaration reserves an advertised name, not an empty value. Actual empty
values are transmitted as empty fields. Names are advertised once,
case-insensitively, in first-seen order; repeated values retain their order.

The origin application must know that its extension permits trailer use. Only
optional completion information belongs in trailers. Framing, routing,
authentication, response-control and representation-interpretation fields
(such as Content-Length, Connection, Content-Type, Location, Cache-Control and
Set-Cookie) are rejected. The transport owns the initial Trailer field.
The request's existing header count and byte limits apply cumulatively.
Never depend on receipt of a trailer for the response to be usable: intermediaries
can omit optional completion fields. See [response framing](response_wire.md)
and [stream completion](streaming.md).

## Informational responses (including 103 Early Hints)

A handler may offer a complete informational field section before selecting its
final response. For example:

```goose
const hints: silly::HeaderView[2] = [
    silly::HeaderView { name: "Link", value: "</app.css>; rel=preload; as=style" },
    silly::HeaderView { name: "Link", value: "</app.js>; rel=preload; as=script" }
];

fn page(ctx: Context&) {
    let offered = ctx.early_hints(hints);
    ctx.text(200, "page");
}
```

`ctx.early_hints(fields)` is shorthand for `ctx.informational(103, fields)`.
The result is `InformationalResult.Accepted`, `Suppressed`, `Invalid`,
`Limit`, or `Inactive`. Accepted means an ordered, bounded offer to the
request owner, not a guarantee that the peer received it. The supplied views
are borrowed only for the call. Names and values are validated atomically;
connection-specific and framing fields are invalid. Repeated end-to-end fields
retain their order. Explicit statuses are 102–199; 100 Continue and 101
Switching Protocols belong to the request-admission and upgrade paths.
An empty 103 is suppressed; other empty informational statuses are valid.
After final selection, a context offer is inactive. The final response API
remains independent of the informational result.

Set `send_informational` on ServerOptions or WorkerOptions:

| Selector | HTTP/1.0 | HTTP/1.1 | HTTP/2 (including h2c stream 1) |
| --- | --- | --- | --- |
| ExceptH1 (default) | Suppressed | Suppressed | Eligible |
| All | Suppressed | Eligible | Eligible |
| None | Suppressed | Suppressed | Suppressed |

The first case-insensitive `No-Early-Hints` request field controls the
request: exactly ASCII `1` after trimming optional whitespace suppresses all
discretionary informational statuses. Values `0` and `01` do not suppress.
When a field occurs twice, the first value wins.

Use `router.configure_early_hints(fields)` immediately after a route
registration to attach owned, early-only fields to that route. They are
appended after the offered fields on every 103, never on 102 or final headers.
A deferred route receives one additional configured-only 103 when it starts
waiting for final metadata; a buffered final does not produce an automatic
block. Registration copies the fields into the router's bounded storage.

A deferred producer can offer the same statuses with
`out.early_hints(fields)` or `out.informational(status, fields)` on its
ChunkWriter while the final head is still deferred. The owner writes after
the callback yields; a buffered executor-lane or serialized handler publishes
to its owner immediately, even before its final return. Only the owner writes
to the socket. Applications should still select their normal final response
when a hint is suppressed or cannot fit.

## Automatic Server-Timing

The routed server can publish monotonic phase durations without changing handlers.

```goose
fn routes(router: silly::Router<Route>&) {
    router.server_timing(silly::ServerTiming.On);
    router.get("/healthz", Route.Health);
    router.scope("/export") {
        group =>
        group.server_timing(silly::ServerTiming.Enforce);
        group.get("", Route.Export);
    };
}
```

`Off` is the default. The setting inherits through global, named host and nearest
literal path scopes, including an explicit `Off` override. Declare it once in
each scope; preparation applies it consistently regardless of registration
order. Routing fallback errors use the selected eligible host and path. Before
trusted host/path selection, only the global policy applies. Low-level raw
response writers do not select routed policy. Application-provided
`Server-Timing` fields remain ordinary metadata in every mode.

`On` retains fixed HTTP/1 content length and allows timing trailers on already
chunked responses. `Enforce` also chooses chunk framing for eligible HTTP/1.1
responses so a late timing trailer can be sent. The HTTP/2 modes retain fixed
representation lengths and use a trailing HEADERS block without consuming DATA
credit. Neither mode adds terminal metadata to HEAD, 204, 205, 304 or an
ineligible upgrade/tunnel; HTTP/1.0 and close-delimited replies have no timing
trailers. Only final heads are timed, never 1xx. Application headers and
trailers take priority if optional generated metadata does not fit.

| Field | Measured interval |
| --- | --- |
| connect | Connection accept to request start (connection age on persistent/multiplexed connections, not the dashboard TLS handshake statistic) |
| request-header | First observed request bytes to completed request head |
| request-body | Completed request head to completed request body |
| request-total | Request start to completed request body |
| process | Completed request body to final-head construction |
| response (trailer) | Final-head construction to accepted final payload and producer completion |
| total (trailer) | Request start to accepted final payload and producer completion |

Durations use monotonic integer milliseconds; genuinely observed zero values
are included. Unavailable, failed or unordered endpoint pairs are omitted.
No-body requests share the header-complete/body-complete boundary. Queue and
producer wait time before final-head construction is included. The late
snapshot is frozen before the first terminal write offer and remains immutable
on partial writes and retries. It excludes trailer transmission, peer
receipt, and later delivery/access-log completion.

Proxy responses on the optional HTTP/1 libcurl client add six provider-derived
metrics when applicable; see [HTTP client](client.md). A disabled generator
does not format fields, query the timing provider, sample additional clocks,
or hold the terminal write for timing. Enabled owner plans allocate one bounded timing sidecar per possible H1
connection and H2 shared stream lease. Disabled owner plans allocate none.
The request ingress stamps
reuse the ordinary I/O turn clock, and compatible status/access-log stamps
are shared where available.
