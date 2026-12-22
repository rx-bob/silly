# Server status

Mount the dashboard on the private admin host. In this example listener 1 binds to the loopback address, and listener 0 serves public traffic.

```goose
router.host("admin") {
    admin =>
    admin.status("/server-status", Route.Status);
};
router.bind_default_host(1, "admin");
```

In the normal typed endpoint, call the helper after your application's authorization checks.

```goose
Status => {
    ctx.serve_status();
},
```

Open `/server-status` or `/server-status/` for the live page. The page shows the current sample without JavaScript. With JavaScript enabled, it refreshes every three seconds while visible. Pause holds the display and Refresh retrieves one sample. The capacity bars show the stream slots in use per worker. The counts under the bars report per-connection bottlenecks. The drain panel reports sessions still announcing or sending GOAWAY, half-closed sessions and outstanding streams.

The mount uses inline execution and ordinary host routing. GET and HEAD are supported. An unsupported method follows the mount's method policy. Automatic OPTIONS follows the enclosing route policy. Duplicate routes, invalid paths or a lane/serialized scope produce a route preparation error. An unmounted server exposes only application-defined routes. The private virtual-host example keeps its existing `/admin/status` route and adds `/server-status`.

## JSON

`GET /server-status/json?show=main,events` selects two modules. Omit `show` for all permitted modules. An empty value selects only version and snapshot coverage. Unknown names are ignored, repeated names count once and duplicate `show` query keys return 400. Each representation uses `Cache-Control: no-cache, no-store`.

| Module | Contents |
| --- | --- |
| `main` | Uptime, connection counts and limits, HTTP/2 stream occupancy, blocked admission and unfinished drains |
| `requests` | Bounded in-flight rows with numeric routing and connection identifiers, protocol, phase and age |
| `events` or `errors` | Terminal deliveries and cancellations, generated errors, refused streams and peer cancellations |
| `durations` | Lifetime phase distributions in seconds, sample counts, extrema and approximate percentiles |
| `memory` | Server-owned byte reservations and retained HTTP payload bytes |
| `ssl` | Handshakes in progress, established TLS sessions, successful protocol selections and failed handshakes |

Limit disclosure per mount or enable duration collection at declaration time.

```goose
admin.status("/server-status", Route.Status, silly::StatusOptions {
    modules: silly::STATUS_MAIN | silly::STATUS_DURATIONS,
    duration_stats: true,
});
```

A configured mount must select at least one module. The default exposes all six modules and leaves duration collection off. Modules selected by a query must also be allowed on that mount. With duration collection off, the duration object reports `enabled: false`, zero samples and zero quantiles. Each enabled distribution carries its own sample count. Use this count to distinguish a measured zero from a phase that received no samples.

Version 1 includes `complete`, `owners_expected`, `owners_present`, `age_ms`, `missing` and `stale`. Each worker publishes its own frame every 250 milliseconds. Aggregation skips absent frames and frames older than one second. A partial response reports totals for the included workers. Compare lifetime totals across complete samples in the same runtime. Monotonic uptime and lifetime counters restart with the server.

The API retains up to 32 request rows, ordered by owner, connection slot, generation and request. `omitted_rows` counts additional eligible requests. Aggregate saturation and drain counts cover all included workers even when details are clipped. An HTTP/1 keep-alive between requests has no request row. A status request follows the ordinary request lifecycle and can appear in another sample. Negative request age means that a start time was unavailable. Row identifiers are local to the runtime. In-flight records omit request targets, header values, bodies, peer addresses and TLS identities.

Draining closes listener admission. An HTTP/2 request accepted before the cutoff can still observe the drain while other accepted streams finish. The dashboard stops with its server.

The mount path (including any enclosing path scopes) is literal. The JSON
link comes from the registered path, not a captured request value. Status
does not inherit automatic CORS decisions. An explicit application's
authorization check remains necessary, particularly for a listener not
restricted to loopback.

## Population and units

Connection counts are current owner-local gauges: free slots are excluded,
as are idle H1 requests from the request table. `detecting` describes
connections whose application protocol has not been activated.
`connections`, `connection_limit`, `handshaking` and `handshake_limit`
accompany the per-owner values; limits are owner-local reservations.
`h2_pool_capacity` is the physical shared stream pool, not the sum of all
session limits. `h2_pool_peak_sampled` per owner is the largest occupancy
observed at a sample, not an intervening exact high-water mark. `h2_open`
counts live generation-matching slots. Running and streaming occupancy are
permit counts; `h2_pending` counts admitted streams awaiting permits.
Session saturation and drain gauges cover all live sessions even when a
request row is omitted. Drain age is measured from the local drain request.
`samples` lists owner ID, sequence and frame age, including stale frames.
A cross-owner cut is asynchronous; only fresh frames contribute to sums.
A value of -1 for overall age indicates that no fresh frame is present.

The events and TLS selection/failure fields are nondecreasing lifetime
counters for each owner and saturate at the signed 64-bit maximum.
Delivery and cancellation are recorded at the eligible terminal owner
transition, once. A locally refused H2 stream is an event, not a completed
request. Peer resets are a separate event. Generated errors (including
client/server status groupings and local H2 request resets) reflect
server-generated request failures,
rather than an application deliberately responding 500. TLS handshake
capacity rejection, failed provider creation, timeout and transport failure
count as failures, but cancellation by an administrative drain does not.
The TLS connection/handshake fields are current gauges, not lifetime counts.
No log sink or provider query is needed to read status.

The memory module reports `server_owned_bytes` as the conservative server
buffer reservation, including optional status overhead, not allocator
resident memory or process RSS. `payload_capacity_bytes` is the sum of
allocated HTTP input, staging, response and informational slabs (including
H2 pool payloads). `used_payload_bytes` counts logical retained request and
response bytes on the live states, not socket/kernel buffers or memory
allocated by the application. These measures are deliberately different.

## Optional lifetime phase timing

Durations use the monotonic owner clock in integer milliseconds and the
response reports numeric seconds to three decimal places. The configured
timing flag is independent of the module disclosure mask and all typed
serving owners in a runtime receive the union before accepting requests.
When only request rows are collected, their ages use the existing owner
turn clock; no phase clock reads occur. A missing start is shown as age -1.

The delivered request timing population is the eligible owner terminal
transfer. Each distribution has its own count; absent or reversed
boundaries contribute no sample.

| Distribution | Measured boundaries |
| --- | --- |
| total | First actual H1 request input or first serviced H2 HEADERS frame to terminal delivery |
| request_head | First input above to complete parsed H1 head or decoded complete H2 header block (including CONTINUATION) |
| request_body | Complete head to complete body, including zero-length bodies |
| request_receive | First input to complete body |
| processing | Dispatch/queue eligibility to first accepted byte of the final response, including owner and lane waiting |
| response | First accepted final response byte to final accepted payload/trailer; H2 tracks END_STREAM separately if the remote half is unfinished |
| connection_setup | Accepted connection time to established cleartext allocation or successful TLS handshake |

H2 frame input times are service-boundary times, not individual kernel
packet-arrival times. H2 upgrade stream 1 retains the H1 request timing.
Streaming and deferred responses use real final-response boundaries;
100/103 and partial interim writes cannot start the final response phase.
For streaming input the receive/body phase applies if body completion
occurs; an early final response or cancellation can leave it absent.
Generated errors can have total and response samples if delivered, but
unreached head, body or processing phases remain unobserved. Keep-alive
reuse does not create new connection-setup samples; cancelled or refused
requests do not contribute delivered distributions.

Buckets are zero, 1 ms, 2 ms, 4 ms and powers of two through 1,048,576 ms
plus overflow. Min/max/count are exact in the observed millisecond domain.
Percentiles p25/p50/p75/p99 use nearest rank over merged bucket counts
before estimating each value by the bucket upper bound capped at the
observed maximum; overflow uses the observed maximum. This is a bounded
approximation, not exact percentiles. Missing owners are excluded from
histograms and all totals and the counts restart for each runtime epoch.

## Storage and work

Status is opt-in. Without a mount there is no status source allocation,
status deadline, frame/peer mailbox polling, request-row sampling,
serialization, or additional duration clock reading. The serving loops
check an optional owner-local reference at publication/deadline and phase
boundaries. With a mount, the source uses at most four immutable cached
frames; each source/destination pair uses a depth-one typed mailbox, with
one replacement retry on full. A direct or one-owner runtime has no status
message or peer poll. The startup policy handshake for typed owners uses
small control messages even when the union is empty, distinct from the
status frame queues. Goose initializes small typed queue descriptors when
the executable starts; no disabled runtime creates frame payload nodes.
A custom low-level owner that bypasses typed route
preparation is never forced to wait for a status policy, and is reported
missing if it does not publish snapshots.

Each sample performs at most one configured-connection sweep and one
active H2-slot sweep, only where a requested collection module needs it.
Row insertion keeps the smallest 32 stable keys, bounded by 32 comparisons
per candidate. Encoding merges only the selected modules from fresh
frames, each bounded to 32 rows and a fixed histogram. Both representations
have a 64 KiB ceiling and cannot overrun the configured response cap.
The periodic sample deadline caps idle polling at 250 ms; local drain
entry forces a frame. A blocked owner neither blocks another worker nor
increases queue depth. Newly completed traffic is visible on the next
sample, not necessarily in the response to the current scrape.


## Prometheus Export

Mount the Prometheus text 0.0.4 exposition endpoint on an admin host:

```goose
router.host("admin") {
    admin =>
    admin.status("/server-status", Route.Status);
    admin.prometheus("/metrics", Route.Metrics, silly::PrometheusOptions {
        modules: silly::STATUS_ALL,
        duration_stats: true,
        max_hosts: 32,
        max_routes: 64,
    });
};

// In handler:
Metrics => {
    ctx.serve_prometheus();
},
```

- Returns `200 OK` with `Content-Type: text/plain; version=0.0.4; charset=utf-8` and `Cache-Control: no-cache, no-store` for `GET`/`HEAD` (`405` for other methods).
- Supports `?show=main,events,...` module filtering (`400` on duplicate `?show=`).
- Label cardinality is strictly bounded (`max_hosts` up to 64, `max_routes` up to 128, 256 series slots) with overflow folded into `host="__other__"` / `route="__other__"` and unmatched requests mapped to `route="__unmatched__"`.
- Exports full Status #13 parity (`silly_uptime_seconds`, `silly_connections`, `silly_http2_*`, `silly_http3_*`, `silly_drain_*`, `silly_inflight_requests*`, `silly_requests_total`, `silly_frontend_requests_total`, `silly_backend_requests_total`, `silly_http_requests_total`, `silly_request_duration_seconds_*`, `silly_memory_*`, `silly_tls_*`, and `silly_upstream_*`).
