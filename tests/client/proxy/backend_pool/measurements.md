# Embedded backend pool evidence

`wire.goose` starts the public Goose proxy with pool handles registered through
`register_backend_pool`. `wire.rb` uses ordinary loopback HTTP origins. Each
origin reports its actual accepted peer port, request target, and SHA-256 of
its request body. The integration group runs the same fixture with ordinary
Debug and optimized builds.

For counter evidence, run `sh tests/client/proxy/backend_pool/wire.sh` with the
repository's normal OpenSSL 3 and libcurl build environment. The script wraps
the native compiler only for the optional client provider, enabling
`SILLY_CLIENT_POOL_METRICS` without modifying production sources. The fixture
requires metrics to be available in these builds; the ordinary build uses the
uninstrumented provider stub. Both variants use actual proxy operations.

Representative Debug and optimized runs on macOS arm64 recorded:

| Observation | Result |
| --- | --- |
| Registered declarations for the live fixture | 42 pools, 3,312 owned name/URL bytes, 112 native URL validations, 871 name comparisons |
| 64 consecutive warm requests | 1 fresh selector event and choice; 63 idle grants; one observed TCP peer port; 64 backend request heads |
| Direct-target request interleaved with warm reuse | No pool selection, idle grant, validation, declaration-copy or name-comparison delta; separate observed TCP peer port |
| Warm pool shared by `/warm` and `/alias` | Same connection and retained member base path; original query preserved; next cold choice B after completed close |
| Ordinary idle socket expiry | After a completed response and origin-side close, a new physical connection to B; next cold choice A |
| 60 cold responses with weights 1:2 | 60 fresh selector events and choices, zero idle grants; 20 A and 40 B requests in consecutive A,B,B windows, 60 distinct physical IDs and request heads |
| Three concurrently held least-conn requests | A, B, B; a fourth request selects A at proportional-load tie; later downstream cancellation releases a held A lease |
| Two named pools on one authority | Separate physical connections, distinct configured paths, reuse within each pool; copied URL unaffected by caller mutation |
| Two members in one pool with equivalent authority | Cold requests used distinct configured base prefixes; warm request retained the actual member and physical connection |
| Ordinary HTTP 503 | Returned unchanged by the selected member; one backend head, no additional member |
| Invalid destination options | Missing, conflicting, invalid, stale and unknown handles produced gateway errors; no backend heads or selection/idle operations |
| Verified HTTPS origin | Disposable trusted local CA; retained configured member path and query; second request reused the same TLS connection |
| Certificate identity rejection | Local hostname mismatch against trusted IP-SAN certificate returned gateway error without provider grant, HTTP head or alternate member |
| Ordinary streamed POST after a refused connection | 75,000 bytes received once, one backend request head, matching SHA-256; sampled peak pending upload was 10,240/16,384 bytes in the final Debug/optimized runs, within the 16,384-byte stream window |
| 32 distinct pools under concurrency 8 | Pooled socket count remained within 24 (3C), with 16 pooled sockets remaining after pressure |
| Measured native storage | `sizeof(client_slot)` 140,040 bytes, `sizeof(client_pool)` 8,978,208 bytes, suffix storage 98,328 bytes for this client |
| Separate registration epochs | Exact 64-pool, 1,024-member and 262,144-byte bounds accepted; first excess rejected, stale epoch rejected |

The storage measurements describe the instrumented provider on the observed
platform; they are not portable ABI constants. Pending-upload peaks are
schedule-dependent. Setup counter invariance distinguishes registration work
from the library's ordinary per-transfer URL handling. Physical IDs and gate
facts are separate observations; see the bounded model and production helper
replay in `tests/saul/proxy/backend-pool`.

## Idle lifetime and coupled close (rank 31)

The current fixture assigns an increasing physical connection ID at the origin
accept boundary. EOF events and their monotonic timestamps are recorded after
the origin's connection handler exits. It does not infer physical retirement
from selector counters or client status.

Instrumented Debug (`-O0 --debug`) and optimized (`-O2`) runs on macOS 26.6.2
arm64, with Goose 2026.5 and system libcurl 8.7.1 (SecureTransport,
LibreSSL 3.3.6), passed the complete `wire.sh` fixture:

| Observation | Debug | Optimized |
| --- | ---: | ---: |
| Registration calls | 42 | 42 |
| Owned declaration bytes | 3,312 | 3,312 |
| Registration URL validations / name comparisons | 112 / 871 | 112 / 871 |
| Warm requests / origin heads | 64 / 64 | 64 / 64 |
| Warm fresh choices / selector events / verified idle grants | 1 / 1 / 63 | 1 / 1 / 63 |
| Warm physical connection IDs | 1 | 1 |
| New declaration or name work during warm requests | 0 | 0 |
| Zero-lifetime requests / received heads / physical IDs | 16 / 16 / 16 | 16 / 16 / 16 |
| Zero-lifetime fresh choices / selector events / verified idle grants | 16 / 16 / 0 | 16 / 16 / 0 |
| Peak retained idle owners | 16 | 16 |
| Peak proxy provider physical sockets (cap 24) | 16 | 16 |
| Pooled sockets remaining after pressure | 16 | 16 |
| Peak sampled pending upload bytes | 12,288 | 16,384 |
| Native slot bytes | 140,064 (+24) | 140,064 (+24) |
| Native pool bytes | 8,997,168 (+18,960) | 8,997,168 (+18,960) |
| Allocated suffix bytes | 98,328 | 98,328 |

Both runs independently observed physical reuse inside a 100 ms lifetime,
then origin EOF without new traffic while a sibling transaction remained
active. A periodic active response crossed multiple 100 ms idle windows.
A compressed response retired its upstream at network completion before the
downstream finished reading decoded output. A later request acquired a
different physical connection. Shared aliases respected both acquiring age
and original release deadline. Zero-lifetime requests used the transport-owned
upstream close header and the provider closed the socket even when the
origin remained available. Explicit target URLs (including a local
credential-bearing URL) preserved their URL and authorization behavior and
followed positive and zero lifetime policy without entering the named
selector. Shutdown retired a retained peer. The earlier weighted scheduling,
TLS identity, refusal-before-grant, one streamed upload delivery, cancellation,
isolation and registration bound gates remained intact.

Storage and scheduling bounds follow the provider source rather than a
throughput estimate:

- `CLIENT_SLOTS=64`; the worker has fixed socket and ticket arrays of
  `3 * CLIENT_SLOTS` entries and the actual proxy socket cap is
  `3 * concurrency_max`. Fresh attempts reclaim idle cache pressure at
  `2 * concurrency_max` without reclaiming active siblings.
- Each detached reusable socket has an isolated curl connection-cache share
  handle. The active transaction can temporarily own a share before socket
  creation; the number of those transient handles is bounded by active
  concurrency. The provider owns all socket closure and cache handles.
- Named declaration limits remain 64 pools, 1,024 members and 262,144 bytes
  total names/URLs. Explicit-origin ownership has at most 64 entries,
  each with a compatibility key and bounded one-member metadata (key and URL
  storage each bounded by the 4,096-byte URL limit plus terminators). These
  records are not named declarations; inactive records are reclaimable, and
  cache pressure may cause ordinary uncached explicit transfers. Ordinary
  direct-client traffic remains outside the route lifetime policy.
- The worker's `idle_count` gates deadline scans: no deadline records are
  traversed when no idle entries exist. Otherwise the nearest deadline and
  expiry scan cover at most `3 * concurrency_max` entries. A single worker
  uses its existing monotonic multi poll; no per-request timer or thread is
  created.
- The native ownership transitions are in `pool_lifetime.h`, used by the
  provider and the replay fixture. The new IdleRetention replay drives actual
  transitions at deadline-minus-one, equality and deadline-plus-one and
  rejects both changed equality and stale-close observations.

These are bounded storage and counter observations, not throughput claims.
The earlier table is the previous rank-30 baseline for the same fixture.
