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
