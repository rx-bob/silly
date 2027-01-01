# Per-IP Flood Detection (`dos-detector`)

Silly provides bounded, lock-free, per-worker IP flood detection for both
embedded Goose applications (`dos_detector`, `dos_detector_off`,
`acl_dos_detector`, `apply_dos_detector`, and `apply_dos_detector_with`) and
the standalone server (`dos-detector` and `acl` `use: { dos-detector: ... }`
YAML directives).

## Counting Model & Defaults

The default `CountingStrategy` tracks request counts per client IP in fixed
time windows and enforces temporary bans when a client exceeds the configured
threshold:

- **`period`** (`period_ms`): `10` seconds (`10000` ms)
- **`threshold`**: `100` requests per `period`
- **`ban-period`** (`ban_period_ms`): `300` seconds (`300000` ms)
- **`cache-size`** (`cache_size`): `128` tracked IP slots per worker table
- **`forwarded`**: `ON` (`true`)
- **Default denial response**: `403 Forbidden` (configurable via `status` /
  `status_code`, `retry-after`, `headers`, and `body`)

### Window Counting & Ban Expiry Semantics

1. On the first request from a key, a slot is initialized with `count = 1` and
   `window_start_ms = now_ms`.
2. If the key is currently banned (`now_ms < ban_until_ms`), the request is
   rejected immediately (`Ban` / `Deny`) without resetting the ban timer.
3. Once `now_ms >= ban_until_ms`, an expired ban is cleared and a fresh
   window begins at `now_ms` with `count = 1`.
4. Within an active window (`now_ms - window_start_ms < period_ms`), `count`
   increments by `1`. When `count > threshold`, the key transitions to banned
   with `ban_until_ms = now_ms + ban_period_ms` (if `ban_period_ms == 0`, only
   the current window's excess requests are denied).
5. When `now_ms - window_start_ms >= period_ms`, the window rolls over to
   `window_start_ms = now_ms` and `count = 1`.

## Per-Worker Lock-Free Accounting Model

- **Zero overhead when disabled**: When no `dos-detector` directive or
  `acl_dos_detector` rule is active on any route, `dos_tables` and `dos_slots`
  remain empty (`0` bytes allocated).
- **Per-worker isolation**: Each worker owns its own `DosCounterTable` slice
  with no cross-worker locks, atomics, or shared mutable state.
- **Per-worker threshold semantics**: Because counters are per-worker, a
  configured `threshold` applies independently to each worker thread/process.
- **HTTP/1.1 & HTTP/2 stream counting**: Every incoming HTTP/1.1 request and
  every multiplexed HTTP/2 stream request is counted individually on the
  connection's worker.
- **`error-doc` non-recursion**: Internal `error-doc` subrequests set
  `skip_dos = true` on `informational_output`, preventing a flood-denied
  response from recursively triggering `dos-detector` again.

## Security Hardening

1. **Trusted-proxy `X-Forwarded-For` gating**: When `forwarded` is `ON`,
   `X-Forwarded-For` is only consulted if the direct peer IP matches
   `acl.trusted-proxies` (walked right-to-left, stripping trusted hops).
   Untrusted peers cannot spoof `X-Forwarded-For`; their direct peer IP is
   always used.
2. **Canonical 16-byte dual-stack keys**: `DosClientKey` normalizes IPv4,
   IPv4-mapped IPv6 (`::ffff:a.b.c.d`), and native IPv6 addresses into a
   canonical 16-byte binary representation so dual-stack clients cannot bypass
   limits by switching address formatting.
3. **HashDoS-proof 8-way set-associative O(1) lookup & 3-tier priority-LRU
   eviction**: Each `DosCounterTable` is keyed with a per-table random `seed`
   and organized into 8-way sets (`DOS_SET_WAYS = 8`). On set collision,
   eviction follows a 3-tier priority-LRU policy that protects active bans
   over expired bans and lower-activity entries, preventing attackers from
   evicting banned IPs via hash-collision floods.
4. **Overflow-safe monotonic clock math**: Window and ban arithmetic uses
   saturating `i64` addition/subtraction (`DOS_I64_MAX`) so large durations or
   timestamps cannot wrap or underflow.
5. **HTTP/2 stream burst counting**: Multiplexed HTTP/2 streams on a single
   connection are each evaluated and counted against the client's window.

## Standalone YAML Configuration

`dos-detector` can be configured at `Global`, `Host`, and `Path` scopes,
disabled at a narrower scope with `dos-detector: OFF`, or composed inside `acl`
via `action: use`:

```yaml
acl.trusted-proxies:
  - 127.0.0.1/32
  - 10.0.0.0/8

dos-detector:
  period: 10s
  threshold: 100
  ban-period: 300s
  cache-size: 128
  forwarded: ON
  status: 429
  retry-after: ON
  headers:
    X-RateLimit-Policy: per-ip
  body: "Too Many Requests\n"

hosts:
  "api.example.com:443":
    paths:
      "/health":
        dos-detector: OFF
      "/login":
        acl:
          - allow:
              - addr: 10.0.0.0/8
          - action: use
            use:
              dos-detector:
                period: 60s
                threshold: 10
                ban-period: 600s
```

## Goose Embedded API

### `Router<R>` Helpers

`Router<R>` provides scoped registration methods:

- `dos_detector(router, cfg)` — enables `dos-detector` at the current scope.
- `dos_detector_off(router)` — disables `dos-detector` at the current scope.
- `acl_dos_detector(router, cfg, predicates)` — attaches `dos-detector` as an
  `AclAction.Use` rule with optional ACL predicates.

```goose
import src.silly;

fn configure_routes(router: silly::Router<AppRoute>&) {
    let cfg = silly::DosDetectorConfig {
        period_ms: 10000,
        threshold: 100,
        ban_period_ms: 300000,
        cache_size: 128,
        forwarded: true,
        status_code: 403,
        retry_after: false,
        headers: [],
        body: b"",
    };
    silly::dos_detector(router, cfg);
}
```

### Standalone Middleware

Use `apply_dos_detector` for the default `CountingStrategy` and response
writer, or `apply_dos_detector_with` for a custom `Strategy` and `Callback`
(returning `false` from `Callback.handle` falls through):

```goose
import src.silly;

fn handle(
    ctx: silly::Context<NoState, NoStream>&,
    cfg: silly::DosDetectorConfig,
    table: silly::DosCounterTable&,
    trusted: silly::CompiledTrieAddr,
) {
    if silly::apply_dos_detector(ctx, cfg, table, trusted) == silly::DosResult.Handled {
        return;
    }
    // ... normal request handling
}
```

## Resource Limits & Validation Rules

| Parameter / Limit | Default | Allowed Range / Max |
| --- | --- | --- |
| `period_ms` (`period`) | `10000` (10s) | `1` .. `86400000` (`DOS_PERIOD_MS_MAX`, 24h) |
| `threshold` | `100` | `1` .. `1000000` (`DOS_THRESHOLD_MAX`) |
| `ban_period_ms` (`ban-period`) | `300000` (300s) | `0` .. `604800000` (`DOS_BAN_PERIOD_MS_MAX`, 7d) |
| `cache_size` (`cache-size`) | `128` | `1` .. `16384` (`DOS_CACHE_SIZE_MAX`) |
| `DOS_SET_WAYS` | `8` | 8-way set-associative table |
| `DOS_DECLS_MAX` | — | `64` unique detector declarations |
| `DOS_WORKER_SLOTS_MAX` | — | `65536` total slots per worker |
| `DOS_HEADERS_MAX` | — | `8` custom response headers |
| `DOS_BODY_BYTES_MAX` | — | `4096` bytes custom response body |
