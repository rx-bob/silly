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

Run `elide run scripts/verification/tls-retry.kts` with sibling checkouts of `libsaul` and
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
import quill from "../vendors/quill";
import silly from "../";
import tls from "../packages/tls";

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

## TLS session tickets

Eligible public X.509 contexts use stateless session tickets by default.
The optional TLS package owns a bounded rotating key set; OpenSSL performs
the ticket cryptography. The default ticket lifetime is 3600 seconds and the
maximum requested TLS 1.3 ticket count is 4. Valid lifetimes are 1–604800
seconds and valid counts are 0–16. A zero count suppresses TLS 1.3 ticket
issuance but preserves TLS 1.2 ticket behavior.

To select the default policy explicitly, prepare a context as usual:

```goose
let context, error = silly_tls::prepare_with_policy(chain, key, silly_tls::Policy {
    tickets: silly_tls::Tickets.Internal {},
});
```

Use `Tickets.Off` for fresh handshakes only. A listener with any required
client-auth scope, any raw-public-key credential, or an unsupported alternate
credential identity set suppresses ticket issuance, regardless of the public
policy. Eligible X.509 maps share one ring and bind tickets before resumption
to the selected certificate material, actual normalized SNI, exact or fallback
selection, local endpoint and effective TLS/ALPN policy. Early data and the
stateful session-ID cache are disabled. A context-local library key set does
not survive context replacement. Managed worker continuity and protected
operator key files are described in [Standalone server](standalone.md).

## Startup TLS policy

`prepare_with_policy(chain, key, policy)` prepares the same context under an
explicit policy and returns a structured diagnostic. A published context has a
nonzero handle, `field: PolicyField.None` and `index: -1`; a rejected policy has a
zero handle and names the dimension that failed. Ownership is unchanged: the
context must outlive the server, `free_context` releases it after every session
has stopped, and diagnostics never carry filesystem paths or key material. All
parsing and validation happen while the context is prepared, so a listener never
binds under a policy that cannot be applied.

```goose
import quill from "../vendors/quill";
import silly from "../";
import tls from "../packages/tls";

// One pinned tuple: TLS 1.3 only, one suite, one group. Every dimension these
// bounds expose is supplied, so the provider applies exactly these; the TLS 1.2
// suite list stays inherited and the TLS 1.3-only bounds exclude it.
fn pinned() -> silly_tls::Policy {
    return silly_tls::Policy {
        min_version: silly_tls::VersionBound.Tls13,
        max_version: silly_tls::VersionBound.Tls13,
        ciphers13: "TLS_AES_128_GCM_SHA256",
        ciphers13_supplied: true,
        groups: "X25519",
        groups_supplied: true
    };
}

fn serve_pinned<H>() -> silly::ServerResult {
    var context, error = silly_tls::prepare_with_policy(
        "server-chain.pem", "server-key.pem", pinned());
    assert(context.handle != 0);               // a rejection sets error.field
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

The block above is the compiled shape: `elide run scripts/verification/tls-policy.kts` extracts
`pinned()` from this page and from the reference fixture, normalises both and
fails on any difference, and it instantiates `serve_pinned` with a concrete
handler and builds it, so a documented body that no longer type-checks fails the
verification rather than the reader.

### Name formats

Cipher lists are colon-separated exact OpenSSL names, one list per generation.
`ciphers12` takes TLS 1.2 cipher names such as `ECDHE-RSA-AES128-GCM-SHA256` and
`ciphers13` takes TLS 1.3 suite names such as `TLS_AES_128_GCM_SHA256`. A name of
the other generation, a selector keyword (`HIGH`, `DEFAULT`) or a list expression
(`!aNULL`, `-AES128-SHA`, `AES128,AES256`) is not an exact name. A selector is
refused at its entry index in a TLS 1.2 list, and in a TLS 1.3 list at its index
only when an exact suite precedes it: the TLS 1.3 setter refuses a selector-only
list wholesale, so that refusal reports index `-1`. A leading expression or
separator is refused by the syntax stage.

`groups` is one ordered, colon-separated list of whole OpenSSL group names such as
`X25519`, `secp256r1` or `X25519MLKEM768`. Resolution is ASCII case-insensitive
against the names the linked provider implements, so `x25519` is the same group,
and an alias such as `P-256` resolves to its canonical group, which is the name a
negotiated handshake reports. Optional and ignore-if-unknown markers
(`?X25519`, `*X25519`), other list expressions, separators and embedded NUL bytes
are refused at the entry index, and a name the provider does not implement is
reported by native resolution at its index. The list is context-wide, not
per-version: the provider applies it to every enabled protocol, so it covers TLS
1.2 as well, and a hybrid group stays a valid name on a TLS 1.2-only policy where
it simply never negotiates.

Naming a list is not a guarantee about the negotiated entry. A group or suite
order is a preference the peer can override, because the provider selects from the
intersection of this list and what the peer offers; a hybrid group the peer offers
is negotiated outright when the inherited list leads with it.

### Omission

`VersionBound.Inherit` keeps the provider bound, so a policy without bounds still
resolves the TLS 1.2 floor and the library maximum. A cipher or group list is
inherited when its `_supplied` flag is false; a supplied list must contain at least
one entry, so a supplied empty string is refused with index `-1`. `preference`
defaults to `ProviderDefault`.

### Preference

`Preference.ProviderDefault` leaves the provider's own option word untouched, so an
omitted preference behaves exactly like the default context. `ClientOrder` clears
`SSL_OP_CIPHER_SERVER_PREFERENCE` and `ServerOrder` sets it. The setting applies to
both generations and changes no eligibility: only the choice between two suites
both sides accept changes, so a client preference follows the client's order and a
server preference the configured one.

### Rejected entries

`field` names the failed dimension and `index` is either the zero-based position of
the rejected list entry or `-1` when the failure is not an entry of a list. Version
bounds, an empty list, a whole TLS 1.3 suite list the provider refuses, the
preference code and the credential pair are list-level and report `-1`; the key
pair is checked last, after every supplied list and the preference.

| `field` | Code | `index` |
| --- | --- | --- |
| `Credential` | 1 | `-1`, unreadable chain/key or a key that does not match the chain |
| `Version` | 2 | `-1`, reversed bounds or a bound the provider cannot serve |
| `Ciphers` | 3 | entry position, or `-1` for a list-level refusal |
| `Groups` | 4 | entry position, or `-1` for an empty list |
| `Preference` | 5 | `-1`, a code outside the three modes |
| `Internal` | 6 | `-1`, provider initialization failed; no caller input can repair it |

### Fixtures

The native provider fixture takes `<cert> <key> [min] [max] [ciphers12]
[ciphers13] [groups] [preference]`: `omit` inherits that dimension, `1.2`/`1.3`
select bounds, and the preference token is `omit`, `provider`, `client`, `server`
or `code:N` for the native range check. It reports `policy-error <field> <index>`
for a rejection and never listens in that case, which is how pre-bind rejection is
proved without a listener.

The reference fixture takes `<cert> <key> <listener fd> <wake fd>` and keeps the
default policy, and an optional fifth argument selects `policy` for the pinned
context above or `reject` for an inadmissible one. In `policy` mode the fixture
probes the bare TLS 1.3 bounds first: only a version diagnostic means the build
cannot serve TLS 1.3, so only that answer becomes `policy unsupported`, and any
other preparation failure is reported as `policy-error` and fails the run. `reject` prints
`policy-error 2 -1` and `policy not served` and exits nonzero before the listener
is used, so pre-serving rejection is proved where the harness owns the listener:
the harness queues a connection on that listener before the run and sends a
complete but bogus TLS record on it, then requires the connection unanswered after
the fixture exits. A fixture that accepted a connection could not pass that check.

The reference fixture uses the same public provider and the prepared streaming
entry point. From the repository root, generate disposable certificates and run
the verified HTTPS fixture in debug and optimized modes with:

```sh
goose build tests/support/goose_check/check.goose --offline -o /tmp/silly-check
/tmp/silly-check --group external --mode both
SAUL_DIR=/path/to/libsaul SAUL_GOOSE_DIR=/path/to/saul.goose elide run scripts/verification/tls-retry.kts
```

Each provider configuration needs its own `GOOSE_HOME`. `CPATH` and `LIBRARY_PATH`
are not part of goose's package-cache key, so a build that switches between the
TLS 1.2 shim and a 3.6 keg can reuse the other provider's compiled objects. The
policy and retry verifiers give themselves a private cache; an ad-hoc run does the
same by exporting `GOOSE_HOME` to a fresh directory before building.

The retry command checks the model and production replay. The live fixture
verifies its CA and `localhost`, fetches `/` and `/download` over one TLS
session, and overlaps a stalled peer. Its policy run pins TLS 1.3 with
`TLS_AES_128_GCM_SHA256` and `X25519` and answers `/`, then changes one client
coordinate at a time: a TLS 1.2-only client is refused by protocol version, a
client offering only another TLS 1.3 suite is refused for want of a shared suite,
and a client offering only `secp256r1` is refused for want of a shared group. Each
refusal is followed by the pinned client again, so the listener is shown to stay
healthy, and the run ends with the inadmissible policy above. The same three
changed offers are then made against a second fixture running the default policy,
where each is accepted, so the refusals are attributable to the pin rather than to
a client that could never be acceptable. Every case prints a stable line naming
the offer, the outcome and the negotiated tuple or alert.

The external checks also exercise verified fixed and chunked duplex uploads,
follow-on requests, waiting and cancellation, and a slow TLS reader against a
multi-chunk response. The retry replay covers offsets 0–2, positive short writes,
both readiness orders, cancellation and provider failure; it is finite test
evidence alongside the separate model proof and real socket fixtures.

A terminal inbound handshake failure makes one logging attempt on the selected
error logger. Its record has phase `handshake`, a reason and legacy cause
(`closed`, `transport`, `timeout`, `capacity` or `session_create`), and
the provider return code when available. These records use WARN (visible at
the default INFO threshold), except session creation failures which use ERROR.
A generic provider failure is reported as `transport`, not a speculative TLS
diagnosis. Timeout takes precedence over handshake capacity when an accepted
socket ages in a worker mailbox. Neither deferring an accept nor ordinary
readiness retries produce a failure record. Pre-HTTP failures have no access
record. Administrative drain cancellation is not a handshake failure.

The split-file error-log integration fixture exercises the public server bind
and runtime entry points with the same caller-owned loggers. It keeps a silent
TLS peer pending while a verified TLS connection completes a request, then
checks timeout and request truncation records after final drain. Delivery is
best-effort: one eligible terminal attempt does not guarantee a record in a
full queue or unavailable destination.

## Virtual hosts and SNI

Applications with multiple sites share one compiled route plan and bind host scopes to
individual listeners. Every host scope and binding is declared at startup in `routes`
before `silly::prepare` seals the plan; requests never register hosts dynamically. See
[examples/virtual_hosts.goose](../examples/virtual_hosts.goose) for the runnable two-site
plus loopback-admin server and
[tests/integration/general_web/virtual_hosts_fixture.goose](../tests/integration/general_web/virtual_hosts_fixture.goose)
for the multi-listener integration fixture.

### Plain HTTP multi-host and loopback admin

Declare named scopes with `router.host("name")` and attach patterns to a listener index
with `router.bind_host(listener_id, scope_name, pattern)`. Use `0.0.0.0` for a public
listener reachable from other devices on the LAN, and bind a separate `127.0.0.1`
listener for private admin routes so LAN clients cannot reach them:

```goose
router.host("api") {
    api =>
    api.get("/health", Route.ApiHealth);
};
router.host("web") {
    web =>
    web.get("/health", Route.WebHealth);
    web.get("/only-web", Route.WebOnly);
};
router.host("admin") {
    admin =>
    admin.get("/admin/status", Route.AdminStatus);
};

// Listener 0 (0.0.0.0:8080): shared public HTTP; no default -> 421 on unknown Host.
router.bind_host(0, "api", "api.silly.test");
router.bind_host(0, "web", "web.silly.test");

// Listener 1 (127.0.0.1:8082): loopback-only admin; default scope allowed here.
router.bind_host(1, "admin", "admin.silly.test");
router.bind_default_host(1, "admin");
```

Build and run the plain HTTP + loopback admin example:

```sh
CPATH=/opt/homebrew/opt/openssl@3.6/include LIBRARY_PATH=/opt/homebrew/opt/openssl@3.6/lib \
  goose build examples/virtual_hosts.goose --offline -O2 -o /tmp/silly-vhosts
/tmp/silly-vhosts
```

`0.0.0.0` is a wildcard bind across all local network interfaces, and DNS or `/etc/hosts`
entries are client-local: a shared listener exposes every scope bound to that listener
ID on every interface it accepts on. To test locally without editing `/etc/hosts`, use
`curl --resolve`:

```sh
curl -sS --resolve api.silly.test:8080:127.0.0.1 http://api.silly.test:8080/health
curl -sS --resolve web.silly.test:8080:127.0.0.1 http://web.silly.test:8080/only-web
curl -sS http://127.0.0.1:8082/admin/status
```

From another device on the same LAN, replace `127.0.0.1` with the development machine's
actual LAN IPv4 address (for example `192.168.1.50` from `ipconfig getifaddr en0` on
macOS or `ip -4 addr` on Linux):

```sh
curl -sS --resolve api.silly.test:8080:192.168.1.50 http://api.silly.test:8080/health
curl -sS --resolve web.silly.test:8080:192.168.1.50 http://web.silly.test:8080/health
```

The loopback admin listener on `127.0.0.1:8082` is not bound on the LAN interface, so
LAN requests to port `8082` are refused at TCP connect time.

### Two certificates, SNI bindings, and optional default

For HTTPS with multiple hostnames on one listener, prepare a `silly_tls::Certificates`
collection with `silly_tls::prepare_certificates` and attach it to the HTTPS listener's
slot in `RuntimeOptions.listener_tls_provider` and `RuntimeOptions.listener_tls_context`:

```goose
var credentials: silly_tls::Certificate[2] = [
    silly_tls::Certificate { chain: api_cert, key: api_key },
    silly_tls::Certificate { chain: web_cert, key: web_key },
];
var bindings: silly_tls::Binding[3] = [
    silly_tls::Binding { name: "api.silly.test", certificate: 0 },
    silly_tls::Binding { name: "alt.silly.test", certificate: 0 },
    silly_tls::Binding { name: "web.silly.test", certificate: 1 },
];
let certs = silly_tls::Certificates {
    credentials: credentials,
    bindings: bindings,
    default: -1, // -1 rejects unknown/absent SNI; 0 or 1 selects a fallback cert
};
let context, error = silly_tls::prepare_certificates(certs, silly_tls::Policy {});
```

### Projecting SNI names from the router host table

When routing and SNI should share names, define the authority rows once with the
public `silly::HostDeclaration` type. The core router uses these rows to bind
HTTP scopes; the optional `packages/tls/hosts` adapter compiles eligible rows into the
same explicit TLS binding map. Keep credential associations in a separate
`silly_tls::HostIdentity` table keyed by `(listener_id, scope)`:

```goose
const HOSTS: silly::HostDeclaration[5] = [
    silly::HostDeclaration { listener_id: 0, scope: "api", authority: "api.silly.test" },
    silly::HostDeclaration { listener_id: 0, scope: "web", authority: "web.silly.test" },
    silly::HostDeclaration { listener_id: 1, scope: "api", authority: "api.silly.test" },
    silly::HostDeclaration { listener_id: 1, scope: "api", authority: "ALT.SILLY.TEST." },
    silly::HostDeclaration { listener_id: 1, scope: "web", authority: "web.silly.test" },
];
const IDENTITIES: silly_tls::HostIdentity[2] = [
    silly_tls::HostIdentity { listener_id: 1, scope: "api", certificate: 0 },
    silly_tls::HostIdentity { listener_id: 1, scope: "web", certificate: 1 },
];

router.apply_host_declarations(HOSTS);
let plan = silly::prepare(router);
let scope_registry = silly::host_scope_registry(plan);
let context, error = silly_tls_hosts::prepare_host_certificates(
    silly_tls::Certificates { credentials: credentials, default: -1 },
    HOSTS, IDENTITIES, scope_registry, 1, 8443, silly_tls::Policy {});
```

Import `packages/tls/hosts` only in applications that want declaration projection. The
adapter produces ordinary TLS bindings and calls `silly_tls::prepare_certificates`,
so standalone TLS users keep the same explicit-map and single-certificate APIs.
Build `scope_registry` from prepared router used by application and pass it to
TLS preparation. Adapter checks every declaration and identity against actual
registered scopes before it can return a context; HTTP-only scopes remain valid.
The association table has no credential index on each host row. A scope without
an association stays HTTP-only. An association that points to no declared scope,
or conflicting associations for one scope, fails preparation with indexed
`MapError` diagnostics.

Projection accepts exact DNS names after ASCII case folding and removal of one
terminal dot. Wildcards and IP literals remain available to HTTP routing but do
not publish SNI names. A portless row is eligible for every listener port. A
row with `:port` is eligible only when it matches the listener's actual local
port. Pass `-1` while an ephemeral listener's port is unknown; explicit-port
rows are skipped until preparation can use the actual port. Two normalized
aliases for the same credential collapse to one SNI entry. The same normalized
name attached to different credentials on one listener is rejected before map
publication, with the current and first declaration indices.

Each TLS listener receives its own prepared context. The same hostname may map
to different identities on distinct listeners, while the HTTP router still
selects the route scope independently for each request. The fixture verifies
`shared.silly.test` on listeners 1 and 2, where the peers receive different leaf
fingerprints and the router reports different listener-local scopes. A TLS
default is also independent of `bind_default_host`: it handles absent or
unknown SNI during the handshake, while the HTTP default handles an unknown
`Host` after TLS succeeds.

Create a disposable test CA and two leaf certificates with matching SANs so clients
verify both leaf selections without disabling TLS verification:

```sh
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 1 -subj /CN=SillyTestCA

printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:api.silly.test,DNS:alt.silly.test\n' > api.ext
openssl req -newkey rsa:2048 -nodes -keyout api.key -out api.csr -subj /CN=api.silly.test
openssl x509 -req -in api.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out api.pem -days 1 -extfile api.ext

printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:web.silly.test\n' > web.ext
openssl req -newkey rsa:2048 -nodes -keyout web.key -out web.csr -subj /CN=web.silly.test
openssl x509 -req -in web.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out web.pem -days 1 -extfile web.ext
```

Run `examples/virtual_hosts` with the two cert/key pairs (and optional default index
`-1`, `0`, or `1`), then verify both certificates using `--cacert ca.pem`:

```sh
/tmp/silly-vhosts api.pem api.key web.pem web.key -1
curl -sS --cacert ca.pem --resolve api.silly.test:8443:127.0.0.1 https://api.silly.test:8443/health
curl -sS --cacert ca.pem --resolve web.silly.test:8443:127.0.0.1 https://web.silly.test:8443/health
```

One identity set can also hold one RSA and one ECDSA chain. Put the additional pair in
`alternate_pairs`; the API name and alias still select the same set, while `web` below
has only RSA. Both chains must include their own intermediate after the leaf, and each
leaf must cover both API DNS names. The example keeps its existing four-file CLI and
adds an explicit `dual` form:

```goose
let api_alternates: silly_tls::CredentialPair[1] = [
    silly_tls::CredentialPair { chain: api_ec_chain, key: api_ec_key },
];
var credentials: silly_tls::Certificate[2] = [
    silly_tls::Certificate { chain: api_rsa_chain, key: api_rsa_key, alternate_pairs: api_alternates },
    silly_tls::Certificate { chain: web_chain, key: web_key },
];
```

Start the example with `dual` followed by the API RSA chain/key, API ECDSA chain/key,
web RSA chain/key, and optionally a default certificate index:

```sh
/tmp/silly-vhosts dual api-rsa-chain.pem api-rsa.key api-ec-chain.pem api-ec.key web-chain.pem web.key 0
```

The provider selects a compatible member from the SNI-selected set. If both API members
fit, this release does not promise a winner based on declaration order. A known RSA-only
`web` name remains in its own set: an ECDSA-only client fails that handshake even when
API is the configured TLS default. The `tests/saul` wire replay pins TLS 1.2 and TLS 1.3,
checks the verified hostname and root, compares the leaf fingerprint and transmitted
intermediate, and accepts either API leaf for a client offering both signing families.
The integration fixture also checks the alias on the normal routed listener and confirms
that changing HTTP `Host` after TLS setup changes the route without changing the peer
certificate.

To allow plain `http://localhost:8080/...` and `https://localhost:8443/...` without
`--resolve`, add these rows to the shared host declaration table:

```goose
silly::HostDeclaration { listener_id: 0, scope: "web", authority: "localhost" },
silly::HostDeclaration { listener_id: 1, scope: "web", authority: "localhost" },
```

The TLS identity remains associated with `(1, "web")`, so the HTTPS row projects to
that certificate automatically. Include `DNS:localhost` in the web certificate's
`subjectAltName` so hostname verification passes. Do not add a separate TLS binding.

### HTTP wildcard depth vs certificate SAN coverage

HTTP host matching and TLS certificate matching are independent layers:

- **HTTP host routing (`router.bind_host` / `router.alias`)**: A leading `*.` pattern
  such as `*.silly.test` matches any non-IP-literal DNS name with at least one
  preceding label (both `api.silly.test` and `v1.api.silly.test`), never matches the
  apex `silly.test` or an IP literal, and breaks ties by: exact match before
  wildcard, longest wildcard suffix (most DNS labels), then explicit `:port` before
  portless.
- **TLS SNI (`silly_tls::Binding`) and X.509 SANs**: `silly_tls::Binding.name` is an
  exact SNI match with no wildcard interpretation. If a leaf certificate itself carries a
  wildcard SAN (`DNS:*.silly.test`), standard X.509 verification covers only one label
  (`api.silly.test`, not `v1.api.silly.test`). Changing HTTP host-scope wildcards never
  changes which certificate an SNI handshake selects, and switching `Host` on a
  keep-alive HTTPS connection never changes the negotiated TLS credential.

### Mixed raw-key and X.509 TLS hosts

The optional TLS host adapter can publish an RPK-only host and an X.509 host on
one listener. The host identity index selects the credential format from SNI
before OpenSSL negotiates the peer's certificate-type offer:

```goose
var credentials: silly_tls::Certificate[2] = [
    silly_tls::Certificate {
        format: silly_tls::CredentialFormat.RawPublicKey,
        raw_key: "rpk.key",
    },
    silly_tls::Certificate { chain: "web.pem", key: "web.key" },
];
let certs = silly_tls::Certificates { credentials: credentials, default: 0 };
```

Bind the RPK member to the API host and the X.509 member to the web host in the
listener's `HostIdentity` rows. `default: 0` explicitly makes the RPK host the
fallback for absent or unknown SNI. Use `default: -1` to reject either case.
Clients still authenticate each form independently: the RPK client pins the
API SPKI out of band, while the web client verifies the chain and hostname.
The HTTP `Host` header remains independent of the SNI identity.

The public example accepts this form with an explicit `mixed` invocation:

```sh
/tmp/silly-vhosts mixed rpk.key web.pem web.key 0
```

For OpenSSL 3.2 or newer with RPK enabled, compute the API SPKI pin and send a
request with a raw-key offer:

```sh
# On the server, export and distribute this public key through a trusted channel.
openssl pkey -in rpk.key -pubout -out rpk.pub
# On the client, compute the pin from that trusted public key.
pin=$(openssl pkey -pubin -in rpk.pub -outform DER | shasum -a 256 | cut -d ' ' -f 1)
printf 'GET /health HTTP/1.1\r\nHost: web.silly.test\r\nConnection: close\r\n\r\n' |
  openssl s_client -connect 127.0.0.1:8443 -enable_server_rpk \
    -dane_tlsa_domain api.silly.test -dane_tlsa_rrdata "3 1 1 $pin" \
    -verify_return_error -quiet
```

The HTTP request can route to `web.silly.test` while TLS selects the pinned API
identity. The verifier exercises both carrier orders, TLS 1.2 and 1.3, missing
and unknown SNI defaults, wrong pins, incompatible offers, and interleaved
sessions. Wire evidence covers OpenSSL 3.6.4 and 4.1.0 with RPK enabled for TLS
1.2 and 1.3. The API-absent OpenSSL 3.0.18 build rejects explicit RPK
configuration and retains X.509 service.

### Diagnostic examples (400, 404, 421, failed TLS handshake)

Each failure mode maps to a distinct stage:

- **400 Bad Request** (missing or duplicate `Host` in HTTP/1.1, or HTTP/1.0 without `Host`
  when host scopes are active and no default host is bound):
  ```sh
  curl -sS -i -H "Host:" http://127.0.0.1:8080/health
  ```
- **404 Not Found** (`Host` selects a valid scope, but the path is not registered in that
  scope—for example `/only-web` sent to `api.silly.test`):
  ```sh
  curl -sS -i --resolve api.silly.test:8080:127.0.0.1 http://api.silly.test:8080/only-web
  ```
- **421 Misdirected Request** (unknown `Host` on a listener without `bind_default_host`,
  or a valid host sent to the wrong listener such as `admin.silly.test` on port `8080`):
  ```sh
  curl -sS -i --resolve unknown.silly.test:8080:127.0.0.1 http://unknown.silly.test:8080/health
  ```
- **Failed TLS handshake** (unknown or absent SNI when `Certificates.default == -1`;
  aborts during TLS handshake before any HTTP bytes are read):
  ```sh
  curl -v --cacert ca.pem --resolve unknown.silly.test:8443:127.0.0.1 https://unknown.silly.test:8443/health
  ```

### Verification, laws, and replay

Maintainers can verify the formal laws, compiled replay, negative controls, and live
multi-host integration tests with:

```sh
elide run scripts/verification/virtual-hosts.kts
goose build tests/support/goose_check/check.goose --offline -o /tmp/silly-check
/tmp/silly-check --group external --mode both
```

The Saul specifications live in `laws/routing/virtual-host/VirtualHost.laws.saul`
(`exact_and_longest_suffix_precedence`, `port_tie_breaking`, `listener_isolation`,
`default_only_on_miss`, `order_independence_of_winning_scope`,
`order_independence_wildcard_depth`) and `laws/tls/sni-selection/SniSelection.laws.saul`
(`sni_known_selects_matching_credential`, `sni_explicit_default_on_absent_or_unknown`,
`sni_unknown_without_default_fails`, `sni_listener_isolation`,
`http_selection_cannot_mutate_sni_credential`).

- **Kernel-proved properties**: algebraic and state-machine laws over the models'
  declared domains—exact-over-longest-suffix precedence, explicit-port tie-breaking,
  listener isolation, declaration-order independence of the winning scope, plan
  admissibility (rejecting conflicts, multiple defaults, malformed patterns, and
  unknown scopes), explicit-default vs. no-default SNI selection, keep-alive reset,
  and separation between TLS SNI credentials and HTTP host scopes.
- **Replay-sampled properties** (`tests/saul/suites/virtual-host/replay.goose`): concrete
  HTTP head/Host/IPv6 byte parsing and DNS normalization, `silly::prepare`,
  `silly::host_select`, `silly::body_admission` and request-local per-host body
  limits (`200` within cap vs. `413` above cap), `silly::dispatch_route`,
  `silly::reset_connection`, `400`/`404`/`421` status outcomes, and native OpenSSL
  `select_sni` / `SSL_set_SSL_CTX` peer leaf certificate selection.

The live Python integration harness in
`tests/integration/general_web/virtual_hosts_test.py` generates a disposable CA and two
leaf certificates, verifies both leaf fingerprints without disabling certificate checks,
and exercises HTTP, HTTPS, loopback admin, streaming, and legacy unscoped listeners.
The E2.S2 provider replay was exercised with OpenSSL 3.6.4. On hosts whose Python SSL
binding cannot pin TLS 1.3, the routed TLS 1.3 cases use that build's `openssl s_client`
with `-verify_hostname`, `-verify_return_error`, and the fixture CA; Python still checks
the routed TLS 1.2 cases and HTTP Host switching.

## Opt-in HTTP/2 listeners

HTTP/1 is still the default. A direct listener can accept both protocols without
changing its router or handler:

```goose
let result = silly::serve<routed::Route>(silly::ServerOptions {
    protocols: silly::ListenerProtocols.Http1AndHttp2 {
        tls_provider: silly_tls::dispatch_http2(),
        limits: silly::Http2Limits {
            max_streams: 4,
            max_running_requests: 2,
            max_streaming_requests: 1,
            input_window_bytes: 32768,
            idle_timeout_ms: 10000,
        },
    },
    tls_context: context.handle,
    port: 8443,
    ..
}, routed::routes, routed::handle);
```

The caller retains ownership of the prepared TLS context. The opt-in variant
supplies the provider instead of `ServerOptions.tls_provider`; supplying both
is a configuration error. For a cleartext listener use
`protocols: silly::ListenerProtocols.Http1AndHttp2 {}` with no TLS context.
Cleartext listens for the exact HTTP/2 client preface and passes an unmatched
prefix intact to the HTTP/1 parser. TLS prefers `h2` when offered, otherwise
selects `http/1.1` or retains HTTP/1 when ALPN is absent.

`Http2Limits` defaults to 2 advertised streams, 2 running requests, 1 streamed
request, 65,535 input-window bytes and a 10,000 ms idle timeout. `max_streams`
accepts 1 through 256. Each processing limit accepts 1 through 256 independently;
it may exceed `max_streams`. `input_window_bytes` accepts 1 through 2,147,483,647
bytes, and `idle_timeout_ms` must be positive. The graceful shutdown timeout
defaults to zero, which waits for the peer after the final GOAWAY; positive values
bound that half-close period. The defensive admission delay defaults to 100 ms.
Both intervals accept zero and reject negative values. `allow_h2c_upgrade`
defaults to true on the HTTP/1 plus HTTP/2 listener variant. These settings apply
only to HTTP/2; HTTP/1 remains the implicit protocol. Existing literals use the
documented defaults.

HTTP/2 shutdown sends an initial NO_ERROR GOAWAY, allows ordinary in-flight
request creation for one second after the complete write, then sends a final
GOAWAY with the greatest request stream ID accepted by the owner. Its half-close
timer starts when that final frame is fully committed to the transport. Existing
streams can continue sending bodies and receiving responses during this period.

**Phase 2 protocol decision (rank 14): retain HTTP/1 as the implicit default.**
Applications opt in to HTTP/2 through `ListenerProtocols.Http1AndHttp2`.
For TLS, use the HTTP/2-capable dispatch provider from the optional TLS
package; ALPN prefers H2 when the client offers it. Existing opaque legacy
TLS providers remain HTTP/1 compatibility paths and are not silently
reinterpreted.

The default 16-connection owner still reserves two shared HTTP/2 leases:
16 MiB of request payload and 16 MiB of response payload in total. HTTP/1-only
owners reserve zero H2 sessions and slabs. Rank 14 charges 160 additional conservative bytes per H1 connection and shared
H2 lease for descriptor and proxy snapshot metadata, and sixteen bytes per H2
connection for frame and initial HEADERS timestamps. Timing-enabled owner plans add
a 96-byte reservation per allocated timing sidecar. Disabled plans allocate
zero timing sidecars. The owner budget is conservative, not measured RSS,
and does not account for arbitrary application-owned generic stream state.

With default limits, plain transport and the default informational selector,
the checked bytes are:

| Profile | Rank 13 | Rank 14 Off | Rank 14 enabled |
| --- | ---: | ---: | ---: |
| HTTP/1 only, 16 connections | 270,276,608 | 270,279,168 | 270,280,704 |
| Mixed, 16 connections, two leases | 307,045,120 | 307,048,256 | 307,049,984 |
| Mixed, 16 connections, four leases | 341,190,144 | 341,193,600 | 341,195,520 |
| Mixed, four connections, four leases, 16 KiB head/read and 64 KiB body/output | 3,018,240 | 3,019,584 | 3,020,352 |

The arm64 compiler layout probe measures a request timing fact at 88 bytes.
The rank-13 to rank-14 H2 session layout is 110,840 to 110,856 bytes;
the H2 request slot is 59,743 to 59,778 bytes; the generic connection
is 15,111 to 15,161 bytes (slice and turn/staging timestamps).
Stream metadata grows 29,668 to 29,748 bytes for the two proxy snapshots.
Executor work and reply fit in the existing 86,016-byte reserved payload slot.

The independent Phase 2 script includes exact-budget accept/one-byte-short
startup rejection for default and small owner profiles. Its small mixed TLS
listener uses the checked budget (7,280,192 bytes, including TLS and H1
informational reservation), verifies the disposable CA and ALPN, and proves
H1 persistence and H2 multiplexing on that same listener. It also tests actual
zero DATA credit and restoration, cancellation and capacity reuse, GOAWAY
drain, informational responses, and application/timing trailers. The H2
timing fixture proves the delayed final body boundary independently from
application execution. The production Saul replay checks bounded logical
timing transitions; it does not establish physical clock precision.

Changing the default requires a future owner-storage slice to lower the
default request/response slab reservation and a TLS capability migration
slice to identify compatible opaque providers and retain legacy behavior.
Assign these prerequisites to the HTTP/2 owner/storage and TLS dispatch
maintenance owners before reconsidering default-on. No budget/provider
semantic change is implicit in this release.

Runtime listeners use the existing four-entry mapping:
`RuntimeOptions.listener_protocols` selects the mode for each listener, while
`listener_tls_context` retains its existing meaning. An HTTP/1-only listener
can share an OpenSSL context with an opted-in listener without negotiating
HTTP/2. The builtin providers keep the same dispatch-table layout; only the
per-session creation selection changes. The core package has no TLS or native
HTTP/2 dependency.

Each HTTP/2 connection owns its descriptor, TLS session, inbound HPACK table,
frame cursor, flow windows and immutable committed write offer. An opted-in
owner reserves one shared stream pool sized to the largest opted-in listener's
`max_streams`, independent of its connection count. Each selected listener also
enforces its own stream cap. Startup rejects a budget that cannot contain the
owner state and stream pool. The conservative reservation is
`connections_max * (131200 + 16 + 256 * 128) + owner_streams * (262144 + 64 + 320 + timing_owner_bytes + h2_informational_capacity + max(body_bytes_max, 65535, largest input_window_bytes) + max(output_bytes_max, CONTINUATION_CHUNK_BYTES))`;
the per-connection term includes session state and the bounded live/ready/pending
key indexes. The per-stream term covers server-owned HTTP/2 request metadata,
fixed producer/continuation bookkeeping and the separate body and response slabs.
Request and response bytes are charged once to their owning slabs. The Goose
compiler used here (v2026.5) does not expose generic type layout size, so this
formula cannot include arbitrary application-provided stream state `S`. The
streaming driver allocates one `StreamSlot<S>` per connection and one more per
reserved HTTP/2 stream; `S` occurs both in its stream start state and continuation
state. Applications must account for those type-dependent values separately;
the startup checker cannot verify that part of the application budget. A stream
owns its request selection, body, response,
continuation and generation-checked executor work. A reset releases only that
request and does not reset the connection's compression state. Flow control is
applied to connection and stream windows separately. HTTP/1-only owners do not
allocate HTTP/2 slabs.

The advertised initial stream window is the smaller of 65,535 and the selected
input window. Before the peer acknowledges SETTINGS, the owner reserves and
accepts the original 65,535-byte credit. An admitted streaming request may
receive additional stream credit up to the selected window. Connection credit
is replenished when DATA is transferred into reserved storage; stream credit
is replenished after an input callback consumes bytes or the body is discarded.
The immutable control offer commits each queued grant once, including partial
transport writes. Buffered requests replenish as bytes enter their final body
slab.

An open stream retains its request and response reservation even when waiting
for a running permit. A streamed request holds both a running and a streaming
permit before the handler starts; a regular request or response producer needs
only the running permit. The streaming lease ends after input completion or
discard, and the running lease ends after local response completion or cleanup.
Pending eligible work is admitted by oldest runnable order.

The per-connection response payload staging bound is its selected stream count
times the response stride; the shared owner staging bound is the owner stream
count times that stride, where the continuation chunk is currently 4,096 bytes.
Each request slot retains a 32,768-byte encoded header block. Each connection
retains a 16,393-byte frame offer (16,384 payload plus 9 frame-header bytes), a
32,768-byte inbound header fragment, and 64 control entries with at most 24
payload bytes per entry. A streaming producer retains one 4,096-byte chunk
inside its own driver slot in addition to the staged copy. Executor work and
replies are separately charged by their existing lane/owner budgets; the queued
request remains backed by its owner slot until local completion or cancellation.
The session estimate includes the key indexes and transport retry state.

A staged producer chunk stays in its reserved slot until transport acceptance;
the producer is not asked to provide a replacement while that chunk is pending.

The selected idle timeout applies after HTTP/2 detection, while the regular
HTTP/1 and handshake deadlines remain independent. It arms on peer waiting,
including no streams or stalled peer credit, and progresses only on positive
wire I/O or return from server-owned work to peer waiting.

The independent reference verifier runs in both build modes:

```sh
sh tests/http2/interop/verify.sh
sh tests/saul/http2/streams/verify.sh
sh tests/saul/http2/windows/verify.sh
sh tests/saul/http2/admission/verify.sh
sh tests/saul/http2/drain/verify.sh
sh tests/saul/http2/hpack/verify.sh
```

It covers prior knowledge, TLS negotiation, overlap, response credit, stream
reset, shared-context listener isolation, per-stream authority and client-auth
selection, and persistent HTTP/1 on the same addresses. The reference app also
accepts `http2 PORT`, `http2-runtime PORT`, and the optional certificate/key
arguments for TLS.

Rank 10 implements coordinated GOAWAY drain, defensive admission delay and
legacy bodyless h2c upgrade. HTTP/2 remains explicitly opt-in after rank 14. The independent Phase 2 gate
exercises TLS H2, bounded overlap and cancellation, exhausted/restored credit,
graceful drain, persistent HTTP/1, interim headers and eligible trailers.

The admission delay is connection-local and does not block response or credit
progress. A normal isolated cancellation is tolerated, and successful transfers
restore allowance. The delay window does not extend on additional classified
signals. Legacy bodyless cleartext upgrades reserve stream 1 before the 101
and carry that lease into the HTTP/2 session after the complete client preface.
Disable `allow_h2c_upgrade` independently of prior-knowledge HTTP/2.

The rank-10 Saul projections separate the single-owner monotonic drain model,
bounded admission-delay model and one-slot upgrade handoff model. They do not
prove OS socket readiness, TLS record progress, scheduler fairness, runtime
thread delivery or native executor termination. Independent socket interop and
the held-native-lane shutdown test exercise those boundaries. The delay replay
uses a seeded abstract allowance and virtual time, not a cancellation load
fixture. Drain has eight rows and the named `http2_drain_mutated_cutoff`
negative control against the committed GOAWAY bytes. Admission's added delay trace has nine rows and the named
`http2_delay_early_wake` negative control; Streams' added handoff trace has ten
rows and the named `http2_upgrade_duplicate_completion` negative control.


## Rank 11 trailer storage and verification

Generated Goose C record layouts on arm64, compared with base 084ba67 using
the same reference-app instantiation and Clang record layout dump:

| Record | Base bytes | Candidate bytes | Delta |
| --- | ---: | ---: | ---: |
| Response | 127 | 135 | 8 |
| Connection | 14803 | 14819 | 16 |
| H2RequestSlot | 59451 | 59467 | 16 |
| StreamSlot<StreamState> | 59018 | 59061 | 43 |
| Continuation<StreamState> | 38190 | 38215 | 25 |
| LaneReply / ExecReply | 83479 | 83495 | 16 |
| ChunkWriter | 40 | 42 | 2 |

The checked owner reservation adds 64 bytes per generic connection and per
reserved HTTP/2 stream, covering the fixed descriptor delta even when both a
request slot and producer slot exist. The reference fixture also gained one
boolean producer-state field; this accounts for two bytes of the measured
StreamSlot delta and one byte of the Continuation delta. The fixed generic
deltas are therefore 41 and 24 bytes respectively. Executor queue reservation adds 16 bytes
per existing queue payload entry. No fixed header-field or body arena grows.
The response's existing metadata limits apply together, and retained stream
metadata cannot exceed its existing 128 fields and 16384 raw bytes. H1 terminal
serialization is bounded by head storage; H2 combined header blocks use
existing storage and peer field-list limits. The optional native client shares
its original 16384-byte header callback arena. These measurements use the documented reference producer state and do not
include compiler-generated stack temporaries.

The ResponseTrailers Saul model and 31-observation actual socket replay
exercise H1 partial suffix acknowledgements and final CRLF, cancellation,
H2 continuation fragments with zero DATA credit and peer field-list limit
reduction, H1.0/HEAD/no-trailer controls, and a named negative control for
premature completion. Upstream
HTTP/2 is unchanged and belongs to rank 38. The Phase 2 release checks and
Server-Timing integration remain rank 14.


## Rank 12 informational storage and phase handoff

The HTTP/1 owner allocates a distinct prefix slab only with selector All; the
HTTP/2 owner allocates a distinct prefix slab unless selector None. Each
capable request slot is charged min(response_head_bytes_max, 32768) bytes,
plus a fixed 320-byte generic descriptor allowance for every connection and
reserved H2 stream. No maximum-sized payload arrays are embedded in idle
requests. The final head reservation is unchanged. An in-flight lane task
can publish up to eight informational replies to the same FIFO as its final
reply (up to 16384 cumulative encoded bytes), and the startup constraint
charges 9 reply slots per outstanding task. The egress reservation is
independent of the final permit. No additional queue message or HPACK encoding
is performed for a final-only buffered handler.

Packed arm64 Goose-generated C record layouts (reference app, Clang
-fdump-record-layouts) compared with the recorded rank 11 candidate at
838a5749:

| Record | Base bytes | Candidate bytes | Delta |
| --- | ---: | ---: | ---: |
| Response | 135 | 135 | 0 |
| Connection | 14819 | 15111 | 292 |
| H2RequestSlot | 59467 | 59743 | 276 |
| StreamSlot<StreamState> | 59061 | 59065 | 4 |
| Continuation<StreamState> | 38215 | 38217 | 2 |
| LaneReply / ExecReply | 83495 | 83496 | 1 |
| ChunkWriter | 42 | 50 | 8 |

InformationalOutput is 276 bytes and the short-lived
InformationalOffer is 56 bytes. ExecWork is 85863 bytes, covered by the
new 86016-byte reservation per queue payload slot. The reference state gains
two fixture booleans. Client native retained-slot layout grows 139856 to
139880 bytes; opt-in callback payload is lazy and shares the existing
cumulative response-header cap. No-capture and eligible no-interim proxy
requests do not allocate or copy interim payload, parse a block or poll an
empty FIFO just for informational responses.

The independent selector matrix covers H1.1 and H2 over plain and negotiated
TLS, first opt-out values 1, 0, 01, ordered duplicate values 0/1 and 1/0, and
HTTP/1.0 suppression, bodyless HEAD, 100 admission before explicit hints,
H1 keep-alive isolation, h2c stream 1 under the default selector, and
independent streams with zero DATA credit. Large ordinary fields force a
16384-byte HEADERS fragment plus contiguous CONTINUATION in an independent
wire fixture. File gates cause lane/serialized and deferred requests to
hold their final response until an independent client has observed before-final
103 fields. The upstream proxy gates similarly wait for actual downstream
acknowledgement and verify a mapped error after an accepted prefix. The
InformationalResponses model and 125-row production replay verify partial
writes, zero retry, final commitment, cancellation mid-header and stale reuse;
the deliberate final_committed negative control fails at h1-interim-partial. The rank-14 phase gate remains pending: run the reference-app
H2 concurrency under a small budget, cancellation, exhausted/restored DATA
credit, GOAWAY/drain, H1 persistence on the same listener, informational and
trailing fields together with Server-Timing. Preserve the earlier HTTP/2
default/provider/budget decision at that gate. General configured-header
rewrites remain rank 29; upstream H2 rank 38; proxy.expect FORWARD rank 39;
downstream H3 rank 41; upstream H3 rank 46.

## Rank 13 private status storage and phase handoff

A literal typed admin mount enables a bounded status source for the owner.
Separate route plans report their collection demand before the runtime
admits traffic, and the union enables collection on each typed serving
owner. Per-mount masks determine disclosure independently. The disabled
path allocates no status source, age sidecar or phase sidecar; a request-
rows selection allocates only age sidecars, and opt-in duration collection
adds phase sidecars. The request and stream slot layouts do not change.

Packed arm64 Goose-generated C layouts from the reference app, with the
Goose v2026.5 compiler and Clang `-fdump-record-layouts-complete`, compared
with rank 12 commit `e74b43d`:

| Record | Base bytes | Status candidate bytes | Delta |
| --- | ---: | ---: | ---: |
| Connection | 15111 | 15111 | 0 |
| H2RequestSlot | 59743 | 59743 | 0 |
| H2StreamSlot | 81 | 81 | 0 |
| H2ConnectionState | 110840 | 110840 | 0 |
| HookState | 3157 | 3165 | 8 |
| Context (buffered/streaming) | 104 | 137 | 33 |
| ServerOptions | 4910 | 4959 | 49 |
| RuntimeWorker | 28 | 38 | 10 |
| WorkerReport | 212 | 222 | 10 |
| WorkerStart | 2938 | 2946 | 8 |
| ShutdownHandle | 1467 | 1548 | 81 |

The additional hot-path owner guard is the eight-byte optional
`HookState.status_source` reference. The packed status row is 72 bytes,
each frame 4105 bytes, and the owner source is 18150 bytes (including four
frames and work counters). These are allocated only when enabled. Age sidecars occupy 24 bytes per
configured H1 or H2 slot; optional duration phase sidecars occupy 40 bytes
per slot. The budget charges 32 bytes/slot for age only or 64 bytes/slot
for timing, plus a conservative fixed 196608 bytes per owner and 16384
bytes per expected owner for value-frame replication and representation
scratch. The source/cache, depth-one slots, bounded copies and output
scratch fit within these reservations. They are checked against both the
owner and runtime buffer budgets before admission.

To reproduce the layouts, build `examples/reference/app.goose --offline`
in separate GOOSE_HOME directories on the baseline and candidate; inspect
`$GOOSE_HOME/build/prog/*/app.c` with
`clang -Xclang -fdump-record-layouts-complete -fsyntax-only`. The focused
`tests/observability/status/work_test.goose` exercise uses the production
allocation-demand functions and work counters for zero demand, 250 ms
cadence, one-owner zero messages/polls, disabled duration clocks, latest
value replacement, stale recovery and histogram saturation. The absence
of status storage on the disabled branch prevents recording any of those
operations. No latency/throughput claim is made.

Independent status wire tests cover private host/listener enforcement,
two-owner H1 rows and missing/stale owner recovery, lifetime timing union,
TLS H1/H2 selections, optional timing across persistent connections,
generated errors distinct from application 500 responses, streaming
backpressure with queued cancellation and restored DATA credit, and an
admitted H2 status stream observing unfinished GOAWAY while another
accepted stream remains outstanding. The StatusSnapshot/StatusLease Saul
pair binds publication, selection, clipping and terminal accounting to
production objects. The rank-14 combined Phase 2 gate runs these status fixtures alongside the
independent timing clients and transport gates. HTTP/1 stays implicit;
HTTP/2 remains explicit. Downstream H3 (rank 41), upstream H2 (rank 38),
upstream H3 (rank 46), extension-specific configuration (ranks 17/60),
and richer access-log format parity (rank 47) remain separate slices.
