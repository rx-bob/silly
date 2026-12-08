# Standalone server

Build the optional executable with Goose v2026.5, a C compiler, the pinned
Quill dependency and OpenSSL development headers and libraries:

```sh
goose build cmd/silly-server/main.goose --offline -O2 -o ./silly-server
```

Use `-O0 --debug` for a debug build. Set `CPATH` and `LIBRARY_PATH` if
OpenSSL is installed outside the compiler's default search paths. For Homebrew:

```sh
export CPATH="$(brew --prefix openssl@3)/include"
export LIBRARY_PATH="$(brew --prefix openssl@3)/lib"
```

The executable is independent of the native-quality CMake targets. Importing
the core Silly package does not require OpenSSL or import the standalone main.

## Serve a site

From your site directory:

```sh
mkdir -p public
printf 'hello\n' > public/hello.txt
```

Save this as `silly.conf`:

```yaml
listen: 8080
max-connections: 8
hosts:
  localhost:
    paths:
      /:
        file.dir: public
```

Run `/path/to/silly-server -t` to validate the configuration and then
`/path/to/silly-server` to serve it in the foreground. In another terminal:

```sh
curl --fail http://localhost:8080/hello.txt
```

The equivalent JSON flow document is also accepted:

```json
{
  "listen": {"port": 8080},
  "max-connections": 8,
  "hosts": {"localhost": {"paths": {"/": {"file.dir": "public"}}}}
}
```

`-c FILE`, `--conf FILE`, and `--conf=FILE` select the configuration.
`-m worker` (default) serves; `-m test`, `--mode=test` and `-t/--test`
validate without resolving names, probing families or binding. Add `--check-bind`
to explicit test mode to check worker descriptor capacity before preparing
resources, then check current bind availability; all sockets are released before success is reported. This reserves no port. `-h/--help`, `-v/--version` and
`--list-directives` report capabilities without reading a configuration.
The binary uses the source-tree identifier until a release is packaged.

`max-connections` sets one worker-wide connection pool shared by all hosts,
listeners, protocols and keep-alive clients. It accepts a positive decimal
integer. Omission keeps the existing 16 slots. The worker pauses accepts while
all slots are occupied; unadmitted clients may wait in the operating system backlog.
Startup rejects values that exceed the poll or application buffer capacity,
before opening site roots or TLS credentials. The process descriptor limit is
checked separately before worker resources are acquired.

JSON flow requires an unquoted JSON integer. YAML accepts a decimal scalar,
including a quoted decimal string. The value also follows YAML aliases, merge
keys and `!env` substitution. `--list-directives` prints it alphabetically
with the other supported global directives.

## Configuration profile

A file is one UTF-8 block or flow document. The supported profile includes
indent-based and flow maps and lists, quoted JSON keys, plain and single- or
double-quoted scalars, JSON escapes, single-quote doubling, comments,
indentless block sequences, and standalone optional `---` and `...`
markers. Quoted values can contain colons and number signs. Empty
collections are distinct from empty scalar values. Block text scalars,
complex/tagged mapping keys, multiline quoted scalars, other tags, trailing
documents and duplicate decoded mapping keys are not supported.

Anchors may designate scalars, maps or lists. An alias must follow its
definition in the same document. Anchors are not imported from another
document. `stash` holds inert user data in any scope; directives inside
it only acquire meaning when referenced elsewhere. The entire document
graph, including unused stash, is checked during preparation.

`<<` accepts a mapping or a sequence of mappings. Explicit local keys
always win; the earliest mapping wins a collision in a merge list.
Inherited unshadowed keys appear at the merge position in stable source
order. This is not a deep merge. This matches the common H2O/YOML
override-after-merge case, but normalizes explicit-before-merge and mixed
action ordering rather than reproducing all pinned YOML ordering behavior.
For repeated path handlers, use a sequence of maps.

`!file` reads a scalar filename relative to the process working directory,
including when used in an included document. The POSIX filesystem
canonical path (resolved via Goose FFI to the existing C runtime) keys
the per-load include cache, including relative, absolute and symlink
spellings. The first defining spelling supplies the source location and
resource-path base. A relative `file.dir` or TLS
credential path is instead based on the defining scalar's configuration
directory. Includes may themselves use `!file`, and may be values or
merge operands. `!env` reads a named process variable once per load.
Missing or empty values become an empty scalar, not parsed YAML. Required
empty ports or paths are rejected. Diagnostics include source location
and, for included documents, the inclusion origin; substituted values
are not printed.

The preparation ceilings are:

| Item | Limit |
| --- | ---: |
| Per document source | 65,536 bytes |
| Total source / decoded scalar bytes (each) | 1,048,576 |
| Documents | 64 |
| Structural and include depth (each) | 32 |
| Input nodes | 16,384 |
| Resolution work steps | 65,536 |
| Host scopes / bindings | 8 / 16 |
| Prefixes / actions | 1024 / 4096 |
| Actions per prefix | 64 |
| Effective extension selectors per scope | 128 |
| Retained extension entries | 4096 |
| Extension entries materialized across actions | 65,536 |
| Listener host | 255 bytes |
| Unique listener endpoints | 4 |
| Resource path / prefix | 4096 / 8192 bytes |

Route registration also applies the existing route segment, host and storage
limits. The 64 KiB document allowance includes whitespace and comments.

## Scopes and directives

| Directive | Scope | Value |
| --- | --- | --- |
| `listen` | global, host | numeric port or TCP/Unix mapping |
| `max-connections` | global | positive decimal integer, default 16 |
| `hosts` | global | host map |
| `paths` | host | prefix map |
| `file.dir` | path | directory path |
| `file.dirlisting` | global, host, path | ON/OFF, default OFF |
| `file.custom-handler` | global, host, path | extension map |
| `extension` | extension | suffix, list, or `default` |
| `silly.file` | extension | media type |
| `stash` | all | inert YAML value |

There is one logical listener, shared by every host. Host-local
listener declarations must agree with the global listener or with one
another if no global listener is supplied. TCP and Unix listeners cannot be
mixed. A TCP scalar port or a TCP map omitting
`host` binds all available IPv4 and IPv6 wildcard interfaces, not just
loopback. **To retain previous loopback-only exposure**, specify
`listen: {host: 127.0.0.1, port: 8080}`. For IPv6 loopback use
`listen: {host: "::1", port: 8080}`. A hostname such as
`listen: {host: localhost, port: 8080}` resolves through the system
once at startup using configured families. Numeric literals are independent
of that hostname family filter. Host values are bounded to 255 bytes.
The numeric port must be 1–65535 (named services are rejected).
Startup rejects resolver errors, an empty endpoint set, more than four
distinct endpoints or any socket setup/bind failure. A partial activation
is rolled back; all endpoints must succeed before serving begins.

### Filesystem Unix sockets

From the launch directory, create a service-managed parent and a document root:

```sh
mkdir -p run public
printf 'hello\n' > public/hello.txt
```

Save this as `silly.conf`:

```yaml
listen:
  type: unix
  port: run/http.sock
  permission: 660
hosts:
  one.test:
    paths:
      /:
        file.dir: public
```

```sh
silly-server -t -c silly.conf
silly-server -t --check-bind -c silly.conf
silly-server -c silly.conf
# In another terminal:
curl --fail --unix-socket run/http.sock http://one.test/hello.txt
```

The pathname is used exactly as written, relative to the process working
directory (even inside an included configuration). Resource and TLS paths
retain their existing defining-file rule. The maximum is the platform's
`sockaddr_un.sun_path` size minus one terminating byte: 103 bytes on macOS
and 107 on Linux. Multibyte characters count in bytes. Abstract sockets and
trailing slashes are not supported.

The optional `permission` is octal in YAML and JSON (`660`, `0660` in YAML,
or quoted `"0660"`), accepting only the ordinary rwx bits from 0000 through
0777. Explicit zero is allowed. If omitted, socket creation follows the
process umask. `owner` and `group` are account names, at most 255 bytes each.
An owner alone selects that account's primary group; an explicit group
requires an owner. With neither, the kernel chooses uid and gid, including
parent directory group inheritance. The operator needs permission to change
the requested uid, gid and mode. No process credentials or umask are changed.

Ordinary `-t` validates syntax and prepares static/TLS resources offline;
it does not resolve accounts, inspect the socket pathname, or bind.
`-t --check-bind` performs actual socket acquisition, account resolution and
metadata changes, then removes its own socket before success. The worker
also removes its own socket on normal shutdown. Shared TLS settings and
host dispatch apply to Unix connections just as to TCP connections.

Unlike H2O, Silly never removes pre-existing names to bind a listener.
A stale socket left after a hard kill must be removed by the operator only
after verifying that the worker is stopped. Use a service-managed parent
directory whose entries are not concurrently changed during an identity
check and mutation. Cleanup compares the no-follow directory-entry identity
and preserves missing or replaced entries; POSIX identity checks followed
by unlink are not atomic under concurrent untrusted changes. A cleanup
failure is reported with the pathname. The parent needs read, search and
write access and is not created automatically. Mixed distinct TCP and Unix listeners, per-host sockets or
TLS contexts, Unix upstreams and peer credentials are outside this profile.

Host selection uses Silly's exact/wildcard binding rules, with the first
configured host as fallback. Paths use the existing normalized ordered
prefix matcher. A path can have one mapping or an ordered list of
`file.dir` mappings. A missing file may decline to the next mount in
the same path; it cannot fall back to a shorter prefix. An existing
directory remains terminal. Directory-listing inheritance is independent
of the written order of a parent setting. The default is OFF.

The H2O-style `file.custom-handler` container accepts an extension selector
and exactly one supported handler, Silly's own `silly.file: <media-type>`.
It overrides the content type of an already selected ordinary regular file.
Suffixes are ASCII case-insensitive; exact suffix beats `default`.
Nearest scope wins each suffix independently. Other suffixes inherit.
Text media types retain the UTF-8 charset policy. The lookup uses the logical
decoded filename's final suffix, excluding query and compression sidecar.
No configured handler means ordinary static MIME selection. A configured
unsupported gateway handler is rejected, not treated as a static fallback.
Full MIME database and index-search work remain ranks 49 and 50; script
dispatch, PATH_INFO and FastCGI belong to ranks 60–62.

## Layered example

Save this in `site/silly.conf` and start commands from `site/`:

```yaml
listen: !env SILLY_PORT
file.dirlisting: OFF
stash:
  public: &public
    file.dir: public
  static_type: &static_type
    extension: [.note, .logbook]
    silly.file: text/plain
file.custom-handler: *static_type
hosts:
  one.test:
    paths:
      /: *public
      /assets:
        - file.dir: primary
        - file.dir: fallback
  two.test:
    paths: !file includes/two-paths.yml
```

In `site/includes/two-paths.yml`:

```yaml
/:
  file.dir: ../second
  file.custom-handler:
    extension: .note
    silly.file: application/octet-stream
```

Create `public`, `primary`, `fallback` and `second`. Put distinct
`a.note` files in `public` and `second`, plus a `b.logbook` in
`second`. Put a file only in `fallback` for a first-miss test, and
the same filename in both `primary` and `fallback` for first-hit order.
Export `SILLY_PORT=8080`, validate and serve the example:

```sh
silly-server -t -c silly.conf
silly-server -c silly.conf
curl -i -H 'Host: one.test' localhost:8080/a.note
curl -i -H 'Host: two.test' localhost:8080/a.note
curl -i -H 'Host: two.test' localhost:8080/b.logbook
```

The first and third content types are text/plain with UTF-8 charset;
the second is application/octet-stream. Bodies come from the respective
prepared roots.

## HTTPS and ownership

For HTTPS, use `listen.ssl` with `certificate-file` and `key-file`,
containing a PEM certificate chain and matching private key. Both modes
verify all roots and the TLS identity before activation. HTTP/1 is the
standalone protocol; HTTP/2 and advanced TLS policy remain library-only.
The version report describes linked provider groups, not extra enabled
configuration directives.

The parser, graph resolution and compiler are Goose startup operations;
no native YAML library is linked. Typed actions
carry indices into the prepared mount and extension storage. Route
preparation, all root opens and TLS preparation precede listener binding.
Config source, graph and environment buffers leave scope before worker
activation. The caller-owned prepared site keeps extension entries immutable through
the worker lifetime. A local transfer-step callback borrows the table; each
action carries only a bounded table range. Adjacent equivalent effective tables share storage.
The static transfer has no extension work when its range is empty; otherwise
one binary search follows successful regular-file selection. Request dispatch
does not read configuration, resolve directives or reopen roots.

SIGINT and SIGTERM request shutdown; active transfers may be cancelled rather
than gracefully drained. Pending file work finishes before closing roots.
Test mode does not start the executor or install signal hooks. Only the
explicit `--check-bind` modifier temporarily binds sockets.

## Verification

Run the focused LayeredConfig and ListenerActivation and aggregate Saul checks and both-mode
executable suite:

```sh
export SAUL_DIR=/path/to/libsaul
export SAUL_GOOSE_DIR=/path/to/saul.goose
sh tests/saul/config/layered/verify.sh
sh tests/saul/transport/listener-activation/verify.sh
sh tests/saul/transport/unix-listener/verify.sh
sh tests/saul/transport/descriptor-budget/verify.sh
sh tests/saul/verify.sh
goose build tests/support/goose_check/check.goose --offline -o /tmp/silly-check
/tmp/silly-check --group all --mode both
```

The LayeredConfig abstract machine only models independent normalized
keys, merge/effective-value precedence, sibling preservation, finite
work and publication eligibility. Lexing, filesystem acquisition and
socket semantics are not part of the proof; the production replay projects
the configuration compiler's actual results. OrderedPrefix and VirtualHost
remain the canonical runtime route-selection contracts.

ListenerActivation models bounded unique endpoint collection, sequential
acquisition, rollback and ownership handoff. Its production replay calls the
actual Goose endpoint planner and transaction with deterministic I/O outcomes.
A test-only libc call observer checks that no resolver or bind work recurs
after startup.

The layered executable fixture replaces the root and included YAML and
renames the mounted directories after readiness, then exercises 32
persistent requests across hosts, overlapping paths, ordered mounts and
extension selections. It checks GET, HEAD, range and validator semantics,
directory listing inheritance, wildcard and fallback selection. An
in-process fail-then-prepare loop checks descriptor reuse and closure.
The legacy fixture retains JSON, HTTPS, occupied ports, signals and
ordinary method coverage. These are behavior/ownership checks, not
throughput measurements.

The descriptor fixture uses child-only `RLIMIT_NOFILE` settings. It checks a
real soft-limit raise while preserving the child's hard limit and the test
runner's limits, succeeds with repeated roots that exceed the original soft
limit, and rejects hard-limit shortages before TCP bind or Unix socket-path
creation. `--check-bind` performs the live check; offline `-t` performs no
descriptor-limit query, inventory or update. A test-only libc observer writes
policy calls through a descriptor opened before lowering the child limit. It
confirms startup counts remain unchanged during 32 persistent requests and 32
fresh connections. The same fixture checks inherited descriptors, TLS and
single-slot admission, where a second client waits until the first keep-alive
connection closes. The DescriptorBudget contract contains eight symbolic laws,
with 63 production replay observations and a negative control that must fail
specifically on the required descriptor target.

Silly keeps its embedded server default of 16 connections and computes a
finite requirement:
`A = R + C + L + U + 4 + F + 2W`. `R` counts every `file.dir` action, even
repeated paths. `C` is `max-connections`. `L` is the supported listener bound:
one for Unix or an explicit numeric address, two when TCP host is omitted,
and four for a hostname. `U` is one for the Unix parent descriptor and zero
otherwise. The two wake/coordinator pairs use four descriptors. `F` and `W`
are the file executor queue capacity (16) and worker count (1). `F` allows one
retained file per queue slot, including close-pending jobs; each worker also
needs two scratch descriptors while walking gzip paths.

For numeric TCP with one root, three standard descriptors and the default
16-connection pool, `A` is 40 and the sufficient soft target is 43. With
`max-connections: 8`, `A` is 32 and target is 35. The planner probes from
descriptor zero and counts each occupied descriptor number once; gaps count
as free positions. It raises only soft to the smallest sufficient finite
target and preserves hard. It never lowers either limit. There is no rollback
to the previous soft limit. The limit change affects only this executable
process and remains until exit, including if later setup fails. A hard
shortage or failed query, inventory, raise or
confirmation prevents activation. A wildcard or hostname can resolve to
fewer addresses than reserved, so that headroom can remain unused.

H2O's worker default is 1024 connections. In worker mode it checks the
connection ceiling against hard nofile, may raise soft to hard, tries
`OPEN_MAX` on Darwin and warns when its syscall fails. Silly computes a finite
target and rejects an insufficient hard limit
instead of raising to the entire hard ceiling. Operators control the process
hard limit and should leave headroom for application descriptors outside this
inventory. Worker mode and explicit `--test --check-bind` perform the live
check; offline `-t` validates configuration, roots, TLS and static capacity
without querying, inventorying or changing descriptor limits. The separate
rank 27 release check still needs validation under a specified process limit.

## Pending Phase 3 release check

Rank 19: Unix sockets (not part of the TCP listener expansion).
Rank 23: master and daemon modes, daemon error-log requirements, SIGHUP
reload, failed-reload preservation and zero-loss generation handoff.
Rank 24: certificate renewal. Rank 50: ordered index file lookup.

Rank 27 must still install the release artifact on a clean target, validate
a two-host configuration, reload it under traffic, attempt a failing reload,
observe in-flight requests draining and new clients using the selected
generation, then renew a certificate against a test CA. This phase check is
pending.
