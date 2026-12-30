# Standalone server

Build the optional executable with Goose v2026.6, a C compiler, the pinned
Quill dependency and the OpenSSL 3, libcurl and zlib development headers and libraries:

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
For standalone `acl` and `acl.trusted-proxies` directives, see the [access-control guide](access_control.md).

## Local installable release

The local release builder takes a bounded release version and output directory.
It requires clean committed source, the pinned Quill checkout, Goose v2026.6,
a C compiler, Python 3 and the OpenSSL 3, libcurl and zlib development headers and libraries
discoverable through pkg-config. The Goose cache directory may be empty.
The builder performs no dependency download:

```sh
# Linux with the system OpenSSL 3 development package:
python3 scripts/distribution/build.py 1.2.3 ./release-output
# Darwin with Homebrew OpenSSL 3, when other OpenSSL versions are installed:
PKG_CONFIG_PATH=/opt/homebrew/opt/openssl@3/lib/pkgconfig \
    python3 scripts/distribution/build.py 1.2.3 ./release-output
```

It uses the source commit's Unix timestamp as the fixed build epoch unless
a nonnegative integer `SOURCE_DATE_EPOCH` is supplied. Keep that value,
source and Quill revisions, version, toolchain and ABI identical when
comparing independent builds.

The first targets are native Darwin arm64 and Linux x86_64 glibc. The archive
records OS, architecture, ABI/runtime floor, TLS provider, toolchain and source
identities. Install requires compatible OpenSSL 3, libcurl (7.85 or newer with SSL and asynchronous DNS) and zlib runtimes,
a POSIX shell, standard filesystem utilities including `file`, and
`sha256sum` or `shasum`. A
symbolizer (`atos` on Darwin or `addr2line` on Linux) improves crash reports;
lego is only needed for ACME operations. Neither is required for ordinary
serving. Check archive runtime dependencies with the target tools documented
in the release report. On Linux, `libcurl.so.4` is declared separately in
`runtime_late_dependencies` because the client loads it at its first use, after TLS
allocator initialization. It is not an eager ELF dependency. A digest computed locally identifies bytes but is not a
signature or proof of publisher identity.

Obtain the expected SHA-256 through a trusted channel separate from the
archive. Check it before extraction or executing any archive member:

```sh
# Set this from the separately trusted channel, not from the archive.
expected_sha256='<trusted 64-character SHA-256>'
# macOS archive:
archive=silly-server-1.2.3-darwin-arm64.tar.gz
actual_sha256=$(shasum -a 256 "$archive" | awk '{print $1}')
# Linux archive instead:
# archive=silly-server-1.2.3-linux-glibc-x86_64.tar.gz
# actual_sha256=$(sha256sum "$archive" | awk '{print $1}')
test "$actual_sha256" = "$expected_sha256" || exit 1
# Only after the comparison succeeds:
tar -tzf "$archive"
tar -xzf "$archive"
```

After checking and extracting, set `release` to the extracted directory and
`prefix` to a trusted user-writable prefix. These commands work from any
working directory and do not need sudo:

```sh
release="$PWD/silly-server-1.2.3-darwin-arm64" # Linux: silly-server-1.2.3-linux-glibc-x86_64
prefix="$HOME/.local"
sh "$release/install.sh" --prefix "$prefix"
cp -R "$release/example" ./site
"$prefix/bin/silly-server" -t -c ./site/silly.conf
```

The script stages a verified executable under
`PREFIX/libexec/silly-server/<release-id>/` and atomically renames a temporary
symlink over `PREFIX/bin/silly-server`. Retained release directories support
explicit rollback. Reinstalling identical release bytes is safe. A release ID
cannot be reused for different bytes. Install and uninstall use a lock
directory; if a process is interrupted and leaves
`PREFIX/.silly-server-install.lock`, inspect that no installer remains active,
then remove that empty lock directory before retrying. Do not remove it while
an operation is running. Foreign launch entries and unexpected managed paths
cause refusal; shared `bin` content is preserved.

A site directory stays outside release storage so edits survive upgrades and
uninstall. The bundled example binds only to loopback port 18080, serves
`a.test` and `b.test` from separate roots with distinct `index.txt` bodies, and
writes optional `site.pid` relative to the launch working directory. From a
separate directory, run the following; no resolver entry or privileged port
is needed:

```sh
"$prefix/bin/silly-server" -t -c ./site/silly.conf
(cd ./site && "$prefix/bin/silly-server" -m master -c silly.conf)
curl --fail -H 'Host: a.test' http://127.0.0.1:18080/index.txt
curl --fail -H 'Host: b.test' http://127.0.0.1:18080/index.txt
```

For a compatible upgrade, first install the new verified archive and validate
the actual site config offline through the selected entry. Then signal the
master PID from the launch working directory and wait for both host requests
to return their expected new content before treating the worker as ready:

```sh
sh "$next/install.sh" --prefix "$prefix"
"$prefix/bin/silly-server" -t -c ./site/silly.conf
kill -HUP "$(cat ./site/site.pid)"
curl --fail -H 'Host: a.test' http://127.0.0.1:18080/index.txt
curl --fail -H 'Host: b.test' http://127.0.0.1:18080/index.txt
```

Atomic selection changes the executable used for the next worker; it does not
replace the running master image or worker immediately. HUP makes the existing
master attempt a handoff. If that handoff fails, restore the valid config and
select the retained old archive, then validate again before another HUP. For
incompatible private protocol or master-owned configuration changes, stop the
master with TERM, select and validate the intended release, then start a new
master. To roll back, run the old verified archive's `install.sh`, validate,
then HUP or restart as appropriate. Stop the service before uninstalling:

```sh
kill -TERM "$(cat ./site/site.pid)"
sh "$release/install.sh" --uninstall --prefix "$prefix"
```

Uninstall accepts an explicit prefix, removes verified package-owned launch
links and release files, and removes only empty package directories. Site
configuration, content, logs, PID files, ACME state, unrelated prefix files,
and foreign replacements remain under operator control.

Release instructions intentionally cover local archives only. Port-manager
feeds, public uploads, installer daemons, Homebrew/RPM repositories, FreeBSD
packages, and published container images remain follow-on distribution work.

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
server-name: example-edge
send-server-name: ON
proxy.emit-missing-date-header: ON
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

## Response header directives

The standalone configuration accepts these directives at the global, host and
path levels: `header.add`, `header.append`, `header.merge`, `header.set`,
`header.setifempty`, `header.unset` and `header.unsetunless`. Rules inherit in
global, host, then path order. Directives at one level run in YAML mapping
order. A path declared as a sequence of file actions contributes its header
rules in action order to that path once.

The standalone executable currently serves HTTP/1. The shared rewrite engine's
HTTP/2 publication path is verified separately by the core wire fixture.

Value directives take `Name: value`. The first colon separates the name from
the value, and surrounding spaces or tabs on the value are removed. A value
may be empty or contain more colons. Use a sequence to repeat a directive;
configuration mappings keep their unique-key rule:

```yaml
header.add: "X-Site: public"
header.append:
  - "X-Trace: edge"
  - "X-Trace: static"
header.merge: "Vary: Origin"
header.set: "X-Mode: production"
header.setifempty: "X-Optional: default"
header.unset: [X-Legacy, X-Debug]
header.unsetunless: [X-Site, X-Trace, Vary]
hosts:
  example.test:
    paths:
      /:
        header.merge: "Vary: Accept-Encoding"
        file.dir: public
```

`add` appends a field line. `append` adds to the first matching field, joining
nonempty values with comma-space. `merge` adds a comma-separated member to the
first matching field only when the complete trimmed member is not already
present, ignoring ASCII case for that comparison. `set` removes all matching
lines and adds one at the end. `setifempty` adds a line only when the name is
absent; an existing empty field still counts as present. Name matching ignores
ASCII case. Other duplicate lines, including `Set-Cookie`, keep their order.

`unset` takes one name or a sequence of names and removes all matching lines.
`unsetunless` takes one name or a sequence and retains the listed ordinary
fields in their original order. An empty `unsetunless` sequence removes all
ordinary fields. Writer-owned and hop-by-hop fields are protected: directives
cannot name `Content-Length`, `Transfer-Encoding`, `Connection`, `Trailer`,
`Upgrade`, `TE`, `Keep-Alive`, `Proxy-Connection`, `HTTP2-Settings`, `Server`
or `Date`; those fields remain under their existing owners.

The default phase is `final`. A mapping can choose `final`, `early` or `all`;
`all` applies the rule to both phases. The `header` member accepts the same
scalar or ordered sequence as the directive itself:

```yaml
header.add:
  header:
    - "Link: </app.css>; rel=preload"
    - "X-Stage: early"
  when: early
header.unset:
  header: [X-Debug, X-Legacy]
  when: all
```

For `unsetunless`, a sequence is one union of retained names, not a series of
successive filters. Malformed declarations, invalid fields, protected names
and unsupported phases reject startup or reload with the directive's source
location. A rejected reload leaves the active configuration in service.

Only status 103 runs the early phase. Status 102 and other eligible
informational responses keep their existing behavior; automatic 100 and
upgrade 101 remain protocol-owned. A deferred response can offer one automatic
103 when an early program is present, subject to the existing informational
policy and request opt-out. An empty transformed 103 is suppressed. A ready
synchronous final does not schedule an automatic offer.

The public H2O reference describes extension-level directives, but the pinned
filter implementation installs only global, host and path rules. Silly
rejects extension-level header directives for now; reassess at roadmap rank
60 alongside extension-specific handlers. Fixed emergency wire replies and
transport failures that do not publish an ordinary response head bypass
rewrites.

Goose routes use `rewrite_header(operation, name, value, phase)`,
`remove_header(name, phase)` and `retain_headers(names, phase)`; the default
phase is `HeaderRewritePhase.Final`. The router owns copied operands and
compiles inherited phase spans once. Default setup limits permit 128
declarations and 16384 materialized commands, subject to the router's shared
1 MiB byte arena and 16384-byte configured line limit. Publication checks
the active response's count, bytes and line limits on each command. Dynamic
scratch is used only for joined values: bounded by effective commands
multiplied by the response header byte limit, plus one temporary join. A
disabled or empty selected phase does not visit fields or allocate staging.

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

## Response identity

The three response identity directives are global and accept scalar values:

```yaml
server-name: example-edge
send-server-name: ON
proxy.emit-missing-date-header: ON
```

When omitted, Silly sends `Server: silly/source` from a source build and
`Server: silly/<release-version>` from a staged release. It adds a current UTC
`Date` to final responses. `send-server-name` accepts `ON`, `OFF`, or
`PRESERVE` case-insensitively. `ON` replaces any application or upstream
`Server` with the configured `server-name`; `OFF` suppresses it; `PRESERVE`
keeps the first eligible upstream value and does not add a local value. An
explicit empty `server-name: ''` with `ON` suppresses the automatic `Server`
field. `proxy.emit-missing-date-header` defaults to `ON`; setting it to `OFF`
keeps upstream responses without a `Date` field while local final responses
still receive one. The first existing `Date`, including an empty field, is
preserved; duplicate Date or preserved Server fields are normalized to a
singleton. Informational responses, upgrade handshakes and trailers are not
affected. UTC formatting is cached per I/O owner or executor lane; a failed
wall-clock observation omits only the automatic Date. If a generated error
cannot fit within the configured head limits or the peer’s header list limit
with the identity fields, Silly attempts a minimal error without those fields
and otherwise closes or resets the stream. The ACME challenge listener uses the
same generation's server identity.

Goose embeddings set the policy once with
`ServerOptions.response_identity` or `RuntimeOptions.worker.response_identity`.
For example:

```goose
response_identity: silly::ResponseIdentityOptions {
    name: "example-edge",
    mode: silly::ServerNameMode.On,
    emit_missing_proxy_date: true,
},
```

Route registration also applies the existing route segment, host and storage
limits. The 64 KiB document allowance includes whitespace and comments.

## Scopes and directives

| Directive | Scope | Value |
| --- | --- | --- |
| `acme` | global | ACME account, CA directory and HTTP-01 listener settings |
| `capabilities` | global | Linux sequence; currently `CAP_NET_BIND_SERVICE` only |
| `listen` | global, host | numeric port or TCP/Unix mapping |
| `max-connections` | global | positive decimal integer, default 16 |
| `hosts` | global | host map |
| `paths` | host | prefix map |
| `header.add`, `header.append`, `header.merge`, `header.set`, `header.setifempty`, `header.unset`, `header.unsetunless` | global, host, path | scalar, sequence, or `header` / `when` mapping |
| `proxy.header.add`, `proxy.header.append`, `proxy.header.merge`, `proxy.header.set`, `proxy.header.setifempty`, `proxy.header.unset`, `proxy.header.unsetunless`, `proxy.header.cookie.unset`, `proxy.header.cookie.unsetunless` | global, host, path | scalar or sequence (upstream request headers and case-sensitive cookie pairs) |
| `file.dir` | path | directory path |
| `file.dirlisting` | global, host, path | ON/OFF, default OFF |
| `file.mime.addtypes` | global, host, path | MIME-to-extension map (scalar, sequence, or `{extensions, is_compressible, priority}`) |
| `file.mime.removetypes` | global, host, path | sequence of extensions to remove |
| `file.mime.settypes` | global, host, path | MIME-to-extension map replacing the inherited table (supports `{}`) |
| `file.mime.setdefaulttype` | global, host, path | fallback media type string (default `application/octet-stream`) |
| `file.custom-handler` | global, host, path | extension map |
| `fastcgi.connect` | path, extension | port or `{host, port, type}` |
| `fastcgi.timeout.io` | global, host, path, extension | integer (ms) |
| `fastcgi.timeout.keepalive` | global, host, path, extension | integer (ms) |
| `extension` | extension | suffix, list, or `default` |
| `silly.file` | extension | media type |
| `stash` | all | inert YAML value |
| `user` | global | service account login name |

`user` applies to the whole standalone worker. A root launcher selects the
configured account or defaults to `nobody`; startup fails if that account is
missing or resolves to UID 0. An unprivileged launcher can omit `user` to
keep its current identity, or name its matching account. Names are looked up
once during live startup, after syntax validation and before serving; numeric
names are still account names and never direct UID assignments. Root drops
supplementary groups and uses the account's primary group. A matching
unprivileged launcher keeps its existing supplementary groups.

For example, after preparing a readable `public/hello.txt`, this configuration
serves it as the named service account:

```yaml
user: nobody
listen: 8080
hosts:
  localhost:
    paths:
      /:
        file.dir: public
```

Run `silly-server -c silly.conf` with the prepared site resources. For a
nonroot test, substitute the launcher login name or omit `user`.

Linux accepts `capabilities` as a list. The supported subset is
`CAP_NET_BIND_SERVICE` (also accepted as `cap_net_bind_service`); repeated
names collapse to one bit. `[]` and omission both retain no capabilities.
Requested capabilities must already be held in the launcher's effective and
permitted sets. Other names fail explicitly. Darwin rejects any explicit
`capabilities` setting, including `[]`. This is narrower than H2O's
`cap_from_name` vocabulary; add another name only for a concrete service need.
After binding, Linux verifies that effective/permitted capabilities equal the
requested set; inherited and ambient sets are empty, temporary retention mode
is clear, and no-new-privileges is set. The kernel bounding set is separate
from available worker rights and need not be empty. Linux needs a readable
`/proc/self/task` to verify that startup is single-threaded. Failure to
establish or verify the promised credential state is fatal.

Plain `-t` validates the syntax and platform support without looking up an
account or changing process credentials. `-t --check-bind` may resolve the
target account and checks bind availability while retaining launcher
credentials; it does not change IDs, groups, capabilities or privilege
controls. A successful check-bind only confirms bind availability, not that
a later credential change will succeed. Reporting modes do not perform
credential setup.

The worker finishes static-root and TLS preparation, acquires every listener,
and establishes the identity before starting executor or watcher threads.
Static file reads are still subject to the final service identity. A TLS key
needed only during preparation can remain readable only to the launcher.
A Unix parent directory must grant the service identity enough access to
retire its socket, including the directory and entry ownership rules in a
sticky directory. Opening a directory before dropping privileges does not
grant unlink permission afterward. Use service-managed directories; on
retirement the worker preserves replacement entries and reports a retained
pathname if it cannot unlink its own socket. It never restores old rights or
changes administrator directory permissions.

The installed Phase 3 acceptance gate (rank 27) exercises clean release
installation, two-host reload under traffic (including failed reload), old
request draining, generation selection, and renewal with a local test CA. The privilege and resource ownership
boundary must remain intact throughout those checks.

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
the requested uid, gid and mode. These socket metadata settings do not
themselves change process credentials or umask; the global worker privilege
boundary follows complete listener acquisition.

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

The H2O-style `file.custom-handler` container accepts either a single extension block
or a sequence of extension blocks, each with an `extension` selector (`.ext`,
`[".ext1", ...]`, or `default`) and `silly.file: <media-type>`. It overrides the
content type of an already selected ordinary regular file. Suffixes are ASCII
case-insensitive; exact suffix beats `default`. Nearest scope wins each suffix
independently, while `file.mime.addtypes` and `file.mime.removetypes` clear
inherited `file.custom-handler` rules for the affected suffixes and
`file.mime.settypes` clears all non-default inherited `file.custom-handler`
rules. Extension blocks may also declare `setenv` / `unsetenv` overlays, which
are emitted to `access-log` `%{VAR}e` when the extension matches. Text media
types retain the UTF-8 charset policy. The lookup uses the logical decoded
filename's final suffix, excluding query and compression sidecar. No configured
handler means ordinary static MIME selection. Extension blocks may configure
`fastcgi.connect` (see [docs/fastcgi.md](fastcgi.md)), while unsupported
gateway handlers such as `fastcgi.spawn` are rejected fail-closed at config load
and remain deferred to future work. Managed FastCGI/CGI request-env
propagation, extension-level filters/loggers, and HTTP/3 docroot integration
remain deferred.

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

## Automatic certificates with ACME

Configure an account once, then select automatic issuance for each DNS host
with an empty host-level `listen.ssl` map. Replace the example hostname and
email with your own. The service must receive public TCP port 80 traffic for
HTTP-01 validation and TCP port 443 traffic for HTTPS.

```yaml
acme:
  email: tls-admin@example.org
  accept-tos: YES
  state-dir: ./acme-state
  directory-url: https://acme-staging-v02.api.letsencrypt.org/directory
hosts:
  www.example.org:
    listen: {port: 443, ssl: {}}
    paths:
      /: {file.dir: ./public}
```

```sh
silly-server -t -c site.yaml
silly-server -m master -c site.yaml
```

The account requires an email and explicit `accept-tos: YES`. The default
directory URL is Let's Encrypt staging. Set `directory-url` to your chosen
production HTTPS endpoint after verifying issuance and renewal in staging.
Put private `state-dir` outside all public document roots. Its default is
`acme-state` beside the declaring configuration file. The optional
`directory-ca-file` selects the trust anchor for the CA's HTTPS endpoint.
An optional `loader` names a custom executable. Relative state, trust and
loader paths resolve against the file declaring the value.

The managed sites share a TCP listener. Their HTTP-01 listener uses the same
bind address and defaults to port 80. Set `challenge-port` when a frontend
forwards public port 80 or a private test CA performs validation on a
different port. Managed identifiers come from the configured DNS hosts.
Use ASCII A-labels for internationalized names. Manual certificate and
key pairs may share the TLS endpoint with managed names.

The supplied adapter runs the `lego` executable found on the service's
`PATH`. The checked version is Lego 4.26.0. The ACME process uses a private
umask. Its public HTTP-01 token files contain only the challenge response.
Each certificate becomes due when one third of its lifetime remains, capped
at 30 days. The loader checks at least hourly and wakes earlier for short
lifetimes. An unsuccessful cycle retries after two minutes with exponential
backoff up to one hour. Certificate snapshots activate only after validation.

A custom `loader` first receives `--check`, then `--pid PID --directory DIR
--email ADDRESS NAME...`. Within its private CA/account directory it places
each completed pair in `certificates/NAME.crt` and `certificates/NAME.key`.
It publishes each public HTTP-01 response beneath
`webroot/.well-known/acme-challenge/` with mode 0644 and keeps private keys
at 0600. It sends SIGHUP to the supplied PID when a complete update is ready
and exits when standard input closes. The process receives
`SILLY_ACME_DIRECTORY_URL` and `SILLY_ACME_DIRECTORY_CA_FILE`. Its standard
output and error streams are discarded to keep accounts and challenge data
out of application logs. The supervisor reports the process exit status.

The local interoperability fixture uses `lego` 4.26.0, `pebble` 2.10.3 and
`pebble-challtestsrv` 2.10.3. Put these executables in one directory and run
the fixture against a built standalone server. It verifies both hosts with
Pebble's issuing root, forces fresh HTTP-01 checks during renewal, and
exercises denied validation and recovery.

```sh
python3 tests/standalone/acme/pebble.py /path/to/silly-server --tools /path/to/test-tools
```

## Reverse proxy routes

A path can forward requests to a single application URL or a weighted set of
backends. A global named pool lets multiple paths or hosts share connections
and balancing state. For example, the following route forwards
`/api/items?sort=name` to `/v1/items?sort=name` on its first backend.

```yaml
listen: {host: 127.0.0.1, port: 18080}
proxy.pools:
  api:
    backends:
      - http://127.0.0.1:8001/v1
      - url: http://127.0.0.1:8002/other
        weight: 2
hosts:
  example.test:
    paths:
      /api:
        proxy.reverse.url: {pool: api}
        proxy.timeout.keepalive: 750
        proxy.forward.close-connection: ON
```

For a single origin, use an inline URL and set the policy on that path:

```yaml
listen: {host: 127.0.0.1, port: 18080}
hosts:
  example.test:
    paths:
      /api:
        proxy.reverse.url: http://127.0.0.1:8001/v1
        proxy.timeout.keepalive: 750
        proxy.forward.close-connection: ON
```

For one route, set `proxy.reverse.url` directly to a URL, a sequence of
URLs or weighted members, or a mapping with `backends` and optional
`balancer`. Each inline declaration owns an independent pool. The default
balancer is `round-robin`. Fresh connections consume each member’s integer
weight consecutively in declaration order. The default weight is 1 and the
largest weight is 256. Set `balancer: least-conn` to choose the smallest
number of active and connecting leases divided by weight, with ties going to
the first declared member. A reusable idle connection takes precedence over
either scheduling rule. A named pool runs independently in each worker.

`proxy.timeout.keepalive` sets how long a successfully completed HTTP/1 upstream
connection can remain idle for reuse. Its default is 2,000 milliseconds. Use a
decimal integer from 0 through 2,147,483,647; zero disables idle reuse and asks
the upstream to close after each response. The deadline starts when the
upstream transaction releases its connection for reuse. A connection is not
eligible at the exact expiry instant. Cache pressure, worker replacement or
peer closure can retire it earlier; after expiry the worker closes it even
when no later request arrives. This setting does not change the client's
`idle_timeout_ms`, which limits progress while a transfer is active.

`proxy.timeout.io` sets the I/O idle timeout in milliseconds for active tunnel
and proxy transfers (`1` through `2,147,483,647`, default `30000`). It
propagates into `ClientOptions.idle_timeout_ms` and route-level
`ProxyOptions.tunnel_io_timeout_ms` across global, host, and path scopes
(`Path > Host > Global` inheritance; rejected in `extension` blocks).

`proxy.tunnel` accepts case-insensitive `ON` or `OFF` and defaults to `OFF`
across global, host, and path scopes (`Path > Host > Global` inheritance;
rejected in `extension` blocks). When `proxy.tunnel` is `OFF` on a route,
`CONNECT` requests receive `405` and hop-by-hop `Upgrade` / `Connection`
headers are stripped before forwarding. When at least one proxy route sets
`proxy.tunnel: ON`, `silly-server` automatically enables
`ServerOptions.tunnel` (`enabled: true`, bounded `max_tunnels` sized within
connection and file-descriptor budgets) and
`Http2Limits.enable_connect_protocol = true`, and routes HTTP/1.1 `CONNECT`,
HTTP/1.1 `GET` with `Upgrade: websocket`, HTTP/2 `CONNECT`, and HTTP/2 Extended
`CONNECT` (`:protocol: websocket`) through `silly_client::proxy_tunnel`. When
all routes leave `proxy.tunnel: OFF`, both `ServerOptions.tunnel.enabled` and
`Http2Limits.enable_connect_protocol` remain `false` with zero tunnel slot or
descriptor overhead. Note the explicit upstream compatibility gap: downstream
accepts both HTTP/1.1 and HTTP/2 `CONNECT` / Extended `CONNECT`, while upstream
tunnel handshakes dial HTTP/1.1 (TCP or TLS) rather than opening an upstream
HTTP/2 `CONNECT` stream.

`proxy.forward.close-connection` accepts case-insensitive `ON` or `OFF` and
defaults to `OFF`. When enabled, an explicit `Connection: close` token on the
final upstream HTTP/1 response makes the server finish the downstream response
and close that HTTP/1 connection. A silent upstream close, idle expiry or
interim response does not trigger it. HTTP/2 streams remain independent.

`proxy.expect` accepts case-insensitive `ON` or `OFF` and defaults to `OFF`
across global, host, and path scopes with standard child-scope inheritance
(including `OFF` overriding a parent `ON`). When `ON`, streaming and non-empty
uploads send `Expect: 100-continue` to the upstream backend (`1000ms` fallback
timeout) while pausing downstream body reads until `100 Continue` or timeout;
bodyless/`HEAD`/`Content-Length: 0` requests bypass `Expect`. Silly continues
to handle any inbound downstream `Expect: 100-continue` locally and consumes
upstream `100` internally so downstream clients never receive duplicate `100`
responses. Setting `Expect` in `proxy.header.*` rules is rejected at compile
time, and `proxy.expect` is rejected inside `file.custom-handler` `extension`
blocks consistently with other `proxy.*` directives. H2O's newer
`proxy.expect: FORWARD` mode (transparent end-to-end forwarding) is not
implemented (deferred beyond `item-77`).

`proxy.preserve-host` accepts case-insensitive `ON` or `OFF` and defaults to
`OFF` (global, host, or path scope). When `ON`, the proxy forwards the incoming
client `Host` / authority to the upstream (`ProxyHost.Incoming`) instead of the
backend URL's host.

`proxy.ssl.verify-peer` accepts `ON` (default) or `OFF` in global, host, or path
scope to require or skip upstream TLS certificate and hostname verification.
`proxy.ssl.cafile` sets a custom PEM CA bundle path (verified readable by `-t`).
`proxy.ssl.session-cache` accepts `ON` (default: `lifetime: 86400`,
`capacity: 4096`), `OFF`, or a `{ lifetime, capacity }` mapping with both positive
integers; defining `proxy.ssl.session-cache` in a scope establishes a distinct
per-worker `(scope, scope_id)` cache partition, while child scopes that omit it
inherit the parent policy. Like other proxy directives, `proxy.ssl.*` is
rejected inside `file.custom-handler` `extension` blocks.

`proxy.http2.ratio` (`0..100`, default `0`), `proxy.http2.force-cleartext`
(`ON` or `OFF`, default `OFF`), and `proxy.http2.max-concurrent-streams`
(`1..2147483647`, default `100`, plus compatibility alias
`proxy.http2.max-concurrent_streams`) configure upstream HTTP/2 across global,
host, and path scopes with standard child-scope inheritance. Because each
`silly-server` worker runs its own `client_pool` process,
`proxy.http2.max-concurrent-streams` bounds concurrent streams per upstream
session per worker. Like other `proxy.*` directives, `proxy.http2.*` is
rejected inside `file.custom-handler` `extension` blocks.

`proxy.http3.ratio` (`0..100`, default `0`), `proxy.http3.ecn` (`ON` or `OFF`,
default `OFF`), and `proxy.http3.max-concurrent-streams` (`1..2147483647`,
default `100`) configure upstream HTTP/3 across `Global`, `Host`, and `Path`
scopes with standard child-scope inheritance. Only `https://` backends without
`proxy_protocol` (and non-Unix-domain sockets) are eligible for HTTP/3;
`proxy.http3.max-concurrent-streams` bounds concurrent streams per upstream
session per worker and overflows excess concurrency onto additional sessions.
`proxy.http3.ecn` enables or disables ECN on the QUIC transport, and pre-commit
HTTP/3 failures fall back to HTTP/2 (when configured) or HTTP/1.1. Like other
`proxy.*` directives, `proxy.http3.*` is rejected inside
`file.custom-handler` `extension` blocks. Rank 47/48 complete Phase 5
telemetry/Prometheus export.

```yaml
proxy.http3.ratio: 50
proxy.http3.ecn: ON
proxy.http3.max-concurrent-streams: 100
```

Standalone `proxy.reverse.url` routes automatically rewrite matching final-response
`Location` headers back to the client-facing scheme, public authority, and
mounted path prefix (including `proxy.preserve-host: ON` behind TLS termination,
Unix-domain backends, and pooled failover retries) before response `header.rewrite`
rules run, while leaving relative and unrelated-origin redirects untouched.

Both settings can be set globally, per host, or per path/action. More specific
values override inherited ones, including explicit `0` and `OFF`. Ordered path
action lists compile each action with its own inherited values; a file-first
proxy fallback uses the proxy action's settings. Routes may share a named pool
while using different idle lifetimes. These directives are not supported inside
`file.custom-handler` extension declarations, which currently serve static
files only.

A worker can declare 64 pools, 64 members per pool and 1,024 members in total.
Names allow up to 64 bytes. Combined configured names and URLs allow 256 KiB,
and each complete outgoing URL allows 4,096 bytes. The `-t` check validates
the configuration locally. The worker starts its outbound client when a route
uses a pool. Its default capacity is four active upstream transfers with
sixteen queue slots. Across all pools, the provider caps live upstream sockets at
three times the active-transfer limit, including idle connections and parallel
connection attempts. At the default settings, descriptor preflight reserves
20 descriptors for the client. This covers 12 upstream sockets, the client
notification and multi-wakeup pairs, and four resolver descriptors. OS resolver
implementations can require additional process descriptors.

The worker resolves route references during preparation and indexes the
configured pool directly for each request. File-only and proxy-only sites
allocate stream state for their single action type. Sites with both action
types allocate room for both in each stream slot to support file fallback.
Pool registration and URL validation run during setup.

A failed DNS lookup or connection attempt can advance to an untried backend
within the original connect and total deadlines. Once an upstream connection
has permission to send HTTP, its response, close, timeout or reset ends that
attempt. A streamed POST reaches at most one backend. TLS verification remains
enabled and a TLS handshake failure ends the request. The upstream transport
uses HTTP/1.1. During managed reload, accepted work retains the previous
worker’s pool until drain completes.

List a file action followed by a proxy action to serve existing files locally.
Bodyless GET and HEAD requests try the file. Other methods and requests with positive or
unknown body lengths go directly to the later proxy action. The default proxy forwards
the selected backend authority, strips hop-by-hop fields and incoming
authorization, and preserves the raw suffix and query. The repository’s client guide describes the embedded API and upload limits.

## HTTPS and ownership

For HTTPS, use `listen.ssl` with `certificate-file` and `key-file`,
containing a PEM certificate chain and matching private key. Both modes
verify all roots and the TLS identity before activation. File-only sites use HTTP/1.
A site with a reverse-proxy action also serves HTTP/2 through ALPN on HTTPS and
prior knowledge or upgrade on cleartext listeners. Advanced TLS policy is available
through the library API.
The version report describes linked provider groups, not extra enabled
configuration directives.

For ordinary public X.509 HTTPS listeners, the provider's context-local
stateless tickets are configurable with the global `ssl-session-resumption`
mapping. The settings do not enable TLS by themselves.

```yaml
ssl-session-resumption:
  mode: ticket
  lifetime: 3600
  ticket-store: internal
listen:
  host: 127.0.0.1
  port: 8443
  ssl:
    certificate-file: ./cert.pem
    key-file: ./key.pem
    max-tickets: 4
hosts:
  www.example.test:
    paths:
      /: {file.dir: ./public}
```

The default mode is `ticket`, lifetime 3600 seconds (accepted range 1 through
604800) and internal provider store. Mode `off` requests fresh handshakes.
The parser permits the fixed protection profile names `ticket-cipher:
aes-256-cbc` and `ticket-hash: sha256` (also `sha-256`) irrespective of
letter case. Stateful cache/all modes and remote key stores are not supported at present.
The file adapter is available in managed mode. The `max-tickets` listener setting defaults
to 4, accepts 0 through 16, limits new TLS 1.3 tickets, and does not
disable TLS 1.2 tickets when set to zero. Without the RFC 9149 ticket
request extension, full TLS 1.3 handshakes issue at most two tickets and
resumed handshakes at most one. With the extension, the server caps the
request for the selected handshake kind and advertises the expected count
in EncryptedExtensions. OpenSSL limits resumed handshakes to one ticket
even when the client requests more. A disabled ticket policy registers
neither ticket-request nor key callbacks. All declarations of a compatible host-level listener
must agree on the cap; an ACME host may specify the cap without supplying
its own credential paths.

The internal store rotates independent bounded key epochs. A managed
master owns the publication and workers receive a read-only descriptor
during private versioned startup, closing it after mapping. Ordinary
compatible HUP replacement retains the master domain, including compatible
ACME credential activation; the affected certificate scope changes when its
credential material changes. ACME challenge and loader helpers receive no
ticket publication descriptor. Cold restart creates a new internal domain. A candidate whose ticket mode, lifetime,
cap or store path differs stages a distinct publication. The master
commits it only after successful worker admission and retains the old
owner through the draining generation; a rejected candidate preserves
the original publication and service. Foreground ordinary HTTPS uses a
private context-local rotating store. Eligible X.509 credential maps with
one credential pair per identity and a consistent public TLS policy share
one bounded ring. Required client-auth, raw-public-key or mixed maps,
and maps with alternate credential pairs require fresh handshakes. Tickets
carry authenticated session scope and age metadata; the scope distinguishes
the local endpoint, normalized SNI, exact/fallback selection, selected
certificate material and negotiated ALPN policy. The provider session-ID
cache and early data remain disabled.

The private file adapter resolves `ticket-file` relative to the source
declaring it. It reads at most 16 KiB from a regular file owned by the
service or its invoking identity, with no group/other permission bits;
a terminal symbolic link is refused. Input must use a block list of at
most eight records, with one scalar field per line: `name` (32 hex
characters), `cipher` (`aes-256-cbc`), `hash` (`sha256` or `sha-256`),
`key` (128 or 192 hex characters), `not_before` and `not_after`
(decimal Unix epoch milliseconds). The disk window includes both
endpoints. Each name and start time must be unique; a usable issuer is
required at validation time. Quoted and unquoted simple values are
accepted, but YAML tags, aliases, includes, substitutions, comments,
flow collections and unknown fields are not. The adapter does not
expose secret values or file contents in diagnostics. A stale,
unreadable, non-private or malformed file is rejected at startup.
Supply `ticket-store: file` and `ticket-file: ./private-tickets.yaml`
under the global mapping; foreground worker mode requires the internal
store. Test mode validates a local file without creating a shared
publication. In managed mode the master rereads the bounded file on a
one-second control timer. Write a protected replacement and rename it
atomically; a valid update contains exactly the desired valid keys,
including any predecessors to retain. Invalid refreshes preserve the
last valid publication subject to its original validity windows.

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
sh tests/saul/standalone/process-privileges/verify.sh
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

The ProcessPrivileges replay exercises the same standalone startup gate as
the executable and its terminal failure/admission transitions. The ordinary
process fixture independently inspects live Linux worker tasks in a disposable
test environment with the `nobody` and `daemon` accounts, tests user-only
configuration on Darwin, and observes credential/bind calls at startup and
after 32 persistent requests. It also verifies a queued shutdown after binding,
post-drop TLS/static access, and Unix path retirement.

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
with 75 production replay observations and a negative control that must fail
specifically on the required descriptor target.

Silly keeps its embedded server default of 16 connections and computes a
finite requirement:
`A = R + C + L + U + 4 + F + 2W + P`. `R` counts every `file.dir` action, even
repeated paths. `C` is `max-connections`. `L` is the supported listener bound:
one for Unix or an explicit numeric address, two when TCP host is omitted,
and four for a hostname. `U` is one for the Unix parent descriptor and zero
otherwise. The two wake/coordinator pairs use four descriptors. `F` and `W`
are the file executor queue capacity (16) and worker count (1). `F` allows one
retained file per queue slot, including close-pending jobs; each worker also
needs two scratch descriptors while walking gzip paths. `P` is three for the
reporter (socket endpoint and two scratch pipe descriptors) and five when
the PID lease retains a directory and inode descriptor. Startup uses at most
five reporter descriptors during spawn (channel, exec-status pair, and
transient descriptor inventory) before the scratch pair is opened; the
PID claim uses at most three before releasing the stale candidate. Thus the
setup peak is at most `R + L + U + 5` without PID publication and
`R + L + U + 7` with it (at most two retained PID descriptors when the
reporter launches). At both setup peaks the four runtime wake/coordinator
descriptors and connection and executor inventory have not yet been opened.
Since `C >= 1`, `F >= 1` and `W >= 1`, the steady-state inventory covers
these transient overlaps. The standalone process reserves any missing
standard-stream slots before inventory so no listener or file root can
become a diagnostic stream.

For numeric TCP with one root, three standard descriptors and the default
16-connection pool, `A` is 43 and the sufficient soft target is 46. With
`max-connections: 8`, `A` is 35 and target is 38; the additional PID lease
raises the latter target to 40. A literal custom reporter has the same worker
inventory as the bundled reporter; its own descriptor use is independent.
The planner probes from descriptor zero and counts each occupied descriptor number once; gaps count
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

## Standalone PID ownership and fatal reporting

```yaml
listen: 8080
pid-file: run/silly.pid
crash-handler: tools/annotator
crash-handler.wait-pipe-close: OFF
hosts:
  localhost:
    paths:
      /:
        file.dir: public
```

All three directives are global. Omit `pid-file` to disable PID publication;
omit `crash-handler` to use the bundled reporter. The PID path is relative to
the launch working directory; a relative handler executable is relative to
the configuration file defining the value. It is one literal executable path,
not a shell command or argument list. The configuration test does not create a
PID file, launch a handler or change fatal signal actions.

The foreground process publishes a whole decimal PID line after the service
identity has been verified, before request processing. A successful HTTP GET
separately establishes readiness. The run directory must already exist and
be writable/readable by that identity, and must be a trusted service-managed
local directory. Keep the published inode locked for the worker lifetime.
The worker refuses a live, locked, malformed, ambiguous or multiply linked
PID entry rather than replacing it. The Linux and Darwin native no-replace
rename primitives make a new publication atomic; an unsupported filesystem
or OS fails closed. A killed worker releases its OS lock, and the next worker
may reclaim a valid stale entry after a dead-PID check. PID reuse can cause
conservative refusal; operator investigation and manual retirement are then
required. Ordinary TERM/INT retires only the entry whose inode and original
content still match. A renamed or replaced entry or modified content survives.
Administrators must coordinate concurrent directory changes: POSIX has no
general atomic compare-and-unlink operation, and an abrupt exit before
publication may leave a private staging file for manual recovery.

Fatal reporting covers ABRT, BUS, FPE, ILL and SEGV, while TERM/INT retain
ordinary shutdown. The reporter runs with the verified service credentials
and receives records over a dedicated stream channel, with its diagnostics
directed to stderr. Before direct exec, the worker snapshots its actual
descriptor table (including inherited descriptors above a lowered limit);
only the intended standard endpoints survive. The fatal action emits bounded
raw frames then re-delivers the original signal. Report fidelity depends on
available stack frame pointers, platform ABI and debug data; incomplete frame records are identified as
truncated. The native handler supports interrupted context on Linux and
Darwin x86-64 and AArch64. It captures at most 32 frames and a 24 KiB record;
it uses a preallocated nonblocking scratch pipe for checked frame copies, not
unchecked pointer dereferences. Loaded executable image ranges and paths
are prepared before installing actions (at most 64 images with paths of at
most 511 bytes); unmatched images preserve raw addresses. The default Goose
reporter uses `addr2line` on Linux or `atos` on Darwin when available.
Optimized or stripped images, unavailable tools and pointer authentication
beyond the compiled ABI may reduce symbol fidelity. Stack exhaustion or
inaccessible frames can prevent a full trace.
The pinned Goose runtime installs SIGSEGV/SIGBUS actions that terminate on
data/native guard overflow (no recoverable guard-fault path) and restore the
previous action for other faults. The standalone worker temporarily replaces
these fatal actions, so its crash record and signal status supersede the
runtime's overflow-specific message. Goose program threads allocate an
alternate signal stack if none exists; not all native threads have one.
Ordinary teardown restores the previous actions.
A missing or broken helper falls back to raw stderr. By default the worker
does not wait for the reporter. With wait ON, a successfully delivered record
can delay fatal exit until the helper closes its stdin; choose only a trusted
handler with a suitable closure policy. Normal termination restores fatal
actions and closes/reaps the helper without a crash record. Handler tools and
the executable must be accessible to the post-drop identity.

### Focused verification

The rank 22 process evidence was observed on Darwin 25.6.0 arm64 with
Goose v2026.5 / Clang 17 and `atos`, and on Linux x86-64 in a disposable
`gcc:14` Docker container with Goose v2026.5 and `addr2line`. Both
optimized and debug worker builds exercised the PID and crash fixtures. The
existing descriptor fixture passed in both modes on Darwin.
Darwin's observed exact PID descriptor target was 40; the Linux launcher
retained additional occupied slots, so the observed target was 43.
The fixtures test one below the observed target and stale reclamation at
the exact target. The Linux container additionally exercised actual post-drop
service ownership; Darwin's non-root run exercised the unchanged service
identity. Linux AArch64 and Darwin x86-64 have code paths but were not
executed in this review.

From the repository root, the focused commands were equivalent to:

```sh
goose build cmd/silly-server/main.goose --offline -o "$out/server"
goose build cmd/silly-server/main.goose --offline --debug -o "$out/server-debug"
for server in "$out/server" "$out/server-debug"; do
  python3 tests/standalone/process/pid_file.py "$server"
  python3 tests/standalone/process/crash_report.py "$server" "$PWD"
done
python3 tests/standalone/descriptor/descriptor_worker.py "$out/server" "$tls"
python3 tests/standalone/descriptor/descriptor_worker.py "$out/server-debug" "$tls"
sh tests/saul/transport/listener-activation/verify.sh
sh tests/saul/transport/unix-listener/verify.sh
sh tests/saul/transport/descriptor-budget/verify.sh
sh tests/saul/standalone/pid-file/verify.sh
sh tests/saul/standalone/process-privileges/verify.sh
```

The focused production replays passed 45 ListenerActivation, 68
UnixListener, 75 DescriptorBudget, 64 PidFile, and 220 ProcessPrivileges
observations, including their named mismatch controls. The PID control
rejects removal of a foreign generation. The process observer checks
unchanged PID locking, helper launch, channel setup, fatal dispositions and
configuration-read events during 32 persistent requests and 32 fresh
connections, and zero crash-channel writes in that ordinary TCP traffic.
There is no throughput claim. The complete regression and aggregate Saul
gates are independent acceptance checks for the final reviewed candidate.

## Managed operation and binary upgrades

The default mode remains `worker`. Use `-m master` (or `--mode=master`)
to run the foreground supervisor. Use `-m daemon` to detach; daemon mode
requires an explicit `error-log`. For either mode:

```yaml
listen: {host: 127.0.0.1, port: 8080}
pid-file: run/silly.pid
error-log: run/error.log
hosts:
  a.test:
    paths:
      /:
        file.dir: public-a
  b.test:
    paths:
      /:
        file.dir: public-b
```

Prepare the run directory and static directories before starting. Then execute:

```sh
./silly-server -t -c silly.conf
./silly-server -m master -c silly.conf
# In another terminal, after changing the configuration:
kill -HUP "$(cat run/silly.pid)"
curl --fail -H 'Host: b.test' http://127.0.0.1:8080/index.txt
kill -TERM "$(cat run/silly.pid)"
```

Test mode validates without claiming the PID path or creating the log.
`error-log` is a global file path, opened in append mode relative to the
launch directory. Pipe commands are not supported. In direct worker mode the
same directive directs stderr to the file. The master owns the PID lease,
listener set, and Unix socket pathname cleanup; workers inherit listener copies
and perform their own verified service identity changes before admission.
PID publication alone is not readiness. The daemon launcher waits for successful
initial activation. The PID file is optional; the log identifies the active
master.

For a binary upgrade, validate and install a compatible executable at the
original launch entry, using atomic rename of the file or symlink replacement.
Do not truncate the running executable. Send SIGHUP to the master. It retains
its original executable image and bound listeners, and starts a worker with
the replacement image and freshly validated site. Private managed protocol
version 1 must be compatible. A change to the master ABI, listener endpoints,
Unix socket ownership/permissions, PID path or error-log requires a full stop
and restart; candidate failure leaves the previous viable owner serving.
A successful candidate is held until the previous owner acknowledges pause,
and the previous owner retires only after the replacement becomes active.
The master allows up to 500 milliseconds of paused-owner settling after
activation, so connections accepted immediately before pause can complete
normal TLS negotiation and header processing. The old listener stays
disabled; once retirement starts no new H1 request dispatch is allowed.
Existing admitted HTTP/1 and HTTP/2 responses have up to 30 seconds to finish
before cancellation. Cold startup and individual admission acknowledgements
have bounded waits (15 seconds); the daemon launcher allows 20 seconds for
initial activation. Repeated HUPs coalesce while the prior generation retires.
TERM/INT requests orderly retirement. The master additionally enforces a
35-second child retirement deadline, including worker cleanup.

The supervisor does not accept or proxy requests. Each role budgets its own
descriptors; the master budgets listener copies and transition overlap rather
than client slots. Workers retain their prepared roots and TLS context until
their runtime exits. One logical listener group may be plain or TLS, not both.
Configure separate instances for simultaneous plain and TLS listeners.

Managed acceptance is covered by `tests/standalone/process/reload.py` and
`tests/standalone/process/daemon.py`, including included-root reload, full
admitted response hash, stable PID and Unix socket identity, bad executable
and incompatible configuration rollback, role-specific descriptor budget,
and a test-only process observer. The observer checks 32 persistent and 32
fresh requests per generation without additional supervisor sends, spawn,
bind, resolution or PID-claim operations. The GenerationHandoff Saul pair
checks 14 laws with 117 driver and 43 channel observations; the named wrong
fields `unready_candidate_accepts` and `foreign_grant_selects_waiter` are
rejected. DescriptorBudget now checks 103 production observations, including
master and inherited-worker roles and its existing required-value control.
The models rely on compatible operator-selected binaries, private ordered
channels, truthful acknowledgements, and stable managed directories; they do
not establish OS process, socket or TLS behavior.

The rank 27 installed-artifact gate also checks bundled symbol handling on
a clean target and exercises the specified descriptor limit.

## Installed Phase 3 release check

The acceptance controller checks two independently trusted, distinguishable
release archives on the target. It installs the unchanged example and checks
both Host responses, then exercises a separate layered site under continuous
traffic. It records the master PID and PID lease, worker image, fixed listener,
finite descriptor limits, admitted response hash, rejected candidate and
rollback. It also exercises the installed symbolic and raw crash reporter,
real local ACME issuance and renewal, managed TLS ticket overlap and expiry,
and signed OCSP stapling. All test CA and HTTP-01 DNS traffic stays local.

For Linux x86_64, build the existing test-only OCSP wire client on a builder
with OpenSSL 3 development headers:

```sh
cc -O2 tests/standalone/ocsp/native/wire_client.c -o /tmp/ocsp-wire-client \
    -lssl -lcrypto
```

Copy the builder output to the test controller if needed. Preposition the
target-specific lego 4.26.0, Pebble 2.10.3, and pebble-challtestsrv 2.10.3.
Run the gate in a fresh Linux runtime container (Docker, amd64):

```sh
sh tests/standalone/distribution/linux-phase3.sh \
    "$old_archive" "$old_sha256" "$next_archive" "$next_sha256" \
    "$ca_tools" /tmp/ocsp-wire-client
```

The runtime image has Ubuntu 24.04, the OpenSSL 3, curl and zlib runtimes, Python and local
diagnostic/client utilities only. It runs as UID 65534 with networking disabled.
The controller supplies selected fixture files, the prebuilt wire client,
the local CA tools, and the two archives through a read-only input mount;
the source checkout, compilers, headers and build caches are absent.
On Darwin arm64 hosts with Docker Desktop Rosetta, the Linux test uses actual
x86_64 guest executable images but is not a bare-metal x86_64 hardware test.
The managed OCSP fixture separately observes translator-private descriptors
in a clean Python exec; only precisely matching handles are distinguished
from service-owned descriptors. Native helper checks permit none.

On Darwin arm64, build the same wire client using the installed OpenSSL 3
headers and libraries, and exercise a fresh prefix on the build host. Use
a controller Python linked with OpenSSL and TLS 1.3 support, not the older
system Python linked with LibreSSL:

```sh
openssl_prefix=/opt/homebrew/opt/openssl@3
cc -O2 -I"$openssl_prefix/include" tests/standalone/ocsp/native/wire_client.c \
    -L"$openssl_prefix/lib" -lssl -lcrypto -o /tmp/ocsp-wire-client
phase_python=/opt/homebrew/bin/python3
OPENSSL="$openssl_prefix/bin/openssl" "$phase_python" tests/standalone/distribution/phase3.py \
    "$old_archive" "$old_sha256" "$next_archive" "$next_sha256" \
    --tools "$ca_tools" --wire-client /tmp/ocsp-wire-client
```

This is clean-prefix isolation, not a separate Darwin runtime system. The
controller sets a fresh HOME and a restricted PATH and excludes build and
loader environment variables from service processes. The Linux image records
its OS and runtime versions separately. Retain the complete controller output,
trusted archive digests, dependency closure and independent build hashes as
local evidence. Only mark the gate passed after the entire run, including the
default denied-validation path, succeeds on the verified installed binary.

The instrumented build-environment reload and descriptor fixture remains
separate: run `tests/standalone/process/reload.py` with the built server and a
distinguishable compatible replacement, and repeat with `--tls`. It tests the
32 persistent and 32 fresh connections per generation without additional
setup/control events. No throughput or latency claim follows from this gate.

### OCSP certificate status

Standalone TLS accepts the global `num-ocsp-updaters` (default 10)
and the following keys in a `listen.ssl` mapping:

- `ocsp-update-interval`: nonnegative seconds, default 14400 (four hours).
  Zero disables status updates and the associated TLS callback.
- `ocsp-max-failures`: nonnegative count of temporary failures tolerated
  before withdrawing the cached status, default 3.
- `ocsp-update-cmd`: optional literal executable path, resolved relative to
  the YAML file declaring the key. This is not a shell command line.

The default fetcher uses the responder URI in the configured leaf certificate.
A chain must include the issuer; a leaf without a URI is not eligible for
automatic fetching. A custom executable receives the acquired public
certificate chain on standard input, takes no arguments, and returns a single
binary OCSP response (at most 64 KiB) on standard output. The helper executes
as the serving identity, not the master identity, and does not receive private
keys. Exit 75 denotes temporary failure; other explicit nonzero exits stop
refreshing until configuration replacement. The timeout is 30 seconds.
Configuration checks do not execute the updater.

Only verified current matching status is stapled on new TLS handshakes
that request it. A missing or expired staple does not prevent ordinary TLS
authentication. The response must include a signed finite nextUpdate;
delivery also stops at certificate expiry. Embedded TLS contexts leave
OCSP disabled unless explicitly prepared for publication.

The verifier accepts SHA-1 and SHA-256 CertID digests and requires a
single unambiguous matching status. Response signer verification uses the
configured issuer as its trust anchor, independently of client-auth CAs.
The updater never supplies private key bytes. Its standard input includes
the selected leaf and direct issuer in PEM format. Its standard error is
discarded and the service logs bounded, source-marked outcomes. A repeated
GOOD status at the same signed time does not extend the validity interval,
and cannot restore a response cleared after the failure threshold or a
signed revoked/unknown observation. A strictly later authenticated GOOD can
restore publication.

A context map has at most eight certificate slots with two members per
slot. Each eligible member retains one chain (at most 256 KiB) and one
published response (at most 64 KiB); each member has one bounded staging
buffer, and active verification has another bounded temporary response.
Each requesting successful handshake owns at most one 64 KiB OpenSSL copy.
The service starts at most `min(num-ocsp-updaters, eligible members)` jobs.
Across managed replacement, the master pauses the old coordinator and waits
for its child jobs to reap before enabling the new coordinator. Matching
prepared public certificate/issuer bytes and unchanged credential policy
permit a bounded status transfer, with DER independently verified in the
new context. Replaced identities start without a staple. Retiring sessions
can retain their old context and bounded cached status until drain completion.

Focused tests: `sh tests/standalone/ocsp/verify.sh`, the
`tests/saul/tls/ocsp-stapling/verify.sh` and
`tests/saul/standalone/ocsp-updater/verify.sh` contracts, and the standard
both-mode checker. Tests require OpenSSL 3, a C compiler, Goose and Saul;
`OPENSSL` and `PYTHON_TLS13` may select their fixture executables.

The clean-install phase check belongs to roadmap rank 27, when the
standalone release artifact is packaged. The release check installs on a
clean target, validates a two-host configuration, exercises reload and
failed replacement while traffic is active, checks retirement and new
admission, and renews a local test CA certificate. Observe a fresh verified
staple if the CA serves OCSP, otherwise run the local OCSP fixture alongside
the ACME release fixture.

Managed OCSP ownership is an exclusive, master-authorized generation gate,
not a persistent updater process or shared writable mapping. The serving
worker runs its coordinator as the selected service user. Candidates wait
for activation; the old coordinator cancels and reaps in-flight work before
acknowledging pause. The private bounded transfer carries acquired public
identity and ordering state, with candidate-side verification before any
DER is installed. The master cannot publish an unchecked staple. This
deliberately differs from a permanently running central updater with a
read-only shared snapshot mapping. The focused fixtures observe a blocked
old updater PID reaped before a replacement PID appears at cap one, an
unchanged verified staple retained across that handoff, an unchanged
generation after failed reload, and no prior-leaf staple after replacement.
The separate three-identity fixture measures actual child lifetimes at
caps one and two. Persistent coordinator-process identity and a shared
read-only mapping are not implemented.

The managed ACME fixture activates three ordinary issued identities
through the local custom loader, holds two updater jobs at cap two,
reduces the cap to one with a queued third identity, and observes the
old jobs reaped before a new permit is used. All three identities then
publish matching verified status. A later credential activation cancels
the blocked old refresh; releasing its old barrier after replacement
does not deliver its prior-leaf response. The disabled and mixed-slot
provider fixture checks callback registration with the provider API
and observes fresh verified wire handshakes. It does not install
per-operation dynamic counters for every clock, copy, parser and
subprocess boundary.


## Status & Prometheus Directives

Standalone YAML supports `duration-stats` (global `ON|OFF`), `status` (path `ON|OFF` or mapping `{ modules, duration-stats }`), and `prometheus` (path `ON|OFF` or mapping `{ modules, duration-stats, max-hosts, max-routes }`):

```yaml
duration-stats: ON
hosts:
  "admin.local":
    paths:
      "/server-status":
        status: ON
      "/metrics":
        prometheus:
          modules: [main, requests, events, durations, memory, ssl]
          max-hosts: 32
          max-routes: 64
```


## Ordered index-file search (`file.index`)

`file.index` accepts a YAML sequence of single-segment filenames in `Global`, `Host`,
and `Path` scopes. By default, standalone `file.dir` mounts search
`["index.html", "index.htm", "index.txt"]` in order. Setting `file.index: []` disables
index-file search for that scope and its descendants. Child scopes replace any inherited
list without affecting sibling scopes. Directory requests without a trailing `/` issue
a `301` redirect preserving query strings before probing index candidates; when no
candidate matches, `file.dirlisting: ON` serves a directory listing and
`file.dirlisting: OFF` declines to the next handler (or returns `404`).
