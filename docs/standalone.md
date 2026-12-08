# Standalone server

Build the optional executable from a checkout with Goose v2026.5, a C compiler,
the pinned Quill dependency and OpenSSL development headers and libraries:

```sh
goose build cmd/silly-server/main.goose --offline -O2 -o ./silly-server
```

For OpenSSL installed outside the compiler's default paths, set `CPATH` and
`LIBRARY_PATH` to the installation's include and library directories before
building; on Homebrew, for example:

```sh
export CPATH="$(brew --prefix openssl@3)/include"
export LIBRARY_PATH="$(brew --prefix openssl@3)/lib"
goose build cmd/silly-server/main.goose --offline -O2 -o ./silly-server
```

Use `-O0 --debug` instead of `-O2` for a debug build. The binary is independent
of the native-quality CMake targets. Importing the core Silly package does not
require OpenSSL or import the standalone main.

## Serve a site

From your site directory:

```sh
mkdir -p public
printf 'hello\n' > public/hello.txt
```

Save this as `silly.conf`:

```json
{
  "listen": {"host": "127.0.0.1", "port": 8080},
  "hosts": {"localhost": {"paths": {"/": {"file.dir": "public"}}}}
}
```

Run `/path/to/silly-server -t` to validate the configuration; then
`/path/to/silly-server` to serve it in the foreground. In another terminal:

```sh
curl --fail http://localhost:8080/hello.txt
```

`-c FILE` and `--conf FILE` select another configuration file. `--conf=FILE`
also works. `-m worker` (default) serves; `-m test`, `--mode=test`, and
`-t/--test` validate without binding a socket. `-h/--help`, `-v/--version`
and `--list-directives` report capabilities without reading a configuration.
The executable uses the source-tree rank-15 identifier until a release is
packaged.

## Configuration subset

This rank accepts the JSON flow form of YAML 1.2, at most 65,536 bytes. It does
not accept block YAML, includes, or unknown/duplicate fields. There must be one
listener, one host, one root path `/` and one `file.dir`. The first configured
host serves as the default fallback. The listener accepts a numeric IPv4 or
IPv6 address and an integral port from 1 through 65535; an integer listener
uses the loopback address 127.0.0.1. Relative file paths resolve against the
directory containing the selected configuration.

For HTTPS, configure `listen.ssl` with both `certificate-file` and `key-file`.
The files contain the PEM certificate chain and matching private key.
Configuration testing loads and verifies this identity without opening a
listener. Both modes reject invalid or missing roots and credentials. Plain
HTTP requires no TLS context.

The service uses the existing static file mount defaults, including HEAD,
ranges and validators. It rejects directories and missing files rather than
performing index lookups or listings. The standalone HTTP protocol is HTTP/1;
HTTP/2 and advanced TLS policy remain library-only. The report describes the
linked provider's key exchanges, not extra enabled configuration directives.
On older providers that cannot enumerate, it identifies the verified scope.

## Lifetimes and checks

One config read and bounded decode, route-plan preparation, root open and
optional TLS context creation occur before activation. The worker uses the
same root, route plan and context; the streaming handler sees the prepared
file mount only. No configuration read, directive scan, root reopen or TLS
capability query is added to request or handshake handling. The executable
regression replaces the original configuration and root pathname while the
worker is running and verifies 32 requests still return the pinned root's
bytes.

SIGINT (Ctrl-C) and SIGTERM request shutdown in the foreground process. The
coordinator wakes the existing stream owner; active HTTP/1 transfers can be
cancelled by direct shutdown, not gracefully drained. Pending file work is
finished before releasing the pinned resources. Validation does not start an
executor, bind a listener, or install signal hooks.

Run the both-mode check and existing production Saul replays:

```sh
goose build tests/support/goose_check/check.goose --offline -o /tmp/silly-check
/tmp/silly-check --group all --mode both
sh tests/saul/verify.sh
```

Focused implementation verification passed against the actual debug and
optimized executables linked to OpenSSL 3.6.4, plus a debug executable linked
to OpenSSL 3.0.18. The independent provider comparison checks reported groups
against the union of TLS 1.2 and TLS 1.3 CLI lists on 3.6.4, and against provider
group IDs with effective group-name checks on 3.0.18. It rejects deliberately
truncated lists and unknown names on that branch. Each executable replay covers
HTTP and trusted HTTPS, occupied ports, signal shutdown, config limits and the
32-request resource-pinning scenario. These are behavior and ownership checks,
not throughput measurements. The existing virtual-host and
TLS policy/retry replays cover the library paths; this straight-line executable
boundary introduces no abstract Saul machine.

## Pending Phase 3 release check

Rank 17: general layered YAML and includes, additional hosts, paths and
extensions. Rank 18: listener hostname/dual-family improvements. Rank 23:
master and daemon modes, daemon error-log requirements, SIGHUP reload,
failed-reload preservation and zero-loss generation handoff. Rank 24:
certificate renewal. Rank 50: ordered index file lookup.

Rank 27 must still install the release artifact on a clean target, validate a
two-host configuration, reload it under traffic, attempt a failing reload,
observe in-flight requests draining and new clients using the selected
generation, then renew a certificate against a test CA. This phase check is
pending, not claimed by the foreground slice.
