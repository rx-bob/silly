<p align="right">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo_main.png">
    <img src="assets/logo_light_bg.png" alt="Silly" width="320">
  </picture>
</p>

## What is Silly?

`silly` is an HTTP/1.0 and HTTP/1.1 library for [Goose](https://aardappel.github.io/goose/) (`v2026.5`) on Linux and macOS. Applications own `main`, configuration, and lifecycle policy while `silly` handles wire framing, routing, and bounded resource budgets:

- **Prepared typed routing**: Declare routes once at startup into a validated static dispatch plan—no request-time route registration or heap closures.
- **Explicit memory & work budgets**: Finite connection slots, request/response limits, and per-turn work caps verified before the listener accepts traffic.
- **Owned streaming & optional client**: First-class chunked streams, SSE, rooted static file serving with range/gzip support, and an optional `libcurl`/`zlib` HTTP/HTTPS client and reverse proxy package.

## Installation

Requires [Goose v2026.5](https://github.com/aardappel/goose/releases/tag/v2026.5) and a C compiler with platform socket/threading libraries (`libcurl` and `zlib` are only needed when importing `silly/client`).

Clone `silly` alongside your application checkout (or try the bundled reference server directly):

```sh
git clone --recurse-submodules https://github.com/rx-bob/silly.git
cd silly
goose build reference/app.goose --offline -O2 -o /tmp/silly-app
/tmp/silly-app
```

For an existing checkout, run `git submodule sync --recursive` and `git submodule update --init --recursive` after pulling. Silly carries its [Quill](https://github.com/rx-bob/quill) revision in the same repository history so recursive clones can fetch the Linux async sink fix from their Silly origin. On Linux, the async sink wakes on the first record and gives a drained queue two milliseconds to refill during bursts. Producers can enqueue records during that interval.

Goose v2026.5 resolves package dependencies from the executable’s root source. Declare both imports there, including for a server that uses only default logging.

```goose
import silly from "../silly";
import quill from "../silly/vendors/quill";
```

## Configuration

Configure listener bindings, connection budgets, timeouts, and payload caps with `silly::ServerOptions` and `silly::Limits`. Invalid budgets fail fast at startup:

```goose
let options = silly::ServerOptions {
    address: "127.0.0.1",
    port: 8081,
    connections_max: 16,
    idle_timeout_ms: 30000,
    limits: silly::Limits {
        head_bytes_max: 32 * 1024,
        body_bytes_max: 8 * 1024 * 1024,
        output_bytes_max: 8 * 1024 * 1024,
        ..
    },
    ..
};
```

Core server imports compile their native transport and file helpers automatically via `silly.build`. Importing `silly/client` also compiles its native transport and links `libcurl` and `zlib` through the package sidecar:

No application sidecar is needed for the client package.

## Access logging

An ordinary `serve` call writes an INFO route inventory at startup and one INFO access record when each HTTP transfer finishes. The default asynchronous logger writes to stderr. Quill chooses pretty output for a terminal and logfmt for a pipe or file. Set `format: quill::Format.Json` for JSON lines.

Supply a caller-owned logger when startup code, middleware, and handlers should share a destination. Close it after the server and any deferred shutdown have finished.

```goose
var log = quill::new(quill::Config { format: quill::Format.Json, output: quill::Output.Stderr, async: true, .. });
let options = silly::ServerOptions { log_selection: silly::ServerLog.Borrowed { logger: log }, .. };
let result = silly::serve<Route>(options, routes, handle);
quill::close(log);
```

To disable the server-owned logger, pass `silly::ServerOptions { log_config: quill::Config { level: quill::OFF, .. }, .. }`. For supervised workers, use the same fields on `RuntimeOptions.worker`. See [handler correlation](docs/middleware.md) and [runtime logging and shutdown](docs/runtime.md).

## Usage

Import `silly` from a sibling directory, define a `Route` enum, register routes, and dispatch matched requests in your handler:

```goose
namespace demo;

import silly from "../silly";
import quill from "../silly/vendors/quill";

import std;

type Context = silly::Context<silly::NoState, silly::NoStream>;

enum Route {
    Health,
    CreateWorkspace,
}

struct Workspace {
    name: const u8[:],
}

fn routes(router: silly::Router<Route>&) {
    router.get("/healthz", Route.Health);
    router.post("/api/workspaces", Route.CreateWorkspace);
}

fn handle(ctx: Context&, route: Route) {
    match route {
        Health => {
            ctx.respond_text(200, "ok");
        },
        CreateWorkspace => {
            var scratch: u8[>..] = [];
            let input = silly::require_json<Workspace>(ctx, scratch);
            ctx.json(201, input);
        },
    }
}

fn::main() {
    let options = silly::ServerOptions {
        address: "127.0.0.1",
        port: 8081,
        ..
    };
    let result = silly::serve<demo::Route>(options, demo::routes, demo::handle);
    if !result.ok {
        exit(1);
    }
}
```

Build and run your server from the parent workspace:

```sh
goose build demo/main.goose --offline -O2 -o /tmp/demo
/tmp/demo
```

For deeper guides, see [handlers & routing](docs/handlers.md), [streaming & files](docs/streaming.md), [client & proxy](docs/client.md), and the runnable programs in [`reference/`](reference/).
