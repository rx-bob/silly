<p align="right">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo_main.png">
    <img src="assets/logo_light_bg.png" alt="Silly" width="320">
  </picture>
</p>

## What is Silly?

Silly is an HTTP/1.0 and HTTP/1.1 library for Goose on Linux and macOS. You can serve requests with a single handler or map routes to an enum. Your app sets the connection and request size limits. Silly also supports static files and server-sent events.

## Getting started

Install [Goose v2026.5](https://github.com/aardappel/goose/releases/tag/v2026.5) and a C compiler. Clone Silly with its Quill dependency and create a sibling directory for the example.

```sh
git clone --recurse-submodules https://github.com/rx-bob/silly.git
mkdir -p hello
```

## Standalone server

Optionally build the configurable foreground HTTP/HTTPS server separately
from the library (requires OpenSSL headers and libraries):

```sh
goose build cmd/silly-server/main.goose --offline -O2 -o ./silly-server
mkdir -p public
printf 'hello\n' > public/hello.txt
```

Save `silly.conf`:

```json
{
  "listen": {"host": "127.0.0.1", "port": 8080},
  "hosts": {"localhost": {"paths": {"/": {"file.dir": "public"}}}}
}
```

Validate with `./silly-server -t` and serve with `./silly-server`.
In another terminal, run `curl --fail http://localhost:8080/hello.txt`.
Ctrl-C or SIGTERM stops the foreground worker. Use `--version`,
`--list-directives`, and `--help` to inspect the executable.

See [the standalone guide](docs/standalone.md) for the build environment,
bounded configuration syntax, TLS settings, and deferred features.

## Examples

### Minimal routed server

Save this as `hello/main.goose`. It serves a health check and echoes a name captured from the URL. Goose resolves dependencies from this file, so it needs both the Silly and Quill imports.

```goose
namespace hello;

import silly from "../silly";
import quill from "../silly/vendors/quill";
import std;

enum Route {
    Health,
    Echo,
}

fn routes(router: silly::Router<Route>&) {
    router.get("/healthz", Route.Health);
    router.get("/echo/:name", Route.Echo);
}

fn handle(ctx: silly::Context<silly::NoState, silly::NoStream>&, route: Route) {
    match route {
        Health => { ctx.respond_text(200, "ok\n"); },
        Echo => { ctx.respond_text(200, ctx.param("name").value); },
    }
}

fn::main() {
    let options = silly::ServerOptions {
        address: "127.0.0.1",
        port: 8081,
        idle_timeout_ms: 15000,
        ..
    };
    let result = silly::serve<hello::Route>(options, hello::routes, hello::handle);
    if !result.ok {
        exit(1);
    }
}
```

From the directory containing `hello/` and `silly/`, build and run the server.

```sh
goose build hello/main.goose --offline -O2 -o ./hello-server
./hello-server
```

In another terminal, try both routes.

```console
$ curl -sS http://127.0.0.1:8081/healthz
ok
$ curl -sS http://127.0.0.1:8081/echo/Ada
Ada
```

### More examples

- [JSON API](examples/reference/app.goose) reads a request body into a Goose struct and returns a JSON response.
- [Routing](examples/routed.goose) matches workspaces by `:id` and assets by `*path`.
- [Server-sent events](examples/events_routes.goose) streams events and reads `Last-Event-ID` when a client reconnects.

[Read the handler and routing guide.](docs/handlers.md)

## License

Silly is licensed under the [Apache License 2.0](LICENSE).
