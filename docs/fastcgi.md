# FastCGI Backend Transport

Silly supports FastCGI responder backends in both the standalone server (`silly-server`) and the Goose library API.

## Standalone Directives

| Directive | Scope | Value | Description |
| --- | --- | --- | --- |
| `fastcgi.connect` | path, extension | port, or `{host, port, type}` | Connect to a TCP or UNIX-domain FastCGI responder. |
| `fastcgi.spawn` | path, extension | command string, or `{command, user}` | Spawn and supervise a local FastCGI responder on `FCGI_LISTENSOCK_FILENO` (fd `0`). |
| `fastcgi.document_root` | global, host, path, extension | directory path | Override `DOCUMENT_ROOT` (`setenv` > Extension > Path > Host > Global > `file.dir`). |
| `fastcgi.send-delegated-uri` | global, host, path, extension | `ON` / `OFF` | Send `REQUEST_URI` as `SCRIPT_NAME` / `PATH_INFO` (default `OFF`). |
| `fastcgi.timeout.io` | global, host, path, extension | integer (ms, `>= 1`) | I/O timeout for FastCGI backend connections (default `30000`). |
| `fastcgi.timeout.keepalive` | global, host, path, extension | integer (ms, `>= 0`) | Keep-alive idle pool timeout; `0` disables pooling (default `0`). |

### Path-Level FastCGI

```yaml
paths:
  /app:
    fastcgi.connect:
      host: 127.0.0.1
      port: 9000
      type: tcp
    fastcgi.timeout.io: 15000
    fastcgi.timeout.keepalive: 5000
```

UNIX-domain sockets are also supported:

```yaml
paths:
  /unix-app:
    fastcgi.connect:
      port: /run/php-fpm.sock
      type: unix
```

### Extension-Level `file.custom-handler`

```yaml
paths:
  /:
    file.dir: /var/www/html
    file.index: [index.php, index.html]
    file.custom-handler:
      extension: .php
      fastcgi.connect: 9000
```

Static files in the same `file.dir` mount continue to be served directly, while matching `.php` scripts (including `PATH_INFO` and `file.index` resolution) are dispatched to the FastCGI backend.

## Goose Library API

- `silly::FastCgiOptions` — configure `endpoint`, `io_timeout_ms`, `keepalive_timeout_ms`, `document_root`, and `send_delegated_uri`.
- `silly::fastcgi_response(ctx, options, pool)` — stream a request to a FastCGI responder.
- `silly::fastcgi_script_response(ctx, options, script, document_root, pool)` — stream a script-resolved request with `SCRIPT_FILENAME` and `DOCUMENT_ROOT`.
- `silly::fastcgi_step(state, event, out)` — drive the non-blocking FastCGI transfer state machine.
- `silly::fastcgi_pool_close_all(pool)` — close all idle pooled FastCGI sockets on shutdown.

## Managed Spawning (`fastcgi.spawn`)

`fastcgi.spawn` creates a private temporary UNIX-domain listening socket in `/tmp/silly-fcgi-*` and launches the command with `FCGI_LISTENSOCK_FILENO` (fd `0`) bound to that socket.

- Privilege rules: spawn users are validated during `Select` (including `--check-bind`, which never spawns processes or creates `/tmp/silly-fcgi-*`).
- Lifecycle: spawns are started during `Bind` before worker privilege drop, and are idempotently terminated, reaped, and unlinked on `Release`, `SIGTERM`, failed startup, and live `SIGHUP` reload/abort.

## Deferred Items

- CGI gateway
- `fastcgi.buffer`
- FastCGI connection multiplexing
- HTTP/3 FastCGI
