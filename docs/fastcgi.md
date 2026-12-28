# FastCGI Backend Transport

Silly supports FastCGI responder backends in both the standalone server (`silly-server`) and the Goose library API.

## Standalone Directives

| Directive | Scope | Value | Description |
| --- | --- | --- | --- |
| `fastcgi.connect` | path, extension | port, or `{host, port, type}` | Connect to a TCP or UNIX-domain FastCGI responder. |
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

- `silly::fastcgi_response(ctx, options, pool)` — stream a request to a FastCGI responder.
- `silly::fastcgi_script_response(ctx, options, script, document_root, pool)` — stream a script-resolved request with `SCRIPT_FILENAME` and `DOCUMENT_ROOT`.
- `silly::fastcgi_step(state, event, out)` — drive the non-blocking FastCGI transfer state machine.
- `silly::fastcgi_pool_close_all(pool)` — close all idle pooled FastCGI sockets on shutdown.

## Deferred Items

- `fastcgi.spawn` (process spawning/supervision)
- `fastcgi.send-delegated-uri`
- `fastcgi.buffer`
- `fastcgi.document_root`
