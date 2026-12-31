# HTTP Basic Authentication (`.htpasswd`)

Silly supports HTTP Basic Authentication (`RFC 7617`) using Apache-compatible `.htpasswd` files.

## Supported Password Hashes

- `$apr1$` (Apache MD5-based crypt)
- `{SHA}` (Base64-encoded SHA-1)

Plaintext, `$2y$`/`$2b$` (bcrypt), and `crypt(3)` DES hashes are rejected at parse time.

## Standalone YAML Configuration

### `basic-auth` Directive

`basic-auth` can be configured at `global`, `host`, or `path` scope:

```yaml
basic-auth:
  file: /etc/silly/htpasswd
  realm: "Restricted Area"

hosts:
  "example.com:8080":
    paths:
      "/public":
        basic-auth: OFF
        file.dir: /srv/www/public
```

- Relative `file` paths are resolved relative to the YAML configuration file's directory.
- `basic-auth: OFF` disables inherited Basic Authentication for that scope.
- Invalid realms (empty, control characters, CRLF, or NUL), missing files, or malformed `.htpasswd` entries are rejected during `-m test` and startup.

### `acl` Composition (`action: use`)

Basic Authentication can be composed with `acl` rules using `action: use`:

```yaml
acl:
  - action: use
    path:
      prefix: /admin
    use:
      basic-auth:
        file: /etc/silly/admin.htpasswd
        realm: "Admin"
```

## Goose Router & Standalone API

- `router.basic_auth(realm, htpasswd_text)` / `router.basic_auth_file(realm, path)` / `router.basic_auth_off()`
- `router.acl_basic_auth(realm, htpasswd_text)` / `router.acl_basic_auth_file(realm, path)`
- `apply_basic_auth(request, response, realm, htpasswd_text)` for standalone handlers

## Security & Propagation

- Dotfiles matching `.ht*` are protected from static file serving.
- Authenticated usernames are propagated to `REMOTE_USER`, `AUTH_TYPE` (`Basic`), and access-log `%u`.
- Verification uses constant-time comparison and enforces `BASIC_AUTH_FILE_BYTES_MAX` and `BASIC_AUTH_ENTRIES_MAX` limits.
