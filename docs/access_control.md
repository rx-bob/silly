# Access-Control Rules (ACL)

Silly provides bounded, zero-allocation-per-request access-control rules for both
embedded Goose applications (`AclPolicy`, `apply_acl`, `apply_acl_with`, and
`Router` `acl_*` helpers) and the standalone server (`acl` and
`acl.trusted-proxies` YAML directives).

## `TrieAddr` and IPv4 CIDR matching

IPv4 addresses and CIDRs are indexed in a bounded binary radix trie (`TrieAddr`
for building, `CompiledTrieAddr` for read-only matching):

- `trie.add(cidr_text)` / `trie.add_many(cidr_texts)` parse IPv4 addresses and
  CIDRs (for example `"10.0.0.0/8"`, `"192.168.1.5"`).
- `trie.view()` returns a `CompiledTrieAddr` for `match_u32(ip)` or
  `match_ip(text)`.
- **IPv4-mapped IPv6 normalization**: `::ffff:a.b.c.d` (and `::ffff:0:a.b.c.d`
  forms supported by the parser) are normalized to IPv4 and matched against the
  IPv4 trie.
- **Native IPv6 non-match behavior**: native IPv6 addresses (that are not
  IPv4-mapped) do not match IPv4 CIDR rules and evaluate as non-matching.
- **Bounded capacity**: `TRIE_ADDR_NODES_MAX = 16384` nodes per trie.

## Client-IP resolution and trust model

When evaluating address predicates (`AclAddrSource.Direct` vs
`AclAddrSource.Forwarded`):

1. **Direct peer (`AclAddrSource.Direct`)**: Uses the transport peer address
   (or the PROXY protocol v1/v2 source address when PROXY protocol is enabled on
   the listener).
2. **Forwarded (`AclAddrSource.Forwarded`)**:
   - First resolves the direct peer (including PROXY protocol if enabled).
   - If the direct peer is **not** in the configured `trusted-proxies` trie,
     `X-Forwarded-For` is **ignored** and the direct peer IP is used. Untrusted
     peers can never spoof `X-Forwarded-For`.
   - If the direct peer **is** trusted, `X-Forwarded-For` headers (up to
     `ACL_XFF_HEADERS_MAX = 16` headers and `ACL_XFF_HOPS_MAX = 64` hops) are
     walked **right-to-left**, stripping trusted proxy hops until the first
     untrusted hop is reached. That first untrusted hop becomes the resolved
     client IP.

## Goose Public API

### Standalone `AclPolicy` + `apply_acl` / `apply_acl_with`

```goose
import src.silly;

fn setup_acl() -> silly::CompiledAcl {
    var policy = silly::AclPolicy {};
    policy.add_trusted_proxy("127.0.0.1/32");
    policy.deny([silly::AclPredicateSpec {
        kind: silly::AclPredicateKind.Addr,
        source: silly::AclAddrSource.Forwarded,
        text: "203.0.113.0/24",
    }]);
    policy.allow([]);
    return policy.view();
}

fn handle(ctx: silly::Context<NoState, NoStream>&, route: AppRoute) {
    let acl = setup_acl();
    let res = silly::apply_acl(ctx, acl);
    if res == silly::AclResult.Handled {
        return;
    }
    // ... normal route handling
}
```

Use `silly::apply_acl_with<A, S, H>(ctx, acl)` when rules use
`AclAction.Use` to dispatch to a custom handler type `H` (for example,
authentication or flood-detection middleware that can call `decline` to resume
ACL evaluation).

### `Router` `acl_*` APIs and scope-layered evaluation

`Router<R>` provides scoped ACL registration helpers that snapshot into
`Global` -> `Host` -> `Path` layers:

- `acl_trusted_proxy(router, cidr)`
- `acl_trusted_proxies(router, cidrs)`
- `acl_clear_trusted_proxies(router)`
- `acl_rule(router, spec)`
- `acl_allow(router, predicates)`
- `acl_deny(router, predicates, status = 403)`
- `acl_redirect(router, predicates, status, location)`
- `acl_respond(router, predicates, status, headers, body)`
- `acl_use(router, predicates, action)`

**Evaluation order**: Rules are evaluated in declaration order within each
scope, from `Global` -> `Host` -> `Path`.
- `Allow` stops ACL evaluation and proceeds to the route handler.
- `Deny`, `Redirect`, and `Respond` terminate the request with the configured
  response.
- `Use` invokes the target handler/action; if that handler calls `decline`,
  evaluation continues with the next rule.

## Standalone YAML configuration

The standalone server supports two directives across `Global`, `Host`, and
`Path` scopes:

- `acl.trusted-proxies` (scalar CIDR or sequence of CIDRs):
  ```yaml
  acl.trusted-proxies:
    - 127.0.0.1/32
    - 10.0.0.0/8
  ```
- `acl` (mapping or sequence of rule mappings):
  ```yaml
  acl:
    - deny:
        addr: 203.0.113.0/24
    - allow: all
  ```

### Validation errors and interactions

- Invalid CIDRs, unknown predicate/action keys, invalid status codes (for
  example non-3xx on `redirect`), or exceeded budgets fail configuration
  compilation with explicit diagnostics (such as `invalid cidr in
  acl.trusted-proxies`, `acl.trusted-proxies budget exceeded`).
- `acl` `deny` / `respond` responses integrate with configured `error-doc`
  handlers when applicable; `redirect` rules emit the configured 3xx status and
  `Location` header.

## Resource limits

| Constant | Limit |
| --- | --- |
| `TRIE_ADDR_NODES_MAX` | 16384 |
| `ACL_TRUSTED_PROXIES_MAX` | 256 |
| `ACL_RULES_PER_SCOPE_MAX` | 64 |
| `ACL_DECLS_MAX` | 4096 |
| `ACL_COMPILED_RULES_MAX` | 4096 |
| `ACL_PREDICATES_PER_RULE_MAX` | 16 |
| `ACL_HEADERS_PER_RULE_MAX` | 16 |
| `ACL_BODY_BYTES_MAX` | 4096 |
| `ACL_LOCATION_BYTES_MAX` | 4096 |
| `ACL_XFF_HEADERS_MAX` | 16 |
| `ACL_XFF_HOPS_MAX` | 64 |
