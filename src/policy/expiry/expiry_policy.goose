namespace silly;

import .expiry_types;
import src.policy.header_rewrite.header_rewrite;
import src.policy.header_rewrite.header_rewrite_types;
import src.routing.types.route_types;

fn expires<R>(router: Router<R>&, policy: ExpiryPolicy) {
    if !header_rewrite_ready(router, HeaderRewritePhase.Final) {
        return;
    }
    if !valid_expiry_policy(policy) {
        route_fail(router, RouteError.InvalidPolicy);
        return;
    }
    let value: const u8[:] = if policy.enabled {
        policy.header_value[..]
    } else {
        ""
    };
    register_header_rewrite(router, HeaderRewrite.Expires, "cache-control", value, HeaderRewritePhase.Final);
}

fn expires_off<R>(router: Router<R>&) {
    expires(router, expiry_off());
}

fn expires_seconds<R>(router: Router<R>&, seconds: i64) {
    let policy, ok = expiry_seconds(seconds);
    if !ok {
        route_fail(router, RouteError.InvalidPolicy);
        return;
    }
    expires(router, policy);
}

fn expires_spec<R>(router: Router<R>&, spec: u8[:]) {
    let policy, ok = parse_expiry_spec(spec);
    if !ok {
        route_fail(router, RouteError.InvalidPolicy);
        return;
    }
    expires(router, policy);
}
