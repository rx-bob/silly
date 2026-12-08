namespace silly;

import std;

import src.routing.router.access_log_declaration;
import src.routing.types.route_compile;
import src.routing.types.route_types;

fn configure_early_hints<R>(router: Router<R>&, fields: HeaderView[:]) {
    if router.issue.error != RouteError.None {
        return;
    }
    if router.prepared || router.entries.len == 0 || router.entries[router.entries.len - 1].early_count != 0
        || fields.len > 128 || !informational_valid(fields) {
        route_fail(router, RouteError.InvalidPolicy);
        return;
    }
    var bytes = 0;
    for field in fields {
        if field.name.len > INFORMATIONAL_BYTES_MAX - bytes
            || field.value.len > INFORMATIONAL_BYTES_MAX - bytes - field.name.len {
            route_fail(router, RouteError.StorageLimit);
            return;
        }
        bytes += field.name.len + field.value.len;
    }
    if bytes > router.limits.storage_bytes_max - router.bytes.len {
        route_fail(router, RouteError.StorageLimit);
        return;
    }
    let route .= router.entries[router.entries.len - 1];
    route.early_start = router.early_fields.len;
    route.early_count = fields.len;
    for field in fields {
        let offset = router.bytes.len;
        router.bytes.append(field.name);
        router.bytes.append(field.value);
        router.early_fields.push(HeaderField {
                name_start: offset,
                name_bytes: field.name.len,
                value_start: offset + field.name.len,
                value_bytes: field.value.len
            });
    }
}
