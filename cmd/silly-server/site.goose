namespace standalone;

import client from "../../packages/client";
import quill from "../../vendors/quill";
import silly from "../..";

import client.backend_pool;
import client.http2_policy;
import client.request;
import client.types;
import config;
import configuration.custom_handler.runtime;
import configuration.types;
import silly.src.files.static.static_extensions;

type Route = i64;

struct SiteAction {
    mount: i64 = -1,
    pool: i64 = -1,
    fastcgi_endpoint: i64 = -1,
    fastcgi_doc_root_id: i64 = -1,
    fastcgi_send_delegated_uri: bool = false,
    fastcgi_send_delegated_uri_set: bool = false,
    mime_map_id: i64 = -1,
    proxy_fallback: bool = false,
    connect: bool = false,
    connect_fallback: bool = false,
    connect_rule_start: i64 = 0,
    connect_rule_count: i64 = 0,
    connect_attempt_delay_ms: i64 = silly::CONNECT_ATTEMPT_DELAY_DEFAULT_MS,
    connect_name_resolution_delay_ms: i64 = silly::CONNECT_NAME_RESOLUTION_DELAY_DEFAULT_MS,
    keepalive_timeout_ms: i64 = silly_client::PROXY_KEEPALIVE_DEFAULT_MS,
    tunnel: bool = false,
    tunnel_io_timeout_ms: i64 = 30000,
    expect: bool = false,
    forward_close_connection: bool = false,
    preserve_host: bool = false,
    proxy_protocol: bool = false,
    tls_verify: silly_client::UpstreamTlsVerify = silly_client::UpstreamTlsVerify.Verify,
    tls_ca_start: i64 = 0,
    tls_ca_len: i64 = 0,
    tls_cache_mode: silly_client::UpstreamTlsSessionCacheMode = silly_client::UpstreamTlsSessionCacheMode.Enabled,
    tls_cache_capacity: i64 = silly_client::DEFAULT_UPSTREAM_TLS_CACHE_CAPACITY,
    tls_cache_lifetime: i64 = silly_client::DEFAULT_UPSTREAM_TLS_CACHE_LIFETIME_SECONDS,
    tls_cache_scope: silly_client::UpstreamTlsSessionCacheScope = silly_client::UpstreamTlsSessionCacheScope.Client,
    tls_cache_scope_id: i64 = 0,
    http2_ratio: i64 = 0,
    http2_force_cleartext: bool = false,
    http2_max_concurrent_streams: i64 = 100,
    http3_ratio: i64 = 0,
    http3_ecn: bool = false,
    http3_max_concurrent_streams: i64 = 100,
    header_rules: silly::HeaderRewriteProgram = silly::HeaderRewriteProgram {
    },
}

const EMPTY_SITE_ACTIONS: SiteAction[0] = [];
const EMPTY_MIME_SPANS: CompiledMimeSpan[0] = [];
const EMPTY_EXT_SPANS: CompiledExtensionSpan[0] = [];
const EMPTY_MOUNT_EXT_MAP_IDS: i64[0] = [];
const EMPTY_CONNECT_RULES: silly::ConnectAclRule[0] = [];

struct SiteApp {
    client: silly_client::Client = silly_client::Client {
    },
    pools: silly_client::BackendPool[..64] = [],
    actions: const SiteAction[:] = EMPTY_SITE_ACTIONS,
    emit_via_header: bool = true,
    emit_x_forwarded_headers: bool = true,
    preserve_x_forwarded_proto: bool = false,
    upstream_tls_ca_bytes: u8[..65536] = [],
    mime_maps: const CompiledMimeSpan[:] = EMPTY_MIME_SPANS,
    mime_entries: const silly::MimeEntry[:] = silly::EMPTY_MIME_ENTRIES,
    ext_maps: const CompiledExtensionSpan[:] = EMPTY_EXT_SPANS,
    ext_entries: const silly::ExtensionHandlerEntry[:] = silly::EMPTY_EXTENSION_HANDLER_ENTRIES,
    ext_env_rules: const silly::ExtensionEnvRule[:] = silly::EMPTY_EXTENSION_ENV_RULES,
    ext_env_bytes: const u8[:] = silly::EMPTY_EXTENSION_ENV_BYTES,
    mount_ext_map_ids: const i64[:] = EMPTY_MOUNT_EXT_MAP_IDS,
    fastcgi_endpoints: silly::FastCgiOptions[..64] = [],
    fastcgi_doc_roots: u8[..512][..64] = [],
    fastcgi_doc_root_explicit: bool[..64] = [],
    fastcgi_send_delegated_uri_explicit: bool[..64] = [],
    mount_action_ids: i64[..64] = [],
    mount_root_paths: u8[..512][..64] = [],
    fastcgi_pool: silly::FastCgiPool = silly::FastCgiPool {
    },
    name_resolution_threads: i64 = silly::RESOLVER_THREADS_DEFAULT,
    connect_rules: const silly::ConnectAclRule[:] = EMPTY_CONNECT_RULES,
    mounts: silly::FileMount[>..] = [],
}

fn site_tunnel_summary(actions: const ActionConfig[:], enabled: bool&, io_timeout_ms: i64&) {
    var tunnel_enabled = false;
    var max_timeout_ms: i64 = 0;
    for action in actions {
        if (action.pool >= 0 && action.tunnel) || action.kind == ActionKind.Connect {
            tunnel_enabled = true;
            if action.tunnel_io_timeout_ms > max_timeout_ms {
                max_timeout_ms = action.tunnel_io_timeout_ms;
            }
        }
    }
    enabled = tunnel_enabled;
    io_timeout_ms = if max_timeout_ms > 0 {
        max_timeout_ms
    } else {
        30000
    };
}

fn resolver_options_for_site(app: SiteApp&, max_pending: i64 = silly::RESOLVER_PENDING_DEFAULT,
    timeout_ms: i64 = silly::RESOLVER_TIMEOUT_DEFAULT_MS) -> silly::ResolverOptions {
        return silly::ResolverOptions {
            max_threads: app.name_resolution_threads,
            max_pending: max_pending,
            timeout_ms: timeout_ms,
            ..
        };
    }

fn handle_site_connect<A, S>(ctx: silly::Context<A, S> & , action: SiteAction) {
    let rule_end = action.connect_rule_start + action.connect_rule_count;
    let rules = if action.connect_rule_start >= 0 && rule_end <= ctx.app.connect_rules.len {
        ctx.app.connect_rules[action.connect_rule_start..rule_end]
    } else {
        EMPTY_CONNECT_RULES
    };
    let policy = silly::ConnectPolicy {
        rules: rules,
        name_resolution_delay_ms: action.connect_name_resolution_delay_ms,
        connection_attempt_delay_ms: action.connect_attempt_delay_ms,
        connect_timeout_ms: action.tunnel_io_timeout_ms,
        decline_non_connect: action.connect_fallback,
        resolver_max_threads: ctx.app.name_resolution_threads,
    };
    let _ = silly::forward_connect(ctx, policy);
}

fn handle_site<A>(ctx: silly::Context<A, silly::StaticTransfer> & , route: Route) {
    if ctx.status_view == silly::StatusView.Prometheus {
        let _ = silly::serve_prometheus(ctx);
        return;
    }
    if ctx.status_view != silly::StatusView.None {
        let _ = silly::serve_status(ctx);
        return;
    }
    if route >= 0 && route < ctx.app.actions.len && ctx.app.actions[route].connect {
        handle_site_connect(ctx, ctx.app.actions[route]);
        return;
    }
    if ctx.request.method == "OPTIONS" {
        silly::begin_response(ctx.response, 204);
        silly::add_header(ctx.response, "Allow", "GET, HEAD, OPTIONS");
        silly::prepare_response(ctx.response);
        return;
    }
    if ctx.request.method != "GET" && ctx.request.method != "HEAD" {
        silly::begin_response(ctx.response, 405);
        silly::add_header(ctx.response, "Allow", "GET, HEAD, OPTIONS");
        silly::prepare_response(ctx.response);
        return;
    }
    let mount = ctx.app.mounts[route];
    let ext_map_id = if route >= 0 && route < ctx.app.mount_ext_map_ids.len {
        ctx.app.mount_ext_map_ids[route]
    } else {
        -1
    };
    let has_mime = mount.mime_map_id >= 0 && mount.mime_map_id < ctx.app.mime_maps.len;
    if ext_map_id >= 0 && ext_map_id < ctx.app.ext_maps.len {
        let ext_map = site_compiled_extension_map(ctx.app, ext_map_id);
        if has_mime {
            let span = ctx.app.mime_maps[mount.mime_map_id];
            let compiled_mime = silly::CompiledMimeMap {
                entries: ctx.app.mime_entries[span.entry_start..span.entry_start + span.entry_count],
                default_type: span.default_type[..],
                default_attributes: span.default_attributes,
            };
            silly::try_static_mount_with_handlers<A, SiteDynamicStub>(
                ctx, mount, ext_map, true, compiled_mime);
        } else {
            silly::try_static_mount_with_handlers<A, SiteDynamicStub>(ctx, mount, ext_map);
        }
        if ctx.attempt_disposition != silly::AttemptDisposition.Declined {
            let sink = ctx.stream_start;
            if sink && sink.state.path.len > 0 {
                apply_site_extension_log_env(ctx, ext_map, sink.state.path[..]);
            } else {
                apply_site_extension_log_env(ctx, ext_map, ctx.request.target);
            }
        }
    } else if has_mime {
        let span = ctx.app.mime_maps[mount.mime_map_id];
        let compiled_mime = silly::CompiledMimeMap {
            entries: ctx.app.mime_entries[span.entry_start..span.entry_start + span.entry_count],
            default_type: span.default_type[..],
            default_attributes: span.default_attributes,
        };
        silly::try_static_mount(ctx, mount, true, compiled_mime);
    } else {
        silly::try_static_mount(ctx, mount);
    }
}

fn site_lifecycle(app: SiteApp&, event: silly::Lifecycle<Route>) -> silly::HookResult {
    return silly::HookResult.Ok;
}

fn apply_site_mime_media(mime_maps: const CompiledMimeSpan[:],
    mime_entries: const silly::MimeEntry[:], state: silly::StaticTransfer&) {
        if state.mount.mime_map_id >= 0 {
            let span = mime_maps[state.mount.mime_map_id];
            let compiled = silly::CompiledMimeMap {
                entries: mime_entries[span.entry_start..span.entry_start + span.entry_count],
                default_type: span.default_type[..],
                default_attributes: span.default_attributes,
            };
            let resolved = silly::mime_lookup_path(compiled, state.path);
            state.transfer.content_type.append(resolved.media_type);
            state.transfer.mime_compressible = resolved.attributes.is_compressible;
            state.transfer.mime_priority = resolved.attributes.priority;
        } else {
            let resolved = silly::mime_lookup_default_path(state.path);
            state.transfer.content_type.append(resolved.media_type);
            state.transfer.mime_compressible = resolved.attributes.is_compressible;
            state.transfer.mime_priority = resolved.attributes.priority;
        }
    }

fn apply_site_media(extensions: const silly::StaticExtension[:], mime_maps: const CompiledMimeSpan[:],
    mime_entries: const silly::MimeEntry[:], state: silly::StaticTransfer&) {
        if state.mount.extension_count > 0 {
            let start = state.mount.extension_start;
            let exts = extensions[start..start + state.mount.extension_count];
            let matched = silly::lookup_static_extension(exts, state.path);
            if matched >= 0 {
                let media = exts[matched].media;
                let attrs = silly::default_mime_attributes(media);
                state.transfer.content_type.append(media);
                state.transfer.mime_compressible = attrs.is_compressible;
                state.transfer.mime_priority = attrs.priority;
                return;
            }
        }
        apply_site_mime_media(mime_maps, mime_entries, state);
    }

fn apply_proxy_mime_metadata(
    app: SiteApp&,
    mime_map_id: i64,
    out: silly::ChunkWriter&,
) {
    if mime_map_id < 0 || mime_map_id >= app.mime_maps.len {
        return;
    }
    let meta .= out.metadata;
    guard meta else {
        return;
    }
    if !meta.ready || meta.mime_compressible_known {
        return;
    }
    for i in meta.header_fields.len {
        let field = meta.header_fields[i];
        let name = meta.header_bytes[field.name_start..field.name_start + field.name_bytes];
        if silly::header_name_equal(name, "Content-Type") {
            let ct = meta.header_bytes[field.value_start..field.value_start + field.value_bytes];
            let span = app.mime_maps[mime_map_id];
            let compiled = silly::CompiledMimeMap {
                entries: app.mime_entries[span.entry_start..span.entry_start + span.entry_count],
                default_type: span.default_type[..],
                default_attributes: span.default_attributes,
            };
            let resolved = silly::mime_lookup_media_type(compiled, ct);
            meta.mime_compressible = resolved.attributes.is_compressible;
            meta.mime_compressible_known = true;
            return;
        }
    }
}
