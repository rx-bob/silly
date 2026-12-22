namespace standalone;

import client from "../../packages/client";
import quill from "../../vendors/quill";
import silly from "../..";

import client.backend_pool;
import client.http2_policy;
import client.request;
import client.types;

type Route = i64;

struct SiteAction {
    mount: i64 = -1,
    pool: i64 = -1,
    proxy_fallback: bool = false,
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

struct SiteApp {
    client: silly_client::Client = silly_client::Client {
    },
    pools: silly_client::BackendPool[..64] = [],
    actions: const SiteAction[:] = EMPTY_SITE_ACTIONS,
    emit_via_header: bool = true,
    emit_x_forwarded_headers: bool = true,
    preserve_x_forwarded_proto: bool = false,
    upstream_tls_ca_bytes: u8[..65536] = [],
    mounts: silly::FileMount[>..] = [],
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
    silly::try_static_mount(ctx, ctx.app.mounts[route]);
}

fn site_lifecycle(app: SiteApp&, event: silly::Lifecycle<Route>) -> silly::HookResult {
    return silly::HookResult.Ok;
}
