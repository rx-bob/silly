namespace standalone;

import client from "../../packages/client";
import quill from "../../vendors/quill";
import silly from "../..";

import client.backend_pool;
import client.request;
import client.types;

type Route = i64;

struct SiteAction {
    mount: i64 = -1,
    pool: i64 = -1,
    proxy_fallback: bool = false,
    keepalive_timeout_ms: i64 = silly_client::PROXY_KEEPALIVE_DEFAULT_MS,
    forward_close_connection: bool = false,
    preserve_host: bool = false,
    proxy_protocol: bool = false,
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
    mounts: silly::FileMount[>..] = [],
}

fn handle_site<A>(ctx: silly::Context<A, silly::StaticTransfer> & , route: Route) {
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
