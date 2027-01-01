namespace standalone;

import client from "../../../packages/client";
import silly from "../../..";

import backends.transfer;
import client.http2_policy;
import client.proxy;
import client.proxy_types;
import client.tunnel.handshake;
import client.tunnel.tunnel;
import configuration.custom_handler.runtime;
import configuration.fastcgi.runtime;
import silly.src.http.core.http_headers;
import site;

fn file_request(request: silly::Request) -> bool {
    if request.method != "GET" && request.method != "HEAD" {
        return false;
    }
    if request.body_framing == silly::BodyFraming.None {
        return true;
    }
    if request.body_framing != silly::BodyFraming.Fixed {
        return false;
    }
    var framing = silly::FramingFields {
    };
    let length = silly::header(request, "Content-Length");
    return length.present && silly::parse_content_lengths(framing, length.value) == silly::HeadResult.Complete
        && framing.length == 0;
}

fn publish_site_upstream_stats(app: SiteApp&) {
    if app.pools.len == 0 {
        return;
    }
    let h2 = silly_client::upstream_http2_stats(app.client);
    let h3 = silly_client::upstream_http3_stats(app.client);
    let tls = silly_client::upstream_tls_stats(app.client);
    silly::upstream_stats_publish(silly::UpstreamStatsSnapshot {
        active: true,
        h2_sessions_live: h2.stats.sessions_live,
        h2_requests_total: h2.stats.h2_requests,
        h3_sessions_live: h3.stats.sessions_live,
        h3_requests_total: h3.stats.h3_requests,
        tls_cache_hits: tls.stats.cache_hits,
        tls_cache_misses: tls.stats.cache_misses,
    });
}

fn handle_mixed_site(ctx: silly::Context<SiteApp, SiteTransfer> & , route: Route) {
    if ctx.status_view == silly::StatusView.Prometheus {
        publish_site_upstream_stats(ctx.app);
        let _ = silly::serve_prometheus(ctx);
    } else if ctx.status_view != silly::StatusView.None {
        let _ = silly::serve_status(ctx);
    } else if silly::is_remote_reproxy_request(ctx.request) {
        start_site_remote_reproxy(ctx);
    } else {
        let action = ctx.app.actions[route];
        if action.connect {
            handle_site_connect(ctx, action);
        } else if action.fastcgi_endpoint >= 0 {
            start_site_fastcgi(ctx, action);
        } else if action.pool >= 0 {
            start_site_proxy(ctx, action);
        } else if action.proxy_fallback && !file_request(ctx.request) {
            silly::decline(ctx);
        } else {
            start_site_file_or_dynamic(ctx, action);
        }
    }
}

fn start_site_file_or_dynamic(ctx: silly::Context<SiteApp, SiteTransfer> & , action: SiteAction) {
    if action.mount >= 0 && action.mount < ctx.app.mounts.len {
        let ext_map_id = if action.mount < ctx.app.mount_ext_map_ids.len {
            ctx.app.mount_ext_map_ids[action.mount]
        } else {
            -1
        };
        if ext_map_id >= 0 && ext_map_id < ctx.app.ext_maps.len {
            let ext_map = site_compiled_extension_map(ctx.app, ext_map_id);
            if ext_map.has_dynamic {
                let mount = ctx.app.mounts[action.mount];
                let has_mime = mount.mime_map_id >= 0 && mount.mime_map_id < ctx.app.mime_maps.len;
                if has_mime {
                    let span = ctx.app.mime_maps[mount.mime_map_id];
                    let compiled_mime = silly::CompiledMimeMap {
                        entries: ctx.app.mime_entries[span.entry_start..span.entry_start + span.entry_count],
                        default_type: span.default_type[..],
                        default_attributes: span.default_attributes,
                    };
                    silly::try_static_mount_dispatch<SiteApp, SiteTransfer, SiteFastCgiDispatcher, SiteFileWrap>(
                        ctx, mount, ext_map, true, compiled_mime);
                } else {
                    silly::try_static_mount_dispatch<SiteApp, SiteTransfer, SiteFastCgiDispatcher, SiteFileWrap>(
                        ctx, mount, ext_map);
                }
                return;
            }
        }
    }
    start_site_file(ctx, action);
}

fn start_site_file(ctx: silly::Context<SiteApp, SiteTransfer> & , action: SiteAction) {
    let sink = ctx.stream_start;
    guard sink else {
        silly::fail_response(ctx.response, silly::ResponseError.InvalidState);
        return;
    }
    var request: silly::Request = ctx.request;
    if action.proxy_fallback {
        request.body_state = silly::RequestBody.Buffered {
            bytes: ""
        };
    }
    var pending = silly::StreamStart<silly::StaticTransfer> {
    };
    if sink.prefix_index.resolved {
        pending.prefix_index = sink.prefix_index;
        pending.prefix_file = sink.prefix_file;
    }
    var leaf = silly::Context<SiteApp, silly::StaticTransfer> {
        request: request,
        response: ctx.response,
        app: ctx.app,
        informational_output: ctx.informational_output,
        stream_start: pending,
        audit: ctx.audit,
        logger: ctx.logger,
        prefix_attempt: ctx.prefix_attempt,
        prefix_suffix_start: ctx.prefix_suffix_start,
        mount_prefix: ctx.mount_prefix,
        endpoint_cache: ctx.endpoint_cache,
        upstream_headers: ctx.upstream_headers,
        ..
    };
    silly::endpoint(leaf, action.mount, handle_site);
    ctx.attempt_disposition = leaf.attempt_disposition;
    if pending.prefix_pending {
        sink.prefix_file = pending.prefix_file;
        sink.prefix_index = pending.prefix_index;
        sink.prefix_pending = true;
        sink.pending_bytes_max = pending.pending_bytes_max;
        sink.state.file = pending.state;
        sink.state.proxy = false;
    } else if pending.selected {
        sink.state.file = pending.state;
        sink.state.proxy = false;
        sink.selected = true;
        sink.defer_headers = pending.defer_headers;
        sink.pending_bytes_max = pending.pending_bytes_max;
        sink.prefix_file = silly::OwnedFile {
        };
        sink.prefix_index = silly::PrefixIndexProbe {
        };
    }
}

fn handle_pool_site(ctx: silly::Context<SiteApp, silly_client::ProxyTransfer> & , route: Route) {
    if ctx.status_view == silly::StatusView.Prometheus {
        publish_site_upstream_stats(ctx.app);
        let _ = silly::serve_prometheus(ctx);
        return;
    }
    if ctx.status_view != silly::StatusView.None {
        let _ = silly::serve_status(ctx);
        return;
    }
    if silly::is_remote_reproxy_request(ctx.request) {
        prepare_remote_reproxy(ctx);
        return;
    }
    let action = ctx.app.actions[route];
    if action.connect {
        handle_site_connect(ctx, action);
        return;
    }
    prepare_pool_response(ctx, action);
}

fn build_site_proxy_options(
    ctx: silly::Context<SiteApp, silly_client::ProxyTransfer> & ,
    action: SiteAction
) -> silly_client::ProxyOptions {
    return silly_client::ProxyOptions {
        client: ctx.app.client,
        pool: ctx.app.pools[action.pool],
        host: if action.preserve_host {
            silly_client::ProxyHost.Incoming
        } else {
            silly_client::ProxyHost.Target
        },
        keepalive_timeout_ms: action.keepalive_timeout_ms,
        forward_close_connection: action.forward_close_connection,
        emit_via_header: ctx.app.emit_via_header,
        emit_x_forwarded_headers: ctx.app.emit_x_forwarded_headers,
        preserve_x_forwarded_proto: ctx.app.preserve_x_forwarded_proto,
        proxy_protocol: action.proxy_protocol,
        header_rules: action.header_rules,
        location_rewrite: silly_client::LocationRewriteOptions {
            mount_prefix: ctx.mount_prefix,
            ..
        },
        tls: silly_client::UpstreamTlsOptions {
            verify_peer: action.tls_verify,
            ca_file: if action.tls_ca_len > 0 {
                ctx.app.upstream_tls_ca_bytes[action.tls_ca_start..action.tls_ca_start + action.tls_ca_len]
            } else {
                ""
            },
            session_cache: silly_client::UpstreamTlsSessionCache {
                mode: action.tls_cache_mode,
                capacity: action.tls_cache_capacity,
                lifetime_seconds: action.tls_cache_lifetime,
                scope: action.tls_cache_scope,
                scope_id: action.tls_cache_scope_id,
            },
        },
        http2: silly_client::UpstreamHttp2Options {
            ratio: action.http2_ratio,
            force_cleartext: if action.http2_force_cleartext {
                silly_client::UpstreamHttp2Cleartext.Force
            } else {
                silly_client::UpstreamHttp2Cleartext.Off
            },
            max_concurrent_streams: action.http2_max_concurrent_streams,
        },
        expect: if action.expect {
            silly_client::UpstreamExpect.On
        } else {
            silly_client::UpstreamExpect.Off
        },
        tunnel_io_timeout_ms: action.tunnel_io_timeout_ms,
        http3: silly_client::UpstreamHttp3Options {
            ratio: action.http3_ratio,
            ecn: if action.http3_ecn {
                silly_client::UpstreamHttp3Ecn.On
            } else {
                silly_client::UpstreamHttp3Ecn.Off
            },
            max_concurrent_streams: action.http3_max_concurrent_streams,
        },
        ..
    };
}

fn prepare_pool_response(ctx: silly::Context<SiteApp, silly_client::ProxyTransfer> & , action: SiteAction) {
    if ctx.request.method == "CONNECT" && !action.tunnel {
        let err = silly::respond_text(ctx, 405, "");
        if err != silly::ResponseError.None {
            silly::fail_response(ctx.response, err);
        }
        return;
    }
    let options = build_site_proxy_options(ctx, action);
    let result = if action.tunnel && silly_client::is_tunnel_request(ctx.request) {
        silly_client::proxy_tunnel(ctx, options)
    } else {
        silly_client::proxy_response(ctx, options)
    };
    if result != silly::ResponseError.None {
        silly::fail_response(ctx.response, result);
    }
}

fn start_site_proxy(ctx: silly::Context<SiteApp, SiteTransfer> & , action: SiteAction) {
    let sink = ctx.stream_start;
    guard sink else {
        silly::fail_response(ctx.response, silly::ResponseError.InvalidState);
        return;
    }
    var pending = silly::StreamStart<silly_client::ProxyTransfer> {
    };
    var leaf = silly::Context<SiteApp, silly_client::ProxyTransfer> {
        request: ctx.request,
        response: ctx.response,
        app: ctx.app,
        informational_output: ctx.informational_output,
        stream_start: pending,
        audit: ctx.audit,
        logger: ctx.logger,
        prefix_attempt: ctx.prefix_attempt,
        prefix_suffix_start: ctx.prefix_suffix_start,
        mount_prefix: ctx.mount_prefix,
        endpoint_cache: ctx.endpoint_cache,
        upstream_headers: ctx.upstream_headers,
        ..
    };
    prepare_pool_response(leaf, action);
    if pending.selected {
        sink.state.upstream = pending.state;
        sink.state.proxy = true;
        sink.state.mime_map_id = action.mime_map_id;
        sink.selected = true;
        sink.input = pending.input;
        sink.duplex = pending.duplex;
        sink.defer_headers = pending.defer_headers;
        sink.pending_bytes_max = pending.pending_bytes_max;
    }
}

fn build_remote_reproxy_options(
    ctx: silly::Context<SiteApp, silly_client::ProxyTransfer> &
    ) -> silly_client::ProxyOptions {
        return silly_client::ProxyOptions {
            client: ctx.app.client,
            target_url: ctx.request.target,
            pool: null,
            host: silly_client::ProxyHost.Target,
            authorization: silly_client::ProxyAuthorization.None,
            emit_via_header: ctx.app.emit_via_header,
            emit_x_forwarded_headers: ctx.app.emit_x_forwarded_headers,
            preserve_x_forwarded_proto: ctx.app.preserve_x_forwarded_proto,
            location_rewrite: silly_client::LocationRewriteOptions {
                mode: silly_client::LocationRewriteMode.Disabled,
                ..
            },
            tls: silly_client::UpstreamTlsOptions {
                verify_peer: silly_client::UpstreamTlsVerify.Verify,
                ..
            },
            ..
        };
}

fn prepare_remote_reproxy(ctx: silly::Context<SiteApp, silly_client::ProxyTransfer> & ) {
    let options = build_remote_reproxy_options(ctx);
    let result = silly_client::proxy_response(ctx, options);
    if result != silly::ResponseError.None {
        silly::fail_response(ctx.response, result);
    }
}

fn start_site_remote_reproxy(ctx: silly::Context<SiteApp, SiteTransfer> & ) {
    let sink = ctx.stream_start;
    guard sink else {
        silly::fail_response(ctx.response, silly::ResponseError.InvalidState);
        return;
    }
    var pending = silly::StreamStart<silly_client::ProxyTransfer> {
    };
    var leaf = silly::Context<SiteApp, silly_client::ProxyTransfer> {
        request: ctx.request,
        response: ctx.response,
        app: ctx.app,
        informational_output: ctx.informational_output,
        stream_start: pending,
        audit: ctx.audit,
        logger: ctx.logger,
        prefix_attempt: ctx.prefix_attempt,
        prefix_suffix_start: ctx.prefix_suffix_start,
        mount_prefix: ctx.mount_prefix,
        endpoint_cache: ctx.endpoint_cache,
        upstream_headers: ctx.upstream_headers,
        ..
    };
    prepare_remote_reproxy(leaf);
    if pending.selected {
        sink.state.upstream = pending.state;
        sink.state.proxy = true;
        sink.state.mime_map_id = -1;
        sink.selected = true;
        sink.input = pending.input;
        sink.duplex = pending.duplex;
        sink.defer_headers = pending.defer_headers;
        sink.pending_bytes_max = pending.pending_bytes_max;
    }
}
