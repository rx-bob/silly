namespace standalone;

import silly from "../..";
import tls from "../../packages/tls";

import configuration.types;
import descriptor_budget;

fn configure_site_protocols(options: silly::ServerOptions&, proxy: bool, secure: bool,
    tunnel_enabled: bool = false, tunnel_io_timeout_ms: i64 = 30000) {
        var h2_limits = silly::Http2Limits {
            max_streams: 8,
            max_running_requests: 8,
            max_streaming_requests: 4,
        };
        if proxy {
            options.tls_provider = 0;
            if tunnel_enabled {
                h2_limits.enable_connect_protocol = true;
                var max_tunnels = options.connections_max;
                let poll_room = silly_transport::POLL_MAX - options.connections_max - 5;
                if poll_room < max_tunnels {
                    max_tunnels = poll_room;
                }
                if max_tunnels < 0 {
                    max_tunnels = 0;
                }
                options.tunnel = silly::TunnelOptions {
                    enabled: true,
                    max_tunnels: max_tunnels,
                    io_timeout_ms: tunnel_io_timeout_ms,
                };
            }
        }
        options.protocols = silly::ListenerProtocols.Http1AndHttp2 {
            tls_provider: if secure {
                silly_tls::dispatch_http2()
            } else {
                0
            },
            limits: h2_limits,
        };
    }

fn server_options_valid_for_listeners(options: silly::ServerOptions, listener_count: i64) -> bool {
    let provider = silly::server_tls_provider(options);
    return silly::stream_poll_capacity_valid(options.connections_max, listener_count)
        && silly::valid_server_options(options)
        && silly_transport::silly_native_tls_inventory_fits(provider, options.connections_max) != 0;
}

fn standalone_ticket_policy(config: Config&) -> silly_tls::Policy {
    if !config.tickets.enabled {
        return silly_tls::Policy {
            tickets: silly_tls::Tickets.Off,
            max_tickets: config.max_tickets
        };
    }
    return silly_tls::Policy {
        tickets: silly_tls::Tickets.Internal {
            lifetime_seconds: config.tickets.lifetime_seconds
        },
        max_tickets: config.max_tickets
    };
}

fn configured_descriptor_budget(options: silly::ServerOptions, roots: i64, listeners: i64,
    unix: bool, executor: silly::FileExecutorOptions, process: i64 = 0) -> DescriptorBudget {
        if !server_options_valid_for_listeners(options, listeners) {
            return DescriptorBudget {
            };
        }
        return descriptor_budget(roots, options.connections_max, listeners, unix, executor, process);
    }

fn sidecar_policy_for(enabled: bool) -> silly::SidecarPolicy {
    if enabled {
        return silly::SidecarPolicy.On;
    }
    return silly::SidecarPolicy.Off;
}

fn prepare_ticket_file(prepared: PreparedSite&, config: Config&) -> PrepareResult {
    if !prepared.ticket_enabled || !config.tickets.store_file || prepared.ticket_inherited {
        return PrepareResult {
            ok: true
        };
    }
    if !prepared.ticket_test {
        return prepare_failure_at(config, config.tickets.file_mark, "file ticket-store requires managed mode");
    }
    let stage = load_ticket_file(config.tickets.file_path, prepared.tickets.service_uid);
    if stage == 0 {
        return prepare_failure_at(config, config.tickets.file_mark, "invalid or unavailable private ticket-file");
    }
    silly_tls::silly_tls_ticket_file_set_free(stage);
    return PrepareResult {
        ok: true
    };
}
