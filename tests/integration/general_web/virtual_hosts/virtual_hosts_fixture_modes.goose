namespace virtual_hosts_fixture;

import silly from "../../../..";

import std;

import.virtual_hosts_fixture_types;
import tls.hosts.tls_hosts;
import tls.tls;

fn run_mixed_mode(argv: u8[:][:]) {
    let dual = argv[1] == "dual";
    assert(argv.len == (if dual {
            14
        } else {
            13
        }));
    let http_port = parse_i32(argv[2]);
    let https_port = parse_i32(argv[3]);
    let admin_port = parse_i32(argv[4]);
    let default_arg = if dual {
        11
    } else {
        9
    };
    let sni_default = parse_default(argv[default_arg]);
    let tls_http_default = parse_i32(argv[default_arg + 1]) != 0;
    let switched_alias = argv[default_arg + 2] == "switched.silly.test";
    let https2_port = if dual {
        0
    } else {
        parse_i32(argv[12])
    };
    let seed = MixedConfig {
        http_port: http_port,
        https_port: https_port,
        https2_port: https2_port,
        tls_http_default: tls_http_default,
        switched_alias: switched_alias,
        rpk_example_names: false,
    };
    let options = MixedTlsOptions {
        dual: dual,
        sni_default: sni_default,
        switched_alias: switched_alias,
        https_port: https_port,
        https2_port: https2_port,
    };
    run_mixed_mode_with_registry(argv, seed, options, admin_port);
}

fn run_mixed_mode_with_registry(argv: u8[:][:], seed: MixedConfig,
    tls_options: MixedTlsOptions, admin_port: i32) {
    var entries: silly::RouteEntry<MixedRoute>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<MixedRoute> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    configure_mixed_routes(router, seed);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    let registry = silly::host_scope_registry(plan);
    let contexts = build_mixed_contexts(argv, tls_options, registry);
    run_mixed_runtime(MixedRuntimeOptions {
            http_port: seed.http_port,
            https_port: seed.https_port,
            https2_port: seed.https2_port,
            admin_port: admin_port,
            context: contexts.first,
            context2: contexts.second,
            seed: seed,
        });
}

fn build_mixed_contexts(argv: u8[:][:], options: MixedTlsOptions,
    registry: silly::HostScopeRegistry) -> MixedContexts {
    let first = if options.dual {
        build_dual_sni_context(DualSniContextOptions {
                api_rsa_cert: argv[5],
                api_rsa_key: argv[6],
                api_ec_cert: argv[7],
                api_ec_key: argv[8],
                web_cert: argv[9],
                web_key: argv[10],
                fallback: options.sni_default,
                switched_alias: options.switched_alias,
                registry: registry,
                local_port: options.https_port,
            })
    } else {
        build_sni_context(SniContextOptions {
                leaf0_cert: argv[5],
                leaf0_key: argv[6],
                leaf1_cert: argv[7],
                leaf1_key: argv[8],
                fallback: options.sni_default,
                switched_alias: options.switched_alias,
                listener_id: 1,
                local_port: options.https_port,
                registry: registry,
            })
    };
    let second = if options.dual {
        build_sni_context(SniContextOptions {
                leaf0_cert: argv[9],
                leaf0_key: argv[10],
                leaf1_cert: argv[9],
                leaf1_key: argv[10],
                fallback: -1,
                switched_alias: options.switched_alias,
                listener_id: 2,
                local_port: -1,
                registry: registry,
            })
    } else {
        build_sni_context(SniContextOptions {
                leaf0_cert: argv[5],
                leaf0_key: argv[6],
                leaf1_cert: argv[7],
                leaf1_key: argv[8],
                fallback: -1,
                switched_alias: options.switched_alias,
                listener_id: 2,
                local_port: options.https2_port,
                registry: registry,
            })
    };
    return MixedContexts {
        first: first,
        second: second,
    };
}

fn run_rpk_mode(argv: u8[:][:]) {
    assert(argv.len == 8 || argv.len == 9);
    if silly_tls_rpk_supported() == 0 {
        exit(77);
    }
    let http_port = parse_i32(argv[2]);
    let https_port = parse_i32(argv[3]);
    let admin_port = parse_i32(argv[4]);
    let fallback = if argv.len == 9 {
        parse_default(argv[8])
    } else {
        -1
    };
    let seed = MixedConfig {
        http_port: http_port,
        https_port: https_port,
        https2_port: 0,
        tls_http_default: true,
        switched_alias: false,
        rpk_example_names: true
    };
    var entries: silly::RouteEntry<MixedRoute>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<MixedRoute> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    configure_mixed_routes(router, seed);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    let registry = silly::host_scope_registry(plan);
    let context = build_rpk_context(argv[5], argv[6], argv[7], fallback, registry, https_port);
    run_rpk_runtime(http_port, https_port, admin_port, context, seed);
}

fn configure_mixed_routes(router: silly::Router<MixedRoute>&, seed: MixedConfig) {
    var app = MixedApp {
        config: seed,
        is_lane: false,
        owner: 0,
    };
    define_mixed(router, app);
}

fn run_mixed_runtime(options: MixedRuntimeOptions) {
    var l_http = silly_transport::listen("0.0.0.0", options.http_port, 128);
    var l_https = silly_transport::listen("127.0.0.1", options.https_port, 128);
    var l_https2 = silly_transport::listen("127.0.0.1", options.https2_port, 128);
    var l_admin = silly_transport::listen("127.0.0.1", options.admin_port, 128);
    var wake = silly_transport::wake_pair();
    assert(l_http.status == silly_transport::IoStatus.Ready);
    assert(l_https.status == silly_transport::IoStatus.Ready);
    assert(l_https2.status == silly_transport::IoStatus.Ready);
    assert(l_admin.status == silly_transport::IoStatus.Ready);
    assert(wake.status == silly_transport::IoStatus.Ready);

    var listeners: silly_transport::Descriptor[4] = [
        l_http.descriptor,
        l_https.descriptor,
        l_https2.descriptor,
        l_admin.descriptor,
    ];
    let runtime_options = silly::RuntimeOptions {
        listener_tls_provider: [0, silly_tls::dispatch(), silly_tls::dispatch(), 0],
        listener_tls_context: [0, options.context.handle, options.context2.handle, 0],
        workers: 3,
        accept_queue_max: 4,
        connections_max: 64,
        worker: silly::WorkerOptions {
            limits: silly::Limits {
                body_bytes_max: 64,
                output_bytes_max: 256,
                ..
            },
            connections_max: 16,
            handshakes_max: 8,
            handshake_timeout_ms: 2000,
            poll_timeout_ms: 10,
            ..
        },
        executor: silly::ExecutorOptions {
            lanes: 1,
            queue_max: 16,
            outstanding_per_owner: 16,
            head_bytes_max: 2048,
            body_bytes_max: 64,
            response_head_bytes_max: 512,
            response_body_bytes_max: 512,
            task_timeout_ms: 5000,
            ..
        },
        ..
    };
    let result = silly::run_runtime_listeners_with_executor(runtime_options, listeners, wake.reader, options.seed,
        mixed_io_worker, mixed_lane_worker);
    silly_transport::close(wake.writer);
    silly_tls::free_context(options.context);
    silly_tls::free_context(options.context2);
    assert(result.ok);
}

fn run_rpk_runtime(http_port: i32, https_port: i32, admin_port: i32,
    context: silly_tls::Context, seed: MixedConfig) {
    var l_http = silly_transport::listen("0.0.0.0", http_port, 128);
    var l_https = silly_transport::listen("127.0.0.1", https_port, 128);

    var l_reserved = silly_transport::listen("127.0.0.1", 0, 128);
    var l_admin = silly_transport::listen("127.0.0.1", admin_port, 128);
    var wake = silly_transport::wake_pair();
    assert(l_http.status == silly_transport::IoStatus.Ready);
    assert(l_https.status == silly_transport::IoStatus.Ready);
    assert(l_reserved.status == silly_transport::IoStatus.Ready);
    assert(l_admin.status == silly_transport::IoStatus.Ready);
    assert(wake.status == silly_transport::IoStatus.Ready);
    var listeners: silly_transport::Descriptor[4] = [
        l_http.descriptor,
        l_https.descriptor,
        l_reserved.descriptor,
        l_admin.descriptor,
    ];
    let options = silly::RuntimeOptions {
        listener_tls_provider: [0, silly_tls::dispatch(), 0, 0],
        listener_tls_context: [0, context.handle, 0, 0],
        workers: 3,
        accept_queue_max: 4,
        connections_max: 64,
        worker: silly::WorkerOptions {
            limits: silly::Limits {
                body_bytes_max: 64,
                output_bytes_max: 256,
                ..
            },
            connections_max: 16,
            handshakes_max: 8,
            handshake_timeout_ms: 2000,
            poll_timeout_ms: 10,
            ..
        },
        executor: silly::ExecutorOptions {
            lanes: 1,
            queue_max: 16,
            outstanding_per_owner: 16,
            head_bytes_max: 2048,
            body_bytes_max: 64,
            response_head_bytes_max: 512,
            response_body_bytes_max: 512,
            task_timeout_ms: 5000,
            ..
        },
        ..
    };
    let result = silly::run_runtime_listeners_with_executor(options, listeners,
        wake.reader, seed, mixed_io_worker, mixed_lane_worker);
    silly_transport::close(wake.writer);
    silly_tls::free_context(context);
    assert(result.ok);
}
