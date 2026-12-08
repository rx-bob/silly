namespace basic_app;

import os;
import std;

import.http2_scenarios;

fn run_http2_executor(port: i32, protocols: silly::ListenerProtocols,
    context: silly_tls::Context, signal_token: i64 = 0) -> silly::ServerResult {
    var listener = silly_transport::listen("127.0.0.1", port, 128);
    var wake = silly_transport::wake_pair();
    assert(listener.status == silly_transport::IoStatus.Ready);
    assert(wake.status == silly_transport::IoStatus.Ready);
    let result = silly::run_runtime_with_executor(silly::RuntimeOptions {
            signal_token: signal_token,
            listener_protocols: [protocols, silly::ListenerProtocols.Http1, silly::ListenerProtocols.Http1,
            silly::ListenerProtocols.Http1],
            listener_tls_context: [context.handle, 0, 0, 0],
            worker: silly::WorkerOptions {
                send_informational: test_informational_selector(),
                http2_test_observations: test_h2_observations(),
                handshakes_max: 4,
                ..
            },
            executor: silly::ExecutorOptions {
                serialized_name: "hints",
                lanes: 1,
                outstanding_per_owner: if test_informational_selector() == silly::SendInformational.All {
                    1
                } else {
                    8
                },
                ..
            },
            ..
        }, listener.descriptor, wake.reader, 0, http2_executor_worker, http2_lane);
    silly_transport::close(wake.writer);
    return result;
}

fn run_http2(argv: u8[:][:]) {
    assert(argv.len == 3 || argv.len == 5);
    let port = parse_port(argv[2]);
    let secure = argv.len == 5;
    let context = if secure {
        silly_tls::prepare(argv[3], argv[4])
    } else {
        silly_tls::Context {
        }
    };
    assert(!secure || context.handle != 0);
    var signals = silly::SignalAdapter {
    };
    if h2_test_drain_mode() != 0 {
        signals = silly::install_shutdown_signals();
        assert(signals.ok);
    }
    let protocols: silly::ListenerProtocols = if argv[1] == "http2-test-h1" {
        silly::ListenerProtocols.Http1
    } else {
        silly::ListenerProtocols.Http1AndHttp2 {
            tls_provider: if secure {
                silly_tls::dispatch_http2()
            } else {
                0
            },
            allow_h2c_upgrade: h2_test_upgrade_enabled(),
            limits: test_http2_limits(),
        }
    };
    let result = run_http2_mode(argv[1], port, protocols, context, signals.token);
    if signals.ok {
        assert(silly::uninstall_shutdown_signals(signals));
    }
    if secure {
        silly_tls::free_context(context);
    }
    if !result.ok {
        exit(1);
    }
}

fn run_http2_mode(mode: u8[:], port: i32, protocols: silly::ListenerProtocols,
    context: silly_tls::Context, signal_token: i64) -> silly::ServerResult {
    return if mode == "http2-stream" {
        var app = silly::NoState {
        };
        silly::serve<Route, silly::NoState, StreamState>(silly::ServerOptions {
                send_informational: test_informational_selector(),
                protocols: protocols,
                http2_test_observations: test_h2_observations(),
                tls_context: context.handle,
                port: port,
                handshakes_max: 4,
                poll_timeout_ms: 1000,
                ..
            }, app, http2_stream_routes, http2_stream_handle, http2_stream_step, lifecycle_tls)
    } else if mode == "http2-runtime-executor" {
        run_http2_executor(port, protocols, context, signal_token)
    } else if mode == "http2-runtime" {
        var runtime = silly::RuntimeOptions {
            signal_token: signal_token,
            listener_protocols: [protocols, silly::ListenerProtocols.Http1, silly::ListenerProtocols.Http1,
                silly::ListenerProtocols.Http1],
            listener_tls_context: [context.handle, 0, 0, 0],
            worker: silly::WorkerOptions {
                send_informational: test_informational_selector(),
                http2_test_observations: test_h2_observations(),
                handshakes_max: 4,
                ..
            },
            ..
        };
        var budget_mode: u8[>..] = [];
        env("SILLY_H2_TEST_LIMITS", budget_mode);
        if budget_mode == "6" || budget_mode == "7" {
            var options = silly::worker_server_options(runtime.worker);
            options.listener_protocols = runtime.listener_protocols;
            options.server_timing_enabled = test_server_timing_enabled();
            let required = silly::server_required_buffer_bytes(options);
            assert(required.ok);
            runtime.worker.buffer_bytes_max = required.bytes;
            runtime.buffer_bytes_max = required.bytes - (if budget_mode == "6" {
                    1
                } else {
                    0
                });
        }
        silly::serve_runtime("127.0.0.1", port, runtime, 0, http2_worker)
    } else {
        run_http2_direct(port, protocols, context, signal_token)
    };
}

fn run_http2_direct(port: i32, protocols: silly::ListenerProtocols,
    context: silly_tls::Context, signal_token: i64 = 0) -> silly::ServerResult {
    var options = silly::ServerOptions {
        send_informational: test_informational_selector(),
        protocols: protocols,
        http2_test_observations: test_h2_observations(),
        tls_context: context.handle,
        port: port,
        handshakes_max: 4,
        poll_timeout_ms: 1000,
        ..
    };
    if h2_test_short_upgrade() {
        options.work_bytes_per_turn = 24;
    }
    var small: u8[>..] = [];
    if env("SILLY_TEST_TIMING_SMALL", small) && small == "1" {
        options.connections_max = 4;
        options.accepts_per_turn = 4;

        options.response_head_bytes_max = 16 * 1024;
        options.limits.head_bytes_max = 16 * 1024;
        options.limits.body_bytes_max = 64 * 1024;
        options.limits.output_bytes_max = 64 * 1024;
        options.server_timing_enabled = test_server_timing_enabled();
        let required = silly::server_required_buffer_bytes(options);
        assert(required.ok);
        options.buffer_bytes_max = required.bytes;
    }
    var budget_mode: u8[>..] = [];
    env("SILLY_H2_TEST_LIMITS", budget_mode);
    if budget_mode == "6" || budget_mode == "7" {
        options.server_timing_enabled = test_server_timing_enabled();
        let required = silly::server_required_buffer_bytes(options);
        assert(required.ok);
        options.buffer_bytes_max = required.bytes;
        if budget_mode == "6" {
            options.buffer_bytes_max -= 1;
        }
    }
    if signal_token != 0 {
        return run_http2_direct_signal(options, signal_token);
    }
    return silly::serve<Route>(options, http2_routes, http2_handle);
}

fn run_http2_shared(argv: u8[:][:]) {
    assert(argv.len == 6);
    let h2_port = parse_port(argv[2]);
    let h1_port = parse_port(argv[5]);
    let context = silly_tls::prepare(argv[3], argv[4]);
    assert(context.handle != 0);
    var h2 = silly_transport::listen("127.0.0.1", h2_port, 128);
    var h1 = silly_transport::listen("127.0.0.1", h1_port, 128);
    var wake = silly_transport::wake_pair();
    assert(h2.status == silly_transport::IoStatus.Ready);
    assert(h1.status == silly_transport::IoStatus.Ready);
    assert(wake.status == silly_transport::IoStatus.Ready);
    var listeners: silly_transport::Descriptor[2] = [h2.descriptor, h1.descriptor];
    var mode: u8[>..] = [];
    env("SILLY_H2_TEST_LIMITS", mode);
    let mixed = mode == "4";
    let second: silly::ListenerProtocols = if mixed {
        silly::ListenerProtocols.Http1AndHttp2 {
            tls_provider: silly_tls::dispatch_http2(),
            limits: silly::Http2Limits {
                max_streams: 4,
                input_window_bytes: 32768,
                ..
            },
        }
    } else {
        silly::ListenerProtocols.Http1
    };
    let result = silly::run_runtime_listeners(silly::RuntimeOptions {
            listener_protocols: [silly::ListenerProtocols.Http1AndHttp2 {
                tls_provider: silly_tls::dispatch_http2()
            },
            second, silly::ListenerProtocols.Http1, silly::ListenerProtocols.Http1],
            listener_tls_provider: [0, if mixed {
                0
            } else {
                silly_tls::dispatch()
            }, 0, 0],
            listener_tls_context: [context.handle, context.handle, 0, 0],
            worker: silly::WorkerOptions {
                send_informational: test_informational_selector(),
                http2_test_observations: test_h2_observations(),
                handshakes_max: 4,
                ..
            },
            ..
        }, listeners, wake.reader, 0, http2_worker);
    silly_transport::close(wake.writer);
    silly_tls::free_context(context);
    if !result.ok {
        exit(1);
    }
}

thread_fn test_direct_signal(token: i64, wake: i32) {
    let fds: i32[1] = [-1];
    let interests: i32[1] = [0];
    var events: i32[1] = [0];
    while !silly::shutdown_signal_requested(token) {
        silly_transport::poll(fds, interests, events, 20);
    }
    silly_transport::notify(silly_transport::Descriptor {
            fd: wake
        });
}

fn run_http2_direct_signal(options: silly::ServerOptions, signal_token: i64) -> silly::ServerResult {
    var entries: silly::RouteEntry<Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        limits: options.route_limits,
        ..
    };
    http2_routes(router);
    let plan = silly::prepare(router);
    var listener = silly_transport::listen("127.0.0.1", options.port, 128);
    var wake = silly_transport::wake_pair();
    assert(listener.status == silly_transport::IoStatus.Ready);
    assert(wake.status == silly_transport::IoStatus.Ready);
    let monitor = thread_spawn(test_direct_signal, signal_token, wake.writer.fd);
    let result = silly::run_prepared_server(options, listener.descriptor, wake.reader, plan, http2_handle);
    if result.ok {
        assert(thread_wait(monitor));
    }
    silly_transport::close(wake.writer);
    return result;
}

fn test_server_timing_enabled() -> bool {
    var enabled: u8[>..] = [];
    return env("SILLY_TEST_SERVER_TIMING", enabled) && enabled == "1";
}

fn test_server_timing_routes(router: silly::Router<Route>&) {
    if !test_server_timing_enabled() {
        return;
    }
    router.server_timing(silly::ServerTiming.On);
    router.get("/timing-hint-trailers", Route.Service);
    router.get("/timing-fragmented-trailer", Route.Health);
    router.scope("/timing-enforce") {
        group =>
        group.server_timing(silly::ServerTiming.Enforce);
        group.get("", Route.Health);
        group.get("/empty", Route.Health);
        group.head("", Route.Health);
        group.get("/204", Route.Health);
        group.get("/205", Route.Health);
        group.get("/304", Route.Health);
    };
    router.scope("/timing-off") {
        group =>
        group.server_timing(silly::ServerTiming.Off);
        group.get("", Route.Health);
    };
    var host_mode: u8[>..] = [];
    if env("SILLY_TEST_TIMING_HOST", host_mode) && host_mode == "1" {
        router.alias("localhost");
        router.alias("127.0.0.1");
        router.host("timed") {
            api =>
            api.alias("timed.silly.test");
            api.error_policy(7);
            api.server_timing(silly::ServerTiming.Enforce);
            api.request_errors(silly::RequestErrorLog.Off);
            api.cors(silly::CorsPolicy {
                    origin: "https://client.test",
                    ..
                });
            api.policy = silly::RoutePolicy {
                method_not_allowed: true,
                ..
            };
            api.get("/ok", Route.Health);
            api.post("/tiny", Route.CreateWorkspace, silly::RouteOptions {
                    body_bytes_max: 1,
                    ..
                });
            api.scope("/quiet") {
                quiet =>
                quiet.server_timing(silly::ServerTiming.Off);
                quiet.get("", Route.Health);
            };
        };
    }
}
