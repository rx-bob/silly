namespace standalone;

import client from "../../packages/client";
import quill from "../../vendors/quill";
import silly from "../..";

import os;
import std;

import activation;
import backends.handler;
import backends.resources;
import backends.transfer;
import client.proxy_step;
import client.proxy_types;
import crash_report;
import http3.runtime;
import managed.supervisor;
import ocsp.updater;
import pid_file;
import prepare;
import privilege;
import privilege_gate;
import shutdown;
import silly.src.files.static.static_extensions;
import site;

fn worker_error(path: const u8[:], message: const u8[:], code: i32 = 0) {
    write_stderr(str(path, ": ", message, " (system error ", code, ")\n"));
}

fn finish_executor(executor: silly::FileExecutor&) -> bool {
    let stopped = silly::stop_file_executor(executor);
    if !stopped.ok {
        return false;
    }
    var result = silly::finish_file_executor(executor);
    while !result.complete && result.error == 0 {
        sleep_ms(1);
        result = silly::finish_file_executor(executor);
    }
    return result.complete;
}

fn startup_site(path: const u8[:], prepared: PreparedSite&, plan: silly::RoutePlan<Route>,
    check_only: bool, token: i64) -> bool {
        var activation = SiteActivation {
        };
        var control = silly_transport::Descriptor {
        };
        return startup_generation(path, prepared, plan, WorkerStartup {
            check_only: check_only,
            token: token
        },
            activation, control);
    }

fn managed_worker(path: const u8[:], prepared: PreparedSite&, plan: silly::RoutePlan<Route>,
    activation: SiteActivation&, control: silly_transport::Descriptor&) -> bool {
        var ok = false;
        if control.fd >= 0 {
            ok = startup_generation(path, prepared, plan, WorkerStartup {
            }, activation, control);
        }
        if control.fd >= 0 {
            let closed = silly_transport::close(control);
            ok = ok && closed.status == silly_transport::IoStatus.Ready;
        }
        let released = release_site(path, prepared, activation);
        return ok && released;
    }

struct WorkerStartup {
    check_only: bool = false,
    token: i64 = 0,
}

fn startup_generation(path: const u8[:], prepared: PreparedSite&, plan: silly::RoutePlan<Route>,
    startup: WorkerStartup, activation: SiteActivation&, control: silly_transport::Descriptor&) -> bool {
        let managed = control.fd >= 0;
        var identity = ServiceIdentity {
        };
        var gate = PrivilegeGate {
        };
        fn step(stage: PrivilegeStage) -> bool {
            match stage {
                Select => {
                    return select_identity(path, prepared, identity);
                },
                Bind => {
                    if managed {
                        return activation.ready && site_options_valid_for_listeners(prepared, activation.listeners.len);
                    }
                    activation = activate_site(path, prepared, startup.check_only);
                    return activation.ready;
                },
                Runtime => {
                    if managed {
                        return run_reported_worker(path, prepared, plan, activation, startup.token, control);
                    }
                    return run_process_worker(path, prepared, plan, activation, startup.token);
                },
                Release => {
                    return managed || release_site(path, prepared, activation);
                },
                _ => {
                    return apply_privilege_stage(path, prepared, identity, stage);
                },
            }
        }
        return privilege_gate(gate, startup.check_only, step);
    }

fn worker(path: const u8[:], prepared: PreparedSite&, plan: silly::RoutePlan<Route>) -> bool {
    var signals = silly::install_shutdown_signals();
    if !signals.ok {
        worker_error(path, "signal installation failed", signals.error);
        return false;
    }
    let served = startup_site(path, prepared, plan, false, signals.token);
    let uninstalled = silly::uninstall_shutdown_signals(signals);
    if !uninstalled {
        worker_error(path, "signal uninstall failed", signals.error);
    }
    return served && uninstalled;
}

fn run_process_worker(path: const u8[:], prepared: PreparedSite&, plan: silly::RoutePlan<Route>,
    activation: SiteActivation&, token: i64) -> bool {
        var lease = PidLease {
        };
        fn acquire(lease: PidLease&) -> i64 {
            let error = acquire_pid(lease, prepared.pid_path);
            if error != 0 {
                privilege_error(path, prepared.pid_origin, "pid-file: acquisition failed", error);
            }
            return error;
        }

        var control = silly_transport::Descriptor {
        };

        fn serve() -> bool {
            return run_reported_worker(path, prepared, plan, activation, token, control);
        }
        let result = pid_lifecycle(lease, silly::shutdown_signal_requested(token), acquire, serve, retire_pid);
        if !result.retired {
            privilege_error(path, prepared.pid_origin, "pid-file: retirement failed", 0);
        }
        return result.served && result.retired;
    }

fn run_reported_worker(path: const u8[:], prepared: PreparedSite&, plan: silly::RoutePlan<Route>,
    activation: SiteActivation&, token: i64, control: silly_transport::Descriptor&) -> bool {
        if silly::shutdown_signal_requested(token) {
            return true;
        }
        var report = start_crash_reporter(prepared.crash_path, prepared.crash_path.len == 0, prepared.crash_wait);
        if report.error != 0 {
            let message = if report.reporter.active {
                "crash-handler: helper startup failed; using raw stderr"
            } else {
                "crash-handler: fatal signal installation failed"
            };
            privilege_error(path, prepared.crash_origin, message, report.error);
        }
        var served = false;
        if report.reporter.active {
            served = if silly::shutdown_signal_requested(token) {
                true
            } else {
                run_worker(path, prepared, plan, activation, token, control)
            };
        }
        let stopped = stop_crash_reporter(report.reporter);
        if !stopped {
            privilege_error(path, prepared.crash_origin, "crash-handler: retirement failed", 0);
        }
        return served && stopped;
    }

fn run_worker(path: const u8[:], prepared: PreparedSite&, plan: silly::RoutePlan<Route>,
    activation: SiteActivation&, token: i64, control: silly_transport::Descriptor&) -> bool {
        var started = silly::start_file_executor(prepared.executor_options);
        if !started.ok {
            worker_error(path, "file executor startup failed", started.error);
            return false;
        }
        for index in prepared.app.mounts.len {
            prepared.app.mounts[index].executor = started.executor;
        }
        if !start_proxy_client(prepared) {
            worker_error(path, "backend client startup failed");
            finish_executor(started.executor);
            return false;
        }
        if prepared.ocsp_count == 0 && prepared.ocsp_gate.fd >= 0 {
            managed_send(prepared.ocsp_gate, 'N');
            silly_transport::close(prepared.ocsp_gate);
        }
        let served = if prepared.ocsp_count > 0 {
            run_ocsp_worker(path, prepared, plan, activation, token, control)
        } else {
            serve_worker(path, prepared, plan, activation, token, control)
        };
        let client_finished = finish_proxy_client(prepared.app);
        let finished = finish_executor(started.executor);
        if !finished {
            worker_error(path, "file executor shutdown failed");
        }
        return served && finished && client_finished;
    }

fn serve_worker(path: const u8[:], prepared: PreparedSite&, plan: silly::RoutePlan<Route>,
    activation: SiteActivation&, token: i64, control: silly_transport::Descriptor&) -> bool {
        return if control.fd >= 0 {
            let channel = control;
            control.fd = -1;
            serve_site(path, prepared, plan, activation, channel, true)
        } else {
            with_signals(path, prepared, plan, activation, token)
        };
    }

fn run_ocsp_worker(path: const u8[:], prepared: PreparedSite&, plan: silly::RoutePlan<Route>,
    activation: SiteActivation&, token: i64, control: silly_transport::Descriptor&) -> bool {
        var program: u8[..4096] = [];
        var builtin = false;
        for settings in prepared.ocsp_policies {
            builtin = builtin || (settings.interval_seconds > 0 && settings.command.len == 0);
        }
        if builtin {
            var entry: u8[4096] = [0; 4096];
            let argv = args();
            let length = silly_managed_entry(argv[0], entry);
            if length <= 0 {
                worker_error(path, "OCSP updater entry resolution failed");
                return false;
            }
            program.append(entry[..length]);
        }
        var stop = silly_transport::wake_pair();
        if stop.status != silly_transport::IoStatus.Ready {
            return false;
        }
        let gate_fd = prepared.ocsp_gate.fd;
        prepared.ocsp_gate.fd = -1;
        let coordinator = thread_spawn(ocsp_coordinator, prepared.tls_context.handle, prepared.ocsp_count,
            prepared.ocsp_updaters, prepared.ocsp_policies, stop.reader.fd, gate_fd, program);
        let served = serve_worker(path, prepared, plan, activation, token, control);
        let closed = silly_transport::close(stop.writer);
        let joined = thread_wait(coordinator);
        return served && joined && closed.status == silly_transport::IoStatus.Ready;
    }

fn with_signals(path: const u8[:], prepared: PreparedSite&, plan: silly::RoutePlan<Route>,
    activation: SiteActivation&, token: i64) -> bool {
        var wake = silly_transport::wake_pair();
        if wake.status != silly_transport::IoStatus.Ready {
            worker_error(path, "wake pair failed", wake.error);
            return false;
        }
        var stop = silly_transport::wake_pair();
        if stop.status != silly_transport::IoStatus.Ready {
            worker_error(path, "coordinator pair failed", stop.error);
            let reader_closed = silly_transport::close(wake.reader);
            let writer_closed = silly_transport::close(wake.writer);
            if reader_closed.status != silly_transport::IoStatus.Ready
                || writer_closed.status != silly_transport::IoStatus.Ready {
                    worker_error(path, "wake pair cleanup failed");
            }
            return false;
        }
        qlimit<WatchResult>(1);
        let watcher = thread_spawn(watch_shutdown, token, stop.reader.fd, wake.writer.fd);
        let served = serve_site(path, prepared, plan, activation, wake.reader);
        let stopped = silly_transport::close(stop.writer);
        let joined = thread_wait(watcher);
        let report, received = qpoll<WatchResult>();
        let closed = stopped.status == silly_transport::IoStatus.Ready;
        if !closed || !joined || !received || !report.ok {
            worker_error(path, "shutdown coordinator failed");
            return false;
        }
        return served;
    }

fn start_quic_worker(path: const u8[:], prepared: PreparedSite&, quic_rt: QuicRuntime&,
    quic_stop_reader: silly_transport::Descriptor&, quic_stop_writer: silly_transport::Descriptor&) -> bool {
        quic_rt = quic_runtime_start(path, prepared);
        if !quic_rt.active {
            return false;
        }
        let quic_stop = silly_transport::wake_pair();
        if quic_stop.status != silly_transport::IoStatus.Ready {
            quic_runtime_stop(quic_rt);
            worker_error(path, "quic wake pair failed", quic_stop.error);
            return false;
        }
        quic_stop_reader = quic_stop.reader;
        quic_stop_writer = quic_stop.writer;
        return true;
    }

fn spawn_quic_runtime_thread(quic_rt: QuicRuntime, stop_fd: i64, prepared: PreparedSite&) -> i64 {
    let retry_flag = if prepared.http3.retry {
        1
    } else {
        0
    };
    let max_handshakes = min(prepared.http3.max_concurrent_handshakes, prepared.max_connections);
    let policy = quic_build_handshake_policy(
        retry_flag,
        prepared.http3.amp_limit,
        prepared.http3.handshake_timeout_rtt_multiplier,
        prepared.http3.max_initial_handshake_packets,
        max_handshakes,
        prepared.http3.retry_token_lifetime_ms,
    );
    let cfg = QuicLoopConfig {
        udp_fd: quic_rt.udp_fd,
        provider_handle: quic_rt.provider.handle,
        stop_fd: stop_fd,
        policy: policy,
        idle_timeout_ms: prepared.http3.idle_timeout_ms,
        max_conns: prepared.max_connections,
    };
    return thread_spawn(quic_runtime_loop, cfg);
}

fn serve_site(path: const u8[:], prepared: PreparedSite&, plan: silly::RoutePlan<Route>,
    activation: SiteActivation&, wake: silly_transport::Descriptor, managed: bool = false) -> bool {
        var quic_rt = QuicRuntime {
        };
        var quic_stop_reader = silly_transport::Descriptor {
        };
        var quic_stop_writer = silly_transport::Descriptor {
        };
        var quic_thread_active = false;
        if prepared.quic_enabled {
            if !start_quic_worker(path, prepared, quic_rt, quic_stop_reader, quic_stop_writer) {
                return false;
            }
            quic_thread_active = true;
        }
        let quic_thread = if quic_thread_active {
            spawn_quic_runtime_thread(quic_rt, quic_stop_reader.fd, prepared)
        } else {
            0
        };
        let options = site_options(prepared, quic_rt.port);
        fn site_media(state: silly::StaticTransfer&) {
            if state.mount.extension_count == 0 {
                silly::default_static_media(state);
                return;
            }
            let start = state.mount.extension_start;
            silly::append_static_media(state.transfer.content_type,
                prepared.extensions[start..start + state.mount.extension_count], state.path);
        }

        fn site_file_step(state: silly::StaticTransfer&, event: silly::StreamEvent,
            out: silly::ChunkWriter&) -> silly::StreamStep {
                return silly::static_file_step_with_media(state, event, out,
                    silly::default_file_validator, silly::default_static_policy, site_media);
            }
        let result = if prepared.app.pools.len == 0 {
            silly::run_controlled_stream_server_set<Route, SiteApp, silly::StaticTransfer>(
                options, activation.listeners, wake, managed, plan, prepared.app,
                handle_site, site_file_step, site_lifecycle)
        } else if prepared.app.mounts.len == 0 {
            silly::run_controlled_stream_server_set<Route, SiteApp, silly_client::ProxyTransfer>(
                options, activation.listeners, wake, managed, plan, prepared.app,
                handle_pool_site, silly_client::proxy_step, site_lifecycle)
        } else {
            fn mixed_step(
                state: SiteTransfer&,
                event: silly::StreamEvent,
                out: silly::ChunkWriter&,
            ) -> silly::StreamStep {
                if state.proxy {
                    return silly_client::proxy_step(state.upstream, event, out);
                }
                return site_file_step(state.file, event, out);
            }
            silly::run_controlled_stream_server_set<Route, SiteApp, SiteTransfer>(
                options, activation.listeners, wake, managed, plan, prepared.app,
                handle_mixed_site, mixed_step, site_lifecycle)
        };
        if quic_thread_active {
            let _ = silly_transport::close(quic_stop_writer);
            let _ = thread_wait(quic_thread);
            let _ = silly_transport::close(quic_stop_reader);
            quic_runtime_stop(quic_rt);
        }
        if !result.ok {
            worker_error(path, result.message, result.system_error);
        }
        return result.ok;
    }
