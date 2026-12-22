namespace standalone;

import client from "../../packages/client";
import quill from "../../vendors/quill";
import silly from "../..";

import os;
import std;

import access_log.prepare;
import access_log.worker_access_log;
import activation;
import backends.handler;
import backends.resources;
import backends.transfer;
import client.proxy_step;
import client.proxy_types;
import crash_report;
import http3.resumption_runtime;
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
struct QuicWorkerSlot {
    rt: QuicRuntime = QuicRuntime {
    },
    stop_reader: silly_transport::Descriptor = silly_transport::Descriptor {
    },
    stop_writer: silly_transport::Descriptor = silly_transport::Descriptor {
    },
    thread: i64 = 0,
    quota: i64 = 0,
    active: bool = false,
}

fn start_quic_worker(path: const u8[:], prepared: PreparedSite&, use_reuseport: bool,
    quota: i64, slot: QuicWorkerSlot&) -> bool {
        slot.rt = quic_runtime_start(path, prepared, use_reuseport, quota);
        if !slot.rt.active {
            return false;
        }
        let quic_stop = silly_transport::wake_pair();
        if quic_stop.status != silly_transport::IoStatus.Ready {
            quic_runtime_stop(slot.rt);
            worker_error(path, "quic wake pair failed", quic_stop.error);
            return false;
        }
        slot.stop_reader = quic_stop.reader;
        slot.stop_writer = quic_stop.writer;
        slot.quota = quota;
        slot.active = true;
        return true;
    }

fn spawn_quic_runtime_thread(
    slot: QuicWorkerSlot,
    worker_idx: i64,
    prepared: PreparedSite&,
    seed: H3SharedTicketSeed,
    access_log: WorkerAccessLog,
) -> i64 {
    var retry_flag: i64 = 0;
    if prepared.http3.retry {
        retry_flag = 1;
    }
    let max_handshakes = min(prepared.http3.max_concurrent_handshakes, slot.quota);
    let policy = quic_build_handshake_policy(retry_flag, prepared.http3.amp_limit,
        prepared.http3.handshake_timeout_rtt_multiplier, prepared.http3.max_initial_handshake_packets,
        max_handshakes, prepared.http3.retry_token_lifetime_ms);
    let max_streams = min(prepared.http3.max_streams, http3::H3_MAX_STREAMS);
    let flow = http3::H3FlowLimits {
        max_streams_bidi: max_streams,
        input_window_size: prepared.http3.input_window_size,
        conn_window_size: http3::h3_derive_conn_window_size(max_streams, prepared.http3.input_window_size),
        max_concurrent_streaming_requests: prepared.http3.max_concurrent_streaming_requests,
        max_quic_connections: prepared.http3.max_quic_connections,
        num_quic_threads: prepared.http3.num_quic_threads,
    };
    var docroot_fd: i64 = -1;
    if prepared.app.mounts.len > 0 {
        docroot_fd = prepared.app.mounts[0].root.fd;
    }
    let cfg = QuicLoopConfig {
        udp_fd: slot.rt.udp_fd,
        provider_handle: slot.rt.provider.handle,
        stop_fd: slot.stop_reader.fd,
        policy: policy,
        idle_timeout_ms: prepared.http3.idle_timeout_ms,
        max_conns: slot.quota,
        flow: flow,
        conn_quota: slot.quota,
        graceful_shutdown_timeout_ms: prepared.http3.graceful_shutdown_timeout_ms,
        worker_idx: worker_idx,
        qpack_encoder_table_capacity: prepared.http3.qpack_encoder_table_capacity,
        qpack_decoder_table_capacity: prepared.http3.qpack_decoder_table_capacity,
        qpack_blocked_streams: prepared.http3.qpack_blocked_streams,
        docroot_fd: docroot_fd,
        docroot_path: prepared.docroot_path,
        ticket_enabled: prepared.ticket_enabled,
        allow_early_data: prepared.http3.allow_early_data,
        max_tickets: prepared.max_tickets,
        ticket_lifetime_s: prepared.tickets.lifetime_seconds,
        ticket_seed: seed,
        store_file: prepared.tickets.store_file,
        ticket_path: prepared.tickets.file_path,
        service_uid: prepared.tickets.service_uid,
        active_migration: prepared.http3.active_migration,
        key_update_packets: prepared.http3.key_update_packets,
        access_log_registry: access_log.registry,
        access_sink_ids: access_log.sink_ids,
        access_plan: 0,
        ..
    };
    return thread_spawn(quic_runtime_loop, cfg);
}

fn stop_quic_workers(workers: QuicWorkerSlot[:]) {
    for i in workers.len {
        if workers[i].active {
            let _ = silly_transport::close(workers[i].stop_writer);
        }
    }
    for i in workers.len {
        if workers[i].active {
            if workers[i].thread > 0 {
                let _ = thread_wait(workers[i].thread);
            }
            let _ = silly_transport::close(workers[i].stop_reader);
            quic_runtime_stop(workers[i].rt);
            workers[i].active = false;
        }
    }
}

fn start_quic_workers(path: const u8[:], prepared: PreparedSite&,
    workers: QuicWorkerSlot[..16]&, quic_port: i64&, access_log: WorkerAccessLog) -> bool {
        if !prepared.quic_enabled {
            return true;
        }
        let res = http3::h3_compute_worker_reservation(
            prepared.max_connections,
            prepared.http3.max_quic_connections,
            prepared.http3.num_quic_threads,
            silly_quic::reuseport_lb_supported() != 0,
        );
        let use_reuseport = res.effective_workers > 1;
        var seed = h3_resumption_worker_seed(H3ResumptionSeedSpec {
            address: prepared.address,
            port: prepared.port,
            cert_path: prepared.tls_chain_path,
            key_path: prepared.tls_key_path,
            policy: http3::Http3ResumptionPolicy {
                enabled: prepared.ticket_enabled,
                allow_early_data: prepared.http3.allow_early_data,
                max_tickets: prepared.max_tickets,
                ticket_lifetime_s: prepared.tickets.lifetime_seconds,
            },
            store_file: prepared.tickets.store_file,
            ticket_path: prepared.tickets.file_path,
            service_uid: prepared.tickets.service_uid,
        });
        for i in res.effective_workers {
            let quota = http3::h3_worker_conn_quota(i, res.effective_workers, res.quic_conn_cap);
            var slot = QuicWorkerSlot {
            };
            if !start_quic_worker(path, prepared, use_reuseport, quota, slot) {
                stop_quic_workers(workers);
                return false;
            }
            slot.thread = spawn_quic_runtime_thread(slot, i, prepared, seed, access_log);
            workers.push(slot);
        }
        h3_resumption_zero_seed(seed);
        if workers.len > 0 {
            quic_port = workers[0].rt.port;
        }
        return true;
    }

fn serve_site(path: const u8[:], prepared: PreparedSite&, plan: silly::RoutePlan<Route>,
    activation: SiteActivation&, wake: silly_transport::Descriptor, managed: bool = false) -> bool {
        var access_log = open_worker_access_log(plan);
        if access_log.registry < 0 {
            return false;
        }
        defer close_worker_access_log(access_log);
        var quic_workers: QuicWorkerSlot[..16] = [];
        var quic_port: i64 = 0;
        if !start_quic_workers(path, prepared, quic_workers, quic_port, access_log) {
            return false;
        }
        var options = site_options(prepared, quic_port);
        options.status_modules = plan.status_modules & silly::ROUTE_STATUS_MODULES_MASK;
        options.status_duration_stats = plan.status_duration_stats;
        apply_worker_access_log_options(options, access_log);
        fn site_media(state: silly::StaticTransfer&) {
            if state.mount.extension_count > 0 {
                let start = state.mount.extension_start;
                let exts = prepared.extensions[start..start + state.mount.extension_count];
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
            if state.mount.mime_map_id >= 0 {
                let span = prepared.mime_maps[state.mount.mime_map_id];
                let compiled = silly::CompiledMimeMap {
                    entries: prepared.mime_entries[span.entry_start..span.entry_start + span.entry_count],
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
            fn mixed_step(state: SiteTransfer&, event: silly::StreamEvent,
                out: silly::ChunkWriter&) -> silly::StreamStep {
                    if state.proxy {
                        return silly_client::proxy_step(state.upstream, event, out);
                    }
                    return site_file_step(state.file, event, out);
                }
            silly::run_controlled_stream_server_set<Route, SiteApp, SiteTransfer>(
                options, activation.listeners, wake, managed, plan, prepared.app,
                handle_mixed_site, mixed_step, site_lifecycle)
        };
        stop_quic_workers(quic_workers);
        if !result.ok {
            worker_error(path, result.message, result.system_error);
        }
        return result.ok;
    }
