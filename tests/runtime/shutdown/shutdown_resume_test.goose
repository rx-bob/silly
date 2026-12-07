namespace shutdown_resume_test;

import examples from "../../../examples";
import quill from "../../../vendors/quill";
import shutdown_socket from "../shutdown_socket";
import silly from "../../..";
import test_helpers from "../../support/shared";

import std;

import examples.promptnook_contract.adapters;
import examples.promptnook_contract.native_bindings;
import test_helpers.web.body_socket_fixture;
import test_helpers.web.connection_socket_fixture;
import test_helpers.web.native_control;

struct PendingClients {
    queued: silly_transport::Descriptor,
    partial: silly_transport::Descriptor,
    idle: silly_transport::Descriptor,
}

fn run(borrowed: bool = false) {
    let path = str("/tmp/silly-resume-", clock_ns(), ".log");
    var logger = quill::new(quill::Config {
            output: quill::Output.File {
                path: path,
            },
            async: true,
            ..
        });
    let selection: silly::ServerLog = if borrowed {
        silly::ServerLog.Borrowed {
            logger: logger,
        }
    } else {
        silly::ServerLog.Configured
    };
    var running = shutdown_socket::start(0, selection);
    assert(native_control::native_test_arm(1) == 0);
    var client = body_socket::connect(running.port);
    body_socket::send_bytes(client, connection_socket::request("GET", "/blocking"));
    assert(native_control::native_test_wait(10000) == 0);
    var pending_clients = queue_and_partial(running.port);
    assert(silly_transport::notify(running.wake).status == silly_transport::IoStatus.Ready);
    let returned = shutdown_socket::returned(running);
    assert(!returned.ok);
    assert(returned.error == silly::ServerError.IncompleteDrain);
    assert(returned.drain == silly::DrainStatus.Incomplete);
    assert(returned.pending.active);
    assert(returned.pending.owned_log == !borrowed);
    assert(returned.pending.logger.sink != 0);
    quill::info(returned.pending.logger, "pending logger still live");
    connection_socket::closed(client);
    connection_socket::closed(pending_clients.queued);
    connection_socket::closed(pending_clients.partial);
    connection_socket::closed(pending_clients.idle);
    shutdown_socket::resource_open(running.foreign);
    assert(native_control::native_test_metric(1) == 0);
    pending_restart_refused();
    var pending = returned.pending;
    var stale = pending;
    let again = silly::resume_shutdown(pending, 10);
    assert(!pending.active);
    assert(again.error == silly::ServerError.IncompleteDrain);
    assert(again.drain == silly::DrainStatus.Incomplete);
    assert(again.pending.active);
    let rejected = silly::resume_shutdown(stale, 10);
    assert(rejected.error == silly::ServerError.InvalidShutdownHandle);
    quill::info(again.pending.logger, "logger survives stale handle");
    shutdown_socket::resource_open(running.foreign);
    assert(native_control::native_test_release() == 0);
    var final_handle = again.pending;
    let done = silly::resume_shutdown(final_handle, 10000);
    assert(!final_handle.active);
    assert(done.ok);
    assert(done.drain == silly::DrainStatus.Complete);
    assert(!done.pending.active);
    quill::info(logger, "borrowed logger usable after runtime");
    quill::close(logger);
    verify_borrowed_log(borrowed, path);
    shutdown_socket::stopped();
    shutdown_socket::close_peer(running.foreign);
    assert(native_control::native_test_metric(3) == 1);
    assert(native_control::native_test_metric(4) == 1);
    silly_transport::close(client);
    silly_transport::close(pending_clients.queued);
    silly_transport::close(pending_clients.partial);
    silly_transport::close(pending_clients.idle);
    silly_transport::close(running.wake);
}

fn verify_borrowed_log(borrowed: bool, path: u8[:]) {
    if borrowed {
        var records: u8[>..] = [];
        assert(read_file(path, records));
        assert(find(records, "pending logger still live") >= 0);
        assert(find(records, "logger survives stale handle") >= 0);
        assert(find(records, "borrowed logger usable after runtime") >= 0);
    }
    delete_file(path);
}

fn queue_and_partial(port: i32) -> PendingClients {
    var first = body_socket::connect(port);
    var second = body_socket::connect(port);
    body_socket::send_bytes(first, connection_socket::request("GET", "/blocking"));
    body_socket::send_bytes(second, connection_socket::request("GET", "/blocking"));

    let fds: i32[2] = [first.fd, second.fd];
    let interests: i32[2] = [silly_transport::READ; 2];
    var events: i32[2] = [0; 2];
    assert(silly_transport::poll(fds, interests, events, 1000).status == silly_transport::IoStatus.Ready);
    assert(events[0] != 0 || events[1] != 0);
    var refused = if events[0] != 0 {
        first
    } else {
        second
    };
    let queued = if events[0] != 0 {
        second
    } else {
        first
    };
    connection_socket::exact(connection_socket::receive(refused), 1, 503, "");
    silly_transport::close(refused);
    var partial = body_socket::connect(port);
    body_socket::send_bytes(partial, "GET /inline HTTP/1.1\r\nHost:");
    let idle = body_socket::connect(port);
    return PendingClients {
        queued: queued,
        partial: partial,
        idle: idle,
    };
}

fn pending_restart_refused() {
    var listener = silly_transport::listen("127.0.0.1", 0, 4);
    assert(listener.status == silly_transport::IoStatus.Ready);
    var wake = silly_transport::wake_pair();
    assert(wake.status == silly_transport::IoStatus.Ready);
    let result = silly::run_runtime_with_executor(shutdown_socket::options(50), listener.descriptor, wake.reader,
        0, shutdown_socket::io_worker, shutdown_socket::lane_worker);
    listener.descriptor.fd = -1;
    wake.reader.fd = -1;
    assert(!result.ok);
    assert(result.error == silly::ServerError.ShutdownBusy);
    assert(!result.pending.active);
    let extra, restarted = qpoll<shutdown_socket::Started>();
    assert(!restarted);
    silly_transport::close(wake.writer);
}

fn graceful_before_deadline() {
    var running = shutdown_socket::start(2);
    assert(native_control::native_test_arm(1) == 0);
    var client = body_socket::connect(running.port);
    body_socket::send_bytes(client, connection_socket::request("GET", "/blocking"));
    assert(native_control::native_test_wait(10000) == 0);
    assert(silly_transport::notify(running.wake).status == silly_transport::IoStatus.Ready);
    assert(native_control::native_test_release() == 0);
    let returned = shutdown_socket::returned(running);
    assert(returned.ok);
    assert(returned.drain == silly::DrainStatus.Complete);
    assert(!returned.pending.active);
    connection_socket::exact(body_socket::receive_closed(client), 1, 200, "listener:0:377");
    shutdown_socket::stopped();
    shutdown_socket::close_peer(running.foreign);
    assert(native_control::native_test_metric(4) == 1);
    silly_transport::close(client);
    silly_transport::close(running.wake);
}

fn deferred_error_log() {
    let path = str("/tmp/silly-resume-errors-", clock_ns(), ".log");
    let regular_path = str("/tmp/silly-resume-access-", clock_ns(), ".log");
    var errors = quill::new(quill::Config {
            output: quill::Output.File {
                path: path,
            },
            ..
        });
    var regular = quill::new(quill::Config {
            output: quill::Output.File {
                path: regular_path,
            },
            ..
        });
    var running = shutdown_socket::start(3, silly::ServerLog.Borrowed {
            logger: regular,
        },
        silly::ErrorLog.Borrowed {
            logger: errors,
        });
    assert(native_control::native_test_arm(1) == 0);
    var client = body_socket::connect(running.port);
    body_socket::send_bytes(client, connection_socket::request("GET", "/blocking"));
    assert(native_control::native_test_wait(10000) == 0);
    assert(silly_transport::notify(running.wake).status == silly_transport::IoStatus.Ready);
    let returned = shutdown_socket::returned(running);
    assert(returned.error == silly::ServerError.IncompleteDrain);
    assert(returned.pending.error_logger.fd == errors.fd);
    quill::info(errors, "pending error destination live");
    var records: u8[>..] = [];
    assert(read_file(path, records));
    assert(find(records, "server failure") < 0);
    assert(find(records, "request failure") < 0);
    assert(native_control::native_test_release() == 0);
    var pending = returned.pending;
    let final = silly::resume_shutdown(pending, 10000);
    assert(final.error == silly::ServerError.Hook);
    assert(final.stage == silly::ServerStage.Shutdown);
    assert(final.drain == silly::DrainStatus.Complete);
    quill::info(errors, "caller final write");
    quill::close(errors);
    quill::close(regular);
    records.clear();
    assert(read_file(path, records));
    assert(find(records, "request failure") < 0);
    assert(find(records, "reason=hook") >= 0);
    assert(find(records, "phase=shutdown") >= 0);
    assert(find(records, "caller final write") >= 0);
    let first = find(records, "server failure");
    assert(first >= 0);
    assert(find(records[first + 1..], "server failure") < 0);
    records.clear();
    assert(read_file(regular_path, records));
    assert(find(records, "server failure") < 0);
    assert(find(records, "http route") >= 0);
    shutdown_socket::stopped();
    shutdown_socket::close_peer(running.foreign);
    silly_transport::close(client);
    silly_transport::close(running.wake);
    delete_file(path);
    delete_file(regular_path);
}

fn::main() {
    shutdown_resume_test::run();
    shutdown_resume_test::graceful_before_deadline();

    shutdown_resume_test::run(true);
    shutdown_resume_test::deferred_error_log();
    print("bounded incomplete shutdown retains native ownership until resumed drain completes");
}
