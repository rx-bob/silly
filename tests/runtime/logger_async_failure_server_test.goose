// A failed async sink must not block HTTP or fall back to per-request synchronous output.
namespace logger_async_failure_server_test;

import quill from "../../vendors/quill";
import silly from "../../";

import std;

import.body_socket_fixture;
import.connection_socket_fixture;

struct Stopped {
    ok: bool
}

fn fail_sink(logger: quill::Logger&, config: quill::Config) -> i64 {
    return 0;
}

fn handle(ctx: silly::BufferedContext&) {
    assert(silly::begin_response(ctx.response, 200) == silly::ResponseError.None);
    assert(silly::append_body(ctx.response, "ok") == silly::ResponseError.None);
    silly::prepare_response(ctx.response);
}

thread_fn serve(listener: i32, wake: i32) {
    var options = silly::ServerOptions {
        ..
    };
    assert(silly::resolve_server_log_with(options, fail_sink));
    assert(options.resolved_logger.cfg.level == quill::OFF);
    let result = silly::run_server(options, silly_transport::Descriptor {
            fd: listener
        },
        silly_transport::Descriptor {
            fd: wake
        }, handle);
    quill::close(options.resolved_logger);
    assert(qput(Stopped {
            ok: result.ok
        }));
}

fn::main() {
    qlimit<logger_async_failure_server_test::Stopped>(1);
    var listener = silly_transport::listen("127.0.0.1", 0, 8);
    assert(listener.status == silly_transport::IoStatus.Ready);
    let port = silly_transport::local_port(listener.descriptor);
    assert(port.status == silly_transport::IoStatus.Ready);
    var wake = silly_transport::wake_pair();
    assert(wake.status == silly_transport::IoStatus.Ready);
    let thread = thread_spawn(logger_async_failure_server_test::serve, listener.descriptor.fd, wake.reader.fd);
    listener.descriptor.fd = -1;
    wake.reader.fd = -1;
    var client = body_socket::connect(port.count as i32);
    body_socket::send_bytes(client, connection_socket::request("GET", "/", 1, "Connection: close\r\n"));
    connection_socket::exact(body_socket::receive_closed(client), 1, 200, "ok");
    silly_transport::close(client);
    assert(silly_transport::notify(wake.writer).status == silly_transport::IoStatus.Ready);
    let stopped, present = qget<logger_async_failure_server_test::Stopped>(10000);
    assert(present);
    assert(stopped.ok);
    assert(thread_wait(thread));
    silly_transport::close(wake.writer);
}
