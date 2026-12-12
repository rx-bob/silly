namespace tunnel_half_close_shutdown_test;

import quill from "../../vendors/quill";
import silly from "../..";

import std;

type Context = silly::Context<silly::NoState, silly::NoStream>;

struct UpstreamPort {
    port: i32,
}

struct ServerStopped {
    ok: bool,
}

struct HalfCloseDone {
    ok: bool,
    received: i64,
}

struct IdleClosed {
    ok: bool,
}

struct DrainObserved {
    us_closed: bool,
}

fn connect_ready(port: i32) -> silly_transport::Descriptor {
    var client = silly_transport::connect("127.0.0.1", port);
    if client.status == silly_transport::IoStatus.WouldBlock {
        var fds: i32[1] = [client.descriptor.fd];
        const interests: i32[1] = [silly_transport::WRITE];
        var events: i32[1] = [0];
        let ready = silly_transport::poll(fds, interests, events, 2000);
        assert(ready.status == silly_transport::IoStatus.Ready);
        assert(silly_transport::finish_connect(client.descriptor).status == silly_transport::IoStatus.Ready);
        return client.descriptor;
    }
    assert(client.status == silly_transport::IoStatus.Ready);
    return client.descriptor;
}

fn write_all(fd: silly_transport::Descriptor, data: u8[:]) {
    var offset: i64 = 0;
    while offset < data.len {
        let res = silly_transport::write_parts(fd, data[offset..], silly::EMPTY_TUNNEL_RING);
        if res.status == silly_transport::IoStatus.Ready {
            offset += res.count;
            continue;
        }
        assert(res.status == silly_transport::IoStatus.WouldBlock
            || res.status == silly_transport::IoStatus.Interrupted);
        var fds: i32[1] = [fd.fd];
        const interests: i32[1] = [silly_transport::WRITE];
        var events: i32[1] = [0];
        assert(silly_transport::poll(fds, interests, events, 5000).status == silly_transport::IoStatus.Ready);
    }
}

fn read_101_head(client: silly_transport::Descriptor) {
    var buf: u8[512] = [0; 512];
    var total: i64 = 0;
    while true {
        let res = silly_transport::read(client, buf[total..]);
        if res.status == silly_transport::IoStatus.Ready {
            total += res.count;
            if total >= 4 {
                var found = false;
                for i in total - 3 {
                    if buf[i] == '\r' && buf[i + 1] == '\n'
                        && buf[i + 2] == '\r' && buf[i + 3] == '\n' {
                        found = true;
                        break;
                    }
                }
                if found {
                    break;
                }
            }
            continue;
        }
        assert(res.status == silly_transport::IoStatus.WouldBlock
            || res.status == silly_transport::IoStatus.Interrupted);
        var fds: i32[1] = [client.fd];
        const interests: i32[1] = [silly_transport::READ];
        var events: i32[1] = [0];
        assert(silly_transport::poll(fds, interests, events, 5000).status == silly_transport::IoStatus.Ready);
    }
    assert(buf[9] == '1' && buf[10] == '0' && buf[11] == '1');
}

fn tunnel_handler(ctx: Context&) {
    let port_msg, present = qpoll<UpstreamPort>();
    assert(present);
    assert(qput(port_msg));
    let upstream = connect_ready(port_msg.port);
    assert(silly::accept_tunnel(ctx, upstream, 101) == silly::ResponseError.None);
}

thread_fn run_server_thread(listener_fd: i32, wake_fd: i32, io_timeout_ms: i64) {
    let options = silly::ServerOptions {
        response_identity: silly::ResponseIdentityOptions {
            name: "tunnel-hc-test",
            ..
        },
        port: 0,
        limits: silly::Limits {
            body_bytes_max: 64 * 1024,
            output_bytes_max: 64 * 1024,
            ..
        },
        connections_max: 4,
        buffer_bytes_max: 16 * 1024 * 1024,
        work_bytes_per_turn: 4096,
        accepts_per_turn: 4,
        poll_timeout_ms: 10,
        tunnel: silly::TunnelOptions {
            enabled: true,
            max_tunnels: 4,
            io_timeout_ms: io_timeout_ms,
        },
        ..
    };
    let result = silly::run_server(options, silly_transport::Descriptor {
            fd: listener_fd,
        },
        silly_transport::Descriptor {
            fd: wake_fd,
        }, tunnel_handler);
    assert(qput(ServerStopped {
            ok: result.ok,
        }));
}

thread_fn half_close_upstream(listener_fd: i32) {
    var listener = silly_transport::Descriptor {
        fd: listener_fd,
    };
    var fds: i32[1] = [listener.fd];
    const interests: i32[1] = [silly_transport::READ];
    var events: i32[1] = [0];
    assert(silly_transport::poll(fds, interests, events, 5000).status == silly_transport::IoStatus.Ready);
    let acc = silly_transport::accept(listener);
    assert(acc.status == silly_transport::IoStatus.Ready);
    let peer = acc.descriptor;

    // 1. Read 8 KiB until client SHUT_WR arrives as EOF
    var buf: u8[2048] = [0; 2048];
    var total: i64 = 0;
    var ok = true;
    while true {
        let res = silly_transport::read(peer, buf);
        if res.status == silly_transport::IoStatus.Ready {
            for i in res.count {
                if buf[i] != ((total + i) % 199) as u8 {
                    ok = false;
                }
            }
            total += res.count;
            continue;
        }
        if res.status == silly_transport::IoStatus.Closed {
            break;
        }
        assert(res.status == silly_transport::IoStatus.WouldBlock
            || res.status == silly_transport::IoStatus.Interrupted);
        fds[0] = peer.fd;
        assert(silly_transport::poll(fds, interests, events, 5000).status == silly_transport::IoStatus.Ready);
    }
    assert(ok && total == 8192);

    // 2. Relay 32 KiB response back after client half-close
    var resp: u8[32768] = [0; 32768];
    for i in resp.len {
        resp[i] = ((i * 7 + 3) % 251) as u8;
    }
    write_all(peer, resp);
    let _ = silly_transport::close(peer);
    let _ = silly_transport::close(listener);
    assert(qput(HalfCloseDone {
            ok: ok,
            received: total,
        }));
}

fn test_asymmetric_half_close() {
    let us_listener = silly_transport::listen("127.0.0.1", 0, 8);
    assert(us_listener.status == silly_transport::IoStatus.Ready);
    let us_port = silly_transport::local_port(us_listener.descriptor).count as i32;
    assert(qput(UpstreamPort {
            port: us_port,
        }));

    let srv_listener = silly_transport::listen("127.0.0.1", 0, 8);
    assert(srv_listener.status == silly_transport::IoStatus.Ready);
    let srv_port = silly_transport::local_port(srv_listener.descriptor).count as i32;
    let wake = silly_transport::wake_pair();
    assert(wake.status == silly_transport::IoStatus.Ready);

    let us_thread = thread_spawn(half_close_upstream, us_listener.descriptor.fd);
    let srv_thread = thread_spawn(run_server_thread, srv_listener.descriptor.fd, wake.reader.fd, 5000);

    let client = connect_ready(srv_port);
    let req = "GET /halfclose HTTP/1.1\r\nHost: localhost\r\n\r\n";
    var req_buf: u8[44] = [0; 44];
    for i in req.len {
        req_buf[i] = req[i];
    }
    write_all(client, req_buf);
    read_101_head(client);

    // Send 8 KiB then SHUT_WR
    var payload: u8[8192] = [0; 8192];
    for i in payload.len {
        payload[i] = (i % 199) as u8;
    }
    write_all(client, payload);
    assert(silly_transport::shutdown_write(client).status == silly_transport::IoStatus.Ready);

    // Read 32 KiB response until EOF
    var rbuf: u8[4096] = [0; 4096];
    var rtotal: i64 = 0;
    while true {
        let res = silly_transport::read(client, rbuf);
        if res.status == silly_transport::IoStatus.Ready {
            for i in res.count {
                assert(rbuf[i] == (((rtotal + i) * 7 + 3) % 251) as u8);
            }
            rtotal += res.count;
            continue;
        }
        if res.status == silly_transport::IoStatus.Closed {
            break;
        }
        assert(res.status == silly_transport::IoStatus.WouldBlock
            || res.status == silly_transport::IoStatus.Interrupted);
        var fds: i32[1] = [client.fd];
        const interests: i32[1] = [silly_transport::READ];
        var events: i32[1] = [0];
        assert(silly_transport::poll(fds, interests, events, 5000).status == silly_transport::IoStatus.Ready);
    }
    assert(rtotal == 32768);
    let _ = silly_transport::close(client);

    assert(thread_wait(us_thread));
    let hc, has_hc = qpoll<HalfCloseDone>();
    assert(has_hc && hc.ok && hc.received == 8192);

    var wake_byte: u8[1] = [1];
    write_all(wake.writer, wake_byte);
    let _ = silly_transport::close(wake.writer);
    assert(thread_wait(srv_thread));
    let stopped, has_stopped = qpoll<ServerStopped>();
    assert(has_stopped && stopped.ok);
    let _ = qpoll<UpstreamPort>();
}

thread_fn idle_upstream(listener_fd: i32) {
    var listener = silly_transport::Descriptor {
        fd: listener_fd,
    };
    var fds: i32[1] = [listener.fd];
    const interests: i32[1] = [silly_transport::READ];
    var events: i32[1] = [0];
    assert(silly_transport::poll(fds, interests, events, 5000).status == silly_transport::IoStatus.Ready);
    let acc = silly_transport::accept(listener);
    assert(acc.status == silly_transport::IoStatus.Ready);
    let peer = acc.descriptor;

    // Wait for server idle timeout to close peer
    var buf: u8[64] = [0; 64];
    fds[0] = peer.fd;
    let p = silly_transport::poll(fds, interests, events, 3000);
    assert(p.status == silly_transport::IoStatus.Ready);
    let res = silly_transport::read(peer, buf);
    let closed = res.status == silly_transport::IoStatus.Closed;
    let _ = silly_transport::close(peer);
    let _ = silly_transport::close(listener);
    assert(qput(IdleClosed {
            ok: closed,
        }));
}

fn test_idle_timeout_expiry() {
    let us_listener = silly_transport::listen("127.0.0.1", 0, 8);
    assert(us_listener.status == silly_transport::IoStatus.Ready);
    let us_port = silly_transport::local_port(us_listener.descriptor).count as i32;
    assert(qput(UpstreamPort {
            port: us_port,
        }));

    let srv_listener = silly_transport::listen("127.0.0.1", 0, 8);
    assert(srv_listener.status == silly_transport::IoStatus.Ready);
    let srv_port = silly_transport::local_port(srv_listener.descriptor).count as i32;
    let wake = silly_transport::wake_pair();
    assert(wake.status == silly_transport::IoStatus.Ready);

    let us_thread = thread_spawn(idle_upstream, us_listener.descriptor.fd);
    let srv_thread = thread_spawn(run_server_thread, srv_listener.descriptor.fd, wake.reader.fd, 80);

    let client = connect_ready(srv_port);
    let req = "GET /idle HTTP/1.1\r\nHost: localhost\r\n\r\n";
    var req_buf: u8[39] = [0; 39];
    for i in req.len {
        req_buf[i] = req[i];
    }
    write_all(client, req_buf);
    read_101_head(client);

    // Wait for idle timeout to close downstream socket
    var fds: i32[1] = [client.fd];
    const interests: i32[1] = [silly_transport::READ];
    var events: i32[1] = [0];
    assert(silly_transport::poll(fds, interests, events, 3000).status == silly_transport::IoStatus.Ready);
    var buf: u8[64] = [0; 64];
    let res = silly_transport::read(client, buf);
    assert(res.status == silly_transport::IoStatus.Closed);
    let _ = silly_transport::close(client);

    assert(thread_wait(us_thread));
    let ic, has_ic = qpoll<IdleClosed>();
    assert(has_ic && ic.ok);

    var wake_byte: u8[1] = [1];
    write_all(wake.writer, wake_byte);
    let _ = silly_transport::close(wake.writer);
    assert(thread_wait(srv_thread));
    let stopped, has_stopped = qpoll<ServerStopped>();
    assert(has_stopped && stopped.ok);
    let _ = qpoll<UpstreamPort>();
}

thread_fn drain_upstream(listener_fd: i32) {
    var listener = silly_transport::Descriptor {
        fd: listener_fd,
    };
    var fds: i32[1] = [listener.fd];
    const interests: i32[1] = [silly_transport::READ];
    var events: i32[1] = [0];
    assert(silly_transport::poll(fds, interests, events, 5000).status == silly_transport::IoStatus.Ready);
    let acc = silly_transport::accept(listener);
    assert(acc.status == silly_transport::IoStatus.Ready);
    let peer = acc.descriptor;

    fds[0] = peer.fd;
    assert(silly_transport::poll(fds, interests, events, 5000).status == silly_transport::IoStatus.Ready);
    var buf: u8[64] = [0; 64];
    let res = silly_transport::read(peer, buf);
    let closed = res.status == silly_transport::IoStatus.Closed;
    let _ = silly_transport::close(peer);
    let _ = silly_transport::close(listener);
    assert(qput(DrainObserved {
            us_closed: closed,
        }));
}

enum DrainRoute {
    Drain,
}

fn init_drain_app(seed: i64, owner: silly::Owner) -> silly::NoState {
    return silly::NoState {
    };
}

fn define_drain_routes(router: silly::Router<DrainRoute>&, app: silly::NoState&) {
    router.get("/drain", DrainRoute.Drain);
}

fn handle_drain_route(ctx: Context&, route: DrainRoute) {
    tunnel_handler(ctx);
}

fn drain_lifecycle(app: silly::NoState&, event: silly::Lifecycle<DrainRoute>) -> silly::HookResult {
    return silly::HookResult.Ok;
}

thread_fn drain_worker(start: silly::WorkerStart, seed: i64) {
    silly::run_runtime_worker<DrainRoute>(start, seed, init_drain_app, define_drain_routes,
        handle_drain_route, drain_lifecycle);
}

thread_fn run_runtime_thread(listener_fd: i32, wake_fd: i32) {
    let options = silly::RuntimeOptions {
        shutdown_timeout_ms: 2000,
        workers: 1,
        accept_queue_max: 4,
        connections_max: 16,
        buffer_bytes_max: 32 * 1024 * 1024,
        worker: silly::WorkerOptions {
            response_identity: silly::ResponseIdentityOptions {
                name: "tunnel-drain-test",
                ..
            },
            limits: silly::Limits {
                body_bytes_max: 64 * 1024,
                output_bytes_max: 64 * 1024,
                ..
            },
            connections_max: 4,
            buffer_bytes_max: 16 * 1024 * 1024,
            work_bytes_per_turn: 4096,
            accepts_per_turn: 4,
            poll_timeout_ms: 10,
            tunnel: silly::TunnelOptions {
                enabled: true,
                max_tunnels: 4,
                io_timeout_ms: 30000,
            },
            ..
        },
        ..
    };
    var result = silly::run_runtime(options, silly_transport::Descriptor {
            fd: listener_fd,
        },
        silly_transport::Descriptor {
            fd: wake_fd,
        }, 0, drain_worker);
    if result.drain == silly::DrainStatus.Incomplete {
        var pending = result.pending;
        result = silly::resume_shutdown(pending, 5000);
    }
    assert(qput(ServerStopped {
            ok: result.ok,
        }));
}

fn test_runtime_shutdown_drain_teardown() {
    let us_listener = silly_transport::listen("127.0.0.1", 0, 8);
    assert(us_listener.status == silly_transport::IoStatus.Ready);
    let us_port = silly_transport::local_port(us_listener.descriptor).count as i32;
    assert(qput(UpstreamPort {
            port: us_port,
        }));

    let srv_listener = silly_transport::listen("127.0.0.1", 0, 8);
    assert(srv_listener.status == silly_transport::IoStatus.Ready);
    let srv_port = silly_transport::local_port(srv_listener.descriptor).count as i32;
    let wake = silly_transport::wake_pair();
    assert(wake.status == silly_transport::IoStatus.Ready);

    let us_thread = thread_spawn(drain_upstream, us_listener.descriptor.fd);
    let rt_thread = thread_spawn(run_runtime_thread, srv_listener.descriptor.fd, wake.reader.fd);

    let client = connect_ready(srv_port);
    let req = "GET /drain HTTP/1.1\r\nHost: localhost\r\n\r\n";
    var req_buf: u8[40] = [0; 40];
    for i in req.len {
        req_buf[i] = req[i];
    }
    write_all(client, req_buf);
    read_101_head(client);

    // Trigger runtime drain / shutdown
    var wake_byte: u8[1] = [1];
    write_all(wake.writer, wake_byte);
    let _ = silly_transport::close(wake.writer);

    // Both downstream and upstream must close cleanly before shutdown_timeout_ms
    var fds: i32[1] = [client.fd];
    const interests: i32[1] = [silly_transport::READ];
    var events: i32[1] = [0];
    assert(silly_transport::poll(fds, interests, events, 3000).status == silly_transport::IoStatus.Ready);
    var buf: u8[64] = [0; 64];
    let res = silly_transport::read(client, buf);
    assert(res.status == silly_transport::IoStatus.Closed);
    let _ = silly_transport::close(client);

    assert(thread_wait(us_thread));
    let drained, has_drained = qpoll<DrainObserved>();
    assert(has_drained && drained.us_closed);

    assert(thread_wait(rt_thread));
    let stopped, has_stopped = qpoll<ServerStopped>();
    assert(has_stopped && stopped.ok);
    let _ = qpoll<UpstreamPort>();
}

fn run() {
    qlimit<UpstreamPort>(1);
    qlimit<ServerStopped>(1);
    qlimit<HalfCloseDone>(1);
    qlimit<IdleClosed>(1);
    qlimit<DrainObserved>(1);
    test_asymmetric_half_close();
    test_idle_timeout_expiry();
    test_runtime_shutdown_drain_teardown();
    print("tunnel half-close and shutdown tests passed");
}

fn::main() {
    tunnel_half_close_shutdown_test::run();
}
