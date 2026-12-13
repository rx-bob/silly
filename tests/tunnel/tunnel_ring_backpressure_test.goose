namespace tunnel_ring_backpressure_test;

import quill from "../../vendors/quill";
import silly from "../..";

import std;

type Context = silly::Context<silly::NoState, silly::NoStream>;

struct ServerStopped {
    ok: bool,
}

struct UpstreamDone {
    total: i64,
    ok: bool,
}

struct UpstreamPort {
    port: i32,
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
        let p = silly_transport::poll(fds, interests, events, 5000);
        assert(p.status == silly_transport::IoStatus.Ready);
    }
}

fn read_until_eof_or_count(fd: silly_transport::Descriptor, buf: u8[:], target: i64) -> i64 {
    var total: i64 = 0;
    while total < target {
        let res = silly_transport::read(fd, buf);
        if res.status == silly_transport::IoStatus.Ready {
            total += res.count;
            continue;
        }
        if res.status == silly_transport::IoStatus.Closed {
            break;
        }
        assert(res.status == silly_transport::IoStatus.WouldBlock
            || res.status == silly_transport::IoStatus.Interrupted);
        var fds: i32[1] = [fd.fd];
        const interests: i32[1] = [silly_transport::READ];
        var events: i32[1] = [0];
        let p = silly_transport::poll(fds, interests, events, 5000);
        assert(p.status == silly_transport::IoStatus.Ready);
    }
    return total;
}

fn test_tunnel_disabled_zero_alloc() {
    let disabled = silly::TunnelOptions {
    };
    assert(!disabled.enabled);
    assert(disabled.max_tunnels == 0);
    assert(disabled.io_timeout_ms == 30000);
    assert(silly::tunnel_poll_slots(disabled) == 0);

    let enabled_zero = silly::TunnelOptions {
        enabled: true,
        max_tunnels: 0,
        ..
    };
    assert(silly::tunnel_poll_slots(enabled_zero) == 0);

    let enabled = silly::TunnelOptions {
        enabled: true,
        max_tunnels: 4,
        io_timeout_ms: 5000,
    };
    assert(silly::tunnel_poll_slots(enabled) == 4);
}

fn test_ring_capacity_wrap_and_pollin_disarm() {
    var slots: silly::TunnelSlot[1] = [silly::TunnelSlot {
    }];
    var ring_bytes: u8[32768] = [0; 32768];
    silly::tunnel_bind_storage(slots, ring_bytes);
    var tunnels = silly::TunnelStorage {
        slots: slots,
        ring_bytes: ring_bytes,
        io_timeout_ms: 5000,
    };
    let slot_idx = silly::tunnel_allocate_slot(tunnels, 0, 1, 100);
    assert(slot_idx == 0);
    let slot .= tunnels.slots[0];
    assert(silly::tunnel_ring_cap(slot.ds_to_us) == 16384);
    assert(silly::tunnel_ring_cap(slot.us_to_ds) == 16384);
    assert(silly::tunnel_ring_free(slot.ds_to_us) == 16384);

    var chunk1: u8[12000] = ['a'; 12000];
    assert(silly::tunnel_ring_push(slot.ds_to_us, chunk1) == 12000);
    silly::tunnel_ring_consume(slot.ds_to_us, 8000);
    assert(silly::tunnel_ring_len(slot.ds_to_us) == 4000);

    var chunk2: u8[12384] = ['b'; 12384];
    assert(silly::tunnel_ring_push(slot.ds_to_us, chunk2) == 12384);
    assert(silly::tunnel_ring_full(slot.ds_to_us));
    assert(silly::tunnel_ring_free(slot.ds_to_us) == 0);

    var conn = silly::Connection {
        tunnel_slot: 0,
        phase: silly::ConnectionPhase.Tunnel,
        ..
    };
    let full_interest = silly::tunnel_ds_interest(conn, slot);
    assert((full_interest & silly_transport::READ) == 0);

    var us_pair = silly_transport::wake_pair();
    assert(us_pair.status == silly_transport::IoStatus.Ready);
    var ds_pair = silly_transport::wake_pair();
    assert(ds_pair.status == silly_transport::IoStatus.Ready);

    conn.socket = ds_pair.reader;
    slot.upstream = us_pair.writer;
    var extra: u8[64] = ['z'; 64];
    write_all(ds_pair.writer, extra);

    let first_view = silly::tunnel_ring_readable_first(slot.ds_to_us);
    let second_view = silly::tunnel_ring_readable_second(slot.ds_to_us);
    assert(first_view.len + second_view.len == 16384);

    silly::tunnel_ring_consume(slot.ds_to_us, 1);
    let drained_interest = silly::tunnel_ds_interest(conn, slot);
    assert((drained_interest & silly_transport::READ) != 0);

    silly::tunnel_close_connection(tunnels, conn);
    let _ = silly_transport::close(ds_pair.writer);
    let _ = silly_transport::close(us_pair.reader);
}

thread_fn slow_upstream_server(listener_fd: i32, total_expected: i64) {
    var listener = silly_transport::Descriptor {
        fd: listener_fd,
    };
    var fds: i32[1] = [listener.fd];
    const interests: i32[1] = [silly_transport::READ];
    var events: i32[1] = [0];
    let p = silly_transport::poll(fds, interests, events, 5000);
    assert(p.status == silly_transport::IoStatus.Ready);
    let acc = silly_transport::accept(listener);
    assert(acc.status == silly_transport::IoStatus.Ready);
    let peer = acc.descriptor;

    var buf: u8[1024] = [0; 1024];
    var total: i64 = 0;
    var ok = true;
    while true {
        let res = silly_transport::read(peer, buf);
        if res.status == silly_transport::IoStatus.Ready {
            for i in res.count {
                let expected = ((total + i) % 251) as u8;
                if buf[i] != expected {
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
        let pr = silly_transport::poll(fds, interests, events, 5000);
        assert(pr.status == silly_transport::IoStatus.Ready);
    }
    let _ = silly_transport::close(peer);
    let _ = silly_transport::close(listener);
    assert(qput(UpstreamDone {
        total: total,
        ok: ok && total == total_expected,
    }));
}

fn tunnel_handler(ctx: Context&) {
    let port_msg, present = qpoll<UpstreamPort>();
    assert(present);
    assert(qput(port_msg));
    let upstream = connect_ready(port_msg.port);
    let err = silly::accept_tunnel(ctx, upstream, 101);
    assert(err == silly::ResponseError.None);
}

thread_fn run_tunnel_server(listener_fd: i32, wake_fd: i32) {
    let options = silly::ServerOptions {
        response_identity: silly::ResponseIdentityOptions {
            name: "tunnel-test",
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
            io_timeout_ms: 5000,
        },
        ..
    };
    let result = silly::run_server(options, silly_transport::Descriptor {
        fd: listener_fd,
    },
        silly_transport::Descriptor {
            fd: wake_fd,
        }, tunnel_handler);
    if !result.ok {
        print("server failed: ", result.message);
    }
    assert(qput(ServerStopped {
        ok: result.ok,
    }));
}

fn read_101_head(client: silly_transport::Descriptor, wake_writer: silly_transport::Descriptor,
    srv_thread: i64) {
        var head_buf: u8[512] = [0; 512];
        var head_read: i64 = 0;
        while true {
            let res = silly_transport::read(client, head_buf[head_read..]);
            if res.status == silly_transport::IoStatus.Ready {
                head_read += res.count;
                if head_read >= 12 {
                    break;
                }
                continue;
            }
            if res.status != silly_transport::IoStatus.WouldBlock
                && res.status != silly_transport::IoStatus.Interrupted {
                    print("client read err=", res.error, " head_read=", head_read);
                    let _ = silly_transport::close(wake_writer);
                    let _ = thread_wait(srv_thread);
            }
            assert(res.status == silly_transport::IoStatus.WouldBlock
                || res.status == silly_transport::IoStatus.Interrupted);
            var fds: i32[1] = [client.fd];
            const interests: i32[1] = [silly_transport::READ];
            var events: i32[1] = [0];
            assert(silly_transport::poll(fds, interests, events, 5000).status == silly_transport::IoStatus.Ready);
        }
        assert(head_buf[9] == '1');
        assert(head_buf[10] == '0');
        assert(head_buf[11] == '1');
    }

fn stream_4mib_pattern(client: silly_transport::Descriptor, transfer_bytes: i64) {
    var chunk: u8[32768] = [0; 32768];
    var sent: i64 = 0;
    while sent < transfer_bytes {
        let n = min(chunk.len, transfer_bytes - sent);
        for i in n {
            chunk[i] = ((sent + i) % 251) as u8;
        }
        write_all(client, chunk[..n]);
        sent += n;
    }
    assert(silly_transport::shutdown_write(client).status == silly_transport::IoStatus.Ready);
}

fn test_live_4mib_slow_upstream_backpressure() {
    let transfer_bytes: i64 = 4 * 1024 * 1024;
    let us_listener = silly_transport::listen("127.0.0.1", 0, 16);
    assert(us_listener.status == silly_transport::IoStatus.Ready);
    let us_port_res = silly_transport::local_port(us_listener.descriptor);
    assert(us_port_res.status == silly_transport::IoStatus.Ready);
    let us_port = us_port_res.count as i32;
    assert(qput(UpstreamPort {
        port: us_port,
    }));

    let srv_listener = silly_transport::listen("127.0.0.1", 0, 16);
    assert(srv_listener.status == silly_transport::IoStatus.Ready);
    let srv_port_res = silly_transport::local_port(srv_listener.descriptor);
    assert(srv_port_res.status == silly_transport::IoStatus.Ready);
    let srv_port = srv_port_res.count as i32;
    let wake = silly_transport::wake_pair();
    assert(wake.status == silly_transport::IoStatus.Ready);

    let us_thread = thread_spawn(slow_upstream_server, us_listener.descriptor.fd, transfer_bytes);
    let srv_thread = thread_spawn(run_tunnel_server, srv_listener.descriptor.fd, wake.reader.fd);

    let client = connect_ready(srv_port);
    let req = "GET /tunnel HTTP/1.1\r\nHost: localhost\r\n\r\n";
    var req_buf: u8[41] = [0; 41];
    for i in req.len {
        req_buf[i] = req[i];
    }
    write_all(client, req_buf);

    read_101_head(client, wake.writer, srv_thread);
    stream_4mib_pattern(client, transfer_bytes);

    var eof_buf: u8[64] = [0; 64];
    let tail = read_until_eof_or_count(client, eof_buf, 1);
    assert(tail == 0);
    let _ = silly_transport::close(client);

    assert(thread_wait(us_thread));
    let done, has_done = qpoll<UpstreamDone>();
    assert(has_done);
    assert(done.ok);
    assert(done.total == transfer_bytes);

    var wake_byte: u8[1] = [1];
    write_all(wake.writer, wake_byte);
    let _ = silly_transport::close(wake.writer);
    assert(thread_wait(srv_thread));
    let stopped, has_stopped = qpoll<ServerStopped>();
    assert(has_stopped);
    assert(stopped.ok);
    let _ = qpoll<UpstreamPort>();
}

fn run() {
    qlimit<UpstreamPort>(1);
    qlimit<UpstreamDone>(1);
    qlimit<ServerStopped>(1);
    test_tunnel_disabled_zero_alloc();
    test_ring_capacity_wrap_and_pollin_disarm();
    test_live_4mib_slow_upstream_backpressure();
    print("tunnel ring backpressure tests passed");
}

fn::main() {
    tunnel_ring_backpressure_test::run();
}
