namespace tunnel_socket_test;

import quill from "../../vendors/quill";
import silly from "../..";

import os;

extern fn silly_unix_socket() -> i64;

extern fn silly_unix_bind(fd: i32, path: const u8[:]) -> i64;

extern fn silly_unix_listen(fd: i32) -> i64;

fn connect_unix_ready(path: const u8[:]) -> silly_transport::Descriptor {
    var client = silly_transport::connect_unix(path);
    if client.status == silly_transport::IoStatus.WouldBlock {
        var fds: i32[1] = [client.descriptor.fd];
        const interests: i32[1] = [silly_transport::WRITE];
        var events: i32[1] = [0];
        let ready = silly_transport::poll(fds, interests, events, 1000);
        assert(ready.status == silly_transport::IoStatus.Ready);
        assert(ready.count == 1);
        assert(silly_transport::finish_connect(client.descriptor).status
            == silly_transport::IoStatus.Ready);
        return client.descriptor;
    }
    assert(client.status == silly_transport::IoStatus.Ready);
    return client.descriptor;
}

fn open_unix_listener(path: const u8[:]) -> silly_transport::Descriptor {
    let _ = delete_file(path);
    let raw_fd = silly_unix_socket();
    assert(raw_fd >= 0);
    var listener = silly_transport::Descriptor {
        fd: raw_fd as i32,
    };
    assert(silly_unix_bind(listener.fd, path) == 0);
    assert(silly_unix_listen(listener.fd) == 0);
    return listener;
}

fn test_unix_refuse_and_no_fd_leak() {
    var baseline = silly_transport::wake_pair();
    assert(baseline.status == silly_transport::IoStatus.Ready);
    let expected_fd = baseline.reader.fd;
    assert(silly_transport::close(baseline.reader).status == silly_transport::IoStatus.Ready);
    assert(silly_transport::close(baseline.writer).status == silly_transport::IoStatus.Ready);

    var invalid = silly_transport::connect_unix("");
    assert(invalid.status == silly_transport::IoStatus.Invalid);
    assert(invalid.descriptor.fd == -1);

    let missing_path = "/tmp/silly_tunnel_missing_test.sock";
    let _ = delete_file(missing_path);
    var missing = silly_transport::connect_unix(missing_path);
    assert(missing.status != silly_transport::IoStatus.Ready);
    if missing.status == silly_transport::IoStatus.WouldBlock {
        var fds: i32[1] = [missing.descriptor.fd];
        const interests: i32[1] = [silly_transport::WRITE];
        var events: i32[1] = [0];
        let _ = silly_transport::poll(fds, interests, events, 1000);
        assert(silly_transport::finish_connect(missing.descriptor).status
            != silly_transport::IoStatus.Ready);
        assert(silly_transport::close(missing.descriptor).status == silly_transport::IoStatus.Ready);
    } else {
        assert(missing.descriptor.fd == -1);
    }

    let stale_path = "/tmp/silly_tunnel_stale_test.sock";
    let _ = delete_file(stale_path);
    let stale_fd = silly_unix_socket();
    assert(stale_fd >= 0);
    var stale = silly_transport::Descriptor {
        fd: stale_fd as i32,
    };
    assert(silly_unix_bind(stale.fd, stale_path) == 0);
    assert(silly_transport::close(stale).status == silly_transport::IoStatus.Ready);

    var refused = silly_transport::connect_unix(stale_path);
    assert(refused.status != silly_transport::IoStatus.Ready);
    if refused.status == silly_transport::IoStatus.WouldBlock {
        var fds: i32[1] = [refused.descriptor.fd];
        const interests: i32[1] = [silly_transport::WRITE];
        var events: i32[1] = [0];
        let _ = silly_transport::poll(fds, interests, events, 1000);
        let fin = silly_transport::finish_connect(refused.descriptor);
        assert(fin.status != silly_transport::IoStatus.Ready);
        assert(silly_transport::close(refused.descriptor).status == silly_transport::IoStatus.Ready);
    } else {
        assert(refused.descriptor.fd == -1);
    }
    let _ = delete_file(stale_path);

    var after = silly_transport::wake_pair();
    assert(after.status == silly_transport::IoStatus.Ready);
    assert(after.reader.fd == expected_fd);
    assert(silly_transport::close(after.reader).status == silly_transport::IoStatus.Ready);
    assert(silly_transport::close(after.writer).status == silly_transport::IoStatus.Ready);
}

fn test_unix_connect_and_shutdown_write() {
    assert(silly_transport::shutdown_write(silly_transport::Descriptor {
        }).status == silly_transport::IoStatus.Invalid);

    let sock_path = "/tmp/silly_tunnel_half_close_test.sock";
    var listener = open_unix_listener(sock_path);
    var client = connect_unix_ready(sock_path);

    var fds: i32[1] = [listener.fd];
    const interests: i32[1] = [silly_transport::READ];
    var events: i32[1] = [0];
    let ready = silly_transport::poll(fds, interests, events, 1000);
    assert(ready.status == silly_transport::IoStatus.Ready);
    assert(ready.count == 1);
    var server = silly_transport::accept(listener);
    assert(server.status == silly_transport::IoStatus.Ready);

    let req = "ping-half-close";
    let sent = silly_transport::write_parts(client, req, "");
    assert(sent.status == silly_transport::IoStatus.Ready);
    assert(sent.count == req.len);
    assert(silly_transport::shutdown_write(client).status == silly_transport::IoStatus.Ready);

    var sbuf: u8[64] = [0; 64];
    var got: u8[>..] = [];
    for turn in 16 {
        fds[0] = server.descriptor.fd;
        let p = silly_transport::poll(fds, interests, events, 1000);
        assert(p.status == silly_transport::IoStatus.Ready);
        let r = silly_transport::read(server.descriptor, sbuf);
        if r.status == silly_transport::IoStatus.Closed {
            break;
        }
        if r.status == silly_transport::IoStatus.Ready {
            got.append(sbuf[..r.count]);
        }
    }
    assert(got == req);

    let tail = "pong-tail-bytes";
    let reply = silly_transport::write_parts(server.descriptor, tail, "");
    assert(reply.status == silly_transport::IoStatus.Ready);
    assert(reply.count == tail.len);
    assert(silly_transport::close(server.descriptor).status == silly_transport::IoStatus.Ready);

    var cbuf: u8[64] = [0; 64];
    var cgot: u8[>..] = [];
    for turn in 16 {
        fds[0] = client.fd;
        let p = silly_transport::poll(fds, interests, events, 1000);
        assert(p.status == silly_transport::IoStatus.Ready);
        let r = silly_transport::read(client, cbuf);
        if r.status == silly_transport::IoStatus.Closed {
            break;
        }
        if r.status == silly_transport::IoStatus.Ready {
            cgot.append(cbuf[..r.count]);
        }
    }
    assert(cgot == tail);

    assert(silly_transport::close(client).status == silly_transport::IoStatus.Ready);
    assert(silly_transport::close(listener).status == silly_transport::IoStatus.Ready);
    let _ = delete_file(sock_path);
}

fn::main() {
    tunnel_socket_test::test_unix_refuse_and_no_fd_leak();
    tunnel_socket_test::test_unix_connect_and_shutdown_write();
    print("tunnel socket tests passed");
}
