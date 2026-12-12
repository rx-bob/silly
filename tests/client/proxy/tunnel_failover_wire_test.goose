namespace tunnel_failover_wire_test;

import client from "../../../packages/client";
import quill from "../../../vendors/quill";
import silly from "../../../";
import tls from "../../../packages/tls";

import os;
import std;

import client.backend_pool;
import client.proxy;
import client.proxy_step;
import client.proxy_types;
import client.transport;
import client.tunnel.ws_crypto;
import client.types;
import silly.src.http2.hpack.hpack;
import tls.tls;

const TEST_CERT_PEM: const u8[:] = "-----BEGIN CERTIFICATE-----\nMIIBpTCCAUugAwIBAgIUYpbYT6ATL7gZ3VOuJpcbxX57ZGQwCgYIKoZIzj0EAwIw\nFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIxMjIwMzU0M1oXDTM2MTIwOTIw\nMzU0M1owFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0D\nAQcDQgAElQLqKrhnH1fn5juyGcP5cHDPrRFG23dOsH7xBJdFN7Becxrd7XY/TR0U\n38n2Z8ecJTcrN4d0rSV7QiHY5DS7/aN7MHkwHQYDVR0OBBYEFK5bBhEaP+UGKRlO\nhJxtYpm/vkXSMB8GA1UdIwQYMBaAFK5bBhEaP+UGKRlOhJxtYpm/vkXSMA8GA1Ud\nEwEB/wQFMAMBAf8wJgYDVR0RBB8wHYIJbG9jYWxob3N0ghBnb29kLmV4YW1wbGUu\nY29tMAoGCCqGSM49BAMCA0gAMEUCIQCLglUUFKltqFMghPZDWVIM5cIDWZObW77+\nUlx7TbLJhgIgDlMyrl925GBe6rU2yPZPIul2JVCjM0wQqS5Ibtpq7KU=\n-----END CERTIFICATE-----\n";
const TEST_KEY_PEM: const u8[:] = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgEaUxqEu5/Dpz4c9N\nHr2G579e32Ho0Fk3yWY3IA+J/jehRANCAASVAuoquGcfV+fmO7IZw/lwcM+tEUbb\nd06wfvEEl0U3sF5zGt3tdj9NHRTfyfZnx5wlNys3h3StJXtCIdjkNLv9\n-----END PRIVATE KEY-----\n";

extern fn test_pid() -> i32 = "getpid";
extern fn test_unlink(path: const u8[:]) -> i32 = "unlink";

struct AppState {
    client: silly_client::Client,
    pool: silly_client::BackendPool? = null,
    target_url: u8[..256] = [],
    proxy_protocol: bool = false,
}

enum Route {
    Proxy,
}

fn route_handle(ctx: silly::Context<AppState, silly_client::ProxyTransfer>&, route: Route) {
    let err = silly_client::proxy_response(ctx, silly_client::ProxyOptions {
        client: ctx.app.client,
        target_url: if ctx.app.pool { "" } else { ctx.app.target_url },
        pool: ctx.app.pool,
        proxy_protocol: ctx.app.proxy_protocol,
        tls: silly_client::UpstreamTlsOptions {
            verify_peer: silly_client::UpstreamTlsVerify.Skip,
            ..
        },
        tunnel: silly_client::TunnelPolicy.On,
        tunnel_io_timeout_ms: 5000,
        ..
    });
    assert(err == silly::ResponseError.None);
}

fn route_step(state: silly_client::ProxyTransfer&, event: silly::StreamEvent,
    out: silly::ChunkWriter&) -> silly::StreamStep {
    return silly_client::proxy_step(state, event, out);
}

fn route_lifecycle(app: AppState&, event: silly::Lifecycle<Route>) -> silly::HookResult {
    return silly::HookResult.Ok;
}

fn connect_tcp(port: i32) -> silly_transport::Descriptor {
    var r = silly_transport::connect("127.0.0.1", port);
    if r.status == silly_transport::IoStatus.WouldBlock {
        var fds: i32[1] = [r.descriptor.fd];
        const interests: i32[1] = [silly_transport::WRITE];
        var events: i32[1] = [0];
        let ready = silly_transport::poll(fds, interests, events, 1000);
        assert(ready.status == silly_transport::IoStatus.Ready);
        assert(silly_transport::finish_connect(r.descriptor).status == silly_transport::IoStatus.Ready);
        return r.descriptor;
    }
    assert(r.status == silly_transport::IoStatus.Ready);
    return r.descriptor;
}

fn accept_one(listener: silly_transport::Descriptor) -> silly_transport::Descriptor {
    var fds: i32[1] = [listener.fd];
    const interests: i32[1] = [silly_transport::READ];
    var events: i32[1] = [0];
    for turn in 10 {
        let ready = silly_transport::poll(fds, interests, events, 1000);
        assert(ready.status == silly_transport::IoStatus.Ready);
        if ready.count > 0 {
            break;
        }
    }
    let acc = silly_transport::accept(listener);
    assert(acc.status == silly_transport::IoStatus.Ready);
    return acc.descriptor;
}

fn write_all_raw(fd: silly_transport::Descriptor, data: const u8[:]) {
    var sent: i64 = 0;
    while sent < data.len {
        let w = silly_transport::write_parts(fd, data[sent..], "");
        if w.status == silly_transport::IoStatus.Ready {
            sent += w.count;
            continue;
        }
        assert(w.status == silly_transport::IoStatus.WouldBlock
            || w.status == silly_transport::IoStatus.Interrupted);
        var fds: i32[1] = [fd.fd];
        const interests: i32[1] = [silly_transport::WRITE];
        var events: i32[1] = [0];
        assert(silly_transport::poll(fds, interests, events, 2000).status == silly_transport::IoStatus.Ready);
    }
}

fn read_until_crlf(fd: silly_transport::Descriptor) -> u8[>..] {
    var out: u8[>..] = [];
    var b: u8[1] = [0];
    for turn in 256 {
        let r = silly_transport::read(fd, b);
        if r.status == silly_transport::IoStatus.Ready {
            out.push(b[0]);
            let l = out.len;
            if l >= 2 && out[l - 2] == '\r' && out[l - 1] == '\n' {
                return out;
            }
            continue;
        }
        assert(r.status == silly_transport::IoStatus.WouldBlock
            || r.status == silly_transport::IoStatus.Interrupted);
        var fds: i32[1] = [fd.fd];
        const interests: i32[1] = [silly_transport::READ];
        var events: i32[1] = [0];
        assert(silly_transport::poll(fds, interests, events, 2000).status == silly_transport::IoStatus.Ready);
    }
    abort("crlf did not finish");
    return out;
}

fn read_until_head(fd: silly_transport::Descriptor) -> u8[>..] {
    var out: u8[>..] = [];
    var b: u8[1] = [0];
    for turn in 4096 {
        let r = silly_transport::read(fd, b);
        if r.status == silly_transport::IoStatus.Ready {
            out.push(b[0]);
            let l = out.len;
            if l >= 4 && out[l - 4] == '\r' && out[l - 3] == '\n'
                && out[l - 2] == '\r' && out[l - 1] == '\n' {
                return out;
            }
            continue;
        }
        if r.status == silly_transport::IoStatus.Closed {
            abort(str("EOF len=", out.len, " fd=", fd.fd));
        }
        assert(r.status == silly_transport::IoStatus.WouldBlock
            || r.status == silly_transport::IoStatus.Interrupted);
        var fds: i32[1] = [fd.fd];
        const interests: i32[1] = [silly_transport::READ];
        var events: i32[1] = [0];
        assert(silly_transport::poll(fds, interests, events, 2000).status == silly_transport::IoStatus.Ready);
    }
    abort("head did not finish");
    return out;
}

fn read_exact_raw(fd: silly_transport::Descriptor, n: i64) -> u8[>..] {
    var out: u8[>..] = [];
    var buf: u8[256] = [0; 256];
    while out.len < n {
        let take = min(buf.len, n - out.len);
        let r = silly_transport::read(fd, buf[..take]);
        if r.status == silly_transport::IoStatus.Ready {
            out.append(buf[..r.count]);
            continue;
        }
        if r.status == silly_transport::IoStatus.Closed {
            abort(str("EOF len=", out.len, " fd=", fd.fd));
        }
        assert(r.status == silly_transport::IoStatus.WouldBlock
            || r.status == silly_transport::IoStatus.Interrupted);
        var fds: i32[1] = [fd.fd];
        const interests: i32[1] = [silly_transport::READ];
        var events: i32[1] = [0];
        assert(silly_transport::poll(fds, interests, events, 2000).status == silly_transport::IoStatus.Ready);
    }
    return out;
}

fn extract_ws_key(head: const u8[:]) -> u8[..64] {
    let needle = "Sec-WebSocket-Key: ";
    let idx = find(head, needle);
    assert(idx >= 0);
    let start = idx + needle.len;
    var end = start;
    while end < head.len && head[end] != '\r' {
        end += 1;
    }
    var key: u8[..64] = [];
    key.append(head[start..end]);
    return key;
}

thread_fn ws_echo_upstream(listener_fd: i32, reject_403: bool) {
    var listener = silly_transport::Descriptor { fd: listener_fd };
    var conn = accept_one(listener);
    let head = read_until_head(conn);
    if reject_403 {
        write_all_raw(conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\nX-Reason: blocked\r\n\r\nforbidden");
        let _ = silly_transport::close(conn);
        let _ = silly_transport::close(listener);
        return;
    }
    let key = extract_ws_key(head);
    let accept = silly_client::ws_compute_accept(key);
    var resp: u8[>..] = [];
    resp.append("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: ");
    resp.append(accept);
    resp.append("\r\n\r\n");
    write_all_raw(conn, resp);
    let payload = read_exact_raw(conn, 4);
    assert(payload == "PING");
    write_all_raw(conn, "PONG");
    let _ = silly_transport::close(conn);
    let _ = silly_transport::close(listener);
}

thread_fn tls_ws_echo_upstream(listener_fd: i32, server_ctx: i64, server_prov: i64) {
    var listener = silly_transport::Descriptor { fd: listener_fd };
    var conn = accept_one(listener);
    let pp = read_until_crlf(conn);
    assert(find(pp, "PROXY TCP4 ") == 0);
    let sess = silly_transport::create_tls_session(server_prov, server_ctx, conn.fd);
    assert(sess != 0);
    var fds: i32[1] = [conn.fd];
    var interests: i32[1] = [silly_transport::READ];
    var events: i32[1] = [0];
    while true {
        let rc = silly_transport::silly_native_tls_handshake(server_prov, sess);
        if rc > 0 {
            break;
        }
        assert(rc == -1 || rc == -2);
        interests[0] = if rc == -1 { silly_transport::READ as i32 } else { silly_transport::WRITE as i32 };
        assert(silly_transport::poll(fds, interests, events, 2000).status == silly_transport::IoStatus.Ready);
    }
    var head: u8[>..] = [];
    var b: u8[1] = [0];
    while true {
        let rc = silly_transport::silly_native_tls_read(server_prov, sess, b);
        if rc > 0 {
            head.push(b[0]);
            let l = head.len;
            if l >= 4 && head[l - 4] == '\r' && head[l - 3] == '\n'
                && head[l - 2] == '\r' && head[l - 1] == '\n' {
                break;
            }
            continue;
        }
        assert(rc == -1 || rc == -2);
        interests[0] = if rc == -1 { silly_transport::READ as i32 } else { silly_transport::WRITE as i32 };
        assert(silly_transport::poll(fds, interests, events, 2000).status == silly_transport::IoStatus.Ready);
    }
    let key = extract_ws_key(head);
    let accept = silly_client::ws_compute_accept(key);
    var resp: u8[>..] = [];
    resp.append("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: ");
    resp.append(accept);
    resp.append("\r\n\r\n");
    var sent: i64 = 0;
    while sent < resp.len {
        let rc = silly_transport::silly_native_tls_write(server_prov, sess, resp[sent..]);
        if rc > 0 {
            sent += rc;
            continue;
        }
        assert(rc == -1 || rc == -2);
        interests[0] = if rc == -1 { silly_transport::READ as i32 } else { silly_transport::WRITE as i32 };
        assert(silly_transport::poll(fds, interests, events, 2000).status == silly_transport::IoStatus.Ready);
    }
    var echo_in: u8[>..] = [];
    var ebuf: u8[16] = [0; 16];
    while echo_in.len < 4 {
        let rc = silly_transport::silly_native_tls_read(server_prov, sess, ebuf[..4 - echo_in.len]);
        if rc > 0 {
            echo_in.append(ebuf[..rc]);
            continue;
        }
        assert(rc == -1 || rc == -2);
        interests[0] = if rc == -1 { silly_transport::READ as i32 } else { silly_transport::WRITE as i32 };
        assert(silly_transport::poll(fds, interests, events, 2000).status == silly_transport::IoStatus.Ready);
    }
    assert(echo_in == "TLS!");
    let reply = "OKAY";
    sent = 0;
    while sent < reply.len {
        let rc = silly_transport::silly_native_tls_write(server_prov, sess, reply[sent..]);
        if rc > 0 {
            sent += rc;
            continue;
        }
        assert(rc == -1 || rc == -2);
        interests[0] = if rc == -1 { silly_transport::READ as i32 } else { silly_transport::WRITE as i32 };
        assert(silly_transport::poll(fds, interests, events, 2000).status == silly_transport::IoStatus.Ready);
    }
    while true {
        let rc = silly_transport::silly_native_tls_close(server_prov, sess);
        if rc >= 0 {
            break;
        }
        if rc != -1 && rc != -2 {
            break;
        }
        interests[0] = if rc == -1 { silly_transport::READ as i32 } else { silly_transport::WRITE as i32 };
        let _ = silly_transport::poll(fds, interests, events, 500);
    }
    silly_transport::silly_native_tls_release(server_prov, sess);
    let _ = silly_transport::close(conn);
    let _ = silly_transport::close(listener);
}

thread_fn run_proxy_server(listener_fd: i32, wake_fd: i32, cl: silly_client::Client,
    pool_epoch: i64, pool_id: i64, target_url: u8[..256], proxy_protocol: bool) {
    let options = silly::ServerOptions {
        protocols: silly::ListenerProtocols.Http1AndHttp2 {
            limits: silly::Http2Limits {
                enable_connect_protocol: true,
                ..
            },
            ..
        },
        tunnel: silly::TunnelOptions {
            enabled: true,
            max_tunnels: 16,
            io_timeout_ms: 5000,
        },
        ..
    };
    var entries: silly::RouteEntry<Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.any("/*path", Route.Proxy, silly::RouteOptions {
        ..
    });
    silly::connect(router, "/ws-h2", Route.Proxy);
    let plan = silly::prepare(router);
    var bp = silly_client::BackendPool { epoch: pool_epoch, id: pool_id };
    var pool_opt: silly_client::BackendPool? = null;
    if pool_id > 0 {
        pool_opt .= bp;
    }
    var state = AppState {
        client: cl,
        pool: pool_opt,
        target_url: target_url,
        proxy_protocol: proxy_protocol,
    };
    let result = silly::run_prepared_stream_server<Route, AppState, silly_client::ProxyTransfer>(
        options,
        silly_transport::Descriptor { fd: listener_fd },
        silly_transport::Descriptor { fd: wake_fd },
        plan, state, route_handle, route_step, route_lifecycle);
    assert(result.ok);
}

fn start_proxy(app: AppState) -> i32, silly_transport::Descriptor, i64 {
    var l = silly_transport::listen("127.0.0.1", 0, 8);
    assert(l.status == silly_transport::IoStatus.Ready);
    let port = silly_transport::local_port(l.descriptor);
    assert(port.status == silly_transport::IoStatus.Ready);
    var wake = silly_transport::wake_pair();
    assert(wake.status == silly_transport::IoStatus.Ready);
    let lfd = l.descriptor.fd;
    let wfd = wake.reader.fd;
    l.descriptor.fd = -1;
    wake.reader.fd = -1;
    let p = app.pool;
    let pe: i64 = if p { p.epoch } else { 0 };
    let pi: i64 = if p { p.id } else { 0 };
    let th = thread_spawn(run_proxy_server, lfd, wfd, app.client, pe, pi, app.target_url,
        app.proxy_protocol);
    return port.count as i32, wake.writer, th;
}

fn stop_proxy(wake_writer: silly_transport::Descriptor&, th: i64) {
    assert(silly_transport::notify(wake_writer).status == silly_transport::IoStatus.Ready);
    assert(thread_wait(th));
    let _ = silly_transport::close(wake_writer);
}

fn test_pool_failover(cl: silly_client::Client) {
    var dead_l = silly_transport::listen("127.0.0.1", 0, 8);
    assert(dead_l.status == silly_transport::IoStatus.Ready);
    let dead_port = silly_transport::local_port(dead_l.descriptor).count as i32;
    let _ = silly_transport::close(dead_l.descriptor);

    var live_l = silly_transport::listen("127.0.0.1", 0, 8);
    assert(live_l.status == silly_transport::IoStatus.Ready);
    let live_port = silly_transport::local_port(live_l.descriptor).count as i32;
    let lfd = live_l.descriptor.fd;
    live_l.descriptor.fd = -1;
    let up = thread_spawn(ws_echo_upstream, lfd, false);

    let url_a = str("http://127.0.0.1:", dead_port);
    let url_b = str("http://127.0.0.1:", live_port);
    let members = [
        silly_client::Backend { url: url_a, weight: 10 },
        silly_client::Backend { url: url_b, weight: 1 },
    ];
    let pool_res = silly_client::register_backend_pool(cl, "ws-pool", members,
        silly_client::BackendBalancer.RoundRobin);
    assert(pool_res.ok);

    let pport, wake, srv = start_proxy(AppState {
        client: cl,
        pool: pool_res.pool,
        ..
    });
    var ds = connect_tcp(pport);
    write_all_raw(ds, "GET /ws HTTP/1.1\r\nHost: proxy\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    let head = read_until_head(ds);
    assert(find(head, "HTTP/1.1 101 ") == 0);
    assert(find(head, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") >= 0);
    write_all_raw(ds, "PING");
    assert(read_exact_raw(ds, 4) == "PONG");
    let _ = silly_transport::close(ds);
    assert(thread_wait(up));
    stop_proxy(wake, srv);
}

fn test_unix_upstream(cl: silly_client::Client) {
    let sock_path = str("/tmp/silly-tunnel-ws-", test_pid(), ".sock");
    let _ = test_unlink(sock_path);
    var ua = silly_transport::acquire_unix(sock_path, "", "", 384, false);
    var udesc = silly_transport::take_unix_listener(ua);
    assert(udesc.fd >= 0);
    let ufd = udesc.fd;
    udesc.fd = -1;
    let up = thread_spawn(ws_echo_upstream, ufd, false);

    var turl: u8[..256] = [];
    turl.append("http://[unix:");
    turl.append(sock_path);
    turl.append("]");
    let pport, wake, srv = start_proxy(AppState {
        client: cl,
        target_url: turl,
        ..
    });
    var ds = connect_tcp(pport);
    write_all_raw(ds, "GET /unix HTTP/1.1\r\nHost: proxy\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    let head = read_until_head(ds);
    assert(find(head, "HTTP/1.1 101 ") == 0);
    write_all_raw(ds, "PING");
    assert(read_exact_raw(ds, 4) == "PONG");
    let _ = silly_transport::close(ds);
    assert(thread_wait(up));
    stop_proxy(wake, srv);
    silly_transport::retire_unix(ua);
    let _ = test_unlink(sock_path);
}

fn test_tls_upstream(cl: silly_client::Client) {
    let cert_path = str("/tmp/silly-tunnel-cert-", test_pid(), ".pem");
    let key_path = str("/tmp/silly-tunnel-key-", test_pid(), ".pem");
    assert(write_file(cert_path, TEST_CERT_PEM));
    assert(write_file(key_path, TEST_KEY_PEM));
    var sctx = silly_tls::prepare(cert_path, key_path);
    assert(sctx.handle != 0);
    let sprov = silly_tls::dispatch();
    let _ = silly_tls::create_client_dispatch("localhost", cert_path);

    var live_l = silly_transport::listen("127.0.0.1", 0, 8);
    assert(live_l.status == silly_transport::IoStatus.Ready);
    let live_port = silly_transport::local_port(live_l.descriptor).count as i32;
    let lfd = live_l.descriptor.fd;
    live_l.descriptor.fd = -1;
    let up = thread_spawn(tls_ws_echo_upstream, lfd, sctx.handle, sprov);

    var turl: u8[..256] = [];
    turl.append(str("https://127.0.0.1:", live_port));
    let pport, wake, srv = start_proxy(AppState {
        client: cl,
        target_url: turl,
        proxy_protocol: true,
        ..
    });
    var ds = connect_tcp(pport);
    write_all_raw(ds, "GET /tls HTTP/1.1\r\nHost: proxy\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    let head = read_until_head(ds);
    assert(find(head, "HTTP/1.1 101 ") == 0);
    write_all_raw(ds, "TLS!");
    assert(read_exact_raw(ds, 4) == "OKAY");
    let _ = silly_transport::close(ds);
    assert(thread_wait(up));
    stop_proxy(wake, srv);
    silly_tls::free_context(sctx);
    let _ = delete_file(cert_path);
    let _ = delete_file(key_path);
}

fn test_non_101_fallback(cl: silly_client::Client) {
    var live_l = silly_transport::listen("127.0.0.1", 0, 8);
    assert(live_l.status == silly_transport::IoStatus.Ready);
    let live_port = silly_transport::local_port(live_l.descriptor).count as i32;
    let lfd = live_l.descriptor.fd;
    live_l.descriptor.fd = -1;
    let up = thread_spawn(ws_echo_upstream, lfd, true);

    var turl: u8[..256] = [];
    turl.append(str("http://127.0.0.1:", live_port));
    let pport, wake, srv = start_proxy(AppState {
        client: cl,
        target_url: turl,
        ..
    });
    var ds = connect_tcp(pport);
    write_all_raw(ds, "GET /ws HTTP/1.1\r\nHost: proxy\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    let head = read_until_head(ds);
    assert(find(head, "HTTP/1.1 403 ") == 0);
    assert(find(head, "X-Reason: blocked") >= 0);
    assert(read_exact_raw(ds, 9) == "forbidden");
    let _ = silly_transport::close(ds);
    assert(thread_wait(up));
    stop_proxy(wake, srv);
}

fn h2_frame(frame_type: u8, flags: u8, stream_id: u32, payload: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    let n = payload.len as u32;
    out.push(((n >> 16) & 0xff) as u8);
    out.push(((n >> 8) & 0xff) as u8);
    out.push((n & 0xff) as u8);
    out.push(frame_type);
    out.push(flags);
    out.push(((stream_id >> 24) & 0x7f) as u8);
    out.push(((stream_id >> 16) & 0xff) as u8);
    out.push(((stream_id >> 8) & 0xff) as u8);
    out.push((stream_id & 0xff) as u8);
    out.append(payload);
    return out;
}

fn h2_read_frame(fd: silly_transport::Descriptor) -> u8, u8, u32, u8[>..] {
    let hdr = read_exact_raw(fd, 9);
    let flen = ((hdr[0] as i64) << 16) | ((hdr[1] as i64) << 8) | (hdr[2] as i64);
    let ftype = hdr[3];
    let fflags = hdr[4];
    let sid = (((hdr[5] & 0x7f) as u32) << 24) | ((hdr[6] as u32) << 16)
        | ((hdr[7] as u32) << 8) | (hdr[8] as u32);
    var payload: u8[>..] = [];
    if flen > 0 {
        payload = read_exact_raw(fd, flen);
    }
    return ftype, fflags, sid, payload;
}

fn test_h2_extended_connect_wire(cl: silly_client::Client) {
    var live_l = silly_transport::listen("127.0.0.1", 0, 8);
    assert(live_l.status == silly_transport::IoStatus.Ready);
    let live_port = silly_transport::local_port(live_l.descriptor).count as i32;
    let lfd = live_l.descriptor.fd;
    live_l.descriptor.fd = -1;
    let up = thread_spawn(ws_echo_upstream, lfd, false);

    var turl: u8[..256] = [];
    turl.append(str("http://127.0.0.1:", live_port));
    let pport, wake, srv = start_proxy(AppState {
        client: cl,
        target_url: turl,
        ..
    });
    var ds = connect_tcp(pport);
    write_all_raw(ds, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    write_all_raw(ds, h2_frame(4, 0, 0, []));
    var fields = hpack::HpackFields { .. };
    fields.fields.push(hpack::HpackField { name_offset: 0, name_length: 7, value_offset: 7, value_length: 7 });
    fields.bytes.append(":methodCONNECT");
    fields.fields.push(hpack::HpackField { name_offset: fields.bytes.len, name_length: 9, value_offset: fields.bytes.len + 9, value_length: 9 });
    fields.bytes.append(":protocolwebsocket");
    fields.fields.push(hpack::HpackField { name_offset: fields.bytes.len, name_length: 7, value_offset: fields.bytes.len + 7, value_length: 4 });
    fields.bytes.append(":schemehttp");
    fields.fields.push(hpack::HpackField { name_offset: fields.bytes.len, name_length: 10, value_offset: fields.bytes.len + 10, value_length: 9 });
    fields.bytes.append(":authoritylocalhost");
    fields.fields.push(hpack::HpackField { name_offset: fields.bytes.len, name_length: 5, value_offset: fields.bytes.len + 5, value_length: 6 });
    fields.bytes.append(":path/ws-h2");
    var hdr_block: u8[..silly::H2_HEADER_BLOCK_MAX] = [];
    assert(hpack::encode(fields, hdr_block, -1) == hpack::HpackResult.Ok);
    write_all_raw(ds, h2_frame(1, 0x04, 1, hdr_block));

    var decoder = hpack::HpackDecoder { .. };
    var got_200 = false;
    while !got_200 {
        let ftype, fflags, sid, payload = h2_read_frame(ds);
        if ftype == 4 && (fflags & 1) == 0 {
            write_all_raw(ds, h2_frame(4, 1, 0, []));
        } else if ftype == 1 && sid == 1 {
            var dec_fields = hpack::HpackFields { .. };
            assert(hpack::decode(decoder, payload, dec_fields) == hpack::HpackResult.Ok);
            let f = dec_fields.fields[0];
            assert(dec_fields.bytes[f.value_offset..f.value_offset + f.value_length] == "200");
            got_200 = true;
        }
    }
    write_all_raw(ds, h2_frame(0, 0, 1, "PING"));
    var got_pong = false;
    while !got_pong {
        let ftype, _, sid, payload = h2_read_frame(ds);
        if ftype == 0 && sid == 1 {
            assert(payload == "PONG");
            got_pong = true;
        }
    }
    let _ = silly_transport::close(ds);
    assert(thread_wait(up));
    stop_proxy(wake, srv);
}

fn::main() {
    let started = silly_client::start_client(silly_client::ClientOptions {
        concurrency_max: 8,
        queue_max: 16,
        ..
    });
    assert(started.ok);
    tunnel_failover_wire_test::test_pool_failover(started.client);
    tunnel_failover_wire_test::test_unix_upstream(started.client);
    tunnel_failover_wire_test::test_tls_upstream(started.client);
    tunnel_failover_wire_test::test_non_101_fallback(started.client);
    tunnel_failover_wire_test::test_h2_extended_connect_wire(started.client);
    assert(silly_client::stop_client(started.client).ok);
    for turn in 500 {
        let fin = silly_client::finish_client(started.client);
        if fin.complete {
            return;
        }
        var fds: i32[1] = [-1];
        const interests: i32[1] = [0];
        var events: i32[1] = [0];
        let _ = silly_transport::poll(fds, interests, events, 10);
    }
    abort("client shutdown did not finish");
}
