namespace tunnel_failover_helpers;

import client from "../../../../packages/client";
import quill from "../../../../vendors/quill";
import silly from "../../../../";
import tls from "../../../../packages/tls";

import os;
import std;

import client.backend_pool;
import client.proxy;
import client.proxy_step;
import client.proxy_types;
import client.transport;
import client.tunnel.ws_crypto;
import client.types;
import tls.tls;

struct AppState {
    client: silly_client::Client,
    pool: silly_client::BackendPool? = null,
    target_url: u8[..256] = [],
    proxy_protocol: bool = false,
}

enum Route {
    Proxy,
}

type ProxyCtx = silly::Context<AppState, silly_client::ProxyTransfer>;

fn route_handle(ctx: ProxyCtx&, route: Route) {
    let err = silly_client::proxy_response(ctx, silly_client::ProxyOptions {
        client: ctx.app.client,
        target_url: if ctx.app.pool {
            ""
        } else {
            ctx.app.target_url
        },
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
    var listener = silly_transport::Descriptor {
        fd: listener_fd
    };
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
    resp.append("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n");
    resp.append("Upgrade: websocket\r\nSec-WebSocket-Accept: ");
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
    var listener = silly_transport::Descriptor {
        fd: listener_fd
    };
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
        interests[0] = if rc == -1 {
            silly_transport::READ as i32
        } else {
            silly_transport::WRITE as i32
        };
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
        interests[0] = if rc == -1 {
            silly_transport::READ as i32
        } else {
            silly_transport::WRITE as i32
        };
        assert(silly_transport::poll(fds, interests, events, 2000).status == silly_transport::IoStatus.Ready);
    }
    let key = extract_ws_key(head);
    let accept = silly_client::ws_compute_accept(key);
    var resp: u8[>..] = [];
    resp.append("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n");
    resp.append("Upgrade: websocket\r\nSec-WebSocket-Accept: ");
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
        interests[0] = if rc == -1 {
            silly_transport::READ as i32
        } else {
            silly_transport::WRITE as i32
        };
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
        interests[0] = if rc == -1 {
            silly_transport::READ as i32
        } else {
            silly_transport::WRITE as i32
        };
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
        interests[0] = if rc == -1 {
            silly_transport::READ as i32
        } else {
            silly_transport::WRITE as i32
        };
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
        interests[0] = if rc == -1 {
            silly_transport::READ as i32
        } else {
            silly_transport::WRITE as i32
        };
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
        var bp = silly_client::BackendPool {
            epoch: pool_epoch,
            id: pool_id
        };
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
            silly_transport::Descriptor {
                fd: listener_fd
            },
            silly_transport::Descriptor {
                fd: wake_fd
            },
            plan, state, route_handle, route_step, route_lifecycle);
        assert(result.ok);
    }

struct StartedProxy {
    port: i32,
    wake: silly_transport::Descriptor,
    thread_id: i64,
}

fn start_proxy(app: AppState) -> StartedProxy {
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
    let pe: i64 = if p {
        p.epoch
    } else {
        0
    };
    let pi: i64 = if p {
        p.id
    } else {
        0
    };
    let th = thread_spawn(run_proxy_server, lfd, wfd, app.client, pe, pi, app.target_url,
        app.proxy_protocol);
    return StartedProxy {
        port: port.count as i32,
        wake: wake.writer,
        thread_id: th
    };
}

fn stop_proxy(wake_writer: silly_transport::Descriptor&, th: i64) {
    assert(silly_transport::notify(wake_writer).status == silly_transport::IoStatus.Ready);
    assert(thread_wait(th));
    let _ = silly_transport::close(wake_writer);
}
