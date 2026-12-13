namespace tunnel_failover_wire_test;

import client from "../../../../packages/client";
import quill from "../../../../vendors/quill";
import silly from "../../../../";
import tls from "../../../../packages/tls";

import os;
import std;

import .tunnel_failover_helpers;
import client.backend_pool;
import client.proxy;
import client.proxy_types;
import client.transport;
import client.types;
import silly.src.http2.hpack.hpack;
import tls.tls;

const TEST_CERT_PEM: const u8[:] = "-----BEGIN CERTIFICATE-----\nMIIBpTCCAUugAwIBAgIUYpbYT6ATL7gZ3VOuJpcbxX57ZGQwCgYIKoZIzj0EAwIw\nFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIxMjIwMzU0M1oXDTM2MTIwOTIw\nMzU0M1owFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0D\nAQcDQgAElQLqKrhnH1fn5juyGcP5cHDPrRFG23dOsH7xBJdFN7Becxrd7XY/TR0U\n38n2Z8ecJTcrN4d0rSV7QiHY5DS7/aN7MHkwHQYDVR0OBBYEFK5bBhEaP+UGKRlO\nhJxtYpm/vkXSMB8GA1UdIwQYMBaAFK5bBhEaP+UGKRlOhJxtYpm/vkXSMA8GA1Ud\nEwEB/wQFMAMBAf8wJgYDVR0RBB8wHYIJbG9jYWxob3N0ghBnb29kLmV4YW1wbGUu\nY29tMAoGCCqGSM49BAMCA0gAMEUCIQCLglUUFKltqFMghPZDWVIM5cIDWZObW77+\nUlx7TbLJhgIgDlMyrl925GBe6rU2yPZPIul2JVCjM0wQqS5Ibtpq7KU=\n-----END CERTIFICATE-----\n";
const TEST_KEY_PEM: const u8[:] = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgEaUxqEu5/Dpz4c9N\nHr2G579e32Ho0Fk3yWY3IA+J/jehRANCAASVAuoquGcfV+fmO7IZw/lwcM+tEUbb\nd06wfvEEl0U3sF5zGt3tdj9NHRTfyfZnx5wlNys3h3StJXtCIdjkNLv9\n-----END PRIVATE KEY-----\n";

extern fn test_pid() -> i32 = "getpid";

extern fn test_unlink(path: const u8[:]) -> i32 = "unlink";

struct H2Frame {
    frame_type: u8,
    flags: u8,
    stream_id: u32,
    payload: u8[>..],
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

fn h2_read_frame(fd: silly_transport::Descriptor) -> H2Frame {
    let hdr = tunnel_failover_helpers::read_exact_raw(fd, 9);
    let flen = ((hdr[0] as i64) << 16) | ((hdr[1] as i64) << 8) | (hdr[2] as i64);
    let ftype = hdr[3];
    let fflags = hdr[4];
    let sid = (((hdr[5] & 0x7f) as u32) << 24) | ((hdr[6] as u32) << 16)
        | ((hdr[7] as u32) << 8) | (hdr[8] as u32);
    var payload: u8[>..] = [];
    if flen > 0 {
        payload = tunnel_failover_helpers::read_exact_raw(fd, flen);
    }
    return H2Frame {
        frame_type: ftype,
        flags: fflags,
        stream_id: sid,
        payload: payload,
    };
}

fn push_hpack_field(fields: hpack::HpackFields&, name: const u8[:], value: const u8[:]) {
    let offset = fields.bytes.len;
    fields.fields.push(hpack::HpackField {
        name_offset: offset,
        name_length: name.len,
        value_offset: offset + name.len,
        value_length: value.len,
    });
    fields.bytes.append(name);
    fields.bytes.append(value);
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
    let up = thread_spawn(tunnel_failover_helpers::ws_echo_upstream, lfd, false);

    let url_a = str("http://127.0.0.1:", dead_port);
    let url_b = str("http://127.0.0.1:", live_port);
    let members = [
        silly_client::Backend {
            url: url_a,
            weight: 10
        },
        silly_client::Backend {
            url: url_b,
            weight: 1
        },
    ];
    let pool_res = silly_client::register_backend_pool(cl, "ws-pool", members,
        silly_client::BackendBalancer.RoundRobin);
    assert(pool_res.ok);

    let srv = tunnel_failover_helpers::start_proxy(tunnel_failover_helpers::AppState {
        client: cl,
        pool: pool_res.pool,
        ..
    });
    var ds = tunnel_failover_helpers::connect_tcp(srv.port);
    tunnel_failover_helpers::write_all_raw(ds, "GET /ws HTTP/1.1\r\nHost: proxy\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    let head = tunnel_failover_helpers::read_until_head(ds);
    assert(find(head, "HTTP/1.1 101 ") == 0);
    assert(find(head, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") >= 0);
    tunnel_failover_helpers::write_all_raw(ds, "PING");
    assert(tunnel_failover_helpers::read_exact_raw(ds, 4) == "PONG");
    let _ = silly_transport::close(ds);
    assert(thread_wait(up));
    tunnel_failover_helpers::stop_proxy(srv.wake, srv.thread_id);
}

fn test_unix_upstream(cl: silly_client::Client) {
    let sock_path = str("/tmp/silly-tunnel-ws-", test_pid(), ".sock");
    let _ = test_unlink(sock_path);
    var ua = silly_transport::acquire_unix(sock_path, "", "", 384, false);
    var udesc = silly_transport::take_unix_listener(ua);
    assert(udesc.fd >= 0);
    let ufd = udesc.fd;
    udesc.fd = -1;
    let up = thread_spawn(tunnel_failover_helpers::ws_echo_upstream, ufd, false);

    var turl: u8[..256] = [];
    turl.append("http://[unix:");
    turl.append(sock_path);
    turl.append("]");
    let srv = tunnel_failover_helpers::start_proxy(tunnel_failover_helpers::AppState {
        client: cl,
        target_url: turl,
        ..
    });
    var ds = tunnel_failover_helpers::connect_tcp(srv.port);
    tunnel_failover_helpers::write_all_raw(ds, "GET /unix HTTP/1.1\r\nHost: proxy\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    let head = tunnel_failover_helpers::read_until_head(ds);
    assert(find(head, "HTTP/1.1 101 ") == 0);
    tunnel_failover_helpers::write_all_raw(ds, "PING");
    assert(tunnel_failover_helpers::read_exact_raw(ds, 4) == "PONG");
    let _ = silly_transport::close(ds);
    assert(thread_wait(up));
    tunnel_failover_helpers::stop_proxy(srv.wake, srv.thread_id);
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
    let up = thread_spawn(tunnel_failover_helpers::tls_ws_echo_upstream, lfd, sctx.handle, sprov);

    var turl: u8[..256] = [];
    turl.append(str("https://127.0.0.1:", live_port));
    let srv = tunnel_failover_helpers::start_proxy(tunnel_failover_helpers::AppState {
        client: cl,
        target_url: turl,
        proxy_protocol: true,
        ..
    });
    var ds = tunnel_failover_helpers::connect_tcp(srv.port);
    tunnel_failover_helpers::write_all_raw(ds, "GET /tls HTTP/1.1\r\nHost: proxy\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    let head = tunnel_failover_helpers::read_until_head(ds);
    assert(find(head, "HTTP/1.1 101 ") == 0);
    tunnel_failover_helpers::write_all_raw(ds, "TLS!");
    assert(tunnel_failover_helpers::read_exact_raw(ds, 4) == "OKAY");
    let _ = silly_transport::close(ds);
    assert(thread_wait(up));
    tunnel_failover_helpers::stop_proxy(srv.wake, srv.thread_id);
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
    let up = thread_spawn(tunnel_failover_helpers::ws_echo_upstream, lfd, true);

    var turl: u8[..256] = [];
    turl.append(str("http://127.0.0.1:", live_port));
    let srv = tunnel_failover_helpers::start_proxy(tunnel_failover_helpers::AppState {
        client: cl,
        target_url: turl,
        ..
    });
    var ds = tunnel_failover_helpers::connect_tcp(srv.port);
    tunnel_failover_helpers::write_all_raw(ds, "GET /ws HTTP/1.1\r\nHost: proxy\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    let head = tunnel_failover_helpers::read_until_head(ds);
    assert(find(head, "HTTP/1.1 403 ") == 0);
    assert(find(head, "X-Reason: blocked") >= 0);
    assert(tunnel_failover_helpers::read_exact_raw(ds, 9) == "forbidden");
    let _ = silly_transport::close(ds);
    assert(thread_wait(up));
    tunnel_failover_helpers::stop_proxy(srv.wake, srv.thread_id);
}

fn test_h2_extended_connect_wire(cl: silly_client::Client) {
    var live_l = silly_transport::listen("127.0.0.1", 0, 8);
    assert(live_l.status == silly_transport::IoStatus.Ready);
    let live_port = silly_transport::local_port(live_l.descriptor).count as i32;
    let lfd = live_l.descriptor.fd;
    live_l.descriptor.fd = -1;
    let up = thread_spawn(tunnel_failover_helpers::ws_echo_upstream, lfd, false);

    var turl: u8[..256] = [];
    turl.append(str("http://127.0.0.1:", live_port));
    let srv = tunnel_failover_helpers::start_proxy(tunnel_failover_helpers::AppState {
        client: cl,
        target_url: turl,
        ..
    });
    var ds = tunnel_failover_helpers::connect_tcp(srv.port);
    tunnel_failover_helpers::write_all_raw(ds, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    tunnel_failover_helpers::write_all_raw(ds, h2_frame(4, 0, 0, []));
    var fields = hpack::HpackFields {
        ..
    };
    push_hpack_field(fields, ":method", "CONNECT");
    push_hpack_field(fields, ":protocol", "websocket");
    push_hpack_field(fields, ":scheme", "http");
    push_hpack_field(fields, ":authority", "localhost");
    push_hpack_field(fields, ":path", "/ws-h2");
    var hdr_block: u8[..silly::H2_HEADER_BLOCK_MAX] = [];
    assert(hpack::encode(fields, hdr_block, -1) == hpack::HpackResult.Ok);
    tunnel_failover_helpers::write_all_raw(ds, h2_frame(1, 0x04, 1, hdr_block));

    var decoder = hpack::HpackDecoder {
        ..
    };
    var got_200 = false;
    while !got_200 {
        let frame = h2_read_frame(ds);
        if frame.frame_type == 4 && (frame.flags & 1) == 0 {
            tunnel_failover_helpers::write_all_raw(ds, h2_frame(4, 1, 0, []));
        } else if frame.frame_type == 1 && frame.stream_id == 1 {
            var dec_fields = hpack::HpackFields {
                ..
            };
            assert(hpack::decode(decoder, frame.payload, dec_fields) == hpack::HpackResult.Ok);
            let f = dec_fields.fields[0];
            assert(dec_fields.bytes[f.value_offset..f.value_offset + f.value_length] == "200");
            got_200 = true;
        }
    }
    tunnel_failover_helpers::write_all_raw(ds, h2_frame(0, 0, 1, "PING"));
    var got_pong = false;
    while !got_pong {
        let frame = h2_read_frame(ds);
        if frame.frame_type == 0 && frame.stream_id == 1 {
            assert(frame.payload == "PONG");
            got_pong = true;
        }
    }
    let _ = silly_transport::close(ds);
    assert(thread_wait(up));
    tunnel_failover_helpers::stop_proxy(srv.wake, srv.thread_id);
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
