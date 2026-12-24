import quill from "../../../vendors/quill";
import silly from "../../..";
import test_helpers from "../../support/shared";

import os;
import std;

import test_helpers.web.body_socket_fixture;
import test_helpers.web.connection_socket_fixture;

fn make_gzip(input: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    let cap = input.len + 128;
    for _ in 0..cap {
        out.push(0);
    }
    let n = silly::compress_oneshot(silly::CompressionCodec.Gzip, 6, input, out[..]);
    assert(n > 0);
    var trimmed: u8[>..] = [];
    trimmed.append(out[..n]);
    return trimmed;
}

fn inflate_all(input: const u8[:], ok_out: bool&) -> u8[>..] {
    var out: u8[>..] = [];
    let h = silly::gunzip_stream_open();
    assert(h != 0);
    assert(silly::silly_compress_active_slots() >= 1);
    var pos: i64 = 0;
    var buf: u8[256] = [0; 256];
    ok_out = false;
    for _ in 0..2000 {
        var consumed: i64 = 0;
        var produced: i64 = 0;
        let rc = silly::compress_stream_step(
            h,
            input[pos..],
            buf[..],
            silly::COMPRESS_FLUSH_FINISH,
            consumed,
            produced,
        );
        pos += consumed;
        if produced > 0 {
            out.append(buf[..produced]);
        }
        if rc == silly::COMPRESS_STEP_DONE {
            ok_out = true;
            break;
        }
        if rc == silly::COMPRESS_STEP_ERROR {
            break;
        }
    }
    silly::compress_stream_close(h);
    assert(silly::silly_compress_active_slots() == 0);
    return out;
}

fn test_unit_open_mask_and_codec() {
    let ae_all = silly::parse_accept_encoding("gzip, br, zstd");
    let ae_br = silly::parse_accept_encoding("br");
    let ae_id = silly::parse_accept_encoding("", false);
    let ae_bad = silly::parse_accept_encoding("gzip;q=invalid");
    let co = silly::SIDECAR_COMPRESSED_ONLY;
    let gz = silly::SIDECAR_GUNZIP;

    assert(silly::select_sidecar_open_mask(ae_all, silly::SidecarPolicy.Off, true, false) == 0);
    assert(silly::select_sidecar_open_mask(ae_id, silly::SidecarPolicy.On, false, false) == 0);
    let m_on_br = silly::select_sidecar_open_mask(ae_br, silly::SidecarPolicy.On, false, false);
    assert(m_on_br == (silly::SIDECAR_BROTLI | co));
    let m_gz_id = silly::select_sidecar_open_mask(ae_id, silly::SidecarPolicy.Gunzip, false, false);
    assert(m_gz_id == (co | gz));
    let m_gz_br = silly::select_sidecar_open_mask(ae_br, silly::SidecarPolicy.Gunzip, false, false);
    assert(m_gz_br == (silly::SIDECAR_BROTLI | co | gz));
    assert(silly::select_sidecar_open_mask(ae_all, silly::SidecarPolicy.Gunzip, false, true) == 0);
    assert(silly::select_sidecar_open_mask(ae_bad, silly::SidecarPolicy.Gunzip, false, false) == 0);

    let g1 = make_gzip("hello compressed world");
    var ok = false;
    let d1 = inflate_all(g1[..], ok);
    assert(ok);
    assert(d1[..] == "hello compressed world");

    let g2 = make_gzip(" second member");
    var multi: u8[>..] = [];
    multi.append(g1);
    multi.append(g2);
    let d2 = inflate_all(multi[..], ok);
    assert(ok);
    assert(d2[..] == "hello compressed world second member");

    let g_empty = make_gzip("");
    let d_empty = inflate_all(g_empty[..], ok);
    assert(ok);
    assert(d_empty.len == 0);

    let _ = inflate_all(g1[..g1.len - 4], ok);
    assert(!ok);

    var bad_crc: u8[>..] = [];
    bad_crc.append(g1);
    bad_crc[bad_crc.len - 5] = bad_crc[bad_crc.len - 5] ^ 0xFF;
    let _ = inflate_all(bad_crc[..], ok);
    assert(!ok);

    var trailing: u8[>..] = [];
    trailing.append(g1);
    trailing.append("junk");
    let _ = inflate_all(trailing[..], ok);
    assert(!ok);
}

enum Route {
    PrefixOff,
    PrefixOn,
    PrefixGunzip,
}

struct App {
    executor: silly::FileExecutor,
    root: silly::FileRoot,
}

struct Started {
}

fn handle(ctx: silly::Context<App, silly::StaticTransfer> & , route: Route) {
    let app = ctx.app;
    let policy = if route == Route.PrefixOff {
        silly::SidecarPolicy.Off
    } else if route == Route.PrefixOn {
        silly::SidecarPolicy.On
    } else {
        silly::SidecarPolicy.Gunzip
    };
    let mount = silly::file_mount_with_default_index(silly::file_mount_with_sidecars(silly::FileMount {
        executor: app.executor,
        root: app.root,
        ..
    }, policy));
    silly::try_static_mount(ctx, mount);
}

fn lifecycle(app: App&, event: silly::Lifecycle<Route>) -> silly::HookResult {
    match event {
        Start _ => {
            assert(qput(Started {
            }));
        },
        Stop _ => {
            let pending = silly::pending_file_operations(app.executor);
            assert(pending.ok);
            assert(pending.count == 0);
            assert(silly::silly_compress_active_slots() == 0);
        },
        _ => {
        },
    }
    return silly::HookResult.Ok;
}

thread_fn server_main(listener_fd: i32, wake_fd: i32, executor: silly::FileExecutor, root: silly::FileRoot) {
    var entries: silly::RouteEntry<Route>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<Route> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.prefix("/off", [Route.PrefixOff]);
    router.prefix("/on", [Route.PrefixOn]);
    router.prefix("/gunzip", [Route.PrefixGunzip]);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    var app = App {
        executor: executor,
        root: root,
    };
    let res = silly::run_prepared_stream_server<Route, App, silly::StaticTransfer>(
        silly::ServerOptions {
            poll_timeout_ms: 10,
            ..
        },
        silly_transport::Descriptor {
            fd: listener_fd,
        },
        silly_transport::Descriptor {
            fd: wake_fd,
        },
        plan,
        app,
        handle,
        silly::static_file_step,
        lifecycle,
    );
    assert(res.ok);
}

fn exchange_raw(port: i32, req: u8[:]) -> u8[>..] {
    var socket = body_socket::connect(port);
    body_socket::send_bytes(socket, req);
    let result = body_socket::receive_closed(socket);
    silly_transport::close(socket);
    return result;
}

fn extract_etag(resp: u8[:]) -> u8[>..] {
    let idx = find(resp, "ETag: ");
    assert(idx >= 0);
    let start = idx + 6;
    let end = find(resp[start..], "\r\n");
    assert(end > 0);
    var out: u8[>..] = [];
    out.append(resp[start..start + end]);
    return out;
}

fn write_bytes_file(path: const u8[:], data: const u8[:]) {
    assert(write_file(path, data));
}

fn make_bomb_gzip() -> u8[>..] {
    let h = silly::compress_stream_open(silly::CompressionCodec.Gzip, 9);
    assert(h != 0);
    var zeros: u8[4096] = [0; 4096];
    var out_chunk: u8[4096] = [0; 4096];
    var gz: u8[>..] = [];
    for i in 0..1280 {
        let flush = if i == 1279 {
            silly::COMPRESS_FLUSH_FINISH
        } else {
            silly::COMPRESS_FLUSH_NONE
        };
        var pos: i64 = 0;
        for _ in 0..64 {
            var consumed: i64 = 0;
            var produced: i64 = 0;
            let rc = silly::compress_stream_step(
                h,
                zeros[pos..],
                out_chunk[..],
                flush,
                consumed,
                produced,
            );
            pos += consumed;
            if produced > 0 {
                gz.append(out_chunk[..produced]);
            }
            if rc == silly::COMPRESS_STEP_DONE || (rc == silly::COMPRESS_STEP_OK && pos == zeros.len) {
                break;
            }
        }
    }
    silly::compress_stream_close(h);
    assert(silly::silly_compress_active_slots() == 0);
    return gz;
}

fn get_req(port: i32, path: const u8[:], extra: const u8[:]) -> u8[>..] {
    var req: u8[>..] = [];
    req.append("GET ");
    req.append(path);
    req.append(" HTTP/1.1\r\nHost: x\r\n");
    req.append(extra);
    req.append("Connection: close\r\n\r\n");
    return exchange_raw(port, req[..]);
}

fn drain_closed(port: i32, req: u8[:]) -> i64 {
    var socket = body_socket::connect(port);
    body_socket::send_bytes(socket, req);
    var total: i64 = 0;
    var buf: u8[4096] = [0; 4096];
    for _ in 0..4096 {
        let r = silly_transport::read(socket, buf[..]);
        if r.status == silly_transport::IoStatus.Ready && r.count > 0 {
            total += r.count;
            continue;
        }
        if r.status == silly_transport::IoStatus.WouldBlock {
            continue;
        }
        break;
    }
    silly_transport::close(socket);
    return total;
}

fn run_socket_suite(port: i32) {
    let r_off = get_req(port, "/off/only.txt", "Accept-Encoding: gzip\r\n");
    assert(find(r_off, "404 Not Found") >= 0);

    let r_on_id = get_req(port, "/on/only.txt", "");
    assert(find(r_on_id, "404 Not Found") >= 0);

    let r_on_br = get_req(port, "/on/only.txt", "Accept-Encoding: br, gzip\r\n");
    assert(find(r_on_br, "200 OK") >= 0);
    assert(find(r_on_br, "Content-Encoding: br\r\n") >= 0);
    assert(find(r_on_br, "Content-Type: text/plain") >= 0);
    assert(find(r_on_br, "Vary: Accept-Encoding\r\n") >= 0);
    assert(find(r_on_br, "Accept-Ranges: bytes\r\n") >= 0);
    assert(find(r_on_br, "BR-PAYLOAD") >= 0);

    let r_on_range = get_req(port, "/on/only.txt", "Accept-Encoding: br\r\nRange: bytes=0-1\r\n");
    assert(find(r_on_range, "206 Partial Content") >= 0);

    let r_gz_direct = get_req(port, "/gunzip/gzonly.txt", "Accept-Encoding: gzip\r\n");
    assert(find(r_gz_direct, "200 OK") >= 0);
    assert(find(r_gz_direct, "Content-Encoding: gzip\r\n") >= 0);
    let etag_direct = extract_etag(r_gz_direct);

    let r_gz_inflate = get_req(port, "/gunzip/gzonly.txt", "");
    assert(find(r_gz_inflate, "200 OK") >= 0);
    assert(find(r_gz_inflate, "Content-Encoding:") < 0);
    assert(find(r_gz_inflate, "Content-Length:") < 0);
    assert(find(r_gz_inflate, "Transfer-Encoding: chunked\r\n") >= 0);
    assert(find(r_gz_inflate, "Vary: Accept-Encoding\r\n") >= 0);
    assert(find(r_gz_inflate, "Accept-Ranges: none\r\n") >= 0);
    assert(find(r_gz_inflate, "hello gunzip body") >= 0);
    let etag_inflate = extract_etag(r_gz_inflate);
    assert(etag_inflate != etag_direct);

    let r_gz_head = exchange_raw(
        port,
        "HEAD /gunzip/gzonly.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    );
    assert(find(r_gz_head, "200 OK") >= 0);
    assert(find(r_gz_head, "Content-Length:") < 0);
    assert(find(r_gz_head, "Accept-Ranges: none\r\n") >= 0);
    assert(find(r_gz_head, "hello gunzip body") < 0);
    run_gunzip_edge_suite(port, etag_inflate[..]);
}

fn run_gunzip_edge_suite(port: i32, etag_inflate: const u8[:]) {

    var inm_hdr: u8[>..] = [];
    inm_hdr.append("If-None-Match: ");
    inm_hdr.append(etag_inflate);
    inm_hdr.append("\r\n");
    let r_gz_304 = get_req(port, "/gunzip/gzonly.txt", inm_hdr[..]);
    assert(find(r_gz_304, "304 Not Modified") >= 0);
    assert(find(r_gz_304, "hello gunzip body") < 0);

    let r_gz_range = get_req(port, "/gunzip/gzonly.txt", "Range: bytes=0-3\r\n");
    assert(find(r_gz_range, "200 OK") >= 0);
    assert(find(r_gz_range, "Accept-Ranges: none\r\n") >= 0);
    assert(find(r_gz_range, "hello gunzip body") >= 0);

    let r_gz_406 = get_req(port, "/gunzip/gzonly.txt", "Accept-Encoding: identity;q=0\r\n");
    assert(find(r_gz_406, "HTTP/1.1 406") >= 0);

    let r_br_only = get_req(port, "/gunzip/bronly.txt", "");
    assert(find(r_br_only, "404 Not Found") >= 0);

    let r_idx = get_req(port, "/gunzip/idx/", "");
    assert(find(r_idx, "200 OK") >= 0);
    assert(find(r_idx, "<h1>index gunzip</h1>") >= 0);

    let _ = get_req(port, "/gunzip/corrupt.txt", "");
    let bomb_bytes = drain_closed(
        port,
        "GET /gunzip/bomb.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    );
    assert(bomb_bytes < 2000000);
    assert(silly::silly_compress_active_slots() == 0);
}

fn main() {
    test_unit_open_mask_and_codec();

    let dir = "/tmp/silly_compressed_only_gunzip_test";
    let _ = make_dir(dir);
    let _ = make_dir("/tmp/silly_compressed_only_gunzip_test/idx");
    write_bytes_file("/tmp/silly_compressed_only_gunzip_test/only.txt.br", "BR-PAYLOAD");
    let gz_body = make_gzip("hello gunzip body");
    write_bytes_file("/tmp/silly_compressed_only_gunzip_test/gzonly.txt.gz", gz_body[..]);
    write_bytes_file("/tmp/silly_compressed_only_gunzip_test/bronly.txt.br", "ONLY-BR");
    let idx_gz = make_gzip("<h1>index gunzip</h1>");
    write_bytes_file("/tmp/silly_compressed_only_gunzip_test/idx/index.html.gz", idx_gz[..]);
    write_bytes_file("/tmp/silly_compressed_only_gunzip_test/corrupt.txt.gz", "not-a-gzip-stream");
    let bomb = make_bomb_gzip();
    write_bytes_file("/tmp/silly_compressed_only_gunzip_test/bomb.txt.gz", bomb[..]);

    qlimit<Started>(1);
    let exec_res = silly::start_file_executor();
    assert(exec_res.ok);
    let root_res = silly::open_file_root(dir);
    assert(root_res.ok);
    var listener = silly_transport::listen("127.0.0.1", 0, 16);
    assert(listener.status == silly_transport::IoStatus.Ready);
    let port = silly_transport::local_port(listener.descriptor).count as i32;
    var wake = silly_transport::wake_pair();
    assert(wake.status == silly_transport::IoStatus.Ready);

    let owner = thread_spawn(server_main, listener.descriptor.fd, wake.reader.fd, exec_res.executor, root_res.root);
    listener.descriptor.fd = -1;
    wake.reader.fd = -1;
    let _ = qget<Started>();

    run_socket_suite(port);

    let _ = silly_transport::notify(wake.writer);
    assert(thread_wait(owner));
    silly_transport::close(wake.writer);
    silly::close_file_root(root_res.root);
    silly::stop_file_executor(exec_res.executor);
    assert(silly::silly_compress_active_slots() == 0);
    print("compressed-only and gunzip unit and socket tests passed\n");
}
