import quill from "../../../vendors/quill";
import silly from "../../..";
import test_helpers from "../../support/shared";

import os;
import std;

import test_helpers.web.body_socket_fixture;
import test_helpers.web.connection_socket_fixture;

fn test_sidecar_unit() {
    let ae_all = silly::parse_accept_encoding("gzip, br, zstd");
    assert(silly::select_sidecar_mask(ae_all, silly::SidecarPolicy.On, false, false) == silly::SIDECAR_ALL);
    assert(silly::select_sidecar_mask(ae_all, silly::SidecarPolicy.Off, true, false) == silly::SIDECAR_NONE);
    assert(silly::select_sidecar_mask(ae_all, silly::SidecarPolicy.Inherit, false, false) == silly::SIDECAR_NONE);
    assert(silly::select_sidecar_mask(ae_all, silly::SidecarPolicy.Inherit, true, false) == silly::SIDECAR_ALL);
    assert(silly::select_sidecar_mask(ae_all, silly::SidecarPolicy.GzipOnly, true, false) == silly::SIDECAR_GZIP);
    assert(silly::select_sidecar_mask(ae_all, silly::SidecarPolicy.On, true, true) == silly::SIDECAR_NONE);

    assert(silly::sidecar_mask_for_path(silly::SIDECAR_ALL, "/app.js", false, silly::EMPTY_COMPILED_MIME_MAP) == silly::SIDECAR_ALL);
    assert(silly::sidecar_mask_for_path(silly::SIDECAR_ALL, "/pic.png", false, silly::EMPTY_COMPILED_MIME_MAP) == silly::SIDECAR_NONE);
    assert(silly::sidecar_mask_for_path(silly::SIDECAR_NONE, "/app.js", false, silly::EMPTY_COMPILED_MIME_MAP) == silly::SIDECAR_NONE);

    var custom_map = silly::mime_map_default();
    assert(silly::mime_map_add_with_attributes(custom_map, "foo", "application/x-foo", silly::MimeAttributes {
        is_compressible: true,
        priority: silly::MimePriority.Normal,
    }) == silly::MimeError.None);
    let compiled = silly::mime_map_compile(custom_map);
    assert(silly::sidecar_mask_for_path(silly::SIDECAR_ALL, "/data.foo", true, compiled) == silly::SIDECAR_ALL);
    assert(silly::sidecar_mask_for_path(silly::SIDECAR_ALL, "/data.foo", false, silly::EMPTY_COMPILED_MIME_MAP) == silly::SIDECAR_NONE);

    assert(silly::sidecar_header_value(silly::SidecarEncoding.Brotli) == "br");
    assert(silly::sidecar_header_value(silly::SidecarEncoding.Zstd) == "zstd");
    assert(silly::sidecar_header_value(silly::SidecarEncoding.Gzip) == "gzip");
    assert(silly::sidecar_header_value(silly::SidecarEncoding.Identity) == "");

    let base = silly::FileMetadata {
        size: 100,
        modified_seconds: 1700000000,
        modified_nanoseconds: 123,
        device: 1,
        inode: 2,
        observed_seconds: 1700000010,
        encoding: silly::SidecarEncoding.Identity,
    };
    let e_id = silly::default_file_validator(base).etag;
    var m_br = base;
    m_br.encoding = silly::SidecarEncoding.Brotli;
    var m_zst = base;
    m_zst.encoding = silly::SidecarEncoding.Zstd;
    var m_gz = base;
    m_gz.encoding = silly::SidecarEncoding.Gzip;
    let e_br = silly::default_file_validator(m_br).etag;
    let e_zst = silly::default_file_validator(m_zst).etag;
    let e_gz = silly::default_file_validator(m_gz).etag;
    assert(e_id[..] == "W/\"1-2-100-1700000000-123\"");
    assert(e_br[..] == "W/\"1-2-100-1700000000-123-br\"");
    assert(e_zst[..] == "W/\"1-2-100-1700000000-123-zstd\"");
    assert(e_gz[..] == "W/\"1-2-100-1700000000-123-gzip\"");
}

enum Route {
    Direct,
    PrefixOn,
    PrefixOff,
    PrefixCustomMime,
}

struct App {
    executor: silly::FileExecutor,
    root: silly::FileRoot,
    custom_mime: silly::MimeMap,
}

struct Started {
}

fn handle(ctx: silly::Context<App, silly::StaticTransfer> & , route: Route) {
    let app = ctx.app;
    if route == Route.Direct {
        let mount = silly::file_mount_with_sidecars(silly::FileMount {
            executor: app.executor,
            root: app.root,
            ..
        }, silly::SidecarPolicy.On);
        let path = silly::route_request_path(ctx.request.target);
        let rel = if path.len > 7 {
            path[7..]
        } else {
            "/"
        };
        silly::static_mount_response(ctx, mount, rel);
        return from silly::endpoint;
    }
    if route == Route.PrefixOff {
        let mount = silly::file_mount_with_sidecars(silly::FileMount {
            executor: app.executor,
            root: app.root,
            ..
        }, silly::SidecarPolicy.Off);
        silly::try_static_mount(ctx, mount);
        return from silly::endpoint;
    }
    if route == Route.PrefixCustomMime {
        let mount = silly::file_mount_with_sidecars(silly::FileMount {
            executor: app.executor,
            root: app.root,
            ..
        }, silly::SidecarPolicy.On);
        let compiled = silly::mime_map_compile(app.custom_mime);
        silly::try_static_mount(ctx, mount, true, compiled);
        return from silly::endpoint;
    }
    let mount = silly::file_mount_with_default_index(silly::file_mount_with_sidecars(silly::FileMount {
        executor: app.executor,
        root: app.root,
        ..
    }, silly::SidecarPolicy.On));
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
    silly::get(router, "/direct/*path", Route.Direct);
    silly::head(router, "/direct/*path", Route.Direct);
    router.prefix("/on", [Route.PrefixOn]);
    router.prefix("/off", [Route.PrefixOff]);
    router.prefix("/custom", [Route.PrefixCustomMime]);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    var custom_mime = silly::mime_map_default();
    assert(silly::mime_map_add_with_attributes(custom_mime, "foo", "application/x-foo", silly::MimeAttributes {
        is_compressible: true,
        priority: silly::MimePriority.Normal,
    }) == silly::MimeError.None);
    var app = App {
        executor: executor,
        root: root,
        custom_mime: copy(custom_mime),
    };
    let options = silly::ServerOptions {
        poll_timeout_ms: 10,
        ..
    };
    let res = silly::run_prepared_stream_server<Route, App, silly::StaticTransfer>(
        options,
        silly_transport::Descriptor {
            fd: listener_fd
        },
        silly_transport::Descriptor {
            fd: wake_fd
        },
        plan,
        app,
        handle,
        silly::static_file_step,
        lifecycle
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

fn setup_docroot() {
    let base = "/tmp/silly_sidecars_test_docroot";
    assert(make_dir(base));
    assert(make_dir("/tmp/silly_sidecars_test_docroot/idx"));
    assert(write_file("/tmp/silly_sidecars_test_docroot/app.txt", "PLAIN-BODY"));
    assert(write_file("/tmp/silly_sidecars_test_docroot/app.txt.br", "BROTLI-BODY"));
    assert(write_file("/tmp/silly_sidecars_test_docroot/app.txt.zst", "ZST-BODY"));
    assert(write_file("/tmp/silly_sidecars_test_docroot/app.txt.zstd", "ZSTD-BODY"));
    assert(write_file("/tmp/silly_sidecars_test_docroot/app.txt.gz", "GZIP-BODY"));
    assert(write_file("/tmp/silly_sidecars_test_docroot/zonly.txt", "ZONLY-ORIG"));
    assert(write_file("/tmp/silly_sidecars_test_docroot/zonly.txt.zstd", "ZONLY-ZSTD"));
    assert(write_file("/tmp/silly_sidecars_test_docroot/plain.txt", "ONLY-PLAIN"));
    assert(write_file("/tmp/silly_sidecars_test_docroot/pic.png", "PNG-BYTES"));
    assert(write_file("/tmp/silly_sidecars_test_docroot/pic.png.br", "PNG-BR"));
    assert(write_file("/tmp/silly_sidecars_test_docroot/data.foo", "FOO-ORIG"));
    assert(write_file("/tmp/silly_sidecars_test_docroot/data.foo.br", "FOO-BR"));
    assert(write_file("/tmp/silly_sidecars_test_docroot/idx/index.html", "INDEX-ORIG"));
    assert(write_file("/tmp/silly_sidecars_test_docroot/idx/index.html.br", "INDEX-BR"));
}

fn cleanup_docroot() {
    let _ = delete_file("/tmp/silly_sidecars_test_docroot/app.txt");
    let _ = delete_file("/tmp/silly_sidecars_test_docroot/app.txt.br");
    let _ = delete_file("/tmp/silly_sidecars_test_docroot/app.txt.zst");
    let _ = delete_file("/tmp/silly_sidecars_test_docroot/app.txt.zstd");
    let _ = delete_file("/tmp/silly_sidecars_test_docroot/app.txt.gz");
    let _ = delete_file("/tmp/silly_sidecars_test_docroot/zonly.txt");
    let _ = delete_file("/tmp/silly_sidecars_test_docroot/zonly.txt.zstd");
    let _ = delete_file("/tmp/silly_sidecars_test_docroot/plain.txt");
    let _ = delete_file("/tmp/silly_sidecars_test_docroot/pic.png");
    let _ = delete_file("/tmp/silly_sidecars_test_docroot/pic.png.br");
    let _ = delete_file("/tmp/silly_sidecars_test_docroot/data.foo");
    let _ = delete_file("/tmp/silly_sidecars_test_docroot/data.foo.br");
    let _ = delete_file("/tmp/silly_sidecars_test_docroot/idx/index.html");
    let _ = delete_file("/tmp/silly_sidecars_test_docroot/idx/index.html.br");
    let _ = delete_dir("/tmp/silly_sidecars_test_docroot/idx");
    let _ = delete_dir("/tmp/silly_sidecars_test_docroot");
}

fn verify_live_requests(port: i32) {
    // 1. Preference order: br > zstd > gzip
    let r_br = exchange_raw(port, "GET /on/app.txt HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip, zstd, br\r\nConnection: close\r\n\r\n");
    assert(find(r_br, "200 OK") >= 0);
    assert(find(r_br, "Content-Encoding: br") >= 0);
    assert(find(r_br, "Vary: Accept-Encoding") >= 0);
    assert(find(r_br, "BROTLI-BODY") >= 0);

    // 2. br;q=0 exclusion falls through to zstd (.zst preferred over .zstd)
    let r_zst = exchange_raw(port, "GET /on/app.txt HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: br;q=0, zstd, gzip\r\nConnection: close\r\n\r\n");
    assert(find(r_zst, "200 OK") >= 0);
    assert(find(r_zst, "Content-Encoding: zstd") >= 0);
    assert(find(r_zst, "ZST-BODY") >= 0);

    // 3. .zstd fallback when .zst absent
    let r_zstd = exchange_raw(port, "GET /on/zonly.txt HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: zstd\r\nConnection: close\r\n\r\n");
    assert(find(r_zstd, "Content-Encoding: zstd") >= 0);
    assert(find(r_zstd, "ZONLY-ZSTD") >= 0);

    // 4. gzip fallback
    let r_gz = exchange_raw(port, "GET /on/app.txt HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n");
    assert(find(r_gz, "Content-Encoding: gzip") >= 0);
    assert(find(r_gz, "GZIP-BODY") >= 0);

    // 5. Identity + distinct ETags + If-None-Match
    let r_id = exchange_raw(port, "GET /on/app.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert(find(r_id, "Content-Encoding:") < 0);
    assert(find(r_id, "Vary: Accept-Encoding") >= 0);
    assert(find(r_id, "PLAIN-BODY") >= 0);
    let etag_id = extract_etag(r_id);
    let etag_br = extract_etag(r_br);
    let etag_zst = extract_etag(r_zst);
    let etag_gz = extract_etag(r_gz);
    assert(etag_id != etag_br && etag_br != etag_zst && etag_zst != etag_gz);

    let r_inm_miss = exchange_raw(port, str("GET /on/app.txt HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: br\r\nIf-None-Match: ", etag_id, "\r\nConnection: close\r\n\r\n"));
    assert(find(r_inm_miss, "200 OK") >= 0);
    assert(find(r_inm_miss, "Content-Encoding: br") >= 0);

    let r_inm_hit = exchange_raw(port, str("GET /on/app.txt HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: br\r\nIf-None-Match: ", etag_br, "\r\nConnection: close\r\n\r\n"));
    assert(find(r_inm_hit, "304 Not Modified") >= 0);
    assert(find(r_inm_hit, "Content-Encoding: br") >= 0);
    assert(find(r_inm_hit, "Vary: Accept-Encoding") >= 0);

    // 6. Range single, multipart, 416, If-Range, HEAD
    let r_rng = exchange_raw(port, "GET /on/app.txt HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: br\r\nRange: bytes=0-3\r\nConnection: close\r\n\r\n");
    assert(find(r_rng, "206 Partial Content") >= 0);
    assert(find(r_rng, "Content-Encoding: br") >= 0);
    assert(find(r_rng, "Content-Range: bytes 0-3/11") >= 0);
    assert(find(r_rng, "BROT") >= 0);

    let r_mp = exchange_raw(port, "GET /on/app.txt HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: zstd\r\nRange: bytes=0-1,2-3\r\nConnection: close\r\n\r\n");
    assert(find(r_mp, "206 Partial Content") >= 0);
    assert(find(r_mp, "multipart/byteranges") >= 0);
    assert(find(r_mp, "Content-Encoding: zstd") >= 0);

    let r_416 = exchange_raw(port, "GET /on/app.txt HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: br\r\nRange: bytes=999-1000\r\nConnection: close\r\n\r\n");
    assert(find(r_416, "416 Range Not Satisfiable") >= 0);

    let r_ifr = exchange_raw(port, str("GET /on/app.txt HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: br\r\nRange: bytes=0-3\r\nIf-Range: ", etag_id, "\r\nConnection: close\r\n\r\n"));
    assert(find(r_ifr, "200 OK") >= 0);
    assert(find(r_ifr, "BROTLI-BODY") >= 0);

    let r_head = exchange_raw(port, "HEAD /direct/app.txt HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: br\r\nConnection: close\r\n\r\n");
    assert(find(r_head, "200 OK") >= 0);
    assert(find(r_head, "Content-Encoding: br") >= 0);
    assert(find(r_head, "Content-Length: 11") >= 0);
    assert(find(r_head, "BROTLI-BODY") < 0);

    // 7. 406 when identity;q=0 and no sidecar exists
    let r_406 = exchange_raw(port, "GET /on/plain.txt HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: br, identity;q=0\r\nConnection: close\r\n\r\n");
    assert(find(r_406, "HTTP/1.1 406") >= 0);

    // 8. Non-compressible .png and SidecarPolicy.Off omit Vary and serve identity
    let r_png = exchange_raw(port, "GET /on/pic.png HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: br\r\nConnection: close\r\n\r\n");
    assert(find(r_png, "Content-Encoding:") < 0);
    assert(find(r_png, "Vary: Accept-Encoding") < 0);
    assert(find(r_png, "PNG-BYTES") >= 0);

    let r_off = exchange_raw(port, "GET /off/app.txt HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: br, zstd, gzip\r\nConnection: close\r\n\r\n");
    assert(find(r_off, "Content-Encoding:") < 0);
    assert(find(r_off, "Vary: Accept-Encoding") < 0);
    assert(find(r_off, "PLAIN-BODY") >= 0);

    // 9. Custom CompiledMimeMap enables .foo compressibility
    let r_custom = exchange_raw(port, "GET /custom/data.foo HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: br\r\nConnection: close\r\n\r\n");
    assert(find(r_custom, "Content-Encoding: br") >= 0);
    assert(find(r_custom, "FOO-BR") >= 0);

    // 10. Rank 50 file.index serving index.html.br
    let r_idx = exchange_raw(port, "GET /on/idx/ HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: br\r\nConnection: close\r\n\r\n");
    assert(find(r_idx, "200 OK") >= 0);
    assert(find(r_idx, "Content-Encoding: br") >= 0);
    assert(find(r_idx, "INDEX-BR") >= 0);
}

fn test_live_sidecars() {
    qlimit<Started>(1);
    setup_docroot();

    var root = silly::open_file_root("/tmp/silly_sidecars_test_docroot");
    assert(root.ok);
    var pool = silly::start_file_executor();
    assert(pool.ok);

    var listener = silly_transport::listen("127.0.0.1", 0, 16);
    assert(listener.status == silly_transport::IoStatus.Ready);
    let port = silly_transport::local_port(listener.descriptor).count as i32;
    var wake = silly_transport::wake_pair();
    assert(wake.status == silly_transport::IoStatus.Ready);

    let owner = thread_spawn(server_main, listener.descriptor.fd, wake.reader.fd, pool.executor, root.root);
    listener.descriptor.fd = -1;
    wake.reader.fd = -1;
    let _ = qget<Started>();

    verify_live_requests(port);

    let _ = silly_transport::notify(wake.writer);
    assert(thread_wait(owner));
    silly_transport::close(wake.writer);
    silly::close_file_root(root.root);
    silly::stop_file_executor(pool.executor);
    cleanup_docroot();
}

fn main() {
    test_sidecar_unit();
    test_live_sidecars();
    print("sidecars unit and socket tests passed\n");
}
