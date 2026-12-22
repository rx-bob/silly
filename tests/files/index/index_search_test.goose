import quill from "../../../vendors/quill";
import silly from "../../..";
import test_helpers from "../../support/shared";

import os;
import std;

import test_helpers.web.body_socket_fixture;
import test_helpers.web.connection_socket_fixture;

fn test_index_list_unit() {
    assert(silly::DEFAULT_COMPILED_INDEX_LIST.entries.len == 3);
    assert(silly::DEFAULT_COMPILED_INDEX_LIST.entries[0].name[..] == "index.html");
    assert(silly::DEFAULT_COMPILED_INDEX_LIST.entries[1].name[..] == "index.htm");
    assert(silly::DEFAULT_COMPILED_INDEX_LIST.entries[2].name[..] == "index.txt");
    assert(silly::EMPTY_COMPILED_INDEX_LIST.entries.len == 0);

    assert(silly::index_valid_name("index.html"));
    assert(silly::index_valid_name("app.wasm"));
    assert(silly::index_valid_name("100%index.html"));
    assert(!silly::index_valid_name(""));
    assert(!silly::index_valid_name("."));
    assert(!silly::index_valid_name(".."));
    assert(!silly::index_valid_name("sub/index.html"));
    assert(!silly::index_valid_name("sub\\index.html"));
    assert(!silly::index_valid_name("bad\0name"));
    assert(!silly::index_valid_name("bad\nname"));

    var long_name: u8[>..] = [];
    for _ in 256 {
        long_name.push('a');
    }
    assert(!silly::index_valid_name(long_name));

    var list = silly::index_list_empty();
    assert(silly::index_list_add(list, "first.html") == silly::IndexError.None);
    assert(silly::index_list_add(list, "second.txt") == silly::IndexError.None);
    assert(silly::index_list_add(list, "first.html") == silly::IndexError.None);
    assert(list.entries.len == 2);

    var cloned = silly::index_list_clone(list);
    assert(silly::index_list_equal(list.entries, cloned.entries));
    silly::index_list_clear(cloned);
    assert(cloned.entries.len == 0);
    assert(list.entries.len == 2);

    var capped = silly::index_list_empty();
    for i in 64 {
        var name: u8[>..] = [];
        name.append("f");
        name.push(('a' + (i / 26)) as u8);
        name.push(('a' + (i % 26)) as u8);
        assert(silly::index_list_add(capped, name) == silly::IndexError.None);
    }
    assert(silly::index_list_add(capped, "overflow.html") == silly::IndexError.EntryLimit);

    var out: u8[..4096] = [];
    assert(silly::index_build_candidate_path(out, "/dir/", "100%ok.html"));
    assert(out[..] == "/dir/100%25ok.html");
    assert(!silly::index_build_candidate_path(out, "/dir", "index.html"));
    assert(!silly::index_build_candidate_path(out, "dir/", "index.html"));

    var big_dir: u8[>..] = [];
    big_dir.push('/');
    for _ in 4090 {
        big_dir.push('x');
    }
    big_dir.push('/');
    assert(!silly::index_build_candidate_path(out, big_dir, "index.html"));
}

enum Route {
    Direct,
    PrefixDefault,
    PrefixList,
    PrefixReject,
    Fallback,
}

struct App {
    executor: silly::FileExecutor,
    root: silly::FileRoot,
}

struct Started {
}

fn handle(ctx: silly::Context<App, silly::StaticTransfer> & , route: Route) {
    let app = ctx.app;
    if route == Route.Direct {
        let mount = silly::file_mount_with_default_index(silly::FileMount {
            executor: app.executor,
            root: app.root,
            directory_policy: silly::DirectoryPolicy.List,
            ..
        });
        let path = silly::route_request_path(ctx.request.target);
        let rel = if path.len > 7 {
            path[7..]
        } else {
            "/"
        };
        silly::static_mount_response(ctx, mount, rel);
        return from silly::endpoint;
    }
    if route == Route.PrefixDefault {
        let mount = silly::file_mount_with_default_index(silly::FileMount {
            executor: app.executor,
            root: app.root,
            directory_policy: silly::DirectoryPolicy.Reject,
            ..
        });
        silly::try_static_mount(ctx, mount);
        return from silly::endpoint;
    }
    if route == Route.PrefixList {
        let mount = silly::file_mount_with_default_index(silly::FileMount {
            executor: app.executor,
            root: app.root,
            directory_policy: silly::DirectoryPolicy.List,
            ..
        });
        silly::try_static_mount(ctx, mount);
        return from silly::endpoint;
    }
    if route == Route.PrefixReject {
        let mount = silly::file_mount_with_default_index(silly::FileMount {
            executor: app.executor,
            root: app.root,
            directory_policy: silly::DirectoryPolicy.Reject,
            ..
        });
        silly::try_static_mount(ctx, mount);
        return from silly::endpoint;
    }
    silly::respond_text(ctx, 200, "fallback-ok");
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

fn declare_routes(router: silly::Router<Route>&) {
    silly::get(router, "/direct/*path", Route.Direct);
    silly::head(router, "/direct/*path", Route.Direct);
    router.prefix("/pref", [Route.PrefixDefault, Route.Fallback]);
    router.prefix("/list", [Route.PrefixList]);
    router.prefix("/reject", [Route.PrefixReject]);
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
    declare_routes(router);
    let plan = silly::prepare(router);
    assert(plan.issue.error == silly::RouteError.None);
    var app = App {
        executor: executor,
        root: root,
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

fn setup_index_search_docroot() {
    assert(make_dir("/tmp/silly_index_search_test_docroot"));
    assert(make_dir("/tmp/silly_index_search_test_docroot/d1"));
    assert(make_dir("/tmp/silly_index_search_test_docroot/d2"));
    assert(make_dir("/tmp/silly_index_search_test_docroot/d3"));
    assert(make_dir("/tmp/silly_index_search_test_docroot/d3/index.html"));
    assert(make_dir("/tmp/silly_index_search_test_docroot/empty"));
    assert(write_file("/tmp/silly_index_search_test_docroot/d1/index.html", "HTML-ONE"));
    assert(write_file("/tmp/silly_index_search_test_docroot/d1/index.htm", "HTM-ONE"));
    assert(write_file("/tmp/silly_index_search_test_docroot/d2/index.htm", "HTM-TWO"));
    assert(write_file("/tmp/silly_index_search_test_docroot/d2/index.txt", "TXT-TWO"));
    assert(write_file("/tmp/silly_index_search_test_docroot/d3/index.txt", "TXT-THREE"));
}

fn cleanup_index_search_docroot() {
    let _ = delete_file("/tmp/silly_index_search_test_docroot/d1/index.html");
    let _ = delete_file("/tmp/silly_index_search_test_docroot/d1/index.htm");
    let _ = delete_file("/tmp/silly_index_search_test_docroot/d2/index.htm");
    let _ = delete_file("/tmp/silly_index_search_test_docroot/d2/index.txt");
    let _ = delete_file("/tmp/silly_index_search_test_docroot/d3/index.txt");
    let _ = delete_dir("/tmp/silly_index_search_test_docroot/d3/index.html");
    let _ = delete_dir("/tmp/silly_index_search_test_docroot/d1");
    let _ = delete_dir("/tmp/silly_index_search_test_docroot/d2");
    let _ = delete_dir("/tmp/silly_index_search_test_docroot/d3");
    let _ = delete_dir("/tmp/silly_index_search_test_docroot/empty");
    let _ = delete_dir("/tmp/silly_index_search_test_docroot");
}

fn assert_exchange_pair(port: i32, req: const u8[:], a: const u8[:], b: const u8[:]) {
    let resp = exchange_raw(port, req);
    assert(find(resp, a) >= 0);
    assert(find(resp, b) >= 0);
}

fn verify_live_index_requests(port: i32) {
    assert_exchange_pair(
        port,
        "GET /pref/d1/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        "200 OK",
        "HTML-ONE",
    );
    assert_exchange_pair(
        port,
        "GET /pref/d2/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        "200 OK",
        "HTM-TWO",
    );
    assert_exchange_pair(
        port,
        "GET /pref/d3/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        "200 OK",
        "TXT-THREE",
    );
    assert_exchange_pair(
        port,
        "GET /pref/d1?q=1&b=2 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        "301 Moved Permanently",
        "Location: /pref/d1/?q=1&b=2",
    );

    let r5 = exchange_raw(port, "HEAD /pref/d1/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert(find(r5, "200 OK") >= 0);
    assert(find(r5, "Content-Length: 8") >= 0);
    assert(find(r5, "HTML-ONE") < 0);

    assert_exchange_pair(
        port,
        "GET /pref/d1/ HTTP/1.1\r\nHost: localhost\r\nRange: bytes=0-3\r\nConnection: close\r\n\r\n",
        "206 Partial Content",
        "HTML",
    );
    assert_exchange_pair(
        port,
        "GET /pref/empty/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        "200 OK",
        "fallback-ok",
    );
    assert_exchange_pair(
        port,
        "GET /list/empty/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        "200 OK",
        "text/html",
    );

    let r9 = exchange_raw(port, "GET /reject/empty/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert(find(r9, "404 Not Found") >= 0);

    assert_exchange_pair(
        port,
        "GET /direct/d3/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        "200 OK",
        "TXT-THREE",
    );

    let r11 = exchange_raw(port, "GET /direct/d1?q=1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert(find(r11, "302 Found") >= 0);
}

fn test_live_index_search() {
    qlimit<Started>(1);
    setup_index_search_docroot();

    var root = silly::open_file_root("/tmp/silly_index_search_test_docroot");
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

    verify_live_index_requests(port);

    let _ = silly_transport::notify(wake.writer);
    assert(thread_wait(owner));
    silly_transport::close(wake.writer);
    silly::close_file_root(root.root);
    silly::stop_file_executor(pool.executor);
    cleanup_index_search_docroot();
}

fn main() {
    test_index_list_unit();
    test_live_index_search();
    print("index search unit and socket tests passed\n");
}
