import quill from "../../../vendors/quill";
import silly from "../../..";
import test_helpers from "../../support/shared";

import os;
import std;

import test_helpers.web.body_socket_fixture;

extern fn c_symlink(target: const u8&, linkpath: const u8&) -> i32 = "symlink";

enum ScriptAction {
    Mount,
    Fallback,
}

fn script_lifecycle(app: ScriptServerApp&, event: silly::Lifecycle<ScriptAction>) -> silly::HookResult {
    return default<silly::HookResult>();
}

fn handle_action(
    ctx: silly::Context<ScriptServerApp, silly::StaticTransfer> & ,
    action: ScriptAction,
) {
    match action {
        Mount => mount_with_scripts(ctx),
        Fallback => fallback_handler(ctx),
    }
}

struct ScriptServerApp {
    executor: silly::FileExecutor = silly::FileExecutor {
    },
    root: silly::FileRoot = silly::FileRoot {
    },
    ext_map: silly::CompiledExtensionMap = silly::EMPTY_COMPILED_EXTENSION_MAP,
    index_list: silly::CompiledIndexList = silly::EMPTY_COMPILED_INDEX_LIST,
}

struct ScriptEchoHandler {
}

fn call(
    h: ScriptEchoHandler,
    ctx: silly::Context<ScriptServerApp, silly::StaticTransfer> & ,
    script: const silly::ScriptResolution&,
) {
    let app_env = silly::env(ctx, "APP_ENV");
    let shared = silly::env(ctx, "SHARED");
    var body: u8[>..] = [];
    body.append("handler=");
    if script.handler_id == 10 {
        body.append("10");
    } else {
        body.append("other");
    }
    body.append("|script=");
    body.append(script.script_name);
    body.append("|path_info=");
    body.append(script.path_info);
    body.append("|local=");
    body.append(script.local_path);
    body.append("|raw=");
    body.append(script.raw_target);
    body.append("|method=");
    body.append(ctx.request.method);
    body.append("|app_env=");
    body.append(app_env.value);
    body.append("|shared=");
    body.append(shared.value);
    body.append("|");
    if ctx.request.method == "POST" {
        body.append("|req_body=");
        match ctx.request.body_state {
            Buffered buf => {
                body.append(buf.bytes);
            },
            _ => {
            },
        }
    }
    silly::respond_text(ctx, 200, body);
}

fn mount_with_scripts(ctx: silly::Context<ScriptServerApp, silly::StaticTransfer> & ) {
    let mount = silly::FileMount {
        executor: ctx.app.executor,
        root: ctx.app.root,
        index_files: ctx.app.index_list,
    };
    silly::try_static_mount_with_handlers<ScriptServerApp, ScriptEchoHandler>(
        ctx,
        mount,
        ctx.app.ext_map,
    );
}

fn fallback_handler(ctx: silly::Context<ScriptServerApp, silly::StaticTransfer> & ) {
    silly::respond_text(ctx, 200, "fallback");
}

fn build_test_ext_map(map: silly::ExtensionHandlerMap&) -> silly::CompiledExtensionMap {
    assert(silly::extension_handler_add_dynamic(map, ".php", 10) == silly::ExtensionHandlerError.Ok);
    let idx_php = silly::extension_find_entry(map, ".php");
    assert(idx_php >= 0);
    assert(silly::extension_handler_add_env(map, ".php", false, "APP_ENV", "php") == silly::ExtensionHandlerError.Ok);
    assert(silly::extension_handler_add_env(map, ".php", true, "SHARED", "") == silly::ExtensionHandlerError.Ok);
    assert(silly::extension_handler_add_static(map, ".css", "text/css") == silly::ExtensionHandlerError.Ok);
    assert(silly::extension_handler_add_static(map, ".txt", "text/plain") == silly::ExtensionHandlerError.Ok);
    return silly::extension_handler_map_compile(map);
}

fn http1_roundtrip(port: i32, raw_req: u8[:]) -> u8[>..] {
    var socket = body_socket::connect(port);
    body_socket::send_bytes(socket, raw_req);
    let out = body_socket::receive_closed(socket);
    silly_transport::close(socket);
    return out;
}

thread_fn server(listener: i32, wake: i32, executor: silly::FileExecutor, root: silly::FileRoot) {
    var ext_map_storage = silly::extension_handler_map_empty();
    let idx_entries: silly::IndexEntry[2] = [
        silly::IndexEntry {
            name: "index.php",
        },
        silly::IndexEntry {
            name: "index.html",
        },
    ];
    var app = ScriptServerApp {
        executor: executor,
        root: root,
        ext_map: build_test_ext_map(ext_map_storage),
        index_list: silly::CompiledIndexList {
            entries: idx_entries,
        },
    };
    var entries: silly::RouteEntry<ScriptAction>[>..] = [];
    var segments: silly::RouteSegment[>..] = [];
    var bytes: u8[>..] = [];
    var router = silly::Router<ScriptAction> {
        entries: entries,
        segments: segments,
        bytes: bytes,
        ..
    };
    router.host("localhost") {
        local =>
            local.alias("localhost");
        local.prefix("/cgi", [ScriptAction.Mount, ScriptAction.Fallback]);
    };
    let options = silly::ServerOptions {
        protocols: silly::ListenerProtocols.Http1AndHttp2 {
        },
        connections_max: 4,
        accepts_per_turn: 4,
        poll_timeout_ms: 10,
        ..
    };
    let result = silly::run_prepared_stream_server<ScriptAction, ScriptServerApp, silly::StaticTransfer>(
        options,
        silly_transport::Descriptor {
            fd: listener,
        },
        silly_transport::Descriptor {
            fd: wake,
        },
        silly::prepare(router),
        app,
        handle_action,
        silly::static_file_step,
        script_lifecycle,
    );
    assert(result.ok);
}

fn h1_get(port: i32, path: u8[:]) -> u8[>..] {
    return http1_roundtrip(port, str("GET ", path, " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"));
}

fn h1_post(port: i32, path: u8[:], body: u8[:]) -> u8[>..] {
    let hdr = str("POST ", path, " HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nConnection: close\r\n\r\n");
    return http1_roundtrip(port, str(hdr, body));
}

fn create_symlink(target: const u8[:], linkpath: const u8[:]) {
    var t: u8[..256] = [];
    t.append(target);
    t.push(0);
    var l: u8[..256] = [];
    l.append(linkpath);
    l.push(0);
    assert(c_symlink(t[0], l[0]) == 0);
}

fn cleanup_script_dispatch_docroot() {
    let _ = delete_file("/tmp/silly_script_dispatch_test/app.php");
    let _ = delete_file("/tmp/silly_script_dispatch_test/dir.php/a.txt");
    let _ = delete_file("/tmp/silly_script_dispatch_test/dir.php/app.php");
    let _ = delete_file("/tmp/silly_script_dispatch_test/sub/index.php");
    let _ = delete_file("/tmp/silly_script_dispatch_test/style.css");
    let _ = delete_file("/tmp/silly_script_dispatch_test/realdir/inside.php");
    let _ = delete_file("/tmp/silly_script_dispatch_test/link.php");
    let _ = delete_file("/tmp/silly_script_dispatch_test/linkdir");
    let _ = delete_dir("/tmp/silly_script_dispatch_test/dir.php");
    let _ = delete_dir("/tmp/silly_script_dispatch_test/sub");
    let _ = delete_dir("/tmp/silly_script_dispatch_test/realdir");
    let _ = delete_dir("/tmp/silly_script_dispatch_test");
}

fn setup_script_dispatch_docroot() {
    cleanup_script_dispatch_docroot();
    assert(make_dir("/tmp/silly_script_dispatch_test"));
    assert(make_dir("/tmp/silly_script_dispatch_test/dir.php"));
    assert(make_dir("/tmp/silly_script_dispatch_test/sub"));
    assert(make_dir("/tmp/silly_script_dispatch_test/realdir"));
    assert(write_file("/tmp/silly_script_dispatch_test/app.php", "<?php echo 1; ?>"));
    assert(write_file("/tmp/silly_script_dispatch_test/dir.php/a.txt", "hello-txt"));
    assert(write_file("/tmp/silly_script_dispatch_test/dir.php/app.php", "<?php echo 2; ?>"));
    assert(write_file("/tmp/silly_script_dispatch_test/sub/index.php", "<?php echo 3; ?>"));
    assert(write_file("/tmp/silly_script_dispatch_test/style.css", "body{}"));
    assert(write_file("/tmp/silly_script_dispatch_test/realdir/inside.php", "<?php echo 4; ?>"));
    create_symlink(
        "/tmp/silly_script_dispatch_test/app.php",
        "/tmp/silly_script_dispatch_test/link.php",
    );
    create_symlink(
        "/tmp/silly_script_dispatch_test/realdir",
        "/tmp/silly_script_dispatch_test/linkdir",
    );
}

fn run_h2_case(port: i32) {
    let h2_sock = body_socket::connect(port);
    let preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";
    let hdr = "\x00\x00\x1b\x01\x05\x00\x00\x00\x01\x82\x86\x01\x09localhost\x04\x0c/cgi/app.php";
    body_socket::send_bytes(h2_sock, str(preface, hdr));
    var h2_out: u8[>..] = [];
    var chunk: u8[1024] = [0; 1024];
    let deadline = body_socket::now() + 5000;
    while body_socket::now() < deadline && find(h2_out, "script=/cgi/app.php") < 0 {
        let res = silly_transport::read(h2_sock, chunk);
        match res.status {
            Ready => {
                h2_out.append(chunk[..res.count]);
            },
            Closed => {
                break;
            },
            WouldBlock => {
                body_socket::ready(h2_sock, silly_transport::READ, deadline);
            },
            _ => {
                break;
            },
        }
    }
    assert(find(h2_out, "handler=10") >= 0);
    assert(find(h2_out, "script=/cgi/app.php") >= 0);
    silly_transport::close(h2_sock);
}

fn run_http_script_cases(port: i32) {
    let r1 = h1_get(port, "/cgi/app.php");
    assert(find(r1, "200 OK") >= 0);
    assert(find(r1, "handler=10") >= 0);
    assert(find(r1, "script=/cgi/app.php") >= 0);
    assert(find(r1, "method=GET") >= 0);
    assert(find(r1, "|app_env=php|") >= 0);
    assert(find(r1, "|shared=|") >= 0);

    let r2 = h1_get(port, "/cgi/app.php/users/42?k=v");
    assert(find(r2, "200 OK") >= 0);
    assert(find(r2, "script=/cgi/app.php|path_info=/users/42") >= 0);
    assert(find(r2, "local=app.php|raw=/cgi/app.php/users/42?k=v") >= 0);

    let r3 = h1_get(port, "/cgi/app.php/");
    assert(find(r3, "script=/cgi/app.php|path_info=/|") >= 0);

    let r4 = h1_get(port, "/cgi/app.php/a%20b%2Bc%2520d");
    assert(find(r4, "path_info=/a b+c%20d|") >= 0);

    let r5 = h1_get(port, "/cgi/sub/../app.php/x");
    assert(find(r5, "200 OK") >= 0);
    assert(find(r5, "script=/cgi/app.php|path_info=/x|") >= 0);

    let r6 = h1_get(port, "/cgi/dir.php/a.txt");
    assert(find(r6, "200 OK") >= 0);
    assert(find(r6, "hello-txt") >= 0);

    let r7 = h1_get(port, "/cgi/dir.php/app.php/x");
    assert(find(r7, "script=/cgi/dir.php/app.php|path_info=/x|") >= 0);

    let r8 = h1_get(port, "/cgi/sub/");
    assert(find(r8, "200 OK") >= 0);
    assert(find(r8, "handler=10") >= 0);
    assert(find(r8, "script=/cgi/sub/index.php|path_info=|") >= 0);
}

fn run_http_edge_cases(port: i32) {
    let r9 = h1_get(port, "/cgi/sub");
    assert(find(r9, "301 Moved Permanently") >= 0);

    let r10 = h1_get(port, "/cgi/link.php");
    assert(find(r10, "403") >= 0);

    let r11 = h1_get(port, "/cgi/linkdir/inside.php");
    assert(find(r11, "403") >= 0);

    let r12 = h1_get(port, "/cgi/app.php/a%2Fb");
    assert(find(r12, "400") >= 0);

    let r13 = h1_get(port, "/cgi/style.css/extra");
    assert(find(r13, "200 OK") >= 0);
    assert(find(r13, "fallback") >= 0);

    let r14 = h1_post(port, "/cgi/app.php/submit", "hello");
    assert(find(r14, "200 OK") >= 0);
    assert(find(r14, "|method=POST|") >= 0);
    assert(find(r14, "|req_body=hello") >= 0);

    let r15 = h1_post(port, "/cgi/style.css", "hello");
    assert(find(r15, "405") >= 0);
}

fn run_http_cases(port: i32) {
    run_http_script_cases(port);
    run_http_edge_cases(port);
    run_h2_case(port);
}

fn run_script_dispatch_suite() {
    let tmp = "/tmp/silly_script_dispatch_test";
    setup_script_dispatch_docroot();

    let executor = silly::start_file_executor();
    assert(executor.ok);
    let root = silly::open_file_root(tmp);
    assert(root.ok);

    let listener = silly_transport::listen("127.0.0.1", 0, 8);
    assert(listener.error == 0);
    let port = silly_transport::local_port(listener.descriptor).count as i32;
    let wake = silly_transport::wake_pair();
    assert(wake.error == 0);
    let owner = thread_spawn(server, listener.descriptor.fd, wake.reader.fd, executor.executor, root.root);

    run_http_cases(port);

    assert(silly_transport::notify(wake.writer).status == silly_transport::IoStatus.Ready);
    assert(thread_wait(owner));
    silly_transport::close(wake.reader);
    silly_transport::close(wake.writer);
    silly_transport::close(listener.descriptor);
    assert(silly::pending_file_operations(executor.executor).count == 0);
    silly::close_file_root(root.root);
    silly::stop_file_executor(executor.executor);
    silly::finish_file_executor(executor.executor);
    cleanup_script_dispatch_docroot();
}

fn main() {
    run_script_dispatch_suite();
}
