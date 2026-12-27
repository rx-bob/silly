import quill from "../../../vendors/quill";
import silly from "../../..";
import test_helpers from "../../support/shared";

import os;
import std;

import test_helpers.web.body_socket_fixture;
import test_helpers.web.connection_socket_fixture;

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
    silly::extension_handler_add_env(map, ".php", true, "APP_ENV", "php");
    silly::extension_handler_add_env(map, ".php", false, "SHARED", "");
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

fn contains_bytes(haystack: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 {
        return true;
    }
    if haystack.len < needle.len {
        return false;
    }
    for i in 0..(haystack.len - needle.len + 1) {
        var match_ok = true;
        for j in 0..needle.len {
            if haystack[i + j] != needle[j] {
                match_ok = false;
                break;
            }
        }
        if match_ok {
            return true;
        }
    }
    return false;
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

fn run_h2_case(port: i32) {
    let h2_sock = body_socket::connect(port);
    body_socket::send_bytes(h2_sock, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00");
    let h2_hdrs = "\x00\x00\x17\x01\x05\x00\x00\x00\x01\x82\x86\x41\x86\xa0\xe4\x1d\x13\x9d\x09\x44\x88\x62\x75";
    body_socket::send_bytes(h2_sock, str(h2_hdrs, "\x20\x94\x0f\x8a\x02\x6b\x0c\x40\x27"));
    let h2_out = body_socket::receive_closed(h2_sock);
    assert(h2_out.len > 0);
    silly_transport::close(h2_sock);
}

fn run_http_cases(port: i32) {
    let r1 = h1_get(port, "/cgi/app.php");
    assert(contains_bytes(r1, "200 OK"));
    assert(contains_bytes(r1, "handler=10"));
    assert(contains_bytes(r1, "script=/cgi/app.php"));
    assert(contains_bytes(r1, "method=GET"));

    let r2 = h1_get(port, "/cgi/app.php/users/42?k=v");
    assert(contains_bytes(r2, "200 OK"));
    assert(contains_bytes(r2, "script=/cgi/app.php|path_info=/users/42"));
    assert(contains_bytes(r2, "local=app.php|raw=/cgi/app.php/users/42?k=v"));

    let r3 = h1_get(port, "/cgi/app.php/");
    assert(contains_bytes(r3, "script=/cgi/app.php|path_info=/|"));

    let r4 = h1_get(port, "/cgi/app.php/a%20b%2Bc%2520d");
    assert(contains_bytes(r4, "path_info=/a b+c%20d|"));

    let r5 = h1_get(port, "/cgi/sub/../app.php/x");
    assert(contains_bytes(r5, "400 Bad Request"));

    let r6 = h1_get(port, "/cgi/dir.php/a.txt");
    assert(contains_bytes(r6, "200 OK"));
    assert(contains_bytes(r6, "hello-txt"));

    let r7 = h1_get(port, "/cgi/dir.php/app.php/x");
    assert(contains_bytes(r7, "script=/cgi/dir.php/app.php|path_info=/x|"));

    let r8 = h1_get(port, "/cgi/sub/");
    assert(contains_bytes(r8, "fallback"));

    let r9 = h1_get(port, "/cgi/sub");
    assert(contains_bytes(r9, "301 Moved Permanently"));

    let r10 = h1_get(port, "/cgi/link.php");
    assert(contains_bytes(r10, "403"));

    let r11 = h1_get(port, "/cgi/linkdir/inside.php");
    assert(contains_bytes(r11, "403"));

    let r12 = h1_get(port, "/cgi/app.php/a%2Fb");
    assert(contains_bytes(r12, "400"));

    let r13 = h1_get(port, "/cgi/style.css/extra");
    assert(contains_bytes(r13, "200 OK"));
    assert(contains_bytes(r13, "fallback"));

    let r14 = h1_post(port, "/cgi/app.php/submit", "hello");
    assert(contains_bytes(r14, "200 OK"));
    assert(contains_bytes(r14, "|method=POST|"));
    assert(contains_bytes(r14, "|req_body=hello"));

    let r15 = h1_post(port, "/cgi/style.css", "hello");
    assert(contains_bytes(r15, "405"));
    run_h2_case(port);
}

fn run_script_dispatch_suite() {
    let tmp = "/tmp/silly_script_dispatch_test";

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
}

fn main() {
    run_script_dispatch_suite();
}
