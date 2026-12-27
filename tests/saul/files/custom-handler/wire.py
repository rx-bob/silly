#!/usr/bin/env python3
"""Live wire verification for custom-handler (silly-server + Goose H1/H2 fixture)."""

from __future__ import annotations

import http.client
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "tests/standalone/fixture_support"))
from directives import expected_directives


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, timeout: float = 5.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open")


def build_server(work: Path) -> Path:
    binary = work / "silly-server"
    env = os.environ.copy()
    env.setdefault("GOOSE_HOME", str(work / "goose"))
    subprocess.run(
        ["goose", "build", "-O2", str(ROOT / "cmd/silly-server/main.goose"), "--offline", "-o", str(binary)],
        cwd=ROOT,
        env=env,
        check=True,
    )
    return binary


def req_h1(
    port: int,
    method: str,
    path: str,
    host: str = "app.local",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    hdrs = {"Host": host}
    if headers:
        hdrs.update(headers)
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request(method, path, body=body, headers=hdrs)
    resp = conn.getresponse()
    data = resp.read()
    resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, resp_hdrs, data


def req_h2(
    port: int,
    method: str,
    path: str,
    host: str = "app.local",
    body: str | None = None,
) -> tuple[int, str]:
    cmd = [
        "curl",
        "-sS",
        "--http2",
        "-o", "-",
        "-w", "\n%{http_code}",
        "-X", method,
        "-H", f"Host: {host}",
    ]
    if body is not None:
        cmd.extend(["--data-binary", body])
    cmd.append(f"http://127.0.0.1:{port}{path}")
    res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    lines = res.stdout.rsplit("\n", 1)
    status = int(lines[-1])
    if len(lines) > 1:
        resp_body = lines[0]
    else:
        resp_body = ""
    return status, resp_body


def check_list_directives(binary: Path) -> None:
    res = subprocess.run(
        [str(binary), "--list-directives"],
        capture_output=True,
        text=True,
        check=True,
    )
    actual = [line.strip() for line in res.stdout.splitlines() if line.strip()]
    expected = expected_directives()
    assert actual == expected, f"--list-directives mismatch:\nactual={actual}\nexpected={expected}"
    print("--list-directives parity PASSED")


def check_invalid_configs(binary: Path, work: Path) -> None:
    base = "listen:\n  host: 127.0.0.1\n  port: 0\nhosts:\n  app.local:\n    paths:\n      /:\n"
    ch = "        file.custom-handler:\n"
    invalid_cases = [
        ("fastcgi-connect", base + ch + "          extension: .php\n          fastcgi.connect: 127.0.0.1:9000\n"),
        ("fastcgi-spawn", base + ch + "          extension: .php\n          fastcgi.spawn: php-fpm\n"),
        (
            "proxy-reverse-url",
            base + ch + "          extension: .php\n          proxy.reverse.url: http://127.0.0.1:9000\n",
        ),
        ("header-set", base + ch + "          extension: .php\n          header.set: 'X-Test: 1'\n"),
        (
            "file-mime-addtypes",
            base
            + ch
            + "          extension: .php\n"
            + "          file.mime.addtypes: {text/plain: txt}\n          silly.file: text/plain\n",
        ),
        ("bad-ext", base + ch + "          extension: no_dot\n          silly.file: text/plain\n"),
        ("dup-ext", base + ch + "          extension: [.txt, .TXT]\n          silly.file: text/plain\n"),
        ("missing-handler", base + ch + "          extension: .txt\n"),
    ]
    for name, content in invalid_cases:
        cfg = work / f"invalid-{name}.yaml"
        cfg.write_text(content)
        res = subprocess.run(
            [str(binary), "--mode=test", "-c", str(cfg)],
            capture_output=True,
            text=True,
        )
        assert res.returncode != 0, f"expected --mode=test failure for {name}, got 0"
    print("--mode=test validation rejections PASSED")


def write_live_server_config(cfg: Path, port: int, docroot: Path, log_file: Path) -> None:
    cfg.write_text(
        f"""listen:
  host: 127.0.0.1
  port: {port}
access-log:
  path: {log_file}
  format: "%s %U %{{EXT_VAR}}e"
file.mime.removetypes: [.txt]
file.mime.settypes:
  text/custom: [log]
file.custom-handler:
  - extension: .txt
    silly.file: text/global-txt
    setenv:
      EXT_VAR: from_global
  - extension: default
    silly.file: text/global-default
hosts:
  "app.local":
    file.custom-handler:
      - extension: .log
        silly.file: text/host-log
        setenv:
          EXT_VAR: from_host_log
    paths:
      "/":
        file.dir: {docroot}
      "/sub":
        file.dir: {docroot / "sub"}
        file.custom-handler:
          - extension: .txt
            silly.file: text/path-txt
            setenv:
              EXT_VAR: from_path_primary
          - extension: .txt
            silly.file: text/path-fallback
"""
    )


def check_silly_server_live(binary: Path, work: Path) -> None:
    docroot = work / "www-server"
    (docroot / "sub").mkdir(parents=True)
    (docroot / "a.txt").write_text("alpha\n")
    (docroot / "b.log").write_text("bravo\n")
    (docroot / "c.unk").write_text("charlie\n")
    (docroot / "sub" / "a.txt").write_text("sub-alpha\n")

    log_file = work / "access.log"
    port = free_port()
    cfg = work / "live.yaml"
    write_live_server_config(cfg, port, docroot, log_file)

    proc = subprocess.Popen([str(binary), "-c", str(cfg)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        try:
            wait_port(port)
        except RuntimeError:
            out, err = proc.communicate(timeout=2)
            raise RuntimeError(
                f"silly-server failed to start (rc={proc.returncode}):\nstdout={out.decode()}\nstderr={err.decode()}"
            )
        st, hdrs, body = req_h1(port, "GET", "/a.txt")
        assert st == 200 and body == b"alpha\n"
        assert hdrs.get("content-type", "").startswith("text/global-txt"), hdrs

        st, hdrs, body = req_h1(port, "GET", "/b.log")
        assert st == 200 and body == b"bravo\n"
        assert hdrs.get("content-type", "").startswith("text/host-log"), hdrs

        st, hdrs, body = req_h1(port, "GET", "/c.unk")
        assert st == 200 and body == b"charlie\n"
        assert hdrs.get("content-type", "").startswith("text/global-default"), hdrs

        st, hdrs, body = req_h1(port, "GET", "/sub/a.txt")
        assert st == 200 and body == b"sub-alpha\n"
        assert hdrs.get("content-type", "").startswith("text/path-fallback"), hdrs

        time.sleep(0.15)
        if log_file.exists():
            log_text = log_file.read_text()
        else:
            log_text = ""
        assert "200 /a.txt from_global" in log_text, f"expected '200 /a.txt from_global' in access log: {log_text}"
        assert "200 /b.log from_host_log" in log_text, f"expected '200 /b.log from_host_log' in access log: {log_text}"
    finally:
        proc.send_signal(signal.SIGTERM)
        proc.wait(timeout=5)
    print("silly-server live multi-handler YAML PASSED")


GOOSE_FIXTURE_HEADER = """import quill from "./vendors/quill";
import silly from ".";

enum RouteAct {
    Mount,
    NotFound,
}

struct FixtureApp {
    executor: silly::FileExecutor = silly::FileExecutor {
    },
    root: silly::FileRoot = silly::FileRoot {
    },
    ext_map: silly::CompiledExtensionMap = silly::EMPTY_COMPILED_EXTENSION_MAP,
    index_list: silly::CompiledIndexList = silly::EMPTY_COMPILED_INDEX_LIST,
}

struct DynamicHandler {
}

fn call(
    h: DynamicHandler,
    ctx: silly::Context<FixtureApp, silly::StaticTransfer> & ,
    script: const silly::ScriptResolution&,
) {
    let gw = silly::env(ctx, "GATEWAY_ENV");
    let shared = silly::env(ctx, "SHARED");
    let req_only = silly::env(ctx, "REQ_ONLY");
    var body: u8[>..] = [];
    body.append("SCRIPT=");
    body.append(script.script_name);
    body.append(";PATH_INFO=");
    body.append(script.path_info);
    body.append(";METHOD=");
    body.append(ctx.request.method);
    body.append(";GATEWAY_ENV=");
    body.append(gw.value);
    body.append(";SHARED=");
    body.append(shared.value);
    body.append(";REQ_ONLY=");
    body.append(req_only.value);
    if ctx.request.method == "POST" {
        body.append(";BODY=");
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

fn handle_action(ctx: silly::Context<FixtureApp, silly::StaticTransfer> & , action: RouteAct) {
    match action {
        Mount => {
            let mount = silly::FileMount {
                executor: ctx.app.executor,
                root: ctx.app.root,
                index_files: ctx.app.index_list,
            };
            silly::try_static_mount_with_handlers<FixtureApp, DynamicHandler>(ctx, mount, ctx.app.ext_map);
        },
        NotFound => {
            silly::respond_text(ctx, 404, "not found");
        },
    }
}

fn lifecycle(app: FixtureApp&, event: silly::Lifecycle<RouteAct>) -> silly::HookResult {
    return default<silly::HookResult>();
}

fn declare_routes(router: silly::Router<RouteAct>&, app: FixtureApp&) {
    router.setenv("SHARED", "from_req");
    router.setenv("REQ_ONLY", "yes");
    router.host("app.local") {
        h =>
            h.alias("app.local");
        h.prefix("/", [RouteAct.Mount, RouteAct.NotFound]);
    };
}
"""

GOOSE_FIXTURE_MAIN = """
fn main() {{
    let executor = silly::start_file_executor();
    assert(executor.ok);
    let root = silly::open_file_root("{docroot}");
    assert(root.ok);
    var emap = silly::extension_handler_map_empty();
    assert(silly::extension_handler_add_dynamic(emap, ".php", 10) == silly::ExtensionHandlerError.Ok);
    assert(silly::extension_handler_add_env(emap, ".php", false, "GATEWAY_ENV", "from_ext")
        == silly::ExtensionHandlerError.Ok);
    assert(silly::extension_handler_add_env(emap, ".php", false, "SHARED", "ext_wins")
        == silly::ExtensionHandlerError.Ok);
    assert(silly::extension_handler_add_static(emap, ".txt", "text/plain") == silly::ExtensionHandlerError.Ok);
    let idx_entries: silly::IndexEntry[2] = [
        silly::IndexEntry {{
            name: "index.php",
        }},
        silly::IndexEntry {{
            name: "index.html",
        }},
    ];
    var app = FixtureApp {{
        executor: executor.executor,
        root: root.root,
        ext_map: silly::extension_handler_map_compile(emap),
        index_list: silly::CompiledIndexList {{
            entries: idx_entries,
        }},
    }};
    let opts = silly::ServerOptions {{
        address: "127.0.0.1",
        port: {port},
        protocols: silly::ListenerProtocols.Http1AndHttp2 {{
        }},
        connections_max: 16,
        accepts_per_turn: 8,
        poll_timeout_ms: 10,
        ..
    }};
    let _ = silly::serve<RouteAct, FixtureApp, silly::StaticTransfer>(
        opts,
        app,
        declare_routes,
        handle_action,
        silly::static_file_step,
        lifecycle,
    );
}}
"""


def goose_fixture_source(port: int, docroot: Path) -> str:
    return GOOSE_FIXTURE_HEADER + GOOSE_FIXTURE_MAIN.format(port=port, docroot=docroot)


def build_goose_h1_h2_fixture(work: Path, port: int, docroot: Path) -> Path:
    fixture_src = work / "h1_h2_fixture.goose"
    fixture_bin = work / "h1_h2_fixture"
    fixture_src.write_text(goose_fixture_source(port, docroot))
    for name in ["src", "packages", "native", "vendors", "silly.goose", "silly.build"]:
        link = work / name
        if not link.exists():
            os.symlink(ROOT / name, link)
    env = os.environ.copy()
    env.setdefault("GOOSE_HOME", str(work / "goose"))
    subprocess.run(
        ["goose", "build", "-O2", str(fixture_src), "--offline", "-o", str(fixture_bin)],
        cwd=work,
        env=env,
        check=True,
    )
    return fixture_bin


def run_goose_fixture_h1_checks(port: int) -> None:
    st, _, b = req_h1(port, "GET", "/app.php")
    assert st == 200 and b"SCRIPT=/app.php;PATH_INFO=;" in b, (st, b)
    assert b"GATEWAY_ENV=from_ext" in b and b"SHARED=ext_wins" in b and b"REQ_ONLY=yes" in b, b

    st, _, b = req_h1(port, "GET", "/app.php/")
    assert st == 200 and b"SCRIPT=/app.php;PATH_INFO=/;" in b, (st, b)

    st, _, b = req_h1(port, "GET", "/app.php/users/42")
    assert st == 200 and b"SCRIPT=/app.php;PATH_INFO=/users/42;" in b, (st, b)

    st, _, b = req_h1(port, "GET", "/app.php//a//b")
    assert st == 200 and b"SCRIPT=/app.php;PATH_INFO=//a//b;" in b, (st, b)

    st, _, b = req_h1(port, "GET", "/app.php/hello%20world")
    assert st == 200 and b"SCRIPT=/app.php;PATH_INFO=/hello world;" in b, (st, b)

    st, _, b = req_h1(port, "GET", "/sub/../app.php/x")
    assert st == 200 and b"SCRIPT=/app.php;PATH_INFO=/x;" in b, (st, b)

    st, _, _ = req_h1(port, "GET", "/dir.php/")
    assert st == 404, st

    st, _, b = req_h1(port, "GET", "/")
    assert st == 200 and b"SCRIPT=/index.php;PATH_INFO=;" in b, (st, b)

    st, hdrs, _ = req_h1(port, "GET", "/sub")
    assert st == 301 and hdrs.get("location", "").endswith("/sub/"), (st, hdrs)

    st, _, _ = req_h1(port, "GET", "/link.php")
    assert st == 403, st

    for bad in ["/app.php%2Ffoo", "/app.php%00bar", "//app.php"]:
        st, _, _ = req_h1(port, "GET", bad)
        assert st == 400, (bad, st)

    st, _, b = req_h1(port, "GET", "/app.php.gz")
    assert st == 200 and b == b"gz-sidecar", (st, b)

    st, _, _ = req_h1(port, "HEAD", "/app.php")
    assert st == 200, st

    st, _, b = req_h1(port, "POST", "/app.php/submit", body=b"payload=1")
    assert st == 200 and b"METHOD=POST" in b and b"BODY=payload=1" in b, (st, b)

    st, _, _ = req_h1(port, "POST", "/static.txt", body=b"x")
    assert st == 405, st


def run_goose_fixture_h2_checks(port: int) -> None:
    st2, b2 = req_h2(port, "GET", "/app.php/h2/path")
    assert st2 == 200 and "SCRIPT=/app.php;PATH_INFO=/h2/path;" in b2, (st2, b2)

    st2, b2 = req_h2(port, "POST", "/app.php/h2post", body="h2body=ok")
    assert st2 == 200 and "METHOD=POST" in b2 and "BODY=h2body=ok" in b2, (st2, b2)

    st2, _ = req_h2(port, "POST", "/static.txt", body="x")
    assert st2 == 405, st2


def check_goose_h1_h2_fixture(work: Path) -> None:
    docroot = work / "www-goose"
    (docroot / "sub").mkdir(parents=True)
    (docroot / "dir.php").mkdir(parents=True)
    (docroot / "app.php").write_text("<?php echo 'app'; ?>\n")
    (docroot / "app.php.gz").write_bytes(b"gz-sidecar")
    (docroot / "index.php").write_text("<?php echo 'idx'; ?>\n")
    (docroot / "static.txt").write_text("static-ok\n")
    (docroot / "sub" / "hello.txt").write_text("sub-hello\n")
    os.symlink(docroot / "app.php", docroot / "link.php")

    port = free_port()
    fixture_bin = build_goose_h1_h2_fixture(work, port, docroot)
    proc = subprocess.Popen(
        [str(fixture_bin)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        wait_port(port)
        run_goose_fixture_h1_checks(port)
        run_goose_fixture_h2_checks(port)
    finally:
        proc.send_signal(signal.SIGTERM)
        proc.wait(timeout=5)
    print("Goose H1 + H2 dynamic-extension fixture PASSED")


def check_h1_h2_wire_matrix(binary: Path, work: Path) -> None:
    docroot = work / "www-h1h2"
    (docroot / "sub").mkdir(parents=True)
    (docroot / "app.txt").write_text("app-ok\n")
    (docroot / "app.txt.gz").write_bytes(b"gz-sidecar")
    (docroot / "index.html").write_text("idx-ok\n")
    (docroot / "sub" / "hello.txt").write_text("sub-hello\n")
    os.symlink(docroot / "app.txt", docroot / "link.txt")

    port = free_port()
    cfg = work / "h1h2.yaml"
    cfg.write_text(
        f"""listen:
  host: 127.0.0.1
  port: {port}
hosts:
  "app.local":
    paths:
      "/":
        file.dir: {docroot}
        file.custom-handler:
          - extension: .txt
            silly.file: text/custom-txt
"""
    )
    proc = subprocess.Popen([str(binary), "-c", str(cfg)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_port(port)
        st, hdrs, b = req_h1(port, "GET", "/app.txt")
        assert st == 200 and b == b"app-ok\n", (st, b)
        assert hdrs.get("content-type", "").startswith("text/custom-txt"), hdrs

        st, _, _ = req_h1(port, "HEAD", "/app.txt")
        assert st == 200, st

        st, hdrs, _ = req_h1(port, "GET", "/sub")
        assert st == 301 and hdrs.get("location", "").endswith("/sub/"), (st, hdrs)

        st, _, _ = req_h1(port, "GET", "/link.txt")
        assert st == 500, st

        for bad in ["/app.txt%2Ffoo", "/app.txt%00bar", "//app.txt"]:
            st, _, _ = req_h1(port, "GET", bad)
            assert st == 400, (bad, st)

        st, _, b = req_h1(port, "GET", "/app.txt.gz")
        assert st == 200 and b == b"gz-sidecar", (st, b)

        st, _, _ = req_h1(port, "POST", "/app.txt", body=b"x")
        assert st == 405, st

        st2, b2 = req_h2(port, "GET", "/app.txt")
        assert st2 == 200 and b2.strip() == "app-ok", (st2, b2)

        st2, _ = req_h2(port, "POST", "/app.txt", body="x")
        assert st2 == 405, st2
    finally:
        proc.send_signal(signal.SIGTERM)
        proc.wait(timeout=5)
    print("H1 + H2 wire matrix PASSED")


def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        binary = build_server(work)
        check_list_directives(binary)
        check_invalid_configs(binary, work)
        check_silly_server_live(binary, work)
        check_goose_h1_h2_fixture(work)
        check_h1_h2_wire_matrix(binary, work)
    print("custom-handler wire check passed")


if __name__ == "__main__":
    main()
