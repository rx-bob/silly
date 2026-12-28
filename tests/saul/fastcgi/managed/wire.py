#!/usr/bin/env python3
"""Live wire verification for fastcgi-managed (directives, spawn, H1/H2, master reload)."""

from __future__ import annotations

import getpass
import glob
import http.client
import json
import os
import pwd
import signal
import socket
import ssl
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


def wait_port(port: int, timeout: float = 5.0, proc=None) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc is not None and proc.poll() is not None:
            err = proc.stderr.read().decode(errors="replace") if proc.stderr else ""
            raise RuntimeError(f"server exited {proc.returncode} before port {port}: {err}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    err = ""
    if proc is not None and proc.poll() is not None and proc.stderr:
        err = proc.stderr.read().decode(errors="replace")
    raise RuntimeError(f"port {port} did not open: {err}")


def pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def wait_pid_gone(pid: int, timeout: float = 5.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not pid_alive(pid):
            return
        time.sleep(0.05)
    raise AssertionError(f"PID {pid} still alive after {timeout}s")


def wait_pid_file(path: Path, timeout: float = 3.0) -> int:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if path.exists():
            txt = path.read_text().strip()
            if txt.isdigit():
                return int(txt)
        time.sleep(0.05)
    raise RuntimeError(f"pid file {path} not written")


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


def gen_cert(work: Path) -> tuple[Path, Path]:
    cert = work / "cert.pem"
    key = work / "key.pem"
    openssl = os.environ.get("OPENSSL", "openssl")
    subprocess.run(
        [
            openssl, "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", str(key), "-out", str(cert),
            "-days", "1", "-nodes", "-subj", "/CN=app.local",
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


def write_responder(path: Path, ignore_sigterm: bool = False) -> None:
    sig_line = "signal.signal(signal.SIGTERM, signal.SIG_IGN)" if ignore_sigterm else ""
    path.write_text(
        f"""#!/usr/bin/env python3
import json, os, signal, socket, struct, sys

{sig_line}
pid_file = os.environ.get("PID_FILE")
if pid_file:
    with open(pid_file, "w") as f:
        f.write(str(os.getpid()))

FCGI_VERSION_1 = 1
FCGI_BEGIN_REQUEST = 1
FCGI_END_REQUEST = 3
FCGI_PARAMS = 4
FCGI_STDIN = 5
FCGI_STDOUT = 6
FCGI_KEEP_CONN = 1
FCGI_REQUEST_COMPLETE = 0

def rec(rt, rid, data):
    pad = (8 - (len(data) % 8)) % 8
    return struct.pack("!BBHHBB", FCGI_VERSION_1, rt, rid, len(data), pad, 0) + data + b"\\x00" * pad

def decode_nv(data):
    out = {{}}
    i = 0
    while i < len(data):
        if data[i] & 0x80:
            nl = struct.unpack("!I", data[i:i+4])[0] & 0x7FFFFFFF
            i += 4
        else:
            nl = data[i]; i += 1
        if data[i] & 0x80:
            vl = struct.unpack("!I", data[i:i+4])[0] & 0x7FFFFFFF
            i += 4
        else:
            vl = data[i]; i += 1
        k = data[i:i+nl].decode("latin1"); i += nl
        v = data[i:i+vl].decode("latin1"); i += vl
        out[k] = v
    return out

def recv_exact(s, n):
    buf = bytearray()
    while len(buf) < n:
        c = s.recv(n - len(buf))
        if not c:
            raise EOFError
        buf.extend(c)
    return bytes(buf)

lsock = socket.fromfd(0, socket.AF_UNIX, socket.SOCK_STREAM)
lsock.listen(32)
while True:
    conn, _ = lsock.accept()
    try:
        while True:
            hdr = recv_exact(conn, 8)
            _, rt, rid, cl, pl, _ = struct.unpack("!BBHHBB", hdr)
            content = recv_exact(conn, cl) if cl else b""
            if pl: recv_exact(conn, pl)
            if rt == FCGI_BEGIN_REQUEST:
                keep = bool(content[2] & FCGI_KEEP_CONN) if len(content) >= 3 else False
                pbuf = bytearray()
                while True:
                    h2 = recv_exact(conn, 8)
                    _, rt2, _, cl2, pl2, _ = struct.unpack("!BBHHBB", h2)
                    c2 = recv_exact(conn, cl2) if cl2 else b""
                    if pl2: recv_exact(conn, pl2)
                    if rt2 == FCGI_PARAMS:
                        pbuf.extend(c2)
                    elif rt2 == FCGI_STDIN and cl2 == 0:
                        break
                params = decode_nv(bytes(pbuf))
                params["_pid"] = os.getpid()
                params["_sockname"] = lsock.getsockname()
                body = b"Content-Type: application/json\\r\\n\\r\\n" + json.dumps(params).encode()
                end = struct.pack("!IBBBB", 0, FCGI_REQUEST_COMPLETE, 0, 0, 0)
                conn.sendall(rec(FCGI_STDOUT, rid, body) + rec(FCGI_STDOUT, rid, b"") + rec(FCGI_END_REQUEST, rid, end))
                if not keep:
                    break
    except (EOFError, OSError):
        pass
    finally:
        conn.close()
"""
    )
    path.chmod(0o755)


def h2_request(port: int, host: str, path: str) -> tuple[int, bytes]:
    cmd = ["curl", "-skS", "--http2", "-D", "-", "-o", "-", "-H", f"Host: {host}", f"https://127.0.0.1:{port}{path}"]
    res = subprocess.run(cmd, capture_output=True, check=True)
    raw = res.stdout
    sep = b"\r\n\r\n" if b"\r\n\r\n" in raw else b"\n\n"
    head_bytes, resp_body = raw.split(sep, 1)
    status = int(head_bytes.splitlines()[0].decode("latin1").split()[1])
    return status, resp_body


def test_directives_and_test_mode(binary: Path, work: Path) -> None:
    out = subprocess.check_output([str(binary), "--list-directives"], text=True)
    listed = set(out.strip().splitlines())
    for d in ("fastcgi.spawn", "fastcgi.document_root", "fastcgi.send-delegated-uri"):
        assert d in listed, f"missing directive {d} in --list-directives"
    marker = work / "should_not_spawn"
    conf = work / "test_mode.conf"
    port = free_port()
    conf.write_text(
        f"""hosts:
  "127.0.0.1:{port}":
    listen:
      port: {port}
    paths:
      "/":
        fastcgi.spawn:
          command: "touch {marker}"
"""
    )
    subprocess.run([str(binary), "-m", "test", "-c", str(conf)], check=True, capture_output=True)
    subprocess.run([str(binary), "-m", "test", "--check-bind", "-c", str(conf)], check=True, capture_output=True)
    assert not marker.exists(), "-m test or --check-bind spawned command!"
    print("[1] directives + -m test / --check-bind no-spawn passed")


def test_user_validation(binary: Path, work: Path) -> None:
    cur_user = getpass.getuser()
    other_user = next((u.pw_name for u in pwd.getpwall() if u.pw_name not in (cur_user, "root")), None)
    for bad_user in ["root", "no_such_user_xyz_999"] + ([other_user] if other_user else []):
        c = work / f"bad_user_{bad_user}.conf"
        c.write_text(
            f"""hosts:
  "127.0.0.1:{free_port()}":
    paths:
      "/":
        fastcgi.spawn:
          command: "true"
          user: "{bad_user}"
"""
        )
        p = subprocess.run([str(binary), "-m", "test", "-c", str(c)], capture_output=True)
        assert p.returncode != 0, f"expected user={bad_user} to be rejected"
    ok_c = work / "ok_user.conf"
    ok_p = free_port()
    ok_c.write_text(
        f"""hosts:
  "127.0.0.1:{ok_p}":
    listen:
      port: {ok_p}
    paths:
      "/":
        fastcgi.spawn:
          command: "true"
          user: "{cur_user}"
"""
    )
    subprocess.run([str(binary), "-m", "test", "-c", str(ok_c)], check=True, capture_output=True)
    print("[3] user privilege validation passed")


def test_live_path_ext_docroot_delegated(binary: Path, work: Path, cert: Path, key: Path) -> None:
    docroot = work / "docroot"
    ext_dir = work / "ext_root"
    g_doc = work / "g_doc"
    h_doc = work / "h_doc"
    p_doc = work / "p_doc"
    e_doc = work / "e_doc"
    s_doc = work / "s_doc"
    for d in (docroot, ext_dir, g_doc, h_doc, p_doc, e_doc, s_doc):
        d.mkdir(exist_ok=True)
    (ext_dir / "app.py").write_text("# script\n")
    responder = work / "responder.py"
    write_responder(responder)

    h1_port = free_port()
    h2_port = free_port()
    conf = work / "live.conf"
    conf.write_text(
        f"""fastcgi.document_root: {g_doc}
hosts:
  "app.local:{h1_port}":
    listen:
      port: {h1_port}
    fastcgi.document_root: {h_doc}
    paths:
      "/path":
        fastcgi.spawn:
          command: "python3 {responder}"
        fastcgi.document_root: {p_doc}
      "/envdoc":
        fastcgi.spawn:
          command: "python3 {responder}"
        fastcgi.document_root: {p_doc}
        setenv:
          DOCUMENT_ROOT: {s_doc}
      "/ext":
        file.dir: {ext_dir}
        file.custom-handler:
          - extension: .py
            fastcgi.spawn:
              command: "python3 {responder}"
            fastcgi.document_root: {e_doc}
      "/redir_off":
        redirect:
          url: /path/from_redir
          internal: YES
      "/redir_on":
        redirect:
          url: /deleg_on/from_redir
          internal: YES
      "/deleg_on":
        fastcgi.spawn:
          command: "python3 {responder}"
        fastcgi.send-delegated-uri: ON
"""
    )
    conf_h2 = work / "live_h2.conf"
    conf_h2.write_text(
        f"""hosts:
  "app.local:{h2_port}":
    listen:
      port: {h2_port}
      ssl:
        certificate-file: {cert}
        key-file: {key}
    paths:
      "/path":
        fastcgi.spawn:
          command: "python3 {responder}"
      "/ext":
        file.dir: {ext_dir}
        file.custom-handler:
          - extension: .py
            fastcgi.spawn:
              command: "python3 {responder}"
"""
    )
    proc = subprocess.Popen([str(binary), "-c", str(conf)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    proc_h2 = subprocess.Popen([str(binary), "-c", str(conf_h2)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        wait_port(h1_port, proc=proc)
        wait_port(h2_port, proc=proc_h2)

        conn = http.client.HTTPConnection("127.0.0.1", h1_port, timeout=5)
        conn.request("GET", "/path/hello?a=1", headers={"Host": f"app.local:{h1_port}"})
        r = conn.getresponse()
        d = json.loads(r.read().decode())
        assert r.status == 200 and d["DOCUMENT_ROOT"] == str(p_doc)

        conn.request("GET", "/envdoc/hello", headers={"Host": f"app.local:{h1_port}"})
        r = conn.getresponse()
        d = json.loads(r.read().decode())
        assert r.status == 200 and d["DOCUMENT_ROOT"] == str(s_doc)

        conn.request("GET", "/ext/app.py/extra/info", headers={"Host": f"app.local:{h1_port}"})
        r = conn.getresponse()
        d = json.loads(r.read().decode())
        assert r.status == 200
        assert d["DOCUMENT_ROOT"] == str(e_doc)
        assert d["SCRIPT_FILENAME"] == str(ext_dir / "app.py")
        assert d["PATH_INFO"] == "/extra/info"

        conn.request("GET", "/redir_off", headers={"Host": f"app.local:{h1_port}"})
        r = conn.getresponse()
        d = json.loads(r.read().decode())
        assert r.status == 200 and d["REQUEST_URI"] == "/redir_off", f"redir_off: {d}"

        conn.request("GET", "/redir_on", headers={"Host": f"app.local:{h1_port}"})
        r = conn.getresponse()
        d = json.loads(r.read().decode())
        assert r.status == 200 and d["REQUEST_URI"] == "/deleg_on/from_redir", f"redir_on: {d}"
        conn.close()

        st, body = h2_request(h2_port, f"app.local:{h2_port}", "/path/h2test")
        assert st == 200 and json.loads(body.decode())["REQUEST_URI"] == "/path/h2test"
        st2, body2 = h2_request(h2_port, f"app.local:{h2_port}", "/ext/app.py/h2info")
        assert st2 == 200 and json.loads(body2.decode())["PATH_INFO"] == "/h2info"
    finally:
        proc.terminate()
        proc_h2.terminate()
        proc.wait(timeout=5)
        proc_h2.wait(timeout=5)
    print("[2,4,5] live Path/Ext H1+H2, document_root precedence, send-delegated-uri passed")


def test_shutdown_and_sigkill(binary: Path, work: Path) -> None:
    resp = work / "ign_term.py"
    write_responder(resp, ignore_sigterm=True)
    pid_file = work / "ign.pid"
    port = free_port()
    conf = work / "sigkill.conf"
    conf.write_text(
        f"""hosts:
  "127.0.0.1:{port}":
    listen:
      port: {port}
    paths:
      "/":
        fastcgi.spawn:
          command: "PID_FILE={pid_file} python3 {resp}"
"""
    )
    proc = subprocess.Popen([str(binary), "-c", str(conf)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        wait_port(port, proc=proc)
        child_pid = wait_pid_file(pid_file)
        assert pid_alive(child_pid)
        proc.terminate()
        proc.wait(timeout=8)
        wait_pid_gone(child_pid, timeout=5)
        leftover = [p for p in glob.glob("/tmp/silly-fcgi-*") if str(proc.pid) in p]
        assert not leftover, f"leftover temp sockets: {leftover}"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    print("[6] SIGTERM + SIGKILL escalation cleanup passed")


def test_startup_rollback(binary: Path, work: Path) -> None:
    resp = work / "rb_resp.py"
    write_responder(resp)
    pid_file = work / "rb.pid"
    port = free_port()
    conf = work / "rollback.conf"
    conf.write_text(
        f"""hosts:
  "127.0.0.1:{port}":
    listen:
      port: {port}
    paths:
      "/a":
        fastcgi.spawn:
          command: "PID_FILE={pid_file} python3 {resp}"
      "/b":
        fastcgi.spawn:
          command: "python3 -c 'import sys; sys.exit(1)'"
"""
    )
    before = set(glob.glob("/tmp/silly-fcgi-*"))
    res = subprocess.run([str(binary), "-c", str(conf)], capture_output=True, timeout=10)
    assert res.returncode != 0, "expected startup failure when spawn #2 exits immediately"
    if pid_file.exists():
        wait_pid_gone(int(pid_file.read_text().strip()), timeout=5)
    after = set(glob.glob("/tmp/silly-fcgi-*"))
    assert after == before, f"leaked temp sockets on rollback: {after - before}"
    print("[7] failed startup rollback passed")


def test_master_sighup_reload(binary: Path, work: Path) -> None:
    resp = work / "master_resp.py"
    write_responder(resp)
    pid_file = work / "master_child.pid"
    port = free_port()
    conf = work / "master.conf"
    conf.write_text(
        f"""hosts:
  "127.0.0.1:{port}":
    listen:
      port: {port}
    paths:
      "/":
        fastcgi.spawn:
          command: "PID_FILE={pid_file} python3 {resp}"
"""
    )
    proc = subprocess.Popen(
        [str(binary), "-m", "master", "-c", str(conf)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        wait_port(port)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/g1")
        d1 = json.loads(conn.getresponse().read().decode())
        conn.close()
        g1_pid = d1["_pid"]
        g1_sock = d1["_sockname"]

        proc.send_signal(signal.SIGHUP)
        time.sleep(0.5)
        wait_port(port)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/g2")
        d2 = json.loads(conn.getresponse().read().decode())
        conn.close()
        g2_pid = d2["_pid"]
        assert g2_pid != g1_pid, "SIGHUP did not replace responder PID"
        assert d2["_sockname"] != g1_sock, "SIGHUP did not replace socket"
        wait_pid_gone(g1_pid, timeout=5)
        assert not os.path.exists(g1_sock), f"G1 socket {g1_sock} not removed"

        conf.write_text("invalid_yaml: [\n")
        proc.send_signal(signal.SIGHUP)
        time.sleep(0.5)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/g2_still")
        d3 = json.loads(conn.getresponse().read().decode())
        conn.close()
        assert d3["_pid"] == g2_pid, "failed reload should keep G2 alive"

        proc.terminate()
        proc.wait(timeout=8)
        wait_pid_gone(g2_pid, timeout=5)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    print("[8] -m master SIGHUP reload + failed reload + SIGTERM cleanup passed")


def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        binary = build_server(work)
        cert, key = gen_cert(work)
        test_directives_and_test_mode(binary, work)
        test_user_validation(binary, work)
        test_live_path_ext_docroot_delegated(binary, work, cert, key)
        test_shutdown_and_sigkill(binary, work)
        test_startup_rollback(binary, work)
        test_master_sighup_reload(binary, work)
    print("fastcgi-managed wire verification passed")


if __name__ == "__main__":
    main()
