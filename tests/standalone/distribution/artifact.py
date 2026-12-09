#!/usr/bin/env python3
"""Build and inspect two independent offline release archives."""

from __future__ import annotations

import argparse
import importlib.util
import hashlib
import email.utils
import http.client
import os
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path


def run(command: list[str], *, cwd: Path, env: dict[str, str] | None = None,
        ok: bool = True) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(command, cwd=cwd, env=env, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE)
    if ok and result.returncode:
        raise RuntimeError(f"command failed: {' '.join(command)}\n{result.stdout}{result.stderr}")
    return result


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def live_release_identity(binary: Path, root: Path, version: str,
                          runtime_env: dict[str, str]) -> None:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    example = root / "example/silly.conf"
    config = root / "example/silly-wire.conf"
    text = example.read_text()
    if text.count("port: 18080") != 1:
        raise RuntimeError("example listen port shape changed")
    config.write_text(text.replace("port: 18080", f"port: {port}"))
    process = subprocess.Popen([str(binary), "-c", str(config)], cwd=root, env=runtime_env,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError(f"staged server exited early with status {process.returncode}")
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
            try:
                started = time.time()
                connection.request("GET", "/index.txt", headers={"Host": "a.test"})
                response = connection.getresponse()
                headers = response.getheaders()
                body = response.read()
                finished = time.time()
                if response.status == 200:
                    servers = [value for name, value in headers if name.lower() == "server"]
                    dates = [value for name, value in headers if name.lower() == "date"]
                    if servers != [f"silly/{version}"]:
                        raise RuntimeError(f"staged live Server differs from release: {servers}")
                    if len(dates) != 1:
                        raise RuntimeError(f"staged live response Date multiplicity: {dates}")
                    observed = email.utils.parsedate_to_datetime(dates[0]).timestamp()
                    if not started - 2 <= observed <= finished + 2:
                        raise RuntimeError(f"staged live Date falls outside client bracket: {dates[0]}")
                    expected = (root / "example/a/index.txt").read_bytes()
                    if body != expected:
                        raise RuntimeError("staged live example body differs")
                    return
            except (OSError, http.client.HTTPException):
                pass
            finally:
                connection.close()
            time.sleep(0.02)
        raise RuntimeError("staged server did not serve its example")
    finally:
        if process.poll() is None:
            process.send_signal(signal.SIGTERM)
            process.wait(timeout=10)
        config.unlink(missing_ok=True)


def checkout(source: Path, destination: Path) -> None:
    run(["git", "clone", "--quiet", "--shared", str(source), str(destination)], cwd=source)
    run(["git", "-C", str(destination), "checkout", "--quiet", "--detach", "HEAD"], cwd=source)
    quill = destination / "vendors/quill"
    if quill.exists():
        shutil.rmtree(quill)
    run(["git", "clone", "--quiet", "--shared", str(source / "vendors/quill"), str(quill)], cwd=source)
    expected = run(["git", "-C", str(destination), "ls-tree", "HEAD", "vendors/quill"], cwd=source).stdout.split()[2]
    run(["git", "-C", str(quill), "checkout", "--quiet", "--detach", expected], cwd=source)


def inspect_archive(archive: Path, expected_name: str, version: str) -> tuple[str, str]:
    with tarfile.open(archive, "r:gz") as tar:
        members = tar.getmembers()
        prefix = expected_name + "/"
        names = {member.name for member in members}
        for required in ("silly-server", "LICENSE", "standalone.md", "install.sh",
                         "RELEASE.json", "example/silly.conf", "example/a/index.txt",
                         "example/b/index.txt", "notices/GOOSE-LICENSE"):
            if prefix + required not in names:
                raise RuntimeError(f"archive missing {required}")
        binary_member = next(member for member in members if member.name == prefix + "silly-server")
        installer_member = next(member for member in members if member.name == prefix + "install.sh")
        if binary_member.mode & 0o111 == 0 or installer_member.mode & 0o111 == 0:
            raise RuntimeError("binary and installer must be executable")
        import json
        manifest = json.load(tar.extractfile(prefix + "RELEASE.json"))
        if manifest["version"] != version:
            raise RuntimeError("manifest release version differs from archive name")
        if not manifest.get("tls_runtime_version", "").startswith("OpenSSL 3."):
            raise RuntimeError("manifest does not record an OpenSSL 3 runtime")
        if not manifest.get("openssl_runtime_load_path"):
            raise RuntimeError("manifest does not record the linked OpenSSL runtime load path")
        archive_target = expected_name.removeprefix(f"silly-server-{version}-")
        targets = {
            "darwin-arm64": ("darwin", "arm64", []),
            "linux-glibc-x86_64": ("linux-glibc", "x86_64", ["libcurl.so.4"]),
        }
        if archive_target not in targets:
            raise RuntimeError(f"unexpected archive target: {archive_target}")
        expected_os, expected_arch, expected_late = targets[archive_target]
        if manifest.get("os") != expected_os or manifest.get("architecture") != expected_arch:
            raise RuntimeError("manifest platform differs from archive target")
        if manifest.get("runtime_late_dependencies") != expected_late:
            raise RuntimeError("manifest does not record the client provider runtime loading contract")
        for member in members:
            expected_mode = 0o755 if member.isdir() or member.name in (prefix + "silly-server", prefix + "install.sh") else 0o644
            if member.uid != 0 or member.gid != 0 or member.mode != expected_mode:
                raise RuntimeError(f"archive metadata is not normalized for {member.name}")
            if member.mtime != manifest["build_epoch"]:
                raise RuntimeError(f"archive timestamp differs from fixed epoch for {member.name}")
            if not (member.isdir() or member.isfile()):
                raise RuntimeError(f"unexpected archive entry type for {member.name}")
        if any("silly-release-" in str(value) or "/Users/" in str(value) for value in manifest.values()):
            raise RuntimeError("manifest contains a staging path or user directory")
        with tempfile.TemporaryDirectory(prefix="silly-artifact-inspect-") as temp:
            tar.extractall(temp)
            root = Path(temp) / expected_name
            binary = root / "silly-server"
            runtime_env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": temp, "TMPDIR": temp}
            version_report = run([str(binary), "--version"], cwd=root, env=runtime_env).stdout
            if f"Release: {version} (" not in version_report:
                raise RuntimeError("binary --version does not report archive release identity")
            run([str(binary), "--help"], cwd=root, env=runtime_env)
            run([str(binary), "--list-directives"], cwd=root, env=runtime_env)
            config = root / "example/silly.conf"
            run([str(binary), "-t", "-c", str(config)], cwd=root, env=runtime_env)
            live_release_identity(binary, root, version, runtime_env)
            fixture = Path(__file__).resolve().parents[1] / "backends/worker.py"
            spec = importlib.util.spec_from_file_location("backend_worker", fixture)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            module.staged_proxy(binary, runtime_env)
            return digest(binary), version_report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[3])
    args = parser.parse_args()
    source = args.source.resolve()
    build = source / "scripts/distribution/build.py"
    if not build.is_file():
        parser.error(f"not a source checkout: {source}")
    try:
        with tempfile.TemporaryDirectory(prefix="silly-artifact-test-") as temp:
            work = Path(temp)
            invalid = run([sys.executable, str(build), "../escape", str(work / "invalid")],
                          cwd=source, ok=False)
            if invalid.returncode == 0:
                raise RuntimeError("unsafe version was accepted")
            clones = [work / "checkout-one", work / "checkout-two"]
            for clone in clones:
                checkout(source, clone)
            goose_home = [work / "goose-one", work / "goose-two"]
            for cache in goose_home:
                cache.mkdir()
            outputs = [work / "output-one", work / "output-two"]
            for clone, cache, output in zip(clones, goose_home, outputs):
                output.mkdir()
                env = os.environ.copy()
                env["GOOSE_HOME"] = str(cache)
                command = [sys.executable, str(clone / "scripts/distribution/build.py"), args.version, str(output)]
                run(command, cwd=clone, env=env)
            archives = [next(output.glob("*.tar.gz")) for output in outputs]
            if archives[0].name != archives[1].name or digest(archives[0]) != digest(archives[1]):
                raise RuntimeError("independent build archives are not byte-identical")
            expected_name = archives[0].name.removesuffix(".tar.gz")
            binary_digests = [inspect_archive(archive, expected_name, args.version)[0] for archive in archives]
            if binary_digests[0] != binary_digests[1]:
                raise RuntimeError("independent payload executable digests differ")
            print(f"artifact reproducibility passed: {archives[0].name}")
            print(f"archive sha256: {digest(archives[0])}")
            print(f"payload sha256: {binary_digests[0]}")
        return 0
    except (OSError, RuntimeError, tarfile.TarError, subprocess.SubprocessError) as error:
        print(f"distribution artifact test: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
