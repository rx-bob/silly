#!/usr/bin/env python3
"""Build a deterministic, native standalone release archive without network access."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path


VERSION_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}\Z")
GOOSE_VERSION_RE = re.compile(r"\bgoose v2026\.6 \(runtime ([^)]+)\)")
EXPECTED_FILES = ("LICENSE", "docs/standalone.md", "scripts/distribution/install.sh",
                  "scripts/distribution/example/silly.conf",
                  "scripts/distribution/example/a/index.txt",
                  "scripts/distribution/example/b/index.txt")
BUILD_FLAGS = ("goose build cmd/silly-server/main.goose --offline -O2",)


class BuildError(Exception):
    pass


def run(args: list[str], *, cwd: Path, env: dict[str, str] | None = None,
        check: bool = True) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(args, cwd=cwd, env=env, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE)
    if check and result.returncode:
        raise BuildError(f"command failed ({result.returncode}): {' '.join(args)}\n"
                         f"{result.stdout}{result.stderr}")
    return result


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def source_epoch(repo: Path) -> int:
    explicit = os.environ.get("SOURCE_DATE_EPOCH")
    raw = explicit if explicit is not None else run(
        ["git", "show", "-s", "--format=%ct", "HEAD"], cwd=repo).stdout.strip()
    try:
        epoch = int(raw)
    except ValueError as exc:
        raise BuildError("SOURCE_DATE_EPOCH must be a nonnegative integer") from exc
    if epoch < 0:
        raise BuildError("SOURCE_DATE_EPOCH must be a nonnegative integer")
    return epoch


def require_clean_source(repo: Path) -> tuple[str, str]:
    status = run(["git", "status", "--porcelain=v1", "--untracked-files=all"], cwd=repo).stdout
    if status:
        raise BuildError("source checkout must be clean and committed; git status is not empty")
    revision = run(["git", "rev-parse", "HEAD"], cwd=repo).stdout.strip()
    tree_entry = run(["git", "ls-tree", "HEAD", "vendors/quill"], cwd=repo).stdout.split()
    if len(tree_entry) < 3 or tree_entry[1] != "commit":
        raise BuildError("vendors/quill must be the pinned Quill git submodule")
    quill_revision = tree_entry[2]
    actual_quill = run(["git", "-C", "vendors/quill", "rev-parse", "HEAD"], cwd=repo).stdout.strip()
    if actual_quill != quill_revision:
        raise BuildError(f"Quill checkout is {actual_quill}, expected pinned {quill_revision}")
    quill_status = run(["git", "-C", "vendors/quill", "status", "--porcelain=v1",
                        "--untracked-files=all"], cwd=repo).stdout
    if quill_status:
        raise BuildError("pinned Quill checkout must be clean")
    return revision, quill_revision


def platform_identity() -> tuple[str, str, str]:
    system = platform.system()
    machine = platform.machine().lower()
    arch = {"aarch64": "arm64", "amd64": "x86_64"}.get(machine, machine)
    if system == "Darwin" and arch == "arm64":
        return "darwin", arch, "macOS arm64"
    if system == "Linux" and arch == "x86_64":
        return "linux-glibc", arch, "Linux x86_64 glibc"
    raise BuildError(f"unsupported target {system}/{machine}; supported targets are Darwin arm64 and Linux x86_64 glibc")


def capture_toolchain(repo: Path, env: dict[str, str], target: str) -> dict[str, object]:
    goose_path = shutil.which("goose", path=env.get("PATH"))
    if not goose_path:
        raise BuildError("Goose v2026.6 is required on PATH")
    goose_version = run([goose_path, "--version"], cwd=repo, env=env).stdout.strip()
    match = GOOSE_VERSION_RE.search(goose_version)
    if not match:
        raise BuildError(f"expected Goose v2026.6; found {goose_version!r}")
    goose_home = env.get("GOOSE_HOME")
    if not goose_home:
        raise BuildError("GOOSE_HOME must point to a populated local cache for offline builds")
    compiler = env.get("SILLY_DISTRIBUTION_REAL_CC") or shutil.which(env.get("GOOSE_CC", "cc"), path=env.get("PATH"))
    if not compiler:
        raise BuildError("a C compiler is required (set GOOSE_CC or provide cc)")
    cc_version = run([compiler, "--version"], cwd=repo, env=env).stdout.splitlines()[0]
    cc_target = run([compiler, "-dumpmachine"], cwd=repo, env=env, check=False).stdout.strip()
    if not cc_target:
        cc_target = run([compiler, "-print-target-triple"], cwd=repo, env=env, check=False).stdout.strip()
    if target == "darwin" and "apple-darwin" not in cc_target:
        raise BuildError(f"compiler target {cc_target!r} is not a native Darwin target")
    if target == "linux-glibc" and "linux" not in cc_target and "gnu" not in cc_target:
        raise BuildError(f"compiler target {cc_target!r} is not a Linux target")
    toolchain: dict[str, object] = {
        "goose": goose_version,
        "goose_executable": Path(goose_path).name,
        "c_compiler": cc_version,
        "target_triple": cc_target,
        "build_flags": list(BUILD_FLAGS),
        "link_normalization": "-Wl,-no_uuid" if target == "darwin" else "ELF GNU build-id from deterministic linker inputs",
        "goose_cache": "GOOSE_HOME supplied; cache path omitted",
    }
    if target == "darwin":
        sdk = run(["xcrun", "--show-sdk-version"], cwd=repo, env=env, check=False).stdout.strip()
        deploy = env.get("MACOSX_DEPLOYMENT_TARGET", "13.0")
        toolchain["sdk"] = sdk or "unknown"
        toolchain["deployment_target"] = deploy
    else:
        libc = run(["getconf", "GNU_LIBC_VERSION"], cwd=repo, env=env, check=False).stdout.strip()
        toolchain["build_host_glibc"] = libc or "unknown"
    openssl = run(["pkg-config", "--modversion", "openssl"], cwd=repo, env=env,
                  check=False).stdout.strip()
    if not openssl:
        raise BuildError("OpenSSL development package must be discoverable with pkg-config")
    if openssl.split(".", 1)[0] != "3":
        raise BuildError(f"OpenSSL 3 is required; pkg-config selected {openssl}. Set PKG_CONFIG_PATH to the OpenSSL 3 pkgconfig directory.")
    toolchain["openssl_build_version"] = openssl
    toolchain["openssl_build_abi"] = openssl.split(".", 1)[0]
    return toolchain


def prepare_openssl_search_paths(repo: Path, env: dict[str, str]) -> None:
    include_flags = run(["pkg-config", "--cflags-only-I", "openssl"], cwd=repo,
                        env=env, check=False).stdout.split()
    library_flags = run(["pkg-config", "--libs-only-L", "openssl"], cwd=repo,
                        env=env, check=False).stdout.split()
    includes = [flag[2:] for flag in include_flags if flag.startswith("-I")]
    libraries = [flag[2:] for flag in library_flags if flag.startswith("-L")]
    for key, paths in (("CPATH", includes), ("LIBRARY_PATH", libraries)):
        existing = env.get(key, "")
        combined = paths + ([existing] if existing else [])
        if combined:
            env[key] = os.pathsep.join(combined)


def prepare_deterministic_compiler(env: dict[str, str], directory: Path, source_stage: Path,
                                  target: str) -> None:
    real_cc = shutil.which(env.get("GOOSE_CC", "cc"), path=env.get("PATH"))
    if not real_cc:
        raise BuildError("a C compiler is required (set GOOSE_CC or provide cc)")
    env["SILLY_DISTRIBUTION_REAL_CC"] = real_cc
    env["SILLY_SOURCE_STAGE"] = str(source_stage.resolve())
    env["SILLY_LINK_NORMALIZATION"] = "-Wl,-no_uuid" if target == "darwin" else "-Wl,--build-id=sha1"
    wrapper = directory / "cc-no-macho-uuid"
    with wrapper.open("w", encoding="utf-8", newline="\n") as stream:
        stream.write(
            "#!/usr/bin/env python3\n"
            "import os, sys\n"
            "args = list(sys.argv[1:])\n"
            "prefix = os.environ.get('SILLY_SOURCE_STAGE', '').encode()\n"
            "if prefix:\n"
            "  for path in args:\n"
            "    if path.endswith('.c') and os.path.isfile(path):\n"
            "      with open(path, 'rb') as source: content = source.read()\n"
            "      normalized = content.replace(prefix, b'@silly-source@')\n"
            "      if normalized != content:\n"
            "        with open(path, 'wb') as source: source.write(normalized)\n"
            "if '-c' in sys.argv[1:]: args.append('-ffile-prefix-map=' + os.environ['SILLY_SOURCE_STAGE'] + '=@silly-source@')\n"
            "args = [os.environ['SILLY_DISTRIBUTION_REAL_CC'], *args]\n"
            "if '-c' not in sys.argv[1:]: args.append(os.environ['SILLY_LINK_NORMALIZATION'])\n"
            "os.execv(args[0], args)\n")
    wrapper.chmod(0o755)
    env["GOOSE_CC"] = str(wrapper)


def extract_checkout(repo: Path, destination: Path, quill_revision: str) -> None:
    raw = subprocess.run(["git", "archive", "--format=tar", "HEAD"], cwd=repo,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if raw.returncode:
        raise BuildError(raw.stderr.decode("utf-8", "replace"))
    with tarfile.open(fileobj=io.BytesIO(raw.stdout), mode="r:") as tar:
        tar.extractall(destination)
    quill_target = destination / "vendors/quill"
    if quill_target.exists():
        shutil.rmtree(quill_target)
    quill_target.mkdir(parents=True)
    raw_quill = subprocess.run(["git", "archive", "--format=tar", quill_revision],
                               cwd=repo / "vendors/quill", stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE)
    if raw_quill.returncode:
        raise BuildError(raw_quill.stderr.decode("utf-8", "replace"))
    with tarfile.open(fileobj=io.BytesIO(raw_quill.stdout), mode="r:") as tar:
        tar.extractall(quill_target)


def replace_identity(stage: Path, version: str, revision: str) -> None:
    identity = stage / "cmd/silly-server/release_identity.goose"
    source = identity.read_text(encoding="utf-8")
    replacements = {
        'const RELEASE_VERSION: const u8[:] = "source";':
            f'const RELEASE_VERSION: const u8[:] = "{version}";',
        'const RELEASE_REVISION: const u8[:] = "working-tree";':
            f'const RELEASE_REVISION: const u8[:] = "{revision}";',
    }
    for old, new in replacements.items():
        if source.count(old) != 1:
            raise BuildError(f"release identity source template changed: missing {old}")
        source = source.replace(old, new)
    with identity.open("w", encoding="utf-8", newline="\n") as stream:
        stream.write(source)


def darwin_dependencies(binary: Path, repo: Path, env: dict[str, str]) -> list[dict[str, str]]:
    def loads(image: Path) -> list[str]:
        output = run(["otool", "-L", str(image)], cwd=repo, env=env).stdout.splitlines()[1:]
        return [line.strip().split(" (compatibility version", 1)[0] for line in output]

    def rpaths(image: Path) -> list[str]:
        output = run(["otool", "-l", str(image)], cwd=repo, env=env).stdout
        return re.findall(r"cmd LC_RPATH\s+cmdsize \d+\s+path ([^\s]+)", output)

    def resolve(name: str, image: Path, search_paths: list[str]) -> Path | None:
        candidates: list[Path] = []
        if name.startswith("/"):
            candidates.append(Path(name))
        elif name.startswith("@loader_path/"):
            candidates.append(image.parent / name.removeprefix("@loader_path/"))
        elif name.startswith("@executable_path/"):
            candidates.append(binary.parent / name.removeprefix("@executable_path/"))
        elif name.startswith("@rpath/"):
            suffix = name.removeprefix("@rpath/")
            for entry in search_paths:
                if entry.startswith("@loader_path"):
                    base = image.parent / entry.removeprefix("@loader_path").lstrip("/")
                elif entry.startswith("@executable_path"):
                    base = binary.parent / entry.removeprefix("@executable_path").lstrip("/")
                else:
                    base = Path(entry)
                candidates.append(base / suffix)
        for candidate in candidates:
            if candidate.exists():
                return candidate.resolve()
        return None

    pending: list[tuple[Path, list[str]]] = [(binary.resolve(), [])]
    seen: set[Path] = set()
    closure: dict[tuple[str, str], None] = {}
    while pending:
        image, inherited = pending.pop()
        if image in seen:
            continue
        seen.add(image)
        local_rpaths = inherited + rpaths(image)
        for name in loads(image):
            resolved = resolve(name, image, local_rpaths)
            system = name.startswith(("/System/Library/", "/usr/lib/"))
            if resolved is None and not system:
                raise BuildError(f"cannot resolve Darwin runtime dependency {name} from {image}")
            path_text = str(resolved) if resolved else name
            if str(repo) in path_text or "/silly-release-" in path_text:
                raise BuildError(f"runtime dependency points into build/source storage: {path_text}")
            closure[(name, path_text)] = None
            if resolved is not None and not system:
                pending.append((resolved, local_rpaths))
    if not any("libssl" in name or "libcrypto" in name for name, _ in closure):
        raise BuildError("built image does not declare its OpenSSL runtime dependency")
    return [{"load_path": name, "resolved_path": resolved} for name, resolved in sorted(closure)]


def macos_load_floor(binary: Path, repo: Path, env: dict[str, str]) -> dict[str, str]:
    output = run(["otool", "-l", str(binary)], cwd=repo, env=env).stdout
    section = re.search(r"cmd LC_BUILD_VERSION\s+cmdsize \d+\s+platform \w+\s+minos ([^\s]+)\s+sdk ([^\s]+)", output)
    if section:
        return {"minimum_os": section.group(1), "sdk": section.group(2)}
    legacy = re.search(r"cmd LC_VERSION_MIN_MACOSX\s+cmdsize \d+\s+version ([^\s]+)\s+sdk ([^\s]+)", output)
    if not legacy:
        raise BuildError("cannot determine Mach-O minimum macOS and SDK from load commands")
    return {"minimum_os": legacy.group(1), "sdk": legacy.group(2)}


def dependency_report(binary: Path, target: str, repo: Path, env: dict[str, str]) -> tuple[list[object], str | None, str | None]:
    if target == "darwin":
        deps = darwin_dependencies(binary, repo, env)
        openssl = next((entry["resolved_path"] for entry in deps if "libssl" in entry["load_path"] or "libcrypto" in entry["load_path"]), None)
        return deps, openssl, None
    result = run(["ldd", str(binary)], cwd=repo, env=env)
    if "not found" in result.stdout:
        raise BuildError(f"unresolved Linux runtime dependency:\n{result.stdout}")
    deps = [re.sub(r"\s+\(0x[0-9a-fA-F]+\)", "", line.strip()) for line in result.stdout.splitlines()]
    if any(str(repo) in dep or "/tmp/" in dep for dep in deps):
        raise BuildError("built ELF image depends on a build or staging directory")
    if any("libcurl.so" in dep for dep in deps):
        raise BuildError("built ELF image eagerly loads libcurl before TLS allocator initialization")
    if not any("libssl.so" in dep for dep in deps) or not any("libcrypto.so" in dep for dep in deps):
        raise BuildError("built image does not declare OpenSSL runtime dependencies")
    readelf = run(["readelf", "--version-info", str(binary)], cwd=repo, env=env).stdout
    versions = re.findall(r"GLIBC_(\d+(?:\.\d+)+)", readelf)
    glibc_floor = max(versions, key=lambda version: tuple(int(part) for part in version.split("."))) if versions else "unknown"
    return deps, next((dep for dep in deps if "libssl.so.3" in dep), None), glibc_floor


def write_archive(stage: Path, archive_path: Path, root_name: str, epoch: int) -> None:
    with archive_path.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=9) as zipped:
            with tarfile.open(fileobj=zipped, mode="w", format=tarfile.GNU_FORMAT) as tar:
                root_info = tarfile.TarInfo(root_name)
                root_info.type = tarfile.DIRTYPE
                root_info.mode = 0o755
                root_info.uid = root_info.gid = 0
                root_info.uname = root_info.gname = ""
                root_info.mtime = epoch
                tar.addfile(root_info)
                for path in sorted(stage.rglob("*"), key=lambda item: item.relative_to(stage).as_posix()):
                    rel = path.relative_to(stage)
                    arcname = f"{root_name}/{rel.as_posix()}"
                    info = tar.gettarinfo(str(path), arcname)
                    info.uid = info.gid = 0
                    info.uname = info.gname = ""
                    info.mtime = epoch
                    info.pax_headers = {}
                    if info.isdir():
                        info.mode = 0o755
                    elif info.isfile():
                        info.mode = 0o755 if rel.as_posix() in ("silly-server", "install.sh") else 0o644
                    else:
                        raise BuildError(f"unsupported archive member type: {rel}")
                    if info.isfile():
                        with path.open("rb") as source:
                            tar.addfile(info, source)
                    else:
                        tar.addfile(info)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version", help="release version (1-64 safe ASCII path characters)")
    parser.add_argument("output_dir", type=Path, help="directory for the .tar.gz archive")
    args = parser.parse_args()
    if not VERSION_RE.fullmatch(args.version):
        parser.error("version must start with an alphanumeric and contain at most 64 letters, digits, dot, underscore, plus or hyphen characters")

    try:
        repo = Path(__file__).resolve().parents[2]
        revision, quill_revision = require_clean_source(repo)
        target, arch, target_label = platform_identity()
        epoch = source_epoch(repo)
        env = os.environ.copy()
        env["GOOSE_HOME"] = str(Path(env.get("GOOSE_HOME", "~/.goose")).expanduser().resolve())
        if not Path(env["GOOSE_HOME"]).is_dir():
            raise BuildError("GOOSE_HOME must name an existing local Goose cache directory")
        if target == "darwin":
            env.setdefault("MACOSX_DEPLOYMENT_TARGET", "13.0")
        prepare_openssl_search_paths(repo, env)
        output_dir = args.output_dir.resolve()
        output_dir.mkdir(parents=True, exist_ok=True)
        root_name = f"silly-server-{args.version}-{target}-{arch}"
        archive_path = output_dir / f"{root_name}.tar.gz"
        if archive_path.exists():
            raise BuildError(f"refusing to overwrite existing archive: {archive_path}")

        with tempfile.TemporaryDirectory(prefix="silly-release-") as temporary:
            stage = Path(temporary) / "source"
            stage.mkdir()
            prepare_deterministic_compiler(env, Path(temporary), stage, target)
            toolchain = capture_toolchain(repo, env, target)
            extract_checkout(repo, stage, quill_revision)
            replace_identity(stage, args.version, revision)
            payload = stage / "release"
            payload.mkdir()
            binary = payload / "silly-server"
            build_env = env.copy()
            build_env["SOURCE_DATE_EPOCH"] = str(epoch)
            command = [shutil.which("goose", path=build_env["PATH"]), "build",
                       "cmd/silly-server/main.goose", "--offline", "-O2", "-o", str(binary)]
            run(command, cwd=stage, env=build_env)
            deps, openssl_runtime, glibc_minimum = dependency_report(binary, target, stage, build_env)
            binary_digest = sha256(binary)
            version_report = run([str(binary), "--version"], cwd=stage, env=build_env).stdout
            tls_version = next((line.removeprefix("TLS library: ") for line in version_report.splitlines()
                                if line.startswith("TLS library: ")), None)
            if not tls_version:
                raise BuildError("silly-server --version did not report the linked TLS runtime")
            load_floor = macos_load_floor(binary, stage, build_env) if target == "darwin" else None
            for name in EXPECTED_FILES:
                source = stage / name
                if not source.is_file():
                    raise BuildError(f"release input is missing: {name}")
                if name in ("LICENSE", "install.sh") or name == "docs/standalone.md":
                    dest = payload / Path(name).name
                else:
                    dest = payload / name.removeprefix("scripts/distribution/")
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, dest)
                if name.endswith("install.sh"):
                    dest.chmod(0o755)
            goose_path = shutil.which("goose", path=build_env["PATH"])
            if not goose_path:
                raise BuildError("Goose executable disappeared from PATH during packaging")
            goose_license = Path(goose_path).resolve().parent / "LICENSE"
            if not goose_license.is_file():
                raise BuildError(f"Goose distribution license is missing: {goose_license}")
            notices = payload / "notices"
            notices.mkdir()
            shutil.copyfile(goose_license, notices / "GOOSE-LICENSE")
            manifest = {
                "format": 1,
                "version": args.version,
                "source_revision": revision,
                "quill_revision": quill_revision,
                "target": target_label,
                "os": target,
                "architecture": arch,
                "build_epoch": epoch,
                "toolchain": toolchain,
                "openssl_runtime_load_path": openssl_runtime,
                "tls_runtime_version": tls_version,
                "runtime_dependencies": deps,
                "runtime_late_dependencies": ["libcurl.so.4"] if target == "linux-glibc" else [],
                "glibc_minimum": glibc_minimum,
                "macos_load_floor": load_floor,
                "notices": ["Goose runtime linked into the executable; notices/GOOSE-LICENSE contains its license.",
                            "Pinned Quill source is incorporated; its checkout has no separate LICENSE or NOTICE file."],
                "optional_tools": ["lego 4.26.0 for managed ACME", "atos on macOS or addr2line on Linux for symbolic crash traces"],
                "build_flags": list(BUILD_FLAGS),
            }
            (payload / "RELEASE.json").write_text(json.dumps(manifest, sort_keys=True, indent=2) + "\n", encoding="utf-8")
            for path in payload.rglob("*"):
                if path.is_file():
                    path.chmod(0o755 if path.name in ("silly-server", "install.sh") else 0o644)
            payload.rename(stage / root_name)
            write_archive(stage / root_name, archive_path, root_name, epoch)
        print(f"archive: {archive_path}")
        print(f"sha256: {sha256(archive_path)}")
        print(f"payload sha256: {binary_digest}")
        return 0
    except (BuildError, OSError, subprocess.SubprocessError) as error:
        print(f"distribution build: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
