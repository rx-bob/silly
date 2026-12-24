#!/usr/bin/env python3
import os
import subprocess
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../.."))


def build_server(out_path):
    env = os.environ.copy()
    env["CPATH"] = "/opt/homebrew/opt/openssl@3/include:/opt/homebrew/include"
    env["LIBRARY_PATH"] = "/opt/homebrew/opt/openssl@3/lib:/opt/homebrew/lib"
    subprocess.run(
        ["goose", "build", "cmd/silly-server/main.goose", "--offline", "-o", out_path],
        cwd=ROOT, env=env, check=True,
    )


def run_mode_test(server_bin, yaml_text):
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as f:
        f.write(yaml_text)
        path = f.name
    try:
        return subprocess.run(
            [server_bin, "--mode=test", "-c", path],
            capture_output=True, text=True,
        )
    finally:
        os.unlink(path)


def main():
    with tempfile.TemporaryDirectory() as td:
        server_bin = os.path.join(td, "silly-server")
        build_server(server_bin)

        out = subprocess.check_output([server_bin, "--list-directives"], text=True)
        assert "error-doc\n" in out, "error-doc missing from --list-directives"

        valid_yaml = f"""
listen:
  host: 127.0.0.1
  port: 8080
error-doc:
  - status: 404
    url: /404.html
  - status: [500, 502]
    url: /50x.html
hosts:
  "localhost:80":
    error-doc:
      status: 404
      url: /host-404.html
    paths:
      /:
        file.dir: {td}
"""
        r = run_mode_test(server_bin, valid_yaml)
        assert r.returncode == 0, f"valid error-doc config failed: {r.stderr}"

        invalid_cases = [
            "error-doc:\n  status: 200\n  url: /200.html\n",
            "error-doc:\n  status: 600\n  url: /600.html\n",
            "error-doc:\n  status: []\n  url: /empty.html\n",
            "error-doc: []\n",
            "error-doc:\n  - status: 404\n    url: /a.html\n  - status: 404\n    url: /b.html\n",
            "error-doc:\n  status: 404\n  url: http://*.example.com/404.html\n",
            "error-doc:\n  status: 404\n  url: http://unconfigured.example.com/404.html\n",
            "error-doc:\n  status: 404\n  url: /404.html\n  extra: 1\n",
        ]
        for snippet in invalid_cases:
            cfg = f"listen:\n  host: 127.0.0.1\n  port: 8080\n{snippet}hosts:\n  \"localhost:80\":\n    paths:\n      /:\n        file.dir: {td}\n"
            res = run_mode_test(server_bin, cfg)
            assert res.returncode != 0, f"expected invalid config to fail:\n{snippet}"

    print("error-doc wire gate passed")


if __name__ == "__main__":
    main()
