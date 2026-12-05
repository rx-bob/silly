"""Run a native fixture and check its structured stderr after shutdown."""
import json
import subprocess
import sys


def check_lifecycle(records):
    accesses = [row for row in records if row["msg"] == "http access"]
    routes = [row for row in records if row["msg"] == "http route"]
    assert len(accesses) == 13
    # Four of five server starts succeed. Each declares six routes.
    assert len(routes) == 24
    for start in range(0, len(routes), 6):
        assert [row["route_id"] for row in routes[start:start + 6]] == list(range(6))
        assert routes[start]["route_path"] == "/api/:private"
        assert routes[start]["method"] == "POST"
    for row in accesses:
        assert row["level"] == "info"
        assert ("route_id" in row) != ("selection" in row)
        assert row["outcome"] in {"delivered", "cancelled"}
        assert row["wire_bytes"] >= 0
    assert {(row["selection"], row["status"]) for row in accesses if "selection" in row} == {
        ("generated", 204), ("not_found", 404), ("unavailable", 400)
    }
    assert sum(row["status"] == 500 for row in accesses) == 2
    assert any(row["status"] == row["wire_bytes"] == 0 and row["outcome"] == "cancelled" for row in accesses)
    assert all("request_id" not in row for row in accesses if row["status"] in {204, 400, 404, 408})
    errors = [row for row in records if row["level"] == "error"]
    assert len(errors) == 5
    assert sum(row.get("cause") == "hook" for row in errors) == 4
    application, = [row for row in errors if row["msg"] == "handler failure"]
    terminal, = [row for row in accesses if row.get("route_id") == 4]
    assert application["request_id"] == terminal["request_id"] == "r7"
    encoded = json.dumps(records)
    for marker in ["private-query-marker", "private-token-marker", "private-segment-marker",
                   "abcdef", "audit selected", "Missing token or session"]:
        assert marker not in encoded


def check_tls(records):
    assert [row["msg"] for row in records] == ["tls handshake failed"] * 2
    assert all(row["level"] == "debug" for row in records)
    assert records[0]["cause"] == "transport" and records[0]["transport_code"] == -4
    assert records[1]["cause"] == "timeout" and "transport_code" not in records[1]


def check_stream(records):
    accesses = [row for row in records if row["msg"] == "http access"]
    assert len(accesses) == 8
    assert len([row for row in records if row["msg"] == "http route"]) == 4
    partial = [row for row in accesses if row["route_id"] == 2]
    assert len(partial) == 2
    assert all(row["outcome"] == "cancelled" and row["wire_bytes"] > 0 for row in partial)


def check_executor(records):
    maps = {(row["inventory_id"], row["route_id"]): row["route_path"]
            for row in records if row["msg"] == "http route"}
    assert maps[0, 1] == "/owner-zero" and maps[1, 1] == "/owner-one"
    app = [row for row in records if row["msg"] == "executor application"]
    accesses = [row for row in records if row["msg"] == "http access"]
    assert {row["lane"] for row in app} == {False, True}
    from collections import Counter
    expected = Counter((row["request_id"], "/first" if row["lane"] else "/inline") for row in app)
    actual = Counter((row["request_id"], maps[row["inventory_id"], row["route_id"]])
                     for row in accesses if "request_id" in row)
    assert expected == actual
    assert any("request_id" not in row for row in accesses)


if __name__ == "__main__":
    fixture, binary = sys.argv[1:]
    result = subprocess.run([binary], stderr=subprocess.PIPE, timeout=60)
    if result.returncode:
        sys.stderr.buffer.write(result.stderr)
        sys.exit(1)
    records = [json.loads(line) for line in result.stderr.splitlines()]
    {"lifecycle": check_lifecycle, "tls": check_tls, "stream": check_stream, "executor": check_executor}[fixture](records)
