"""Run a native fixture and check its structured stderr after shutdown."""
import json
import subprocess
import sys


def check_lifecycle(records):
    accesses = [row for row in records if row["msg"] == "http access"]
    routes = [row for row in records if row["msg"] == "http route"]
    assert len(accesses) == 13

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
    assert len(errors) == 7
    assert sum(row.get("cause") == "hook" for row in errors) == 4
    from collections import Counter
    assert Counter(row["phase"] for row in errors if row.get("cause") == "hook") == {
        "startup": 1, "runtime": 2, "shutdown": 1
    }
    core = [row for row in records if row["msg"] == "request failure"]
    assert Counter(row["reason"] for row in core) == {
        "missing_response": 1, "handler_failure": 1, "write_error": 1,
        "body_timeout": 1, "head_bad_request": 1,
    }
    assert all(row["phase"] == "request" for row in core)
    application, = [row for row in errors if row["msg"] == "handler failure"]
    terminal, = [row for row in accesses if row.get("route_id") == 4]
    assert application["request_id"] == terminal["request_id"] == "r7"
    encoded = json.dumps(records)
    for marker in ["private-query-marker", "private-token-marker", "private-segment-marker",
                   "abcdef", "audit selected", "Missing token or session"]:
        assert marker not in encoded


def check_http_errors(records):
    from collections import Counter
    errors = [row for row in records if row["msg"] == "request failure"]
    accesses = [row for row in records if row["msg"] == "http access"]
    assert Counter(row["reason"] for row in errors) == {
        "head_truncated": 1, "body_truncated": 2, "head_timeout": 1, "body_timeout": 1,
        "admission_rejected": 1, "body_limit": 1, "body_bad_framing": 1,
    }
    assert all(row["phase"] == "request" and row["level"] == "warn" for row in errors)
    admission_statuses = sorted(row["status"] for row in errors if row["reason"] == "admission_rejected")
    assert admission_statuses == [501]
    oversized, = [row for row in errors if row["reason"] == "body_limit"]
    assert oversized["status"] == 413
    malformed, = [row for row in errors if row["reason"] == "body_bad_framing"]
    assert malformed["status"] == 400
    assert sum(row["status"] == 500 for row in accesses) == 2
    assert "private-head-marker" not in json.dumps(errors)


def check_tls(records):
    assert len(records) == 6
    for row in records:
        assert row["msg"] == "tls handshake failed"
        assert row["phase"] == "handshake"
        assert row["level"] == "warn"
        assert row["cause"] == row["reason"]
    for offset in (0, 3):
        transport, timeout, closed = records[offset:offset+3]
        assert transport["reason"] == "transport" and transport["transport_code"] == -4
        assert timeout["reason"] == "timeout" and "transport_code" not in timeout
        assert closed["reason"] == "closed" and closed["transport_code"] == -3


def check_tls_admission(records):
    assert len(records) == 6
    for row in records:
        assert row["msg"] == "tls handshake failed"
        assert row["phase"] == "handshake"
        assert row["cause"] == row["reason"]
        assert "transport_code" not in row
    assert [(row["level"], row["reason"]) for row in records] == [
        ("warn", "timeout"), ("warn", "capacity"), ("warn", "timeout"),
        ("error", "session_create"), ("warn", "capacity"),
        ("error", "session_create"),
    ]


def check_stream(records):
    accesses = [row for row in records if row["msg"] == "http access"]
    assert len(accesses) == 8
    assert len([row for row in records if row["msg"] == "http route"]) == 4
    partial = [row for row in accesses if row["route_id"] == 2]
    assert len(partial) == 2
    assert all(row["outcome"] == "cancelled" and row["wire_bytes"] > 0 for row in partial)
    producers = [row for row in records if row.get("reason") == "producer_failure"]
    assert sorted(row["status"] for row in producers) == [200, 200, 500, 500]
    assert all(row["phase"] == "request" and row["level"] == "error" for row in producers)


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
    {"http_errors": check_http_errors, "lifecycle": check_lifecycle, "tls": check_tls, "tls_admission": check_tls_admission, "stream": check_stream, "executor": check_executor}[fixture](records)
