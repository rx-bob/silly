"""Drive verified head models and compare their results with the compiled parser."""
from contextlib import contextmanager
import os
from pathlib import Path
import string
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT.parent / "saul.goose"))
from runtime.native import Native


@contextmanager
def machine(native, name):
    paths = {
        "HeadScanner": "http/head-scanner",
        "FramingFields": "http/framing-fields",
        "ChunkBody": "http/chunk-body",
    }
    directory = paths[name]
    laws = ROOT / "laws" / directory / f"{name}.laws.saul"
    proof = ROOT / "proofs" / directory / f"{name}.proof.saul"
    with native.owned("bundle", "bundle_compile", laws.name, laws.read_bytes(),
                      proof.name, proof.read_bytes()) as bundle:
        native.call("bundle_verify", bundle)
        initial = native.call("machine_init", bundle, name, [])["state"]

        def step(state, action, *args):
            result = native.call("machine_step", bundle, name, state, {"name": action, "args": list(args)})
            assert result["status"] == "accepted", result
            return result["state"]

        yield initial, step


TOKEN_CHARS = frozenset(string.ascii_letters + string.digits + "!#$%&'*+-.^_`|~")


def field_decision(model, fields, http11):
    state, step = model
    for name, value in fields:
        for item in value.split(","):
            item = item.strip(" \t")
            if name == "Content-Length":
                for byte in item.encode("ascii"):
                    if 48 <= byte <= 57:
                        state = step(state, "digit", byte - 48)
                    else:
                        state = step(state, "malformed")
                state = step(state, "end_length")
            elif item and all(char in TOKEN_CHARS for char in item):
                state = step(state, "coding", item.lower() == "chunked")
            else:
                state = step(state, "malformed")
    state = step(state, "finish", http11)
    decision = state["decision"]
    if decision >= 3:
        return (400 if decision == 3 else 501, 0, 0)
    return (0, decision, state["length"] if decision == 1 else 0)


def check_wire(probe, scanner, wire, expected):
    lines = subprocess.check_output([probe, wire], text=True).splitlines()
    actual = [tuple(map(int, line.split())) for line in lines]
    assert len(actual) == len(wire) + 2
    state, step = scanner
    for offset, observation in enumerate(actual[:-1]):
        if offset:
            state = step(state, "byte", ord(wire[offset - 1]))
        eof = step(state, "eof")
        status = state["status"]
        boundary = state["offset"] if status == 1 else 0
        assert observation == (status, state["offset"], boundary, eof["status"]), (wire, offset, observation, state)
    assert actual[-1] == expected, (wire, actual[-1], expected)


def check_pipeline(probe, scanner, framing, chunks):
    fields = [("Transfer-Encoding", "chunked")]
    assert field_decision(framing, fields, True) == (0, 2, 0)
    head = "POST / HTTP/1.1\r\nHost: local\r\nTransfer-Encoding: chunked\r\n\r\n"
    tokens = [
        ("size", "02;x=y\r\n", [2, 8]), ("data", "a", [97]), ("data", "b", [98]),
        ("separator", "\r\n", []), ("size", "1\r\n", [1, 3]), ("data", "z", [122]),
        ("separator", "\r\n", []), ("size", "0\r\n", [0, 3]),
        ("trailer", "X-T: yes\r\n", [10]), ("blank", "\r\n", []),
    ]
    suffix = "GET /following HTTP/1.0\r\n\r\n"
    wire = head + "".join(token for _, token, _ in tokens) + suffix
    scan, byte = scanner
    for octet in wire.encode("ascii"):
        scan = byte(scan, "byte", octet)
    state, step = chunks
    decoded = bytearray()
    for action, _, args in tokens:
        state = step(state, action, *args)
        if state["emitted"] != 256:
            decoded.append(state["emitted"])
    assert scan["status"] == 1 and state["stage"] == 4
    boundary = scan["offset"] + state["wire_bytes"]
    assert wire[boundary:] == suffix
    observed = subprocess.check_output([probe, wire, "pipeline"], text=True).splitlines()[-1]
    assert observed == f"{boundary} {decoded.decode('ascii')} /following", observed


def main():
    saul_dir = Path(os.environ.get("SAUL_DIR") or (ROOT.parent / "libsaul"))
    lib = saul_dir / "zig-out/lib"
    native = Native(lib / ("libsaul.dylib" if sys.platform == "darwin" else "libsaul.so"))
    cl, te = "Content-Length", "Transfer-Encoding"
    cases = [[], [(cl, "7"), (te, "chunked")], [(te, "chunked"), (cl, "7")],
             [(cl, "003"), (cl, "3")], [(cl, "3"), (cl, "4")],
             [(te, "gzip"), (te, "chunked")], [(te, "chunked"), (te, "gzip")]]
    cases.extend([(cl, value)] for value in ["0", "03, 3", "3,4", "", "+1", "3,",
                 "9223372036854775807", "9223372036854775808", "99999999999999999999"])
    cases.extend([(te, value)] for value in ["chunked", "gzip", "gzip, Chunked", "chunked,gzip",
                 "chunked,chunked", "x-gzip, chunked", "", "chunked;", ",chunked"])
    with machine(native, "HeadScanner") as scanner, machine(native, "FramingFields") as framing:
        with machine(native, "ChunkBody") as chunks:
            check_pipeline(sys.argv[1], scanner, framing, chunks)
        for http11 in [False, True]:
            for fields in cases:
                wire = f"POST / HTTP/1.{int(http11)}\r\nHost: local\r\n"
                wire += "".join(f"{name}: {value}\r\n" for name, value in fields) + "\r\nNEXT"
                check_wire(sys.argv[1], scanner, wire, field_decision(framing, fields, http11))
        for wire in ["GET / HTTP/1.1\nNEXT", "GET / HTTP/1.1\r!NEXT", "\r\nNEXT"]:
            check_wire(sys.argv[1], scanner, wire, (400, 0, 0))
    print(f"Matched {2 * len(cases) + 3} raw heads, including scanner and EOF observations at every prefix")


if __name__ == "__main__":
    main()
