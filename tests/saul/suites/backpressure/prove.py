import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from head import instrument as instrument_head

HERE = Path(__file__).resolve().parent
PROOF = HERE / "proof"
ROOT = HERE.parents[3]


def once(text, pattern, replacement):
    changed, count = re.subn(pattern, replacement, text, flags=re.MULTILINE)
    if count != 1:
        raise ValueError(f"expected exactly one instrumentation site for {pattern!r}, found {count}")
    return changed


def definition(text, name):
    match = re.search(
        rf"^static [^\n;]*\b{name}\([^;\n]*\) \{{\n[\s\S]*?^\}}", text, re.MULTILINE)
    if match is None:
        raise ValueError(f"missing production function {name}")
    return match.group()


def append_context_parameter(text, name, context, pattern=False):
    target = name if pattern else re.escape(name)
    signature = rf"(?m)^(static [^\n]*\b{target}\()([^\n]*)(\))([;]| \{{)$"
    changed, count = re.subn(signature,
        lambda match: match.group(1) + context + ", " + match.group(2) + match.group(3) + match.group(4),
        text)
    if count < 2:
        raise ValueError(f"missing prototype or definition for {name}")
    return changed


def instrument(text):
    text = once(text, r"/\* ---- prototypes ---- \*/",
                (PROOF / "body_contract.c").read_text() + "\n/* ---- prototypes ---- */")
    for name in ("silly_read_body_g5", "silly_copy_body_piece_g5"):
        text = append_context_parameter(text, name, "BodyProbe *probe")

    read = definition(text, "silly_read_body_g5")
    body = re.sub(r"\bsilly_copy_body_piece_g5\((?=reader_g,)",
                  "silly_copy_body_piece_g5(probe, ", read)
    body = once(body, r"        for \(;;\) \{", "        cut(probe, reader_g, &result_g);\n        for (;;) {")
    body = once(body, r"^        \}\n        (L\d+:;)(?=\n        uint8_t)",
                r"            backedge(probe, reader_g, &result_g);\n        }\n        \1")
    body = once(body, r"silly_chunk_metadata_byte_g5\(reader_g, (t\d+)\[(GS_IDX\([^\n;]+?\))\], gs_sp \+ 0\);",
                r"metadata(probe, reader_g, metadata_input(probe, \1, \2), gs_sp + 0);")

    copy = definition(text, "silly_copy_body_piece_g5")



    loop = re.search(r"    for \(gs_i64 index_g = 0; index_g < (t\d+); index_g\+\+\) \{\n(.*?)\n    \}",
                     copy, re.DOTALL)
    if loop is None:
        raise ValueError("unrecognized payload loop")
    bound, operations = loop.groups()
    lines = [line.strip() for line in operations.splitlines()]
    shapes = [
        r"t\d+ = gs_add_i64\(\(gs_i64\)\(\(\*result_g\)\.produced_g\), index_g, gs_file\d+, \d+\);",
        r"uint8_t \*t\d+ = output_g\.data;",
        r"uint8_t \*t\d+ = &\(t\d+\[GS_IDX\(\(int64_t\)\(t\d+\), output_g\.len, gs_file\d+, \d+\)\]\);",
        r"t\d+ = gs_add_i64\(\(gs_i64\)\(\(\*result_g\)\.consumed_g\), index_g, gs_file\d+, \d+\);",
        r"uint8_t \*t\d+ = input_g\.data;",
        r"\(\*t\d+\) = t\d+\[GS_IDX\(\(int64_t\)\(t\d+\), input_g\.len, gs_file\d+, \d+\)\];",
    ]
    if len(lines) != len(shapes) or any(not re.fullmatch(shape, line) for shape, line in zip(shapes, lines)):
        raise ValueError("changed copy loop: review byte-independence before applying induction")
    operations = once(operations, r"&\((t\d+)\[(GS_IDX\([^\n]*?\))\]\)",
                      r"destination(probe, \1, \2)")
    operations = once(operations, r"= (t\d+)\[(GS_IDX\([^\n]*?\))\];",
                      r"= source(probe, \1, \2);")
    checked = f"    begin_copy(probe, {bound});\n    {{\n        gs_i64 index_g = probe->copy_index;\n{operations}\n    }}"
    copy_body = copy[:loop.start()] + checked + copy[loop.end():]
    text = text.replace(copy, copy_body).replace(read, body)
    wrapper = definition(text, "body_and_head_g")
    wrapper = wrapper.replace("int64_t gs_sp) {", "int64_t gs_sp) {\n    BodyProbe body_probe = {0};", 1)
    wrapper = wrapper.replace("silly_read_body_g5(&(*reader_g),",
                              "silly_read_body_g5(&body_probe, &(*reader_g),")
    text = text.replace(definition(text, "body_and_head_g"), wrapper)
    return text + "\n" + (PROOF / "body_driver.c").read_text()


def metadata_induction(text):
    size = definition(text, "silly_finish_chunk_size_g5")


    loop_entry = """CHECK(end_g == 0 && size_g == 0, "hexadecimal scan starts at zero");
    end_g = arbitrary_i64();
    size_g = arbitrary_i64();
    ASSUME(0 <= end_g && end_g <= reader_g->line_g.len && size_g >= 0);
    int64_t previous_end = end_g;
    for (;;) {"""
    body = once(size, r"    for \(;;\) \{", loop_entry)
    body = once(body, r"    \}\n    L0:;", """        CHECK(end_g == previous_end + 1 && end_g <= reader_g->line_g.len &&
              size_g >= 0, "hexadecimal scan advances and preserves its domain");
        ASSUME(0);
    }
    L0:;""")
    body = once(body, r"    (    size_g = gs_add_i64\([^\n]+)", r"""        CHECK(digit_g >= 0 && digit_g <= 15 && size_g <= (INT64_MAX - digit_g) / 16,
              "hexadecimal accumulator cannot wrap");
    \1""")


    body = once(body, r"silly_chunk_hex_g5\(\(\*reader_g\)\.line_g\.e\[end_g\]\)",
                'silly_chunk_hex_g5(line_octet(reader_g, end_g))')
    line = definition(text, "silly_chunk_line_byte_g5")
    line_body = once(line, r"uint8_t \*(t\d+) = \(uint8_t \*\)\(\(\*reader_g\)\.line_g\.e \+ (t\d+)\);\s+\*\(uint8_t \*\)\1 = byte_g;",
                     r'CHECK(0 <= \2 && \2 < 8192, "metadata scratch write in bounds");')
    text = text.replace(line, line_body)
    text = text.replace(size, body)


    for name in ("silly_valid_chunk_extensions_g5", "silly_valid_body_trailer_g5"):
        func = definition(text, name)
        text = text.replace(func, func[:func.index("{")] + "{ return arbitrary_byte() & 1; }")
    return text + "\n" + (PROOF / "invariants.c").read_text()


def check_cbmc(cbmc, source, target, expected_failure=None):
    command = [cbmc, source, "--function", target, "--unwind", "2",
               "--unwinding-assertions", "--bounds-check", "--pointer-check",
               "--signed-overflow-check", "--slice-formula", "--z3"]
    result = subprocess.run([*command, "--json-ui"], capture_output=True, text=True)
    if result.returncode not in (0, 10):
        raise SystemExit(result.stderr + result.stdout[-3000:])
    events = json.loads(result.stdout)
    properties = [prop for event in events for prop in event.get("result", [])]
    failures = [prop["description"] for prop in properties if prop["status"] == "FAILURE"]
    if expected_failure:
        if result.returncode != 10 or expected_failure not in failures:
            raise SystemExit(f"expected a counterexample to {expected_failure}; got {failures}")
        print(f"Negative control rejected: {expected_failure}", flush=True)
    else:
        if result.returncode or not properties or any(prop["status"] != "SUCCESS" for prop in properties):
            raise SystemExit(f"{target}: {failures or 'incomplete verification'}")
        print(f"{target}: all {len(properties)} properties passed", flush=True)


def proof_source(emitted):
    return instrument_head(metadata_induction(instrument(emitted)), definition, once)


def check_mutations(cbmc, path, emitted):


    copy = definition(emitted, "silly_copy_body_piece_g5")
    broken = once(copy, r"(\(\*reader_g\).decoded_bytes_g = gs_add_i64\(\(\*reader_g\).decoded_bytes_g, )count_g,",
                  r"\g<1>0,")
    path.write_text(proof_source(emitted.replace(copy, broken)))
    check_cbmc(cbmc, path, "proof", "whole reader state agrees with serial execution")
    read = definition(emitted, "silly_read_body_g5")
    broken = once(read, r"(\w+\.tag = )silly_BodyStatus_g5_NeedOutput_g_k;(?=\n\s+\(\*reader_g\).status_g)",
                  r"\1silly_BodyStatus_g5_Progress_g_k;")
    path.write_text(proof_source(emitted.replace(read, broken)))
    check_cbmc(cbmc, path, "proof", "correct terminal or scheduling status")


def main():
    packaged = ROOT.parent / "saul.goose/test/build/proof-probe/cbmc/6.11.0/bin/cbmc"
    cbmc = os.environ.get("CBMC") or shutil.which("cbmc") or str(packaged)
    with tempfile.TemporaryDirectory() as tmp:
        c = Path(tmp) / "backpressure.c"
        subprocess.run(["goose", "tests/saul/suites/backpressure/subject.goose", "-O0", "-o", c], cwd=ROOT, check=True)
        emitted = c.read_text()
        c.write_text(proof_source(emitted))
        for target in ("head_proof", "head_pause_proof", "eof_proof", "constructor_proof", "metadata_proof", "proof"):
            check_cbmc(cbmc, c, target)
        check_mutations(cbmc, c, emitted)
    for lemma, obligations in ((PROOF / "payload.smt2", 4), (PROOF / "partition_induction.smt2", 3)):
        result = subprocess.run(["z3", lemma], check=True, capture_output=True, text=True)
        if result.stdout.splitlines() != ["unsat"] * obligations:
            raise SystemExit(f"unproved induction obligation in {lemma}: {result.stdout}")
    print("Bulk payload and delivery partition inductions passed")


if __name__ == "__main__":
    main()
