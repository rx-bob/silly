"""Instrument only the loop backedge and the observed octet/line slices."""
from pathlib import Path
import re


def instrument(text, definition, once):
    root = Path(__file__).parent / "proof"
    text = once(text, r"/\* ---- prototypes ---- \*/",
                (root / "head_contract.c").read_text() + "\n/* ---- prototypes ---- */")
    names = ["silly_scan_head_g5", "silly_scan_head_byte_g5", "silly_finish_head_line_g5"]
    for name in names:
        signature = rf"(?m)^(static [^\n]*\b{re.escape(name)}\()([^\n]*)(\))([;]| \{{)$"
        text, count = re.subn(signature,
            lambda match: match.group(1) + "HeadProbe *probe, " + match.group(2) + match.group(3) + match.group(4),
            text)
        if count < 2:
            raise ValueError(f"missing prototype or definition for {name}")

    scan = definition(text, "silly_scan_head_g5")
    body = once(scan, r"    \}\n    (L\d+:;)(?=\n    if)", r"""        if (scan_g->checked_bytes_g < input_g.len &&
            scan_g->checked_bytes_g != limits_g.head_bytes_max_g) {
            probe->stopped_at_cut = 1;
            return scan_g->result_g;
        }
    }
    \1""")
    body = body.replace("silly_scan_head_byte_g5(scan_g,", "silly_scan_head_byte_g5(probe, scan_g,")
    text = text.replace(scan, body)

    byte = definition(text, "silly_scan_head_byte_g5")
    body = once(byte, r"= (t\d+)\[(GS_IDX\(\(int64_t\)\(index_g\), input_g.len, gs_file\d+, \d+\))\];",
                r"= head_octet(probe, \1, \2);")
    body = body.replace("silly_finish_head_line_g5(scan_g,", "silly_finish_head_line_g5(probe, scan_g,")
    text = text.replace(byte, body)

    line = definition(text, "silly_finish_head_line_g5")
    body = line
    selections = [
        ("t4", "&probe->head_base, 0, probe->cursor - 1, &probe->line_base"),
        ("line_g_2", "&probe->head_base, scan_g->line_start_g, probe->cursor - 1, &probe->line_base"),
        ("t23", "&probe->line_base, 0, probe->colon, &probe->name_base"),
        ("t29", "&probe->line_base, probe->colon + 1, line_g_2.len, &probe->value_base"),
    ]
    for target, expected in selections:
        pattern = rf"({target}).data = (t\d+) \+ (t\d+); \1.len = (t\d+) - \3;"
        replacement = rf"\1.data = head_slice(probe, \2, \3, \4, {expected}); \1.len = \4 - \3;"
        body = once(body, pattern, replacement)
    body = once(body, r"silly_parse_request_line_g5\(", "classify_request(probe, ")
    body = once(body, r"silly_head_byte_index_g5_\d+\(", "classify_colon(probe, ")
    body = once(body, r"silly_valid_header_name_g5\(", "classify_name(probe, ")
    body = once(body, r"silly_valid_header_value_g5\((t\d+.data, t\d+.len)\)",
                r"classify_value(probe, \1, line_g_2.len - probe->colon - 1)")
    text = text.replace(line, body)

    wrapper = definition(text, "body_and_head_g")
    wrapper = wrapper.replace("int64_t gs_sp) {", "int64_t gs_sp) {\n    HeadProbe head_probe = {0};", 1)
    wrapper = wrapper.replace("silly_scan_head_g5(&head_g,", "silly_scan_head_g5(&head_probe, &head_g,")
    text = text.replace(definition(text, "body_and_head_g"), wrapper)
    return text + "\n" + (root / "head_driver.c").read_text()
