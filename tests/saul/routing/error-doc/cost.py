#!/usr/bin/env python3
import os
import re

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../.."))


def check_hot_path_zero_alloc():
    hot_files = [
        "src/routing/error_doc/error_doc_types.goose",
        "src/routing/error_doc/error_doc_lookup.goose",
        "src/routing/error_doc/error_doc_merge.goose",
    ]
    for rel in hot_files:
        with open(os.path.join(ROOT, rel)) as f:
            text = f.read()
        if "[>..]" in text:
            raise AssertionError(f"heap array [>..] forbidden in hot-path {rel}")
        if re.search(r"\bstr\s*\(", text):
            raise AssertionError(f"str() allocation forbidden in hot-path {rel}")


def main():
    check_hot_path_zero_alloc()
    print("error-doc cost gate passed")


if __name__ == "__main__":
    main()
