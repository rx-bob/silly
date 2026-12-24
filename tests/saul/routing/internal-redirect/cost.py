#!/usr/bin/env python3
import os

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../.."))


def check_zero_alloc_hot_paths():
    hot_files = [
        "src/routing/redirect/redirect_types.goose",
        "src/routing/redirect/redirect_substitute.goose",
        "src/routing/redirect/redirect_resolve.goose",
    ]
    for rel in hot_files:
        full = os.path.join(ROOT, rel)
        with open(full) as f:
            text = f.read()
        if "[>..]" in text:
            raise AssertionError(f"dynamic list [>..] forbidden in hot path {rel}")
        if "str(" in text:
            raise AssertionError(f"str() allocation forbidden in hot path {rel}")


def main():
    check_zero_alloc_hot_paths()
    print("internal-redirect cost gate passed")


if __name__ == "__main__":
    main()
