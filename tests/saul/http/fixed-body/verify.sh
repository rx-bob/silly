#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
sh "$root/tests/saul/run_kotlin.sh" "$root/scripts/verification/fixed-body.kts"
sh "$root/tests/saul/run_kotlin.sh" "$root/scripts/proof/fixed-body.kts"
