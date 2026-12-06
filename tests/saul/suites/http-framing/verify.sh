#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
exec sh "$root/tests/saul/run_kotlin.sh" "$root/scripts/verification/http-machines.kts"
