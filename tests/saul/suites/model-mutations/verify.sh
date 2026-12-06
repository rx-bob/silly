#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
exec python3 "$root/tests/saul/suites/model-mutations/check_mutations.py"
