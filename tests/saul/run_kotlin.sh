#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
script=${1:?}
imports=$(sed -n '/^import /p' "$script")
body=$(sed '/^import /d' "$script")
cd "$root"
exec elide run --language kotlin --snippet "$imports
fun main() {
$body
}"
