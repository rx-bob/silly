#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
saul_dir=${SAUL_DIR:-"$root/../libsaul"}
saul=${SAUL:-"$saul_dir/zig-out/bin/saul"}

if [ ! -x "$saul" ]; then
    (cd "$saul_dir" && zig build)
fi

find "$root/laws" -type f -name '*.laws.saul' -print | sort | while IFS= read -r law; do
    relative=${law#"$root/laws/"}
    stem=${relative%.laws.saul}
    proof="$root/proofs/$stem.proof.saul"
    if [ ! -f "$proof" ]; then
        printf 'missing proof for %s: %s\n' "$law" "$proof" >&2
        exit 1
    fi
    "$saul" check "$law" "$proof"
done

find "$root/proofs" -type f -name '*.proof.saul' -print | sort | while IFS= read -r proof; do
    relative=${proof#"$root/proofs/"}
    stem=${relative%.proof.saul}
    law="$root/laws/$stem.laws.saul"
    if [ ! -f "$law" ]; then
        printf 'missing law for %s: %s\n' "$proof" "$law" >&2
        exit 1
    fi
done

find "$root/tests/saul" -mindepth 2 -type f -name verify.sh -print | sort | while IFS= read -r verifier; do
    sh "$verifier"
done
