#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
saul_dir=${SAUL_DIR:-../libsaul}
(cd "$saul_dir" && zig build)
saul=$(cd "$saul_dir" && pwd)/zig-out/bin/saul
laws=tests/saul/TlsRetry.laws.saul
proof=tests/saul/TlsRetry.proof.saul
"$saul" check "$laws" "$proof"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
# A wait must never commit plaintext. Verify the named law catches this bug.
sed 's/self.with(phase: 2, direction: direction, ended: false)/self.with(phase: 2, direction: direction, ended: false, cursor: self.cursor + 1)/' "$proof" > "$work/broken.saul"
if "$saul" check "$laws" "$work/broken.saul" > "$work/result" 2>&1; then
  echo 'negative control unexpectedly passed' >&2
  exit 1
fi
if ! grep -q 'want_preserves_offer' "$work/result"; then
  cat "$work/result" >&2
  echo 'negative control did not fail want_preserves_offer' >&2
  exit 1
fi
echo 'negative control rejected by want_preserves_offer'
