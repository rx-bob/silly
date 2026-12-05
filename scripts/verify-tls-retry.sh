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
lib=$(cd "$saul_dir/zig-out/lib" && pwd)
export LIBRARY_PATH="$lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
export LD_LIBRARY_PATH="$lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
goose build tests/saul/tls_retry_test.goose --debug -o "$work/tls-retry-test"
"$work/tls-retry-test"

# Mutate only a disposable copy of the real cursor transition.
saul_goose=$(cd "${SAUL_GOOSE_DIR:-../saul.goose}" && pwd)
cp -R . "$work/subject"
ln -s "$saul_goose" "$work/saul.goose"
ln -s "$(cd "$saul_dir" && pwd)" "$work/libsaul"
sed 's/cursor.payload_sent += payload;/cursor.payload_sent += payload + 1;/' src/http/wire_transfer.goose > "$work/subject/src/http/wire_transfer.goose"
(cd "$work/subject" && goose build tests/saul/tls_retry_test.goose --debug -o "$work/broken-subject")
if (cd "$work/subject" && TLS_RETRY_TRACE= "$work/broken-subject") > "$work/replay-result" 2>&1; then
  echo 'production negative control unexpectedly passed' >&2
  exit 1
fi
if ! grep -q 'cursor' "$work/replay-result"; then
  cat "$work/replay-result" >&2
  echo 'production negative control did not report cursor mismatch' >&2
  exit 1
fi
echo 'production negative control rejected by cursor mismatch'
