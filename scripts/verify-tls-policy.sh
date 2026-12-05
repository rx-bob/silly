#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

# Resolve one OpenSSL prefix so every gate certifies the same provider. A
# Homebrew prefix supplies headers, libraries and the openssl CLI; otherwise the
# toolchain and PATH decide, so a Linux package works without any prefix. The
# documented 3.6 keg wins over brew's default (which may be 4.x); never silently
# prefer LibreSSL when Homebrew exists.
resolve_openssl_prefix() {
  if [ -n "${OPENSSL_PREFIX:-}" ]; then
    if [ ! -d "$OPENSSL_PREFIX" ]; then
      echo "OPENSSL_PREFIX is not a directory: $OPENSSL_PREFIX" >&2
      exit 1
    fi
    if [ ! -d "$OPENSSL_PREFIX/include" ]; then
      echo "OPENSSL_PREFIX has no include directory: $OPENSSL_PREFIX" >&2
      exit 1
    fi
    printf '%s\n' "$OPENSSL_PREFIX"
    return
  fi
  for candidate in /opt/homebrew/opt/openssl@3.6 /opt/homebrew/opt/openssl@3; do
    if [ -d "$candidate" ]; then printf '%s\n' "$candidate"; return; fi
  done
  if command -v brew > /dev/null 2>&1; then
    prefix=$(brew --prefix openssl 2>/dev/null || true)
    if [ -n "$prefix" ] && [ -d "$prefix" ]; then printf '%s\n' "$prefix"; return; fi
  fi
  for candidate in /usr/local/opt/openssl@3.6 /usr/local/opt/openssl@3 \
      /opt/homebrew/opt/openssl /usr/local/opt/openssl; do
    if [ -d "$candidate" ]; then printf '%s\n' "$candidate"; return; fi
  done
  printf '\n'
}
openssl_prefix=$(resolve_openssl_prefix)
if [ -n "$openssl_prefix" ]; then
  export CPATH="$openssl_prefix/include${CPATH:+:$CPATH}"
  export LIBRARY_PATH="$openssl_prefix/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
  export PKG_CONFIG_PATH="$openssl_prefix/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
fi
if [ -n "${OPENSSL:-}" ]; then
  openssl_bin=$OPENSSL
elif [ -n "$openssl_prefix" ] && [ -x "$openssl_prefix/bin/openssl" ]; then
  openssl_bin=$openssl_prefix/bin/openssl
else
  openssl_bin=openssl
fi
saul_dir=${SAUL_DIR:-../libsaul}
(cd "$saul_dir" && zig build)
saul=$(cd "$saul_dir" && pwd)/zig-out/bin/saul
laws=tests/saul/TlsPolicy.laws.saul
proof=tests/saul/TlsPolicy.proof.saul
"$saul" check "$laws" "$proof"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM

# CPATH and LIBRARY_PATH are not part of goose's cache key, so a cached object
# from another keg could be reused. Give this verifier its own package cache.
export GOOSE_HOME="$work/goose"

openssl_error=$work/openssl-error
if ! openssl_version=$("$openssl_bin" version 2>"$openssl_error"); then
  echo "openssl CLI failed: $openssl_bin version" >&2
  sed 's/^/  /' "$openssl_error" >&2
  exit 1
fi
if [ -n "$openssl_prefix" ]; then
  echo "openssl prefix $openssl_prefix"
else
  echo 'openssl prefix (toolchain)'
fi
echo "openssl version $openssl_version ($openssl_bin)"

# A published context must expose the resolved bounds it was configured with.
# Verify the named law catches a model that reports a TLS 1.3 floor instead.
sed 's/resolved_min: Option.some(resolve_min(self.min_code, self.provider_max))/resolved_min: Option.some(TlsVersion.v13)/' "$proof" > "$work/broken.saul"
if cmp -s "$proof" "$work/broken.saul"; then
  echo 'law mutation did not apply' >&2
  exit 1
fi
if "$saul" check "$laws" "$work/broken.saul" > "$work/result" 2>&1; then
  echo 'law negative control unexpectedly passed' >&2
  exit 1
fi
if ! grep -q 'publication_requires_valid_setup' "$work/result"; then
  cat "$work/result" >&2
  echo 'law negative control did not fail publication_requires_valid_setup' >&2
  exit 1
fi
echo 'law negative control rejected by publication_requires_valid_setup'

# Strict-suite law control: let an unknown suite after a valid prefix through by
# weakening the cipher guard to syntax errors only. The kernel must reject the
# model and name the strict-suite laws; a mutation that only fails to compile is
# not evidence.
sed 's/self.configured and (cipher_syntax(self.cipher12, self.cipher13) or (bound_error(self.min_code, self.max_code, self.provider_max) == 0 and cipher_field(self.cipher12, self.cipher13, self.min_code, self.max_code, self.provider_max) != 0 and not group_syntax_bad(self.groups)))/self.configured and cipher_syntax(self.cipher12, self.cipher13)/' "$proof" > "$work/guard.saul"
if cmp -s "$proof" "$work/guard.saul"; then
  echo 'strict-suite law mutation did not apply' >&2
  exit 1
fi
if "$saul" check "$laws" "$work/guard.saul" > "$work/guard-result" 2>&1; then
  echo 'strict-suite negative control unexpectedly passed' >&2
  exit 1
fi
for law in strict_suite_lists_report_ciphers trace_mixed_suite_list_reports_index; do
  if ! grep -q "$law" "$work/guard-result"; then
    cat "$work/guard-result" >&2
    echo "strict-suite negative control did not fail $law" >&2
    exit 1
  fi
done
echo 'strict-suite negative control rejected by strict_suite_lists_report_ciphers and trace_mixed_suite_list_reports_index'

lib=$(cd "$saul_dir/zig-out/lib" && pwd)
export LIBRARY_PATH="$lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
export LD_LIBRARY_PATH="$lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
saul_goose=$(cd "${SAUL_GOOSE_DIR:-../saul.goose}" && pwd)
mkdir -p "$work/certs" "$work/subject/tests/saul"
printf 'subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n' > "$work/certs/extensions"

# Report the failing openssl command and its diagnostics instead of a bare exit.
run_openssl() {
  if ! "$@" > /dev/null 2> "$openssl_error"; then
    echo "openssl command failed: $*" >&2
    sed 's/^/  /' "$openssl_error" >&2
    exit 1
  fi
}
run_openssl "$openssl_bin" req -x509 -newkey rsa:2048 -nodes -keyout "$work/certs/ca.key" \
  -out "$work/certs/ca.pem" -days 1 -subj /CN=silly-disposable-test-ca
run_openssl "$openssl_bin" req -newkey rsa:2048 -nodes -keyout "$work/certs/server.key" \
  -out "$work/certs/server.csr" -subj /CN=localhost
run_openssl "$openssl_bin" x509 -req -in "$work/certs/server.csr" -CA "$work/certs/ca.pem" \
  -CAkey "$work/certs/ca.key" -CAcreateserial -out "$work/certs/server.pem" -days 1 \
  -extfile "$work/certs/extensions"

# Goose resolves local imports relative to the importing file. Place the selected
# toolchain alongside a disposable copy of just the production subject.
ln -s "$saul_goose" "$work/saul.goose"
ln -s "$(cd "$saul_dir" && pwd)" "$work/libsaul"
cp -R src native tls silly.goose silly.build vendors "$work/subject/"
cp tests/saul/tls_policy_test.goose tests/saul/tls_policy_test.build tests/saul/TlsPolicy*.saul \
  "$work/subject/tests/saul/"
cp -R tests/saul/policy_cases tests/saul/policy_checks tests/saul/policy_order "$work/subject/tests/saul/"
(cd "$work/subject" && goose build tests/saul/tls_policy_test.goose --offline --debug -o "$work/tls-policy-test")
# Keep the replay output: it states the provider maximum, which decides whether
# the TLS 1.3 widening control below can run at all.
if ! (cd "$work/subject" && "$work/tls-policy-test" "$work/certs") > "$work/replay-result" 2>&1; then
  cat "$work/replay-result" >&2
  exit 1
fi
cat "$work/replay-result"
provider=$(sed -n 's/^provider max=//p' "$work/replay-result" | head -1)
case $provider in
  1.2|1.3) ;;
  *)
    echo "replay did not report a provider maximum" >&2
    exit 1
    ;;
esac
if command -v otool > /dev/null 2>&1; then
  linked=$(otool -L "$work/tls-policy-test" | grep -E 'libssl|libcrypto' | awk '{print $1}' | tr '\n' ' ')
elif command -v ldd > /dev/null 2>&1; then
  linked=$(ldd "$work/tls-policy-test" | grep -E 'libssl|libcrypto' | tr -s ' ' | tr '\n' ' ')
else
  linked=unknown
fi
echo "linked ${linked:-unknown}"

# Production control: every case, published or rejected, asserts the neutral
# error index, so corrupting the initialization is caught on any provider. A
# version-comparison mutation would be dead code without TLS 1.3.
cp -R "$work/subject" "$work/index-subject"
sed 's/error->index = -1;/error->index = 0;/' "$work/index-subject/tls/native/server_tls.c" > "$work/server_tls.c"
if cmp -s "$work/server_tls.c" "$work/index-subject/tls/native/server_tls.c"; then
  echo 'production mutation did not apply' >&2
  exit 1
fi
mv "$work/server_tls.c" "$work/index-subject/tls/native/server_tls.c"
(cd "$work/index-subject" && goose build tests/saul/tls_policy_test.goose --offline --debug -o "$work/tls-policy-test-broken")
if (cd "$work/index-subject" && "$work/tls-policy-test-broken" "$work/certs") > "$work/production-result" 2>&1; then
  echo 'production negative control unexpectedly passed' >&2
  exit 1
fi
if ! grep -q 'production mismatch' "$work/production-result"; then
  cat "$work/production-result" >&2
  echo 'production negative control did not report a production mismatch' >&2
  exit 1
fi
echo 'production negative control rejected by production mismatch'

# Strict-suite production control: disable the exact-name membership scan so the
# provider silently drops an unknown suite after a valid prefix. The unchanged
# replay must then observe a preparation-result mismatch on the first mixed case
# instead of the expected ciphers diagnostic at index 1.
cp -R "$work/subject" "$work/suite-subject"
sed 's/if (missing >= 0) {/if (missing >= 0 \&\& 0) {/' "$work/suite-subject/tls/native/server_tls.c" > "$work/server_tls.c"
if cmp -s "$work/server_tls.c" "$work/suite-subject/tls/native/server_tls.c"; then
  echo 'strict-suite production mutation did not apply' >&2
  exit 1
fi
mv "$work/server_tls.c" "$work/suite-subject/tls/native/server_tls.c"
(cd "$work/suite-subject" && goose build tests/saul/tls_policy_test.goose --offline --debug -o "$work/tls-policy-suite-broken")
if (cd "$work/suite-subject" && "$work/tls-policy-suite-broken" "$work/certs") > "$work/suite-result" 2>&1; then
  echo 'strict-suite production negative control unexpectedly passed' >&2
  exit 1
fi
if ! grep -q 'production mismatch case 11' "$work/suite-result"; then
  cat "$work/suite-result" >&2
  echo 'strict-suite production negative control did not report a case 11 mismatch' >&2
  exit 1
fi
if ! grep -q 'publication expected false actual true' "$work/suite-result"; then
  cat "$work/suite-result" >&2
  echo 'strict-suite production negative control did not publish the typo' >&2
  exit 1
fi
echo 'strict-suite production negative control rejected by a preparation-result mismatch'

# Applied-suite control: skip the TLS 1.2 setter so the context publishes with
# the provider's default suites instead of the requested one. Every entry is
# still present, so the membership scan passes; only the replay's read-back of
# the published context can see the widening.
cp -R "$work/subject" "$work/applied-subject"
sed 's/    if (policy \&\& policy->ciphers12_supplied \&\&$/    if (policy \&\& policy->ciphers12_supplied \&\& 0 \&\&/' "$work/applied-subject/tls/native/server_tls.c" > "$work/server_tls.c"
if cmp -s "$work/server_tls.c" "$work/applied-subject/tls/native/server_tls.c"; then
  echo 'applied-suite production mutation did not apply' >&2
  exit 1
fi
mv "$work/server_tls.c" "$work/applied-subject/tls/native/server_tls.c"
(cd "$work/applied-subject" && goose build tests/saul/tls_policy_test.goose --offline --debug -o "$work/tls-policy-applied-broken")
if (cd "$work/applied-subject" && "$work/tls-policy-applied-broken" "$work/certs") > "$work/applied-result" 2>&1; then
  echo 'applied-suite production negative control unexpectedly passed' >&2
  exit 1
fi
if ! grep -q 'production mismatch applied suites count .* requested ECDHE-RSA-AES128-GCM-SHA256$' "$work/applied-result"; then
  cat "$work/applied-result" >&2
  echo 'applied-suite production negative control did not report a widened TLS 1.2 context' >&2
  exit 1
fi
if grep -q 'requested TLS_AES_128_GCM_SHA256$' "$work/applied-result"; then
  cat "$work/applied-result" >&2
  echo 'applied-suite production negative control failed a TLS 1.3 case' >&2
  exit 1
fi
echo 'applied-suite production negative control rejected by a widened context'

# TLS 1.3 applied-suite control: the same widening through the second setter.
# A TLS 1.2-only build compiles that setter out, so the control is skipped there
# rather than mutating code the build never reaches.
if [ "$provider" = "1.3" ]; then
  cp -R "$work/subject" "$work/applied13-subject"
  sed 's/    if (policy \&\& policy->ciphers13_supplied \&\&$/    if (policy \&\& policy->ciphers13_supplied \&\& 0 \&\&/' "$work/applied13-subject/tls/native/server_tls.c" > "$work/server_tls.c"
  if cmp -s "$work/server_tls.c" "$work/applied13-subject/tls/native/server_tls.c"; then
    echo 'tls13 applied-suite production mutation did not apply' >&2
    exit 1
  fi
  mv "$work/server_tls.c" "$work/applied13-subject/tls/native/server_tls.c"
  (cd "$work/applied13-subject" && goose build tests/saul/tls_policy_test.goose --offline --debug -o "$work/tls-policy-applied13-broken")
  if (cd "$work/applied13-subject" && "$work/tls-policy-applied13-broken" "$work/certs") > "$work/applied13-result" 2>&1; then
    echo 'tls13 applied-suite production negative control unexpectedly passed' >&2
    exit 1
  fi
  if ! grep -q 'production mismatch applied suites count .* requested TLS_AES_128_GCM_SHA256$' "$work/applied13-result"; then
    cat "$work/applied13-result" >&2
    echo 'tls13 applied-suite production negative control did not report a widened TLS 1.3 context' >&2
    exit 1
  fi
  if grep -q 'requested ECDHE-RSA-AES128-GCM-SHA256$' "$work/applied13-result"; then
    cat "$work/applied13-result" >&2
    echo 'tls13 applied-suite production negative control failed a TLS 1.2 case' >&2
    exit 1
  fi
  echo 'tls13 applied-suite production negative control rejected by a widened context'
else
  echo "tls13 applied-suite production negative control skipped: provider $provider has no TLS 1.3 setter"
fi

# Group-membership control: disable the exact-name group scan so a list naming an
# unimplemented group leaves only the setter rejection behind. Every entry the
# scanner would name becomes an unnamed group failure, so the unchanged replay
# must report the group case's preparation-result mismatch instead of the
# expected first-failing index.
cp -R "$work/subject" "$work/group-subject"
sed 's/if (group_missing >= 0) {/if (group_missing >= 0 \&\& 0) {/' "$work/group-subject/tls/native/server_tls.c" > "$work/server_tls.c"
if cmp -s "$work/server_tls.c" "$work/group-subject/tls/native/server_tls.c"; then
  echo 'group-membership production mutation did not apply' >&2
  exit 1
fi
mv "$work/server_tls.c" "$work/group-subject/tls/native/server_tls.c"
(cd "$work/group-subject" && goose build tests/saul/tls_policy_test.goose --offline --debug -o "$work/tls-policy-group-broken")
if (cd "$work/group-subject" && "$work/tls-policy-group-broken" "$work/certs") > "$work/group-result" 2>&1; then
  echo 'group-membership production negative control unexpectedly passed' >&2
  exit 1
fi
if ! grep -q 'production mismatch case 35 index expected 1' "$work/group-result"; then
  cat "$work/group-result" >&2
  echo 'group-membership production negative control did not report a case 35 group index mismatch' >&2
  exit 1
fi
echo 'group-membership production negative control rejected by a preparation-result mismatch'

# Preference control: apply the client-order mode where the server-order mode
# belongs, so the prepared context clears the option bit an explicit server
# preference must set. Every case still prepares and negotiates, so only the
# replay's read-back of the effective option can see it.
cp -R "$work/subject" "$work/preference-subject"
sed 's/SSL_CTX_set_options(ctx, SSL_OP_CIPHER_SERVER_PREFERENCE);/SSL_CTX_clear_options(ctx, SSL_OP_CIPHER_SERVER_PREFERENCE);/' "$work/preference-subject/tls/native/server_tls.c" > "$work/server_tls.c"
if cmp -s "$work/server_tls.c" "$work/preference-subject/tls/native/server_tls.c"; then
  echo 'preference production mutation did not apply' >&2
  exit 1
fi
mv "$work/server_tls.c" "$work/preference-subject/tls/native/server_tls.c"
(cd "$work/preference-subject" && goose build tests/saul/tls_policy_test.goose --offline --debug -o "$work/tls-policy-preference-broken")
if (cd "$work/preference-subject" && "$work/tls-policy-preference-broken" "$work/certs") > "$work/preference-result" 2>&1; then
  echo 'preference production negative control unexpectedly passed' >&2
  exit 1
fi
# The first published server-preference case depends on the provider: a TLS 1.3
# build publishes case 45, a TLS 1.2-only build refuses it with the out-of-range
# TLS 1.3 list and publishes the two-suite case 48 instead.
if ! grep -Eq 'production mismatch case (45|48) preference bit expected 1 actual 0' "$work/preference-result"; then
  cat "$work/preference-result" >&2
  echo 'preference production negative control did not report the cleared option bit' >&2
  exit 1
fi
echo 'preference production negative control rejected by a cleared option bit'

# Ordering binding: the replay's CipherHandshake machine selects a suite from the
# configured order after the provider applied exactly that pair, and these probes
# make the same tuples negotiate for real. The suite the machine names and the
# suite the fixture negotiates must agree, so a model whose choice logic diverged
# from the provider fails here as well as in the kernel; on a TLS 1.2-only
# provider the TLS 1.3 tuples are skipped, as in the capability tables.
# Built from the audited tree, not the disposable subject: the subject omits
# tests/transport, and every subject mutation asserts its own replay failure
# first. A future control that mutates the ordering path in the subject must
# extend this probe to copy the subject.
cc -std=c11 -O2 -Wall -Wextra -Werror tests/transport/tls_provider_fixture.c \
  tls/native/server_tls.c tls/native/test_accessors.c -lssl -lcrypto -o "$work/ordering-fx"
cc -std=c11 -O2 -Wall -Wextra -Werror tests/transport/tls_policy_client.c \
  -lssl -lcrypto -o "$work/ordering-cl"

# Launch the fixture and wait for the port it listens on; it prints the port
# only once the policy prepared, so a diagnostic is reported instead.
order_fixture() {
  order_fx_pid=
  order_fx_port=
  order_fx_tries=0
  "$work/ordering-fx" "$work/certs/server.pem" "$work/certs/server.key" "$@" \
    > "$work/order-fx.out" 2> "$work/order-fx.err" &
  order_fx_pid=$!
  while [ -z "$order_fx_port" ] && [ "$order_fx_tries" -lt 100 ]; do
    order_fx_port=$(sed -n '1p' "$work/order-fx.out" 2>/dev/null || true)
    case $order_fx_port in
      ''|*[!0-9]*) order_fx_port= ;;
    esac
    if [ -z "$order_fx_port" ]; then sleep 0.1; fi
    order_fx_tries=$((order_fx_tries + 1))
  done
  if [ -z "$order_fx_port" ]; then
    cat "$work/order-fx.out" "$work/order-fx.err" >&2
    echo 'ordering probe fixture did not start' >&2
    exit 1
  fi
}

# $1 label, $2 expected suite, $3 client flag, $4 client offer. The expected
# value comes from the replay output, not from this script.
order_check() {
  order_result=$("$work/ordering-cl" "$order_fx_port" localhost "$work/certs/ca.pem" \
    --min "$order_min" --max "$order_max" "$3" "$4")
  wait "$order_fx_pid" || true
  order_seen=$(printf '%s\n' "$order_result" | sed -n 's/^ok [^ ]* \([^ ]*\) .*/\1/p')
  if [ "$order_seen" != "$2" ]; then
    printf '%s\n' "$order_result" >&2
    echo "ordering mismatch $1 expected $2 negotiated ${order_seen:-none}" >&2
    exit 1
  fi
  echo "ordering $1 negotiated $order_seen (model and provider agree)"
}

order_server12=$(sed -n 's/^ordering server tls12 expected //p' "$work/replay-result" | head -1)
order_client12=$(sed -n 's/^ordering client tls12 expected //p' "$work/replay-result" | head -1)
order_server13=$(sed -n 's/^ordering server tls13 expected //p' "$work/replay-result" | head -1)
order_client13=$(sed -n 's/^ordering client tls13 expected //p' "$work/replay-result" | head -1)
if [ -z "$order_server12" ] || [ -z "$order_client12" ]; then
  cat "$work/replay-result" >&2
  echo 'replay did not report the TLS 1.2 ordering tuples' >&2
  exit 1
fi

# The provider's inherited order, read from the replay's measurement: `wide` true
# means the 256-bit suite of each generation is its first applied suite.
order_wide=$(sed -n 's/^provider default order wide=true .*/true/p' "$work/replay-result" | head -1)
if [ -z "$order_wide" ]; then
  order_wide=$(sed -n 's/^provider default order wide=false .*/false/p' "$work/replay-result" | head -1)
fi
if [ "$order_wide" = "true" ]; then
  order_inherited12=ECDHE-RSA-AES256-GCM-SHA384
  order_inherited13=TLS_AES_256_GCM_SHA384
else
  order_inherited12=ECDHE-RSA-AES128-GCM-SHA256
  order_inherited13=TLS_AES_128_GCM_SHA256
fi
if [ "$order_wide" != "true" ] && [ "$order_wide" != "false" ]; then
  cat "$work/replay-result" >&2
  echo 'replay did not report the provider default order' >&2
  exit 1
fi

order_min=1.2
order_max=1.2
order_fixture 1.2 1.2 'ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384' omit omit server
order_check 'server tls12' "$order_server12" --ciphers \
  'ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256'
order_fixture 1.2 1.2 'ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384' omit omit client
order_check 'client tls12' "$order_client12" --ciphers \
  'ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256'
order_fixture 1.2 1.2 omit omit omit server
order_check 'inherited server tls12' "$order_inherited12" --ciphers \
  'ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384'

if [ "$provider" = "1.3" ]; then
  if [ -z "$order_server13" ] || [ -z "$order_client13" ]; then
    cat "$work/replay-result" >&2
    echo 'replay did not report the TLS 1.3 ordering tuples' >&2
    exit 1
  fi
  order_min=1.3
  order_max=1.3
  order_fixture 1.3 1.3 omit 'TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384' omit server
  order_check 'server tls13' "$order_server13" --suites \
    'TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256'
  order_fixture 1.3 1.3 omit 'TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384' omit client
  order_check 'client tls13' "$order_client13" --suites \
    'TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256'
  # The inherited order the model takes as an input: with both lists omitted and a
  # server preference, the provider's own first suite wins even though the client
  # lists the 128-bit one first. This is the state the old hard-coded order got
  # wrong, so it is asserted against the measured `wide` input rather than a name.
  order_fixture 1.3 1.3 omit omit omit server
  order_check 'inherited server tls13' "$order_inherited13" --suites \
    'TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384'
else
  echo "ordering tls13 probes skipped: provider $provider has no TLS 1.3 setter"
fi

# Model-init control: the kernel accepts a wrong initial bound, so only the
# replay against the correctly built production binary can catch it.
sed 's/min_code: BoundCode.omitted, max_code: BoundCode.omitted, cipher12: SuiteList.inherited_default/min_code: BoundCode.tls12, max_code: BoundCode.omitted, cipher12: SuiteList.inherited_default/' "$work/subject/tests/saul/TlsPolicy.proof.saul" > "$work/init.saul"
if cmp -s "$work/init.saul" "$work/subject/tests/saul/TlsPolicy.proof.saul"; then
  echo 'model-init mutation did not apply' >&2
  exit 1
fi
mv "$work/init.saul" "$work/subject/tests/saul/TlsPolicy.proof.saul"
if (cd "$work/subject" && "$work/tls-policy-test" "$work/certs") > "$work/model-result" 2>&1; then
  echo 'model-init negative control unexpectedly passed' >&2
  exit 1
fi
if ! grep -q 'model mismatch' "$work/model-result"; then
  cat "$work/model-result" >&2
  echo 'model-init negative control did not report a model mismatch' >&2
  exit 1
fi
echo 'model-init negative control rejected by model mismatch'
