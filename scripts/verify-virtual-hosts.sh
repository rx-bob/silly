#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
saul_dir=${SAUL_DIR:-../libsaul}
(cd "$saul_dir" && zig build)
saul=$(cd "$saul_dir" && pwd)/zig-out/bin/saul

vhost_laws=tests/saul/VirtualHost.laws.saul
vhost_proof=tests/saul/VirtualHost.proof.saul
sni_laws=tests/saul/SniSelection.laws.saul
sni_proof=tests/saul/SniSelection.proof.saul
identity_laws=tests/saul/TlsIdentitySet.laws.saul
identity_proof=tests/saul/TlsIdentitySet.proof.saul
rpk_laws=tests/saul/TlsRawPublicKey.laws.saul
rpk_proof=tests/saul/TlsRawPublicKey.proof.saul
mixed_laws=tests/saul/TlsMixedRpk.laws.saul
mixed_proof=tests/saul/TlsMixedRpk.proof.saul

"$saul" check "$vhost_laws" "$vhost_proof"
"$saul" check "$sni_laws" "$sni_proof"
"$saul" check "$identity_laws" "$identity_proof"
"$saul" check "$rpk_laws" "$rpk_proof"
"$saul" check "$mixed_laws" "$mixed_proof"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM

# Negative control 1: a compilable proof mutation preferring the shorter
# wildcard must fail the named longest-suffix precedence law.
sed 's/outranks_patterns(binding_pattern(a), binding_port(a), binding_pattern(b), binding_port(b))/if not is_exact_pattern(binding_pattern(a)) and not is_exact_pattern(binding_pattern(b)) and suffix_depth(binding_pattern(a)) != suffix_depth(binding_pattern(b)) then suffix_depth(binding_pattern(a)) < suffix_depth(binding_pattern(b)) else outranks_patterns(binding_pattern(a), binding_port(a), binding_pattern(b), binding_port(b)) end/' "$vhost_proof" > "$work/broken_vhost.saul"
if cmp -s "$vhost_proof" "$work/broken_vhost.saul"; then
  echo 'virtual-host law mutation did not apply' >&2
  exit 1
fi
if "$saul" check "$vhost_laws" "$work/broken_vhost.saul" > "$work/vhost_result" 2>&1; then
  echo 'virtual-host negative control unexpectedly passed' >&2
  exit 1
fi
if ! grep -q 'selector_exact_and_longest_suffix_precedence' "$work/vhost_result"; then
  cat "$work/vhost_result" >&2
  echo 'virtual-host negative control did not fail selector_exact_and_longest_suffix_precedence' >&2
  exit 1
fi
echo 'virtual-host negative control rejected by selector_exact_and_longest_suffix_precedence'

# Negative control 2: a compilable proof mutation converting unknown/absent SNI
# into implicit first-certificate selection must fail the no-default law.
sed -e 's/  default_cred$/  if default_cred != Option.none then default_cred else _first_cred end/' \
    -e 's/  if default_cred != Option.none then Option.some(accepting_listener) else Option.none end/  if default_cred != Option.none or _first_cred != Option.none then Option.some(accepting_listener) else Option.none end/' \
    -e 's/  default_cred != Option.none$/  default_cred != Option.none or _first_cred != Option.none/' \
    "$sni_proof" > "$work/broken_sni.saul"
if cmp -s "$sni_proof" "$work/broken_sni.saul"; then
  echo 'sni law mutation did not apply' >&2
  exit 1
fi
if "$saul" check "$sni_laws" "$work/broken_sni.saul" > "$work/sni_result" 2>&1; then
  echo 'sni negative control unexpectedly passed' >&2
  exit 1
fi
if ! grep -q 'sni_unknown_without_default_fails' "$work/sni_result"; then
  cat "$work/sni_result" >&2
  echo 'sni negative control did not fail sni_unknown_without_default_fails' >&2
  exit 1
fi
echo 'sni negative control rejected by sni_unknown_without_default_fails'

# Saul model negative control: admitting a declaration from another listener
# must fail the quantified host-projection law. Check for the named law so a
# parser/type failure cannot satisfy the control.
sed 's/if decl_listener == self.accepting_listener and identity_listener == self.accepting_listener/if true and identity_listener == self.accepting_listener/' \
  "$sni_proof" > "$work/broken_sni_projection.proof.saul"
if cmp -s "$sni_proof" "$work/broken_sni_projection.proof.saul"; then
  echo 'sni projection model mutation did not apply' >&2
  exit 1
fi
if "$saul" check "$sni_laws" "$work/broken_sni_projection.proof.saul" > "$work/sni_projection_result" 2>&1; then
  echo 'sni projection model negative control unexpectedly passed' >&2
  exit 1
fi
if ! grep -q 'projection_action_excludes_foreign_listener' "$work/sni_projection_result"; then
  cat "$work/sni_projection_result" >&2
  echo 'sni projection model mutation did not fail projection_action_excludes_foreign_listener' >&2
  exit 1
fi
if grep -Eiq 'parse error|syntax error|type error|unknown identifier|could not compile' "$work/sni_projection_result"; then
  cat "$work/sni_projection_result" >&2
  echo 'sni projection model negative control failed to compile' >&2
  exit 1
fi
echo 'sni projection model negative control rejected by projection_action_excludes_foreign_listener'

# A substituted set on an empty intersection must fail the named selection law.
sed 's/guard has_family(self.selected_set, 2) and has_family(self.peer_families, 2) and has_family(self.listener_families, 2), :ec_incompatible/guard has_family(self.peer_families, 2) and has_family(self.listener_families, 2), :ec_incompatible/' \
  "$identity_proof" > "$work/broken_identity_choice.saul"
if cmp -s "$identity_proof" "$work/broken_identity_choice.saul"; then
  echo 'identity-set mutation did not apply' >&2
  exit 1
fi
if "$saul" check "$identity_laws" "$work/broken_identity_choice.saul" > "$work/identity-choice-result" 2>&1; then
  echo 'identity-set negative control unexpectedly passed' >&2
  exit 1
fi
if ! grep -q 'ec_choice_only_from_ec_intersection' "$work/identity-choice-result"; then
  cat "$work/identity-choice-result" >&2
  echo 'identity-set negative control did not fail ec_choice_only_from_ec_intersection' >&2
  exit 1
fi
echo 'identity-set negative control rejected by ec_choice_only_from_ec_intersection'

# Formal negative control: mutate the mixed-session gate so a raw-key peer
# with a wrong pin can accept application data. The named law must catch it.
sed -e 's/guard not app_data or (.*), :mixed_a_unauthenticated_application_data/guard true, :mixed_a_unauthenticated_application_data/' \
    -e 's/guard not app_data or (.*), :mixed_b_unauthenticated_application_data/guard true, :mixed_b_unauthenticated_application_data/' \
    "$mixed_proof" > "$work/broken_mixed_pin.saul"
if cmp -s "$mixed_proof" "$work/broken_mixed_pin.saul"; then
  echo 'mixed wrong-pin model mutation did not apply' >&2
  exit 1
fi
if "$saul" check "$mixed_laws" "$work/broken_mixed_pin.saul" > "$work/mixed-pin-model-result" 2>&1; then
  echo 'mixed wrong-pin model negative control unexpectedly passed' >&2
  exit 1
fi
if ! grep -q 'wrong_pin_is_not_authenticated_as_rpk_data' "$work/mixed-pin-model-result"; then
  cat "$work/mixed-pin-model-result" >&2
  echo 'mixed wrong-pin model mutation did not fail its named law' >&2
  exit 1
fi
echo 'mixed wrong-pin model negative control rejected by wrong_pin_is_not_authenticated_as_rpk_data'

# Resolve one OpenSSL prefix so the replay links and runs against the same provider.
resolve_openssl_prefix() {
  if [ -n "${OPENSSL_PREFIX:-}" ]; then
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
echo "testing capable OpenSSL provider: prefix=${openssl_prefix:-system}"
if [ -n "${OPENSSL:-}" ]; then
  openssl_bin=$OPENSSL
elif [ -n "$openssl_prefix" ] && [ -x "$openssl_prefix/bin/openssl" ]; then
  openssl_bin=$openssl_prefix/bin/openssl
else
  openssl_bin=openssl
fi

export GOOSE_HOME="$work/goose"
lib=$(cd "$saul_dir/zig-out/lib" && pwd)
export LIBRARY_PATH="$lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
export LD_LIBRARY_PATH="$lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
saul_goose=$(cd "${SAUL_GOOSE_DIR:-../saul.goose}" && pwd)

mkdir -p "$work/certs" "$work/subject/tests/saul"
openssl_error=$work/openssl-error
run_openssl() {
  if ! "$@" > /dev/null 2> "$openssl_error"; then
    echo "openssl command failed: $*" >&2
    sed 's/^/  /' "$openssl_error" >&2
    exit 1
  fi
}

run_openssl "$openssl_bin" req -x509 -newkey rsa:2048 -nodes -keyout "$work/certs/ca.key" \
  -out "$work/certs/ca.pem" -days 1 -subj /CN=silly-disposable-vhost-ca

make_cert() {
  name=$1
  cn=$2
  extra_sans=${3:-}
  printf 'subjectAltName=DNS:%s%s\nextendedKeyUsage=serverAuth\n' "$cn" "$extra_sans" > "$work/certs/$name.ext"
  run_openssl "$openssl_bin" req -newkey rsa:2048 -nodes -keyout "$work/certs/$name.key" \
    -out "$work/certs/$name.csr" -subj "/CN=$cn"
  run_openssl "$openssl_bin" x509 -req -in "$work/certs/$name.csr" -CA "$work/certs/ca.pem" \
    -CAkey "$work/certs/ca.key" -CAcreateserial -out "$work/certs/$name.pem" -days 1 \
    -extfile "$work/certs/$name.ext"
}
make_cert api api.example.com ,DNS:port.example.com,DNS:other.example.com
make_cert web web.example.com
make_cert admin admin.internal
run_openssl "$openssl_bin" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$work/certs/rpk.key"
run_openssl "$openssl_bin" pkey -in "$work/certs/rpk.key" -pubout -out "$work/certs/rpk.pub"
run_openssl "$openssl_bin" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$work/certs/wrong.key"
run_openssl "$openssl_bin" pkey -in "$work/certs/wrong.key" -pubout -out "$work/certs/wrong.pub"

make_identity_chain() {
  name=$1
  key_type=$2
  printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' > "$work/certs/$name-issuer.ext"
  run_openssl "$openssl_bin" req -newkey rsa:2048 -nodes \
    -keyout "$work/certs/$name-issuer.key" -out "$work/certs/$name-issuer.csr" \
    -subj "/CN=$name intermediate"
  run_openssl "$openssl_bin" x509 -req -in "$work/certs/$name-issuer.csr" \
    -CA "$work/certs/ca.pem" -CAkey "$work/certs/ca.key" -CAcreateserial \
    -out "$work/certs/$name-issuer.pem" -days 1 -extfile "$work/certs/$name-issuer.ext"
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:identity.example.com\n' \
    > "$work/certs/$name.ext"
  if [ "$key_type" = ec ]; then
    run_openssl "$openssl_bin" req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout "$work/certs/identity-$name.key" -out "$work/certs/$name.csr" \
      -subj /CN=identity.example.com
  else
    run_openssl "$openssl_bin" req -newkey rsa:2048 -nodes \
      -keyout "$work/certs/identity-$name.key" -out "$work/certs/$name.csr" \
      -subj /CN=identity.example.com
  fi
  run_openssl "$openssl_bin" x509 -req -in "$work/certs/$name.csr" \
    -CA "$work/certs/$name-issuer.pem" -CAkey "$work/certs/$name-issuer.key" \
    -CAcreateserial -out "$work/certs/identity-$name.pem" -days 1 \
    -extfile "$work/certs/$name.ext"
  cat "$work/certs/identity-$name.pem" "$work/certs/$name-issuer.pem" \
    > "$work/certs/identity-$name-chain.pem"
}
make_identity_chain rsa rsa
make_identity_chain ec ec

make_routed_identity_chain() {
  name=$1
  key_type=$2
  sans=$3
  printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' > "$work/certs/e2-$name-issuer.ext"
  run_openssl "$openssl_bin" req -newkey rsa:2048 -nodes \
    -keyout "$work/certs/e2-$name-issuer.key" -out "$work/certs/e2-$name-issuer.csr" \
    -subj "/CN=e2 $name intermediate"
  run_openssl "$openssl_bin" x509 -req -in "$work/certs/e2-$name-issuer.csr" \
    -CA "$work/certs/ca.pem" -CAkey "$work/certs/ca.key" -CAcreateserial \
    -out "$work/certs/e2-$name-issuer.pem" -days 1 -extfile "$work/certs/e2-$name-issuer.ext"
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=%s\n' "$sans" \
    > "$work/certs/e2-$name.ext"
  if [ "$key_type" = ec ]; then
    run_openssl "$openssl_bin" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 \
      -pkeyopt ec_param_enc:named_curve -out "$work/certs/e2-$name.key"
    run_openssl "$openssl_bin" req -new -key "$work/certs/e2-$name.key" \
      -out "$work/certs/e2-$name.csr" -subj /CN=api.silly.test
  else
    run_openssl "$openssl_bin" req -newkey rsa:2048 -nodes \
      -keyout "$work/certs/e2-$name.key" -out "$work/certs/e2-$name.csr" -subj "/CN=$name.silly.test"
  fi
  run_openssl "$openssl_bin" x509 -req -in "$work/certs/e2-$name.csr" \
    -CA "$work/certs/e2-$name-issuer.pem" -CAkey "$work/certs/e2-$name-issuer.key" \
    -CAcreateserial -out "$work/certs/e2-$name.pem" -days 1 -extfile "$work/certs/e2-$name.ext"
  cat "$work/certs/e2-$name.pem" "$work/certs/e2-$name-issuer.pem" > "$work/certs/e2-$name-chain.pem"
  run_openssl "$openssl_bin" x509 -in "$work/certs/e2-$name.pem" -outform DER -out "$work/certs/e2-$name.der"
  run_openssl "$openssl_bin" x509 -in "$work/certs/e2-$name-issuer.pem" -outform DER -out "$work/certs/e2-$name-issuer.der"
  "$openssl_bin" dgst -sha256 "$work/certs/e2-$name.der" | awk '{print $NF}' > "$work/certs/e2-$name.sha256"
  "$openssl_bin" dgst -sha256 "$work/certs/e2-$name-issuer.der" | awk '{print $NF}' > "$work/certs/e2-$name-issuer.sha256"
}
make_routed_identity_chain api-rsa rsa 'DNS:api.silly.test,DNS:alt.silly.test,DNS:switched.silly.test'
make_routed_identity_chain api-ec ec 'DNS:api.silly.test,DNS:alt.silly.test,DNS:switched.silly.test'
make_routed_identity_chain web-rsa rsa 'DNS:web.silly.test'

ln -s "$saul_goose" "$work/saul.goose"
ln -s "$(cd "$saul_dir" && pwd)" "$work/libsaul"
cp -R src native tls silly.goose silly.build vendors "$work/subject/"
cp tests/saul/virtual_host* tests/saul/VirtualHost*.saul tests/saul/SniSelection*.saul \
  tests/saul/TlsIdentitySet*.saul \
  tests/saul/TlsRawPublicKey*.saul \
  tests/saul/TlsMixedRpk*.saul \
  "$work/subject/tests/saul/"

(cd "$work/subject" && goose build tests/saul/virtual_host_test.goose --offline --debug -o "$work/virtual-host-test")
echo "running capable replay binary=$work/virtual-host-test provider_prefix=${openssl_prefix:-system}"
if ! (cd "$work/subject" && "$work/virtual-host-test" "$work/certs") > "$work/replay-result" 2>&1; then
  cat "$work/replay-result" >&2
  exit 1
fi
cat "$work/replay-result"
if ! grep -q '^linked OpenSSL: OpenSSL ' "$work/replay-result"; then
  cat "$work/replay-result" >&2
  echo 'capable replay did not report its linked OpenSSL_version' >&2
  exit 1
fi

# Routed production proof: one real listener serves the pinned RPK API host and
# the CA-verified X.509 web host, with Host routing independent of SNI.
goose build tests/integration/general_web/virtual_hosts_fixture.goose --offline --debug -o "$work/virtual-host-rpk-fixture"
python3 tests/integration/general_web/virtual_hosts_rpk_test.py \
  "$work/virtual-host-rpk-fixture" "$work/certs" "$openssl_bin"

for marker in \
  "plan case passed: valid_plan" \
  "selector case passed: exact_alias_8080_fwd scope=10" \
  "selector case passed: nested_wildcard_8443_fwd scope=11" \
  "selector case passed: listener1_admin scope=30" \
  "selector case passed: ipv6_loopback_8443 scope=40" \
  "virtual host request replay passed" \
  "sni plan case passed: sni_valid_plan" \
  "identity set case passed: identity_rsa_ec_valid" \
  "identity set case passed: identity_duplicate_family" \
  "identity set case passed: identity_bad_alternate" \
  "identity set case passed: identity_bad_primary" \
  "identity wire matrix passed: member_order=0" \
  "identity wire matrix passed: member_order=1" \
  "identity choice replay passed: web_no_cross_set_order0" \
  "identity choice replay passed: web_no_cross_set_order1" \
  "sni selection case passed: sni_def_known_api cred=10" \
  "sni selection case passed: sni_declared_alias_projects_to_api_leaf cred=10" \
  "sni selection case passed: sni_nodef_absent_fails cred=0" \
  "rpk pinned application-data exchange passed for TLS 1.2 and TLS 1.3" \
  "mixed map X.509 neighbor served TLS 1.2: raw_first=true" \
  "mixed map X.509 neighbor served TLS 1.2: raw_first=false" \
  "mixed RPK default passed: missing/unknown SNI and wrong-pin rejection" \
  "mixed X.509 default passed: unknown/absent SNI and RPK-offer rejection" \
  "mixed no-default missing SNI rejected with unrecognized_name" \
  "rpk incompatible-offer rejection observed:" \
  "rpk unrelated TLS failure classified separately: failure_class=6" \
  "rpk pinned handshake and negative cases passed" \
  "virtual host, sni and tls identity replay passed"; do
  if ! grep -q "$marker" "$work/replay-result"; then
    cat "$work/replay-result" >&2
    echo "replay did not report expected marker: $marker" >&2
    exit 1
  fi
done
echo 'all virtual-host, sni and tls identity replay cases passed'

# Deterministic API-absent simulation: compile only the copied TLS provider
# translation unit with OpenSSL's existing no-RPK guard. The installed capable
# provider and the production source remain untouched. This proves unsupported
# preparation and the retained X.509 replay on a single-provider machine.
cp -R "$work/subject" "$work/no-rpk-sim-subject"
{
  printf '%s\n' '#define OPENSSL_NO_RPK'
  cat "$work/no-rpk-sim-subject/tls/native/server_tls.c"
} > "$work/server_tls_no_rpk.c"
mv "$work/server_tls_no_rpk.c" "$work/no-rpk-sim-subject/tls/native/server_tls.c"
(cd "$work/no-rpk-sim-subject" && goose build tests/saul/virtual_host_test.goose --offline --debug -o "$work/vhost-no-rpk-sim")
echo "running SIMULATED no-RPK capability replay with capable provider_prefix=${openssl_prefix:-system}"
if ! (cd "$work/no-rpk-sim-subject" && "$work/vhost-no-rpk-sim" "$work/certs") > "$work/no-rpk-sim-result" 2>&1; then
  cat "$work/no-rpk-sim-result" >&2
  exit 1
fi
if ! grep -q 'rpk unsupported provider rejected explicit configuration' "$work/no-rpk-sim-result" || \
    ! grep -q 'identity wire matrix passed: member_order=0' "$work/no-rpk-sim-result" || \
    ! grep -q 'identity wire matrix passed: member_order=1' "$work/no-rpk-sim-result" || \
    ! grep -q '^linked OpenSSL: OpenSSL ' "$work/no-rpk-sim-result"; then
  cat "$work/no-rpk-sim-result" >&2
  echo 'simulated no-RPK replay did not prove unsupported preparation and retained X.509 identities' >&2
  exit 1
fi
grep '^linked OpenSSL: OpenSSL ' "$work/no-rpk-sim-result"
echo 'SIMULATED no-RPK capability case passed: explicit startup rejected; X.509 identities replayed'

# Production negative control: a known web name must stay in its RSA-only set,
# even when the API set is the explicit default. Replacing it with fallback
# must fail the named web peer-fingerprint observation.
cp -R "$work/subject" "$work/web-default-subject"
sed 's/if (found >= 0) chosen = map->table\[found\].certificate;/if (found >= 0) chosen = (length == 14 \&\& memcmp(normalized, "web.silly.test", 14) == 0) ? map->fallback : map->table[found].certificate;/' \
  "$work/web-default-subject/tls/native/server_tls.c" > "$work/server_tls.c"
if cmp -s "$work/server_tls.c" "$work/web-default-subject/tls/native/server_tls.c"; then
  echo 'web-default substitution did not apply' >&2
  exit 1
fi
mv "$work/server_tls.c" "$work/web-default-subject/tls/native/server_tls.c"
(cd "$work/web-default-subject" && goose build tests/saul/virtual_host_test.goose --offline --debug -o "$work/vhost-web-default-broken")
if (cd "$work/web-default-subject" && "$work/vhost-web-default-broken" "$work/certs") > "$work/web-default-result" 2>&1; then
  echo 'web-default substitution unexpectedly passed' >&2
  exit 1
fi
if ! grep -q 'production mismatch web_rsa_baseline' "$work/web-default-result"; then
  cat "$work/web-default-result" >&2
  echo 'web-default substitution did not fail the named web_rsa_baseline observation' >&2
  exit 1
fi
echo 'web-default substitution rejected on web_rsa_baseline peer identity'

# Verify the public example using the configured RPK-capable provider.
python3 tests/integration/general_web/public_virtual_hosts_rpk_test.py \
  . "$openssl_bin"

# Production negative control 1: broken listener filter in route_match.goose
# must fail listener1_admin with a scope/binding mismatch.
cp -R "$work/subject" "$work/listener-subject"
sed 's/let listener = plan.host_listeners\[host.listener_id\];/let listener = plan.host_listeners[0];/' \
  "$work/listener-subject/src/routing/route_match.goose" > "$work/route_match.goose"
if cmp -s "$work/route_match.goose" "$work/listener-subject/src/routing/route_match.goose"; then
  echo 'listener-filter mutation did not apply' >&2
  exit 1
fi
mv "$work/route_match.goose" "$work/listener-subject/src/routing/route_match.goose"
(cd "$work/listener-subject" && goose build tests/saul/virtual_host_test.goose --offline --debug -o "$work/vhost-listener-broken")
if (cd "$work/listener-subject" && "$work/vhost-listener-broken" "$work/certs") > "$work/listener-result" 2>&1; then
  echo 'listener-filter negative control unexpectedly passed' >&2
  exit 1
fi
if ! grep -Eq '(model mismatch|production mismatch) listener1_admin' "$work/listener-result"; then
  cat "$work/listener-result" >&2
  echo 'listener-filter negative control did not fail listener1_admin' >&2
  exit 1
fi
echo 'listener-filter negative control rejected on listener1_admin'

# Production negative control 2: forcing the first SNI credential on absent/unknown
# SNI in server_tls.c must fail sni_nodef_absent_fails with a peer-identity mismatch.
cp -R "$work/subject" "$work/sni-subject"
sed 's/if (chosen < 0 || chosen >= map->count) {/if (chosen < 0 \&\& map->count > 0) chosen = 0; if (chosen < 0 || chosen >= map->count) {/' \
  "$work/sni-subject/tls/native/server_tls.c" > "$work/server_tls.c"
if cmp -s "$work/server_tls.c" "$work/sni-subject/tls/native/server_tls.c"; then
  echo 'sni-fallback mutation did not apply' >&2
  exit 1
fi
mv "$work/server_tls.c" "$work/sni-subject/tls/native/server_tls.c"
(cd "$work/sni-subject" && goose build tests/saul/virtual_host_test.goose --offline --debug -o "$work/vhost-sni-broken")
if (cd "$work/sni-subject" && "$work/vhost-sni-broken" "$work/certs") > "$work/sni-ctrl-result" 2>&1; then
  echo 'sni-fallback negative control unexpectedly passed' >&2
  exit 1
fi
if ! grep -q 'production mismatch sni_nodef_absent_fails expected cred 0 actual 10' "$work/sni-ctrl-result"; then
  cat "$work/sni-ctrl-result" >&2
  echo 'sni-fallback negative control did not report cred 10 leak on sni_nodef_absent_fails' >&2
  exit 1
fi
echo 'sni-fallback negative control rejected by peer-identity mismatch'

# Production negative control: project a host onto the other scope's identity.
# The declaration replay must observe the wrong peer leaf for the alias.
cp -R "$work/subject" "$work/projection-subject"
sed 's/identity.listener_id == listener_id \&\& identity.scope == scope/identity.listener_id == listener_id \&\& identity.scope != scope/' \
  "$work/projection-subject/tls/hosts/tls_hosts.goose" > "$work/tls_hosts.goose"
if cmp -s "$work/tls_hosts.goose" "$work/projection-subject/tls/hosts/tls_hosts.goose"; then
  echo 'host-projection scope mutation did not apply' >&2
  exit 1
fi
mv "$work/tls_hosts.goose" "$work/projection-subject/tls/hosts/tls_hosts.goose"
(cd "$work/projection-subject" && goose build tests/saul/virtual_host_test.goose --offline --debug -o "$work/vhost-projection-broken")
if (cd "$work/projection-subject" && "$work/vhost-projection-broken" "$work/certs") > "$work/projection-result" 2>&1; then
  echo 'host-projection negative control unexpectedly passed' >&2
  exit 1
fi
if ! grep -q 'production mismatch sni_declared_alias_projects_to_api_leaf expected cred 10 actual 20' "$work/projection-result"; then
  cat "$work/projection-result" >&2
  echo 'host-projection negative control did not report the wrong alias peer leaf' >&2
  exit 1
fi
echo 'host-projection negative control rejected by alias peer-identity mismatch'

# Production negative control: admit a declaration from another listener into
# the accepting listener's projection. The named replay must observe the leak.
cp -R "$work/subject" "$work/listener-projection-subject"
sed 's/if declaration.listener_id != listener_id {/if false {/' \
  "$work/listener-projection-subject/tls/hosts/tls_hosts.goose" > "$work/tls_hosts.goose"
if cmp -s "$work/tls_hosts.goose" "$work/listener-projection-subject/tls/hosts/tls_hosts.goose"; then
  echo 'host-projection listener mutation did not apply' >&2
  exit 1
fi
mv "$work/tls_hosts.goose" "$work/listener-projection-subject/tls/hosts/tls_hosts.goose"
(cd "$work/listener-projection-subject" && goose build tests/saul/virtual_host_test.goose --offline --debug -o "$work/vhost-listener-projection-broken")
if (cd "$work/listener-projection-subject" && "$work/vhost-listener-projection-broken" "$work/certs") > "$work/listener-projection-result" 2>&1; then
  echo 'host-projection listener negative control unexpectedly passed' >&2
  exit 1
fi
if ! grep -q 'production mismatch sni_projected_other_listener_excluded expected cred 0 actual 10' "$work/listener-projection-result"; then
  cat "$work/listener-projection-result" >&2
  echo 'host-projection listener mutation did not report the foreign declaration' >&2
  exit 1
fi
echo 'host-projection listener negative control rejected by named peer replay'

# Production negative control 3: skipping terminal-dot normalization in http_host.goose
# must fail exact_alias_8080_fwd.
cp -R "$work/subject" "$work/norm-subject"
sed "s/let has_dot = body\[body.len - 1\] == '.';/let has_dot = false;/" \
  "$work/norm-subject/src/http/http_host.goose" > "$work/http_host.goose"
if cmp -s "$work/http_host.goose" "$work/norm-subject/src/http/http_host.goose"; then
  echo 'normalization mutation did not apply' >&2
  exit 1
fi
mv "$work/http_host.goose" "$work/norm-subject/src/http/http_host.goose"
(cd "$work/norm-subject" && goose build tests/saul/virtual_host_test.goose --offline --debug -o "$work/vhost-norm-broken")
if (cd "$work/norm-subject" && "$work/vhost-norm-broken" "$work/certs") > "$work/norm-result" 2>&1; then
  echo 'normalization negative control unexpectedly passed' >&2
  exit 1
fi
if ! grep -Eq '(model mismatch|production mismatch) (conflict_plan|exact_alias_8080_fwd)' "$work/norm-result"; then
  cat "$work/norm-result" >&2
  echo 'normalization negative control did not fail conflict_plan or exact_alias_8080_fwd' >&2
  exit 1
fi
echo 'normalization negative control rejected on conflict_plan/exact_alias_8080_fwd'

# Production negative control 4: ignoring port filter in route_match.goose
# must fail ineligible_port_falls_to_broad_wildcard.
cp -R "$work/subject" "$work/port-subject"
sed 's/if binding.port >= 0 && binding.port != eff_port {/if false \&\& binding.port >= 0 \&\& binding.port != eff_port {/' \
  "$work/port-subject/src/routing/route_match.goose" > "$work/route_match_port.goose"
if cmp -s "$work/route_match_port.goose" "$work/port-subject/src/routing/route_match.goose"; then
  echo 'port-precedence mutation did not apply' >&2
  exit 1
fi
mv "$work/route_match_port.goose" "$work/port-subject/src/routing/route_match.goose"
(cd "$work/port-subject" && goose build tests/saul/virtual_host_test.goose --offline --debug -o "$work/vhost-port-broken")
if (cd "$work/port-subject" && "$work/vhost-port-broken" "$work/certs") > "$work/port-result" 2>&1; then
  echo 'port-precedence negative control unexpectedly passed' >&2
  exit 1
fi
if ! grep -Eq '(model mismatch|production mismatch) (exact_portless_beats_wildcard|ineligible_port_falls_to_broad_wildcard)' "$work/port-result"; then
  cat "$work/port-result" >&2
  echo 'port-precedence negative control did not fail exact_portless_beats_wildcard or ineligible_port_falls_to_broad_wildcard' >&2
  exit 1
fi
echo 'port-precedence negative control rejected on exact_portless_beats_wildcard/ineligible_port_falls_to_broad_wildcard'

# Production negative control 5: alter only the native RPK failure class while
# preserving the wire evidence. The checked Saul transition must reject it.
cp -R "$work/subject" "$work/rpk-class-subject"
sed 's/(result == 1 ? 0 : result);/(result == 1 ? 0 : (result == 2 ? 3 : result));/' \
  "$work/rpk-class-subject/tests/saul/virtual_host_sni_helper.c" > "$work/rpk-helper.c"
if cmp -s "$work/rpk-helper.c" "$work/rpk-class-subject/tests/saul/virtual_host_sni_helper.c"; then
  echo 'RPK failure-class mutation did not apply' >&2
  exit 1
fi
mv "$work/rpk-helper.c" "$work/rpk-class-subject/tests/saul/virtual_host_sni_helper.c"
(cd "$work/rpk-class-subject" && goose build tests/saul/virtual_host_test.goose --offline --debug -o "$work/vhost-rpk-class-broken")
if (cd "$work/rpk-class-subject" && "$work/vhost-rpk-class-broken" "$work/certs") > "$work/rpk-class-result" 2>&1; then
  echo 'RPK failure-class negative control unexpectedly passed' >&2
  exit 1
fi
if ! grep -q 'rpk_wrong_pin_rejected_handshake_evidence' "$work/rpk-class-result" || \
    ! grep -q 'status_mismatch' "$work/rpk-class-result" || \
    ! grep -q 'expected":"rejected","actual":"accepted"' "$work/rpk-class-result"; then
  cat "$work/rpk-class-result" >&2
  echo 'RPK failure-class negative control was not rejected by the model evidence guard' >&2
  exit 1
fi
echo 'RPK failure-class negative control rejected by the handshake_evidence guard'

# Production negative control 6: change the early selected-context format on
# a switched RPK identity. The X.509-carrier mixed replay must reject it.
cp -R "$work/subject" "$work/mixed-format-subject"
sed 's/const unsigned char type = SSL_CTX_get0_certificate(target) ?/const unsigned char type = (context_changed || SSL_CTX_get0_certificate(target)) ?/' \
  "$work/mixed-format-subject/tls/native/server_tls.c" > "$work/server_tls.c"
if cmp -s "$work/server_tls.c" "$work/mixed-format-subject/tls/native/server_tls.c"; then
  echo 'mixed selected-format mutation did not apply' >&2
  exit 1
fi
mv "$work/server_tls.c" "$work/mixed-format-subject/tls/native/server_tls.c"
(cd "$work/mixed-format-subject" && goose build tests/saul/virtual_host_test.goose --offline --debug -o "$work/vhost-mixed-format-broken")
if (cd "$work/mixed-format-subject" && "$work/vhost-mixed-format-broken" "$work/certs") > "$work/mixed-format-result" 2>&1; then
  echo 'mixed selected-format negative control unexpectedly passed' >&2
  exit 1
fi
if ! grep -q 'model mismatch mixed_interleaved_raw_first_false_tls_12_observe_rpk' "$work/mixed-format-result" || \
    ! grep -q 'status_mismatch' "$work/mixed-format-result" || \
    ! grep -q 'expected":"rejected","actual":"accepted"' "$work/mixed-format-result"; then
  cat "$work/mixed-format-result" >&2
  echo 'mixed selected-format negative control did not fail the X.509-carrier RPK replay' >&2
  exit 1
fi
echo 'mixed selected-format negative control rejected for RPK in the switched context'

# API-absent provider build must preserve X.509 support and reject explicit RPK
# setup at preparation. The prefix is supplied by the verifier environment.
if [ -n "${RPK_UNSUPPORTED_OPENSSL_PREFIX:-}" ]; then
  echo "testing API-absent OpenSSL provider: prefix=$RPK_UNSUPPORTED_OPENSSL_PREFIX"
  cc -std=c11 -Wall -Wextra -Werror \
    -I"$RPK_UNSUPPORTED_OPENSSL_PREFIX/include" -fsyntax-only tls/native/server_tls.c
  echo 'API-absent provider strict native compile passed'
  cp -R "$work/subject" "$work/unsupported-subject"
  export CPATH="$RPK_UNSUPPORTED_OPENSSL_PREFIX/include"
  export LIBRARY_PATH="$RPK_UNSUPPORTED_OPENSSL_PREFIX/lib:$lib"
  export PKG_CONFIG_PATH="$RPK_UNSUPPORTED_OPENSSL_PREFIX/lib/pkgconfig"
  export LD_LIBRARY_PATH="$lib:$RPK_UNSUPPORTED_OPENSSL_PREFIX/lib"
  export DYLD_LIBRARY_PATH="$lib:$RPK_UNSUPPORTED_OPENSSL_PREFIX/lib"
  (cd "$work/unsupported-subject" && goose build tests/saul/virtual_host_test.goose --offline --debug -o "$work/vhost-rpk-unsupported")
  echo "running API-absent replay binary=$work/vhost-rpk-unsupported provider_prefix=$RPK_UNSUPPORTED_OPENSSL_PREFIX"
  if ! (cd "$work/unsupported-subject" && "$work/vhost-rpk-unsupported" "$work/certs") > "$work/unsupported-result" 2>&1; then
    cat "$work/unsupported-result" >&2
    exit 1
  fi
  cat "$work/unsupported-result"
  if ! grep -q 'rpk unsupported provider rejected explicit configuration' "$work/unsupported-result" || \
      ! grep -q 'identity wire matrix passed: member_order=0' "$work/unsupported-result" || \
      ! grep -q 'identity wire matrix passed: member_order=1' "$work/unsupported-result" || \
      ! grep -q '^linked OpenSSL: OpenSSL ' "$work/unsupported-result" || \
      ! grep -q 'virtual host, sni and tls identity replay passed' "$work/unsupported-result"; then
    cat "$work/unsupported-result" >&2
    echo 'API-absent provider did not reject RPK while retaining X.509 replay' >&2
    exit 1
  fi
  echo 'ACTUAL API-absent provider build rejected RPK and retained X.509 behavior (linked OpenSSL_version printed above)'
fi
