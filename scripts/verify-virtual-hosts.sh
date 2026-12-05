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

"$saul" check "$vhost_laws" "$vhost_proof"
"$saul" check "$sni_laws" "$sni_proof"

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
