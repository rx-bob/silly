#!/bin/sh
# Install or remove a verified local standalone release. No network or build tools.
set -eu

usage() {
    cat <<'USAGE'
Usage:
  sh install.sh --prefix PREFIX
  sh install.sh --uninstall --prefix PREFIX

Run from a trusted, digest-verified release directory. See docs/standalone.md.
USAGE
}

mode=install
prefix=
while [ "$#" -gt 0 ]; do
    case $1 in
        --prefix)
            [ "$#" -ge 2 ] || { usage >&2; exit 2; }
            prefix=$2
            shift 2
            ;;
        --uninstall)
            mode=uninstall
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            usage >&2
            exit 2
            ;;
    esac
done
[ -n "$prefix" ] || { usage >&2; exit 2; }

script_dir=$(CDPATH= cd -P "$(dirname "$0")" 2>/dev/null && pwd) || { echo "install: cannot locate release directory" >&2; exit 1; }

case $prefix in
    /*) ;;
    *) prefix=$(pwd)/$prefix ;;
esac
# Remove trailing slashes except for root.
while [ "$prefix" != / ] && [ "${prefix%/}" != "$prefix" ]; do prefix=${prefix%/}; done
[ "$prefix" != / ] || { echo "install: refusing prefix /" >&2; exit 1; }

hash_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        hf_digest=$(sha256sum "$1" | awk '{print $1}') || return 1
    elif command -v shasum >/dev/null 2>&1; then
        hf_digest=$(shasum -a 256 "$1" | awk '{print $1}') || return 1
    else
        echo "install: sha256sum or shasum is required" >&2
        return 1
    fi
    case $hf_digest in *[!0-9a-f]*|'') return 1 ;; esac
    [ "${#hf_digest}" -eq 64 ] || return 1
    printf '%s\n' "$hf_digest"
}

valid_release_id() {
    case $1 in
        ''|*[!A-Za-z0-9._+-]*) return 1 ;;
    esac
    case $1 in [A-Za-z0-9]*) [ "${#1}" -le 64 ] ;; *) return 1 ;; esac
}

validate_native_binary() {
    vn_os=$(uname -s) || return 1
    vn_arch=$(uname -m) || return 1
    case $vn_arch in aarch64) vn_arch=arm64 ;; amd64) vn_arch=x86_64 ;; esac
    vn_kind=$(file -b "$1" 2>/dev/null) || return 1
    case "$vn_os:$vn_arch:$vn_kind" in
        Darwin:arm64:*Mach-O*64-bit*arm64*) return 0 ;;
        Linux:x86_64:*ELF*64-bit*x86-64*) return 0 ;;
        *) return 1 ;;
    esac
}

fail() { echo "install: $*" >&2; exit 1; }

# Reject symlinked/colliding managed directories. Existing ordinary directories
# are retained, including unrelated entries they contain.
ensure_dir() {
    ed_path=$1
    if [ -L "$ed_path" ]; then fail "managed path is a symlink: $ed_path"; fi
    if [ -e "$ed_path" ]; then
        [ -d "$ed_path" ] || fail "managed path is not a directory: $ed_path"
    else
        if ! mkdir "$ed_path" 2>/dev/null; then
            [ -d "$ed_path" ] && [ ! -L "$ed_path" ] || fail "cannot create directory: $ed_path"
        fi
    fi
}

verify_owned_release() {
    vr_dir=$1
    vr_id=$2
    [ -d "$vr_dir" ] && [ ! -L "$vr_dir" ] || return 1
    [ -f "$vr_dir/silly-server" ] && [ ! -L "$vr_dir/silly-server" ] || return 1
    [ -f "$vr_dir/.silly-install" ] && [ ! -L "$vr_dir/.silly-install" ] || return 1
    for vr_item in "$vr_dir"/* "$vr_dir"/.[!.]* "$vr_dir"/..?*; do
        [ -e "$vr_item" ] || [ -L "$vr_item" ] || continue
        case ${vr_item##*/} in silly-server|.silly-install) ;; *) return 1 ;; esac
    done
    [ "$(sed -n '1p' "$vr_dir/.silly-install")" = "release=$vr_id" ] || return 1
    vr_digest=$(sed -n '2p' "$vr_dir/.silly-install")
    case $vr_digest in
        sha256=*) vr_digest=${vr_digest#sha256=} ;;
        *) return 1 ;;
    esac
    case $vr_digest in *[!0-9a-f]*|'') return 1 ;; esac
    [ "${#vr_digest}" -eq 64 ] || return 1
    [ "$(hash_file "$vr_dir/silly-server")" = "$vr_digest" ] || return 1
    validate_native_binary "$vr_dir/silly-server" || return 1
    vr_version=$("$vr_dir/silly-server" --version 2>/dev/null) || return 1
    printf '%s\n' "$vr_version" | grep -F "Release: $vr_id (" >/dev/null || return 1
    return 0
}

pkg=$prefix/libexec/silly-server
bin=$prefix/bin
lock=$prefix/.silly-server-install.lock

if [ "$mode" = uninstall ]; then
    [ -d "$prefix" ] && [ ! -L "$prefix" ] || fail "prefix is missing or not a real directory: $prefix"
    if mkdir "$lock" 2>/dev/null; then
        trap 'rmdir "$lock" 2>/dev/null || :' 0
        trap 'exit 1' HUP INT TERM
    else
        fail "another install/uninstall is active, or stale lock exists: $lock (inspect prefix, then remove lock directory if no operation is running)"
    fi
    [ ! -L "$prefix/bin" ] || fail "bin directory is a symlink: $prefix/bin"
    [ ! -L "$prefix/libexec" ] || fail "libexec directory is a symlink: $prefix/libexec"
    [ ! -L "$pkg" ] || fail "package directory is a symlink: $pkg"
    [ ! -L "$bin/silly-server" ] || {
        active=$(readlink "$bin/silly-server") || fail "cannot inspect launch link"
        case $active in
            ../libexec/silly-server/*/silly-server) ;;
            *) fail "launch entry is a foreign symlink; preserving it" ;;
        esac
        active_id=${active#../libexec/silly-server/}
        active_id=${active_id%/silly-server}
        valid_release_id "$active_id" || fail "launch entry has an unsafe release path"
        verify_owned_release "$pkg/$active_id" "$active_id" || fail "launch entry target is not a verified package release"
        rm "$bin/silly-server" || fail "cannot remove launch entry"
    }
    if [ -e "$bin/silly-server" ]; then fail "launch entry is foreign content; preserving it"; fi
    if [ -d "$pkg" ]; then
        for dir in "$pkg"/*; do
            [ -e "$dir" ] || continue
            [ -d "$dir" ] || continue
            id=${dir##*/}
            if verify_owned_release "$dir" "$id"; then
                rm "$dir/silly-server" "$dir/.silly-install" || fail "cannot remove verified release $id"
                rmdir "$dir" || fail "release directory contains unexpected files: $dir"
            fi
        done
        rmdir "$pkg" 2>/dev/null || :
    fi
    rmdir "$prefix/libexec" 2>/dev/null || :
    rmdir "$bin" 2>/dev/null || :
    rmdir "$lock" 2>/dev/null || :
    trap - 0 HUP INT TERM
    rmdir "$prefix" 2>/dev/null || :
    exit 0
fi

[ -f "$script_dir/silly-server" ] && [ ! -L "$script_dir/silly-server" ] || fail "release directory must contain regular silly-server"
validate_native_binary "$script_dir/silly-server" || fail "candidate is not a native executable for this target"
version_output=$("$script_dir/silly-server" --version 2>/dev/null) || fail "candidate cannot run --version on this host"
release_id=$(printf '%s\n' "$version_output" | sed -n 's/^Release: \([A-Za-z0-9][A-Za-z0-9._+-]*\) (.*/\1/p' | sed -n '1p')
[ -n "$release_id" ] || fail "candidate --version lacks a declared Release identity"
valid_release_id "$release_id" || fail "unsafe release identity"
source_digest=$(hash_file "$script_dir/silly-server") || fail "cannot hash candidate"

# Resolve and validate prefix before acquiring a package lock.
if [ -e "$prefix" ]; then
    [ -d "$prefix" ] && [ ! -L "$prefix" ] || fail "prefix is not a real directory: $prefix"
else
    mkdir -p "$prefix" || fail "cannot create prefix: $prefix"
fi
ensure_dir "$bin"
ensure_dir "$prefix/libexec"
ensure_dir "$pkg"
if mkdir "$lock" 2>/dev/null; then
    trap 'rmdir "$lock" 2>/dev/null || :' 0
trap 'exit 1' HUP INT TERM
else
    fail "another install/uninstall is active, or stale lock exists: $lock (inspect prefix, then remove lock directory if no operation is running)"
fi

# Existing launch entry must be ours and point at a verified retained release.
if [ -L "$bin/silly-server" ]; then
    active=$(readlink "$bin/silly-server") || fail "cannot inspect existing launch link"
    case $active in
        ../libexec/silly-server/*/silly-server) ;;
        *) fail "existing launch entry is a foreign symlink; preserving it" ;;
    esac
    active_id=${active#../libexec/silly-server/}
    active_id=${active_id%/silly-server}
    valid_release_id "$active_id" || fail "launch entry has an unsafe release path"
    verify_owned_release "$pkg/$active_id" "$active_id" || fail "existing launch entry target is not a verified package release"
elif [ -e "$bin/silly-server" ]; then
    fail "existing launch entry is foreign content; preserving it"
fi

release_dir=$pkg/$release_id
if [ -e "$release_dir" ] || [ -L "$release_dir" ]; then
    verify_owned_release "$release_dir" "$release_id" || fail "release ID already exists with different bytes or unexpected contents"
    installed_digest=$(sed -n '2s/^sha256=//p' "$release_dir/.silly-install")
    [ "$installed_digest" = "$source_digest" ] || fail "release ID already exists with different bytes"
else
    stage=$pkg/.stage-$release_id-$$
    [ ! -e "$stage" ] && [ ! -L "$stage" ] || fail "staging path already exists: $stage"
    mkdir "$stage" || fail "cannot create staging directory"
    trap 'rm -rf "$stage" 2>/dev/null || :; rmdir "$lock" 2>/dev/null || :' 0
    trap 'exit 1' HUP INT TERM
    cp "$script_dir/silly-server" "$stage/silly-server" || fail "cannot stage binary"
    chmod 755 "$stage/silly-server" || fail "cannot set executable mode"
    staged_digest=$(hash_file "$stage/silly-server") || fail "cannot hash staged binary"
    [ "$staged_digest" = "$source_digest" ] || fail "staged binary differs from candidate"
    printf 'release=%s\nsha256=%s\n' "$release_id" "$source_digest" > "$stage/.silly-install" || fail "cannot write release manifest"
    chmod 555 "$stage/silly-server"
    chmod 444 "$stage/.silly-install" || fail "cannot make release immutable"
    verify_owned_release "$stage" "$release_id" || fail "staged executable or identity is invalid"
    mv "$stage" "$release_dir" || fail "cannot publish immutable release"
fi

# Publish a relative, same-filesystem symlink using rename. argv[0] spelling
# remains PREFIX/bin/silly-server, as required by the managed master.
tmp_link=$bin/.silly-server-link-$$
[ ! -e "$tmp_link" ] && [ ! -L "$tmp_link" ] || fail "temporary launch link already exists"
ln -s "../libexec/silly-server/$release_id/silly-server" "$tmp_link" || fail "cannot create temporary launch link"
if mv -f "$tmp_link" "$bin/silly-server"; then
    :
else
    rm -f "$tmp_link"
    fail "cannot atomically select release"
fi
trap 'rmdir "$lock" 2>/dev/null || :' 0
trap 'exit 1' HUP INT TERM
printf 'Selected silly-server release %s at %s\n' "$release_id" "$bin/silly-server"
