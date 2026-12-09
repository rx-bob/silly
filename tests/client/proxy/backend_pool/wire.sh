#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/silly-pool-wire.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
cat > "$work/clang" <<'WRAPPER'
#!/bin/sh
set -eu
for arg do
    case "$arg" in
        */packages/client/native/client.c) set -- -DSILLY_CLIENT_POOL_METRICS "$@"; break ;;
    esac
done
exec "${SILLY_POOL_METRICS_CC:-clang}" "$@"
WRAPPER
chmod +x "$work/clang"
cd "$root"
for mode in debug optimized; do
    if [ "$mode" = debug ]; then
        GOOSE_HOME="$work/cache-$mode" goose build tests/client/proxy/backend_pool/wire.goose --offline \
            --cc "$work/clang" --debug -O0 -o "$work/$mode"
    else
        GOOSE_HOME="$work/cache-$mode" goose build tests/client/proxy/backend_pool/wire.goose --offline \
            --cc "$work/clang" -O2 -o "$work/$mode"
    fi
    SILLY_POOL_REQUIRE_METRICS=1 ruby tests/client/proxy/backend_pool/wire.rb "$work/$mode"
done
