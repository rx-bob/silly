#!/bin/sh
# Supply a prebuilt x86_64 wire client and target-specific local CA tools.
# No source checkout or build cache is mounted into the runtime.
set -eu
if [ "$#" -ne 6 ]; then
    echo "usage: $0 FIRST_ARCHIVE FIRST_SHA256 SECOND_ARCHIVE SECOND_SHA256 TOOLS WIRE_CLIENT" >&2
    exit 2
fi
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
fixtures=$script_dir/..
inputs=$(mktemp -d)
trap 'rm -rf "$inputs"' 0
chmod 755 "$inputs"
mkdir -p "$inputs/tools" "$inputs/tests/standalone/distribution" \
    "$inputs/tests/standalone/process" "$inputs/tests/standalone/acme" \
    "$inputs/tests/standalone/tickets" "$inputs/tests/standalone/ocsp" \
    "$inputs/tests/standalone/descriptor"
cp "$1" "$inputs/first.tar.gz"
cp "$3" "$inputs/second.tar.gz"
cp "$5/lego" "$5/pebble" "$5/pebble-challtestsrv" "$inputs/tools/"
cp "$6" "$inputs/wire-client"
cp "$script_dir/phase3.py" "$inputs/tests/standalone/distribution/"
cp "$fixtures/process/reload.py" "$inputs/tests/standalone/process/"
cp "$fixtures/acme/pebble.py" "$fixtures/acme/activation.py" "$inputs/tests/standalone/acme/"
cp "$fixtures/tickets/managed_policy.py" "$fixtures/tickets/file_preflight.py" \
    "$inputs/tests/standalone/tickets/"
cp "$fixtures/ocsp/managed.py" "$fixtures/ocsp/updater.py" "$inputs/tests/standalone/ocsp/"
cp "$fixtures/descriptor/descriptor_worker.py" "$inputs/tests/standalone/descriptor/"
chmod -R a+rX "$inputs"
image=${SILLY_RUNTIME_IMAGE:-silly-phase3-runtime:local}
docker build --platform linux/amd64 -t "$image" -f "$script_dir/runtime.Dockerfile" "$script_dir"
docker image inspect --format '{{.Id}} {{.Architecture}}' "$image"
docker run --rm --platform linux/amd64 --network none \
    --mount "type=bind,source=$inputs,target=/input,readonly" "$image" sh -ec '
        uname -a
        cat /etc/os-release
        getconf GNU_LIBC_VERSION
        openssl version
        id
        command -v cc && exit 1
        /input/tools/lego --version
        /input/tools/pebble -version
        python3 /input/tests/standalone/distribution/phase3.py \
            /input/first.tar.gz "$1" /input/second.tar.gz "$2" \
            --tools /input/tools --wire-client /input/wire-client
    ' sh "$2" "$4"
