#!/bin/sh
# Build the Registry front, writer, discovery service, read-only CLI and Directory preparation.
set -eu
toolchain=$(realpath "$1")
mkdir -p "$2"
out=$(realpath "$2")
repo=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
cd "$repo"
init() {
    : "${HIRSEL_RT_BUILD:?set HIRSEL_RT_BUILD to hirsel-runtime-build}"
    (cd deploy/supervisor &&
        "$HIRSEL_RT_BUILD" --runtime-build --emit=obj --target=linux-x86_64 linux) >"$out/init.o"
    cc -Wl,-z,noexecstack,--defsym,main=hirsel_core_registry_init "$out/init.o" -o "$out/registry-init"
    rm "$out/init.o"
    chmod 0700 "$out/registry-init" "$out/supervisor"
}
if [ "$1" = supervisor ]; then
    : "${HIRSEL_DIRECT:?set HIRSEL_DIRECT to the hirsel executable}"
    set -- build deploy/supervisor --frozen --package-store core/vendor \
        --output "$out/supervisor"
    "$HIRSEL_DIRECT" "$@"
    init
    exit 0
fi
shift 2
python3 deploy/registry_config.py deploy "$out" --hirsel "$toolchain/hirsel" "$@"
init
mkdir "$out/toolchain"
cp -R "$toolchain"/. "$out/toolchain/"
chmod -R a+rX "$out/toolchain"
cp deploy/settings.hdata "$out/config/"
cp -r deploy/.dockerignore deploy/assets deploy/Dockerfile deploy/fly.toml \
    deploy/glibc_gate.py "$out/"
