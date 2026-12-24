#!/bin/sh
# Build the Registry front, writer, discovery service, read-only CLI and Directory preparation.
set -eu
toolchain=$(realpath "$1")
mkdir -p "$2"
out=$(realpath "$2")
repo=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
cd "$repo"
supervisor() {
    : "${HIRSEL_DIRECT:?set HIRSEL_DIRECT to the hirsel executable}"
    : "${HIRSEL_RT_BUILD:?set HIRSEL_RT_BUILD to hirsel-runtime-build}"
    "$HIRSEL_DIRECT" build deploy/supervisor --frozen --package-store core/vendor \
        --output "$out/supervisor"
    (cd deploy/supervisor &&
        "$HIRSEL_RT_BUILD" --runtime-build --emit=obj --target=linux-x86_64 linux) >"$out/init.o"
    cc -Wl,-z,noexecstack,--defsym,main=hirsel_core_registry_init "$out/init.o" -o "$out/registry-init"
    rm "$out/init.o"
    chmod 0700 "$out/registry-init" "$out/supervisor"
}
supervisor
if [ "$1" = supervisor ]; then exit 0; fi
if [ "$#" -gt 2 ]; then
    set -- --host "$3"
else
    set --
fi
mkdir "$out/toolchain"
cp -R "$toolchain"/. "$out/toolchain/"
chmod -R a+rX "$out/toolchain"
python3 deploy/registry_config.py deploy "$out" --hirsel "$toolchain/hirsel" "$@"
cp deploy/settings.hdata "$out/config/"
cp -r deploy/.dockerignore deploy/assets deploy/Dockerfile deploy/fly.toml \
    deploy/glibc_gate.py "$out/"
