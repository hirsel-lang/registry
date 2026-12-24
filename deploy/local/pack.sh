#!/bin/sh
# Pack the loopback registry: the Front and writer built from this checkout, their assets,
# deploy/local/boot and the toolchain the writer compiles uploads with.
#   sh deploy/local/pack.sh TOOLCHAIN OUTDIR
# writes OUTDIR/registry-local-boot-<platform>-<registry sha>.tar.gz and its .sha256.
set -eu
toolchain=$(realpath "$1")
mkdir -p "$2"
out=$(realpath "$2")
repo=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$repo"
sha=$(git rev-parse HEAD)
os=$(uname -s | tr '[:upper:]' '[:lower:]')
arch=$(uname -m)
case $arch in
arm64) arch=aarch64 ;;
esac
name=registry-local-boot-$os-$arch-$sha
stage=$(mktemp -d "$out/.pack.XXXXXX")
trap 'rm -rf "$stage"' EXIT
root=$stage/$name
mkdir -p "$root/bin"
python3 deploy/registry_config.py deploy "$root/bin" --hirsel "$toolchain/hirsel" --local front writer
rm -rf "$root/bin/.hirsel-debug" "$root"/bin/*.hirsel-debug
cp -R deploy/assets "$root/assets"
cp deploy/local/boot "$root/boot"
mkdir "$root/toolchain"
cp -R "$toolchain"/. "$root/toolchain/"
chmod -R a+rX "$root"
tar -czf "$out/$name.tar.gz" -C "$stage" "$name"
(cd "$out" && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")
echo "$out/$name.tar.gz"
