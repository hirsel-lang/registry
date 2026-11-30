#!/bin/sh
# Build the registry writer, discovery service and read-only CLI.
set -eu
toolchain=$(realpath "$1")
runtime=$(realpath "$2")
mkdir -p "$3"
out=$(realpath "$3")
repo=$(CDPATH='' cd -- "$(dirname "$0")/../.." && pwd)
driver="$toolchain/hirsel"
cd "$repo"
PATH="$repo/tools/buck2/toolchains/llvm-files/bin:$PATH"
export PATH
mkdir "$out/toolchain"
cp -R "$toolchain"/. "$out/toolchain/"
chmod -R a+rX "$out/toolchain"
build() {
    name=$1
    entry=$2
    shift 2
    "$driver" build core/programs/registry --libraries core --runtime "$runtime" --cc cc \
        --entry "hirsel.ai/registry@1/$entry" --set build.root_limit=4294967296 --grant Compiler \
        --grant Stderr --grant Clock --grant Tasks --dir /etc/hirsel/registry \
        --output "$out/$name" "$@"
}
build writer main/static_main --grant Random \
    --grant 'Net=Listen 127.0.0.1/32 8111-8111;Connect 0.0.0.0/0 1-65535 public;Connect ::/0 1-65535 public;Resolve *;Tls * 1-65535 System' \
    --grant 'Env=AWS_ACCESS_KEY_ID' --grant 'Secret:bucket_secret=env:AWS_SECRET_ACCESS_KEY kdf' \
    --grant 'Secret:release_signer=file:/run/registry-keys/log sign(ed25519)' \
    --grant 'Secret:status_signer=file:/run/registry-keys/status sign(ed25519)'
build discovery discovery/main --dir /data/projection --grant Random \
    --grant 'Net=Listen 127.0.0.1/32 8112-8113;Connect 127.0.0.1/32 8111-8111;Connect 0.0.0.0/0 443-443 public;Connect ::/0 443-443 public;Resolve pkg.hirsel.ai;Tls pkg.hirsel.ai 443-443 System'
build discovery_cli discovery_cli/main --dir /data/projection --grant Stdout \
    --grant 'Net=Connect 127.0.0.1/32 8111-8111;Connect 0.0.0.0/0 443-443 public;Connect ::/0 443-443 public;Resolve pkg.hirsel.ai;Tls pkg.hirsel.ai 443-443 System'
# Relative grants resolve inside the release preparation's private working directory.
"$driver" build core/programs/registry --libraries core --runtime "$runtime" --cc cc \
    --entry hirsel.ai/registry@1/directory_prepare/main --set build.root_limit=4294967296 \
    --grant Compiler --grant Stderr --grant Clock --grant Tasks --grant Random \
    --dir config --dir projection \
    --grant 'Net=Connect 0.0.0.0/0 443-443 public;Connect ::/0 443-443 public;Resolve *;Tls * 443-443 System' \
    --grant 'Env=SNAPSHOT_ACCESS_KEY_ID' --grant 'Secret:snapshot_secret=env:SNAPSHOT_SECRET_ACCESS_KEY kdf' \
    --output "$out/prepare_directory"
cp -r deploy/pkg/.dockerignore deploy/pkg/assets deploy/pkg/config deploy/pkg/Dockerfile deploy/pkg/fly.toml deploy/pkg/settings.hcfg deploy/pkg/nginx.conf deploy/pkg/start.py deploy/pkg/prepare-directory.sh deploy/pkg/projection_volume.py "$out/"
