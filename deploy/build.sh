#!/bin/sh
# Build the Registry front, writer, discovery service, read-only CLI and Directory preparation.
set -eu
toolchain=$(realpath "$1")
mkdir -p "$2"
out=$(realpath "$2")
repo=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
cd "$repo"
# The services and the checked supervisor have independent frozen closures.
# Build the latter with the seed compiler and its matching Linux runtime object builder.
supervisor() {
    : "${HIRSEL_DIRECT:?set HIRSEL_DIRECT to the hirsel executable}"
    : "${HIRSEL_RT_BUILD:?set HIRSEL_RT_BUILD to hirsel-runtime-build}"
    (
        # A package inside a workspace that does not list it is refused.
        source=$(mktemp -d)
        trap 'rm -rf "$source"' EXIT
        cp -R deploy/supervisor/. "$source"
        cd "$source"
        "$HIRSEL_DIRECT" build . --frozen --grant Stdin --grant Stdout --grant Stderr \
            --grant Clock --grant Args --grant ReadOnlyDir=/etc/hirsel/registry \
            --grant Env=REGISTRY_LOG_DER,REGISTRY_STATUS_DER,AWS_ACCESS_KEY_ID,AWS_SECRET_ACCESS_KEY,SNAPSHOT_ACCESS_KEY_ID,SNAPSHOT_SECRET_ACCESS_KEY,REGISTRY_TUNNEL_TOKEN \
            -o supervisor.bin
        mv supervisor.bin "$out/supervisor"
        "$HIRSEL_RT_BUILD" --runtime-build --emit=obj --target=linux-x86_64 linux >"$out/init.o"
        cc -Wl,-z,noexecstack,--defsym,main=hirsel_core_registry_init "$out/init.o" -o "$out/registry-init"
        rm "$out/init.o"
        chmod 0700 "$out/registry-init" "$out/supervisor"
    )
}
supervisor
if [ "$1" = supervisor ]; then exit 0; fi
driver="$toolchain/hirsel"
if [ "$#" -gt 2 ]; then
    set -- --host "$3"
else
    set --
fi
config=$(python3 deploy/registry_config.py deploy "$out" "$@")
read -r writer_port mcp_port json_port public_host snapshot_host <<EOF
$config
EOF
writer_addr="127.0.0.1/32 $writer_port-$writer_port"
discovery_listen="Listen 127.0.0.1/32 $mcp_port-$mcp_port;Listen 127.0.0.1/32 $json_port-$json_port"
public_reads="Connect 0.0.0.0/0 443-443 public;Connect ::/0 443-443 public;Resolve $public_host;Tls $public_host 443-443 System"
mkdir "$out/toolchain"
cp -R "$toolchain"/. "$out/toolchain/"
chmod -R a+rX "$out/toolchain"
build() {
    name=$1
    entry=$2
    root_limit=$3
    shift 3
    "$driver" build . --frozen --package-store core/vendor \
        --entry "hirsel.ai/registry@1/$entry" --set "build.root_limit=$root_limit" --grant Compiler \
        --grant Stderr --grant Clock --grant Tasks --dir /etc/hirsel/registry \
        --output "$out/$name" "$@"
}
"$driver" build . --frozen --package-store core/vendor \
    --entry hirsel.ai/registry@1/front/main --set build.root_limit=2147483648 \
    --grant Stderr --grant Clock --grant Tasks \
    --grant ReadOnlyDir=/etc/hirsel/registry-front --grant ReadOnlyDir=/opt/registry/assets \
    --grant "Net=UnixRoot tunnel /run/registry-tunnel;UnixListen tunnel origin.sock;Listen 0.0.0.0/0 8081-8081;Listen ::/0 8081-8081;Connect $writer_addr;Connect 127.0.0.1/32 $mcp_port-$mcp_port;Connect 127.0.0.1/32 $json_port-$json_port" \
    --output "$out/registry_front"
# The writer stages each admitted upload in its own private directory before the check.
build writer main/static_main 4294967296 --dir /var/cache/registry-stage --grant Random \
    --grant "Net=Listen $writer_addr;Connect 0.0.0.0/0 1-65535 public;Connect ::/0 1-65535 public;Resolve *;Tls * 1-65535 System" \
    --grant 'Env=AWS_ACCESS_KEY_ID' --grant 'Secret:bucket_secret=env:AWS_SECRET_ACCESS_KEY kdf' \
    --grant 'Secret:release_signer=file:/run/registry-keys/log sign(ed25519)' \
    --grant 'Secret:status_signer=file:/run/registry-keys/status sign(ed25519)'
# Discovery funds the projection writer and its replay work independently of the loop image.
build discovery discovery/main 8589934592 --dir /data/projection --grant Random \
    --grant "Net=$discovery_listen;Connect $writer_addr;$public_reads"
build discovery_cli discovery_cli/main 4294967296 --dir /data/projection --grant Stdout \
    --grant "Net=Connect $writer_addr;$public_reads"
# The writer's loopback port serves the guest; a release Machine reads the public origin.
snapshots="Connect $writer_addr;$public_reads;Resolve *.$snapshot_host;Tls *.$snapshot_host 443-443 System"
build prepare_directory directory_prepare/main 4294967296 --dir /data/projection --grant Random \
    --grant "Net=$snapshots" \
    --grant 'Env=SNAPSHOT_ACCESS_KEY_ID' --grant 'Secret:snapshot_secret=env:SNAPSHOT_SECRET_ACCESS_KEY kdf'
"$driver" build . --frozen --package-store core/vendor \
    --entry hirsel.ai/registry@1/directory_prepare/length --set build.root_limit=4294967296 \
    --grant Stdout --grant Stderr --grant Clock --grant Tasks --grant Random --dir /etc/hirsel/registry \
    --grant "Net=$snapshots" \
    --grant 'Env=SNAPSHOT_ACCESS_KEY_ID' --grant 'Secret:snapshot_secret=env:SNAPSHOT_SECRET_ACCESS_KEY kdf' \
    --output "$out/snapshot_length"
cp deploy/settings.hdata "$out/config/"
cp -r deploy/.dockerignore deploy/assets deploy/Dockerfile deploy/fly.toml \
    deploy/glibc_gate.py "$out/"
