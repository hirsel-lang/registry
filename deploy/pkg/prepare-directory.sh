#!/bin/sh
# Run on the release host while the old Registry is still serving.
set -eu
image=$(CDPATH='' cd -- "$(dirname "$0")" && pwd)
test ! -e "$image/prepared" || { echo "Directory already prepared in $image" >&2; exit 1; }
stage=$(mktemp -d "$image/.prepare.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
mkdir "$stage/config" "$stage/projection"
# The writer's loopback port belongs to the guest. Read its public signed objects here.
python3 - "$image/config/discovery.json" "$stage/config/discovery.json" <<'PY'
import json
import sys
from pathlib import Path
config = json.loads(Path(sys.argv[1]).read_text())
config["writer_port"] = None
Path(sys.argv[2]).write_text(json.dumps(config))
PY
set -- "--hirsel-compiler-worker=$image/toolchain/hirsel"
if test -f "$image/config/settings.hcfg"; then
    cp "$image/config/settings.hcfg" "$stage/config/"
    set -- "$@" "--hirsel-compiler-settings=$stage/config/settings.hcfg"
fi
systemd-run --user --quiet --pipe --wait --collect --expand-environment=no -p 'Delegate=memory pids' \
    -p DelegateSubgroup=prepare -p "WorkingDirectory=$stage" \
    sh -ec '
        group=$(sed -n "s/^0:://p" /proc/self/cgroup)
        test "${group##*/}" = prepare
        echo "+memory +pids" > "/sys/fs/cgroup${group%/*}/cgroup.subtree_control"
        exec "$@"
    ' prepare "$image/toolchain/hirsel" launcher run "$image/prepare_directory" -- "$@"
mv -T "$stage/projection" "$image/prepared"
