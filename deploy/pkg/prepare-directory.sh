#!/bin/sh
# Run on the release host while the old Registry is still serving.
set -eu
test "$#" -eq 2 || { echo "usage: $0 PROJECTION_CAPACITY_BYTES INSTALL_AVAILABLE_BYTES" >&2; exit 2; }
capacity=$1
available=$2
image=$(CDPATH='' cd -- "$(dirname "$0")" && pwd)
test ! -e "$image/prepared" || { echo "Directory already prepared in $image" >&2; exit 1; }
stage=$(mktemp -d "$image/.prepare.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
mkdir "$stage/config" "$stage/projection"
# The writer's loopback port belongs to the guest. Read its public signed objects here.
python3 - "$image/config/discovery.json" "$stage/config/discovery.json" "$capacity" "$available" <<'PY'
import json
import sys
from pathlib import Path
config = json.loads(Path(sys.argv[1]).read_text())
capacity, available = map(int, sys.argv[3:5])
if not 0 < available <= capacity < 2**64:
    sys.exit("expected positive target capacity and install space in bytes, with space <= capacity")
config["projection_bytes"] = capacity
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
PYTHONPATH="$image" python3 - "$stage/projection" "$available" <<'PYTHON'
import sys
from pathlib import Path
from projection_volume import require_fit
generation, = Path(sys.argv[1]).iterdir()
require_fit(generation, int(sys.argv[2]))
PYTHON
mv -T "$stage/projection" "$image/prepared"
