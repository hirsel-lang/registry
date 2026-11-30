"""Launch the Fly preview writer, discovery projection and ingress."""
import base64
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time

import projection_volume

WRITER = 11001
DISCOVERY = 11002
HIRSEL = "/opt/hirsel/hirsel"
BASE_ENV = {"PATH": os.defpath, "LANG": "C.UTF-8"}


def private_dir(path, uid):
    path.mkdir(mode=0o700, exist_ok=True)
    os.chown(path, uid, uid)
    path.chmod(0o700)


def signer(name, variable):
    # A FIFO transfers the DER bytes from the Fly secret directly to the
    # runtime's file grant. Its directory entry never holds key material.
    path = Path("/run/registry-keys") / name
    path.unlink(missing_ok=True)
    os.mkfifo(path, 0o600)
    os.chown(path, WRITER, WRITER)
    key = base64.b64decode(os.environ.pop(variable), validate=True)

    def deliver():
        with path.open("wb") as pipe:
            pipe.write(key)
        path.unlink()

    threading.Thread(target=deliver, daemon=True).start()


def launch(name, uid, compiler, extra=None):
    work = Path("/tmp") / ("registry-" + name)
    private_dir(work, uid)
    env = BASE_ENV | {"HOME": str(work)} | (extra or {})
    group = compiler_group(name, uid)
    (group / "cgroup.procs").write_text("0")
    try:
        args = [HIRSEL, "launcher", "run", f"/opt/registry/{name}", "--", *compiler]
        return subprocess.Popen(args, env=env, cwd=work, user=uid, group=uid, extra_groups=[],
                                start_new_session=True)
    finally:
        Path("/sys/fs/cgroup/cgroup.procs").write_text("0")


def prepare_controllers():
    root = Path("/sys/fs/cgroup")
    if not (root / "cgroup.controllers").is_file():
        unified = root / "unified"
        needed = {"memory", "pids"}
        missing = needed - set((unified / "cgroup.controllers").read_text().split())
        # On a single-container Fly Machine, init mounts empty v1 hierarchies
        # at boot. Refuse to migrate any hierarchy carrying per-service limits.
        for name in sorted(missing):
            mount = root / name
            if not mount.is_mount() or any(p.is_dir() for p in mount.iterdir()):
                raise RuntimeError(f"expected an unused guest {name} hierarchy")
            if name == "memory":
                for limit in ["memory.limit_in_bytes", "memory.memsw.limit_in_bytes"]:
                    value = mount / limit
                    if value.exists() and value.read_text().strip() != "9223372036854771712":
                        raise RuntimeError("guest v1 memory hierarchy has a limit")
            if name == "pids" and (mount / "pids.max").exists():
                if (mount / "pids.max").read_text().strip() != "max":
                    raise RuntimeError("guest v1 PID hierarchy has a limit")
        for name in sorted(missing):
            subprocess.run(["umount", str(root / name)], check=True)
        end = time.monotonic() + 10
        while not needed <= set((unified / "cgroup.controllers").read_text().split()):
            if time.monotonic() >= end:
                raise RuntimeError("guest cgroup v2 controllers unavailable")
            time.sleep(0.1)
        os.unshare(os.CLONE_NEWNS)
        subprocess.run(["mount", "--make-rprivate", "/"], check=True)
        subprocess.run(["mount", "--bind", str(unified), str(root)], check=True)
    (root / "cgroup.subtree_control").write_text("+memory +pids")


def compiler_group(name, uid):
    root = Path("/sys/fs/cgroup")
    pool = root / ("registry-" + name)
    pool.mkdir(exist_ok=True)
    (pool / "cgroup.subtree_control").write_text("+memory +pids")
    leaf = pool / "service"
    leaf.mkdir(exist_ok=True)
    for entry in (pool, pool / "cgroup.procs", pool / "cgroup.threads", pool / "cgroup.subtree_control"):
        os.chown(entry, uid, uid)
    return leaf


def main():
    prepare_controllers()
    private_dir(Path("/run/registry-keys"), WRITER)
    signer("log", "REGISTRY_LOG_DER")
    signer("status", "REGISTRY_STATUS_DER")
    compiler = [f"--hirsel-compiler-worker={HIRSEL}"]
    settings = Path("/etc/hirsel/registry/settings.hcfg")
    if settings.exists():
        compiler.append(f"--hirsel-compiler-settings={settings}")
    services = {
        "writer": launch("writer", WRITER, compiler,
                         {k: os.environ[k] for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY")}),
        "nginx": subprocess.Popen(["/usr/sbin/nginx", "-g", "daemon off;"], env=BASE_ENV,
                                  start_new_session=True),
    }
    try:
        projection_volume.provision(Path("/data"), DISCOVERY)
        target = Path("/data/projection")
        config_path = Path("/etc/hirsel/registry/discovery.json")
        config = json.loads(config_path.read_text())
        fs = os.statvfs(target)
        config["projection_bytes"] = fs.f_blocks * fs.f_frsize
        staged_config = config_path.with_suffix(".tmp")
        staged_config.write_text(json.dumps(config))
        staged_config.chmod(0o644)
        staged_config.replace(config_path)
        projection_volume.install_prepared(target, Path("/opt/registry/prepared"), DISCOVERY)
        services["discovery"] = launch("discovery", DISCOVERY, compiler)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"discovery unavailable: {error}", file=sys.stderr, flush=True)

    return supervise(services, Path("/data"))


def terminate(service):
    # The launcher and its child share this service's process group.
    try:
        os.killpg(service.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass


def supervise(services, volume):
    def stop(*_):
        for service in services.values():
            terminate(service)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    while True:
        pid, status = os.waitpid(-1, os.WNOHANG)
        if pid == 0:
            if "discovery" in services:
                try:
                    projection_volume.headroom(volume)
                except OSError as error:
                    print(f"discovery unavailable: {error}", file=sys.stderr, flush=True)
                    terminate(services["discovery"])
            time.sleep(1)
            continue
        name = next((n for n, p in services.items() if p.pid == pid), "child")
        if name == "discovery":
            print(f"discovery exited with {os.waitstatus_to_exitcode(status)}", file=sys.stderr, flush=True)
            terminate(services.pop(name))
        elif name in ("writer", "nginx"):
            break
    print(f"{name} exited with {os.waitstatus_to_exitcode(status)}", file=sys.stderr)
    stop()
    return 1


if __name__ == "__main__":
    sys.exit(main())
