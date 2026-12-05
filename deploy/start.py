"""Launch the Fly preview writer, discovery projection and ingress, or prepare a release."""
import base64
import json
import os
from pathlib import Path
import signal
import socket
import stat
import subprocess
import sys
import threading
import time

import projection_volume

WRITER = 11001
DISCOVERY = 11002
CLOUDFLARED = 11003
FRONT = 11004
TUNNEL_DIRECTORY = Path("/run/registry-tunnel")
HIRSEL = "/opt/hirsel/hirsel"
BASE_ENV = {"PATH": os.defpath, "LANG": "C.UTF-8"}
CONFIG = Path("/etc/hirsel/registry/registry.json")
DISCOVERY_RUNTIME = CONFIG.with_name("discovery-runtime.json")
PROJECTION = Path("/data/projection")
IMAGE = Path("/var/lib/registry/search.ext4")
# The writer's host-checked package images (host.registry.check.images). The root
# filesystem resets at boot, so the cache lives one Machine lifetime; the toolchain's
# own images ship in /opt/hirsel/core-packages/images and are warm from the first publish.
CHECK_IMAGES = Path("/var/cache/registry-check-images")
# The writer's exclusive stage directory; staged uploads are unlinked before any byte lands.
STAGE = Path("/var/cache/registry-stage")
SNAPSHOT_ENV = ("SNAPSHOT_ACCESS_KEY_ID", "SNAPSHOT_SECRET_ACCESS_KEY")
# The writer replays its signed logs from the bucket before it listens.
WRITER_START_SECONDS = 120
# The Store share on the 4 GB Machine. The current Directory hydrates within 3 GiB and its
# replay tail is refused at 2,650,091,410 resident bytes; a 3.5 GiB share was OOM-killed at
# 3.8 GB RSS. Discovery serves its last complete pin, reports degraded and backs off when a
# commit is refused. Only a larger Machine or Tiered residency raises this.
PROJECTION_STORE_BYTES = 3 << 30
DISCOVERY_RESTART_DELAYS = (1, 2, 4)
DISCOVERY_STABLE_SECONDS = 60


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


def launch(name, uid, compiler, extra=None, stdout=None):
    work = Path("/tmp") / ("registry-" + name)
    private_dir(work, uid)
    env = BASE_ENV | {"HOME": str(work)} | (extra or {})
    group = compiler_group(name, uid)
    (group / "cgroup.procs").write_text("0")
    try:
        args = [HIRSEL, "launcher", "run", f"/opt/registry/{name}", "--", *compiler]
        return subprocess.Popen(args, env=env, cwd=work, user=uid, group=uid, extra_groups=[],
                                stdout=stdout, start_new_session=True)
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


def write_runtime(projection_volume_bytes, public_reads):
    staged = DISCOVERY_RUNTIME.with_suffix(".tmp")
    staged.write_text(json.dumps({
        "projection_volume_bytes": projection_volume_bytes,
        "projection_store_bytes": PROJECTION_STORE_BYTES,
        "public_reads": public_reads,
    }))
    staged.chmod(0o644)
    staged.replace(DISCOVERY_RUNTIME)


def snapshot_env():
    return {k: os.environ[k] for k in SNAPSHOT_ENV}


def wait_for_writer(port):
    end = time.monotonic() + WRITER_START_SECONDS
    while True:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return
        except OSError:
            if time.monotonic() >= end:
                raise
            time.sleep(0.2)


def prepare(compiler, *, public_reads):
    """Mount a projection sized for the published snapshot and fill it for this release.

    `directory_prepare` hydrates the snapshot and replays its tail, or replays the signed
    logs from empty when no usable snapshot exists, then publishes when it advanced the
    pointer. Returns its exit status.
    """
    # The length probe holds no Compiler grant, so it takes no compiler settings.
    probe = launch("snapshot_length", DISCOVERY, [], snapshot_env(), stdout=subprocess.PIPE)
    out, _ = probe.communicate()
    if probe.returncode != 0:
        raise OSError(f"snapshot_length exited with {probe.returncode}")
    snapshot = int(out)
    size = projection_volume.image_bytes(snapshot)
    print(f"projection volume: snapshot={snapshot} B, image={size} B", file=sys.stderr, flush=True)
    projection_volume.provision(IMAGE, PROJECTION, DISCOVERY, size)
    fs = os.statvfs(PROJECTION)
    write_runtime(fs.f_blocks * fs.f_frsize, public_reads)
    return launch("prepare_directory", DISCOVERY, compiler, snapshot_env()).wait()


def compiler_settings():
    settings = Path("/etc/hirsel/registry/settings.hcfg")
    return [f"--hirsel-compiler-settings={settings}"] if settings.exists() else []



def retire_origin_socket(directory, uid, gid):
    """Retire only a stopped Registry front's socket in its private directory."""
    path = directory / "origin.sock"
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != uid or info.st_gid != gid:
        raise RuntimeError(f"refusing to retire unexpected tunnel origin: {path}")
    with socket.socket(socket.AF_UNIX) as probe:
        probe.settimeout(1)
        try:
            probe.connect(str(path))
        except ConnectionRefusedError:
            path.unlink()
        else:
            raise RuntimeError(f"tunnel origin is still listening: {path}")


def launch_front():
    work = Path("/tmp/registry-front")
    private_dir(work, FRONT)
    TUNNEL_DIRECTORY.mkdir(mode=0o700, exist_ok=True)
    if not stat.S_ISDIR(TUNNEL_DIRECTORY.lstat().st_mode):
        raise RuntimeError("expected a Registry tunnel directory")
    # The connector may traverse the directory and connect to the socket.
    # Only the front can create an entry. Setgid gives the socket the connector group.
    os.chown(TUNNEL_DIRECTORY, FRONT, CLOUDFLARED)
    TUNNEL_DIRECTORY.chmod(0o2710)
    retire_origin_socket(TUNNEL_DIRECTORY, FRONT, CLOUDFLARED)
    return subprocess.Popen(
        [HIRSEL, "launcher", "run", "/opt/registry/registry_front"], cwd=work,
        env=BASE_ENV | {"HOME": str(work)},
        user=FRONT, group=FRONT, extra_groups=[], umask=0o007, start_new_session=True,
    )

def launch_tunnel():
    token = os.environ.pop("REGISTRY_TUNNEL_TOKEN")
    return subprocess.Popen(
        ["/usr/local/bin/cloudflared", "tunnel", "--no-autoupdate", "run"],
        env=BASE_ENV | {"TUNNEL_TOKEN": token},
        user=CLOUDFLARED, group=CLOUDFLARED, extra_groups=[], start_new_session=True,
    )


def release():
    # Fly's release Machine has the app's secrets but no running writer, so the
    # candidate reads the still-serving Registry's public signed objects.
    prepare_controllers()
    status = prepare(compiler_settings(), public_reads=True)
    print(f"directory_prepare exited with {status}", file=sys.stderr, flush=True)
    return status


def main():
    prepare_controllers()
    private_dir(Path("/run/registry-keys"), WRITER)
    private_dir(CHECK_IMAGES, WRITER)
    private_dir(STAGE, WRITER)
    signer("log", "REGISTRY_LOG_DER")
    signer("status", "REGISTRY_STATUS_DER")
    compiler = compiler_settings()
    services = {}
    try:
        services["front"] = launch_front()
        services["writer"] = launch("writer", WRITER, compiler,
                                    {k: os.environ[k] for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY")})
        services["cloudflared"] = launch_tunnel()
    except (OSError, KeyError, RuntimeError) as error:
        print(f"cannot start Registry services: {error}", file=sys.stderr, flush=True)
        for service in services.values():
            terminate(service)
        return 1
    restart_discovery = None
    try:
        wait_for_writer(json.loads(CONFIG.read_text())["writer_port"])
        status = prepare(compiler, public_reads=False)
        if status != 0:
            # Discovery replays whatever the projection lacks.
            print(f"directory_prepare exited with {status}", file=sys.stderr, flush=True)
        host_settings = Path("/etc/hirsel/host.hcfg")
        discovery = compiler + (
            [f"--hirsel-registry-host-settings={host_settings}"] if host_settings.exists() else []
        )
        def start_discovery():
            return launch("discovery", DISCOVERY, discovery)

        restart_discovery = start_discovery
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"discovery unavailable: {error}", file=sys.stderr, flush=True)

    return supervise(services, restart_discovery)


def terminate(service):
    # The launcher and its child share this service's process group.
    try:
        os.killpg(service.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass


def supervise(services, start_discovery):
    stopping = False

    def stop(*_):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    restart_at = time.monotonic() if start_discovery else None
    started_at = None
    failures = 0

    def retry(now):
        nonlocal failures, restart_at
        if failures == len(DISCOVERY_RESTART_DELAYS):
            print("discovery restart budget exhausted", file=sys.stderr, flush=True)
            return False
        delay = DISCOVERY_RESTART_DELAYS[failures]
        failures += 1
        restart_at = now + delay
        print(f"discovery restarting in {delay}s", file=sys.stderr, flush=True)
        return True

    try:
        while not stopping:
            try:
                pid, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                return 1
            now = time.monotonic()
            if pid:
                name = next((name for name, p in services.items() if p.pid == pid), None)
                if name is None:
                    continue
                service = services.pop(name)
                service.returncode = os.waitstatus_to_exitcode(status)
                print(f"{name} exited with {service.returncode}", file=sys.stderr, flush=True)
                terminate(service)
                if name != "discovery":
                    return 1
                if now - started_at >= DISCOVERY_STABLE_SECONDS:
                    failures = 0
                if not retry(now):
                    return 1
                continue
            if restart_at is not None and now >= restart_at:
                restart_at = None
                try:
                    services["discovery"] = start_discovery()
                    started_at = time.monotonic()
                except (OSError, ValueError, subprocess.CalledProcessError) as error:
                    print(f"cannot start discovery: {error}", file=sys.stderr, flush=True)
                    if not retry(now):
                        return 1
                continue
            time.sleep(1)
        return 0
    finally:
        for service in services.values():
            terminate(service)


if __name__ == "__main__":
    if sys.argv[1:] == ["release"]:
        sys.exit(release())
    if sys.argv[1:]:
        sys.exit("usage: start.py [release]")
    sys.exit(main())
