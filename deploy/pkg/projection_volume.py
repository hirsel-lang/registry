"""Provision the discovery filesystem on the dedicated Fly volume."""
import os
import shutil
import stat
import subprocess

MAX_BYTES = 1 << 30


def allocated(tree):
    info = tree.lstat()
    total = info.st_blocks * 512
    if stat.S_ISDIR(info.st_mode):
        for child in tree.iterdir():
            total += allocated(child)
    return total


def headroom(volume):
    fs = os.statvfs(volume)
    capacity = fs.f_blocks * fs.f_frsize
    available = fs.f_bavail * fs.f_frsize
    reserve = (capacity * 3 + 9) // 10
    if available < reserve:
        raise OSError("projection volume has less than 30 percent free")
    return capacity - reserve, available - reserve


def provision(volume, uid, maximum=MAX_BYTES):
    # The backing file lives outside the discovery grant. Reserve its entire
    # capacity before serving so compaction and journals share the same ceiling.
    if not volume.is_mount():
        raise ValueError(f"{volume} must be a mounted volume")
    parent = volume.stat()
    if parent.st_uid != 0 or parent.st_mode & 0o022:
        raise OSError("projection backing directory must be controlled by root")
    target = volume / "projection"
    target.mkdir(mode=0o700, exist_ok=True)
    if target.is_symlink() or target.is_mount():
        raise ValueError(f"unexpected projection mount at {target}")
    image = volume / "registry-search.ext4"
    stage = volume / ".registry-search.ext4.building"
    stage.unlink(missing_ok=True)
    allowance, spare = headroom(volume)
    limit = min(maximum, allowance) - allocated(target)
    if image.exists():
        info = image.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1:
            raise OSError("unexpected projection backing file")
        if info.st_size > limit:
            raise OSError("existing projection exceeds its budget")
        # The loop device turns the inner filesystem's zeroing writes into hole punches,
        # so restore the whole reservation before every mount and then verify it.
        with image.open("r+b") as handle:
            os.posix_fallocate(handle.fileno(), 0, info.st_size)
            os.fsync(handle.fileno())
        headroom(volume)
        if not info.st_size <= image.stat().st_blocks * 512 <= limit:
            raise OSError("cannot restore the complete projection reservation")
    else:
        # Leave room for allocation metadata on the outer filesystem.
        size = (min(limit, spare) - (1 << 20)) // 4096 * 4096
        if size < 16 << 20:
            raise OSError("insufficient free space for a discovery filesystem")
        try:
            with stage.open("xb") as handle:
                stage.chmod(0o600)
                os.posix_fallocate(handle.fileno(), 0, size)
                # Initialize inode tables and the journal now; lazy initialization
                # after mount would punch holes in the reservation through the loop device.
                subprocess.run(["mkfs.ext4", "-q", "-F", "-m", "0", "-E",
                                "nodiscard,lazy_itable_init=0,lazy_journal_init=0",
                                str(stage)], check=True)
                # mkfs may punch holes when zeroing metadata on a regular file.
                os.posix_fallocate(handle.fileno(), 0, size)
                os.fsync(handle.fileno())
            actual = stage.stat()
            headroom(volume)
            if not size <= actual.st_blocks * 512 <= limit:
                raise OSError("cannot fund the complete projection reservation")
            stage.rename(image)
        finally:
            stage.unlink(missing_ok=True)
        directory = os.open(volume, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    subprocess.run(["mount", "-t", "ext4", "-o", "loop,nodev,nosuid,noexec,nodiscard,noinit_itable",
                    str(image), str(target)], check=True)
    os.chown(target, uid, uid)
    target.chmod(0o700)


def install_prepared(target, prepared, uid):
    # Keep local commits on restart. Each format and schema has its own generation.
    generation, = prepared.iterdir()
    destination = target / generation.name
    if destination.is_dir():
        return
    stage = target / (".install-" + generation.name)
    if stage.exists():
        shutil.rmtree(stage)
    # cp preserves sparse Store files. Run it with the discovery service's access.
    try:
        subprocess.run(["cp", "-a", "--sparse=always", str(generation), str(stage)],
                       user=uid, group=uid, extra_groups=[], check=True)
        subprocess.run(["sync", "-f", str(stage)], check=True)
        stage.rename(destination)
        fd = os.open(target, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        if stage.exists():
            shutil.rmtree(stage)
