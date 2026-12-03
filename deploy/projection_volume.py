"""Create the discovery filesystem as a loop image on the Machine's root filesystem."""
import os
import subprocess

# Measured on format 21: binding the 448,655,360 B generation's schema requested
# 802,599,366 resident bytes (1.79 per generation byte), and a share of 1,020,702,720 B
# (a 1 GiB image) funded 802,599,325 (78.6 percent of the share).
RESIDENT_PER_GENERATION = (9, 5)
RESIDENT_PER_SHARE = (78, 100)
# ext4 keeps 4 to 5 percent of a 1 to 4 GiB image for inode tables and the journal.
EXT4_DATA = (95, 100)
# `snapshot_length` currently reports the zstd-compressed snapshot byte length
# (directory_snapshot.Pointer.length) rather than uncompressed generation bytes.
# Expand conservatively until Pointer carries uncompressed generation bytes directly.
ZSTD_EXPANSION = 8
# The generation may double before the bind is refused.
MARGIN = 2
MIN_BYTES = 2 << 30
# Fly's root filesystem is 8 GB. The image takes at most half, leaving the rest for the
# image layers and service working directories. With no snapshot the generation's size
# is unknown, so a cold replay gets the whole allowance.
MAX_BYTES = 4 << 30
ALIGN = 256 << 20


def scale(value, ratio):
    numerator, denominator = ratio
    return -(-value * numerator // denominator)


def _image_for_generation(generation_bytes, *, margin):
    resident = scale(generation_bytes, RESIDENT_PER_GENERATION) * margin
    share = scale(resident, (RESIDENT_PER_SHARE[1], RESIDENT_PER_SHARE[0]))
    return scale(share, (EXT4_DATA[1], EXT4_DATA[0]))


def image_bytes(snapshot):
    """Size the image for a generation whose compressed snapshot is this many bytes, 0 for none.

    `snapshot_length` reports zstd-compressed snapshot bytes until
    `directory_snapshot.Pointer` carries uncompressed generation bytes. The Store
    writer's share is the mounted filesystem's size, and its resident ceiling is a
    fraction of that share.
    """
    if snapshot < 0:
        raise ValueError(f"snapshot size must be non-negative, got {snapshot}")
    if snapshot == 0:
        return MAX_BYTES
    # Even an incompressible 1:1 snapshot with no growth margin cannot fit past MAX_BYTES.
    minimum = _image_for_generation(snapshot, margin=1)
    if minimum > MAX_BYTES:
        raise OSError(
            f"a {snapshot} B compressed snapshot needs at least a {minimum} B image, "
            "over the root filesystem allowance"
        )
    estimated = _image_for_generation(snapshot * ZSTD_EXPANSION, margin=MARGIN)
    aligned = -(-estimated // ALIGN) * ALIGN
    return min(MAX_BYTES, max(MIN_BYTES, aligned))


def provision(image, target, uid, size):
    # A fresh, fully reserved ext4 image is the Directory's ceiling: Store files, the
    # journal and compaction fail inside it instead of filling the root filesystem.
    # The root filesystem resets on every boot, so nothing is reopened or resized.
    parent = image.parent
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = parent.stat()
    if info.st_uid != 0 or info.st_mode & 0o022:
        raise OSError("projection image directory must be controlled by root")
    if target.is_symlink() or target.is_mount():
        raise ValueError(f"unexpected projection mount at {target}")
    target.mkdir(mode=0o700, parents=True, exist_ok=True)
    image.unlink(missing_ok=True)
    with image.open("xb") as handle:
        image.chmod(0o600)
        os.posix_fallocate(handle.fileno(), 0, size)
        # Initialize inode tables and the journal now; lazy initialization after mount
        # would punch holes in the reservation through the loop device.
        subprocess.run(["mkfs.ext4", "-q", "-F", "-m", "0", "-E",
                        "nodiscard,lazy_itable_init=0,lazy_journal_init=0", str(image)],
                       check=True)
        # mkfs may punch holes when zeroing metadata on a regular file.
        os.posix_fallocate(handle.fileno(), 0, size)
    if image.stat().st_blocks * 512 < size:
        raise OSError("cannot reserve the projection image")
    subprocess.run(["mount", "-t", "ext4", "-o", "loop,nodev,nosuid,noexec,nodiscard,noinit_itable",
                    str(image), str(target)], check=True)
    os.chown(target, uid, uid)
    target.chmod(0o700)
