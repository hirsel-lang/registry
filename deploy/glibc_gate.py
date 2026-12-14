#!/usr/bin/env python3
"""Refuse an image whose own loader cannot run a shipped executable or library.

Runs as a Dockerfile step, so the glibc it checks against is the image's own. The writer
starts the compiler worker (/opt/hirsel/hirsel and its libexec, bin and lib files) only on
a publish, so a toolchain linked against a newer glibc than the image ships would boot,
serve every read and pass readiness, then fail its first publish check. This step fails
the image build instead.

Every ELF file for this machine under the given roots goes through `ldd -r`. Any missing
library, symbol version (`version `GLIBC_2.NN' not found`) or symbol fails the build.
`link/` holds the toolchain's link-only glibc floor stubs and other targets' loaders; they
are linker inputs, never executed here, so they are skipped.

Usage: glibc_gate.py ROOT...
"""

import os
from pathlib import Path
import platform
import subprocess
import sys

MACHINES = {'x86_64': 62, 'aarch64': 183}
SKIP = {'link'}


def elf_machine(path):
    """e_machine of a little-endian ELF executable or shared object, or None otherwise."""
    try:
        with open(path, 'rb') as f:
            header = f.read(20)
    except OSError:
        return None
    if len(header) < 20 or header[:4] != b'\x7fELF' or header[5] != 1:
        return None
    if int.from_bytes(header[16:18], 'little') not in (2, 3):  # ET_EXEC, ET_DYN
        return None
    return int.from_bytes(header[18:20], 'little')


def candidates(root):
    for directory, dirs, files in os.walk(root):
        if Path(directory) == Path(root):
            dirs[:] = [d for d in dirs if d not in SKIP]
        for name in files:
            path = Path(directory, name)
            if not path.is_symlink() and path.is_file():
                yield path


def main(roots):
    machine = MACHINES[platform.machine()]
    libc = os.confstr('CS_GNU_LIBC_VERSION')
    checked, failed = 0, []
    for root in roots:
        for path in candidates(root):
            if elf_machine(path) != machine:
                continue
            checked += 1
            result = subprocess.run(['ldd', '-r', str(path)], capture_output=True, text=True)
            text = result.stdout + result.stderr
            if 'not a dynamic executable' in text or 'statically linked' in text:
                continue
            problems = [line.strip() for line in text.splitlines()
                        if 'not found' in line or 'undefined symbol' in line]
            if result.returncode != 0 or problems:
                failed.append((path, problems or [text.strip()]))
    for path, problems in failed:
        print(f'glibc gate: {path} does not run on {libc}:', file=sys.stderr)
        for problem in problems[:8]:
            print(f'  {problem}', file=sys.stderr)
    if failed or not checked:
        print(f'glibc gate: {len(failed)} of {checked} ELF files refused', file=sys.stderr)
        return 1
    print(f'glibc gate: {checked} ELF files run on {libc}')
    return 0


if __name__ == '__main__':
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1:]))
