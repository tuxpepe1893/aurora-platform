#!/usr/bin/python3
# SPDX-License-Identifier: MIT
"""Boot a signed UKI and a disposable dm-verity root in an AArch64 EFI guest."""
from pathlib import Path
import argparse
import os
import shutil
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import efi_guest

PLATFORM = Path(__file__).resolve().parents[2]


def prepare(work, release, kernel, verity, modules_root):
    root = efi_guest.roundtrip(PLATFORM, work, release, kernel, True, verity, modules_root)
    loader = root / 'boot/efi/EFI/BOOT/BOOTAA64.EFI'
    uki, = (root / 'boot/efi/EFI/Linux').glob('*.efi')
    shutil.copyfile(uki, loader)
    return root


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    efi_guest.add_options(parser)
    parser.add_argument('--veritysetup', type=Path, default=Path('/usr/bin/veritysetup'))
    parser.add_argument('--retirement', action='store_true',
                        help='exercise signed UKI retirement in a persistent virtual firmware store')
    parser.add_argument('--efitools-dir', type=Path, default=Path('/usr/bin'),
                        help='directory with sign-efi-sig-list and the guest efi-updatevar')
    parser.add_argument('--modules-root', type=Path, help='directory with extracted kernel and modules')
    parser.add_argument('--release', help='kernel release under the extracted modules directory')
    args = parser.parse_args()
    if os.getuid() == 0:
        parser.error('run the test as a regular user')
    if bool(args.modules_root) != bool(args.release):
        parser.error('supply --modules-root and --release together')
    release = args.release or os.uname().release
    if '/' in release or release.startswith('.'):
        parser.error('invalid kernel release')
    modules_root = args.modules_root.resolve() if args.modules_root else Path('/')
    modules = modules_root / 'usr/lib/modules' / release
    kernel = modules / 'vmlinuz'
    if ((args.modules_root and modules_root == Path('/'))
            or not modules.resolve().is_relative_to(modules_root)
            or not kernel.resolve().is_relative_to(modules.resolve())
            or not kernel.is_file() or not (modules / 'modules.dep').is_file()):
        parser.error('use matching vmlinuz and depmod index under the modules directory')
    if not __debug__:
        parser.error('assertions are needed for this test')
    with tempfile.TemporaryDirectory(prefix='aurora-offline-', dir='/tmp') as directory:
        work = Path(directory)
        os.environ.clear()
        os.environ.update(PATH='/usr/bin:/bin', HOME=directory, TMPDIR=directory, LANG='C.UTF-8')
        root = prepare(work, release, kernel, args.veritysetup.resolve(), modules_root)
        retirement = (args.veritysetup.resolve(), args.efitools_dir.resolve()) if args.retirement else None
        efi_guest.boot(root, release, args.firmware_tools, args.accelerator or 'tcg', retirement=retirement)


if __name__ == '__main__':
    main()
