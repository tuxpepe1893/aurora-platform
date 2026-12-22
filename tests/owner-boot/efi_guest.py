# SPDX-License-Identifier: MIT
"""Shared disposable EFI guest setup for the standalone and owner RPM checks."""
from pathlib import Path
import shutil
import subprocess


def add_options(parser):
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--tcg', dest='accelerator', action='store_const', const='tcg',
                       help='use QEMU software emulation')
    group.add_argument('--kvm', dest='accelerator', action='store_const', const='kvm',
                       help='use KVM on an AArch64 host')
    parser.add_argument('--firmware-tools', type=Path, help='optional extracted python3-virt-firmware RPM root')


def roundtrip(runner, work, release, kernel, guest, verity, modules_root):
    initrd = work / 'test.initrd'
    if guest:
        payload = work / 'guest-initrd'
        for name in ('dev', 'proc', 'sys', 'run', 'etc', 'tmp', 'usr/lib', 'usr/lib64', 'usr/bin', 'usr/sbin'):
            (payload / name).mkdir(parents=True)
        for name in ('bin', 'sbin', 'lib', 'lib64'):
            (payload / name).symlink_to('usr/' + name)
        (payload / 'etc/mtab').symlink_to('/proc/self/mounts')
        subprocess.run(['/usr/lib/dracut/dracut-install', '-D', payload, '-l', '-a',
                        'bash', 'mount', 'grep', 'od', 'uname', 'systemctl'], check=True)
        shutil.copyfile(Path(__file__).with_name('efi-guest-init'), payload / 'init')
        (payload / 'init').chmod(0o755)
        if verity:
            helper = Path(__file__).with_name('make-verified-root.sh')
            subprocess.run(['bash', helper, payload, verity, release, modules_root], check=True)
        files = subprocess.check_output(['find', '.', '-print0'], cwd=payload)
        with initrd.open('wb') as out:
            subprocess.run(['cpio', '--null', '-o', '--format=newc'], input=files,
                           cwd=payload, stdout=out, check=True)
    else:
        with initrd.open('wb') as out:
            subprocess.run(['cpio', '-o', '--format=newc'], input=b'', stdout=out, check=True)
    command = [runner / 'tests/secboot-roundtrip', kernel, initrd, release, work / 'roundtrip']
    if guest:
        command.append('--efi-guest')
    if verity:
        digest = (work / 'system.hash').read_text().strip()
        if not digest:
            raise ValueError('missing guest root digest')
        command.append(digest)
    subprocess.run(command, check=True)
    return work / 'roundtrip/root'


def boot(root, release, firmware_tools, accelerator, *, retirement=None):
    command = ['bash', Path(__file__).with_name('test-efi-guest.sh'), '--' + accelerator]
    if retirement:
        command.extend(['--retirement', *retirement])
    command.extend([root, release])
    if firmware_tools:
        command.append(firmware_tools.resolve())
    subprocess.run(command, check=True)
