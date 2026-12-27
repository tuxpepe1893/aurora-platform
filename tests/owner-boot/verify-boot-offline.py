#!/usr/bin/python3
# SPDX-License-Identifier: MIT
"""Exercise J715 signing and trial handling in disposable trees.
Pass --efi-guest to boot only the signed UKI under isolated ARM64 firmware.

Pass --packages with an extracted RPM root to generate all test keys, or
pass a directory with a matched test-only offline-test.key, offline-test.pub,
enforcing aura.bin and u-boot-nodtb.bin. Uses the running Fedora release's
public arm64 kernel and DTB, the package's raw Stage 1 binaries and a dummy
initrd. Pass --dtb to substitute a freshly built J715 device tree. No private keys from the system installation are used.
"""
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch
import argparse
import gzip
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import efi_guest

PLATFORM = Path(__file__).resolve().parents[2]
SOURCES = PLATFORM.parent
sys.path.insert(0, str(SOURCES / 'fedora-aurora/packages/update-aura'))
sys.path.insert(0, str(SOURCES / 'aurora-installer/tools/upgrade'))
import aurora_esp_check as installer


def fields(directory, **values):
    directory.mkdir(exist_ok=True, parents=True)
    for name, value in values.items():
        (directory / name).write_bytes(value.encode() + b'\0')


TEMPLATE = 'usr/lib/aurora-boot/aura-owner-template.bin'
PUBLIC = 'var/lib/aurora/secboot/keys/stage2.pub'


def signer_path(packages):
    owner = Path('usr/share/aura/tools/owner_secboot_sign.py')
    if (packages / owner).is_symlink():
        raise ValueError('expected a regular owner signing tool')
    return owner if (packages / owner).exists() else owner.with_name('secboot_sign.py')


def prepare(work, fixtures, release, packages, kernel, guest, verity, modules_root):
    runner = PLATFORM
    if packages:
        runner = work / 'runner'
        (runner / 'tests').mkdir(parents=True)
        (runner / 'secboot').mkdir()
        shutil.copy2(PLATFORM / 'tests/secboot-roundtrip', runner / 'tests')
        shutil.copy2(packages / 'usr/bin/aurora-secboot', runner / 'secboot')
        shutil.copy2(packages / 'etc/aurora/secboot.conf', runner / 'secboot')

    root = efi_guest.roundtrip(runner, work, release, kernel, guest, verity, modules_root)
    if packages:
        fixtures.mkdir()
        shutil.copytree(packages / 'usr/share/aura', root / 'usr/share/aura')
        (root / 'usr/share/aurora').mkdir()
        shutil.copy2(packages / 'usr/share/aurora/stage2-sign-hook', root / 'usr/share/aurora')
        shutil.copyfile(root / PUBLIC, fixtures / 'offline-test.pub')
        shutil.copy2(packages / 'usr/lib/aurora-boot/u-boot-nodtb.bin', fixtures)
        subprocess.run([sys.executable, '-I', packages / signer_path(packages), 'fill-stage2-key',
                        '--pub', root / PUBLIC, packages / TEMPLATE, fixtures / 'aura.bin'], check=True)
    else:
        for ext in ('key', 'pub'):
            shutil.copy2(fixtures / f'offline-test.{ext}', root / f'var/lib/aurora/secboot/keys/stage2.{ext}')
        packaged = root / 'usr/share/aura'
        (packaged / 'stage1').mkdir(parents=True)
        for name in ('aura-raw.bin', 'aura-secure-raw.bin'):
            shutil.copyfile(Path('/usr/share/aura/stage1') / name, packaged / 'stage1' / name)
        (packaged / 'tools').symlink_to(SOURCES / 'aura/tools')
        (root / 'usr/share/aurora').mkdir()
        (root / 'usr/share/aurora/stage2-sign-hook').touch()
    with (root / 'etc/aurora/secboot.conf').open('a') as stream:
        stream.write('\nESP=/boot/efi\n')
    return root, str(runner / 'secboot/aurora-secboot')


def check_runtime_verifier(library, public, image, body, offset):
    """Use the production Rust entry point called by the two C firmware stages."""
    import ctypes as c
    verify = c.CDLL(str(library.resolve())).aura_secboot_verify
    verify.argtypes = (c.c_char_p, c.c_size_t, c.c_char_p, c.c_size_t, c.c_char_p,
                       c.c_uint32, c.c_uint32, c.c_void_p, c.POINTER(c.c_uint32), c.c_void_p)
    verify.restype = c.c_uint32
    assert len(public) == 32
    for form, record, covered in [(2, image[len(body):-16], body),
                                  (1, body[offset:offset + 4096], body[offset + 4096:])]:
        assert len(record) == 4096 and record[:8] == b'aura_sig'
        digest, kid, version = c.create_string_buffer(32), c.create_string_buffer(8), c.c_uint32()
        def check(blob, floor=1):
            return verify(record[12:], len(record) - 12, blob, len(blob), public,
                          floor, form, digest, c.byref(version), kid)
        assert check(covered) == 0
        assert digest.raw == hashlib.sha256(covered).digest() and version.value == 1
        assert kid.raw == hashlib.sha256(public).digest()[:8]
        assert check(covered, floor=2) != 0
        assert check(covered[:-1] + bytes([covered[-1] ^ 1])) != 0
    print('Production Rust verifier checked both records, changed bytes and rollback floors')


def post_commit_checks(case, wrapper, root, output):
    """Use the actual Fedora receipt, ledger and rotated pair. Simulate only the live system evidence."""
    shutil.copytree(case.ctxr.parent, root / 'boot/efi/m1n1', dirs_exist_ok=True)
    shutil.copytree(case.root / 'proc', root / 'proc', dirs_exist_ok=True)
    attempt = case.attempt(output)
    (root / 'var/lib/aurora-stage2/attempts').mkdir(parents=True)
    shutil.copy2(attempt, root / 'var/lib/aurora-stage2/attempts')
    uuid = (root / 'proc/device-tree/chosen/aurora,efi-system-partition').read_text().rstrip('\0')
    link = root / 'dev/disk/by-partuuid' / uuid
    link.parent.mkdir(parents=True, exist_ok=True)
    link.touch()
    (root / 'proc/self').mkdir(exist_ok=True)
    (root / 'proc/self/mountinfo').write_text(f'1 2 3:4 / /boot/efi rw - vfat /dev/disk/by-partuuid/{uuid} rw\n')
    efi = root / 'sys/firmware/efi/efivars'
    efi.mkdir(parents=True)
    for var, value in (('SecureBoot', 1), ('SetupMode', 0)):
        (efi / f'{var}-8be4df61-93ca-11d2-aa0d-00e098032b8c').write_bytes(bytes(4) + bytes([value]))
    security = root / 'sys/kernel/security'
    security.mkdir(parents=True)
    (security / 'lockdown').write_text('none [integrity] confidentiality\n')
    chain = root / 'sys/firmware/aurora/boot_security'
    chain.mkdir(parents=True)
    (chain / 'state').write_text('verified\n')
    for advisory, code in ((1, 1), (0, 0)):
        (chain / 'advisory').write_text(f'{advisory}\n')
        check = subprocess.run([wrapper, 'stage2', 'preflight', '--json'], capture_output=True, text=True)
        assert check.returncode == code, check.stdout + check.stderr
        report = json.loads(check.stdout)
        assert report['committed'] and report['sep_chain_eligible'] == (advisory == 0)
        assert all(report[role]['payloads_enforced'] for role in ('active', 'fallback'))
    print('Post-commit preflight verified the rotated pair and rejected simulated advisory SEP evidence.')


def verify_image(root, fixtures, packages, pub, output, seeded, dtb, rust_library, role):
    trusted_uboot = root / f'{role}-uboot.bin'
    trusted_uboot.write_bytes(seeded)
    head = (fixtures / 'aura.bin').resolve()
    aura = root / 'usr/share/aura' if packages else SOURCES / 'aura'
    owner = installer.OwnerVerification.load(aura, (fixtures / 'offline-test.pub').resolve(),
                                             head, trusted_uboot, 1)
    inspected = installer.inspect_stage2_bytes(output, owner=owner)
    assert not installer.evaluate_summary(inspected, expected_board='j715',
                                          installed_uboot=trusted_uboot, installed_aura=head)
    assert inspected.owner_security_version == 1
    if rust_library:
        body = bootchain.loaded_body(output)
        offset = head.stat().st_size
        check_runtime_verifier(rust_library, pub, output, body, offset)
    assert bootchain.stage2_dtbs(output) == [dtb]
    print('Installer independently verified owner signatures, trusted binaries and J715 board')


def compose_previous(case, update, payload, previous_uboot, seed):
    """Recompose the same payload with just the U-Boot input replaced."""
    start, end, candidate = update.uboot_member
    path = case.root / 'usr/lib/aurora-boot/u-boot-nodtb.bin'
    assert path.read_bytes() == candidate
    try:
        path.write_bytes(previous_uboot)
        before = bootchain.Update(case.root, case.env)
        _, _, _, prior = before.plan()
        assert prior == payload[:start] + gzip.compress(previous_uboot, mtime=0) + payload[end:]
        previous = before.sign(prior)
        assert previous == before.sign(prior)
    finally:
        path.write_bytes(candidate)
    previous_seeded = bootchain.seeded_uboot(previous_uboot, seed)
    assert bootchain.stage2_uboot(previous) == previous_seeded
    assert before.uboot_minimum_hold(previous, case.ctxr) is None
    return previous, previous_seeded


def check_guard(case, pending):
    """Intercept the Fedora guard's reboot request in the disposable trial."""
    # The real guard prints that it is rebooting. Keep that out of simulated results.
    with patch.object(bootchain, 'subprocess', autospec=True) as commands, redirect_stdout(io.StringIO()):
        bootchain.Update(case.root, case.env).guard()
        if pending:
            commands.run.assert_called_once_with(['systemctl', '--no-block', 'reboot'], check=True)
        else:
            commands.run.assert_not_called()


def exercise(case, root, fixtures, release, custom_dtb, rust_library, packages, cli, post_commit,
             previous_uboot=None):
    wrapper = case.signer(f'import os, sys\nos.execv({cli!r}, [{cli!r}, "--root", {str(root)!r}, *sys.argv[1:]])\n')
    case.ctxr_setup()  # Fake partition, pin capability, mocked ESP and device probes.
    case.put('/proc/device-tree/compatible', b'apple,j715\0apple,t8132\0apple,arm-platform\0')
    chosen = case.root / 'proc/device-tree/chosen'
    (chosen / 'aurora,measure-0').unlink()
    for prop in ('aura,stage1-version', 'aurora,aura-stage1-version', 'asahi,m1n1-stage1-version'):
        (chosen / prop).write_bytes(b'1.0.0b23\0')
    (chosen / 'aurora,efi-system-partition').write_bytes(b'5a3c8f1e-2b4d-4c6e-8f00-1234567890ab\0')
    case.put('/etc/aura.conf', b'display=auto\n')
    dtb_path = custom_dtb or Path('/usr/lib/modules') / release / 'dtb/apple/t8132-j715.dtb'
    dtb = dtb_path.read_bytes()
    case.put('/usr/lib/modules/7.3/dtb/apple/t8132-j715.dtb', dtb)
    modules = case.root / 'usr/lib/modules'
    (modules / '7.3').rename(modules / release)
    for name in ('aura.bin', 'u-boot-nodtb.bin'):
        case.put('/usr/lib/aurora-boot/' + name, (fixtures / name).read_bytes())
    if packages:
        empty_head = (packages / TEMPLATE).read_bytes()
        case.put('/' + TEMPLATE, empty_head)
        case.put('/' + str(signer_path(packages)), (packages / signer_path(packages)).read_bytes())
        case.put('/' + PUBLIC, (root / PUBLIC).read_bytes())
        case.env.update(AURA='/' + TEMPLATE, AURA_OWNER_PUBLIC_KEY='/' + PUBLIC)
    summary = chosen / 'aurora,boot-security'
    stage1 = summary / 'measurement@0'
    fields(stage1, stage='stage1', policy='enforce', component='next-stage', verdict='verified')
    pub = (root / 'var/lib/aurora/secboot/keys/stage2.pub').read_bytes()
    (stage1 / 'key-id').write_bytes(hashlib.sha256(pub).digest()[:8])
    (stage1 / 'security-version').write_bytes((1).to_bytes(4, 'big'))
    (stage1 / 'sha256').write_bytes(hashlib.sha256(case.ctxr.read_bytes()).digest())
    shutil.copytree(case.root / 'proc', root / 'proc', dirs_exist_ok=True)
    loader = root / 'boot/efi/EFI/BOOT/BOOTAA64.EFI'
    uki = next((root / 'boot/efi/EFI/Linux').glob('*.efi'))
    shutil.copyfile(uki, loader)
    update = bootchain.Update(case.root, case.env)
    _, _, _, payload = update.plan()
    if packages:
        assert payload.startswith((fixtures / 'aura.bin').read_bytes())
        assert empty_head == (case.root / TEMPLATE).read_bytes()
        assert bootchain.STAGE2_POLICY + bytes(32) in empty_head
        assert bootchain.STAGE2_POLICY + pub in payload
        print('Provisioned the packaged Stage 2 copy without changing the empty template')
    target, original = root / 'strict-stage2', root / 'strict-stage2-src'
    original.write_bytes(payload)
    hook = [wrapper, 'stage2', 'hook', '--require-payloads', original, target]
    subprocess.run(hook, check=True)
    subprocess.run([wrapper, 'stage2', 'verify', '--require-payloads', '--path', target], check=True)
    first = target.read_bytes()
    # Enforcing images must be recomposed from the unsigned payload, never re-signed in place.
    refused = subprocess.run([wrapper, 'stage2', 'sign', '--path', target], capture_output=True, text=True)
    assert refused.returncode == 1, refused
    assert refused.stderr.strip() == ('aurora-secboot: an enforcing Stage 2 needs a payload-aware updater '
                                      'and stage2 hook --require-payloads.'), refused.stderr
    assert first == target.read_bytes()
    assert original.read_bytes() == payload
    target.unlink()
    subprocess.run(hook, check=True)
    assert first == target.read_bytes()
    output = update.sign(payload)
    assert output == first and output != payload
    start, end, candidate = update.uboot_member
    seed = (root / 'ubootefi.var').read_bytes()
    seeded = bootchain.seeded_uboot(candidate, seed)
    expected = payload[:start] + gzip.compress(seeded, mtime=0) + payload[end:]
    body = bootchain.loaded_body(output)
    offset = (fixtures / 'aura.bin').stat().st_size
    assert body[:offset] + body[offset + 4096:] == expected
    assert output == update.sign(payload)
    print('Fedora verified a reproducible dual-signed Stage 2 of', len(output), 'bytes')
    verify_image(root, fixtures, packages, pub, output, seeded, dtb, rust_library, 'trusted')
    print('Test DTB sha256', hashlib.sha256(dtb).hexdigest())
    shutil.copyfile(root / 'stranger.efi', loader)
    try:
        update.sign(payload)
    except bootchain.Refused as error:
        assert 'must be a UKI' in str(error), str(error)
    else:
        raise AssertionError('mismatched UKI accepted')
    shutil.copyfile(uki, loader)
    case.put('/esp/EFI/BOOT/BOOTAA64.EFI', loader.read_bytes())
    previous = case.ctxr.read_bytes()
    if post_commit:
        if previous_uboot is None:
            previous = update.sign(payload + b'chosen.offline-test=previous\n')
        else:
            previous, prior_seeded = compose_previous(case, update, payload, previous_uboot, seed)
            assert previous != output and prior_seeded != seeded
            assert bootchain.stage2_uboot(output) == seeded
            assert update.uboot_minimum_hold(output, case.ctxr) is None
            verify_image(root, fixtures, packages, pub, previous, prior_seeded, dtb, rust_library, 'previous')
        case.ctxr.write_bytes(previous)
        (stage1 / 'sha256').write_bytes(hashlib.sha256(bootchain.loaded_body(previous)).digest())
    case.apply()
    assert case.marker.read_bytes() == b'armed\nm1n1/boot-ctxr.bin.next\n'
    assert case.candidate.read_bytes() == output
    receipt = json.loads(case.candidate.with_suffix('.next.json').read_text())
    assert receipt['sha256'] == hashlib.sha256(output).hexdigest()
    assert receipt['dtb_offset'] == offset + 4096
    assert case.ctxr.read_bytes() == previous
    case.marker.write_bytes(b'spent\nm1n1/boot-ctxr.bin.next\n')
    (chosen / 'aurora,trial').write_bytes(b'm1n1/boot-ctxr.bin.next\0')
    case.put('/proc/sys/kernel/osrelease', release.encode() + b'\n')
    case.sane()
    measures = [('stage2', 'dtb', dtb), ('stage2', 'kernel', seeded),
                ('stage2', 'payloads', body[offset + 4096:]), ('u-boot', 'efi-image', loader.read_bytes())]
    for idx, (stage, component, data) in enumerate(measures, 1):
        entry = summary / f'measurement@{idx}'
        fields(entry, stage=stage, policy='enforce', component=component, verdict='verified')
        (entry / 'sha256').write_bytes(hashlib.sha256(data).digest())
        if component == 'payloads':
            for field in ('key-id', 'security-version'):
                shutil.copyfile(stage1 / field, entry / field)
    fields(summary, stage='stage2', flavour='secure', state='verified', policy='enforce',
           **{'stage1-flavour': 'secure', 'uefi-secure-boot': 'enforcing'})
    case.assert_ctxr_unchanged(case.commit)  # stale Stage 1 digest
    if previous_uboot is not None:
        check_guard(case, pending=True)
        assert case.ctxr.read_bytes() == previous and case.candidate.read_bytes() == output
        assert case.marker.read_bytes() == b'spent\nm1n1/boot-ctxr.bin.next\n'
        print('Mock guard requested fallback after stale evidence and preserved the signed image')
    (stage1 / 'sha256').write_bytes(hashlib.sha256(body).digest())
    for prop, value in (('flavour', b'dev\0'), ('state', b'partial\0'), ('uefi-secure-boot', b'off\0'),
                        ('measurement@1/sha256', b'T' * 32), ('measurement@2/sha256', b'U' * 32),
                        ('measurement@3/sha256', b'P' * 32), ('measurement@4/sha256', b'E' * 32),
                        ('measurement@4/verdict', b'measured\0')):
        path = summary / prop
        before = path.read_bytes()
        path.write_bytes(value)
        case.assert_ctxr_unchanged(case.commit)
        path.write_bytes(before)
    fields(stage1, policy='audit')
    fields(summary, state='partial')
    update.verify_enforcing_trial(output)
    fields(stage1, policy='enforce')
    fields(summary, state='verified')
    case.commit()
    assert case.ctxr.read_bytes() == output
    assert case.ctxr.with_suffix('.bin.prev').read_bytes() == previous
    assert case.target.read_bytes() == b'GOOD-STAGE2'
    assert not case.marker.exists()
    if previous_uboot is not None:
        check_guard(case, pending=False)
        assert update.uboot_downgrade_hold(output, case.ctxr.with_suffix('.bin.prev')) is None
        assert 'is older than' in (update.uboot_downgrade_hold(previous, case.ctxr) or '')
        print('Guard idle after commit. Fedora accepted the upgrade and held the reverse update')
    print('Simulated CTXR commit preserved the fallback and refused incomplete measurements')
    # Feed the result to the matching stage1 preflight in the same private root.
    (root / 'boot/efi/m1n1').mkdir()
    shutil.copyfile(case.ctxr, root / 'boot/efi/m1n1/boot-ctxr.bin')
    for policy, state in (('audit', 'partial'), ('enforce', 'verified')):
        fields(stage1, policy=policy)
        fields(summary, state=state)
        shutil.copytree(summary, root / 'proc/device-tree/chosen/aurora,boot-security', dirs_exist_ok=True)
        check = subprocess.run([wrapper, 'stage1', 'build', '--enforce', '--require-payloads'],
                               capture_output=True, text=True)
        assert check.returncode == 0, check.stderr
        assert (root / 'boot/efi/aurora/stage1/stage1-enforce.macho').is_file()
    print('Both simulated audit and enforce preflights built a disposable Stage 1. No enrolment.')
    if post_commit:
        post_commit_checks(case, wrapper, root, output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('fixtures', type=Path, nargs='?')
    parser.add_argument('--packages', type=Path, help='private, extracted root of the five owner RPMs')
    parser.add_argument('--kernel', type=Path, help='arm64 kernel image, requires --release')
    parser.add_argument('--post-commit', action='store_true', help='also test stage2 preflight with a signed fallback')
    parser.add_argument('--previous-uboot', type=Path, metavar='FILE',
                        help='test a distinct older U-Boot with --packages, implies --post-commit')
    parser.add_argument('--modules-root', type=Path, help='extracted Fedora RPM root for a candidate verity boot')
    parser.add_argument('--release', help='kernel release matching --kernel')
    parser.add_argument('--efi-guest', action='store_true', help='also boot the UKI in isolated EDK II')
    parser.add_argument('--veritysetup', type=Path, help='also test a separate verified root in the EFI guest')
    efi_guest.add_options(parser)
    parser.add_argument('--dtb', type=Path)
    parser.add_argument('--rust-library', type=Path, help='host library from test-aura-verifier.sh')
    args = parser.parse_args()
    if os.getuid() == 0:
        parser.error('run the test as a regular user')
    if bool(args.fixtures) == bool(args.packages):
        parser.error('use a fixture directory or --packages')
    if args.previous_uboot:
        if not args.packages:
            parser.error('--previous-uboot requires --packages')
        if args.previous_uboot.is_symlink() or not args.previous_uboot.is_file():
            parser.error('--previous-uboot requires a regular binary file')
        args.post_commit = True
    if args.accelerator and not args.efi_guest:
        parser.error('--tcg and --kvm require --efi-guest')
    if args.efi_guest and not args.packages:
        parser.error('--efi-guest requires --packages')
    if args.veritysetup and not args.efi_guest:
        parser.error('--veritysetup requires --efi-guest')
    if args.modules_root and not (args.veritysetup and args.kernel):
        parser.error('--modules-root requires --veritysetup and --kernel')
    if args.veritysetup and args.kernel and not args.modules_root:
        parser.error('supply the matching --modules-root for an extracted kernel')
    if bool(args.kernel) != bool(args.release):
        parser.error('use --kernel and --release together')
    if args.release and (Path(args.release).name != args.release or args.release in ('.', '..')):
        parser.error('expected a plain release name')
    modules_root = args.modules_root.resolve() if args.modules_root else Path('/')
    if args.modules_root:
        modules = modules_root / 'usr/lib/modules' / args.release
        image = modules / 'vmlinuz'
        if (modules_root == Path('/') or not modules.resolve().is_relative_to(modules_root)
                or image.resolve() != args.kernel.resolve() or not image.is_file()
                or not image.resolve().is_relative_to(modules.resolve())
                or not (modules / 'modules.dep').is_file()):
            parser.error('use matching extracted vmlinuz and depmod index under a separate modules root')
        if not args.dtb:
            args.dtb = modules / 'dtb/apple/t8132-j715.dtb'
    if not __debug__:
        parser.error('assertions are needed for this test')
    with tempfile.TemporaryDirectory(prefix='aurora-offline-', dir='/tmp') as directory:
        work = Path(directory)
        os.environ.clear()
        os.environ.update(PATH='/usr/bin:/bin', HOME=directory, TMPDIR=directory, LANG='C.UTF-8')
        packages = args.packages.resolve() if args.packages else None
        if packages:
            if packages == Path('/'):
                parser.error('use a separate extracted package directory')
            os.environ['BOOTCHAIN_MODULE'] = str(packages / 'usr/libexec/aurora/bootchain.py')
        global bootchain
        from test_bootchain import TrialTests, bootchain
        previous_uboot = None
        if args.previous_uboot:
            previous_uboot = args.previous_uboot.read_bytes()
            candidate = (packages / 'usr/lib/aurora-boot/u-boot-nodtb.bin').read_bytes()
            prior = bootchain.uboot_source(previous_uboot)
            current = bootchain.uboot_source(candidate)
            if not prior or not current or not prior[1] or not current[1]:
                parser.error('both U-Boot images need a known source time and commit')
            same = prior[1].startswith(current[1]) or current[1].startswith(prior[1])
            if same or prior[0] >= current[0]:
                parser.error('--previous-uboot must be from a distinct, older commit')
            print('Offline U-Boot upgrade simulation from', prior[1], 'to', current[1])
        release = args.release or os.uname().release
        fixtures = work / 'trusted' if packages else args.fixtures.resolve()
        kernel = args.kernel.resolve() if args.kernel else Path('/boot/vmlinuz-' + release)
        verity = args.veritysetup.resolve() if args.veritysetup else None
        root, cli = prepare(work, fixtures, release, packages, kernel, args.efi_guest, verity, modules_root)
        tempfile.tempdir = str(root)
        case = TrialTests()
        case.setUp()
        try:
            exercise(case, root, fixtures, release, args.dtb, args.rust_library, packages, cli, args.post_commit,
                     previous_uboot)
            if args.efi_guest:
                efi_guest.boot(root, release, args.firmware_tools, args.accelerator or 'kvm')
        finally:
            case.doCleanups()


if __name__ == '__main__':
    main()
