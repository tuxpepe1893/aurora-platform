# Offline owner boot checks on Fedora ARM64

Run these opt-in tests as a regular user. The integrated checks use five
extracted Aurora packages. The standalone guest needs only this Platform
checkout and the Fedora test dependencies listed below. Both use temporary
files under `/tmp` and disposable keys. They leave the live ESP, installed
packages and host firmware settings unchanged.
Only use trusted source trees, packages and kernels. The tests run their code.

## Inputs

Check out the matching `aurora-platform`, `fedora-aurora`, `aura` and
`aurora-installer` trees as siblings. Use a build of the Fedora test packages
with owner-template support and a payload-aware updater. The enforcing test
requires `stage2 hook --require-payloads` and checks that plain `stage2 sign`
refuses the signed image without changing it. It then repeats the strict hook
from the unsigned input and compares both outputs byte for byte. There is no
fallback to an older signing interface.

The following versions were tested together before this strict hook check

- aura and aura-owner-stage2 1.0.0~b23-6
- uboot-aurora 2026.07-34
- aurora-secboot 0.1.13-24 (0.1.13-23 for the earlier tests without preflight)
- update-aura 20261124-33

Extract only those five binary RPMs in a new directory using
`rpm2cpio` and `cpio -idm --no-absolute-filenames` as an ordinary user.
Do not execute installation scriptlets. Set `PKGROOT` to that directory.

Use the dependencies of the adjacent `secboot-roundtrip` test, the Fedora
systemd EFI stub, dtc, Python, cpio and an accessible ARM64 kernel and J715
device tree. Run from the Platform repository.

```sh
/usr/bin/python3 -B tests/owner-boot/verify-boot-offline.py --packages "$PKGROOT"
```

By default this reads the running kernel's public image and DTB and builds
a disposable UKI with an empty test initramfs. The updater test fixture
provides fake block devices and an ESP tree. The test verifies owner slot
provisioning, EFI seed handling, both signature records, the installer
handoff, candidate receipts, simulated commit and fallback. It checks
synthetic measurements and builds test Stage 1 objects without enrolling
them. The optional `--rust-library` takes a trusted native shared library
exporting Aura's production `aura_secboot_verify`.

Add `--post-commit` when testing an updated `aurora-secboot` that includes
`stage2 preflight`. This signs a separate fallback before arming the simulated
trial, checks the resulting rotated images, receipt and committed attempt,
and confirms that simulated advisory evidence blocks the check. The original
0.1.13-23 package lacks this command. The test never accesses a physical SEP.

## Standalone EFI and verified root guest

Run the following from the Platform checkout on Fedora AArch64. This
uses the local `aurora-secboot`, the installed public kernel image and
matching modules. It runs three boots with temporary UEFI variables and
a disposable dm-verity root. QEMU uses software emulation by default.
Pass `--kvm` to request hardware acceleration on a compatible host.

```sh
/usr/bin/python3 -B tests/owner-boot/verify-efi-guest.py
```

The guest and verified root dependencies below apply. Use
`--modules-root DIR --release VERSION` to test a verified, extracted kernel
and module tree. The standalone test selects the kernel under
`DIR/usr/lib/modules/VERSION/vmlinuz`. The `--firmware-tools` and
`--veritysetup` options also accept privately extracted dependencies.
The standalone test starts at EDK II and skips the package, Stage 2
and trial checks.

### Retiring a specific signed image in a disposable guest

Add `--retirement --efitools-dir /usr/bin` with Fedora's efitools installed,
or point the directory at its extracted binaries. Run as an unprivileged
user. Eight starts share a private EDK II variable store. The test boots the
original, replacement and recovery systems before a dedicated guest applies
a KEK-signed dbx update for the original PE image. The guest checks its
board, verified root and temporary platform key before the write. The host
checks the resulting trust databases and rejects unexpected changes.

The same original signed image must then fail to start. The replacement
must still boot, reject an incomplete system and leave recovery usable.
This exercises revocation of one known image under test keys. It does
not establish a hardware rollback counter or qualify production firmware.
The host firmware and its keys are outside the test.

## ARM64 continuous integration

The [owner-boot workflow](../../.github/workflows/owner-boot.yml) runs
the standalone EFI test when the signing tools, owner boot tests or workflow
change. It exercises the verified root, interrupted copy and other signer.
It skips the integrated package, desktop and rollback tests. The Fedora 45
container downloads and verifies matching Fedora kernel RPMs at build
time. It uses software emulation even when KVM is available.
The runner mounts the checkout read-only, disables container networking
and keeps the test keys, guest images and firmware variables in tmpfs.

Run these commands from the repository root on an ARM64 Docker host.

```sh
docker build -t owner-boot - < tests/owner-boot/Dockerfile
docker run --rm --read-only --network none --user 65534:65534 \
  --cap-drop ALL --security-opt no-new-privileges \
  --tmpfs /tmp:rw,nosuid,nodev,size=2g,mode=1777 \
  -v "$PWD:/src:ro" -w /src owner-boot
```

## Optional guest boot

The integrated `verify-boot-offline.py --efi-guest` path defaults to KVM,
also selectable with `--kvm`. Pass `--tcg` for software emulation without
KVM. Both modes need QEMU with the UEFI variable service (Fedora package
`qemu-device-uefi-vars`), Fedora EDK II qemuvars firmware,
python3-virt-firmware, mtools, dosfstools and dracut-install.
If python3-virt-firmware was extracted privately, add
`--firmware-tools` with that RPM's extraction directory. The test kernel
must support QEMU virt, PL011 console, EFI, efivarfs, initramfs, securityfs,
lockdown, module signatures and the kexec restriction.

```sh
/usr/bin/python3 -B tests/owner-boot/verify-boot-offline.py --packages "$PKGROOT" \
    --kernel "$BUILD/arch/arm64/boot/Image" --release "$(cat "$BUILD/include/config/kernel.release")" \
    --dtb "$BUILD/arch/arm64/boot/dts/apple/t8132-j715.dtb" --efi-guest
```

The guest uses its own QEMU virt device tree. The J715 tree is verified
in the offline Stage 2 path. The temporary FAT device and the VM variable
store are separate for each signer. Guest init checks the EFI SecureBoot
value, integrity lockdown, module signature enforcement and disabled
kexec loading. The second start must report an explicit firmware refusal
for a different signer. A timeout alone cannot pass that check.

The guest starts at EDK II. This does not boot Apple firmware, Aura or
the Apple U-Boot target, verify a production initramfs, or establish that
Recovery, Secure Enclave unlock or hardware rollback works on any Mac.

## Verified test root

The optional root test adds a separate read-only filesystem to the guest.
It needs the running Fedora AArch64 kernel's signed virtio-pci, dm-verity
and dependent modules, ext4 support, mkfs.ext4, veritysetup, dmsetup and
switch_root. Use a trusted veritysetup binary.
The example uses the installed command. An absolute path to a separately
extracted RPM binary works as well.

```sh
/usr/bin/python3 -B tests/owner-boot/verify-boot-offline.py --packages "$PKGROOT" \
    --efi-guest --veritysetup /usr/bin/veritysetup
```

This mode defaults to the installed image and matching modules. To test an
uninstalled update, verify the Fedora RPM signatures and extract the kernel
and modules together into an empty directory. Provide the usual lib symlink
to usr/lib and run depmod -b "$ROOT" "$RELEASE" on that extracted tree.
Append --release "$RELEASE" --modules-root "$ROOT" and
--kernel "$ROOT/usr/lib/modules/$RELEASE/vmlinuz" to the test. The guest
uses that release's J715 DTB for offline signing and its own virtual device
tree at boot. Module discovery stays inside the extracted tree.
It constructs a disposable 48 MiB ext4 filesystem and a separate hash tree
using regular files in the private test root. The signed UKI includes the
root digest in its command line. Its initramfs fixes the table parameters,
loads signed modules and resolves only the guest disks by serial. The host
does not create a loop device, mapping or mount.

The guest reads every protected block and requires a verified status before
mounting ext4 read-only. It switches to the filesystem and checks that its
own PID 1 started. A second start uses the same signed UKI and hash tree
with an incomplete filesystem of the same size. The test requires a dm-verity
corruption report and refusal before the mount. The separate EFI signer
refusal check still runs.

This small fixture does not migrate a writable Fedora install, verify the
user's files, provide an updater for two system slots or establish rollback
policy for deployment.

## Additional offline tests

The [minimal rollback tests](rollback/README.md) exercise signed root
selection and recovery. The [GNOME tests](desktop/README.md) repeat the
direct UKI trial with an encrypted home, an active Wayland session and
a separate same-owner publication rehearsal. The [storage test](state/README.md)
checks authenticated sector writes and recovery using disposable disks.

## First physical owner trial on the J715 (kernel 79)

A separate owner-key test on a 15-inch M4 MacBook Air (T8132, J715)
ran Fedora 45 with kernel `7.3.0-79.fc45.aurora.aarch64`. It used the
experimental packages above, including aurora-secboot 0.1.13-24. The
existing enforcing Stage 1, signed UKI and SEP audit policy stayed in
place. No distribution release keys were involved.

The original Stage 2 measured its payloads without enforcing them. A
single trial of the signed owner template committed the exact staged
digest. The kernel reported five verified measurements, enforcement at
Stage 1, Stage 2 and U-Boot, state `verified` and advisory `0`. The EFI
measurement was unchanged. Lockdown was in integrity mode, module
signatures were required and kexec loading was disabled. The fwupd
`Apple.BootChain` check passed after the restart.

The read-only `aurora-secboot stage2 preflight --json` check confirmed
the committed receipt, the active payload signature and the ability of
both U-Boot seeds to verify the installed UKI. Both images had security
version 1. The preflight still returned 1 because the preserved previous
image had only an outer signature. A verified current boot can coexist
with a fallback that lacks payload enforcement. Preserve the working
fallback and keep SEP in audit mode in this situation.

The encrypted Btrfs root remained writable. This run did not test a
physical fallback, strict SEP unlock, an authenticated root on the Mac,
Apple Recovery after disk changes or a second model.

## Follow-up on the same J715 (kernel 86)

Fedora 45 booted normally with kernel `7.3.0-86.fc45.aurora.aarch64`,
the distribution Aura b23.1 package and a separate enforcing owner
template. Both stored Stage 2 images now enforce payload verification
and trust the current signed UKI. The measured EFI image and device
tree matched the installed release. Stage 1, Stage 2 and U-Boot all
enforced verification with advisory zero. The kernel change reused
the committed Stage 2, so the original receipt was retained.

The early unlock policy required the verified chain. The system reached
the desktop without asking for the disk passphrase, and an independent
Secure Enclave token check passed. The encrypted root remained writable.
This was an owner-key boot on one Mac. The VM results above do not
qualify physical fallback, a verified root on hardware or migration.
