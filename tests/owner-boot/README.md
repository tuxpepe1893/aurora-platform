# Offline owner boot checks on Fedora ARM64

Run these opt-in tests as a regular user. They use an extracted set of five
Aurora packages, a temporary tree under `/tmp` and disposable keys. They do
not install software, use the live ESP or modify firmware settings on the host.
Only use trusted source trees, packages and kernels. The tests run their code.

## Inputs

Check out the matching `aurora-platform`, `fedora-aurora`, `aura` and
`aurora-installer` trees as siblings. Use a build of the Fedora test packages
with owner-template support. The components tested together are

- aura and aura-owner-stage2 1.0.0~b23-5
- uboot-aurora 2026.07-34
- aurora-secboot 0.1.13-22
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

## Optional guest boot

The guest test needs KVM on ARM64, QEMU with the UEFI variable service,
Fedora EDK II qemuvars firmware, python3-virt-firmware, mtools, dosfstools
and dracut-install. If python3-virt-firmware was extracted privately, add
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
