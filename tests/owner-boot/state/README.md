# Authenticated writable state in a disposable VM

This storage experiment checks Linux's
[dm-integrity and dm-crypt](https://docs.kernel.org/admin-guide/device-mapper/dm-integrity.html)
on an ARM64 guest. Cryptsetup marks the LUKS2
[`--integrity` option as experimental](https://man7.org/linux/man-pages/man8/cryptsetup-luksFormat.8.html).
Keep it separate from the [desktop](../desktop/README.md), production data
and any installed volumes.

Run `tests/owner-boot/state/test` as an ordinary user on Fedora ARM64.
Allow 1 GiB in `/tmp` and 768 MiB of guest RAM. Install QEMU, dracut,
cpio, systemd, cryptsetup, device-mapper, util-linux, e2fsprogs and the
matching kernel modules. The kernel must include dm-integrity, dm-crypt,
authenc, AES-XTS, HMAC and SHA-256. The harness uses KVM when available
and falls back to TCG. No network, loop devices, host mounts, host
device mappings or administrator privileges are required.

The host creates a 256 MiB regular file and a random test key. The guest
checks each virtual disk's role, size and write protection. All filesystem
creation and cryptsetup operations happen inside QEMU. The four boots
exercise the following sequence.

1. Create a LUKS2 volume with AES-XTS and HMAC-SHA256 integrity tags,
   format ext4 within it, write a marker and close the mappings.
2. Reopen and check every sector before mounting. Verify the existing
   marker, replace it and shut down cleanly.
3. Present a copy with 4 KiB changed halfway through the file. Require a
   read error and the kernel's authenticated encryption error. Fail the
   test if the guest mounts the filesystem.
4. Present the preserved original read-only, scan it and read back the
   latest marker. Check that both disk hashes stayed constant throughout
   these final two boots.

The test runner supplies the good copy explicitly. A complete older
copy may still have valid tags. Freshness, abrupt power loss, storage
overhead under a desktop workload, trusted key delivery and a recovery
procedure on physical hardware remain untested. This test boots its
kernel and initramfs directly with QEMU and makes no Secure Boot claim.
