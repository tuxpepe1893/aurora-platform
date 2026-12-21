# Offline Fedora desktop boot experiment

This harness takes prepared, disposable Fedora ARM64 GNOME fixtures.
It boots a direct owner-signed UKI under EDK II with QEMU/KVM, checks
the entire read-only ext4 image through dm-verity and opens a separate
LUKS2 volume. The VM uses VirtIO graphics and has no network. The service
checks a real GDM user session and powers the guest off.

Use an ordinary account and a private directory on a filesystem with
space for multiple 12 GiB system images. The tools retain test signing
keys, an unprotected test unlock file, VM logs and guest disks under
that directory. Never publish those artifacts. Never use real credentials,
physical disks, production keys or a deployed OS as fixtures.

## Fixture contract

The harness does not install packages or format the input disks. Prepare
the following in an isolated builder using verified distro packages and
the same kernel build for both system images.

- `system.ext4` is a clean 12 GiB ext4 file with 4096-byte blocks. Write
  either A or B to `/etc/slot`. Label files using the target SELinux policy.
  Keep /etc read-only at runtime. Pre-create /etc/colord, a stable synthetic
  machine ID and a locked account named vmcheck with UID 1000. Use GDM
  automatic login for this disposable account in this VM only.
- `state.img` contains LUKS2 and an ext4 /var with the profile's initial
  files and /var/home. Make /home a relative link to var/home. Include
  `/dev/mapper/persistent /var ext4 rw,nosuid,nodev,x-initrd.mount 0 0`
  in the fixture fstab. Set `state.uuid` to the LUKS UUID. Supply a random
  512-byte `key.img` as the separate test key. Use a copy of the first
  boot's data volume and its key when preparing B. The test checks that
  the first home marker survives.
- Install `session-check` as /usr/libexec/desktop-check, install its
  service and enable it for multi-user.target. For QEMU only, add a
  drop-in to aurora-stage2-commit.service with `ConditionVirtualization=!vm`
  under [Unit]. No Apple boot trial exists in this virtual machine.
  Keep this fixture configuration out of installation images.
- The probe requires GNOME Shell, GDM, a Wayland session, the active
  color service, SELinux enforcing, the expected device mappings and
  no failed system units. Add workload checks inside the verified guest
  before declaring success if testing specific application packages.

## Host procedure

Install the [owner guest dependencies](../README.md), dracut, e2fsprogs,
cryptsetup and a Fedora kernel module tree with vmlinuz. Supply the
veritysetup binary and an extracted python3-virt-firmware package root.
Run from a private workspace. Each successful seal prints its output
directory on the first line. Use its path for the next command.

```sh
"$testdir/seal" "$fixture_a" "$modules" "$veritysetup" "$firmware"
"$testdir/boot" "$sealed_a"
# After preparing the upgraded system with a copy of A's persisted data
"$testdir/seal" "$fixture_b" "$modules" "$veritysetup" "$firmware" "$sealed_a"
"$testdir/boot" "$sealed_b"
"$testdir/boot" "$sealed_b" fallback
```

The last boot deliberately pairs B with a stale hash tree. Require an
integrity rejection of B, verification of A and a successful session
with restored data. Each seal creates an independent test trust store.
The last two boots use the same UKI. This tests root selection within
one kernel. It cannot certify a physical Apple boot path, key delivery,
anti-rollback policy, late boot failure recovery or user data integrity.
