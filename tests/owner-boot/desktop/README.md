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
  Keep /etc read-only at runtime. Pre-create /etc/colord and
  /etc/speakerguardd as root-owned directories with mode 0755, a synthetic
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

## Fedora dracut with the default desktop

Use the clean A fixture above. The system disk and the initial encrypted
volume must be disposable regular files. This mode also needs bubblewrap,
sfdisk, Python 3 with copy_file_range support, and the [minimal guest dependencies](../rollback/README.md). Use the
kernel and module tree from the same verified package set as the desktop.

Before labeling and sealing the disposable fixture, run
`"$testdir/make-shutdown"` from the private build directory. It prints
a new directory containing `shutdown.img`. Include this archive at
`/boot/initramfs-<kernel-release>.img` **inside the offline guest image
only**. This path is for dracut-shutdown on the verified guest root.
The signed UKI carries its own boot initramfs. Leave the guest's stock
dracut-shutdown service enabled. The archive uses dracut's shutdown and
device-mapper modules to unmount the old root and detach both mappings.
The final hook reports success only after both mappings disappear.

The empty speaker configuration directory lets the stock unit reach
its hardware condition without trying to create a directory on a
read-only root. This VM cannot provision or qualify Apple speakers.

```sh
"$testdir/seal" --dracut "$fixture_a" "$modules" "$veritysetup" "$firmware"
"$testdir/boot-dracut" "$sealed_a"
```

The first command creates a fresh directory and signs the kernel, command
line and initramfs with disposable keys. The command line binds the root
hash. The initramfs includes the expected LUKS UUID. The root and its
verity tree occupy two partitions of a regular GPT image. The initramfs
checks every block, then verifies the mapping that systemd generated.
Only then does it unlock the disposable state and check the mount of
/var before handing over to the desktop. The system manager loads the policy from the verified root.
SELinux must be enforcing after handoff and again while the Wayland session is active.

The second command makes a working copy of the encrypted volume and runs
three offline guests with a single signed UKI. The first session writes a
marker to the test account's home. The next start must reject damage to
the last data block of a disposable root copy before opening the state
volume. The harness compares its ciphertext before and after rejection.
The harness then selects the original image and checks the marker in a
new session. Both sessions must report the
detachment and all three guests must power off. The harness chooses the original
disk explicitly. Automatic recovery across kernels is a separate test.

The signed UUID identifies the intended guest volume. It cannot establish
the authenticity or freshness of the writable contents. The disposable
key drive, synthetic account and guest service are only for this VM.
