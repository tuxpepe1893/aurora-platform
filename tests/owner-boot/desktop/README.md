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
- Install `session-check` as /usr/libexec/desktop-check and
  `session-check.service` as `desktop-check.service`. Enable it for
  multi-user.target. For QEMU only, add a
  drop-in to aurora-stage2-commit.service with `ConditionVirtualization=!vm`
  under [Unit]. No Apple boot trial exists in this virtual machine.
  Keep this fixture configuration out of installation images.
- The probe requires GNOME Shell, GDM, a Wayland session, the active
  color service, SELinux enforcing, the expected device mappings and
  no failed system units. Testing an application's behavior requires a
  separate workload check in the verified guest.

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

## One-shot GNOME trial

Use the Fedora dracut procedure above. Before labeling **both** images,
also install `../rollback/trial-commit` as `/usr/libexec/trial-commit`
with mode 0755. Keep the same synthetic machine ID and user in A and B.
Prepare B using the successful restored session's `state.img` alongside
A's `key.img` and `state.uuid`. Include the same shutdown archive and
the updated `session-check`. The initial volume must be a 3 GiB LUKS2
file with a single disposable key slot. Install OpenSSL on the host.
Allow 2560 MiB of guest RAM. Use a filesystem with reflink support
to avoid allocating the full size of every 12 GiB disk copy.

```sh
"$testdir/seal" --trial "$fixture_b" "$modules" "$veritysetup" "$firmware" "$sealed_a"
"$testdir/boot-trial" "$sealed_pair"
```

The pair contains two GPT images with dm-verity trees. The signed
initramfs carries both hashes, the kernel release, the volume UUID and
the permitted one-shot trial records. Each run replaces the key on
a private copy of the LUKS2 file with a random disposable passphrase.
The VM has no key disk. The host answers each serial console prompt
only after seeing verification and unlock events for the same root.
The guest suppresses terminal echo before prompting. The test rejects
any unexpected prompt, missing prompt or echoed passphrase.

The [direct UKI cases](../rollback/README.md) exercise eleven scenarios
and twelve kernel starts with the same read-only ESP. Each desktop
session checks the actual kernel, the read-only verified root, the
encrypted mount, SELinux enforcement, system services, the locked
test account and active Wayland. A deliberately failed B session
triggers an orderly systemd reboot after the session starts and
before confirmation. The same QEMU process must then reach A with
the previous user's marker intact. A healthy trial confirms B after
the home history has been synced. The final history must read
`AAABBAAAA`. Both broken roots and an unrelated encrypted volume
must stop before any unlock prompt. Every started desktop must
unmount and detach both mappings at shutdown.

## Offline publication rehearsal

The optional publication test needs `fsck.fat` and the intact private
directory produced by `seal --trial`. It uses only disposable test keys.

```sh
"$testdir/boot-trial" --publish "$sealed_pair"
```

Both GPT images are already present. The harness signs an earlier
A-only policy and verifies it and the candidate A/B policy with the
same owner certificate. It runs `aurora-secboot --root` in a disposable
directory. Before each switch it copies the selected loader to a
staging FAT image, checks its exact bytes and filesystem, and replaces
the previous image file. The test then boots that image with Secure
Boot enabled. It keeps the firmware variables, root images and encrypted
user state across all six cases.

1. Boot A under the earlier policy.
2. Publish the new policy. An old confirmation for the same roots and
   volume must leave A selected.
3. Arm B and fail its desktop health check. The guest must return to A.
4. Explicitly restore and boot the previous signed loader.
5. Publish again, arm B, confirm it from a healthy session and advance
   the **external test runner's** minimum generation.
6. Reject the older signed UKI and the same UKI mislabeled as current
   in the runner, then cold boot B and check the history `AAAABB`.

The test runner pins the two exact UKI hashes in memory. Its generation
floor is a model. The firmware still trusts the older signed UKI. The
ordinary [secure path](../../../secboot/README.md) installs a single
default loader. A real updater needs an independently authenticated
release policy, durable rollback protection, recoverable writes to the
actual ESP and a separate boot path if the common kernel or initramfs
fails. An A/B root choice alone cannot repair that shared boot path.

The desktop still uses ordinary LUKS2 for writable state. A production
layout needs verified release contents, controlled writable configuration,
backward-compatible state changes and an independent restore test.
The [authenticated state experiment](../state/README.md) checks sector
integrity separately. No experiment here migrates an installed system,
qualifies hardware unlock or verifies a production update service.
