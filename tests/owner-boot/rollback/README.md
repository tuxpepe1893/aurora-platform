# Two verified system images and a persistent data disk

The default guest test uses one signed UKI at a time at the default ARM64 EFI path.
The signed initramfs contains the ordered root hashes for system B and
system A, plus the expected LUKS2 volume UUID. There is no intermediate
loader. The third UKI also checks a separate trial disk. Both systems
use the same kernel.
The host creates temporary keys and files and removes them on exit.

Run as an unprivileged user from the Platform checkout on Fedora ARM64.
Use the [EFI guest dependencies](../README.md), the running kernel and
its matching modules. The test uses KVM if accessible and QEMU software
emulation otherwise. Install cryptsetup, e2fsprogs and systemd.
Allow 768 MiB of guest RAM and 1 GiB of temporary
space. Use only trusted local tools and packages.

```sh
tests/owner-boot/rollback/test
```

To use extracted dependencies, pass the path to the veritysetup executable
and then the directory containing the extracted python3-virt-firmware RPM.
A separate provisioning guest formats ext4 inside a temporary LUKS2
container. It sees only that container and a disposable key. No host block devices,
network adapters or persistent firmware settings are passed to the guest.

## Expected evidence

Each of the first 13 signed boots starts at EDK II. The initramfs checks EFI Secure Boot, kernel
lockdown, module enforcement and the kexec setting. It reads every block
through dm-verity before mounting a root. The initramfs unlocks the
expected volume using a read-only virtual key disk. Fedora systemd runs
as PID 1 from the verified root and starts a dedicated test target. Its
service checks the release marker, read-only root and LUKS2 mapping. It
mounts encrypted ext4 at /var with nodev, nosuid and noexec, appends to
the boot history and checks a persistent /home marker under /var/home.

| Guest case | Expected result |
|---|---|
| Only A present | A starts and creates the first history entry. |
| Interrupted B | Verification rejects B and A starts during the same boot. |
| Completed B and cold restart | Both boots select B and preserve the history. |
| B with a stale verification tree | A starts even though B worked on the preceding boot. |
| Both images incomplete | Neither system starts. |
| Missing data disk or wrong UUID | Neither system starts. |
| Missing or incorrect key | No system service writes to the data volume. |
| Restored disks | B reads the existing history. |
| Second signed UKI authorizes only B | Damaged B stops even with intact A. Restored B starts. |

After these 13 boots the history must be `AABBABB`. Refused boots must leave no entries.
The images contain a small Fedora userspace for this test. A UUID checks
attachment mistakes only. LUKS2 provides encryption here without
data authentication. The key disk simulates key delivery. It is never
included in the UKI. This test exercises neither SEP nor a human unlock.
Use synthetic data only.

## One-shot userspace trial

The next 16 boots share one signed UKI. An additional 4096-byte virtual
disk records a single attempt for B. The signed initramfs contains three
exact record templates bound to this build generation, the ordered pair
of root hashes and the LUKS UUID. It only considers B if the disk matches
the armed or confirmed template. It flushes and checks the spent record
before trying an armed image. The systemd test can confirm B only after
checking the encrypted home marker, syncing data and unmounting /var.
The host compares the full record after each QEMU exit.

| Guest case | Expected result |
|---|---|
| Healthy filesystem, failing service | B reaches systemd and fails before confirmation. On the next boot A reads the same home marker. |
| Spent trial with broken A | Neither image starts, even with a valid B. |
| Incorrect unlock key | The trial stays spent. Restoring the key starts A. |
| Incomplete candidate | A boots immediately. Restoring B alone does not rearm it. |
| Missing, read-only, duplicate, stale, oversized or torn record | Only verified A is eligible. |
| Fresh trial after repair | B confirms and boots again. A damaged B still fails integrity and falls back to A. |

This experiment tests recovery on the **next start**. The harness starts
each guest. It has no watchdog to restart a hung machine. The failed
service is synthetic and does not exercise a full desktop session.
The trial disk is untrusted. A writer could copy or replay a valid record
to influence availability or select either already authorized system.
No record can supply a new root hash. Removing A from one UKI does not
prevent replay of an older signed UKI. The shared firmware, UKI, kernel
and early initramfs still need independent recovery. A real rollout also
needs version policy, secure key delivery, application health checks and
backwards-compatible state migrations.

## Counted boots with distinct kernels

This optional experiment follows [the counted UKI design](../../../secboot/counted-uki.md)
using a single attempt, two complete ext4 roots and a separate encrypted
data disk. It uses a signed ARM64 systemd-boot in the guest instead of
the direct UKI path. All guest EFI files, keys and variables are temporary.

Use two different Fedora ARM64 kernels with matching signed modules.
The running release supplies A. For B, provide an absolute directory
ending in `/usr/lib/modules/RELEASE` with vmlinuz and the full module
tree. An extracted RPM tree works. The test also needs
`systemd-bootaa64.efi`, `systemd-bless-boot`, 1 GiB of guest RAM and
about 2 GiB of temporary space. From the repository root run

```sh
tests/owner-boot/rollback/test --counted "$CANDIDATE_MODULES"
```

Each signed UKI contains one kernel, its initramfs and its own root hash.
The normal B initramfs also carries the SHA-256 digest of the exact A
UKI it may restart into. The guest reads the selected EFI entry and
checks the charged path before enabling restart on service failure.
The service must verify the read-only root, unlock and check shared
state, sync and unmount it before marking a trial good.

The test compares the entire sequence of guest verdicts, the selected
kernel releases and the encrypted history. It compares the loader,
configuration and both UKIs byte for byte after each run. A restart
within a case happens inside one QEMU process. Independent failure
cases start with copies of the trial or blessed ESP and EFI variables.
All cases reuse the same encrypted volume.

| Case | Required outcome |
|---|---|
| Baseline and changed A during a trial | A initializes the home marker. An alternate signed A stops the trial before userspace. |
| B fails integrity or its health service | The loader charges the attempt before entering B. A starts automatically. Repair alone does not rearm B. |
| Healthy B | Userspace blesses B. The next cold boot selects B. |
| Confirmed B with damaged data or stale verity tree | The initramfs verifies the approved A UKI, marks B exhausted on the guest ESP and reboots into A. |
| Confirmed B with a different signed A or no approved predecessor | The guest powers off without changing the confirmed B entry. |
| Both roots damaged | A also refuses to start. No restart loop. |
| Restored B with A retired | B starts and reads the same home marker. The final history is `AAAABBAAAB`. |

These 14 cases exercise 19 kernel starts plus the separate provisioning
guest. The verity check reads the whole device before mounting. Later
corruption, hung kernels and power loss during the FAT rename are outside
this experiment. The ESP is writable and selection is replayable. The digest
limits automatic recovery by B. It cannot revoke an older signed UKI or
prevent firmware from selecting it on a later boot. The test does not
implement a version floor, authenticate mutable data, run Apple firmware,
or deploy a loader to a Mac.

## Fedora dracut and a signed root hash

The optional dracut test boots a minimal system with Fedora's
[systemd verity generator](https://www.freedesktop.org/software/systemd/man/latest/systemd-veritysetup-generator.html).
It uses the running ARM64 kernel for both systems. Each signed UKI
contains the kernel, a dracut initramfs and one SHA-256 root hash on
the embedded command line. The two halves of that hash identify the
data and hash partitions using the
[Discoverable Partitions Specification](https://systemd.io/DISCOVERABLE_PARTITIONS/).
Each temporary GPT disk holds a 48 MiB read-only ext4 root and its
verity tree. The guest ESP and system disk are read-only.

In addition to the default dependencies, install bubblewrap, sfdisk,
gzip, dracut with lsinitrd and the systemd-veritysetup module, and
systemd-veritysetup. Allow 1 GiB of guest RAM and 2 GiB of temporary
space. Use a host that permits unprivileged user namespaces. Run

```sh
tests/owner-boot/rollback/test --dracut
```

The same two optional dependency paths can follow `--dracut`.
Bubblewrap isolates the initramfs build from the host's disks and
boot configuration. The test expects Fedora 45's English veritysetup
diagnostics and the device order assigned by this QEMU configuration.

A guest-only pre-start check runs on the generated verity service.
It verifies the entire data area before the service creates the mapping.
This ordering keeps udev from probing a damaged filesystem first. A
second check verifies the active mapping's devices, size, hash and status
before the root mount. The initramfs reads the expected state UUID from
the verified root before opening LUKS2 with a disposable virtual key disk.
The verified root's fstab requests an early [x-initrd.mount](https://www.freedesktop.org/software/systemd/man/latest/systemd.mount.html)
for /var. The test checks its device and options before the switch and
again from the running system, then checks the shared home marker.

| Selected UKI and disk | Expected outcome |
|---|---|
| A with its own disk | Create the home marker and record A. |
| B with its own disk | Read the marker and extend the history to AB. |
| B with damage in the final data block | Stop on an integrity error before mapping. |
| B with A's verity tree | Stop on an integrity error before mapping. |
| B with both A partitions under B's partition IDs | Reject the valid older pair against B's signed root hash. |
| B with another LUKS2 disk using the same key | Refuse the unexpected UUID before attempting to unlock it. |
| A with its original disk | Read the marker and extend the history to ABA. |

Each refusal must leave both encrypted disks byte-for-byte unchanged.
The UUID checks volume selection. It cannot authenticate mutable data.
The harness selects the UKI and GPT disk and resets the guest firmware
variables for each start. The last case models manual recovery.
Automatic fallback is covered separately by the counted experiment.
The guest contains neither a desktop nor a production key delivery
service. It does not test installed Apple firmware, the Aurora Btrfs
layout, revocation of older signed UKIs or a change to host boot policy.

## Counted boots with Fedora dracut

Use both sets of dependencies above. Supply the candidate kernel and
module directory as in the counted test. Allow 3 GiB of temporary space.

```sh
tests/owner-boot/rollback/test --dracut --counted "$CANDIDATE_MODULES"
```

This runs the counted test with the signed dracut initramfs for each
kernel and both read-only GPT disks attached. The guest validates the
running release, EFI selection and attempt count before scanning all
data blocks. On a verity error in B it restarts into the approved A
without opening encrypted data in B. A late service failure deliberately
happens after the encrypted mount. The failed trial stays spent and A
starts inside the same QEMU process. Only a successful health check
can mark the trial good.

Two additional cases bring this run to 16 cases and 21 kernel starts
plus provisioning. Conflicting confirmed and exhausted B entries must
stop before root activation. An unexpected encrypted disk with the
right key must stop before unlock. Both leave the presented encrypted
volume unchanged. The final history is still `AAAABBAAAB`.

The experiment uses a writable guest ESP and a signed systemd-boot.
Aurora's [direct UKI path](../../../secboot/README.md) does not install
this loader. Neither the guest's recovery policy after confirmation
nor its writable EFI state provides rollback protection on a Mac.

## Automatic recovery with one direct UKI

For the single-kernel experiment, use the dracut dependencies above.
Run from the checkout root with about 2 GiB of temporary space.

```sh
tests/owner-boot/rollback/test --dracut --trial
```

One signed UKI stays at `EFI/BOOT/BOOTAA64.EFI` on a read-only guest
ESP. Its initramfs includes two sets of partition IDs, two root hashes,
the expected kernel release and a generation-specific trial policy.
The writable 4 KiB test record selects between those signed options.
The record supplies no kernel, command line, disk name or hash.

The stock generator uses one root hash. In this mode a service in the
signed initramfs chooses between two roots before calling
`systemd-veritysetup attach`. The same mapping and encrypted mount
checks run as in the single-root dracut test. The data area must
verify in full before activation. Only explicit integrity failures
permit trying the prior root. Other verification errors halt the boot.

| Case | Required outcome |
|---|---|
| Baseline | A initializes the home marker. |
| Late service failure in B | Spend the trial before verification, unlock the shared state and fail the guest health check. Restart into A within the same QEMU process. |
| Cold start afterward | Select A again without rearming B. |
| Healthy trial and cold start | Confirm B after checking and syncing the state. Keep B selected. |
| Last block damaged after confirmation | Retire B, verify A and start A in the same boot. Restoring B alone must leave A selected. |
| Torn record | Select A and preserve the torn bytes. |
| Last block damaged on a new trial | Spend the trial, start A and leave B unconfirmed. |
| Both roots damaged or wrong encrypted volume | Power off without opening data or changing its bytes. |

The harness compares the ESP digest, trial record and ordered guest
verdicts after every case. The successful boots leave the history
`AAABBAAAA`. The negative cases check both encrypted disk digests.
All eleven cases use the same signed image and firmware variable
store. The late failure adds a twelfth kernel start.

This requires the test disks, their GPT partitions and the record
device to be present. Both systems share a kernel and initramfs.
A missing disk, a broken UKI, a hung kernel or a later application
failure needs separate recovery. Replaying an old record can change
selection. This is a small guest health check with a disposable key.
It provides no production key delivery, authenticated writable data,
release floor, desktop health policy or physical Stage 2 fallback.

The [GNOME trial](../desktop/README.md#one-shot-gnome-trial) reuses the
signed selection policy and case matrix with dracut, a console unlock
and a real desktop session. The [state experiment](../state/README.md)
tests authenticated writable data separately.

## Signed trial with authenticated writable data

This optional small guest uses the [desktop console](../desktop/trial-console)
and both verified roots. Enable it only with disposable data. The kernel
must support dm-snapshot, a RAM disk (brd), dm-integrity, authenc,
AES-XTS and HMAC-SHA256. Install OpenSSL and allow about 3 GiB of
temporary space. Cryptsetup describes the
[experimental LUKS2 integrity option](https://man7.org/linux/man-pages/man8/cryptsetup-luksFormat.8.html).

```sh
tests/owner-boot/rollback/test --dracut --trial --authenticated
```

The provisioning VM initializes an encrypted 256 MiB disk with sector
tags. The runner replaces the temporary provisioning key with a random
disposable passphrase and removes the key disk. It answers the signed
guest only after verification and the matching unlock event. No signed
guest receives a key drive.

The preflight reads the full decrypted device before mounting it. A
read-only crypt mapping alone still allows the lower integrity layer
to update its journal. A private [device-mapper snapshot](https://docs.kernel.org/admin-guide/device-mapper/snapshot.html)
redirects those preflight writes to a 32 MiB RAM disk. The guest checks
the mapping stack, encryption and integrity profile, and snapshot
status. It discards the snapshot without merging. Only a successful scan
permits reopening the virtual volume for writes and checking its profile
again. A failed check stops startup. Both slots depend on the same data.

In addition to the eleven direct trials, the runner changes one 4 KiB
region of a private copy of the shared volume. Trial B and fallback A
must each report an authenticated I/O error before mounting it. A
matching UUID and test passphrase on a separate ordinary LUKS volume
must fail the profile check. All refusals must preserve the bytes of
the presented volume and the good copy. The runner reattaches the good
disk explicitly. A must read the original home marker, keep B spent and
leave the history `AAABBAAAAA`.

Finally, the runner arms B once more. B verifies the home marker, appends
its history entry, syncs the shared volume and checks the spent record.
With the volume still mounted, B signals the console and stops before
the health commit. The console kills its QEMU child and checks for
SIGKILL. The next guest must select A from the unchanged spent record,
authenticate the same data, read the original marker and leave the
history `AAABBAAAAABA`. This brings the run to 17 scenarios across 18
signed kernel starts, plus provisioning.

The root images contain a minimal systemd target. The abrupt exit tests
one point after sync. The host and its caches stay live. It does not test
physical power loss, interrupted writes, GNOME, Apple hardware key
delivery or replay protection for older valid data. The snapshot isolates
preflight writes and assumes the hypervisor holds the underlying image
stable between the scan and the writable open.
