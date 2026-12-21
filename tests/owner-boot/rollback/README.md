# Two verified system images and a persistent data disk

This guest test uses one signed UKI at a time at the default ARM64 EFI path.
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
