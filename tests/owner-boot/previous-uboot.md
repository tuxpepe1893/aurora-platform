# Rehearse a Stage 2 upgrade with two U-Boot builds

Use this optional [offline test](verify-boot-offline.py) to check how the
Fedora updater handles a change of U-Boot source. The test generates fresh
keys and works inside temporary directories. It does not change boot
policy, write to the live EFI partition or reboot the machine.

## Inputs

Follow the [package setup](README.md#inputs). Use an extracted package
set with the candidate U-Boot, owner template, seed verification and
`aurora-secboot stage2 preflight`. Obtain the previous `u-boot-nodtb.bin`
from a separate trusted build or extracted package. Check the source and
package signatures before use. Both binaries need a fillable seed region
and source times and commits recognized by the updater.

Set `PKGROOT` to the candidate package directory, `PREVIOUS_UBOOT` to the
older regular binary file and `MODULES` to the directory containing the
test kernel and matching device trees. Set `RELEASE` to its kernel release.
From the Platform checkout, run as an ordinary user.

```sh
python3 -B tests/owner-boot/verify-boot-offline.py \
    --packages "$PKGROOT" --previous-uboot "$PREVIOUS_UBOOT" \
    --kernel "$MODULES/vmlinuz" --release "$RELEASE" \
    --dtb "$MODULES/dtb/apple/t8132-j715.dtb"
```

`--previous-uboot` implies `--post-commit`. Without the new option,
`--post-commit` still uses the original synthetic fallback. Add
`--rust-library` with a trusted verifier library to check both images
against Aura's runtime signature verifier.

## What passes

- The input must come from a distinct, older commit. The updater composes
  both images with the same Aura template, J715 device tree and temporary
  owner seed. Only the U-Boot member changes in the unsigned payload.
  The installer verifies each signed image against its own expected binary.
- A stale Stage 1 measurement prevents commit. The test intercepts the guard's
  reboot request and verifies that the prior image stays in place.
- With matching simulated measurements, the candidate commits, the prior
  image becomes the fallback and the guard stays idle. The normal updater
  accepts the forward change and holds the reverse update.
- The post-commit check accepts the rotated pair with advisory zero and
  rejects a simulated SEP advisory.

Apple measurements and SEP status are synthetic. Even with
[`--efi-guest`](README.md#optional-guest-boot), the guest starts at EDK II.
It does not run Apple firmware, Aura or either U-Boot image. The test cannot
confirm physical fallback, EFI variable persistence or independent recovery.
