"""J715 evidence consistency model. No I/O, trust verifier, or deployment operation."""
from dataclasses import dataclass
from hashlib import sha256
import re


# The public version uses only synthetic image and package labels.
PRIOR = "7.4.0-95.fc45.aurora.sprr.aarch64"
PRIOR_KERNEL = sha256(b"synthetic prior_kernel").hexdigest()
PRIOR_DTB = sha256(b"synthetic prior_dtb").hexdigest()
PRIOR_CORE = sha256(b"synthetic prior_core").hexdigest()
PRIOR_MODULES = sha256(b"synthetic prior_modules").hexdigest()
PRIOR_PATHS = ("m1n1/boot-ctxr.bin", "EFI/BOOT/BOOTAA64.EFI")
TRIAL_PATHS = ("m1n1/j715-try.bin", "EFI/BOOT/J715TRY.EFI")
WINDOW_MS = 90 * 60 * 1000
# Model budgets from Aura wdt.h and watchdog-policy.h. No hardware claim.
FIRMWARE_MS = 178 * 1000
OPEN_MS = 720 * 1000
OWNED_MS = 30 * 1000
CLAIM_MS = 600 * 1000
GAP_MS = 15 * 1000

# These labels summarize the results of trusted, *external* checks. The model
# does not obtain those results and cannot turn a caller's claims into approval.
COMMON = frozenset({
    "independent-owner-approval", "vendor-supported-route", "physical-j715",
    "verified-package-signatures", "both-module-trees-verified", "owner-enforcement",
    "both-stage2-payloads-verified", "backup-payloads-verified", "backup-verifies-default-uki",
    "each-stage2-verifies-its-uki", "both-ukis-currently-allowed", "security-floor-current",
    "measurement-policy-current", "board-payloads-match-packages", "single-profile-uki",
    "prior-still-permitted", "configured-receipt-and-backup-intact",
    "lockdown", "full-gl2", "exclusive-unchanged-transaction", "independent-recovery",
    "one-measured-efi-image", "direct-uki", "spent-readback", "default-still-configured",
})
BEFORE_LINUX = (COMMON - {"lockdown", "full-gl2"}) | {"witnessed-no-linux-entry"}
RECOVERED = frozenset({"encrypted-root-unlocked", "required-services-ready",
                       "responsive-local-desktop", "kernel-and-storage-healthy"})
MEASURES = ("stage2-body", "signed-payloads", "board-dtb", "u-boot", "efi-image")
HARDWARE = frozenset({"apple-watchdog", "hardware-route-confirmed", "coverage-continuous",
                      "independent-reset-witness", "no-manual-intervention", "no-trial-promotion",
                      "no-competing-watchdog-owner", "finite-kernel-open-budget"})
LATE = frozenset({"candidate-desktop-healthy", "watchdog-handover-confirmed",
                  "late-unresponsive", "owner-exclusive-through-stall"})


def need(value, reason):
    if not value:
        raise ValueError(reason)


def sha(value):
    return type(value) is str and bool(re.fullmatch("[0-9a-f]{64}", value)) and value != "0" * 64


def positive(value):
    return type(value) is int and value > 0


def exact(actual, expected):
    return type(actual) is frozenset and actual == expected


@dataclass(frozen=True)
class Slot:
    release: str
    paths: tuple
    core_rpm: str
    kernel: str
    modules: str
    initrd: str
    cmdline: str
    signed_stage2: str
    signed_uki: str
    # Digests in order MEASURES. Stage 2 body and full file are separate domains.
    measured: tuple
    security_version: int


@dataclass(frozen=True)
class Layout:
    prior: Slot
    trial: Slot
    backup_stage2: str   # Existing configured .prev remains an independent artifact.
    backup_version: int
    security_floor: int  # Conservative policy bound, never a value read from Stage 1.
    policy: str          # Review-scoped fingerprint of the unchanged verification policy.
    target: str          # Opaque binding to the same machine, installation, ESP and LUKS root.


@dataclass(frozen=True)
class Observation:
    layout: Layout       # Independently read back both paths, the backup and current policy.
    slot: str
    attempt: str         # External witness association, not a firmware field.
    boot: str | None     # Omitted if the trial never entered Linux.
    measurements: tuple  # (component, digest, enforced, verified) rows from one boot.
    uname: str | None
    uki_uname: str
    uki_linux: str
    uki_initrd: str
    uki_cmdline: str
    package_dtb: str
    installed_modules: str
    checks: frozenset
    page_bytes: int | None = 16384
    dtb_abi: int = 1


@dataclass(frozen=True)
class Rehearsal:
    attempt: str
    kind: str
    timeline: tuple      # (event name, timestamp in ms on a single external clock)
    trial: Observation
    returned: Observation
    checks: frozenset
    coverage: tuple      # (phase, first covered ms, last covered ms), same witness clock.
    heartbeats: tuple    # All witnessed keeper writes through the final pre-fault sample.


def slot_valid(slot, expected_paths, floor):
    need(type(slot) is Slot and type(slot.release) is str and
         len(slot.release) <= 128 and re.fullmatch(r"7\.4\.0-[1-9][0-9]*(?:\.[A-Za-z0-9_+-]+)*\.fc45\.aurora\.sprr\.aarch64",
                      slot.release) and slot.paths == expected_paths, "wrong release family or slot")
    need(type(slot.measured) is tuple and len(slot.measured) == len(MEASURES), "missing measured pin")
    need(all(sha(x) for x in (slot.core_rpm, slot.kernel, slot.modules, slot.initrd, slot.cmdline,
                              slot.signed_stage2, slot.signed_uki, *slot.measured)), "missing image pin")
    need(slot.signed_uki == slot.measured[4], "signed UKI and EFI measurement differ")
    need(positive(slot.security_version) and slot.security_version >= floor, "slot below security floor")


def validate_layout(layout):
    need(type(layout) is Layout and positive(layout.security_floor) and sha(layout.policy)
         and sha(layout.target) and sha(layout.backup_stage2) and positive(layout.backup_version)
         and layout.backup_version >= layout.security_floor, "missing policy, installation or backup")
    a, b = layout.prior, layout.trial
    slot_valid(a, PRIOR_PATHS, layout.security_floor)
    slot_valid(b, TRIAL_PATHS, layout.security_floor)
    need((a.release, a.kernel, a.measured[2], a.core_rpm, a.modules) ==
         (PRIOR, PRIOR_KERNEL, PRIOR_DTB, PRIOR_CORE, PRIOR_MODULES), "predecessor differs from build 95")
    # The owner preflight uses the active version as a conservative bound.
    need(min(layout.backup_version, b.security_version) >= a.security_version,
         "backup or trial below the active security version")
    need(int(b.release.split("-", 1)[1].split(".", 1)[0]) > 95, "no newer numeric RPM release")
    need(a.release != b.release and a.kernel != b.kernel and a.core_rpm != b.core_rpm and a.modules != b.modules and
         a.signed_uki != b.signed_uki and all(a.measured[i] != b.measured[i] for i in (0, 1, 3, 4)) and
         b.signed_stage2 not in (a.signed_stage2, layout.backup_stage2), "aliased trial or predecessor")


def check_boot(plan, observed, role, kind):
    need(type(observed) is Observation and observed.slot == role, "wrong slot observation")
    validate_layout(observed.layout)
    need(observed.layout == plan, "installation, policy or paired file changed")
    slot = plan.trial if role == "trial" else plan.prior
    if role == "trial" and kind == "before-linux":
        need(observed.boot is None and observed.uname is None and observed.page_bytes is None
             and exact(observed.checks, BEFORE_LINUX), "fabricated Linux entry or missing EFI evidence")
    else:
        checks = COMMON if role == "trial" and kind == "before-unlock" else COMMON | RECOVERED
        need(sha(observed.boot) and observed.uname == slot.release and exact(observed.checks, checks),
             "missing expected boot identity, verification or health evidence")
        need(type(observed.page_bytes) is int and observed.page_bytes == 16384, "wrong page size")
    need(type(observed.dtb_abi) is int and observed.dtb_abi == 1, "wrong DTB ABI")
    need((observed.uki_uname, observed.uki_linux, observed.uki_initrd, observed.uki_cmdline,
          observed.package_dtb, observed.installed_modules) ==
         (slot.release, slot.kernel, slot.initrd, slot.cmdline, slot.measured[2], slot.modules),
         "signed UKI, board DTB, release or modules mismatch")
    rows = observed.measurements
    need(type(rows) is tuple and len(rows) == len(MEASURES), "wrong measured handoff count")
    seen = set()
    for row in rows:
        need(type(row) is tuple and len(row) == 4, "malformed measurement")
        component, digest, enforcing, verified = row
        need(component in MEASURES and component not in seen and enforcing is True and verified is True
             and digest == slot.measured[MEASURES.index(component)], "unverified or duplicate handoff")
        seen.add(component)


MIDDLES = {
    "before-linux": ("no-linux-entry",),
    "before-unlock": ("trial-linux", "watchdog-adopted", "before-unlock-failure"),
    "late-desktop": ("trial-linux", "watchdog-adopted", "desktop-ready", "watchdog-owned",
                     "desktop-healthy", "whole-machine-stall"),
}


def events(kind):
    need(type(kind) is str and kind in MIDDLES, "wrong failure stage")
    return ("attempt-written-spent", "flush-complete", "readback-confirmed", "reset-coverage-confirmed",
            "trial-transfer", "verified-efi-handoff", *MIDDLES[kind], "hardware-reset",
            "prior-selected", "prior-linux",
            "prior-root-unlocked", "prior-healthy")


def watchdog_history(run, clock):
    end = clock["hardware-reset"]
    phases = [("firmware", clock["reset-coverage-confirmed"], clock.get("watchdog-adopted", end))]
    if "watchdog-adopted" in clock:
        need(clock["watchdog-adopted"] - clock["verified-efi-handoff"] < FIRMWARE_MS,
             "late handoff from firmware")
        phases.append(("inherited", clock["watchdog-adopted"], clock.get("watchdog-owned", end)))
    if "watchdog-owned" in clock:
        phases.append(("owned", clock["watchdog-owned"], end))
    need(type(run.coverage) is tuple and len(run.coverage) == len(phases), "unknown coverage interval")
    for actual, (name, first, last) in zip(run.coverage, phases):
        need(type(actual) is tuple and len(actual) == 3 and actual[0] == name
             and type(actual[1]) is int and type(actual[2]) is int
             and 0 <= actual[1] <= first < last <= actual[2] <= end,
             "gap or unconfirmed watchdog handoff")
    beats = run.heartbeats
    need(type(beats) is tuple, "missing heartbeat record")
    if "watchdog-owned" not in clock:
        need(not beats, "unscheduled earlier owner")
        return
    start = clock["watchdog-owned"]
    need(start - clock["trial-linux"] < CLAIM_MS and len(beats) >= 2,
         "late or unconfirmed watchdog takeover")
    need(all(type(t) is int for t in beats) and beats[0] == start
         and beats[-1] == clock["desktop-healthy"]
         and all(0 < b - a < GAP_MS for a, b in zip(beats, beats[1:])),
         "late, missing, replayed or post-fault heartbeat")


def check_rehearsal(plan, run):
    need(type(run) is Rehearsal and sha(run.attempt), "missing independent attempt identifier")
    expected = events(run.kind)
    checks = HARDWARE | LATE if run.kind == "late-desktop" else HARDWARE
    need(exact(run.checks, checks), "missing physical reset witness or independent coverage")
    need(type(run.timeline) is tuple and len(run.timeline) == len(expected), "incomplete timeline")
    clock = {}
    last = -1
    for row, event in zip(run.timeline, expected):
        need(type(row) is tuple and len(row) == 2 and row[0] == event and
             type(row[1]) is int and row[1] > last, "unproven ordering or duplicated attempt")
        clock[event] = last = row[1]
    watchdog_history(run, clock)
    check_boot(plan, run.trial, "trial", run.kind)
    check_boot(plan, run.returned, "prior", run.kind)
    need(run.trial.attempt == run.returned.attempt == run.attempt and
         run.trial.boot != run.returned.boot, "disconnected or reused boot evidence")
    if run.kind == "late-desktop":
        need(clock["desktop-healthy"] - clock["desktop-ready"] >= WINDOW_MS and
             clock["hardware-reset"] - clock["desktop-healthy"] <= OWNED_MS,
             "insufficient late-failure coverage")
    elif run.kind == "before-unlock":
        need(clock["hardware-reset"] - clock["watchdog-adopted"] <= OPEN_MS,
             "missed modeled pre-open deadline")
    else:
        need(clock["hardware-reset"] - clock["verified-efi-handoff"] <= FIRMWARE_MS,
             "missed modeled firmware deadline")


def review(plan, runs):
    """Check evidence consistency only. No authorization or service action exists."""
    validate_layout(plan)
    need(type(runs) is tuple and len(runs) == len(MIDDLES), "require three independent cases")
    for run in runs:
        check_rehearsal(plan, run)
    boots = [b.boot for r in runs for b in (r.trial, r.returned) if b.boot is not None]
    need({r.kind for r in runs} == set(MIDDLES) and len({r.attempt for r in runs}) == len(runs)
         and len(set(boots)) == len(boots) == 5, "reused trial or boot evidence")
    return {"consistent": True, "authorized": False, "reboot": False, "update_ready": False}
