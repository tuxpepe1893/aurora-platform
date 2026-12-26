"""Synthetic trials and pinned local metadata checks. No boot files or services."""
from dataclasses import replace
from hashlib import sha256
import os
from pathlib import Path
import sys
import unittest


def offline(event, args):
    if event.startswith(("socket.", "subprocess.")) or event in (
            "os.kill", "os.spawn", "os.system", "os.posix_spawn", "os.fork", "os.exec"):
        raise AssertionError("external actions forbidden")
    if event == "open" and isinstance(args[0], str):
        if args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC):
            raise AssertionError("no writes")
        if args[0].startswith(("/dev/", "/boot/", "/sys/", "/proc/", "/run/")):
            raise AssertionError("no live state")


sys.addaudithook(offline)
sys.path.insert(0, str(Path(__file__).resolve().parent))
import paired as p
import owner


def pin(label):
    return sha256(("synthetic " + label).encode()).hexdigest()


def slot(prior):
    name = "prior" if prior else "trial"
    measured = tuple(p.PRIOR_DTB if key == "board-dtb" else pin(name + key) for key in p.MEASURES)
    return p.Slot(p.PRIOR if prior else "7.4.0-96.model.fc45.aurora.sprr.aarch64",
                  p.PRIOR_PATHS if prior else p.TRIAL_PATHS,
                  p.PRIOR_CORE if prior else pin(name + "rpm"),
                  p.PRIOR_KERNEL if prior else pin(name + "vmlinuz"),
                  p.PRIOR_MODULES if prior else pin(name + "modules"),
                  pin(name + "initrd"), pin(name + "cmdline"), pin(name + "signed stage2"),
                  measured[4], measured, 6)


PLAN = p.Layout(slot(True), slot(False), pin("backup"), 6, 5, pin("policy"), pin("target"))


def observation(kind, role):
    s = PLAN.trial if role == "trial" else PLAN.prior
    early = kind == "before-linux" and role == "trial"
    checks = p.COMMON | p.RECOVERED
    if early:
        checks = p.BEFORE_LINUX
    if kind == "before-unlock" and role == "trial":
        checks = p.COMMON
    return p.Observation(PLAN, role, pin(kind), None if early else pin(kind + role),
                         tuple((k, h, True, True) for k, h in zip(p.MEASURES, s.measured)),
                         None if early else s.release, s.release, s.kernel, s.initrd, s.cmdline,
                         s.measured[2], s.modules, checks, None if early else 16384, 1)


def rehearsal(kind):
    checks = p.HARDWARE | p.LATE if kind == "late-desktop" else p.HARDWARE
    t = 0
    rows = []
    for event in p.events(kind):
        if event == "desktop-healthy":
            t = dict(rows)["desktop-ready"] + p.WINDOW_MS
        elif event == "watchdog-owned":
            t += 10000
        elif event == "hardware-reset":
            t = rows[-2][1] + {"before-linux": p.FIRMWARE_MS, "before-unlock": p.OPEN_MS,
                               "late-desktop": p.OWNED_MS}[kind]
        else:
            t += 1000
        rows.append((event, t))
    clock = dict(rows)
    first, reset = clock["reset-coverage-confirmed"], clock["hardware-reset"]
    if kind == "before-linux":
        phases = (("firmware", first, reset),)
        beats = ()
    elif kind == "before-unlock":
        adopt = clock["watchdog-adopted"]
        phases = (("firmware", first, adopt), ("inherited", adopt, reset))
        beats = ()
    else:
        adopt, claim = clock["watchdog-adopted"], clock["watchdog-owned"]
        phases = (("firmware", first, adopt), ("inherited", adopt, claim), ("owned", claim, reset))
        beats = tuple(range(claim, clock["desktop-healthy"] + 1, 5000))
    return p.Rehearsal(pin(kind), kind, tuple(rows), observation(kind, "trial"),
                       observation(kind, "prior"), checks, phases, beats)


RUNS = tuple(rehearsal(k) for k in p.MIDDLES)


def exchange(index, updated):
    return RUNS[:index] + (updated,) + RUNS[index + 1:]


def shift_after(timeline, marker, amount):
    start = dict(timeline)[marker]
    return tuple((name, t + (amount if t >= start else 0)) for name, t in timeline)


class Cases(unittest.TestCase):
    refused = 0

    def reject(self, runs, plan=PLAN):
        with self.assertRaises(ValueError):
            p.review(plan, runs)
        Cases.refused += 1

    def test_synthetic_boundary_is_never_authorization(self):
        self.assertEqual(p.review(PLAN, RUNS), {"consistent": True, "authorized": False, "reboot": False, "update_ready": False})
        self.assertIsNone(RUNS[0].trial.boot)
        self.assertIsNone(RUNS[0].trial.uname)
        self.assertEqual(RUNS[1].trial.package_dtb, RUNS[1].returned.package_dtb)

    def test_every_required_event(self):
        for index, run in enumerate(RUNS):
            for j, event in enumerate(run.timeline):
                without = run.timeline[:j] + run.timeline[j + 1:]
                repeated = run.timeline[:j] + (event,) + run.timeline[j:]
                self.reject(exchange(index, replace(run, timeline=without)))
                self.reject(exchange(index, replace(run, timeline=repeated)))
                if j:
                    back = run.timeline[:j] + ((event[0], run.timeline[j - 1][1]),) + run.timeline[j + 1:]
                    self.reject(exchange(index, replace(run, timeline=back)))

    def test_all_verifier_results_are_required(self):
        for j, run in enumerate(RUNS):
            for proof in sorted(run.checks):
                self.reject(exchange(j, replace(run, checks=run.checks - {proof})))
            for name in ("trial", "returned"):
                sample = getattr(run, name)
                for proof in sorted(sample.checks):
                    wrong = replace(sample, checks=sample.checks - {proof})
                    self.reject(exchange(j, replace(run, **{name: wrong})))

    def test_every_measurement_must_be_specific_and_verified(self):
        for j, run in enumerate(RUNS):
            for name in ("trial", "returned"):
                sample = getattr(run, name)
                rows = sample.measurements
                for i, (component, value, _, _) in enumerate(rows):
                    for bad in [rows[i - 1], (component, pin("unrelated"), True, True),
                                (component, value, False, True), (component, value, True, 1)]:
                        wrong = replace(sample, measurements=rows[:i] + (bad,) + rows[i + 1:])
                        self.reject(exchange(j, replace(run, **{name: wrong})))

    def test_no_presumed_recovery_from_same_kernel_or_same_uki(self):
        for field in ("paths", "release", "kernel", "modules", "core_rpm", "signed_uki", "signed_stage2"):
            trial = replace(PLAN.trial, **{field: getattr(PLAN.prior, field)})
            with self.assertRaises(ValueError):
                p.validate_layout(replace(PLAN, trial=trial))
        for field in ("core_rpm", "modules", "kernel"):
            prior = replace(PLAN.prior, **{field: pin("not 95")})
            self.assertRaises(ValueError, p.validate_layout, replace(PLAN, prior=prior))
        for key in (0, 1, 3, 4):
            rows = list(PLAN.trial.measured)
            rows[key] = PLAN.prior.measured[key]
            trial = replace(PLAN.trial, measured=tuple(rows))
            self.assertRaises(ValueError, p.validate_layout, replace(PLAN, trial=trial))

    def test_active_version_is_a_conservative_floor(self):
        self.assertRaises(ValueError, p.validate_layout, replace(PLAN, backup_version=5))
        for trial in (replace(PLAN.trial, security_version=5),
                      replace(PLAN.trial, signed_uki=pin("wrong full signed file")),
                      replace(PLAN.trial, release=PLAN.trial.release.replace("-96.", "-95."))):
            self.assertRaises(ValueError, p.validate_layout, replace(PLAN, trial=trial))

    def test_signed_uki_and_package_binding_both_directions(self):
        run = RUNS[2]
        for role in ("trial", "returned"):
            sample = getattr(run, role)
            for key in ("uname", "uki_uname", "uki_linux", "uki_initrd", "uki_cmdline",
                        "package_dtb", "installed_modules", "attempt"):
                bad = replace(sample, **{key: pin("wrong " + key)})
                self.reject(exchange(2, replace(run, **{role: bad})))
            for bad in [replace(sample, dtb_abi=True), replace(sample, page_bytes=4096)]:
                self.reject(exchange(2, replace(run, **{role: bad})))

    def test_preserve_backup_and_reject_stale_or_revoked_prior(self):
        run = RUNS[2]
        for change in [dict(backup_stage2=pin("changed")), dict(backup_version=4),
                       dict(target=pin("another machine")), dict(policy=pin("other owner")),
                       dict(security_floor=7), dict(prior=replace(PLAN.prior, security_version=4)),
                       dict(prior=replace(PLAN.prior, signed_uki=pin("republished default")))]:
            bad = replace(run.returned, layout=replace(PLAN, **change))
            self.reject(exchange(2, replace(run, returned=bad)))

    def test_unconfirmed_clock_and_missed_deadline(self):
        for j, run in enumerate(RUNS):
            late = shift_after(run.timeline, "hardware-reset", 1)
            end = run.coverage[-1]
            updated = run.coverage[:-1] + ((end[0], end[1], end[2] + 1),)
            self.reject(exchange(j, replace(run, timeline=late, coverage=updated)))
        last = RUNS[2]
        short = shift_after(last.timeline, "desktop-healthy", -1)
        end = last.coverage[-1]
        updated = last.coverage[:-1] + ((end[0], end[1], end[2] - 1),)
        self.reject(exchange(2, replace(last, timeline=short, coverage=updated,
                                        heartbeats=last.heartbeats[:-1] + (last.heartbeats[-1] - 1,))))

    def test_handoff_gaps_and_missed_heartbeats(self):
        for j, run in enumerate(RUNS):
            for index, (name, start, end) in enumerate(run.coverage):
                for edge in [(name, start + 1, end), (name, start, end - 1), ("wrong", start, end)]:
                    phases = run.coverage[:index] + (edge,) + run.coverage[index + 1:]
                    self.reject(exchange(j, replace(run, coverage=phases)))
            self.reject(exchange(j, replace(run, coverage=run.coverage[1:])))
            if j != 2:
                self.reject(exchange(j, replace(run, heartbeats=(1000,))))
        late = RUNS[2]
        ticks = late.heartbeats
        # One omitted five-second sample leaves a ten-second gap, still below 15 seconds.
        p.review(PLAN, exchange(2, replace(late, heartbeats=ticks[:5] + ticks[6:])))
        for bad in [ticks[:5] + ticks[7:], (), ticks[1:], ticks[:-1], ticks[:5] + ticks[4:],
                    ticks + (ticks[-1] + 5000,), (False,) + ticks[1:]]:
            self.reject(exchange(2, replace(late, heartbeats=bad)))

    def test_unconfirmed_debit_prohibits_claim(self):
        run = RUNS[0]
        stages = list(run.timeline)
        stages[2], stages[4] = stages[4], stages[2]
        self.reject(exchange(0, replace(run, timeline=tuple(stages))))
        self.reject(exchange(0, replace(run, trial=replace(run.trial, uname=PLAN.trial.release))))
        self.reject(exchange(0, replace(run, trial=replace(run.trial, boot=pin("relabelled")))))

    def test_replays_and_partial_returns(self):
        self.reject(RUNS[1:])
        self.reject(RUNS + RUNS)
        self.reject(exchange(2, RUNS[1]))
        self.reject(exchange(2, replace(RUNS[2], returned=RUNS[1].returned)))
        self.reject(exchange(2, replace(RUNS[2], returned=replace(RUNS[2].returned, boot=RUNS[2].trial.boot))))
        r = RUNS[2]
        collided = RUNS[1].attempt
        self.reject(exchange(2, replace(r, attempt=collided, returned=replace(r.returned, attempt=collided),
                                        trial=replace(r.trial, attempt=collided))))

    def test_owner_metadata_after_fallback(self):
        self.assertEqual(owner.compare()["prior 95 after reset with spent marker"],
                         ("consistent", "unresolved"))
        self.assertEqual(owner.metadata(spent=False, chosen=None, kernel=owner.TRIAL),
                         ("consistent", "clear"))

    @classmethod
    def tearDownClass(cls):
        print("Rejected %d incomplete or inconsistent review inputs." % cls.refused)


if __name__ == "__main__":
    unittest.main(verbosity=2)
