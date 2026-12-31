import errno
import os
from pathlib import Path
import stat
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "power") not in sys.path:
    sys.path.insert(0, str(ROOT / "power"))

from aurora_qos.adapters.base import DesktopSnapshot, WindowInfo
from aurora_qos.config import QosConfig
from aurora_qos.enforcer import (
    DEFAULT_IOPRIO_BE,
    QosEnforcer,
    TIER_FOCUSED,
    TIER_HIDDEN,
    TIER_NEUTRAL,
    TIER_SHIELD,
    classify_apps,
    is_tier0_pid,
)
from aurora_qos.power import PowerState
from aurora_qos.state import StateStore, recover_state
from aurora_qos.syscalls import (
    IOPRIO_CLASS_BE,
    IOPRIO_CLASS_IDLE,
    IOPRIO_WHO_PROCESS,
    SCHED_BATCH,
    SCHED_DEADLINE,
    SCHED_EXT,
    SCHED_FIFO,
    SCHED_FLAG_KEEP_ALL,
    SCHED_FLAG_KEEP_PARAMS,
    SCHED_FLAG_RESET_ON_FORK,
    SCHED_FLAG_UTIL_CLAMP_MAX,
    SCHED_FLAG_UTIL_CLAMP_MIN,
    SCHED_IDLE,
    SCHED_NORMAL,
    SCHED_RR,
    SchedAttr,
    SyscallOps,
    UCLAMP_RESET,
    ioprio_prio_class,
    ioprio_prio_value,
)
from aurora_qos.topology import CpuCluster, CpuTopology, compute_ecore_uclamp_max


class FakeSyscalls(SyscallOps):
    split_fair_updates = True

    def __init__(self):
        self.uclamp_supported = True
        self.attrs: dict[int, SchedAttr] = {}
        self.base_slice = 2_800_000
        self.custom_slices: set[int] = set()
        self.ioprios: dict[int, int] = {}
        self.set_calls: list[tuple[int, SchedAttr]] = []
        self.fail_tids: set[int] = set()
        self.fail_ioprio_get_tids: set[int] = set()

    def init_thread(self, tid: int, policy: int = SCHED_NORMAL, nice: int = 0, prio: int = 0, umin: int = 0, umax: int = 1024, ioprio: int = 0, flags: int = 0, runtime: int = 0):
        a = SchedAttr()
        a.sched_policy = policy
        a.sched_nice = nice
        a.sched_priority = prio
        a.sched_flags = flags
        a.sched_util_min = umin
        a.sched_util_max = umax
        a.sched_runtime = runtime or self.base_slice
        if runtime:
            self.custom_slices.add(tid)
        else:
            self.custom_slices.discard(tid)
        self.attrs[tid] = a
        self.ioprios[tid] = ioprio

    def unprivileged_setattr(self, tid, attr):
        """Model the reset permission check on an ordinary application update."""
        from aurora_qos.syscalls import SCHED_FLAG_KEEP_POLICY

        if self.attrs[tid].sched_flags & SCHED_FLAG_RESET_ON_FORK and not (
            attr.sched_flags & (SCHED_FLAG_RESET_ON_FORK | SCHED_FLAG_KEEP_POLICY)
        ):
            raise OSError(errno.EPERM, "cannot clear scheduler reset flag")
        self.sched_setattr(tid, attr)

    def fork_worker(self, parent, worker):
        """Model sched_fork and uclamp_fork for ordinary fair threads."""
        child = self.attrs[parent].clone()
        if child.sched_flags & SCHED_FLAG_RESET_ON_FORK:
            child.sched_flags &= ~SCHED_FLAG_RESET_ON_FORK
            child.sched_runtime = self.base_slice
            self.custom_slices.discard(worker)
            child.sched_nice = max(0, child.sched_nice)
            child.sched_util_min = 0
            child.sched_util_max = 1024
        elif parent in self.custom_slices:
            self.custom_slices.add(worker)
        else:
            self.custom_slices.discard(worker)
        self.attrs[worker] = child
        self.ioprios[worker] = self.ioprios[parent]

    def change_base_slice(self, duration):
        self.base_slice = duration
        for tid, attr in self.attrs.items():
            if tid not in self.custom_slices:
                attr.sched_runtime = duration

    def fair_slice_runtime(self, tid, current, proc_root):
        return current.sched_runtime if tid in self.custom_slices else 0

    def set_fair_policy(self, tid, policy, reset):
        attr = self.sched_getattr(tid)
        attr.sched_policy = policy
        attr.sched_flags = SCHED_FLAG_RESET_ON_FORK if reset else 0
        attr._preserve_slice = True
        self.sched_setattr(tid, attr)

    def get_static_nice(self, tid):
        return self.attrs[tid].sched_nice

    def set_fair_nice(self, tid, nice):
        attr = self.sched_getattr(tid)
        attr.sched_nice = nice
        attr._preserve_slice = True
        self.sched_setattr(tid, attr)

    def sched_getattr(self, tid: int) -> SchedAttr:
        if tid not in self.attrs:
            raise OSError(errno.ESRCH, "No such process")
        return self.attrs[tid].clone()

    def sched_setattr(self, tid: int, attr: SchedAttr) -> None:
        if tid in self.fail_tids:
            raise OSError(errno.EPERM, "Operation not permitted")
        if tid not in self.attrs:
            raise OSError(errno.ESRCH, "No such process")
        cur = self.attrs[tid].clone()
        from aurora_qos.syscalls import (
            SCHED_FLAG_KEEP_PARAMS,
            SCHED_FLAG_KEEP_POLICY,
            SCHED_FLAG_RESET_ON_FORK,
            SCHED_FLAG_UTIL_CLAMP_MAX,
            SCHED_FLAG_UTIL_CLAMP_MIN,
        )

        if not (attr.sched_flags & SCHED_FLAG_KEEP_POLICY):
            cur.sched_policy = attr.sched_policy
            cur.sched_flags = attr.sched_flags & SCHED_FLAG_RESET_ON_FORK
        if not (attr.sched_flags & SCHED_FLAG_KEEP_PARAMS):
            cur.sched_nice = attr.sched_nice
            cur.sched_priority = attr.sched_priority
            if not getattr(attr, "_preserve_slice", False):
                cur.sched_runtime = attr.sched_runtime or self.base_slice
                if attr.sched_runtime:
                    self.custom_slices.add(tid)
                else:
                    self.custom_slices.discard(tid)
        if attr.sched_flags & SCHED_FLAG_UTIL_CLAMP_MIN:
            cur.sched_util_min = 0 if attr.sched_util_min == UCLAMP_RESET else attr.sched_util_min
        if attr.sched_flags & SCHED_FLAG_UTIL_CLAMP_MAX:
            cur.sched_util_max = 1024 if attr.sched_util_max == UCLAMP_RESET else attr.sched_util_max
        self.attrs[tid] = cur
        self.set_calls.append((tid, attr.clone()))

    def ioprio_get(self, tid: int, who: int = IOPRIO_WHO_PROCESS) -> int:
        if tid in self.fail_ioprio_get_tids:
            raise OSError(errno.EIO, "Input/output error")
        if tid not in self.ioprios:
            raise OSError(errno.ESRCH, "No such process")
        return self.ioprios[tid]

    def ioprio_set(self, tid: int, ioprio: int, who: int = IOPRIO_WHO_PROCESS) -> None:
        if tid in self.fail_tids:
            raise OSError(errno.EPERM, "Operation not permitted")
        self.ioprios[tid] = ioprio


def _make_m4_topology() -> CpuTopology:
    ecap = 520
    return CpuTopology(
        clusters=(
            CpuCluster(0, (0, 1, 2, 3), (0, 1, 2, 3), ecap, 2592000),
            CpuCluster(4, (4, 5, 6, 7), (4, 5, 6, 7), 1024, 4512000),
        ),
        cpu_capacities={0: ecap, 1: ecap, 2: ecap, 3: ecap, 4: 1024, 5: 1024, 6: 1024, 7: 1024},
        e_cpus=(0, 1, 2, 3),
        p_cpus=(4, 5, 6, 7),
        other_cpus=(),
        offline_cpus=(),
        e_capacity=ecap,
        p_capacity=1024,
        is_asymmetric=True,
        ecore_uclamp_max=compute_ecore_uclamp_max(ecap),
    )


def _make_fake_proc(
    proc_root: Path,
    pid: int,
    *,
    comm: str,
    starttime: int,
    cgroup_rel: str,
    tids=None,
    uid: int = 1000,
    euid: int | None = None,
    ppid: int = 0,
):
    eff = uid if euid is None else euid
    pdir = proc_root / str(pid)
    pdir.mkdir(parents=True, exist_ok=True)
    (pdir / "comm").write_text(comm + "\n", encoding="utf-8")
    (pdir / "cmdline").write_bytes(comm.encode("utf-8") + b"\x00")
    (pdir / "cgroup").write_text(f"0::{cgroup_rel}\n", encoding="utf-8")
    (pdir / "status").write_text(f"Name:\t{comm}\nUid:\t{uid}\t{eff}\t{eff}\t{eff}\n", encoding="utf-8")
    # /proc/<pid>/stat: pid (comm) state ppid + 17 fields + starttime (field 22 = index 19 after ')')
    stat_fields = ["S", str(ppid)] + ["0"] * 17 + [str(starttime)] + ["0"] * 10
    stat_line = f"{pid} ({comm}) " + " ".join(stat_fields) + "\n"
    (pdir / "stat").write_text(stat_line, encoding="utf-8")
    for tid in (tids or [pid]):
        tdir = pdir / "task" / str(tid)
        tdir.mkdir(parents=True, exist_ok=True)
        # Also populate /proc/<tid>/stat and /proc/<tid>/status for per-tid checks.
        tid_root = proc_root / str(tid)
        tid_root.mkdir(parents=True, exist_ok=True)
        (tid_root / "stat").write_text(f"{tid} ({comm}) " + " ".join(stat_fields) + "\n", encoding="utf-8")
        (tid_root / "status").write_text(f"Name:\t{comm}\nUid:\t{uid}\t{eff}\t{eff}\t{eff}\n", encoding="utf-8")


def _make_app_cgroup(cg_root: Path, rel: str, pids, *, ancestor_mem_low: str = "2147483648", leaf_mem_low: str = "0"):
    parts = [p for p in rel.strip("/").split("/") if p]
    cur = cg_root
    for i, part in enumerate(parts):
        cur = cur / part
        cur.mkdir(parents=True, exist_ok=True)
        if i < len(parts) - 1:
            (cur / "memory.low").write_text(ancestor_mem_low + "\n", encoding="utf-8")
    (cur / "cpu.weight").write_text("100\n", encoding="utf-8")
    (cur / "io.weight").write_text("default 100\n", encoding="utf-8")
    (cur / "cpu.uclamp.min").write_text("0.00\n", encoding="utf-8")
    (cur / "cpu.uclamp.max").write_text("max\n", encoding="utf-8")
    (cur / "memory.low").write_text(leaf_mem_low + "\n", encoding="utf-8")
    (cur / "memory.current").write_text(str(200 * 1024 * 1024) + "\n", encoding="utf-8")
    (cur / "cgroup.procs").write_text("\n".join(str(p) for p in pids) + "\n", encoding="utf-8")
    (cur / "cgroup.threads").write_text("\n".join(str(p) for p in pids) + "\n", encoding="utf-8")
    return cur


class EnforcerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.proc = self.base / "proc"
        self.cg = self.base / "cgroup"
        self.state_path = self.base / "run" / "state.json"
        self.proc.mkdir()
        self.cg.mkdir()
        self.syscalls = FakeSyscalls()
        self.state = StateStore(str(self.state_path))
        self.topo = _make_m4_topology()

    def tearDown(self):
        self.tmp.cleanup()

    def _scheduler_fixture(self, pid, *, demote=False, **attrs):
        rel = f"/user.slice/user-1000.slice/app.slice/app-sched{pid}.scope"
        cg = _make_app_cgroup(self.cg, rel, [pid])
        _make_fake_proc(self.proc, pid, comm="browser", starttime=pid, cgroup_rel=rel)
        self.syscalls.init_thread(pid, ioprio=DEFAULT_IOPRIO_BE, **attrs)
        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on" if demote else "off"),
            self.topo, self.syscalls, self.state,
            proc_root=str(self.proc), cgroup_root=str(self.cg),
            session_uid=1000, foreground_busy_fn=lambda _: True, persist_state=True,
        )
        return enf, cg

    def test_rejected_cap_with_previous_ownership_preserves_new_fifo(self):
        from unittest import mock

        for pid, demote in ((12001, False), (12002, True)):
            with self.subTest(demote=demote):
                enf, _ = self._scheduler_fixture(pid, demote=demote, flags=SCHED_FLAG_RESET_ON_FORK)
                self.assertTrue(enf._apply_tier3_pid(pid, 415))
                self.assertEqual(self.syscalls.attrs[pid].sched_util_max, 415)
                calls = []

                def acquire_fifo(tid, attr):
                    calls.append(attr)
                    self.assertEqual(tid, pid)
                    self.assertTrue(attr.sched_flags & SCHED_FLAG_UTIL_CLAMP_MAX)
                    live = self.syscalls.attrs[tid]
                    live.sched_policy = SCHED_FIFO
                    live.sched_priority = 10
                    live.sched_util_min = 400
                    raise OSError(errno.EINVAL, "new minimum exceeds requested maximum")

                with mock.patch.object(self.syscalls, "sched_setattr", side_effect=acquire_fifo):
                    self.assertFalse(enf._apply_tier3_pid(pid, 350))
                self.assertEqual(len(calls), 1)
                live = self.syscalls.attrs[pid]
                self.assertEqual((live.sched_policy, live.sched_priority), (SCHED_FIFO, 10))
                self.assertEqual(self.state.threads[str(pid)]["written"]["uclamp_max"], 415)
                self.assertNotIn("pending_written", self.state.threads[str(pid)])

    def test_rejected_cap_defers_when_fallback_identity_or_inspection_changes(self):
        from unittest import mock

        for pid, failure in ((12003, "uid"), (12004, "generation"), (12005, "read")):
            with self.subTest(failure=failure):
                enf, _ = self._scheduler_fixture(pid, flags=SCHED_FLAG_RESET_ON_FORK)
                self.assertTrue(enf._apply_tier3_pid(pid, 415))
                real_get = self.syscalls.sched_getattr
                rejected = []

                def reject(tid, attr):
                    rejected.append(attr)
                    if failure == "uid":
                        (self.proc / str(pid) / "status").write_text("Uid: 1001 1001 1001 1001\n")
                    elif failure == "generation":
                        _make_fake_proc(self.proc, pid, comm="browser", starttime=999, cgroup_rel="/")
                    raise OSError(errno.EINVAL, "rejected")

                def inspect(tid):
                    if rejected and failure == "read":
                        raise OSError(errno.EIO, "temporary read failure")
                    return real_get(tid)

                with mock.patch.object(self.syscalls, "sched_setattr", side_effect=reject), \
                     mock.patch.object(self.syscalls, "sched_getattr", side_effect=inspect):
                    self.assertFalse(enf._apply_tier3_pid(pid, 350))
                self.assertEqual(len(rejected), 1)
                self.assertEqual(self.state.threads[str(pid)]["written"]["uclamp_max"], 415)

    def test_custom_fair_slice_survives_boost_cap_and_scheduler_transitions(self):
        pid = 12006
        enf, _ = self._scheduler_fixture(pid, flags=SCHED_FLAG_RESET_ON_FORK, runtime=3_000_000)
        self.assertTrue(enf._apply_tier1_pid(pid, PowerState("balanced", on_ac=True)))
        self.assertEqual(self.syscalls.attrs[pid].sched_util_min, 256)
        self.assertEqual(self.syscalls.attrs[pid].sched_runtime, 3_000_000)
        self.assertTrue(enf._apply_tier3_pid(pid, 415))
        self.assertEqual(self.syscalls.attrs[pid].sched_util_max, 415)
        self.assertEqual(self.syscalls.attrs[pid].sched_runtime, 3_000_000)
        self.assertTrue(enf._restore_pid(pid))
        self.assertEqual(self.syscalls.attrs[pid].sched_runtime, 3_000_000)
        self.assertTrue(all(attr.sched_flags & SCHED_FLAG_KEEP_PARAMS for _, attr in self.syscalls.set_calls))
        self.assertTrue(enf._apply_tier3_pid(pid, 415, thread_demotion=True))
        live = self.syscalls.attrs[pid]
        self.assertEqual((live.sched_policy, live.sched_nice), (SCHED_BATCH, 10))
        self.assertEqual(live.sched_runtime, 3_000_000)
        update = self.syscalls.attrs[pid].clone()
        update.sched_runtime = 4_000_000
        self.syscalls.unprivileged_setattr(pid, update)
        self.assertTrue(enf._restore_pid(pid))
        live = self.syscalls.attrs[pid]
        self.assertEqual((live.sched_policy, live.sched_nice), (SCHED_NORMAL, 0))
        self.assertEqual(live.sched_runtime, 4_000_000)

    def test_custom_clamp_inheritance_uses_cgroup_without_new_reset_flag(self):
        for pid, focused, umin, umax in ((12007, True, 0, 600), (12008, False, 100, 1024)):
            with self.subTest(focused=focused):
                enf, cg = self._scheduler_fixture(pid, umin=umin, umax=umax)
                snap = DesktopSnapshot(
                    "kwin", 500, "kwin_wayland", has_visibility=True,
                    focused_pid=pid if focused else None,
                    windows=(WindowInfo("w1", pid, "browser", focused=focused, visible=focused),),
                )
                for now in (0.0, 2.0):
                    enf.apply(snap, PowerState("balanced", on_ac=focused), now=now)
                live = self.syscalls.attrs[pid]
                self.assertFalse(live.sched_flags & SCHED_FLAG_RESET_ON_FORK)
                self.assertEqual((live.sched_util_min, live.sched_util_max), (umin, umax))
                self.assertFalse(any(tid == pid for tid, _ in self.syscalls.set_calls))
                if focused:
                    self.assertEqual((cg / "cpu.uclamp.min").read_text().strip(), "25.00")
                else:
                    self.assertNotEqual((cg / "cpu.uclamp.max").read_text().strip(), "max")
                enf.restore_all()

    def test_external_clamp_during_tier_change_never_acquires_reset(self):
        pid = 12009
        enf, _ = self._scheduler_fixture(pid)
        self.assertTrue(enf._apply_tier1_pid(pid, PowerState("balanced", on_ac=True)))
        self.syscalls.attrs[pid].sched_util_max = 700
        self.assertTrue(enf._apply_tier3_pid(pid, 415))
        live = self.syscalls.attrs[pid]
        self.assertEqual((live.sched_flags, live.sched_util_min, live.sched_util_max), (0, 0, 700))
        self.assertNotIn(str(pid), self.state.threads)

    def test_external_opposite_clamp_preserved_on_cached_pass(self):
        for pid, focused in ((12010, True), (12011, False)):
            with self.subTest(focused=focused):
                enf, _ = self._scheduler_fixture(pid)
                if focused:
                    apply = lambda: enf._apply_tier1_pid(pid, PowerState("balanced", on_ac=True))
                else:
                    apply = lambda: enf._apply_tier3_pid(pid, 415)
                self.assertTrue(apply())
                self.assertEqual(self.syscalls.attrs[pid].sched_flags, 0)
                if focused:
                    self.syscalls.attrs[pid].sched_util_max = 700
                else:
                    self.syscalls.attrs[pid].sched_util_min = 100
                self.assertTrue(apply())
                live = self.syscalls.attrs[pid]
                self.assertEqual(live.sched_flags, 0)
                self.assertEqual((live.sched_util_min, live.sched_util_max), (0, 700) if focused else (100, 1024))
                self.assertNotIn(str(pid), self.state.threads)

    def test_combined_restore_einval_rechecks_identity_before_retry(self):
        from unittest import mock

        pid = 12012
        enf, _ = self._scheduler_fixture(pid, demote=True, flags=SCHED_FLAG_RESET_ON_FORK)
        self.assertTrue(enf._apply_tier3_pid(pid, 415))
        calls = []

        def reject(tid, attr):
            calls.append(attr)
            (self.proc / str(tid) / "status").write_text("Uid: 1001 1001 1001 1001\n")
            raise OSError(errno.EINVAL, "changed identity")

        with mock.patch.object(self.syscalls, "sched_setattr", side_effect=reject):
            self.assertFalse(enf._restore_thread_entry(pid, self.state.threads[str(pid)]))
        self.assertEqual(len(calls), 1)
        self.assertIn("sched", self.state.threads[str(pid)]["owned"])

    def test_dropping_demotion_does_not_reset_restored_negative_nice_on_fork(self):
        pid = 12013
        enf, _ = self._scheduler_fixture(pid, demote=True, nice=-4)
        self.assertTrue(enf._apply_tier3_pid(pid, 415))
        live = self.syscalls.attrs[pid]
        self.assertEqual((live.sched_policy, live.sched_nice), (SCHED_BATCH, 10))
        self.assertTrue(enf._apply_tier3_pid(pid, 415, thread_demotion=False))
        live = self.syscalls.attrs[pid]
        self.assertEqual((live.sched_policy, live.sched_nice), (SCHED_NORMAL, -4))
        self.assertEqual((live.sched_flags, live.sched_util_max), (0, 1024))

    def test_f1_inherited_worker_revalidated_after_first_ownership_flush(self):
        from unittest import mock

        for index, change in enumerate(("fifo", "uid", "generation", "drop")):
            with self.subTest(change=change):
                pid = 12100 + 2 * index
                worker = pid + 1
                enf, cg = self._scheduler_fixture(pid, demote=True)
                self.assertTrue(enf._apply_tier3_pid(pid, 415))
                parent = self.syscalls.attrs[pid]
                self.assertEqual((parent.sched_policy, parent.sched_nice), (SCHED_BATCH, 10))
                self.assertEqual(parent.sched_flags, 0)
                self.syscalls.fork_worker(pid, worker)
                self.syscalls.attrs[worker].sched_util_min = 100
                rel = "/" + str(cg.relative_to(self.cg))
                _make_fake_proc(self.proc, pid, comm="browser", starttime=pid, cgroup_rel=rel, tids=[pid, worker])
                for tid in (pid, worker):
                    (self.proc / str(tid) / "timerslack_ns").write_text("50000")
                flush = self.state.flush
                changed = []

                def change_on_first_flush(*args, **kwargs):
                    result = flush(*args, **kwargs)
                    if not changed and "sched" in self.state.threads.get(str(worker), {}).get("owned", ()):
                        changed.append(True)
                        if change == "uid":
                            (self.proc / str(worker) / "status").write_text("Uid: 1001 1001 1001 1001\n")
                        elif change == "generation":
                            _make_fake_proc(self.proc, worker, comm="media", starttime=90000, cgroup_rel=rel)
                        else:
                            self.syscalls.attrs[worker].sched_policy = SCHED_FIFO
                            self.syscalls.attrs[worker].sched_priority = 10
                    return result

                with mock.patch.object(self.state, "flush", side_effect=change_on_first_flush):
                    result = enf._apply_tier3_pid(pid, 415, thread_demotion=change != "drop",
                                                 timerslack_ns=100_000_000 if change == "drop" else None)
                self.assertTrue(changed)
                self.assertFalse(result)
                self.assertFalse(any(tid == worker for tid, _ in self.syscalls.set_calls))
                if change in ("fifo", "drop"):
                    enf._restore_pid(pid)
                    live = self.syscalls.attrs[worker]
                    self.assertEqual((live.sched_policy, live.sched_priority), (SCHED_FIFO, 10))

    def test_f2_f3_fair_slice_and_late_clamp_inheritance_before_next_pass(self):
        for pid, focused, demote in ((12200, True, False), (12210, False, False), (12220, False, True)):
            with self.subTest(focused=focused, demote=demote):
                worker = pid + 1
                enf, cg = self._scheduler_fixture(pid, demote=demote, runtime=3_000_000)
                snap = DesktopSnapshot(
                    "kwin", 500, "kwin_wayland", has_visibility=True,
                    focused_pid=pid if focused else None,
                    windows=(WindowInfo("w1", pid, "browser", focused=focused, visible=focused),),
                )
                for now in (0.0, 2.0):
                    enf.apply(snap, PowerState("balanced", on_ac=focused), now=now)
                live = self.syscalls.attrs[pid]
                self.assertEqual((live.sched_policy, live.sched_nice),
                                 (SCHED_BATCH, 10) if demote else (SCHED_NORMAL, 0))
                self.assertEqual(live.sched_runtime, 3_000_000)
                # A regular application can still change its fair slice.
                update = live.clone()
                update.sched_flags = 0
                update.sched_runtime = 4_000_000
                self.syscalls.unprivileged_setattr(pid, update)
                self.assertEqual(self.syscalls.attrs[pid].sched_runtime, 4_000_000)

                clamps = SchedAttr()
                clamps.sched_flags = SCHED_FLAG_KEEP_ALL | SCHED_FLAG_UTIL_CLAMP_MIN | SCHED_FLAG_UTIL_CLAMP_MAX
                clamps.sched_util_min, clamps.sched_util_max = 100, 600
                self.syscalls.unprivileged_setattr(pid, clamps)
                self.syscalls.fork_worker(pid, worker)
                rel = "/" + str(cg.relative_to(self.cg))
                _make_fake_proc(self.proc, pid, comm="browser", starttime=pid, cgroup_rel=rel, tids=[pid, worker])
                for restore in (False, True):
                    if restore:
                        enf.restore_all()
                    child = self.syscalls.attrs[worker]
                    self.assertEqual(child.sched_runtime, 4_000_000)
                    self.assertEqual((child.sched_util_min, child.sched_util_max), (100, 600))
                    self.assertFalse(child.sched_flags & SCHED_FLAG_RESET_ON_FORK)
                self.assertEqual((child.sched_policy, child.sched_nice), (SCHED_NORMAL, 0))

    def test_fair_slice_default_custom_and_retry_follow_kernel_changes(self):
        from unittest import mock

        for index, (runtime, retry) in enumerate(((0, False), (0, True), (2_800_000, False), (3_000_000, True))):
            with self.subTest(runtime=runtime, retry=retry):
                pid = 13300 + 10 * index
                self.syscalls.change_base_slice(2_800_000)
                enf, _ = self._scheduler_fixture(pid, demote=True, runtime=runtime,
                                                 flags=SCHED_FLAG_RESET_ON_FORK if retry else 0)
                original = self.syscalls.sched_setattr
                rejected = []

                def reject_cap(tid, attr):
                    if retry and attr.sched_flags & SCHED_FLAG_UTIL_CLAMP_MAX:
                        rejected.append(True)
                        raise OSError(errno.EINVAL, "cap rejected")
                    return original(tid, attr)

                with mock.patch.object(self.syscalls, "sched_setattr", side_effect=reject_cap):
                    enf._apply_tier3_pid(pid, 415)
                self.assertEqual(bool(rejected), retry)
                self.assertEqual(self.syscalls.attrs[pid].sched_policy, SCHED_BATCH)
                self.assertEqual(self.syscalls.attrs[pid].sched_nice, 10)
                self.assertEqual(pid in self.syscalls.custom_slices, bool(runtime))
                if runtime == 3_000_000:
                    update = self.syscalls.attrs[pid].clone()
                    update.sched_runtime = 4_000_000
                    self.syscalls.unprivileged_setattr(pid, update)
                    runtime = 4_000_000
                self.assertTrue(enf._restore_pid(pid))
                self.syscalls.change_base_slice(2_100_000)
                self.assertEqual(self.syscalls.attrs[pid].sched_runtime, runtime or 2_100_000)
                self.assertEqual(pid in self.syscalls.custom_slices, bool(runtime))
                self.syscalls.fork_worker(pid, pid + 1)
                self.syscalls.change_base_slice(1_400_000)
                self.assertEqual(self.syscalls.attrs[pid].sched_runtime, runtime or 1_400_000)
                child_runtime = 1_400_000 if retry else (runtime or 1_400_000)
                self.assertEqual(self.syscalls.attrs[pid + 1].sched_runtime, child_runtime)

    def test_fair_demotion_and_release_use_one_scheduler_write_and_preserve_slice_ownership(self):
        from unittest import mock

        cases = (
            (SCHED_NORMAL, -4, SCHED_BATCH, 10),
            (SCHED_NORMAL, 0, SCHED_BATCH, 10),
            (SCHED_NORMAL, 9, SCHED_BATCH, 10),
            (SCHED_BATCH, 3, SCHED_BATCH, 10),
            (SCHED_NORMAL, 10, SCHED_BATCH, 10),
            (SCHED_NORMAL, 14, SCHED_BATCH, 14),
            (SCHED_BATCH, 14, SCHED_BATCH, 14),
        )
        for idx, (policy, nice, target_policy, target_nice) in enumerate(cases):
            for custom in (False, True):
                with self.subTest(policy=policy, nice=nice, custom=custom):
                    pid = 13200 + 2 * idx + int(custom)
                    self.syscalls.change_base_slice(2_800_000)
                    runtime = 2_800_000 if custom else 0
                    enf, _ = self._scheduler_fixture(pid, demote=True, policy=policy, nice=nice, runtime=runtime)
                    change_nice = nice != target_nice
                    change_policy = policy != target_policy
                    self.syscalls.set_calls.clear()
                    with mock.patch.object(self.syscalls, "set_fair_nice",
                                           wraps=self.syscalls.set_fair_nice) as set_nice, \
                         mock.patch.object(self.syscalls, "set_fair_policy",
                                           wraps=self.syscalls.set_fair_policy) as set_policy:
                        self.assertTrue(enf._apply_tier3_pid(pid, None))
                        live = self.syscalls.attrs[pid]
                        self.assertEqual((live.sched_policy, live.sched_nice), (target_policy, target_nice))
                        self.assertEqual(len(self.syscalls.set_calls), int(change_nice or change_policy))
                        self.assertEqual(pid in self.syscalls.custom_slices, custom)
                        self.syscalls.change_base_slice(2_100_000)
                        self.assertEqual(live.sched_runtime, runtime or 2_100_000)
                        self.assertTrue(enf._restore_pid(pid))
                        self.assertEqual(len(self.syscalls.set_calls), 2 * int(change_nice or change_policy))
                        self.assertEqual(set_nice.call_count, 2 * int(change_nice and not change_policy))
                        self.assertEqual(set_policy.call_count, 2 * int(change_policy and not change_nice))
                        if change_policy and change_nice:
                            # Neither intermediate BATCH/original-nice nor
                            # NORMAL/+10 may ever be visible to a fork.
                            self.assertEqual(
                                [(a.sched_policy, a.sched_nice, a.sched_runtime)
                                 for _, a in self.syscalls.set_calls],
                                [(target_policy, target_nice, runtime), (policy, nice, runtime)],
                            )
                    self.syscalls.change_base_slice(1_400_000)
                    live = self.syscalls.attrs[pid]
                    self.assertEqual((live.sched_policy, live.sched_nice), (policy, nice))
                    self.assertEqual(live.sched_runtime, runtime or 1_400_000)
                    self.assertEqual(pid in self.syscalls.custom_slices, custom)

    def test_release_observes_equal_length_slice_ownership_changed_while_hidden(self):
        for pid, custom in ((13245, False), (13246, True)):
            with self.subTest(custom=custom):
                self.syscalls.change_base_slice(2_800_000)
                enf, _ = self._scheduler_fixture(pid, demote=True, runtime=0 if custom else 2_800_000)
                self.assertTrue(enf._apply_tier3_pid(pid, None))
                self.assertEqual(pid in self.syscalls.custom_slices, not custom)
                # A simultaneous clamp update makes Linux process the
                # requested slice even when its effective length is unchanged.
                app = self.syscalls.sched_getattr(pid)
                app.sched_flags = SCHED_FLAG_UTIL_CLAMP_MAX
                app.sched_util_max = 700
                app.sched_runtime = 2_800_000 if custom else 0
                self.syscalls.unprivileged_setattr(pid, app)
                self.assertEqual(self.syscalls.attrs[pid].sched_runtime, 2_800_000)
                self.assertTrue(enf._restore_pid(pid))
                self.syscalls.change_base_slice(1_400_000)
                live = self.syscalls.attrs[pid]
                self.assertEqual((live.sched_policy, live.sched_nice), (SCHED_NORMAL, 0))
                self.assertEqual(live.sched_util_max, 700)
                self.assertEqual(live.sched_runtime, 2_800_000 if custom else 1_400_000)
                self.assertEqual(pid in self.syscalls.custom_slices, custom)

    def test_dual_field_demotion_and_release_combine_clamps_in_the_atomic_write(self):
        for pid, runtime in ((13250, 0), (13251, 2_800_000)):
            with self.subTest(runtime=runtime):
                self.syscalls.change_base_slice(2_800_000)
                enf, _ = self._scheduler_fixture(pid, demote=True, runtime=runtime, flags=SCHED_FLAG_RESET_ON_FORK)
                self.syscalls.set_calls.clear()
                self.assertTrue(enf._apply_tier3_pid(pid, 415))
                self.assertTrue(enf._restore_pid(pid))
                self.assertEqual(len(self.syscalls.set_calls), 2)
                for (_, written), expected in zip(self.syscalls.set_calls,
                                                  ((SCHED_BATCH, 10, 415), (SCHED_NORMAL, 0, UCLAMP_RESET))):
                    self.assertEqual((written.sched_policy, written.sched_nice, written.sched_util_max), expected)
                    self.assertTrue(written.sched_flags & SCHED_FLAG_UTIL_CLAMP_MAX)
                    self.assertTrue(written.sched_flags & SCHED_FLAG_RESET_ON_FORK)
                    self.assertEqual(written.sched_runtime, runtime)
                self.assertEqual(pid in self.syscalls.custom_slices, bool(runtime))

    def test_policy_only_demotion_preserves_later_nice_change(self):
        from itertools import product

        power = PowerState("balanced", on_ac=True)
        cases = product(("neutral", "focus", "shutdown", "restart"), (10, 14), (False, True), (0, 4_000_000))
        for idx, (mode, nice, repeat, runtime) in enumerate(cases):
            with self.subTest(mode=mode, nice=nice, repeat=repeat, runtime=runtime):
                pid = 17500 + 5 * idx
                tid = pid + 1
                self.state = StateStore(str(self.state_path))
                enf = self._inheritance_fixture(pid, tier3_thread_demotion="on")
                self._add_worker(tid)
                self.syscalls.init_thread(tid, nice=nice, runtime=runtime, ioprio=DEFAULT_IOPRIO_BE,
                                          flags=SCHED_FLAG_RESET_ON_FORK)
                enf.demotion_grace_seconds = 0
                enf.apply(self._kwin_snapshot(pid), power)
                live = self.syscalls.attrs[tid]
                self.assertEqual((live.sched_policy, live.sched_nice), (SCHED_BATCH, nice))
                # One child renices itself and one copies the parent's
                # updated nice. Neither has changed its inherited policy.
                for child in (tid + 1, tid + 2):
                    if child == tid + 2:
                        self.syscalls.set_fair_nice(tid, 16)
                    self._add_worker(child)
                    self.syscalls.fork_worker(tid, child)
                    if child == tid + 1:
                        self.syscalls.set_fair_nice(child, 16)
                    if runtime:
                        custom = self.syscalls.sched_getattr(child)
                        custom.sched_runtime = runtime
                        self.syscalls.unprivileged_setattr(child, custom)
                if repeat:
                    for _ in range(2):
                        enf.apply(self._kwin_snapshot(pid), power)
                        active = self.syscalls.attrs[tid]
                        self.assertEqual((active.sched_policy, active.sched_nice), (SCHED_BATCH, 16))
                        saved = self.state.threads[str(tid)]
                        self.assertEqual((saved["policy"], saved["nice"]), (SCHED_NORMAL, 16))
                        self.assertIn("sched", saved["owned"])
                if mode == "restart":
                    result = recover_state(str(self.state_path), self.syscalls, str(self.proc), str(self.cg))
                    self.assertTrue(result.clean, result.errors)
                else:
                    if mode != "shutdown":
                        enf.apply(self._kwin_snapshot(pid, visible=True, focused=mode == "focus"), power)
                        live = self.syscalls.attrs[tid]
                        self.assertEqual((live.sched_policy, live.sched_nice), (SCHED_NORMAL, 16))
                        if mode == "focus":
                            saved = self.state.threads[str(tid)]
                            self.assertEqual((saved["policy"], saved["nice"]), (SCHED_NORMAL, 16))
                    enf.restore_all()
                self.syscalls.change_base_slice(2_500_000)
                live = self.syscalls.attrs[tid]
                self.assertEqual((live.sched_policy, live.sched_nice), (SCHED_NORMAL, 16))
                self.assertEqual(live.sched_flags & SCHED_FLAG_RESET_ON_FORK, SCHED_FLAG_RESET_ON_FORK)
                self.assertEqual(live.sched_runtime, runtime or 2_500_000)
                self.assertEqual(self.syscalls.ioprios[tid], DEFAULT_IOPRIO_BE)
                for child in (tid + 1, tid + 2):
                    live = self.syscalls.attrs[child]
                    self.assertEqual((live.sched_policy, live.sched_nice), (SCHED_NORMAL, 16))
                    self.assertEqual(live.sched_runtime, runtime or 2_500_000)
                    self.assertEqual(self.syscalls.ioprios[child], DEFAULT_IOPRIO_BE)

    def test_policy_only_parent_cannot_claim_another_batch_source_after_renice(self):
        from itertools import product

        for idx, (mode, original_nice) in enumerate(product(("focus", "restart"), (3, 16))):
            with self.subTest(mode=mode, original_nice=original_nice):
                pid = 18200 + idx * 10
                self.state = StateStore(str(self.state_path))
                enf = self._inheritance_fixture(pid, tier3_thread_demotion="on")
                self.syscalls.init_thread(pid, nice=14, ioprio=DEFAULT_IOPRIO_BE)
                self._add_worker(pid + 1, policy=SCHED_BATCH, nice=original_nice, ioprio=DEFAULT_IOPRIO_BE)
                self.assertTrue(enf._apply_tier3_pid(pid, None))
                self._add_worker(pid + 2)
                self.syscalls.fork_worker(pid + 1, pid + 2)
                self.syscalls.set_fair_nice(pid + 2, 16)
                if mode == "restart":
                    result = recover_state(str(self.state_path), self.syscalls, str(self.proc), str(self.cg))
                    self.assertTrue(result.clean, result.errors)
                else:
                    self.assertTrue(enf._apply_tier1_pid(pid, PowerState("balanced", on_ac=True)))
                self.assertEqual(self.syscalls.attrs[pid].sched_policy, SCHED_NORMAL)
                child = self.syscalls.attrs[pid + 2]
                self.assertEqual((child.sched_policy, child.sched_nice), (SCHED_BATCH, 16))
                self.assertEqual(self.syscalls.ioprios[pid + 2], DEFAULT_IOPRIO_BE)

    def test_fair_partial_clamp_and_scheduler_change_recovers_after_restart(self):
        from unittest import mock

        for idx, (nice, restoring) in enumerate(((0, False), (0, True), (14, False), (14, True))):
            with self.subTest(nice=nice, restoring=restoring):
                pid = 13400 + 10 * idx
                self.state = StateStore(str(self.state_path))
                # Only a single-field scheduler change is separate from its
                # clamp write. Exercise both nice-only and policy-only changes.
                policy = SCHED_BATCH if nice < 10 else SCHED_NORMAL
                enf, _ = self._scheduler_fixture(pid, demote=True, policy=policy, nice=nice,
                                                 flags=SCHED_FLAG_RESET_ON_FORK)
                if restoring:
                    self.assertTrue(enf._apply_tier3_pid(pid, 415))
                    self.state.flush()
                method = "set_fair_policy" if nice >= 10 else "set_fair_nice"
                with mock.patch.object(self.syscalls, method, side_effect=OSError(errno.EPERM, "denied")) as setter:
                    self.assertFalse(enf._restore_pid(pid) if restoring else enf._apply_tier3_pid(pid, 415))
                    setter.assert_called_once()
                live = self.syscalls.attrs[pid]
                target = (SCHED_BATCH, max(10, nice))
                self.assertEqual((live.sched_policy, live.sched_nice), target if restoring else (policy, nice))
                self.assertEqual(live.sched_util_max, 1024 if restoring else 415)
                res = recover_state(str(self.state_path), self.syscalls, str(self.proc), str(self.cg))
                self.assertTrue(res.clean, res.errors)
                live = self.syscalls.attrs[pid]
                self.assertEqual((live.sched_policy, live.sched_nice), (policy, nice))
                self.assertEqual(live.sched_util_max, 1024)
                self.assertNotIn(pid, self.syscalls.custom_slices)

    def test_recovery_of_previous_dual_scheduler_demotion_and_partial_writes(self):
        # State from a previous daemon can still contain a BATCH/+10
        # target and a NORMAL/3 baseline, including either half-write.
        for idx, (policy, nice) in enumerate(((SCHED_BATCH, 10), (SCHED_BATCH, 3), (SCHED_NORMAL, 10))):
            with self.subTest(policy=policy, nice=nice):
                pid = 13450 + idx
                self.state = StateStore(str(self.state_path))
                self._scheduler_fixture(pid, demote=True, nice=3, runtime=4_000_000)
                self.state.record_thread(pid, pid, pid, self.syscalls.attrs[pid], DEFAULT_IOPRIO_BE,
                                         pid_starttime=pid, uid=1000, owned=["sched"],
                                         written={"policy": SCHED_BATCH, "nice": 10, "flags": 0})
                self.state.flush()
                live = self.syscalls.attrs[pid]
                live.sched_policy, live.sched_nice = policy, nice
                res = recover_state(str(self.state_path), self.syscalls, str(self.proc), str(self.cg))
                self.assertTrue(res.clean, res.errors)
                live = self.syscalls.attrs[pid]
                self.assertEqual((live.sched_policy, live.sched_nice), (SCHED_NORMAL, 3))
                self.assertEqual(live.sched_runtime, 4_000_000)

    def test_fair_partial_change_rechecks_identity_and_policy_after_clamp(self):
        from itertools import product
        from unittest import mock

        for idx, (reason, nice) in enumerate(product(("fifo", "uid", "generation"), (0, 14))):
            with self.subTest(reason=reason, nice=nice):
                pid = 13500 + 10 * idx
                policy = SCHED_BATCH if nice < 10 else SCHED_NORMAL
                enf, _ = self._scheduler_fixture(pid, demote=True, policy=policy, nice=nice,
                                                 flags=SCHED_FLAG_RESET_ON_FORK)
                set_attr = self.syscalls.sched_setattr

                def alter(tid, attr):
                    self.assertTrue(attr.sched_flags & SCHED_FLAG_UTIL_CLAMP_MAX)
                    set_attr(tid, attr)
                    if reason == "fifo":
                        self.syscalls.attrs[tid].sched_policy = SCHED_FIFO
                        self.syscalls.attrs[tid].sched_priority = 10
                    elif reason == "generation":
                        _make_fake_proc(self.proc, pid, comm="new", starttime=1, cgroup_rel="/")
                    else:
                        (self.proc / str(tid) / "status").write_text("Uid: 1001 1001 1001 1001\n")

                with mock.patch.object(self.syscalls, "sched_setattr", side_effect=alter) as clamp, \
                     mock.patch.object(self.syscalls, "set_fair_policy") as set_policy, \
                     mock.patch.object(self.syscalls, "set_fair_nice") as set_nice:
                    self.assertFalse(enf._apply_tier3_pid(pid, 415))
                    clamp.assert_called_once()
                    set_policy.assert_not_called()
                    set_nice.assert_not_called()
                self.assertEqual(self.syscalls.attrs[pid].sched_nice, nice)
                self.assertIn("sched", self.state.threads[str(pid)]["owned"])

    def test_linux_fair_policy_and_nice_preserve_runtime_without_replaying_it(self):
        from unittest import mock
        from aurora_qos.syscalls import LinuxSyscallOps

        ops = LinuxSyscallOps(machine="aarch64", libc=mock.Mock())
        with mock.patch("os.getpriority", return_value=10) as static:
            self.assertEqual(ops.get_static_nice(123), 10)
            static.assert_called_once_with(os.PRIO_PROCESS, 123)
        with mock.patch("os.sched_setscheduler") as policy, mock.patch("os.setpriority") as nice:
            ops.set_fair_policy(123, SCHED_BATCH, True)
            policy.assert_called_once_with(123, SCHED_BATCH | os.SCHED_RESET_ON_FORK, os.sched_param(0))
            ops.set_fair_nice(123, 10)
            nice.assert_called_once_with(os.PRIO_PROCESS, 123, 10)
            ops.set_fair_policy(123, SCHED_NORMAL, False)
            policy.assert_called_with(123, SCHED_NORMAL, os.sched_param(0))

    def test_rt_grant_preserves_external_static_nice_and_recovers_demoted_nice(self):
        from unittest import mock

        for pid, changed in ((12114, False), (12115, True)):
            with self.subTest(changed=changed):
                self.state = StateStore(str(self.state_path))
                enf, _ = self._scheduler_fixture(pid, demote=True, nice=3)
                self.assertTrue(enf._apply_tier3_pid(pid, None))
                self.assertEqual(self.syscalls.attrs[pid].sched_nice, 10)
                grant = self.syscalls.attrs[pid]
                grant.sched_policy = SCHED_FIFO
                grant.sched_priority = 14
                if changed:
                    grant.sched_nice = 6

                # sched_getattr masks the retained fair nice for RT tasks.
                read = self.syscalls.sched_getattr

                def masked_attr(tid):
                    attr = read(tid)
                    if attr.sched_policy == SCHED_FIFO:
                        attr.sched_nice = 0
                    return attr

                with mock.patch.object(self.syscalls, "sched_getattr", side_effect=masked_attr):
                    result = recover_state(str(self.state_path), self.syscalls, str(self.proc), str(self.cg))
                self.assertTrue(result.clean, result.errors)
                active = self.syscalls.attrs[pid]
                self.assertEqual((active.sched_policy, active.sched_priority), (SCHED_FIFO, 14))
                self.assertEqual(active.sched_nice, 6 if changed else 3)

    def test_fifo_roundtrip_between_passes_releases_only_the_retained_nice(self):
        from itertools import product

        power = PowerState("balanced", on_ac=True)
        cases = product(("neutral", "focus", "shutdown", "restart"),
                        (SCHED_NORMAL, SCHED_BATCH), (0, SCHED_FLAG_RESET_ON_FORK),
                        (False, True), (False, True))
        for idx, (mode, policy, flags, changed, repeat) in enumerate(cases):
            with self.subTest(mode=mode, policy=policy, flags=flags, changed=changed, repeat=repeat):
                pid = 14900 + 2 * idx
                tid = pid + 1 if repeat else pid
                self.state = StateStore(str(self.state_path))
                nice = 0 if policy == SCHED_NORMAL else 3
                enf = self._inheritance_fixture(pid, tier3_thread_demotion="on")
                if repeat:
                    self._add_worker(tid)
                self.syscalls.init_thread(tid, policy=policy, nice=nice, flags=flags,
                                          ioprio=DEFAULT_IOPRIO_BE, runtime=4_000_000)
                enf.demotion_grace_seconds = 0
                enf.apply(self._kwin_snapshot(pid), power)
                live = self.syscalls.attrs[tid]
                self.assertEqual((live.sched_policy, live.sched_nice), (SCHED_BATCH, 10))

                # sched_setscheduler changes policy and RT priority, retaining
                # static_prio. No enforcement pass observes the RT interval.
                live.sched_policy, live.sched_priority = SCHED_FIFO, 10
                if changed:
                    live.sched_nice = 6
                live.sched_policy, live.sched_priority = SCHED_NORMAL, 0
                expected = 6 if changed else nice
                if repeat:
                    # The application's non-leader worker stays hidden through
                    # both renewed demotion and a subsequent cached pass.
                    for _ in range(2):
                        enf.apply(self._kwin_snapshot(pid), power)
                        saved = self.state.threads[str(tid)]
                        self.assertEqual((saved["policy"], saved["nice"]), (SCHED_NORMAL, expected))
                        self.assertIn("sched", saved["owned"])
                        active = self.syscalls.attrs[tid]
                        self.assertEqual((active.sched_policy, active.sched_nice), (SCHED_BATCH, 10))

                if mode == "restart":
                    result = recover_state(str(self.state_path), self.syscalls, str(self.proc), str(self.cg))
                    self.assertTrue(result.clean, result.errors)
                else:
                    if mode in ("neutral", "focus"):
                        enf.apply(self._kwin_snapshot(pid, visible=True, focused=mode == "focus"), power)
                        self.assertEqual(self.syscalls.attrs[tid].sched_nice, expected)
                        if mode == "focus" and flags:
                            self.assertEqual(self.state.threads[str(tid)]["nice"], expected)
                            self.assertEqual(self.state.threads[str(tid)]["policy"], SCHED_NORMAL)
                    enf.restore_all()
                final = self.syscalls.attrs[tid]
                self.assertEqual((final.sched_policy, final.sched_nice), (SCHED_NORMAL, expected))
                self.assertEqual(final.sched_priority, 0)
                self.assertEqual(final.sched_runtime, 4_000_000)
                self.assertEqual(final.sched_flags & SCHED_FLAG_RESET_ON_FORK, flags)

    def test_policy_only_redemotion_replaces_the_same_sources_old_scheduler_baseline(self):
        for idx, mode in enumerate(("neutral", "focus", "restart")):
            with self.subTest(mode=mode):
                pid = 15050 + 10 * idx
                self.state = StateStore(str(self.state_path))
                enf = self._inheritance_fixture(pid, tier3_thread_demotion="on")
                self.syscalls.init_thread(pid, policy=SCHED_BATCH, nice=3, ioprio=DEFAULT_IOPRIO_BE)
                self.assertTrue(enf._apply_tier3_pid(pid, None))
                self.syscalls.attrs[pid].sched_policy = SCHED_NORMAL
                self.assertTrue(enf._apply_tier3_pid(pid, None))

                # The re-demoted source still owns its nice increase.
                # A worker should inherit the updated NORMAL/3 baseline.
                parent = self.syscalls.attrs[pid]
                self.assertEqual((parent.sched_policy, parent.sched_nice), (SCHED_BATCH, 10))
                self._add_worker(pid + 1)
                self.syscalls.fork_worker(pid, pid + 1)
                if mode == "restart":
                    result = recover_state(str(self.state_path), self.syscalls, str(self.proc), str(self.cg))
                    self.assertTrue(result.clean, result.errors)
                elif mode == "focus":
                    self.assertTrue(enf._apply_tier1_pid(pid, PowerState("balanced", on_ac=True)))
                else:
                    self.assertTrue(enf._restore_pid(pid))
                for tid in (pid, pid + 1):
                    live = self.syscalls.attrs[tid]
                    self.assertEqual((live.sched_policy, live.sched_nice), (SCHED_NORMAL, 3))
                    self.assertEqual(self.syscalls.ioprios[tid], DEFAULT_IOPRIO_BE)

    def test_rt_static_nice_read_failure_retains_original_for_retry(self):
        from unittest import mock

        pid = 12116
        enf, _ = self._scheduler_fixture(pid, demote=True, nice=3)
        self.assertTrue(enf._apply_tier3_pid(pid, None))
        self.syscalls.attrs[pid].sched_policy = SCHED_FIFO
        self.syscalls.attrs[pid].sched_priority = 14
        with mock.patch.object(self.syscalls, "get_static_nice", side_effect=OSError(errno.EIO, "retry")):
            self.assertFalse(enf._restore_pid(pid))
        self.assertIn("sched", self.state.threads[str(pid)]["owned"])
        self.assertTrue(enf._restore_pid(pid))
        self.assertEqual(self.syscalls.attrs[pid].sched_nice, 3)
        self.assertEqual(self.syscalls.attrs[pid].sched_priority, 14)

    def test_late_batch_worker_keeps_policy_after_atomic_demotion(self):
        for idx, mode in enumerate(("neutral", "focus", "restart", "shutdown", "hidden")):
            with self.subTest(mode=mode):
                pid = 14600 + 10 * idx
                self.state = StateStore(str(self.state_path))
                enf = self._inheritance_fixture(pid, tier3_thread_demotion="on")
                self.assertTrue(enf._apply_tier3_pid(pid, None))
                parent = self.syscalls.attrs[pid]
                self.assertEqual((parent.sched_policy, parent.sched_nice), (SCHED_BATCH, 10))
                # These workers independently choose BATCH/0. One keeps
                # the default slice and one sets 4 ms.
                for worker, runtime in ((pid + 1, 0), (pid + 2, 4_000_000)):
                    self._add_worker(worker, nice=0)
                    change = self.syscalls.sched_getattr(worker)
                    change.sched_policy = SCHED_BATCH
                    change.sched_runtime = runtime
                    self.syscalls.unprivileged_setattr(worker, change)
                if mode == "restart":
                    result = recover_state(str(self.state_path), self.syscalls, str(self.proc), str(self.cg))
                    self.assertTrue(result.clean, result.errors)
                elif mode == "shutdown":
                    enf.restore_all()
                elif mode == "focus":
                    self.assertTrue(enf._apply_tier1_pid(pid, PowerState("balanced", on_ac=True)))
                else:
                    if mode == "hidden":
                        self.assertTrue(enf._apply_tier3_pid(pid, None))
                    self.assertTrue(enf._restore_pid(pid))
                self.syscalls.change_base_slice(2_500_000)
                for worker, runtime in ((pid + 1, 2_500_000), (pid + 2, 4_000_000)):
                    live = self.syscalls.attrs[worker]
                    self.assertEqual((live.sched_policy, live.sched_nice), (SCHED_BATCH, 0))
                    self.assertEqual(live.sched_runtime, runtime)

    def test_fair_slice_runtime_parses_proc_only_when_current_and_unambiguous(self):
        from unittest import mock
        from aurora_qos.syscalls import LinuxSyscallOps

        ops = LinuxSyscallOps(machine="aarch64", libc=mock.Mock())
        tid = 17800
        path = self.proc / str(tid) / "sched"
        path.parent.mkdir()
        current = SchedAttr(sched_runtime=2_800_000)
        self.assertIsNone(ops.fair_slice_runtime(tid, current, str(self.proc)))
        base = b"thread (17800, #threads: 1)\nse.slice      :     2800000\n"
        for sample, expected in (
            (base, None),
            (base + b"se.custom_slice   :   0\n", 0),
            (base + b"se.custom_slice   :   1\n", 2_800_000),
            (base + b"se.custom_slice   :   2\n", None),
            (base + b"se.custom_slice: 1\nse.custom_slice: 0\n", None),
            (b"se.slice: 4000000\nse.custom_slice: 1\n", None),
            (b"se.custom_slice: 0\n", None),
        ):
            with self.subTest(sample=sample):
                path.write_bytes(sample)
                self.assertEqual(ops.fair_slice_runtime(tid, current, str(self.proc)), expected)
        with mock.patch("builtins.open", side_effect=OSError(errno.EIO, "unreadable")):
            self.assertIsNone(ops.fair_slice_runtime(tid, current, str(self.proc)))

    def test_missing_slice_ownership_skips_only_unsafe_dual_demotion(self):
        from unittest import mock

        pid = 17801
        enf = self._inheritance_fixture(pid, tier3_thread_demotion="on")
        self.syscalls.init_thread(pid, flags=SCHED_FLAG_RESET_ON_FORK, ioprio=DEFAULT_IOPRIO_BE)
        self._add_worker(pid + 1, policy=SCHED_NORMAL, nice=14, ioprio=DEFAULT_IOPRIO_BE)
        self._add_worker(pid + 2, policy=SCHED_BATCH, nice=3, ioprio=DEFAULT_IOPRIO_BE)
        with mock.patch.object(self.syscalls, "fair_slice_runtime", return_value=None):
            self.assertTrue(enf._apply_tier3_pid(pid, 415))
            for tid, expected in ((pid, (SCHED_NORMAL, 0)), (pid + 1, (SCHED_BATCH, 14)),
                                  (pid + 2, (SCHED_BATCH, 10))):
                live = self.syscalls.attrs[tid]
                self.assertEqual((live.sched_policy, live.sched_nice), expected)
                self.assertEqual(self.syscalls.ioprios[tid], self.idle_io)
            self.assertEqual(self.syscalls.attrs[pid].sched_util_max, 415)
            self.assertNotIn("sched", self.state.threads[str(pid)]["owned"])
            self.assertTrue(enf._restore_pid(pid))
        for tid, expected in ((pid, (SCHED_NORMAL, 0)), (pid + 1, (SCHED_NORMAL, 14)),
                              (pid + 2, (SCHED_BATCH, 3))):
            live = self.syscalls.attrs[tid]
            self.assertEqual((live.sched_policy, live.sched_nice), expected)
            self.assertEqual(self.syscalls.ioprios[tid], DEFAULT_IOPRIO_BE)
            self.assertEqual(live.sched_util_max, 1024)

    def test_dual_demotion_rechecks_slice_after_persist_and_recovers_on_older_kernel(self):
        from unittest import mock

        pid = 17805
        enf, _ = self._scheduler_fixture(pid, demote=True, nice=3, runtime=4_000_000)
        with mock.patch.object(self.syscalls, "fair_slice_runtime", side_effect=(4_000_000, None)):
            self.assertFalse(enf._apply_tier3_pid(pid, None))
        live = self.syscalls.attrs[pid]
        self.assertEqual((live.sched_policy, live.sched_nice), (SCHED_NORMAL, 3))
        self.assertTrue(enf._apply_tier3_pid(pid, None))
        live = self.syscalls.attrs[pid]
        self.assertEqual((live.sched_policy, live.sched_nice), (SCHED_BATCH, 10))
        with mock.patch.object(self.syscalls, "fair_slice_runtime", return_value=None):
            result = recover_state(str(self.state_path), self.syscalls, str(self.proc), str(self.cg))
        self.assertTrue(result.clean, result.errors)
        live = self.syscalls.attrs[pid]
        self.assertEqual((live.sched_policy, live.sched_nice), (SCHED_NORMAL, 3))
        self.assertEqual(live.sched_runtime, 4_000_000)

    def test_release_preserves_app_worker_choices_after_scheduler_and_during_io(self):
        from itertools import product
        from unittest import mock

        cases = product(("neutral", "focus", "shutdown", "restart", "interrupted"),
                        (0, 4_000_000), ("atomic", "shared", "policy-only"))
        for idx, (mode, runtime, kind) in enumerate(cases):
            with self.subTest(mode=mode, runtime=runtime, kind=kind):
                pid = 14800 + 10 * idx
                self.state = StateStore(str(self.state_path))
                enf = self._inheritance_fixture(pid, tier3_thread_demotion="on")
                nice = 14 if kind == "policy-only" else 0
                self.syscalls.init_thread(pid, nice=nice, runtime=runtime, ioprio=DEFAULT_IOPRIO_BE)
                if kind == "shared":
                    self._add_worker(pid + 4)
                    self.syscalls.init_thread(pid + 4, runtime=runtime, ioprio=DEFAULT_IOPRIO_BE)
                self.assertTrue(enf._apply_tier3_pid(pid, None))
                live = self.syscalls.attrs[pid]
                self.assertEqual((live.sched_policy, live.sched_nice), (SCHED_BATCH, max(10, nice)))
                self._add_worker(pid + 1)
                self.syscalls.fork_worker(pid, pid + 1)
                io_set = self.syscalls.ioprio_set
                sched_set = self.syscalls.sched_setattr

                def independent_workers():
                    live = self.syscalls.attrs[pid]
                    self.assertEqual((live.sched_policy, live.sched_nice), (SCHED_NORMAL, nice))
                    for offset, policy, requested_nice in ((2, SCHED_NORMAL, 10), (3, SCHED_BATCH, nice)):
                        worker = pid + offset
                        self._add_worker(worker)
                        self.syscalls.fork_worker(pid, worker)
                        requested = self.syscalls.sched_getattr(worker)
                        requested.sched_policy = policy
                        requested.sched_nice = requested_nice
                        requested.sched_runtime = runtime
                        self.syscalls.unprivileged_setattr(worker, requested)

                def after_schedule(tid, attr):
                    sched_set(tid, attr)
                    if tid == pid:
                        if kind == "atomic":
                            independent_workers()
                        # Visible when ownership closes, still using the
                        # parent's restored settings at that observation.
                        self._add_worker(pid + 6)
                        self.syscalls.fork_worker(pid, pid + 6)

                def during_io(tid, value, **kwargs):
                    if tid == pid:
                        if kind != "atomic":
                            independent_workers()
                        if mode == "interrupted":
                            raise RuntimeError("stopped in I/O restore")
                    io_set(tid, value, **kwargs)
                    if tid == pid:
                        # This worker was born with *both* attributes
                        # restored and deliberately chose the whole pair.
                        worker = pid + 5
                        self._add_worker(worker)
                        self.syscalls.fork_worker(pid, worker)
                        requested = self.syscalls.sched_getattr(worker)
                        requested.sched_policy = SCHED_BATCH
                        requested.sched_nice = max(10, nice)
                        requested.sched_runtime = runtime
                        self.syscalls.unprivileged_setattr(worker, requested)
                        self.syscalls.unprivileged_setattr(pid + 6, requested)

                def recover():
                    result = recover_state(str(self.state_path), self.syscalls, str(self.proc), str(self.cg))
                    self.assertTrue(result.clean, result.errors)

                with (mock.patch.object(self.syscalls, "ioprio_set", side_effect=during_io),
                      mock.patch.object(self.syscalls, "sched_setattr", side_effect=after_schedule)):
                    if mode == "restart":
                        recover()
                    elif mode == "shutdown":
                        enf.restore_all()
                    elif mode == "interrupted":
                        with self.assertRaisesRegex(RuntimeError, "stopped in I/O restore"):
                            enf._restore_pid(pid)
                    else:
                        enf.apply(self._kwin_snapshot(pid, visible=True, focused=mode == "focus"),
                                  PowerState("balanced", on_ac=False))
                if mode == "interrupted":
                    recover()
                self.syscalls.change_base_slice(2_500_000)
                expected_workers = [(0, SCHED_NORMAL, nice), (1, SCHED_NORMAL, nice),
                                    (2, SCHED_NORMAL, 10), (3, SCHED_BATCH, nice)]
                if mode != "interrupted":
                    expected_workers.append((5, SCHED_BATCH, max(10, nice)))
                    expected_workers.append((6, SCHED_BATCH, max(10, nice)))
                for offset, policy, expected in expected_workers:
                    worker = pid + offset
                    live = self.syscalls.attrs[worker]
                    self.assertEqual((live.sched_policy, live.sched_nice), (policy, expected))
                    self.assertEqual(live.sched_runtime, runtime or 2_500_000)
                    self.assertEqual(self.syscalls.ioprios[worker], DEFAULT_IOPRIO_BE)

    def test_restored_worker_with_original_idle_io_may_later_choose_batch(self):
        from unittest import mock

        for pid, nice in ((18350, 0), (18360, 14)):
            with self.subTest(nice=nice):
                self.state = StateStore(str(self.state_path))
                enf = self._inheritance_fixture(pid, tier3_thread_demotion="on")
                self.syscalls.init_thread(pid, nice=nice, ioprio=self.idle_io)
                self.assertTrue(enf._apply_tier3_pid(pid, None))
                sched_set = self.syscalls.sched_setattr
                sched_get = self.syscalls.sched_getattr
                changed = False

                def fork_after_restore(tid, attr):
                    sched_set(tid, attr)
                    if tid == pid:
                        self._add_worker(pid + 1)
                        self.syscalls.fork_worker(pid, pid + 1)

                def choose_after_observation(tid):
                    nonlocal changed
                    actual = sched_get(tid)
                    if tid == pid + 1 and not changed:
                        changed = True
                        self.assertEqual(actual.sched_policy, SCHED_NORMAL)
                        selected = actual.clone()
                        selected.sched_policy = SCHED_BATCH
                        selected.sched_nice = max(10, nice)
                        selected.sched_runtime = 0
                        self.syscalls.unprivileged_setattr(tid, selected)
                    return actual

                with (mock.patch.object(self.syscalls, "sched_setattr", side_effect=fork_after_restore),
                      mock.patch.object(self.syscalls, "sched_getattr", side_effect=choose_after_observation)):
                    self.assertTrue(enf._restore_pid(pid))
                self.assertTrue(changed)
                self.assertTrue(enf._apply_tier1_pid(pid, PowerState("balanced", on_ac=True)))
                live = self.syscalls.attrs[pid + 1]
                self.assertEqual((live.sched_policy, live.sched_nice), (SCHED_BATCH, max(10, nice)))
                self.assertEqual(self.syscalls.ioprios[pid + 1], self.idle_io)

    def test_delayed_publication_of_fully_demoted_and_restored_workers(self):
        from itertools import product
        from unittest import mock
        from aurora_qos import state
        from aurora_qos.daemon import QosDaemon

        cases = product(("neutral", "focus", "shutdown", "restart", "focus-stop", "standalone", "focus-depart"),
                        ("early-io", "late-io", "already-idle", "last-scan", "last-scan-early-io",
                         "last-scan-both", "last-scan-both-early-io"), (0, 14, 16))
        for idx, (mode, timing, nice) in enumerate(cases):
            with self.subTest(mode=mode, timing=timing, nice=nice):
                pid = 16500 + 10 * idx
                self.state = StateStore(str(self.state_path))
                enf = self._inheritance_fixture(pid, tier3_thread_demotion="on")

                def new_daemon():
                    daemon = QosDaemon(enf.config, state_path=str(self.state_path), cpu_root=str(self.base / "no-cpu"),
                                       proc_root=str(self.proc), cgroup_root=str(self.cg), syscalls=self.syscalls)
                    daemon.recover_stale_state()
                    self.assertTrue(daemon._startup_recovered)
                    return daemon

                if mode in ("shutdown", "focus-stop"):
                    self.state_path.unlink(missing_ok=True)
                    daemon = new_daemon()
                    enf = daemon.enforcer
                io = self.idle_io if timing == "already-idle" else DEFAULT_IOPRIO_BE
                self.syscalls.init_thread(pid, ioprio=io, nice=min(nice, 14), runtime=4_000_000 if nice == 16 else 0)
                self.assertTrue(enf._apply_tier3_pid(pid, None))
                if nice == 16:
                    self.syscalls.set_fair_nice(pid, nice)
                worker, prior = pid + 1, pid + 2
                set_sched = self.syscalls.sched_setattr
                set_io = self.syscalls.ioprio_set
                copied = {}
                list_tasks = state._list_tids_for_pid_checked
                listings_left = 0

                def copy_scheduler(tid, attr):
                    if tid == pid:
                        # sched_fork can precede the parent's scheduler write
                        # even when copy_io and task publication follow it.
                        copied[prior] = self.syscalls.sched_getattr(pid)
                        self.assertEqual((copied[prior].sched_policy, copied[prior].sched_nice),
                                         (SCHED_BATCH, max(10, nice)))
                    set_sched(tid, attr)
                    if tid == pid:
                        copied[worker] = self.syscalls.sched_getattr(pid)
                        self.assertEqual((copied[worker].sched_policy, copied[worker].sched_nice), (SCHED_NORMAL, nice))
                        if timing == "already-idle":
                            publish()

                def publish():
                    for tid in (worker, prior):
                        inherited_io = self.idle_io if timing.endswith("early-io") else self.syscalls.ioprios[pid]
                        self._add_worker(tid, ioprio=inherited_io)
                        self.syscalls.attrs[tid] = copied[tid]
                        if nice == 16:
                            self.syscalls.custom_slices.add(tid)
                        if timing.startswith("last-scan"):
                            # sched_fork precedes assigning the procfs
                            # start time. The copy can cross a tick.
                            _make_fake_proc(self.proc, tid, starttime=10 * os.sysconf("SC_CLK_TCK") + 1,
                                            comm="fork", cgroup_rel=self.rel)

                def copy_io(tid, *args, **kwargs):
                    nonlocal listings_left
                    set_io(tid, *args, **kwargs)
                    if tid == pid:
                        if timing.startswith("last-scan"):
                            listings_left = 2 if "both" in timing else 1
                            return
                        publish()

                def publish_after_listing(*args, **kwargs):
                    nonlocal listings_left
                    result = list_tasks(*args, **kwargs)
                    if listings_left:
                        listings_left -= 1
                        self.assertNotIn(prior, result[0])
                        if not listings_left:
                            publish()
                    return result

                with (mock.patch.object(state, "_list_tids_for_pid_checked", side_effect=publish_after_listing),
                      mock.patch.object(time, "clock_gettime_ns", return_value=10_000_000_000),
                      mock.patch.object(self.syscalls, "set_fair_policy",
                                        side_effect=self.syscalls.set_fair_policy if nice else AssertionError("split release")),
                      mock.patch.object(self.syscalls, "set_fair_nice", side_effect=AssertionError("split release")),
                      mock.patch.object(self.syscalls, "sched_setattr", side_effect=copy_scheduler),
                      mock.patch.object(self.syscalls, "ioprio_set", side_effect=copy_io)):
                    if mode in ("restart", "standalone"):
                        result = recover_state(str(self.state_path), self.syscalls, str(self.proc), str(self.cg))
                        self.assertTrue(result.clean, result.errors)
                        enf = QosEnforcer(enf.config, self.topo, self.syscalls, result.retained_store,
                                          proc_root=str(self.proc), cgroup_root=str(self.cg), session_uid=1000)
                    elif mode == "shutdown":
                        daemon.shutdown()
                    else:
                        enf.apply(self._kwin_snapshot(pid, visible=True, focused=mode.startswith("focus")),
                                  PowerState("balanced", on_ac=False), session_uid=1000)
                if timing.startswith("last-scan") or timing == "late-io":
                    # A complete pair with clean I/O is indistinguishable
                    # from the app's own choice until a later focus pass.
                    self.assertEqual(self.syscalls.attrs[prior].sched_policy, SCHED_BATCH)
                if mode == "focus-depart":
                    # KWin has removed the last window, but the tray
                    # application and its newly published workers live on.
                    enf.apply(self._kwin_snapshot(), PowerState("balanced", on_ac=False), session_uid=1000)
                    self.assertEqual(self.syscalls.attrs[prior].sched_policy, SCHED_NORMAL)
                    self.assertEqual(self.syscalls.attrs[prior].sched_nice, nice)
                    self.assertEqual(self.syscalls.ioprios[prior], io)
                if mode == "focus-stop":
                    # A new worker inherits the fully restored scheduler,
                    # then independently chooses IDLE after all scans.
                    self._add_worker(pid + 3)
                    self.syscalls.fork_worker(pid, pid + 3)
                    self.syscalls.ioprios[pid + 3] = self.idle_io
                    daemon.shutdown()
                    self.assertEqual(self.syscalls.attrs[prior].sched_policy, SCHED_NORMAL)
                    self.assertEqual(self.syscalls.ioprios[pid + 3], self.idle_io)
                if mode in ("shutdown", "focus-stop"):
                    # ExecStopPost --recover and a fresh daemon have no
                    # access to the previous enforcer's memory.
                    result = recover_state(str(self.state_path), self.syscalls, str(self.proc), str(self.cg))
                    self.assertTrue(result.clean, result.errors)
                if mode in ("shutdown", "focus-stop", "standalone"):
                    enf = new_daemon().enforcer
                for focused in (True, False):
                    enf.apply(self._kwin_snapshot(pid, visible=True, focused=focused),
                              PowerState("balanced", on_ac=False), session_uid=1000)
                    if mode == "focus-stop":
                        self.assertEqual(self.syscalls.ioprios[pid + 3], self.idle_io)
                    for tid in (pid, worker, prior):
                        self.assertEqual(self.syscalls.attrs[tid].sched_policy, SCHED_NORMAL)
                        self.assertEqual(self.syscalls.attrs[tid].sched_nice, nice)
                        if timing == "last-scan-both-early-io" and tid == worker:
                            # Both scans missed the already-restored worker.
                            # Like an independent IDLE request, I/O alone
                            # cannot prove inheritance. HEAD leaves it alone.
                            self.assertEqual(self.syscalls.ioprios[tid], self.idle_io)
                        else:
                            self.assertEqual(self.syscalls.ioprios[tid], io)
                        if nice == 16:
                            self.assertEqual(self.syscalls.attrs[tid].sched_runtime, 4_000_000)

    def test_focused_stop_hands_off_only_workers_missing_from_its_own_snapshot(self):
        from itertools import product
        from unittest import mock
        from aurora_qos import enforcer
        from aurora_qos.daemon import QosDaemon

        be6 = ioprio_prio_value(IOPRIO_CLASS_BE, 6)
        peers = [(None, None, None, False), (SCHED_NORMAL, 18, be6, False)]
        peers.extend((policy, 16, io, extra)
                     for policy, io, extra in product((SCHED_NORMAL, SCHED_BATCH), (DEFAULT_IOPRIO_BE, be6), (False, True)))
        cases = product((0, 14, 16), (False, True), peers)
        for idx, (nice, early_io, peer) in enumerate(cases):
            with self.subTest(nice=nice, early_io=early_io, peer=peer):
                policy, other_nice, other_io, extra = peer
                pid = 19400 + idx * 10
                checked, late = pid + 1, pid + 2
                self.state_path.unlink(missing_ok=True)
                config = self._inheritance_fixture(pid, tier3_thread_demotion="on").config

                def new_daemon():
                    app = QosDaemon(config, state_path=str(self.state_path), cpu_root=str(self.base / "no-cpu"),
                                    proc_root=str(self.proc), cgroup_root=str(self.cg), syscalls=self.syscalls)
                    app.recover_stale_state()
                    self.assertTrue(app._startup_recovered)
                    return app

                power = PowerState("balanced", on_ac=False)
                daemon = new_daemon()
                self.syscalls.init_thread(pid, nice=min(nice, 14), ioprio=DEFAULT_IOPRIO_BE)
                if other_nice is not None:
                    # Either +14 or +16 can produce the +16 worker.
                    # A +18 thread cannot do so by lowering its priority.
                    self._add_worker(pid + 3, policy=policy, nice=other_nice, ioprio=other_io)
                if extra:
                    self._add_worker(pid + 4, policy=SCHED_NORMAL, nice=18, ioprio=be6)
                self.assertTrue(daemon.enforcer._apply_tier3_pid(pid, None))
                if nice == 16:
                    self.syscalls.set_fair_nice(pid, nice)
                inherited = self.syscalls.sched_getattr(pid)
                daemon.enforcer.apply(self._kwin_snapshot(pid, visible=True, focused=True), power, session_uid=1000)
                self._add_worker(checked)
                self.syscalls.fork_worker(pid, checked)
                list_tasks = enforcer._list_tids_for_pid_checked

                def publish_after_snapshot(*args, **kwargs):
                    result = list_tasks(*args, **kwargs)
                    self.assertIn(checked, result[0])
                    self.assertNotIn(late, result[0])
                    self._add_worker(late, ioprio=self.idle_io if early_io else self.syscalls.ioprios[pid])
                    self.syscalls.attrs[late] = inherited
                    return result

                with mock.patch.object(enforcer, "_list_tids_for_pid_checked", side_effect=publish_after_snapshot) as scan:
                    daemon.shutdown()
                    scan.assert_called_once()
                self.assertEqual(self.syscalls.attrs[late].sched_policy, SCHED_BATCH)
                # The shutdown snapshot already saw this worker restored.
                # A later identical request must not transfer ownership.
                self.syscalls.unprivileged_setattr(checked, inherited.clone())
                self.syscalls.ioprios[checked] = self.idle_io
                for startup in range(2):
                    result = recover_state(str(self.state_path), self.syscalls, str(self.proc), str(self.cg))
                    self.assertTrue(result.clean, result.errors)
                    fresh = new_daemon()
                    if startup == 0:
                        fresh.enforcer.apply(self._kwin_snapshot(), power, session_uid=1000)
                        fresh.shutdown()
                for focused in (True, False):
                    fresh.enforcer.apply(self._kwin_snapshot(pid, visible=True, focused=focused), power, session_uid=1000)
                    self.assertNotIn(pid, fresh.state.recent_forks)
                    if nice == other_nice and policy == SCHED_BATCH:
                        self.assertEqual(self.syscalls.attrs[late].sched_policy, SCHED_BATCH)
                    else:
                        self.assertEqual(self.syscalls.attrs[late].sched_policy, SCHED_NORMAL)
                    self.assertEqual(self.syscalls.attrs[late].sched_nice, nice)
                    if early_io and nice == other_nice and other_io != DEFAULT_IOPRIO_BE:
                        self.assertEqual(self.syscalls.ioprios[late], self.idle_io)
                    else:
                        self.assertEqual(self.syscalls.ioprios[late], DEFAULT_IOPRIO_BE)
                    self.assertEqual(self.syscalls.attrs[checked].sched_policy, SCHED_BATCH)
                    self.assertEqual(self.syscalls.ioprios[checked], self.idle_io)
                    if other_nice is not None:
                        self.assertEqual(self.syscalls.ioprios[pid + 3], other_io)
                    if extra:
                        self.assertEqual(self.syscalls.ioprios[pid + 4], be6)

    def test_reniced_worker_io_requires_agreement_across_possible_sources(self):
        from itertools import product

        be6 = ioprio_prio_value(IOPRIO_CLASS_BE, 6)
        idle = ioprio_prio_value(IOPRIO_CLASS_IDLE)
        power = PowerState("balanced", on_ac=False)
        peers = list(product((SCHED_NORMAL,), (12, 14, 16, 18), (DEFAULT_IOPRIO_BE, be6, idle)))
        peers.extend(product((SCHED_BATCH,), (3, 12, 14, 16, 18), (DEFAULT_IOPRIO_BE, be6, idle)))
        cases = product(("focus", "late", "recovery", "recover-late"), peers)
        for idx, (mode, (policy, other_nice, other_io)) in enumerate(cases):
            with self.subTest(mode=mode, policy=policy, other_nice=other_nice, other_io=other_io):
                pid = 19600 + idx * 10
                worker = pid + 2
                self.state = StateStore(str(self.state_path))
                enf = self._inheritance_fixture(pid, tier3_thread_demotion="on")
                self.syscalls.init_thread(pid, nice=14, ioprio=DEFAULT_IOPRIO_BE)
                self._add_worker(pid + 1, policy=policy, nice=other_nice, ioprio=other_io)
                if other_io == DEFAULT_IOPRIO_BE:
                    # Keep I/O conditional even when the possible +16
                    # sources agree. A +18 peer has a separate baseline.
                    self._add_worker(pid + 3, policy=SCHED_NORMAL, nice=18, ioprio=be6)
                self.assertTrue(enf._apply_tier3_pid(pid, None))
                self.syscalls.set_fair_nice(pid, 16)
                inherited = self.syscalls.sched_getattr(pid)
                if mode in ("late", "recover-late"):
                    # A known worker subsequently choosing the same
                    # BATCH/+16, IDLE tuple must not be reclaimed.
                    known = pid + 4
                    self._add_worker(known, policy=SCHED_BATCH, nice=16, ioprio=DEFAULT_IOPRIO_BE)
                    if mode == "late":
                        self.assertTrue(enf._restore_pid(pid))
                    else:
                        for _ in range(2):
                            result = recover_state(str(self.state_path), self.syscalls, str(self.proc), str(self.cg))
                            self.assertTrue(result.clean, result.errors)
                        # Two ambiguous fields can leave no state file.
                        state = result.retained_store or StateStore(str(self.state_path))
                        enf = QosEnforcer(enf.config, self.topo, self.syscalls, state,
                                          proc_root=str(self.proc), cgroup_root=str(self.cg), session_uid=1000)
                    self.syscalls.unprivileged_setattr(known, inherited.clone())
                    self.syscalls.ioprios[known] = idle
                self._add_worker(worker, ioprio=idle)
                self.syscalls.attrs[worker] = inherited
                if mode == "recovery":
                    result = recover_state(str(self.state_path), self.syscalls, str(self.proc), str(self.cg))
                    self.assertTrue(result.clean, result.errors)
                else:
                    enf.apply(self._kwin_snapshot(pid, visible=True, focused=True), power)
                live = self.syscalls.attrs[worker]
                if policy == SCHED_BATCH and other_nice <= 16:
                    self.assertEqual((live.sched_policy, live.sched_nice), (SCHED_BATCH, 16))
                else:
                    self.assertEqual((live.sched_policy, live.sched_nice), (SCHED_NORMAL, 16))
                expected_io = DEFAULT_IOPRIO_BE if other_nice > 16 or other_io == DEFAULT_IOPRIO_BE else idle
                self.assertEqual(self.syscalls.ioprios[worker], expected_io)
                self.assertEqual(self.syscalls.ioprios[pid + 1], other_io)
                if mode in ("late", "recover-late"):
                    self.assertEqual(self.syscalls.attrs[known].sched_policy, SCHED_BATCH)
                    self.assertEqual(self.syscalls.ioprios[known], idle)
                if other_io == DEFAULT_IOPRIO_BE:
                    self.assertEqual(self.syscalls.ioprios[pid + 3], be6)

    def test_io_only_release_confirms_a_quiet_task_listing_on_older_kernels(self):
        from itertools import product
        from unittest import mock
        from aurora_qos import state
        from aurora_qos.daemon import QosDaemon

        cases = product(("focus-stop", "shutdown", "standalone"), (1, 2))
        for idx, (mode, after_listing) in enumerate(cases):
            with self.subTest(mode=mode, after_listing=after_listing):
                pid = 19300 + idx * 10
                self.state_path.unlink(missing_ok=True)
                enf = self._inheritance_fixture(pid, tier3_thread_demotion="on")

                def new_daemon():
                    app = QosDaemon(enf.config, state_path=str(self.state_path), cpu_root=str(self.base / "no-cpu"),
                                    proc_root=str(self.proc), cgroup_root=str(self.cg), syscalls=self.syscalls)
                    app.recover_stale_state()
                    self.assertTrue(app._startup_recovered)
                    return app

                daemon = new_daemon()
                with mock.patch.object(self.syscalls, "fair_slice_runtime", return_value=None):
                    self.assertTrue(daemon.enforcer._apply_tier3_pid(pid, None))
                self.assertEqual(self.syscalls.attrs[pid].sched_policy, SCHED_NORMAL)
                self.assertEqual(self.syscalls.ioprios[pid], self.idle_io)
                list_tasks = state._list_tids_for_pid_checked
                listings = 0

                def publish_after_listing(*args, **kwargs):
                    nonlocal listings
                    result = list_tasks(*args, **kwargs)
                    if self.syscalls.ioprios[pid] == DEFAULT_IOPRIO_BE:
                        listings += 1
                        if listings == after_listing:
                            self._add_worker(pid + 1, policy=SCHED_NORMAL, nice=0, ioprio=self.idle_io)
                            # These workers made distinguishable choices
                            # after inheriting the restored I/O priority.
                            for tid in (pid + 2, pid + 3, pid + 4):
                                self._add_worker(tid)
                                self.syscalls.fork_worker(pid, tid)
                                choice = self.syscalls.sched_getattr(tid)
                                if tid == pid + 2:
                                    choice.sched_nice = 1
                                elif tid == pid + 3:
                                    choice.sched_runtime = 4_000_000
                                else:
                                    choice.sched_flags = SCHED_FLAG_RESET_ON_FORK
                                self.syscalls.unprivileged_setattr(tid, choice)
                                self.syscalls.ioprios[tid] = self.idle_io
                    return result

                power = PowerState("balanced", on_ac=False)
                with mock.patch.object(state, "_list_tids_for_pid_checked", side_effect=publish_after_listing):
                    if mode == "focus-stop":
                        daemon.enforcer.apply(self._kwin_snapshot(pid, visible=True, focused=True),
                                              power, session_uid=1000)
                    if mode != "standalone":
                        daemon.shutdown()
                    result = recover_state(str(self.state_path), self.syscalls, str(self.proc), str(self.cg))
                    self.assertTrue(result.clean, result.errors)
                self.assertGreaterEqual(listings, after_listing)
                if after_listing == 2:
                    self.assertEqual(listings, 2)
                fresh = new_daemon()
                for focused in (True, False, True):
                    fresh.enforcer.apply(self._kwin_snapshot(pid, visible=True, focused=focused), power, session_uid=1000)
                    self.assertEqual(self.syscalls.attrs[pid + 1].sched_policy, SCHED_NORMAL)
                    self.assertEqual(self.syscalls.attrs[pid + 1].sched_nice, 0)
                    self.assertEqual(self.syscalls.ioprios[pid + 1], DEFAULT_IOPRIO_BE)
                    for tid in (pid + 2, pid + 3, pid + 4):
                        self.assertEqual(self.syscalls.ioprios[tid], self.idle_io, tid)
                    self.assertEqual(self.syscalls.attrs[pid + 2].sched_nice, 1)
                    self.assertEqual(self.syscalls.attrs[pid + 3].sched_runtime, 4_000_000)
                    self.assertEqual(self.syscalls.attrs[pid + 4].sched_flags, SCHED_FLAG_RESET_ON_FORK)

    def test_io_only_and_policy_only_sources_share_a_baseline_across_fork_reset(self):
        from itertools import product
        from unittest import mock

        for idx, (late, reset) in enumerate(product((False, True), (False, True))):
            with self.subTest(late=late, reset=reset):
                pid = 19800 + idx * 10
                self.state = StateStore(str(self.state_path))
                enf = self._inheritance_fixture(pid, tier3_thread_demotion="on")
                self.syscalls.init_thread(pid, nice=-3, runtime=4_000_000, ioprio=DEFAULT_IOPRIO_BE,
                                          flags=SCHED_FLAG_RESET_ON_FORK if reset else 0)
                self._add_worker(pid + 1, policy=SCHED_NORMAL, nice=14, ioprio=DEFAULT_IOPRIO_BE)
                with mock.patch.object(self.syscalls, "fair_slice_runtime", return_value=None):
                    self.assertTrue(enf._apply_tier3_pid(pid, None))
                self.syscalls.fork_worker(pid, pid + 2)
                self.syscalls.fork_worker(pid + 1, pid + 3)
                self.assertEqual(self.syscalls.attrs[pid + 3].sched_policy, SCHED_BATCH)
                write_io = self.syscalls.ioprio_set

                def publish():
                    _make_fake_proc(self.proc, pid, comm="worker", starttime=600, cgroup_rel=self.rel,
                                    tids=[pid + 2, pid + 3])

                def release_io(tid, *args, **kwargs):
                    if tid == pid + 1 and not late:
                        # A third worker copies the restored scheduler,
                        # before its parent's I/O priority is restored.
                        publish()
                        self._add_worker(pid + 4)
                        self.syscalls.fork_worker(tid, pid + 4)
                        self.assertEqual(self.syscalls.attrs[pid + 4].sched_policy, SCHED_NORMAL)
                        self.assertEqual(self.syscalls.ioprios[pid + 4], self.idle_io)
                    write_io(tid, *args, **kwargs)

                with mock.patch.object(self.syscalls, "ioprio_set", side_effect=release_io):
                    result = recover_state(str(self.state_path), self.syscalls, str(self.proc), str(self.cg))
                self.assertTrue(result.clean, result.errors)
                if late:
                    publish()
                else:
                    self.assertEqual(self.syscalls.ioprios[pid + 4], DEFAULT_IOPRIO_BE)
                enf = QosEnforcer(enf.config, self.topo, self.syscalls, result.retained_store,
                                  proc_root=str(self.proc), cgroup_root=str(self.cg), session_uid=1000)
                enf.apply(self._kwin_snapshot(pid, visible=True, focused=True), PowerState("balanced", on_ac=False))
                for tid in (pid + 2, pid + 3):
                    self.assertEqual(self.syscalls.ioprios[tid], DEFAULT_IOPRIO_BE)
                    self.assertEqual(self.syscalls.attrs[tid].sched_policy, SCHED_NORMAL)
                child = self.syscalls.attrs[pid + 2]
                self.assertEqual(child.sched_nice, 0 if reset else -3)
                self.assertEqual(child.sched_runtime, self.syscalls.base_slice if reset else 4_000_000)
                self.assertEqual(child.sched_flags, 0)

    def test_io_only_release_respects_observations_and_has_a_single_late_check(self):
        from unittest import mock

        # HEAD demoted the scheduler too, so only an inherited worker
        # had BATCH/+10. Without slice ownership these two histories
        # leave exactly the same scheduler, slice and I/O after release.
        observations = []
        for inherited in (True, False):
            with self.subTest(inherited=inherited):
                pid = 19500 + 10 * int(inherited)
                checked, late = pid + 1, pid + 2
                self.state = StateStore(str(self.state_path))
                enf = self._inheritance_fixture(pid, tier3_thread_demotion="on")
                with mock.patch.object(self.syscalls, "fair_slice_runtime", return_value=None):
                    self.assertTrue(enf._apply_tier3_pid(pid, None))
                copied = self.syscalls.sched_getattr(pid)
                copied_io = self.syscalls.ioprios[pid]
                write_io = self.syscalls.ioprio_set

                def publish_checked(tid, *args, **kwargs):
                    write_io(tid, *args, **kwargs)
                    if tid == pid:
                        self._add_worker(checked)
                        self.syscalls.fork_worker(pid, checked)

                with mock.patch.object(self.syscalls, "ioprio_set", side_effect=publish_checked):
                    self.assertTrue(enf._restore_pid(pid))
                self.assertEqual(self.syscalls.ioprios[checked], DEFAULT_IOPRIO_BE)
                self.syscalls.ioprios[checked] = self.idle_io
                self._add_worker(late)
                if inherited:
                    self.syscalls.attrs[late] = copied
                    self.syscalls.ioprios[late] = copied_io
                else:
                    self.syscalls.fork_worker(pid, late)
                    self.syscalls.ioprios[late] = self.idle_io
                live = self.syscalls.attrs[late]
                observations.append((live.sched_policy, live.sched_nice, live.sched_runtime,
                                     live.sched_flags, self.syscalls.ioprios[late]))
                power = PowerState("balanced", on_ac=False)
                enf.apply(self._kwin_snapshot(pid, visible=True, focused=True), power)
                self.assertNotIn(pid, self.state.recent_forks)
                self.assertEqual(self.syscalls.ioprios[late], DEFAULT_IOPRIO_BE)
                self.assertEqual(self.syscalls.ioprios[checked], self.idle_io)
                self.syscalls.ioprios[late] = self.idle_io
                enf.apply(self._kwin_snapshot(pid, visible=True, focused=True), power)
                self.assertEqual(self.syscalls.ioprios[late], self.idle_io)
                self.assertEqual(self.syscalls.ioprios[checked], self.idle_io)
        self.assertEqual(observations[0], observations[1])

    def test_recovered_delayed_workers_require_exact_identity_and_scheduler_match(self):
        import json
        from unittest import mock

        for idx, change in enumerate(("none", "leader", "worker", "uid", "nice", "invalid")):
            with self.subTest(change=change):
                pid = 18400 + idx * 10
                worker = pid + 1
                self.state = StateStore(str(self.state_path))
                enf = self._inheritance_fixture(pid, tier3_thread_demotion="on")
                self.assertTrue(enf._apply_tier3_pid(pid, None))
                write_io = self.syscalls.ioprio_set

                def publish(tid, *args, **kwargs):
                    write_io(tid, *args, **kwargs)
                    if tid == pid:
                        self._add_worker(worker, ioprio=DEFAULT_IOPRIO_BE)

                with mock.patch.object(self.syscalls, "ioprio_set", side_effect=publish):
                    self.assertTrue(enf._restore_pid(pid))
                self.state.handoff_recent_forks()
                self.state.flush()
                data = json.loads(self.state_path.read_text())
                observed = data["recent_forks"][str(pid)]["workers"]
                self.assertEqual([w["tid"] for w in observed], [worker])
                if change == "invalid":
                    observed[0]["rule"]["policy"] = SCHED_FIFO
                    self.state_path.write_text(json.dumps(data))
                elif change in ("leader", "worker", "uid"):
                    _make_fake_proc(self.proc, pid if change == "leader" else worker,
                                    starttime=600 if change == "uid" else 701,
                                    uid=1001 if change == "uid" else 1000, comm="new", cgroup_rel=self.rel)
                elif change == "nice":
                    self.syscalls.set_fair_nice(worker, 16)
                result = recover_state(str(self.state_path), self.syscalls, str(self.proc), str(self.cg))
                if change == "invalid":
                    self.assertTrue(result.load_failed)
                    self.assertEqual(json.loads(self.state_path.read_text()), data)
                    self.assertEqual(self.syscalls.attrs[worker].sched_policy, SCHED_BATCH)
                    continue
                self.assertTrue(result.clean, result.errors)
                enf = QosEnforcer(enf.config, self.topo, self.syscalls, result.retained_store,
                                  proc_root=str(self.proc), cgroup_root=str(self.cg), session_uid=1000)
                power = PowerState("balanced", on_ac=True)
                enf.apply(self._kwin_snapshot(), power)
                enf.apply(self._kwin_snapshot(pid, visible=True, focused=True), power)
                self.assertNotIn(pid, enf.state.recent_forks)
                live = self.syscalls.attrs[worker]
                self.assertEqual(live.sched_policy, SCHED_NORMAL if change == "none" else SCHED_BATCH)
                self.assertEqual(live.sched_nice, 0 if change == "none" else 16 if change == "nice" else 10)

    def test_late_worker_observed_restored_before_distinct_source_release(self):
        from itertools import product
        from unittest import mock

        cases = product((False, True), (0, 4_000_000), (False, True), (False, True))
        for idx, (focus, runtime, idle, reverse) in enumerate(cases):
            with self.subTest(focus=focus, runtime=runtime, idle=idle, reverse=reverse):
                pid = 18500 + idx * 10
                source = pid + 1 if reverse else pid
                worker = pid + 2
                self.state = StateStore(str(self.state_path))
                enf = self._inheritance_fixture(pid, tier3_thread_demotion="on")
                io = self.idle_io if idle else DEFAULT_IOPRIO_BE
                self.syscalls.init_thread(pid, nice=14 if reverse else 10, ioprio=io, runtime=runtime)
                self._add_worker(pid + 1, policy=SCHED_NORMAL, nice=10 if reverse else 14, ioprio=io)
                self.assertTrue(enf._apply_tier3_pid(pid, None))
                set_policy = self.syscalls.set_fair_policy
                read = self.syscalls.sched_getattr
                observed = False

                def choose_batch():
                    self.assertTrue(observed)
                    requested = read(worker)
                    requested.sched_policy, requested.sched_nice = SCHED_BATCH, 14
                    requested.sched_runtime = runtime
                    self.syscalls.unprivileged_setattr(worker, requested)

                def release(tid, policy, reset):
                    if not reverse and tid == pid + 1:
                        choose_batch()
                    set_policy(tid, policy, reset)
                    if tid == source:
                        self._add_worker(worker)
                        self.syscalls.fork_worker(source, worker)

                def observe(tid):
                    nonlocal observed
                    attr = read(tid)
                    if tid == worker and not observed:
                        self.assertEqual((attr.sched_policy, attr.sched_nice), (SCHED_NORMAL, 10))
                        observed = True
                        if reverse:
                            # The +14 source has already been released.
                            choose_batch()
                    return attr

                power = PowerState("balanced", on_ac=True)
                with (mock.patch.object(self.syscalls, "set_fair_policy", side_effect=release),
                      mock.patch.object(self.syscalls, "sched_getattr", side_effect=observe)):
                    enf.apply(self._kwin_snapshot(pid, visible=True, focused=focus), power)
                self.assertTrue(observed)
                for focused in (focus, True, True):
                    live = self.syscalls.attrs[worker]
                    self.assertEqual((live.sched_policy, live.sched_nice), (SCHED_BATCH, 14))
                    self.assertEqual(live.sched_runtime, runtime or self.syscalls.base_slice)
                    self.assertEqual(self.syscalls.ioprios[worker], io)
                    enf.apply(self._kwin_snapshot(pid, visible=True, focused=focused), power)

    def test_late_policy_only_workers_survive_intervening_tiers_and_renice(self):
        from itertools import product
        from unittest import mock

        cases = product(("focus", "neutral", "hidden"), ("observed", "after-scans"),
                        ((14, 16), (16, 17), (16, 16)), (0, 4_000_000))
        for idx, (tier, timing, (parent_nice, child_nice), runtime) in enumerate(cases):
            with self.subTest(tier=tier, timing=timing, nice=(parent_nice, child_nice), runtime=runtime):
                pid = 18600 + idx * 10
                worker = pid + 1
                self.state = StateStore(str(self.state_path))
                enf = self._inheritance_fixture(pid, tier3_thread_demotion="on")
                self.syscalls.init_thread(pid, nice=14, ioprio=DEFAULT_IOPRIO_BE, runtime=runtime)
                self.assertTrue(enf._apply_tier3_pid(pid, None))
                self.syscalls.set_fair_nice(pid, parent_nice)
                child = self.syscalls.sched_getattr(pid)
                io_set = self.syscalls.ioprio_set

                def publish():
                    self._add_worker(worker, ioprio=self.idle_io)
                    self.syscalls.attrs[worker] = child
                    if runtime:
                        self.syscalls.custom_slices.add(worker)

                def restore_io(tid, *args, **kwargs):
                    io_set(tid, *args, **kwargs)
                    if tid == pid and timing == "observed":
                        publish()

                power = PowerState("balanced", on_ac=bool(runtime))
                focus = self._kwin_snapshot(pid, visible=True, focused=True)
                with mock.patch.object(self.syscalls, "ioprio_set", side_effect=restore_io):
                    enf.apply(focus, power, now=0.0)
                if timing == "after-scans":
                    publish()
                else:
                    self.assertIn((worker, 600), enf.state.recent_forks[pid].pinned)
                self.syscalls.set_fair_nice(worker, child_nice)
                if tier == "neutral":
                    enf.apply(self._kwin_snapshot(pid, visible=True), power, now=1.0)
                elif tier == "hidden":
                    for now in (1.0, 3.0, 4.0):
                        enf.apply(self._kwin_snapshot(pid), power, now=now)
                    self.assertEqual(self.syscalls.attrs[worker].sched_policy, SCHED_BATCH)
                enf.apply(focus, power, now=5.0)
                self.syscalls.change_base_slice(2_100_000)
                for tid, nice in ((pid, parent_nice), (worker, child_nice)):
                    live = self.syscalls.attrs[tid]
                    self.assertEqual((live.sched_policy, live.sched_nice), (SCHED_NORMAL, nice))
                    self.assertEqual(live.sched_runtime, runtime or 2_100_000)
                    self.assertEqual(self.syscalls.ioprios[tid], DEFAULT_IOPRIO_BE)

    def test_unseen_delayed_fork_and_later_independent_pair_have_identical_evidence(self):
        from unittest import mock

        # Linux assigns start_boottime after copying the scheduler. Both
        # histories produce the same +1 tick, tuple, slice and I/O priority
        # after every closing scan. HEAD releases both on the next focus.
        for nice in (0, 14):
            observations = []
            for inherited in (True, False):
                with self.subTest(nice=nice, inherited=inherited):
                    pid = 19000 + nice * 10 + 5 * int(inherited)
                    worker = pid + 3
                    self.state = StateStore(str(self.state_path))
                    enf = self._inheritance_fixture(pid, tier3_thread_demotion="on")
                    self.syscalls.init_thread(pid, nice=nice, ioprio=DEFAULT_IOPRIO_BE)
                    self._add_worker(pid + 1, policy=SCHED_NORMAL, nice=nice, ioprio=DEFAULT_IOPRIO_BE)
                    self.assertTrue(enf._apply_tier3_pid(pid, None))
                    copied = self.syscalls.sched_getattr(pid)
                    copied_io = self.syscalls.ioprios[pid]
                    io_set = self.syscalls.ioprio_set

                    def during_io(tid, *args, **kwargs):
                        io_set(tid, *args, **kwargs)
                        if tid == pid:
                            self._add_worker(pid + 2, policy=SCHED_NORMAL, nice=10, ioprio=DEFAULT_IOPRIO_BE)

                    with (mock.patch.object(self.syscalls, "ioprio_set", side_effect=during_io),
                          mock.patch.object(time, "clock_gettime_ns", return_value=10_000_000_000)):
                        self.assertTrue(enf._restore_pid(pid))
                    self._add_worker(worker)
                    start = 10 * os.sysconf("SC_CLK_TCK") + 1
                    _make_fake_proc(self.proc, worker, starttime=start, comm="later", cgroup_rel=self.rel)
                    if inherited:
                        self.syscalls.attrs[worker] = copied
                        self.syscalls.ioprios[worker] = copied_io
                    else:
                        self.syscalls.fork_worker(pid, worker)
                        choice = self.syscalls.sched_getattr(worker)
                        choice.sched_policy, choice.sched_nice = SCHED_BATCH, max(10, nice)
                        choice.sched_runtime = 0
                        self.syscalls.unprivileged_setattr(worker, choice)
                        self.syscalls.ioprios[worker] = self.idle_io
                    live = self.syscalls.attrs[worker]
                    observations.append((start, live.sched_policy, live.sched_nice, live.sched_runtime,
                                         live.sched_flags, self.syscalls.ioprios[worker]))
                    self.assertNotIn((worker, start), self.state.recent_forks[pid].observed)
                    enf.apply(self._kwin_snapshot(pid, visible=True, focused=True), PowerState("balanced", on_ac=False))
                    live = self.syscalls.attrs[worker]
                    self.assertEqual((live.sched_policy, live.sched_nice), (SCHED_NORMAL, nice))
                    self.assertEqual(self.syscalls.ioprios[worker], DEFAULT_IOPRIO_BE)
            self.assertEqual(observations[0], observations[1])

    def test_late_fork_check_excludes_later_births_observed_changes_and_prior_workers(self):
        from unittest import mock
        from aurora_qos.daemon import QosDaemon

        for idx, mode in enumerate(("neutral", "restart")):
            with self.subTest(mode=mode):
                pid = 18300 + idx * 10
                self.state = StateStore(str(self.state_path))
                enf = self._inheritance_fixture(pid, tier3_thread_demotion="on")
                self._add_worker(pid + 1, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)
                self.assertTrue(enf._apply_tier3_pid(pid, None))
                original = self.syscalls.ioprio_set

                def during_io(tid, *args, **kwargs):
                    original(tid, *args, **kwargs)
                    if tid == pid:
                        self._add_worker(pid + 2, policy=SCHED_NORMAL, nice=10, ioprio=DEFAULT_IOPRIO_BE)
                        self._add_worker(pid + 3, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)
                        _make_fake_proc(self.proc, pid + 3, starttime=10 * os.sysconf("SC_CLK_TCK") + 1,
                                        comm="later", cgroup_rel=self.rel)

                with (mock.patch.object(self.syscalls, "ioprio_set", side_effect=during_io),
                      mock.patch.object(time, "clock_gettime_ns", return_value=10_000_000_000)):
                    if mode == "restart":
                        daemon = QosDaemon(enf.config, state_path=str(self.state_path),
                                           cpu_root=str(self.base / "no-cpu"), proc_root=str(self.proc),
                                           cgroup_root=str(self.cg), syscalls=self.syscalls)
                        daemon.recover_stale_state()
                        self.assertTrue(daemon.state.is_empty())
                        self.assertFalse(self.state_path.exists())
                        enf = daemon.enforcer
                    else:
                        self.assertTrue(enf._restore_pid(pid))
                for tid in (pid + 1, pid + 2, pid + 3):
                    self.syscalls.set_fair_nice(tid, 10)
                    self.syscalls.set_fair_policy(tid, SCHED_BATCH, False)
                self.syscalls.ioprios[pid + 3] = self.idle_io
                # Only this unobserved generation could be an in-flight fork.
                self._add_worker(pid + 4)
                power = PowerState("balanced", on_ac=False)
                enf.apply(self._kwin_snapshot(pid, visible=True, focused=True), power, session_uid=1000)
                self.assertNotIn(pid, enf.state.recent_forks)
                self.assertEqual(self.syscalls.attrs[pid + 4].sched_policy, SCHED_NORMAL)
                self.assertEqual(self.syscalls.ioprios[pid + 4], DEFAULT_IOPRIO_BE)
                self._add_worker(pid + 5)
                enf.apply(self._kwin_snapshot(pid, visible=True, focused=True), power, session_uid=1000)
                for tid in (pid + 1, pid + 2, pid + 3, pid + 5):
                    worker = self.syscalls.attrs[tid]
                    self.assertEqual((worker.sched_policy, worker.sched_nice), (SCHED_BATCH, 10))
                for tid in (pid + 3, pid + 5):
                    self.assertEqual(self.syscalls.ioprios[tid], self.idle_io)

    def test_four_tier_classification_and_minimum_tier_overlap(self):
        snap = DesktopSnapshot(
            adapter="hyprland",
            compositor_pid=500,
            compositor_name="Hyprland",
            has_visibility=True,
            focused_pid=1001,
            windows=(
                WindowInfo("w1", 1001, "firefox", focused=True, visible=True),
                WindowInfo("w2", 1001, "firefox", focused=False, visible=False),  # overlap -> Tier 1 wins!
                WindowInfo("w3", 1002, "editor", focused=False, visible=True),
                WindowInfo("w4", 1003, "music", focused=False, visible=False),   # audio -> Tier 2 wins!
                WindowInfo("w5", 1004, "chat", focused=False, visible=False),    # hidden -> Tier 3
                WindowInfo("w6", 500, "hyprland", focused=False, visible=False), # compositor -> Tier 0!
            ),
        )
        cls = classify_apps(
            snap,
            active_audio_pids={1003},
            pid_to_cgroup={
                1001: "/sys/fs/cgroup/user.slice/app-firefox.scope",
                1002: "/sys/fs/cgroup/user.slice/app-editor.scope",
                1003: "/sys/fs/cgroup/user.slice/app-music.scope",
                1004: "/sys/fs/cgroup/user.slice/app-chat.scope",
                500: "/sys/fs/cgroup/user.slice/session.slice",
            },
            tier0_check=lambda p: p == 500,
        )
        self.assertEqual(cls.pid_tiers[500], TIER_SHIELD)
        self.assertEqual(cls.pid_tiers[1001], TIER_FOCUSED)
        self.assertEqual(cls.pid_tiers[1002], TIER_NEUTRAL)
        self.assertEqual(cls.pid_tiers[1003], TIER_NEUTRAL)
        self.assertEqual(cls.pid_tiers[1004], TIER_HIDDEN)

    def test_tier1_boost_ancestor_guarded_memory_low_and_power_saver(self):
        rel = "/user.slice/user-1000.slice/app.slice/app-browser.scope"
        cg_dir = _make_app_cgroup(self.cg, rel, [1001], ancestor_mem_low="134217728", leaf_mem_low="1048576")
        _make_fake_proc(self.proc, 1001, comm="browser", starttime=111, cgroup_rel=rel)
        self.syscalls.init_thread(1001, flags=SCHED_FLAG_RESET_ON_FORK)

        enf = QosEnforcer(
            QosConfig(),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
        )
        snap = DesktopSnapshot(
            adapter="hyprland",
            compositor_pid=500,
            compositor_name="Hyprland",
            has_visibility=True,
            focused_pid=1001,
            windows=(WindowInfo("w1", 1001, "browser", focused=True, visible=True),),
        )

        # Balanced on AC: boosted uclamp_min=256, cpu.weight=200, io.weight=default 200, memory.low bounded by ancestor (128 MiB).
        enf.apply(snap, PowerState("balanced", on_ac=True), now=10.0)
        self.assertEqual(self.syscalls.attrs[1001].sched_util_min, 256)
        self.assertEqual((cg_dir / "cpu.weight").read_text().strip(), "200")
        self.assertEqual((cg_dir / "io.weight").read_text().strip(), "default 200")
        self.assertEqual((cg_dir / "memory.low").read_text().strip(), "134217728")

        # Switch to power-saver: Tier-1 uclamp_min drops to 0.
        enf.apply(snap, PowerState("power-saver", on_ac=False), now=11.0)
        self.assertEqual(self.syscalls.attrs[1001].sched_util_min, 0)
        self.assertEqual((cg_dir / "cpu.uclamp.min").read_text().strip(), "0.00")

        # Restore: exact saved original memory.low (1048576) comes back!
        enf.restore_all()
        self.assertEqual((cg_dir / "memory.low").read_text().strip(), "1048576")
        self.assertEqual((cg_dir / "cpu.weight").read_text().strip(), "100")

        # When ancestor memory.low == 0, ancestor guard skips touching leaf memory.low.
        (self.cg / "user.slice" / "user-1000.slice" / "app.slice" / "memory.low").write_text("0\n", encoding="utf-8")
        enf.apply(snap, PowerState("balanced", on_ac=True), now=12.0)
        self.assertEqual((cg_dir / "memory.low").read_text().strip(), "1048576")

    def test_tier3_grace_smart_ecore_cap_terminal_exemption_and_rt_skip(self):
        rel_term = "/user.slice/user-1000.slice/app.slice/app-kitty.scope"
        rel_chat = "/user.slice/user-1000.slice/app.slice/app-chat.scope"
        rel_rt = "/user.slice/user-1000.slice/app.slice/app-daw.scope"
        cg_term = _make_app_cgroup(self.cg, rel_term, [2001])
        cg_chat = _make_app_cgroup(self.cg, rel_chat, [2002])
        cg_rt = _make_app_cgroup(self.cg, rel_rt, [2003, 2004])

        _make_fake_proc(self.proc, 1000, comm="fgapp", starttime=10, cgroup_rel="/user.slice/app.slice")
        _make_fake_proc(self.proc, 2001, comm="kitty", starttime=11, cgroup_rel=rel_term)
        _make_fake_proc(self.proc, 2002, comm="chat", starttime=12, cgroup_rel=rel_chat)
        _make_fake_proc(self.proc, 2003, comm="daw", starttime=13, cgroup_rel=rel_rt, tids=[2003, 2004])
        self.syscalls.init_thread(1000)
        self.syscalls.init_thread(2001, flags=SCHED_FLAG_RESET_ON_FORK)
        self.syscalls.init_thread(2002, flags=SCHED_FLAG_RESET_ON_FORK)
        self.syscalls.init_thread(2003, policy=SCHED_NORMAL)
        self.syscalls.init_thread(2004, policy=SCHED_FIFO, prio=20)  # RT audio worker inside scope!

        fg_busy = [True]
        enf = QosEnforcer(
            QosConfig(),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: fg_busy[0],
        )
        snap = DesktopSnapshot(
            adapter="hyprland",
            compositor_pid=500,
            compositor_name="Hyprland",
            has_visibility=True,
            focused_pid=1000,
            windows=(
                WindowInfo("w0", 1000, "fgapp", focused=True, visible=True),
                WindowInfo("w1", 2001, "kitty", focused=False, visible=False),
                WindowInfo("w2", 2002, "chat", focused=False, visible=False),
                WindowInfo("w3", 2003, "daw", focused=False, visible=False),
            ),
        )

        # T=0 and T=1.0: still within 1.5 s grace -> NOT demoted yet!
        enf.apply(snap, PowerState("balanced", on_ac=True), now=0.0)
        enf.apply(snap, PowerState("balanced", on_ac=True), now=1.0)
        self.assertEqual(self.syscalls.attrs[2002].sched_policy, SCHED_NORMAL)

        # T=2.0: grace expired, AC + foreground_busy=True:
        enf.apply(snap, PowerState("balanced", on_ac=True), now=2.0)
        # Default safe mode uses reversible cgroup v2 controls + non-inheritable uclamp_max
        # (never inheritable SCHED_BATCH / nice +10 / IOPRIO_CLASS_IDLE!).
        self.assertEqual(self.syscalls.attrs[2002].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[2002].sched_nice, 0)
        self.assertNotEqual(ioprio_prio_class(self.syscalls.ioprios[2002]), IOPRIO_CLASS_IDLE)
        self.assertEqual(self.syscalls.attrs[2002].sched_util_max, self.topo.ecore_uclamp_max)
        self.assertEqual((cg_chat / "cpu.weight").read_text().strip(), "20")
        self.assertEqual((cg_chat / "io.weight").read_text().strip(), "default 20")
        self.assertNotEqual((cg_chat / "cpu.uclamp.max").read_text().strip(), "max")

        # Terminal (kitty) is AC-exempt from E-core uclamp_max cap!
        self.assertEqual(self.syscalls.attrs[2001].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[2001].sched_util_max, 1024)
        self.assertEqual((cg_term / "cpu.uclamp.max").read_text().strip(), "max")
        self.assertEqual((cg_term / "cpu.weight").read_text().strip(), "20")

        # DAW scope has an RT thread (2004): RT thread untouched AND scope cpu.uclamp.max skipped!
        self.assertEqual(self.syscalls.attrs[2004].sched_policy, SCHED_FIFO)
        self.assertEqual(self.syscalls.attrs[2004].sched_priority, 20)
        self.assertEqual((cg_rt / "cpu.uclamp.max").read_text().strip(), "max")

        # On battery, hidden terminal IS E-core capped!
        enf.apply(snap, PowerState("balanced", on_ac=False), now=3.0)
        self.assertEqual(self.syscalls.attrs[2001].sched_util_max, self.topo.ecore_uclamp_max)

        # On AC with foreground IDLE, chat lifts E-core cap (work-conserving!).
        fg_busy[0] = False
        enf.apply(snap, PowerState("balanced", on_ac=True), now=4.0)
        self.assertEqual(self.syscalls.attrs[2002].sched_util_max, 1024)
        self.assertEqual((cg_chat / "cpu.uclamp.max").read_text().strip(), "max")

        # Fast promotion (< 5 ms) when chat becomes focused!
        snap_promote = DesktopSnapshot(
            adapter="hyprland",
            compositor_pid=500,
            compositor_name="Hyprland",
            has_visibility=True,
            focused_pid=2002,
            windows=(WindowInfo("w2", 2002, "chat", focused=True, visible=True),),
        )
        t0 = time.monotonic()
        summary = enf.apply(snap_promote, PowerState("balanced", on_ac=True), now=5.0)
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        self.assertLess(elapsed_ms, 50.0)  # generous CI bound; summary.last_promotion_ms < 5 ms
        self.assertLess(summary.last_promotion_ms, 5.0)
        self.assertEqual(self.syscalls.attrs[2002].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[2002].sched_nice, 0)
        self.assertEqual(self.syscalls.attrs[2002].sched_util_min, 256)

    def test_grace_that_expires_during_a_pass_is_still_due(self):
        for pid in (2001, 2002):
            _make_fake_proc(self.proc, pid, comm="app", starttime=pid, cgroup_rel="/user.slice/app.slice")
            self.syscalls.init_thread(pid)
        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: False,
        )

        def hide(*pids: int, now: float) -> None:
            windows = tuple(WindowInfo(str(pid), pid, "app", focused=False, visible=False) for pid in pids)
            enf.apply(DesktopSnapshot("kwin", None, "kwin_wayland", windows, has_visibility=True), PowerState(), now=now)

        self.assertIsNone(enf.next_grace_deadline(now=9.0))
        hide(2001, now=10.0)
        hide(2001, 2002, now=10.25)
        self.assertEqual(enf.next_grace_deadline(now=10.5), 1.0)
        self.assertEqual(enf.next_grace_deadline(now=11.5), 0.0)

        # This pass slows the first app down and takes until the time of the second one is over, too.
        hide(2001, 2002, now=11.5)
        self.assertEqual([self.syscalls.attrs[pid].sched_policy for pid in (2001, 2002)], [SCHED_BATCH, SCHED_NORMAL])
        self.assertEqual([self.syscalls.attrs[pid].sched_nice for pid in (2001, 2002)], [10, 0])
        self.assertEqual(enf.next_grace_deadline(now=11.625), 0.125)
        self.assertEqual(enf.next_grace_deadline(now=12.0), 0.0)

        hide(2001, 2002, now=12.0)
        self.assertEqual(self.syscalls.attrs[2002].sched_policy, SCHED_BATCH)
        self.assertEqual(self.syscalls.attrs[2002].sched_nice, 10)
        self.assertIsNone(enf.next_grace_deadline(now=12.0))
        # A worker can fork between calls. Each demotion must set both fields at once.
        self.assertEqual(
            [(tid, attr.sched_policy, attr.sched_nice) for tid, attr in self.syscalls.set_calls],
            [(2001, SCHED_BATCH, 10), (2002, SCHED_BATCH, 10)],
        )

    def test_live_sched_getattr_recheck_skips_protected_policies(self):
        _make_fake_proc(
            self.proc,
            3001,
            comm="app",
            starttime=55,
            cgroup_rel="/user.slice/user-1000.slice/app.slice",
            tids=[3001, 3002, 3003, 3004, 3005],
        )
        self.syscalls.init_thread(3001, policy=SCHED_FIFO, prio=10)
        self.syscalls.init_thread(3002, policy=SCHED_RR, prio=5)
        self.syscalls.init_thread(3003, policy=SCHED_DEADLINE)
        self.syscalls.init_thread(3004, policy=SCHED_IDLE)
        self.syscalls.init_thread(3005, policy=SCHED_EXT)

        enf = QosEnforcer(
            QosConfig(),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        snap = DesktopSnapshot(
            adapter="sway",
            compositor_pid=500,
            compositor_name="sway",
            has_visibility=True,
            windows=(WindowInfo("w1", 3001, "app", focused=False, visible=False),),
        )
        enf.apply(snap, PowerState("balanced", on_ac=False), now=0.0)
        enf.apply(snap, PowerState("balanced", on_ac=False), now=2.0)
        self.assertEqual(self.syscalls.set_calls, [])
        self.assertEqual(self.syscalls.attrs[3005].sched_policy, SCHED_EXT)

    def test_thread_inheritance_cleanup_in_tier3_tier1_and_power_saver(self):
        rel = "/user.slice/user-1000.slice/app.slice/app-worker.scope"
        _make_app_cgroup(self.cg, rel, [6100])
        _make_fake_proc(self.proc, 6000, comm="fgapp", starttime=50, cgroup_rel="/user.slice/user-1000.slice/app.slice")
        _make_fake_proc(self.proc, 6100, comm="worker", starttime=51, cgroup_rel=rel, tids=[6100])
        self.syscalls.init_thread(6000, policy=SCHED_NORMAL, ioprio=DEFAULT_IOPRIO_BE)
        self.syscalls.init_thread(6100, flags=SCHED_FLAG_RESET_ON_FORK, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        snap_hidden = DesktopSnapshot(
            adapter="hyprland",
            compositor_pid=500,
            compositor_name="Hyprland",
            has_visibility=True,
            focused_pid=6000,
            windows=(
                WindowInfo("w0", 6000, "fgapp", focused=True, visible=True),
                WindowInfo("w1", 6100, "worker", focused=False, visible=False),
            ),
        )

        # Demote 6100 to Tier 3.
        enf.apply(snap_hidden, PowerState("balanced", on_ac=True), now=0.0)
        enf.apply(snap_hidden, PowerState("balanced", on_ac=True), now=2.0)
        self.assertEqual(self.syscalls.attrs[6100].sched_policy, SCHED_BATCH)
        self.assertEqual(self.syscalls.attrs[6100].sched_nice, 10)

        # Thread 6101 spawns while 6100 is demoted -> Linux inherits SCHED_BATCH, nice=10, IDLE ioprio,
        # while Linux uclamp_fork() resets uclamp_max back to 1024 under SCHED_FLAG_RESET_ON_FORK (R6-10)!
        _make_fake_proc(self.proc, 6100, comm="worker", starttime=51, cgroup_rel=rel, tids=[6100, 6101])
        self.syscalls.fork_worker(6100, 6101)
        # Reconcile tick in Tier 3 MUST scan /proc/6100/task, seed 6101 from 6100's clean baseline, and leave its reset flag clear.
        enf.apply(snap_hidden, PowerState("balanced", on_ac=True), now=2.5)
        self.assertIn("6101", self.state.threads)
        self.assertEqual(self.state.threads["6101"]["policy"], SCHED_NORMAL)
        self.assertEqual(self.state.threads["6101"]["nice"], 0)
        self.assertEqual(self.state.threads["6101"]["ioprio"], DEFAULT_IOPRIO_BE)
        self.assertEqual(self.syscalls.attrs[6101].sched_util_max, 1024)

        # Thread 6102 spawns right before focus promotion (never seen during Tier 3 -> unrecorded!).
        # Under RESET_ON_FORK, uclamp_fork() resets uclamp_max to 1024 while BATCH/10/IDLE inherit.
        _make_fake_proc(self.proc, 6100, comm="worker", starttime=51, cgroup_rel=rel, tids=[6100, 6101, 6102])
        self.syscalls.fork_worker(6100, 6102)

        # Promote 6100 to Tier 1 in power-saver (uclamp_min == 0): ALL threads (6100, 6101, 6102) MUST reset cleanly!
        snap_focus = DesktopSnapshot(
            adapter="hyprland",
            compositor_pid=500,
            compositor_name="Hyprland",
            has_visibility=True,
            focused_pid=6100,
            windows=(WindowInfo("w1", 6100, "worker", focused=True, visible=True),),
        )
        enf.apply(snap_focus, PowerState("power-saver", on_ac=False), now=3.0)
        for tid in (6100, 6101, 6102):
            self.assertEqual(self.syscalls.attrs[tid].sched_policy, SCHED_NORMAL, tid)
            self.assertEqual(self.syscalls.attrs[tid].sched_nice, 0, tid)
            self.assertEqual(self.syscalls.attrs[tid].sched_util_min, 0, tid)
            self.assertEqual(self.syscalls.attrs[tid].sched_util_max, 1024, tid)
            self.assertEqual(ioprio_prio_class(self.syscalls.ioprios[tid]), IOPRIO_CLASS_BE, tid)

        # Now boost 6100 on AC (uclamp_min=256): Linux uclamp_fork() resets clamps under RESET_ON_FORK,
        # so newly spawned thread 6103 starts at uclamp_min=0, receives boost during Tier-1 reconcile,
        # and resets to 0 in power-saver; meanwhile unrecorded 6104 with its own custom (256, 800) is preserved!
        enf.apply(snap_focus, PowerState("balanced", on_ac=True), now=4.0)
        self.assertEqual(self.syscalls.attrs[6100].sched_util_min, 256)

        _make_fake_proc(self.proc, 6100, comm="worker", starttime=51, cgroup_rel=rel, tids=[6100, 6101, 6102, 6103])
        self.syscalls.init_thread(6103, flags=SCHED_FLAG_RESET_ON_FORK, policy=SCHED_NORMAL, umin=0, ioprio=DEFAULT_IOPRIO_BE)
        enf.apply(snap_focus, PowerState("balanced", on_ac=True), now=4.5)
        self.assertIn("6103", self.state.threads)
        self.assertEqual(self.state.threads["6103"]["uclamp_min"], 0)
        self.assertEqual(self.syscalls.attrs[6103].sched_util_min, 256)

        _make_fake_proc(self.proc, 6100, comm="worker", starttime=51, cgroup_rel=rel, tids=[6100, 6101, 6102, 6103, 6104])
        self.syscalls.init_thread(6104, policy=SCHED_NORMAL, umin=256, umax=800, ioprio=DEFAULT_IOPRIO_BE)
        enf.apply(snap_focus, PowerState("power-saver", on_ac=False), now=5.0)
        self.assertEqual(self.syscalls.attrs[6103].sched_util_min, 0)
        self.assertEqual(self.syscalls.attrs[6104].sched_util_min, 256)
        self.assertEqual(self.syscalls.attrs[6104].sched_util_max, 800)

    def test_strict_uid_and_cgroup_ownership_rejects_root_and_foreign_users(self):
        rel_user = "/user.slice/user-1000.slice/app.slice/app-ok.scope"
        rel_root = "/user.slice/user-0.slice/app.slice/app-ssh.scope"
        rel_other = "/user.slice/user-1001.slice/app.slice/app-other.scope"
        cg_user = _make_app_cgroup(self.cg, rel_user, [7001])
        cg_root = _make_app_cgroup(self.cg, rel_root, [7002])
        cg_other = _make_app_cgroup(self.cg, rel_other, [7003])

        _make_fake_proc(self.proc, 7001, comm="okapp", starttime=10, cgroup_rel=rel_user, uid=1000)
        _make_fake_proc(self.proc, 7002, comm="rootapp", starttime=11, cgroup_rel=rel_root, uid=0)
        _make_fake_proc(self.proc, 7003, comm="otherapp", starttime=12, cgroup_rel=rel_other, uid=1001)
        _make_fake_proc(self.proc, 7004, comm="suidapp", starttime=13, cgroup_rel=rel_user, uid=1000, euid=0)

        for pid in (7001, 7002, 7003, 7004):
            self.syscalls.init_thread(pid, policy=SCHED_NORMAL, flags=SCHED_FLAG_RESET_ON_FORK)

        enf = QosEnforcer(
            QosConfig(),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        snap = DesktopSnapshot(
            adapter="hyprland",
            compositor_pid=500,
            compositor_name="Hyprland",
            has_visibility=True,
            focused_pid=7002,  # spoofed root focused_pid!
            active_cgroups=(str(cg_root), str(cg_other)),  # spoofed foreign cgroups!
            windows=(
                WindowInfo("w1", 7001, "okapp", focused=False, visible=False),
                WindowInfo("w2", 7002, "rootapp", focused=False, visible=False),
                WindowInfo("w3", 7003, "otherapp", focused=False, visible=False),
                WindowInfo("w4", 7004, "suidapp", focused=False, visible=False),
            ),
        )

        enf.apply(snap, PowerState("balanced", on_ac=True), active_audio_pids={7002, 7003}, now=0.0)
        enf.apply(snap, PowerState("balanced", on_ac=True), active_audio_pids={7002, 7003}, now=2.0)

        # Legitimate user-1000 PID/cgroup was demoted via cgroup + non-inheritable uclamp_max.
        self.assertEqual(self.syscalls.attrs[7001].sched_util_max, self.topo.ecore_uclamp_max)
        self.assertEqual((cg_user / "cpu.weight").read_text().strip(), "20")

        # Spoofed root (7002), other user (7003), and setuid-root (7004) MUST be completely untouched!
        for bad_pid in (7002, 7003, 7004):
            self.assertEqual(self.syscalls.attrs[bad_pid].sched_policy, SCHED_NORMAL, bad_pid)
            self.assertEqual(self.syscalls.attrs[bad_pid].sched_util_min, 0, bad_pid)
            self.assertEqual(self.syscalls.attrs[bad_pid].sched_util_max, 1024, bad_pid)
        self.assertEqual((cg_root / "cpu.weight").read_text().strip(), "100")
        self.assertEqual((cg_other / "cpu.weight").read_text().strip(), "100")

    def test_15_char_truncated_comm_shielded_as_tier0(self):
        for comm in ("xdg-desktop-por", "gdm-wayland-ses", "dbus-broker-lau", "aurora-power-bu"):
            self.assertTrue(is_tier0_pid(12345, comm=comm), comm)

    def test_multiline_io_weight_capture_and_restore(self):
        rel = "/user.slice/user-1000.slice/app.slice/app-io.scope"
        cg_dir = _make_app_cgroup(self.cg, rel, [7100])
        (cg_dir / "io.weight").write_text("default 100\n259:0 50\n", encoding="utf-8")
        _make_fake_proc(self.proc, 7100, comm="ioapp", starttime=70, cgroup_rel=rel, uid=1000)
        self.syscalls.init_thread(7100)

        enf = QosEnforcer(
            QosConfig(),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            session_uid=1000,
        )
        snap = DesktopSnapshot(
            adapter="hyprland",
            compositor_pid=500,
            compositor_name="Hyprland",
            has_visibility=True,
            focused_pid=7100,
            windows=(WindowInfo("w1", 7100, "ioapp", focused=True, visible=True),),
        )
        enf.apply(snap, PowerState("balanced", on_ac=True), now=1.0)
        self.assertEqual(self.state.get_cgroup_original(str(cg_dir), "io.weight"), "default 100")
        self.assertEqual((cg_dir / "io.weight").read_text().strip(), "default 200")

        enf.restore_all()
        self.assertEqual((cg_dir / "io.weight").read_text().strip(), "default 100")

    def test_state_persistence_recover_starttime_reuse_and_retention(self):
        rel = "/user.slice/user-1000.slice/app.slice/app-chat.scope"
        cg_dir = _make_app_cgroup(self.cg, rel, [4001])
        _make_fake_proc(self.proc, 4001, comm="chat", starttime=700, cgroup_rel=rel)
        _make_fake_proc(self.proc, 4002, comm="reused", starttime=999, cgroup_rel=rel)
        _make_fake_proc(self.proc, 4003, comm="failme", starttime=800, cgroup_rel=rel)

        self.syscalls.init_thread(4001, policy=SCHED_BATCH, nice=12, umax=400)
        self.syscalls.init_thread(4002, policy=SCHED_FIFO, prio=15)  # reused PID must NOT be touched!
        self.syscalls.init_thread(4003, policy=SCHED_BATCH, nice=12)

        orig_normal = SchedAttr()
        orig_normal.sched_policy = SCHED_NORMAL
        orig_normal.sched_nice = 0
        orig_normal.sched_util_min = 0
        orig_normal.sched_util_max = 1024

        self.state.record_thread(4001, 4001, starttime=700, attr=orig_normal, ioprio=0)
        self.state.record_thread(4002, 4002, starttime=555, attr=orig_normal, ioprio=0)  # stale starttime!
        self.state.record_thread(4003, 4003, starttime=800, attr=orig_normal, ioprio=0)
        self.state.record_cgroup_attr(str(cg_dir), "cpu.weight", "100")
        (cg_dir / "cpu.weight").write_text("20\n", encoding="utf-8")

        self.assertTrue(self.state.flush())
        self.assertFalse(self.state.flush())  # dirty-tracked no-op
        mode = stat.S_IMODE(os.stat(self.state_path).st_mode)
        self.assertEqual(mode, 0o600)

        # Fail restore on 4003 -> must retain 4003 in state.json while restoring 4001 and skipping reused 4002!
        self.syscalls.fail_tids.add(4003)
        res = recover_state(
            str(self.state_path),
            syscalls=self.syscalls,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
        )
        self.assertEqual(res.restored_threads, 1)
        self.assertEqual(res.skipped_reused_threads, 1)
        self.assertEqual(res.retained_threads, 1)
        self.assertFalse(res.clean)
        self.assertEqual(self.syscalls.attrs[4001].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[4002].sched_policy, SCHED_FIFO)  # untouched!
        self.assertEqual((cg_dir / "cpu.weight").read_text().strip(), "100")
        self.assertTrue(self.state_path.exists())

        # Clear failure -> second --recover finishes cleanly and removes state.json.
        self.syscalls.fail_tids.clear()
        res2 = recover_state(
            str(self.state_path),
            syscalls=self.syscalls,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
        )
        self.assertTrue(res2.clean)
        self.assertEqual(res2.restored_threads, 1)
        self.assertFalse(self.state_path.exists())

    def test_background_slice_ecore_cap_opt_in_and_guards(self):
        bg_rel = "/user.slice/user-1000.slice/user@1000.service/background.slice"
        bg_dir = _make_app_cgroup(self.cg, bg_rel, [5001])
        _make_fake_proc(self.proc, 5001, comm="indexer", starttime=300, cgroup_rel=bg_rel)
        self.syscalls.init_thread(5001, policy=SCHED_NORMAL)

        # Default config (background_slice_ecore_cap=False): untouched.
        enf_off = QosEnforcer(
            QosConfig(background_slice_ecore_cap=False),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
        )
        self.assertFalse(enf_off.enforce_background_slice(str(bg_dir)))
        self.assertEqual((bg_dir / "cpu.uclamp.max").read_text().strip(), "max")

        # Enabled: clean background.slice gets E-core cap.
        enf_on = QosEnforcer(
            QosConfig(background_slice_ecore_cap=True),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
        )
        self.assertTrue(enf_on.enforce_background_slice(str(bg_dir)))
        self.assertNotEqual((bg_dir / "cpu.uclamp.max").read_text().strip(), "max")

        # If a member PID becomes an active audio PID, cap is lifted immediately!
        self.assertFalse(enf_on.enforce_background_slice(str(bg_dir), active_audio_pids={5001}))
        self.assertEqual((bg_dir / "cpu.uclamp.max").read_text().strip(), "max")

        # Re-cap, then verify a portal/Tier-0 PID inside background.slice lifts cap!
        self.assertTrue(enf_on.enforce_background_slice(str(bg_dir)))
        _make_fake_proc(self.proc, 5002, comm="xdg-desktop-portal-gtk", starttime=301, cgroup_rel=bg_rel)
        self.syscalls.init_thread(5002, policy=SCHED_NORMAL)
        (bg_dir / "cgroup.procs").write_text("5001\n5002\n", encoding="utf-8")
        (bg_dir / "cgroup.threads").write_text("5001\n5002\n", encoding="utf-8")
        self.assertFalse(enf_on.enforce_background_slice(str(bg_dir)))
        self.assertEqual((bg_dir / "cpu.uclamp.max").read_text().strip(), "max")

        # Replace portal with an RT thread -> still refuses to cap!
        (self.proc / "5002" / "comm").write_text("worker\n", encoding="utf-8")
        self.syscalls.init_thread(5002, policy=SCHED_RR, prio=5)
        self.assertFalse(enf_on.enforce_background_slice(str(bg_dir)))
        self.assertEqual((bg_dir / "cpu.uclamp.max").read_text().strip(), "max")

    def test_background_slice_and_rt_member_traverse_cgroup_v2_subtrees(self):
        # Under cgroup v2 no-internal-process rule, background.slice/cgroup.procs & cgroup.threads
        # are EMPTY while real processes live in descendant .service/.scope subtrees.
        bg_rel = "/user.slice/user-1000.slice/user@1000.service/background.slice"
        bg_dir = _make_app_cgroup(self.cg, bg_rel, [])
        (bg_dir / "cgroup.procs").write_text("", encoding="utf-8")
        (bg_dir / "cgroup.threads").write_text("", encoding="utf-8")

        svc_clean = _make_app_cgroup(self.cg, f"{bg_rel}/indexer.service", [5101])
        _make_fake_proc(self.proc, 5101, comm="indexer", starttime=400, cgroup_rel=f"{bg_rel}/indexer.service", uid=1000)
        self.syscalls.init_thread(5101, policy=SCHED_NORMAL)

        enf = QosEnforcer(
            QosConfig(background_slice_ecore_cap=True),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            session_uid=1000,
        )

        # Clean descendant service -> background.slice capped!
        self.assertTrue(enf.enforce_background_slice(str(bg_dir)))
        self.assertNotEqual((bg_dir / "cpu.uclamp.max").read_text().strip(), "max")

        # 1. Active audio PID inside descendant service -> cap lifted!
        self.assertFalse(enf.enforce_background_slice(str(bg_dir), active_audio_pids={5101}))
        self.assertEqual((bg_dir / "cpu.uclamp.max").read_text().strip(), "max")

        # 2. Tier-0 PID inside descendant service -> lifts parent slice cap, keeps portal uncapped,
        #    and applies cap to eligible sibling subgroup (indexer.service)!
        self.assertTrue(enf.enforce_background_slice(str(bg_dir)))
        svc_portal = _make_app_cgroup(self.cg, f"{bg_rel}/portal.service", [5102])
        _make_fake_proc(self.proc, 5102, comm="xdg-desktop-por", starttime=401, cgroup_rel=f"{bg_rel}/portal.service", uid=1000)
        self.syscalls.init_thread(5102, policy=SCHED_NORMAL)
        self.assertTrue(enf.enforce_background_slice(str(bg_dir)))
        self.assertEqual((bg_dir / "cpu.uclamp.max").read_text().strip(), "max")
        self.assertEqual((svc_portal / "cpu.uclamp.max").read_text().strip(), "max")
        self.assertNotEqual((svc_clean / "cpu.uclamp.max").read_text().strip(), "max")

        # 3. Foreign/root UID PID inside descendant scope -> parent & foreign uncapped, clean sibling stays capped!
        (svc_portal / "cgroup.procs").write_text("", encoding="utf-8")
        (svc_portal / "cgroup.threads").write_text("", encoding="utf-8")
        self.assertTrue(enf.enforce_background_slice(str(bg_dir)))
        self.assertNotEqual((bg_dir / "cpu.uclamp.max").read_text().strip(), "max")
        self.assertEqual((svc_clean / "cpu.uclamp.max").read_text().strip(), "max")
        svc_foreign = _make_app_cgroup(self.cg, f"{bg_rel}/foreign.scope", [5103])
        _make_fake_proc(self.proc, 5103, comm="helper", starttime=402, cgroup_rel=f"{bg_rel}/foreign.scope", uid=0)
        self.syscalls.init_thread(5103, policy=SCHED_NORMAL)
        self.assertTrue(enf.enforce_background_slice(str(bg_dir)))
        self.assertEqual((bg_dir / "cpu.uclamp.max").read_text().strip(), "max")
        self.assertEqual((svc_foreign / "cpu.uclamp.max").read_text().strip(), "max")
        self.assertNotEqual((svc_clean / "cpu.uclamp.max").read_text().strip(), "max")

        # 4. RT thread inside deeply nested descendant cgroup -> _cgroup_has_rt_member detects,
        #    parent & RT service uncapped, eligible sibling stays capped!
        (svc_foreign / "cgroup.procs").write_text("", encoding="utf-8")
        (svc_foreign / "cgroup.threads").write_text("", encoding="utf-8")
        self.assertTrue(enf.enforce_background_slice(str(bg_dir)))
        nested_rt = _make_app_cgroup(self.cg, f"{bg_rel}/nested.slice/rt-worker.service", [5104])
        _make_fake_proc(self.proc, 5104, comm="worker", starttime=403, cgroup_rel=f"{bg_rel}/nested.slice/rt-worker.service", tids=[5104, 5105], uid=1000)
        (nested_rt / "cgroup.threads").write_text("5104\n5105\n", encoding="utf-8")
        self.syscalls.init_thread(5104, policy=SCHED_NORMAL)
        self.syscalls.init_thread(5105, policy=SCHED_RR, prio=5)
        self.assertTrue(enf._cgroup_has_rt_member(str(bg_dir)))
        self.assertTrue(enf.enforce_background_slice(str(bg_dir)))
        self.assertEqual((bg_dir / "cpu.uclamp.max").read_text().strip(), "max")
        self.assertEqual((nested_rt / "cpu.uclamp.max").read_text().strip(), "max")
        self.assertNotEqual((svc_clean / "cpu.uclamp.max").read_text().strip(), "max")

        # 5. Symlinked subdirectory inside background.slice is NOT followed (followlinks=False)!
        (nested_rt / "cgroup.procs").write_text("", encoding="utf-8")
        (nested_rt / "cgroup.threads").write_text("", encoding="utf-8")
        outside_rt = _make_app_cgroup(self.cg, "/user.slice/user-1000.slice/outside-rt.scope", [5105])
        os.symlink(str(outside_rt), bg_dir / "evil-link.scope")
        self.assertFalse(enf._cgroup_has_rt_member(str(bg_dir)))
        self.assertTrue(enf.enforce_background_slice(str(bg_dir)))
        self.assertNotEqual((bg_dir / "cpu.uclamp.max").read_text().strip(), "max")
        self.assertEqual(svc_clean.name, "indexer.service")

    def test_power_supply_ac_detection(self):
        from aurora_qos.power import read_power_supply_on_ac

        ps = self.base / "power_supply"
        ps.mkdir()
        # Desktop (no battery): on_ac is True.
        self.assertTrue(read_power_supply_on_ac(str(ps)))

        # Wireless mouse battery (scope=Device) does not count as laptop battery.
        mouse = ps / "hid-mouse"
        mouse.mkdir()
        (mouse / "type").write_text("Battery\n", encoding="utf-8")
        (mouse / "scope").write_text("Device\n", encoding="utf-8")
        self.assertTrue(read_power_supply_on_ac(str(ps)))

        # System battery + offline USB-PD adapter -> on battery (False).
        bat = ps / "macsmc-battery"
        bat.mkdir()
        (bat / "type").write_text("Battery\n", encoding="utf-8")
        ac = ps / "macsmc-ac"
        ac.mkdir()
        (ac / "type").write_text("Mains\n", encoding="utf-8")
        (ac / "online").write_text("0\n", encoding="utf-8")
        self.assertFalse(read_power_supply_on_ac(str(ps)))

        # Plug in AC -> True.
        (ac / "online").write_text("1\n", encoding="utf-8")
        self.assertTrue(read_power_supply_on_ac(str(ps)))

    def test_sysfs_platform_profile_avoids_busctl_fork(self):
        from unittest import mock
        from aurora_qos import power as power_mod

        pp_dir = self.base / "platform-profile" / "platform-profile-0"
        pp_dir.mkdir(parents=True)
        prof_file = pp_dir / "profile"

        prof_file.write_text("low-power\n", encoding="utf-8")
        self.assertEqual(
            power_mod.read_sysfs_platform_profile(
                profile_glob=str(self.base / "platform-profile" / "*" / "profile"),
                acpi_path=str(self.base / "no-acpi"),
            ),
            "power-saver",
        )
        prof_file.write_text("performance\n", encoding="utf-8")
        self.assertEqual(
            power_mod.read_sysfs_platform_profile(
                profile_glob=str(self.base / "platform-profile" / "*" / "profile"),
                acpi_path=str(self.base / "no-acpi"),
            ),
            "performance",
        )
        with (
            mock.patch.object(power_mod, "PLATFORM_PROFILE_GLOB", str(self.base / "platform-profile" / "*" / "profile")),
            mock.patch.object(power_mod, "ACPI_PLATFORM_PROFILE", str(self.base / "no-acpi")),
            mock.patch.object(power_mod.subprocess, "run", side_effect=AssertionError("must not fork busctl")),
        ):
            self.assertEqual(power_mod.read_active_profile(), "performance")

    def test_daemon_status_skips_unchanged_writes_and_watchdog_skips_snapshot(self):
        from aurora_qos.adapters.base import CompositorAdapter, DesktopSnapshot
        from aurora_qos.daemon import QosDaemon, UserSession
        from aurora_qos.power import PowerMonitor

        class _CountingAdapter(CompositorAdapter):
            name = "fake"
            has_visibility = True

            def __init__(self):
                self.snapshots = 0

            def connect(self) -> bool:
                return True

            def fileno(self) -> int | None:
                return None

            def poll_events(self, timeout: float = 0.0) -> bool:
                return False

            def snapshot(self) -> DesktopSnapshot | None:
                self.snapshots += 1
                return DesktopSnapshot(
                    adapter=self.name,
                    compositor_pid=None,
                    compositor_name="fake",
                    windows=(),
                    has_visibility=True,
                    focused_pid=None,
                    timestamp=1.0,
                )

            def close(self) -> None:
                pass

        adapter = _CountingAdapter()
        status_file = self.base / "status.json"
        daemon = QosDaemon(
            QosConfig(compositor_rt="off"),
            state_path=str(self.base / "state.json"),
            status_path=str(status_file),
            cpu_root=str(self.base / "no-cpu"),
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            syscalls=self.syscalls,
            power_monitor=PowerMonitor(profile_reader=lambda: "balanced", ac_reader=lambda: True),
            adapter=adapter,
            session=UserSession(uid=1000, gid=1000, runtime_dir=str(self.base), app_slice_dir=None, background_slice_dir=None),
            persist_state=False,
        )
        self.assertTrue(daemon.step(now=10.0, force_status=True))
        self.assertTrue(status_file.exists())
        mtime1 = status_file.stat().st_mtime_ns
        # Identical step >1s later must not rewrite unchanged status.json.
        self.assertTrue(daemon.step(now=12.0, force_status=False))
        self.assertEqual(status_file.stat().st_mtime_ns, mtime1)

    def test_no_session_idle_loop_sleeps_rediscover_interval(self):
        """When no graphical session is active, run() sleeps REDISCOVER_INTERVAL_SECONDS, not 50 ms."""
        from aurora_qos.daemon import QosDaemon, REDISCOVER_INTERVAL_SECONDS, _is_greeter_username
        from aurora_qos.power import PowerMonitor
        import pwd
        from unittest import mock

        now = [100.0]
        sleeps: list[float] = []
        discover_calls = [0]

        def fake_discover():
            discover_calls[0] += 1
            return None

        daemon = QosDaemon(
            QosConfig(compositor_rt="off"),
            state_path=str(self.base / "state.json"),
            status_path=str(self.base / "status.json"),
            cpu_root=str(self.base / "no-cpu"),
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            syscalls=self.syscalls,
            power_monitor=PowerMonitor(profile_reader=lambda: "balanced", ac_reader=lambda: True),
            session_discoverer=fake_discover,
            persist_state=False,
            clock=lambda: now[0],
        )

        def fake_sleep(dt: float) -> None:
            sleeps.append(dt)
            now[0] += dt
            if len(sleeps) >= 3:
                daemon.request_stop()

        with mock.patch("aurora_qos.daemon.time.sleep", side_effect=fake_sleep), \
             mock.patch("aurora_qos.daemon.signal.signal"):
            rc = daemon.run(once=False)
        self.assertEqual(rc, 0)
        self.assertEqual(len(sleeps), 3)
        for dt in sleeps:
            self.assertAlmostEqual(dt, REDISCOVER_INTERVAL_SECONDS, places=3)
        # Initial step + 2 wakeups before stop -> 3 discover calls, never 20 Hz.
        self.assertEqual(discover_calls[0], 3)

        # Prefix-matching GDM 49+ dynamic gdm-greeter-<N> accounts.
        fake_pw = pwd.struct_passwd(("gdm-greeter-2", "x", 60578, 60578, "", "/", "/sbin/nologin"))
        with mock.patch("aurora_qos.daemon.pwd.getpwuid", return_value=fake_pw):
            self.assertTrue(_is_greeter_username(60578))

    def test_loop_does_not_wait_for_the_reconcile_after_a_slow_pass(self):
        """Two windows are hidden 10 ms apart, and slowing the first one takes 50 ms."""
        from aurora_qos.daemon import QosDaemon, UserSession
        from aurora_qos.power import PowerMonitor
        from unittest import mock

        for pid in (2001, 2002):
            _make_fake_proc(self.proc, pid, comm="app", starttime=pid, cgroup_rel="/user.slice/app.slice")
            self.syscalls.init_thread(pid)
        now = [100.0]
        slowed: dict[int, float] = {}
        plain_setattr = self.syscalls.sched_setattr

        def slow_setattr(tid, attr):
            plain_setattr(tid, attr)
            if (attr.sched_policy, attr.sched_nice) == (SCHED_BATCH, 10):
                slowed.setdefault(tid, now[0])
                now[0] += 0.05

        class _Adapter:
            name = "kwin"
            has_visibility = True
            name_lost = False
            hidden = [2001]

            def connect(self) -> bool:
                return True

            def close(self) -> None:
                pass

            def fileno(self) -> int | None:
                return None

            def is_waiting_for_initial_snapshot(self) -> bool:
                return False

            def poll_events(self, timeout: float = 0.0) -> bool:
                if len(slowed) == 2 or now[0] > 120.0:
                    daemon.request_stop()
                if len(self.hidden) == 1:
                    self.hidden.append(2002)
                    now[0] += 0.01
                    return True
                now[0] += timeout
                return False

            def snapshot(self) -> DesktopSnapshot:
                windows = tuple(WindowInfo(str(pid), pid, "app", focused=False, visible=False) for pid in self.hidden)
                return DesktopSnapshot(self.name, None, "kwin_wayland", windows, has_visibility=True)

        daemon = QosDaemon(
            QosConfig(compositor_rt="off", tier3_thread_demotion="on"),
            state_path=str(self.base / "state.json"),
            status_path=str(self.base / "status.json"),
            cpu_root=str(self.base / "no-cpu"),
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            syscalls=self.syscalls,
            power_monitor=PowerMonitor(profile_reader=lambda: "balanced", ac_reader=lambda: True),
            adapter=_Adapter(),
            session=UserSession(uid=1000, gid=1000, runtime_dir=str(self.base), app_slice_dir=None, background_slice_dir=None),
            persist_state=False,
            clock=lambda: now[0],
        )
        with mock.patch.object(self.syscalls, "sched_setattr", slow_setattr), \
             mock.patch("aurora_qos.daemon.signal.signal"):
            self.assertEqual(daemon.run(once=False), 0)
        self.assertAlmostEqual(slowed[2001], 101.5, delta=0.1)
        self.assertAlmostEqual(slowed[2002], 101.5, delta=0.2)

    def test_strict_non_overlap_ownership_contract(self):
        """Explicitly verify aurora-qos never writes or references forbidden system/kernel knobs."""
        import ast

        forbidden_tokens = (
            "scaling_governor",
            "scaling_max_freq",
            "sched_util_clamp_min_rt_default",
            "sched_energy_aware",
            "workqueue/cpumask",
            "sched_bore",
            "sched_setaffinity",
            "RLIMIT_RTTIME",
            "prlimit64",
        )
        source_files = [ROOT / "power" / "aurora-qos"] + sorted((ROOT / "power" / "aurora_qos").rglob("*.py"))
        self.assertGreaterEqual(len(source_files), 15)
        for src in source_files:
            text = src.read_text(encoding="utf-8")
            tree = ast.parse(text, filename=str(src))
            # Collect docstring AST nodes so prose explaining what is NOT done does not false-positive,
            # while every executable identifier, attribute, and string literal is strictly checked.
            docstring_nodes = set()
            for node in ast.walk(tree):
                if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                    if node.body and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant):
                        if isinstance(node.body[0].value.value, str):
                            docstring_nodes.add(node.body[0].value)

            for node in ast.walk(tree):
                if node in docstring_nodes:
                    continue
                values_to_check = []
                if isinstance(node, ast.Name):
                    values_to_check.append(node.id)
                elif isinstance(node, ast.Attribute):
                    values_to_check.append(node.attr)
                elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                    values_to_check.append(node.value)
                for val in values_to_check:
                    for token in forbidden_tokens:
                        self.assertNotIn(
                            token,
                            val,
                            f"Forbidden knob/call {token!r} found in executable AST of {src.relative_to(ROOT)}: {val!r}",
                        )

    def test_tier3_timerslack_xnu_parity_and_crash_recovery(self):
        rel_chat = "/user.slice/user-1000.slice/app.slice/app-chat.scope"
        rel_big = "/user.slice/user-1000.slice/app.slice/app-bigslack.scope"
        _make_app_cgroup(self.cg, rel_chat, [6001])
        _make_app_cgroup(self.cg, rel_big, [6002])
        _make_fake_proc(self.proc, 6000, comm="fgapp", starttime=50, cgroup_rel="/user.slice/app.slice")
        _make_fake_proc(self.proc, 6001, comm="chat", starttime=51, cgroup_rel=rel_chat)
        _make_fake_proc(self.proc, 6002, comm="bigslack", starttime=52, cgroup_rel=rel_big)
        (self.proc / "6001" / "timerslack_ns").write_text("50000\n", encoding="utf-8")
        (self.proc / "6002" / "timerslack_ns").write_text("200000000\n", encoding="utf-8")
        self.syscalls.init_thread(6000)
        self.syscalls.init_thread(6001)
        self.syscalls.init_thread(6002)

        enf = QosEnforcer(
            QosConfig(tier3_timerslack="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
        )
        snap = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            focused_pid=6000,
            windows=(
                WindowInfo("w0", 6000, "fgapp", focused=True, visible=True),
                WindowInfo("w1", 6001, "chat", focused=False, visible=False),
                WindowInfo("w2", 6002, "bigslack", focused=False, visible=False),
            ),
        )
        # Grace window starts at t=10.0, expires at t=12.0.
        enf.apply(snap, PowerState("balanced", on_ac=True), now=10.0)
        self.assertEqual((self.proc / "6001" / "timerslack_ns").read_text().strip(), "50000")

        # After grace on AC: raised to 50 ms; larger existing 200 ms slack is never tightened.
        enf.apply(snap, PowerState("balanced", on_ac=True), now=12.0)
        self.assertEqual((self.proc / "6001" / "timerslack_ns").read_text().strip(), "50000000")
        self.assertEqual((self.proc / "6002" / "timerslack_ns").read_text().strip(), "200000000")

        # Unplug to battery: raised to XNU timer_coalesce_bg_ns_max (100 ms).
        enf.apply(snap, PowerState("balanced", on_ac=False), now=13.0)
        self.assertEqual((self.proc / "6001" / "timerslack_ns").read_text().strip(), "100000000")
        self.assertEqual((self.proc / "6002" / "timerslack_ns").read_text().strip(), "200000000")
        self.state.flush(force=True)

        # Simulate crash recovery via recover_state(): exact saved baselines restored!
        res = recover_state(
            state_path=str(self.state_path),
            syscalls=self.syscalls,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
        )
        self.assertTrue(res.clean)
        self.assertEqual((self.proc / "6001" / "timerslack_ns").read_text().strip(), "50000")
        self.assertEqual((self.proc / "6002" / "timerslack_ns").read_text().strip(), "200000000")

        # Focusing the demoted app immediately restores timerslack_ns too.
        enf2 = QosEnforcer(
            QosConfig(tier3_timerslack="on"),
            self.topo,
            self.syscalls,
            StateStore(str(self.state_path)),
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
        )
        enf2.apply(snap, PowerState("power-saver", on_ac=False), now=20.0)
        enf2.apply(snap, PowerState("power-saver", on_ac=False), now=22.0)
        self.assertEqual((self.proc / "6001" / "timerslack_ns").read_text().strip(), "100000000")
        focused_snap = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            focused_pid=6001,
            windows=(WindowInfo("w1", 6001, "chat", focused=True, visible=True),),
        )
        enf2.apply(focused_snap, PowerState("power-saver", on_ac=False), now=23.0)
        self.assertEqual((self.proc / "6001" / "timerslack_ns").read_text().strip(), "50000")

        # Default config (tier3_timerslack = "off") and "auto" both leave timerslack_ns untouched.
        for cfg_mode in ("off", "auto"):
            enf_off = QosEnforcer(
                QosConfig(tier3_timerslack=cfg_mode),
                self.topo,
                self.syscalls,
                StateStore(str(self.state_path)),
                proc_root=str(self.proc),
                cgroup_root=str(self.cg),
                foreground_busy_fn=lambda _: True,
            )
            enf_off.apply(snap, PowerState("balanced", on_ac=False), now=30.0)
            enf_off.apply(snap, PowerState("balanced", on_ac=False), now=32.0)
            self.assertEqual((self.proc / "6001" / "timerslack_ns").read_text().strip(), "50000")

    def test_background_slice_ecore_cap_auto_follows_battery_and_power_saver(self):
        bg_rel = "/user.slice/user-1000.slice/user@1000.service/background.slice"
        bg_dir = _make_app_cgroup(self.cg, bg_rel, [5201])
        _make_fake_proc(self.proc, 5201, comm="baloo_file", starttime=500, cgroup_rel=bg_rel)
        self.syscalls.init_thread(5201, policy=SCHED_NORMAL)

        # Default QosConfig() uses background_slice_ecore_cap = "auto".
        enf = QosEnforcer(
            QosConfig(),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
        )
        # AC balanced: uncapped.
        self.assertFalse(enf.enforce_background_slice(str(bg_dir), power=PowerState("balanced", on_ac=True)))
        self.assertEqual((bg_dir / "cpu.uclamp.max").read_text().strip(), "max")
        # Battery balanced: capped to E-cores (macOS Background QoS parity).
        self.assertTrue(enf.enforce_background_slice(str(bg_dir), power=PowerState("balanced", on_ac=False)))
        self.assertNotEqual((bg_dir / "cpu.uclamp.max").read_text().strip(), "max")
        # AC power-saver: stays capped.
        self.assertTrue(enf.enforce_background_slice(str(bg_dir), power=PowerState("power-saver", on_ac=True)))
        self.assertNotEqual((bg_dir / "cpu.uclamp.max").read_text().strip(), "max")
        # Plugged back into AC balanced: cap lifted immediately!
        self.assertFalse(enf.enforce_background_slice(str(bg_dir), power=PowerState("balanced", on_ac=True)))
        self.assertEqual((bg_dir / "cpu.uclamp.max").read_text().strip(), "max")

    def test_codex_13_default_tier3_uses_reversible_cgroup_and_non_inheritable_uclamp_only(self):
        """#13: Default Tier 3 never applies inheritable SCHED_BATCH, nice +10, IOPRIO_CLASS_IDLE, or timerslack."""
        from aurora_qos.syscalls import SCHED_FLAG_KEEP_POLICY, SCHED_FLAG_RESET_ON_FORK

        rel = "/user.slice/user-1000.slice/app.slice/app-firefox.scope"
        cg_dir = _make_app_cgroup(self.cg, rel, [8101])
        _make_fake_proc(self.proc, 8100, comm="fgapp", starttime=10, cgroup_rel="/user.slice/user-1000.slice/app.slice")
        _make_fake_proc(self.proc, 8101, comm="firefox", starttime=11, cgroup_rel=rel)
        (self.proc / "8101" / "timerslack_ns").write_text("50000\n", encoding="utf-8")
        self.syscalls.init_thread(8100, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)
        self.syscalls.init_thread(8101, flags=SCHED_FLAG_RESET_ON_FORK, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        enf = QosEnforcer(
            QosConfig(),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        snap = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            focused_pid=8100,
            windows=(
                WindowInfo("w0", 8100, "fgapp", focused=True, visible=True),
                WindowInfo("w1", 8101, "firefox", focused=False, visible=False),
            ),
        )
        enf.apply(snap, PowerState("balanced", on_ac=False), now=0.0)
        enf.apply(snap, PowerState("balanced", on_ac=False), now=2.0)

        # Cgroup v2 controls enforce Tier 3 reversibly.
        self.assertEqual((cg_dir / "cpu.weight").read_text().strip(), "20")
        self.assertEqual((cg_dir / "io.weight").read_text().strip(), "default 20")
        self.assertNotEqual((cg_dir / "cpu.uclamp.max").read_text().strip(), "max")

        # No inheritable per-thread demotions applied; KEEP_POLICY preserves the application reset flag.
        self.assertEqual(self.syscalls.attrs[8101].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[8101].sched_nice, 0)
        self.assertEqual(self.syscalls.ioprios[8101], DEFAULT_IOPRIO_BE)
        self.assertEqual((self.proc / "8101" / "timerslack_ns").read_text().strip(), "50000")
        self.assertEqual(self.syscalls.attrs[8101].sched_util_max, self.topo.ecore_uclamp_max)

        calls_8101 = [attr for tid, attr in self.syscalls.set_calls if tid == 8101]
        self.assertTrue(calls_8101)
        last_attr = calls_8101[-1]
        self.assertTrue(bool(last_attr.sched_flags & SCHED_FLAG_RESET_ON_FORK))
        self.assertTrue(bool(last_attr.sched_flags & SCHED_FLAG_KEEP_POLICY))

    def test_codex_14_windowless_migrated_child_inherits_no_demotion_and_recover_clean(self):
        """#14: Windowless child that migrates to another scope or survives crash has zero leaked demotion."""
        rel_parent = "/user.slice/user-1000.slice/app.slice/app-steam.scope"
        rel_game = "/user.slice/user-1000.slice/app.slice/app-game.scope"
        cg_parent = _make_app_cgroup(self.cg, rel_parent, [8201])
        cg_game = _make_app_cgroup(self.cg, rel_game, [8202])
        _make_fake_proc(self.proc, 8200, comm="fgapp", starttime=20, cgroup_rel="/user.slice/user-1000.slice/app.slice")
        _make_fake_proc(self.proc, 8201, comm="steam", starttime=21, cgroup_rel=rel_parent)
        _make_fake_proc(self.proc, 8202, comm="game-bin", starttime=22, cgroup_rel=rel_game, ppid=8201)
        (self.proc / "8201" / "timerslack_ns").write_text("50000\n", encoding="utf-8")
        (self.proc / "8202" / "timerslack_ns").write_text("50000\n", encoding="utf-8")
        for pid in (8200, 8201, 8202):
            self.syscalls.init_thread(pid, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        enf = QosEnforcer(
            QosConfig(),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        snap = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            focused_pid=8200,
            windows=(
                WindowInfo("w0", 8200, "fgapp", focused=True, visible=True),
                WindowInfo("w1", 8201, "steam", focused=False, visible=False),
            ),
        )
        enf.apply(snap, PowerState("balanced", on_ac=False), now=0.0)
        enf.apply(snap, PowerState("balanced", on_ac=False), now=2.0)

        # Parent cgroup is demoted, migrated game child has zero demotion (neither thread nor cgroup).
        self.assertEqual((cg_parent / "cpu.weight").read_text().strip(), "20")
        self.assertEqual((cg_game / "cpu.weight").read_text().strip(), "100")
        self.assertEqual(self.syscalls.attrs[8202].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[8202].sched_nice, 0)
        self.assertEqual(self.syscalls.ioprios[8202], DEFAULT_IOPRIO_BE)
        self.assertEqual((self.proc / "8202" / "timerslack_ns").read_text().strip(), "50000")

        # Crash recovery restores parent cgroup and parent uclamp cleanly!
        res = recover_state(
            str(self.state_path),
            syscalls=self.syscalls,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
        )
        self.assertTrue(res.clean)
        self.assertEqual((cg_parent / "cpu.weight").read_text().strip(), "100")
        self.assertEqual((cg_parent / "io.weight").read_text().strip(), "default 100")
        self.assertEqual((cg_parent / "cpu.uclamp.max").read_text().strip(), "max")
        self.assertEqual(self.syscalls.attrs[8201].sched_util_max, 1024)

    def test_codex_15_inherited_child_never_saves_demoted_attrs_as_baseline(self):
        """#15 + R2-04: Focused Tier-1 -> Tier-3 parent; new sibling thread & child process recover clean baselines."""
        rel = "/user.slice/user-1000.slice/app.slice/app-browser.scope"
        _make_app_cgroup(self.cg, rel, [8301])
        _make_fake_proc(self.proc, 8301, comm="browser", starttime=31, cgroup_rel=rel, tids=[8301])
        (self.proc / "8301" / "timerslack_ns").write_text("50000\n", encoding="utf-8")
        self.syscalls.init_thread(8301, flags=SCHED_FLAG_RESET_ON_FORK, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on", tier3_timerslack="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        # Start focused in Tier 1 (R2-04 repro: Tier 1 caches partial baseline without ioprio/timerslack).
        enf._apply_tier1_pid(8301, PowerState("balanced", on_ac=True))
        self.assertEqual(self.syscalls.attrs[8301].sched_util_min, 256)

        # Transition parent 8301 from Tier 1 -> Tier 3.
        enf._apply_tier3_pid(8301, self.topo.ecore_uclamp_max, timerslack_ns=100_000_000)
        self.assertEqual(self.syscalls.attrs[8301].sched_policy, SCHED_BATCH)
        self.assertEqual(self.syscalls.attrs[8301].sched_nice, 10)
        self.assertEqual(ioprio_prio_class(self.syscalls.ioprios[8301]), IOPRIO_CLASS_IDLE)
        self.assertEqual((self.proc / "8301" / "timerslack_ns").read_text().strip(), "100000000")

        # 1. New sibling thread 8303 inside PID 8301 inheriting Tier-3 state (uclamp_max resets on fork under RESET_ON_FORK)!
        _make_fake_proc(self.proc, 8301, comm="browser", starttime=31, cgroup_rel=rel, tids=[8301, 8303])
        (self.proc / "8303" / "timerslack_ns").write_text("100000000\n", encoding="utf-8")
        self.syscalls.fork_worker(8301, 8303)
        enf._apply_tier3_pid(8301, self.topo.ecore_uclamp_max, timerslack_ns=100_000_000)
        self.assertEqual(self.state.threads["8303"]["policy"], SCHED_NORMAL)
        self.assertEqual(self.state.threads["8303"]["nice"], 0)
        self.assertEqual(self.state.threads["8303"]["ioprio"], DEFAULT_IOPRIO_BE)
        self.assertEqual(self.state.threads["8303"]["timerslack_ns"], 50_000)

        # 2. Newly observed child process 8302 in same scope initialized with inherited Tier-3 state.
        _make_fake_proc(self.proc, 8302, comm="browser-child", starttime=32, cgroup_rel=rel, ppid=8301)
        (self.proc / "8302" / "timerslack_ns").write_text("100000000\n", encoding="utf-8")
        self.syscalls.fork_worker(8301, 8302)
        enf._apply_tier3_pid(8302, self.topo.ecore_uclamp_max, timerslack_ns=100_000_000)
        self.assertEqual(self.state.threads["8302"]["policy"], SCHED_NORMAL)
        self.assertEqual(self.state.threads["8302"]["nice"], 0)
        self.assertEqual(self.state.threads["8302"]["ioprio"], DEFAULT_IOPRIO_BE)
        self.assertEqual(self.state.threads["8302"]["timerslack_ns"], 50_000)

        # Promoting/restoring 8301 (parent + sibling 8303) and 8302 restores ALL attributes cleanly!
        enf._apply_tier1_pid(8301, PowerState("balanced", on_ac=True))
        enf._apply_tier1_pid(8302, PowerState("balanced", on_ac=True))
        for tid in (8301, 8302, 8303):
            self.assertEqual(self.syscalls.attrs[tid].sched_policy, SCHED_NORMAL, tid)
            self.assertEqual(self.syscalls.attrs[tid].sched_nice, 0, tid)
            self.assertEqual(self.syscalls.ioprios[tid], DEFAULT_IOPRIO_BE, tid)
            self.assertEqual((self.proc / str(tid) / "timerslack_ns").read_text().strip(), "50000", tid)

    def test_codex_16_parent_restored_before_cgroup_descendant_reconciliation(self):
        """#16: Tracked parent PIDs are restored BEFORE cgroup cap lift and descendant reconciliation."""
        from unittest import mock

        rel = "/user.slice/user-1000.slice/app.slice/app-race.scope"
        cg_dir = _make_app_cgroup(self.cg, rel, [8401])
        _make_fake_proc(self.proc, 8400, comm="fgapp", starttime=40, cgroup_rel="/user.slice/user-1000.slice/app.slice")
        _make_fake_proc(self.proc, 8401, comm="parent", starttime=41, cgroup_rel=rel)
        (self.proc / "8401" / "timerslack_ns").write_text("50000\n", encoding="utf-8")
        self.syscalls.init_thread(8400, policy=SCHED_NORMAL, ioprio=DEFAULT_IOPRIO_BE)
        self.syscalls.init_thread(8401, policy=SCHED_NORMAL, ioprio=DEFAULT_IOPRIO_BE)

        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on", tier3_timerslack="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        snap_hidden = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            focused_pid=8400,
            windows=(
                WindowInfo("w0", 8400, "fgapp", focused=True, visible=True),
                WindowInfo("w1", 8401, "race", focused=False, visible=False),
            ),
        )
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=0.0)
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=2.0)

        # Spawn child 8402 inside the scope while parent 8401 is demoted.
        _make_fake_proc(self.proc, 8402, comm="child", starttime=42, cgroup_rel=rel, ppid=8401)
        (self.proc / "8402" / "timerslack_ns").write_text("100000000\n", encoding="utf-8")
        (cg_dir / "cgroup.procs").write_text("8401\n8402\n", encoding="utf-8")
        (cg_dir / "cgroup.threads").write_text("8401\n8402\n", encoding="utf-8")
        self.syscalls.fork_worker(8401, 8402)

        order: list[str] = []
        orig_tier1_pid = enf._apply_tier1_pid
        orig_tier1_cg = enf._apply_tier1_cgroup
        orig_reconcile = enf._reconcile_cgroup_tier3_descendants

        def wrap_pid(pid, *a, **kw):
            if pid == 8401:
                order.append("parent_pid")
            return orig_tier1_pid(pid, *a, **kw)

        def wrap_cg(cg, *a, **kw):
            if cg == str(cg_dir):
                order.append("cgroup")
            return orig_tier1_cg(cg, *a, **kw)

        def wrap_reconcile(cg, *a, **kw):
            if cg == str(cg_dir):
                # Parent MUST already be restored to SCHED_NORMAL before descendant sweep!
                self.assertEqual(self.syscalls.attrs[8401].sched_policy, SCHED_NORMAL)
                self.assertEqual(self.syscalls.attrs[8401].sched_nice, 0)
                order.append("descendants")
            return orig_reconcile(cg, *a, **kw)

        snap_focus = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            focused_pid=8401,
            windows=(WindowInfo("w1", 8401, "race", focused=True, visible=True),),
        )
        with (
            mock.patch.object(enf, "_apply_tier1_pid", side_effect=wrap_pid),
            mock.patch.object(enf, "_apply_tier1_cgroup", side_effect=wrap_cg),
            mock.patch.object(enf, "_reconcile_cgroup_tier3_descendants", side_effect=wrap_reconcile),
        ):
            enf.apply(snap_focus, PowerState("balanced", on_ac=True), now=3.0)

        self.assertEqual(order, ["parent_pid", "cgroup", "descendants"])
        self.assertEqual(self.syscalls.attrs[8401].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[8401].sched_nice, 0)
        self.assertEqual(self.syscalls.attrs[8402].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[8402].sched_nice, 0)
        self.assertEqual(self.syscalls.ioprios[8402], DEFAULT_IOPRIO_BE)
        self.assertEqual((self.proc / "8402" / "timerslack_ns").read_text().strip(), "50000")

    def test_codex_17_legitimate_200ms_timerslack_never_overwritten_on_focus_or_restore_all(self):
        """#17: Legitimate 200 ms timer slack is preserved on first focus, Tier 3, and restore_all()."""
        rel = "/user.slice/user-1000.slice/app.slice/app-slack.scope"
        _make_app_cgroup(self.cg, rel, [8501])
        _make_fake_proc(self.proc, 8501, comm="app200", starttime=51, cgroup_rel=rel)
        (self.proc / "8501" / "timerslack_ns").write_text("200000000\n", encoding="utf-8")
        self.syscalls.init_thread(8501, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on", tier3_timerslack="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        snap_focus = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            focused_pid=8501,
            windows=(WindowInfo("w1", 8501, "app200", focused=True, visible=True),),
        )
        # 1. First focus on never-demoted thread MUST NOT touch 200 ms slack!
        enf.apply(snap_focus, PowerState("balanced", on_ac=True), now=1.0)
        self.assertEqual((self.proc / "8501" / "timerslack_ns").read_text().strip(), "200000000")
        enf.restore_all()
        self.assertEqual((self.proc / "8501" / "timerslack_ns").read_text().strip(), "200000000")

        # 2. Hidden in Tier 3 followed by restore_all() MUST NOT overwrite 200 ms slack via descendant sweep!
        snap_hidden = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            focused_pid=None,
            windows=(WindowInfo("w1", 8501, "app200", focused=False, visible=False),),
        )
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=10.0)
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=12.0)
        self.assertEqual((self.proc / "8501" / "timerslack_ns").read_text().strip(), "200000000")
        enf.restore_all()
        self.assertEqual((self.proc / "8501" / "timerslack_ns").read_text().strip(), "200000000")

    def test_codex_18_deliberate_batch_worker_and_tier0_preserved_and_independent_ioprio_restore(self):
        """#18: Deliberate SCHED_BATCH nice=15 worker & Tier-0 untouched; independent ioprio restored."""
        rel = "/user.slice/user-1000.slice/app.slice/app-ide.scope"
        cg_dir = _make_app_cgroup(self.cg, rel, [8601, 8602, 8604])
        _make_fake_proc(self.proc, 8600, comm="fgapp", starttime=60, cgroup_rel="/user.slice/user-1000.slice/app.slice")
        _make_fake_proc(self.proc, 8601, comm="mainapp", starttime=61, cgroup_rel=rel)
        # Deliberate background compressor worker (pre-existing, nice=15, BE/7).
        _make_fake_proc(self.proc, 8602, comm="compressor", starttime=62, cgroup_rel=rel)
        # Tier-0 helper in scope (must never be touched by descendant sweep).
        _make_fake_proc(self.proc, 8604, comm="aurora-helper", starttime=64, cgroup_rel=rel)

        be7 = ioprio_prio_value(IOPRIO_CLASS_BE, 7)
        self.syscalls.init_thread(8600, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)
        self.syscalls.init_thread(8601, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)
        self.syscalls.init_thread(8602, policy=SCHED_BATCH, nice=15, ioprio=be7)
        self.syscalls.init_thread(8604, policy=SCHED_BATCH, nice=10, ioprio=ioprio_prio_value(IOPRIO_CLASS_IDLE, 0))

        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        snap_hidden = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            focused_pid=8600,
            windows=(
                WindowInfo("w0", 8600, "fgapp", focused=True, visible=True),
                WindowInfo("w1", 8601, "mainapp", focused=False, visible=False),
            ),
        )
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=0.0)
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=2.0)

        # Spawn 8603 during Tier 3: it independently reset its policy to SCHED_NORMAL,
        # but STILL retains inherited IOPRIO_CLASS_IDLE!
        _make_fake_proc(self.proc, 8603, comm="worker-io", starttime=63, cgroup_rel=rel, ppid=8601)
        # Also spawn 8605 during Tier 3: deliberate SCHED_BATCH nice=15 worker (NOT daemon's nice=10).
        _make_fake_proc(self.proc, 8605, comm="batch15", starttime=65, cgroup_rel=rel, ppid=8601)
        (cg_dir / "cgroup.procs").write_text("8601\n8602\n8603\n8604\n8605\n", encoding="utf-8")
        (cg_dir / "cgroup.threads").write_text("8601\n8602\n8603\n8604\n8605\n", encoding="utf-8")
        self.syscalls.init_thread(8603, policy=SCHED_NORMAL, nice=0, ioprio=ioprio_prio_value(IOPRIO_CLASS_IDLE, 0))
        self.syscalls.init_thread(8605, policy=SCHED_BATCH, nice=15, ioprio=be7)

        snap_focus = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            focused_pid=8601,
            windows=(WindowInfo("w1", 8601, "mainapp", focused=True, visible=True),),
        )
        enf.apply(snap_focus, PowerState("balanced", on_ac=True), now=3.0)

        # Deliberate batch workers (8602 pre-existing, 8605 nice=15) MUST remain SCHED_BATCH nice=15 BE/7!
        for wpid in (8602, 8605):
            self.assertEqual(self.syscalls.attrs[wpid].sched_policy, SCHED_BATCH, wpid)
            self.assertEqual(self.syscalls.attrs[wpid].sched_nice, 15, wpid)
            self.assertEqual(self.syscalls.ioprios[wpid], be7, wpid)

        # Tier-0 PID 8604 MUST remain completely untouched!
        self.assertEqual(self.syscalls.attrs[8604].sched_policy, SCHED_BATCH)
        self.assertEqual(ioprio_prio_class(self.syscalls.ioprios[8604]), IOPRIO_CLASS_IDLE)

        # Child 8603 (already SCHED_NORMAL) MUST still have its inherited IDLE ioprio independently restored!
        self.assertEqual(self.syscalls.attrs[8603].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.ioprios[8603], DEFAULT_IOPRIO_BE)

    def test_codex_19_persist_before_mutation_retain_on_eperm_retry_and_recover_timerslack_failure(self):
        """#19: Persist before first mutation; retain on EPERM/timerslack failure; retry; propagate in --recover."""
        from unittest import mock

        rel = "/user.slice/user-1000.slice/app.slice/app-fail.scope"
        _make_app_cgroup(self.cg, rel, [8701])
        _make_fake_proc(self.proc, 8701, comm="appfail", starttime=71, cgroup_rel=rel)
        (self.proc / "8701" / "timerslack_ns").write_text("50000\n", encoding="utf-8")
        self.syscalls.init_thread(8701, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        # 1. Verify state.json is persisted on disk BEFORE the first sched_setattr executes!
        persisted_before_first_syscall = []
        orig_setattr = self.syscalls.sched_setattr

        def spy_setattr(tid, attr):
            if tid == 8701 and not persisted_before_first_syscall:
                persisted_before_first_syscall.append(self.state_path.exists())
            return orig_setattr(tid, attr)

        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on", tier3_timerslack="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
            persist_state=True,
        )
        snap_hidden = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            windows=(WindowInfo("w1", 8701, "appfail", focused=False, visible=False),),
        )
        with mock.patch.object(self.syscalls, "sched_setattr", side_effect=spy_setattr):
            enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=0.0)
            enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=2.0)
        self.assertEqual(persisted_before_first_syscall, [True])

        # 2. Inject EPERM during restoration -> recovery record MUST be retained!
        self.syscalls.fail_tids.add(8701)
        snap_neutral = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            windows=(WindowInfo("w1", 8701, "appfail", focused=False, visible=True),),
        )
        enf.apply(snap_neutral, PowerState("balanced", on_ac=True), now=3.0)
        self.assertEqual(self.syscalls.attrs[8701].sched_policy, SCHED_BATCH)
        self.assertEqual(self.syscalls.attrs[8701].sched_nice, 10)
        self.assertIn("8701", self.state.threads)
        self.assertIn(8701, enf._pending_restore_pids)

        # 3. Clear EPERM -> identical neutral snapshot MUST retry and succeed, then forget record!
        self.syscalls.fail_tids.clear()
        enf.apply(snap_neutral, PowerState("balanced", on_ac=True), now=4.0)
        self.assertEqual(self.syscalls.attrs[8701].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[8701].sched_nice, 0)
        self.assertEqual(self.syscalls.ioprios[8701], DEFAULT_IOPRIO_BE)
        self.assertNotIn("8701", self.state.threads)
        self.assertNotIn(8701, enf._pending_restore_pids)

        # 4. In --recover (recover_state), failed write_proc_timerslack_ns MUST report error and retain record!
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=10.0)
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=12.0)
        self.state.flush(force=True)
        self.assertEqual((self.proc / "8701" / "timerslack_ns").read_text().strip(), "100000000")

        with mock.patch("aurora_qos.state.write_proc_timerslack_ns", return_value=False):
            res_fail = recover_state(
                str(self.state_path),
                syscalls=self.syscalls,
                proc_root=str(self.proc),
                cgroup_root=str(self.cg),
            )
        self.assertFalse(res_fail.clean)
        self.assertEqual(res_fail.retained_threads, 1)
        self.assertTrue(any("timerslack_ns" in err for err in res_fail.errors))
        self.assertTrue(self.state_path.exists())

        # Retry recover_state once writable -> restores timerslack_ns cleanly and deletes state.json!
        res_ok = recover_state(
            str(self.state_path),
            syscalls=self.syscalls,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
        )
        self.assertTrue(res_ok.clean)
        self.assertEqual((self.proc / "8701" / "timerslack_ns").read_text().strip(), "50000")
        self.assertFalse(self.state_path.exists())

    def test_codex_20_transition_to_exempt_restores_timerslack_and_aggregates_pid_app_ids(self):
        """#20: Transitioning to timerslack_ns=None restores baseline immediately; multi-window app_ids aggregated."""
        rel = "/user.slice/user-1000.slice/app.slice/app-multi.scope"
        _make_app_cgroup(self.cg, rel, [8801])
        _make_fake_proc(self.proc, 8801, comm="electron", starttime=81, cgroup_rel=rel)
        (self.proc / "8801" / "timerslack_ns").write_text("50000\n", encoding="utf-8")
        self.syscalls.init_thread(8801, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        enf = QosEnforcer(
            QosConfig(tier3_timerslack="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        # First classified with non-build-host app_id -> receives 100 ms timerslack.
        snap_non_exempt = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            windows=(WindowInfo("w1", 8801, "electron-dialog", focused=False, visible=False),),
        )
        enf.apply(snap_non_exempt, PowerState("balanced", on_ac=False), now=0.0)
        enf.apply(snap_non_exempt, PowerState("balanced", on_ac=False), now=2.0)
        self.assertEqual((self.proc / "8801" / "timerslack_ns").read_text().strip(), "100000000")

        # PID now also has a "code" IDE window, listed BEFORE "electron-dialog" (worst order for overwrite bug!):
        # aggregated pid_app_ids MUST preserve build-host exemption AND immediately restore 50000 ns!
        snap_mixed = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            windows=(
                WindowInfo("w0", 8801, "code", focused=False, visible=False),
                WindowInfo("w1", 8801, "electron-dialog", focused=False, visible=False),
            ),
        )
        cls = classify_apps(snap_mixed, tier0_check=lambda _p: False)
        self.assertEqual(cls.pid_app_ids[8801], {"code", "electron-dialog"})

        enf.apply(snap_mixed, PowerState("balanced", on_ac=False), now=3.0)
        self.assertEqual((self.proc / "8801" / "timerslack_ns").read_text().strip(), "50000")

    def test_codex_21_pid_reuse_invalidates_old_generation_and_never_copies_old_baseline(self):
        """#21: Reused PID invalidates prior PID generation and records its own true baseline."""
        rel1 = "/user.slice/user-1000.slice/app.slice/app-old.scope"
        rel2 = "/user.slice/user-1000.slice/app.slice/app-new.scope"
        _make_app_cgroup(self.cg, rel1, [8901])
        _make_app_cgroup(self.cg, rel2, [])
        _make_fake_proc(self.proc, 8901, comm="oldapp", starttime=100, cgroup_rel=rel1)
        old_ioprio = ioprio_prio_value(IOPRIO_CLASS_BE, 2)
        self.syscalls.init_thread(8901, policy=SCHED_NORMAL, nice=5, ioprio=old_ioprio)

        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        snap = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            windows=(WindowInfo("w1", 8901, "app", focused=False, visible=False),),
        )
        enf.apply(snap, PowerState("balanced", on_ac=False), now=0.0)
        enf.apply(snap, PowerState("balanced", on_ac=False), now=2.0)
        self.assertEqual(self.state.threads["8901"]["nice"], 5)
        self.assertEqual(self.state.threads["8901"]["ioprio"], old_ioprio)
        self.assertEqual(self.state.threads["8901"]["pid_starttime"], 100)

        # Old PID 8901 exits and is IMMEDIATELY reused by a new process (starttime=200, nice=0, BE/4)!
        _make_fake_proc(self.proc, 8901, comm="newapp", starttime=200, cgroup_rel=rel2)
        (self.cg / rel1.lstrip("/") / "cgroup.procs").write_text("", encoding="utf-8")
        (self.cg / rel2.lstrip("/") / "cgroup.procs").write_text("8901\n", encoding="utf-8")
        self.syscalls.init_thread(8901, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        # Next pass MUST detect PID generation change, give fresh grace, and NEVER copy old nice=5/BE2!
        enf.apply(snap, PowerState("balanced", on_ac=False), now=2.5)
        self.assertEqual(self.syscalls.attrs[8901].sched_policy, SCHED_NORMAL)  # fresh grace period!
        enf.apply(snap, PowerState("balanced", on_ac=False), now=4.5)
        self.assertEqual(self.state.threads["8901"]["starttime"], 200)
        self.assertEqual(self.state.threads["8901"]["pid_starttime"], 200)
        self.assertEqual(self.state.threads["8901"]["nice"], 0)
        self.assertEqual(self.state.threads["8901"]["ioprio"], DEFAULT_IOPRIO_BE)

    def test_codex_25_aurora_display_light_service_protected_and_bg_subgroups_capped(self):
        """#25: aurora-display-light.service protected by cgroup even if comm is python3; sibling bg services capped."""
        bg_rel = "/user.slice/user-1000.slice/user@1000.service/background.slice"
        bg_dir = _make_app_cgroup(self.cg, bg_rel, [])
        (bg_dir / "cgroup.procs").write_text("", encoding="utf-8")
        (bg_dir / "cgroup.threads").write_text("", encoding="utf-8")

        svc_light = _make_app_cgroup(self.cg, f"{bg_rel}/aurora-display-light.service", [9001])
        svc_baloo = _make_app_cgroup(self.cg, f"{bg_rel}/baloo.service", [9002])
        svc_tracker = _make_app_cgroup(self.cg, f"{bg_rel}/tracker-miner.service", [9003])

        # Kernel comm is an interpreter ("python3"), NOT "aurora-*"!
        _make_fake_proc(
            self.proc,
            9001,
            comm="python3",
            starttime=901,
            cgroup_rel=f"{bg_rel}/aurora-display-light.service",
            uid=1000,
        )
        _make_fake_proc(self.proc, 9002, comm="baloo_file", starttime=902, cgroup_rel=f"{bg_rel}/baloo.service", uid=1000)
        _make_fake_proc(self.proc, 9003, comm="tracker-miner", starttime=903, cgroup_rel=f"{bg_rel}/tracker-miner.service", uid=1000)
        for pid in (9001, 9002, 9003):
            self.syscalls.init_thread(pid, policy=SCHED_NORMAL)

        # Cgroup name alone protects aurora-display-light.service as Tier 0!
        self.assertTrue(is_tier0_pid(9001, comm="python3", cgroup_dir=str(svc_light)))

        enf = QosEnforcer(
            QosConfig(background_slice_ecore_cap="auto"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            session_uid=1000,
        )
        # On battery: parent background.slice and aurora-display-light.service stay uncapped,
        # while eligible sibling services (baloo.service, tracker-miner.service) ARE capped!
        self.assertTrue(enf.enforce_background_slice(str(bg_dir), power=PowerState("balanced", on_ac=False)))
        self.assertEqual((bg_dir / "cpu.uclamp.max").read_text().strip(), "max")
        self.assertEqual((svc_light / "cpu.uclamp.max").read_text().strip(), "max")
        self.assertNotEqual((svc_baloo / "cpu.uclamp.max").read_text().strip(), "max")
        self.assertNotEqual((svc_tracker / "cpu.uclamp.max").read_text().strip(), "max")

        # restore_all() cleanly restores all capped subgroups!
        enf.restore_all()
        self.assertEqual((svc_baloo / "cpu.uclamp.max").read_text().strip(), "max")
        self.assertEqual((svc_tracker / "cpu.uclamp.max").read_text().strip(), "max")

    def test_codex_r2_03_failed_persistence_blocks_first_mutation_and_retries(self):
        """R2-03: ENOSPC during baseline flush aborts first syscall/cgroup write and retries when space returns."""
        from unittest import mock

        rel = "/user.slice/user-1000.slice/app.slice/app-enospc.scope"
        cg_dir = _make_app_cgroup(self.cg, rel, [9101])
        _make_fake_proc(self.proc, 9100, comm="fgapp", starttime=10, cgroup_rel="/user.slice/user-1000.slice/app.slice")
        _make_fake_proc(self.proc, 9101, comm="app", starttime=11, cgroup_rel=rel)
        (self.proc / "9101" / "timerslack_ns").write_text("50000\n", encoding="utf-8")
        self.syscalls.init_thread(9100, flags=SCHED_FLAG_RESET_ON_FORK, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)
        self.syscalls.init_thread(9101, flags=SCHED_FLAG_RESET_ON_FORK, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on", tier3_timerslack="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
            persist_state=True,
        )
        snap_hidden = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            focused_pid=9100,
            windows=(
                WindowInfo("w0", 9100, "fgapp", focused=True, visible=True),
                WindowInfo("w1", 9101, "app", focused=False, visible=False),
            ),
        )
        # Inject ENOSPC on state flush: ZERO mutations may reach kernel/cgroup!
        with mock.patch.object(self.state, "flush", side_effect=OSError(errno.ENOSPC, "No space left on device")):
            enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=0.0)
            enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=2.0)

        self.assertEqual(self.syscalls.attrs[9100].sched_util_min, 0)
        self.assertEqual(self.syscalls.attrs[9101].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[9101].sched_nice, 0)
        self.assertEqual(self.syscalls.attrs[9101].sched_util_max, 1024)
        self.assertEqual(self.syscalls.ioprios[9101], DEFAULT_IOPRIO_BE)
        self.assertEqual((self.proc / "9101" / "timerslack_ns").read_text().strip(), "50000")
        self.assertEqual((cg_dir / "cpu.weight").read_text().strip(), "100")
        self.assertEqual((cg_dir / "cpu.uclamp.max").read_text().strip(), "max")
        self.assertTrue(self.state.dirty)
        self.assertFalse(self.state_path.exists())

        # Once disk space returns, identical snapshot persists cleanly and applies all controls!
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=2.5)
        self.assertTrue(self.state_path.exists())
        self.assertEqual(self.syscalls.attrs[9100].sched_util_min, 128)
        self.assertEqual(self.syscalls.attrs[9101].sched_policy, SCHED_BATCH)
        self.assertEqual(self.syscalls.attrs[9101].sched_nice, 10)
        self.assertEqual(self.syscalls.attrs[9101].sched_util_max, self.topo.ecore_uclamp_max)
        self.assertEqual(ioprio_prio_class(self.syscalls.ioprios[9101]), IOPRIO_CLASS_IDLE)
        self.assertEqual((self.proc / "9101" / "timerslack_ns").read_text().strip(), "100000000")
        self.assertEqual((cg_dir / "cpu.weight").read_text().strip(), "20")
        self.assertNotEqual((cg_dir / "cpu.uclamp.max").read_text().strip(), "max")

    def test_codex_r2_05_failed_promotion_retains_descendant_recovery_until_all_stages_succeed(self):
        """R2-05: Failed parent/descendant promotion retains _cg_tier3_info and repairs later-forked children too."""
        rel = "/user.slice/user-1000.slice/app.slice/app-failpromo.scope"
        cg_dir = _make_app_cgroup(self.cg, rel, [9201])
        _make_fake_proc(self.proc, 9200, comm="fgapp", starttime=20, cgroup_rel="/user.slice/user-1000.slice/app.slice")
        _make_fake_proc(self.proc, 9201, comm="parent", starttime=21, cgroup_rel=rel)
        (self.proc / "9201" / "timerslack_ns").write_text("50000\n", encoding="utf-8")
        self.syscalls.init_thread(9200, policy=SCHED_NORMAL, ioprio=DEFAULT_IOPRIO_BE)
        self.syscalls.init_thread(9201, policy=SCHED_NORMAL, ioprio=DEFAULT_IOPRIO_BE)

        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on", tier3_timerslack="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        snap_hidden = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            focused_pid=9200,
            windows=(
                WindowInfo("w0", 9200, "fgapp", focused=True, visible=True),
                WindowInfo("w1", 9201, "failpromo", focused=False, visible=False),
            ),
        )
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=0.0)
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=2.0)

        # Child 9202 exists in the demoted scope.
        _make_fake_proc(self.proc, 9202, comm="child1", starttime=22, cgroup_rel=rel, ppid=9201)
        (self.proc / "9202" / "timerslack_ns").write_text("100000000\n", encoding="utf-8")
        (cg_dir / "cgroup.procs").write_text("9201\n9202\n", encoding="utf-8")
        (cg_dir / "cgroup.threads").write_text("9201\n9202\n", encoding="utf-8")
        self.syscalls.fork_worker(9201, 9202)

        # Inject EPERM on both parent 9201 and child 9202 during promotion!
        self.syscalls.fail_tids.update({9201, 9202})
        snap_focus = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            focused_pid=9201,
            windows=(WindowInfo("w1", 9201, "failpromo", focused=True, visible=True),),
        )
        summary = enf.apply(snap_focus, PowerState("balanced", on_ac=True), now=3.0)
        # Parent failed -> NOT counted promoted, _cg_tier3_info MUST be retained, child 9202 persisted!
        self.assertEqual(summary.tier1_pids, 0)
        self.assertIn(str(cg_dir), enf._cg_tier3_info)
        self.assertIn("9202", self.state.threads)

        # Still-demoted parent 9201 forks ANOTHER child 9203 before recovery succeeds!
        _make_fake_proc(self.proc, 9203, comm="child2", starttime=23, cgroup_rel=rel, ppid=9201)
        (self.proc / "9203" / "timerslack_ns").write_text("100000000\n", encoding="utf-8")
        (cg_dir / "cgroup.procs").write_text("9201\n9202\n9203\n", encoding="utf-8")
        (cg_dir / "cgroup.threads").write_text("9201\n9202\n9203\n", encoding="utf-8")
        self.syscalls.fork_worker(9201, 9203)

        # Clear EPERM -> next pass repairs parent 9201 AND BOTH descendants 9202 & 9203, then consumes _cg_tier3_info!
        self.syscalls.fail_tids.clear()
        summary2 = enf.apply(snap_focus, PowerState("balanced", on_ac=True), now=4.0)
        self.assertEqual(summary2.tier1_pids, 1)
        self.assertNotIn(str(cg_dir), enf._cg_tier3_info)
        for tid in (9201, 9202, 9203):
            self.assertEqual(self.syscalls.attrs[tid].sched_policy, SCHED_NORMAL, tid)
            self.assertEqual(self.syscalls.attrs[tid].sched_nice, 0, tid)
            self.assertEqual(self.syscalls.ioprios[tid], DEFAULT_IOPRIO_BE, tid)
            self.assertEqual((self.proc / str(tid) / "timerslack_ns").read_text().strip(), "50000", tid)

    def test_codex_r2_06_missing_orig_ioprio_blocks_idle_demotion_and_retains_malformed_records(self):
        """R2-06: Failed ioprio_get blocks IOPRIO_CLASS_IDLE write; malformed owned records retained & reported."""
        rel = "/user.slice/user-1000.slice/app.slice/app-ioerr.scope"
        _make_app_cgroup(self.cg, rel, [9301])
        _make_fake_proc(self.proc, 9301, comm="ioerr", starttime=31, cgroup_rel=rel)
        self.syscalls.init_thread(9301, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)
        self.syscalls.fail_ioprio_get_tids.add(9301)

        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        snap_hidden = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            windows=(WindowInfo("w1", 9301, "ioerr", focused=False, visible=False),),
        )
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=0.0)
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=2.0)

        # ioprio_get failed with EIO -> MUST NOT demote ioprio to IDLE and MUST NOT own ioprio!
        self.assertEqual(self.syscalls.ioprios[9301], DEFAULT_IOPRIO_BE)
        self.assertNotIn("ioprio", self.state.threads["9301"].get("owned", []))

        # Clear EIO -> retries ioprio independently on next pass and succeeds cleanly!
        self.syscalls.fail_ioprio_get_tids.clear()
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=2.5)
        self.assertEqual(ioprio_prio_class(self.syscalls.ioprios[9301]), IOPRIO_CLASS_IDLE)
        self.assertEqual(self.state.threads["9301"]["ioprio"], DEFAULT_IOPRIO_BE)
        enf.restore_all()
        self.assertEqual(self.syscalls.ioprios[9301], DEFAULT_IOPRIO_BE)

        # Malformed owned record with missing original ioprio MUST be retained and reported in --recover!
        malformed_state = StateStore(str(self.state_path))
        malformed_state.threads["9301"] = {
            "tid": 9301,
            "pid": 9301,
            "starttime": 31,
            "policy": SCHED_NORMAL,
            "nice": 0,
            "priority": 0,
            "flags": 0,
            "uclamp_min": 0,
            "uclamp_max": 1024,
            "ioprio": None,
            "owned": ["ioprio"],
            "written": {"ioprio": ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)},
        }
        malformed_state.dirty = True
        malformed_state.flush(force=True)

        res = recover_state(
            str(self.state_path),
            syscalls=self.syscalls,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
        )
        self.assertFalse(res.clean)
        self.assertEqual(res.retained_threads, 1)
        self.assertTrue(any("missing original baseline" in e for e in res.errors))
        self.assertTrue(self.state_path.exists())

    def test_codex_r2_11_indeterminate_proc_eio_retains_record_and_startup_recovery_retries_absent_app(self):
        """R2-11: EIO on /proc/<tid>/stat retains recovery record; startup recovery schedules retries for absent apps."""
        import builtins
        from unittest import mock
        from aurora_qos.adapters.base import CompositorAdapter
        from aurora_qos.daemon import QosDaemon, UserSession
        from aurora_qos.power import PowerMonitor

        rel = "/user.slice/user-1000.slice/app.slice/app-eio.scope"
        cg_dir = _make_app_cgroup(self.cg, rel, [9401])
        _make_fake_proc(self.proc, 9401, comm="eioapp", starttime=41, cgroup_rel=rel)
        self.syscalls.init_thread(9401, policy=SCHED_BATCH, nice=10, ioprio=ioprio_prio_value(IOPRIO_CLASS_IDLE, 0))
        (cg_dir / "cpu.weight").write_text("20\n", encoding="utf-8")

        orig_attr = SchedAttr()
        orig_attr.sched_policy = SCHED_NORMAL
        orig_attr.sched_nice = 0
        orig_attr.sched_util_min = 0
        orig_attr.sched_util_max = 1024
        self.state.record_thread(
            9401,
            9401,
            starttime=41,
            attr=orig_attr,
            ioprio=DEFAULT_IOPRIO_BE,
            pid_starttime=41,
            owned=("sched", "ioprio"),
            written={"policy": SCHED_BATCH, "nice": 10, "ioprio": ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)},
        )
        self.state.record_cgroup_attr(str(cg_dir), "cpu.weight", "100")
        self.state.flush(force=True)

        real_open = builtins.open
        stat_target = str(self.proc / "9401" / "stat")

        def eio_open(path, *a, **kw):
            if str(path) == stat_target:
                raise OSError(errno.EIO, "Input/output error")
            return real_open(path, *a, **kw)

        # 1. recover_state() with EIO on stat MUST retain (NOT mark gone!)
        with mock.patch("builtins.open", side_effect=eio_open):
            res = recover_state(
                str(self.state_path),
                syscalls=self.syscalls,
                proc_root=str(self.proc),
                cgroup_root=str(self.cg),
            )
        self.assertFalse(res.clean)
        self.assertEqual(res.gone_threads, 0)
        self.assertEqual(res.retained_threads, 1)
        self.assertTrue(self.state_path.exists())

        # 2. QosDaemon startup recovery reloads retained record and retries it on an EMPTY snapshot!
        class _EmptyAdapter(CompositorAdapter):
            name = "fake"
            has_visibility = True

            def connect(self) -> bool:
                return True

            def poll_events(self, timeout: float = 0.0) -> bool:
                return False

            def snapshot(self) -> DesktopSnapshot:
                return DesktopSnapshot(
                    adapter="fake",
                    compositor_pid=None,
                    compositor_name="fake",
                    windows=(),
                    has_visibility=True,
                )

            def close(self) -> None:
                pass

        daemon = QosDaemon(
            QosConfig(compositor_rt="off"),
            state_path=str(self.state_path),
            status_path=str(self.base / "status.json"),
            cpu_root=str(self.base / "no-cpu"),
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            syscalls=self.syscalls,
            power_monitor=PowerMonitor(profile_reader=lambda: "balanced", ac_reader=lambda: True),
            adapter=_EmptyAdapter(),
            session=UserSession(uid=1000, gid=1000, runtime_dir=str(self.base), app_slice_dir=None, background_slice_dir=None),
            persist_state=True,
            write_status=False,
        )
        # Startup recovery under EIO retains 9401 and schedules it in _pending_restore_pids!
        with mock.patch("builtins.open", side_effect=eio_open):
            daemon.recover_stale_state(now=1.0)
        self.assertIn(9401, daemon.enforcer._pending_restore_pids)
        self.assertEqual(self.syscalls.attrs[9401].sched_policy, SCHED_BATCH)

        # EIO clears -> next step with EMPTY snapshot (9401 absent!) restores 9401 cleanly!
        self.assertTrue(daemon.step(now=2.0))
        self.assertEqual(self.syscalls.attrs[9401].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[9401].sched_nice, 0)
        self.assertEqual(self.syscalls.ioprios[9401], DEFAULT_IOPRIO_BE)
        self.assertNotIn("9401", daemon.state.threads)
        self.assertNotIn(9401, daemon.enforcer._pending_restore_pids)

    def test_codex_r2_12_service_unit_preserves_runtime_directory_across_stop(self):
        """R2-12: aurora-qos.service uses RuntimeDirectoryPreserve=yes so failed recovery journals survive stop."""
        unit_text = (ROOT / "power" / "aurora-qos.service").read_text(encoding="utf-8")
        self.assertIn("RuntimeDirectoryPreserve=yes", unit_text)
        self.assertNotIn("RuntimeDirectoryPreserve=restart", unit_text)

    def test_codex_r2_13_recorded_ownership_preserves_independent_app_sched_and_ioprio_changes(self):
        """R2-13: Promotion, restore_all(), and --recover preserve app-modified policy/nice/ioprio."""
        rel = "/user.slice/user-1000.slice/app.slice/app-custom.scope"
        _make_app_cgroup(self.cg, rel, [9501])
        _make_fake_proc(self.proc, 9501, comm="custom", starttime=51, cgroup_rel=rel)
        self.syscalls.init_thread(9501, flags=SCHED_FLAG_RESET_ON_FORK, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        be6 = ioprio_prio_value(IOPRIO_CLASS_BE, 6)
        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        snap_hidden = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            windows=(WindowInfo("w1", 9501, "custom", focused=False, visible=False),),
        )
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=0.0)
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=2.0)
        self.assertEqual(self.syscalls.attrs[9501].sched_policy, SCHED_BATCH)
        self.assertEqual(self.syscalls.attrs[9501].sched_nice, 10)
        self.assertEqual(ioprio_prio_class(self.syscalls.ioprios[9501]), IOPRIO_CLASS_IDLE)
        self.assertEqual(self.syscalls.attrs[9501].sched_util_max, self.topo.ecore_uclamp_max)

        # The app changes nice and I/O priority while Aurora still owns the BATCH policy.
        self.syscalls.attrs[9501].sched_nice = 15
        self.syscalls.ioprios[9501] = be6

        # 1. Crash recovery (--recover) preserves app's nice=15 & BE/6 while lifting daemon's uclamp_max!
        self.state.flush(force=True)
        res = recover_state(
            str(self.state_path),
            syscalls=self.syscalls,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
        )
        self.assertTrue(res.clean)
        self.assertEqual(self.syscalls.attrs[9501].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[9501].sched_nice, 15)
        self.assertEqual(self.syscalls.ioprios[9501], be6)
        self.assertEqual(self.syscalls.attrs[9501].sched_util_max, 1024)

        # 2. Live Tier-1 promotion also preserves app's nice=15 & BE/6 while boosting uclamp_min!
        self.syscalls.init_thread(9501, flags=SCHED_FLAG_RESET_ON_FORK, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)
        enf2 = QosEnforcer(
            QosConfig(tier3_thread_demotion="on"),
            self.topo,
            self.syscalls,
            StateStore(str(self.state_path)),
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        enf2.apply(snap_hidden, PowerState("balanced", on_ac=False), now=10.0)
        enf2.apply(snap_hidden, PowerState("balanced", on_ac=False), now=12.0)
        self.assertEqual(self.syscalls.attrs[9501].sched_policy, SCHED_BATCH)
        self.assertEqual(self.syscalls.attrs[9501].sched_nice, 10)
        self.syscalls.attrs[9501].sched_nice = 15
        self.syscalls.ioprios[9501] = be6
        snap_focus = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            focused_pid=9501,
            windows=(WindowInfo("w1", 9501, "custom", focused=True, visible=True),),
        )
        enf2.apply(snap_focus, PowerState("balanced", on_ac=True), now=13.0)
        self.assertEqual(self.syscalls.attrs[9501].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[9501].sched_nice, 15)
        self.assertEqual(self.syscalls.ioprios[9501], be6)
        self.assertEqual(self.syscalls.attrs[9501].sched_util_min, 256)
        self.assertEqual(self.syscalls.attrs[9501].sched_util_max, 1024)

    def test_codex_r2_14_failed_timerslack_update_preserves_confirmed_written_value(self):
        """R2-14: Failed 100ms->50ms timerslack transition preserves confirmed 100ms so exemption restores 50us."""
        from unittest import mock

        rel = "/user.slice/user-1000.slice/app.slice/app-slacktx.scope"
        _make_app_cgroup(self.cg, rel, [9601])
        _make_fake_proc(self.proc, 9601, comm="electron", starttime=61, cgroup_rel=rel)
        (self.proc / "9601" / "timerslack_ns").write_text("50000\n", encoding="utf-8")
        self.syscalls.init_thread(9601, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        enf = QosEnforcer(
            QosConfig(tier3_timerslack="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        snap_non_exempt = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            windows=(WindowInfo("w1", 9601, "electron-dialog", focused=False, visible=False),),
        )
        # 1. Battery Tier-3 succeeds: writes 100 ms -> confirmed written["timerslack_ns"] == 100_000_000.
        enf.apply(snap_non_exempt, PowerState("balanced", on_ac=False), now=0.0)
        enf.apply(snap_non_exempt, PowerState("balanced", on_ac=False), now=2.0)
        self.assertEqual((self.proc / "9601" / "timerslack_ns").read_text().strip(), "100000000")
        self.assertEqual(self.state.threads["9601"]["written"]["timerslack_ns"], 100_000_000)

        # 2. Plug into AC (requests 50 ms), but write FAILS!
        with mock.patch("aurora_qos.enforcer.write_proc_timerslack_ns", return_value=False):
            enf.apply(snap_non_exempt, PowerState("balanced", on_ac=True), now=3.0)
        self.assertEqual((self.proc / "9601" / "timerslack_ns").read_text().strip(), "100000000")
        self.assertEqual(self.state.threads["9601"]["written"]["timerslack_ns"], 100_000_000)
        self.assertNotIn("pending_written", self.state.threads["9601"])

        # 3. Transition to exempt build-host ("code") MUST recognize confirmed 100 ms and restore 50000 ns!
        snap_exempt = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            windows=(
                WindowInfo("w0", 9601, "code", focused=False, visible=False),
                WindowInfo("w1", 9601, "electron-dialog", focused=False, visible=False),
            ),
        )
        enf.apply(snap_exempt, PowerState("balanced", on_ac=True), now=4.0)
        self.assertEqual((self.proc / "9601" / "timerslack_ns").read_text().strip(), "50000")

    def test_codex_r2_15_negative_nice_skips_inheritable_tier1_uclamp_boost(self):
        """R2-15: Negative-nice thread without RESET_ON_FORK uses cgroup boost only (no inheritable thread uclamp)."""
        from aurora_qos.syscalls import SCHED_FLAG_RESET_ON_FORK

        rel_neg = "/user.slice/user-1000.slice/app.slice/app-negnice.scope"
        rel_other = "/user.slice/user-1000.slice/app.slice/app-migrated.scope"
        cg_neg = _make_app_cgroup(self.cg, rel_neg, [9701])
        _make_app_cgroup(self.cg, rel_other, [9702])
        _make_fake_proc(self.proc, 9701, comm="negnice", starttime=71, cgroup_rel=rel_neg)
        _make_fake_proc(self.proc, 9702, comm="migrated-child", starttime=72, cgroup_rel=rel_other, ppid=9701)
        _make_fake_proc(self.proc, 9703, comm="neg-rof", starttime=73, cgroup_rel="/user.slice/user-1000.slice/app.slice")

        # 9701: nice=-2, flags=0 (NO existing RESET_ON_FORK).
        self.syscalls.init_thread(9701, policy=SCHED_NORMAL, nice=-2, flags=0)
        # 9702: forked child migrating outside app-negnice.scope.
        self.syscalls.init_thread(9702, policy=SCHED_NORMAL, nice=-2, flags=0)
        # 9703: nice=-2 that ALREADY has SCHED_FLAG_RESET_ON_FORK set by the app itself.
        self.syscalls.init_thread(9703, policy=SCHED_NORMAL, nice=-2, flags=SCHED_FLAG_RESET_ON_FORK)

        enf = QosEnforcer(
            QosConfig(),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        snap = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            focused_pid=9701,
            windows=(
                WindowInfo("w1", 9701, "negnice", focused=True, visible=True),
                WindowInfo("w3", 9703, "neg-rof", focused=True, visible=True),
            ),
        )
        enf.apply(snap, PowerState("balanced", on_ac=True), now=1.0)

        # Cgroup foreground boost applied cleanly for app-negnice.scope!
        self.assertEqual((cg_neg / "cpu.weight").read_text().strip(), "200")
        self.assertNotEqual((cg_neg / "cpu.uclamp.min").read_text().strip(), "0.00")

        # 9701 (nice=-2 without RESET_ON_FORK): NO inheritable per-thread uclamp_min!
        self.assertEqual(self.syscalls.attrs[9701].sched_util_min, 0)
        self.assertEqual(self.syscalls.attrs[9701].sched_nice, -2)
        self.assertEqual(self.syscalls.attrs[9701].sched_flags & SCHED_FLAG_RESET_ON_FORK, 0)
        # Migrated child 9702 inherits zero per-thread uclamp boost.
        self.assertEqual(self.syscalls.attrs[9702].sched_util_min, 0)

        # 9703 (nice=-2 WITH existing RESET_ON_FORK): safely receives non-inheritable boost!
        self.assertEqual(self.syscalls.attrs[9703].sched_util_min, 256)
        self.assertTrue(bool(self.syscalls.attrs[9703].sched_flags & SCHED_FLAG_RESET_ON_FORK))

    def test_codex_r3_03_failed_cgroup_procs_and_task_enumeration_retain_recovery_metadata(self):
        """R3-03: Unreadable cgroup.procs or /proc/<pid>/task retains _cg_tier3_info, _pid_tier3_written, pending retries."""
        import builtins
        from unittest import mock

        rel = "/user.slice/user-1000.slice/app.slice/app-enum.scope"
        cg_dir = _make_app_cgroup(self.cg, rel, [9801])
        _make_fake_proc(self.proc, 9801, comm="parent", starttime=81, cgroup_rel=rel, tids=[9801, 9802])
        self.syscalls.init_thread(9801, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)
        self.syscalls.init_thread(9802, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        snap_hidden = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            windows=(WindowInfo("w1", 9801, "enumapp", focused=False, visible=False),),
        )
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=0.0)
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=2.0)
        self.assertIn(str(cg_dir), enf._cg_tier3_info)

        # Spawn descendant process 9803 inside cg_dir inheriting Tier-3 attrs.
        _make_fake_proc(self.proc, 9803, comm="child", starttime=83, cgroup_rel=rel, ppid=9801)
        (cg_dir / "cgroup.procs").write_text("9801\n9803\n", encoding="utf-8")
        (cg_dir / "cgroup.threads").write_text("9801\n9802\n9803\n", encoding="utf-8")
        self.syscalls.fork_worker(9801, 9803)

        # 1. Inject unreadable cgroup.procs (EIO) during Tier-1 promotion -> MUST retain _cg_tier3_info!
        snap_focus = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            focused_pid=9801,
            windows=(WindowInfo("w1", 9801, "enumapp", focused=True, visible=True),),
        )
        real_open = builtins.open
        cg_procs_path = str(cg_dir / "cgroup.procs")

        def fail_cg_procs(path, *a, **kw):
            if str(path) == cg_procs_path:
                raise OSError(errno.EIO, "Input/output error")
            return real_open(path, *a, **kw)

        with mock.patch("builtins.open", side_effect=fail_cg_procs):
            enf.apply(snap_focus, PowerState("balanced", on_ac=True), now=3.0)
        self.assertIn(str(cg_dir), enf._cg_tier3_info)
        self.assertIn(str(cg_dir), enf._pending_restore_cgroups)

        # Once cgroup.procs is readable again, retry repairs descendant 9803 and consumes _cg_tier3_info!
        enf.apply(snap_focus, PowerState("balanced", on_ac=True), now=3.5)
        self.assertNotIn(str(cg_dir), enf._cg_tier3_info)
        self.assertEqual(self.syscalls.attrs[9803].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[9803].sched_nice, 0)
        self.assertEqual(self.syscalls.ioprios[9803], DEFAULT_IOPRIO_BE)

        # 2. Inject unreadable /proc/9801/task (EIO) during _restore_pid() -> MUST retain metadata & retry!
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=10.0)
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=12.0)
        # Add unrecorded newly spawned worker thread 9804 inside 9801 inheriting Tier-3 attrs!
        _make_fake_proc(self.proc, 9801, comm="parent", starttime=81, cgroup_rel=rel, tids=[9801, 9802, 9804])
        self.syscalls.fork_worker(9801, 9804)

        real_listdir = os.listdir
        task_dir_9801 = str(self.proc / "9801" / "task")

        def fail_task_listdir(path):
            if str(path) == task_dir_9801:
                raise OSError(errno.EIO, "Input/output error")
            return real_listdir(path)

        with mock.patch("aurora_qos.enforcer.os.listdir", side_effect=fail_task_listdir):
            ok = enf._restore_pid(9801)
        self.assertFalse(ok)
        self.assertIn(9801, enf._pending_restore_pids)
        self.assertIn((9801, 81), enf._pid_tier3_written)
        self.assertEqual(self.syscalls.attrs[9804].sched_policy, SCHED_BATCH)
        self.assertEqual(self.syscalls.attrs[9804].sched_nice, 10)

        # Clear EIO -> retry _restore_pid(9801) discovers and restores hidden worker 9804!
        self.assertTrue(enf._restore_pid(9801))
        self.assertNotIn(9801, enf._pending_restore_pids)
        self.assertNotIn((9801, 81), enf._pid_tier3_written)
        self.assertEqual(self.syscalls.attrs[9804].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[9804].sched_nice, 0)
        self.assertEqual(self.syscalls.ioprios[9804], DEFAULT_IOPRIO_BE)

    def test_codex_r3_04_state_error_distinguished_from_missing_and_blocks_overwrite(self):
        """R3-04: Distinguish STATE_MISSING vs STATE_LOADED vs STATE_ERROR; never overwrite or mutate on error."""
        from unittest import mock
        from aurora_qos.adapters.base import CompositorAdapter
        from aurora_qos.daemon import QosDaemon, UserSession
        from aurora_qos.power import PowerMonitor
        from aurora_qos.state import STATE_ERROR, STATE_LOADED, STATE_MISSING

        # 1. Missing file -> STATE_MISSING and clean recover_state().
        missing_path = self.base / "missing-state.json"
        s_missing = StateStore(str(missing_path))
        self.assertEqual(s_missing.load_status(), STATE_MISSING)
        self.assertTrue(recover_state(str(missing_path), syscalls=self.syscalls, proc_root=str(self.proc)).clean)

        # 2. Malformed JSON -> STATE_ERROR, recover_state().clean == False, file untouched!
        bad_path = self.base / "corrupt-state.json"
        bad_content = '{"threads": {"1": broken\n'
        bad_path.write_text(bad_content, encoding="utf-8")
        s_bad = StateStore(str(bad_path))
        self.assertEqual(s_bad.load_status(), STATE_ERROR)
        res_bad = recover_state(str(bad_path), syscalls=self.syscalls, proc_root=str(self.proc))
        self.assertFalse(res_bad.clean)
        self.assertTrue(res_bad.load_failed)
        self.assertEqual(bad_path.read_text(encoding="utf-8"), bad_content)

        # 3. Transient EIO during load -> STATE_ERROR, recover_state().clean == False, daemon blocks mutations & keeps file!
        rel = "/user.slice/user-1000.slice/app.slice/app-stateeio.scope"
        _make_app_cgroup(self.cg, rel, [9811, 9812])
        _make_fake_proc(self.proc, 9811, comm="precrash", starttime=91, cgroup_rel=rel)
        _make_fake_proc(self.proc, 9812, comm="newapp", starttime=92, cgroup_rel=rel)
        self.syscalls.init_thread(9811, policy=SCHED_BATCH, nice=10, ioprio=ioprio_prio_value(IOPRIO_CLASS_IDLE, 0))
        self.syscalls.init_thread(9812, flags=SCHED_FLAG_RESET_ON_FORK, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        orig_attr = SchedAttr()
        orig_attr.sched_policy = SCHED_NORMAL
        orig_attr.sched_nice = 0
        orig_attr.sched_util_min = 0
        orig_attr.sched_util_max = 1024
        self.state.record_thread(
            9811,
            9811,
            starttime=91,
            attr=orig_attr,
            ioprio=DEFAULT_IOPRIO_BE,
            pid_starttime=91,
            owned=("sched", "ioprio"),
            written={"policy": SCHED_BATCH, "nice": 10, "ioprio": ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)},
        )
        self.state.flush(force=True)
        saved_bytes = self.state_path.read_text(encoding="utf-8")

        self.assertEqual(StateStore(str(self.state_path)).load_status(), STATE_LOADED)

        with mock.patch("aurora_qos.state._open_nofollow_read", side_effect=OSError(errno.EIO, "I/O error")):
            res_eio = recover_state(str(self.state_path), syscalls=self.syscalls, proc_root=str(self.proc))
        self.assertFalse(res_eio.clean)
        self.assertTrue(res_eio.load_failed)
        self.assertEqual(self.state_path.read_text(encoding="utf-8"), saved_bytes)

        class _StaticAdapter(CompositorAdapter):
            name = "fake"
            has_visibility = True

            def connect(self) -> bool:
                return True

            def poll_events(self, timeout: float = 0.0) -> bool:
                return False

            def snapshot(self) -> DesktopSnapshot:
                return DesktopSnapshot(
                    adapter="fake",
                    compositor_pid=None,
                    compositor_name="fake",
                    focused_pid=9812,
                    windows=(WindowInfo("w1", 9812, "newapp", focused=True, visible=True),),
                    has_visibility=True,
                )

            def close(self) -> None:
                pass

        daemon = QosDaemon(
            QosConfig(compositor_rt="off"),
            state_path=str(self.state_path),
            status_path=str(self.base / "status.json"),
            cpu_root=str(self.base / "no-cpu"),
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            syscalls=self.syscalls,
            power_monitor=PowerMonitor(profile_reader=lambda: "balanced", ac_reader=lambda: True),
            adapter=_StaticAdapter(),
            session=UserSession(uid=1000, gid=1000, runtime_dir=str(self.base), app_slice_dir=None, background_slice_dir=None),
            persist_state=True,
            write_status=False,
        )

        # While EIO persists: step() MUST defer mutations and shutdown() MUST NOT delete/overwrite state.json!
        with mock.patch("aurora_qos.state._open_nofollow_read", side_effect=OSError(errno.EIO, "I/O error")):
            self.assertFalse(daemon.step(now=1.0))
            self.assertTrue(daemon._state_load_blocked)
            self.assertEqual(self.syscalls.set_calls, [])
            self.assertEqual(self.state_path.read_text(encoding="utf-8"), saved_bytes)
            daemon.shutdown()
            self.assertTrue(self.state_path.exists())
            self.assertEqual(self.state_path.read_text(encoding="utf-8"), saved_bytes)

        # Once EIO clears: next step() recovers pre-crash 9811 cleanly and resumes normal enforcement on 9812!
        self.assertTrue(daemon.step(now=2.0))
        self.assertFalse(daemon._state_load_blocked)
        self.assertEqual(self.syscalls.attrs[9811].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.ioprios[9811], DEFAULT_IOPRIO_BE)
        self.assertEqual(self.syscalls.attrs[9812].sched_util_min, 256)

    def test_codex_r3_05_preexisting_sibling_preserves_own_baseline_in_direct_and_tier1_to_tier3(self):
        """R3-05: Pre-existing sibling matching Tier-3 target keeps its own baseline in direct & Tier-1->Tier-3."""
        idle_io = ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)

        # Case 1: Direct Tier-3 demotion with pre-existing sibling (BATCH nice=10 IDLE) + newly spawned sibling.
        rel1 = "/user.slice/user-1000.slice/app.slice/app-r305a.scope"
        _make_app_cgroup(self.cg, rel1, [9821])
        _make_fake_proc(self.proc, 9821, comm="app1", starttime=101, cgroup_rel=rel1, tids=[9821, 9822])
        self.syscalls.init_thread(9821, policy=SCHED_BATCH, nice=0, ioprio=DEFAULT_IOPRIO_BE)
        self.syscalls.init_thread(9822, flags=SCHED_FLAG_RESET_ON_FORK, policy=SCHED_BATCH, nice=10, ioprio=idle_io)

        enf1 = QosEnforcer(
            QosConfig(tier3_thread_demotion="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        enf1._apply_tier3_pid(9821, self.topo.ecore_uclamp_max)
        self.assertEqual((self.syscalls.attrs[9821].sched_policy, self.syscalls.attrs[9821].sched_nice), (SCHED_BATCH, 10))

        # Pre-existing sibling 9822 MUST record its OWN baseline (BATCH, nice=10, IDLE), NOT leader's!
        self.assertEqual(self.state.threads["9822"]["policy"], SCHED_BATCH)
        self.assertEqual(self.state.threads["9822"]["nice"], 10)
        self.assertEqual(self.state.threads["9822"]["ioprio"], idle_io)

        # Newly spawned sibling 9823 AFTER demotion: under R7-09, because pre-existing 9822 already
        # legitimately used BATCH/10 + IDLE (competing unchanged origin!), ambiguous BATCH/10 + IDLE
        # on 9823 is conservatively preserved; meanwhile a process WITHOUT a competing unchanged origin
        # (9827) restores post-demotion sibling 9829 to leader's clean baseline (NORMAL, nice=0, BE/4)!
        _make_fake_proc(self.proc, 9821, comm="app1", starttime=101, cgroup_rel=rel1, tids=[9821, 9822, 9823])
        self.syscalls.init_thread(9823, flags=SCHED_FLAG_RESET_ON_FORK, policy=SCHED_BATCH, nice=10, ioprio=idle_io)
        enf1._apply_tier3_pid(9821, self.topo.ecore_uclamp_max)
        self.assertEqual(self.state.threads["9823"]["policy"], SCHED_BATCH)
        self.assertEqual(self.state.threads["9823"]["ioprio"], idle_io)

        # Restore: 9821 -> BATCH/0/BE4, pre-existing 9822 & ambiguous 9823 -> BATCH/10/IDLE!
        enf1.restore_all()
        self.assertEqual(self.syscalls.attrs[9821].sched_policy, SCHED_BATCH)
        self.assertEqual(self.syscalls.attrs[9821].sched_nice, 0)
        self.assertEqual(self.syscalls.ioprios[9821], DEFAULT_IOPRIO_BE)
        self.assertEqual(self.syscalls.attrs[9822].sched_policy, SCHED_BATCH)
        self.assertEqual(self.syscalls.attrs[9822].sched_nice, 10)
        self.assertEqual(self.syscalls.ioprios[9822], idle_io)
        self.assertEqual(self.syscalls.attrs[9823].sched_policy, SCHED_BATCH)
        self.assertEqual(self.syscalls.attrs[9823].sched_nice, 10)
        self.assertEqual(self.syscalls.ioprios[9823], idle_io)

        # Unambiguous case (pre-existing sibling 9828 has nice=14, BE/6 — no collision with leader's BATCH/10 + IDLE):
        # newly spawned sibling 9829 AFTER demotion recovers leader's clean baseline (NORMAL, nice=0, BE/4)!
        rel1b = "/user.slice/user-1000.slice/app.slice/app-r305a2.scope"
        _make_app_cgroup(self.cg, rel1b, [9827])
        _make_fake_proc(self.proc, 9827, comm="app1b", starttime=107, cgroup_rel=rel1b, tids=[9827, 9828])
        self.syscalls.init_thread(9827, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)
        self.syscalls.init_thread(9828, policy=SCHED_BATCH, nice=14, ioprio=ioprio_prio_value(IOPRIO_CLASS_BE, 6))
        enf1._apply_tier3_pid(9827, self.topo.ecore_uclamp_max)
        _make_fake_proc(self.proc, 9827, comm="app1b", starttime=107, cgroup_rel=rel1b, tids=[9827, 9828, 9829])
        self.syscalls.fork_worker(9827, 9829)
        enf1._apply_tier3_pid(9827, self.topo.ecore_uclamp_max)
        self.assertEqual(self.state.threads["9829"]["policy"], SCHED_NORMAL)
        self.assertEqual(self.state.threads["9829"]["nice"], 0)
        self.assertEqual(self.state.threads["9829"]["ioprio"], DEFAULT_IOPRIO_BE)
        enf1.restore_all()
        self.assertEqual(self.syscalls.attrs[9829].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[9829].sched_nice, 0)
        self.assertEqual(self.syscalls.ioprios[9829], DEFAULT_IOPRIO_BE)

        # Case 2: Tier-1 -> Tier-3 transition with pre-existing sibling (BATCH nice=10 IDLE).
        rel2 = "/user.slice/user-1000.slice/app.slice/app-r305b.scope"
        _make_app_cgroup(self.cg, rel2, [9825])
        _make_fake_proc(self.proc, 9825, comm="app2", starttime=105, cgroup_rel=rel2, tids=[9825, 9826])
        self.syscalls.init_thread(9825, flags=SCHED_FLAG_RESET_ON_FORK, policy=SCHED_NORMAL, nice=10, ioprio=DEFAULT_IOPRIO_BE)
        self.syscalls.init_thread(9826, flags=SCHED_FLAG_RESET_ON_FORK, policy=SCHED_BATCH, nice=10, ioprio=idle_io)

        enf2 = QosEnforcer(
            QosConfig(tier3_thread_demotion="on"),
            self.topo,
            self.syscalls,
            StateStore(str(self.base / "state-r305b.json")),
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        enf2._apply_tier1_pid(9825, PowerState("balanced", on_ac=True))
        enf2._apply_tier3_pid(9825, self.topo.ecore_uclamp_max)
        self.assertEqual((self.syscalls.attrs[9825].sched_policy, self.syscalls.attrs[9825].sched_nice), (SCHED_BATCH, 10))
        self.assertEqual(enf2.state.threads["9826"]["policy"], SCHED_BATCH)
        self.assertEqual(enf2.state.threads["9826"]["nice"], 10)
        self.assertEqual(enf2.state.threads["9826"]["ioprio"], idle_io)

        enf2.restore_all()
        self.assertEqual(self.syscalls.attrs[9825].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[9825].sched_nice, 10)
        self.assertEqual(self.syscalls.ioprios[9825], DEFAULT_IOPRIO_BE)
        self.assertEqual(self.syscalls.attrs[9826].sched_policy, SCHED_BATCH)
        self.assertEqual(self.syscalls.attrs[9826].sched_nice, 10)
        self.assertEqual(self.syscalls.ioprios[9826], idle_io)

    def test_codex_r3_06_retained_missing_or_invalid_ioprio_never_overwritten_or_raises_valueerror(self):
        """R3-06: Missing owned ioprio is never replaced with live IDLE; nonnumeric saved ioprio never raises ValueError."""
        idle_io = ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)
        rel = "/user.slice/user-1000.slice/app.slice/app-r306.scope"
        _make_app_cgroup(self.cg, rel, [9831])
        _make_fake_proc(self.proc, 9831, comm="corruptio", starttime=111, cgroup_rel=rel)
        self.syscalls.init_thread(9831, policy=SCHED_NORMAL, nice=0, ioprio=idle_io)

        # 1. Post-restart retained record owning ioprio with ioprio=None (empty in-memory maps).
        self.state.threads["9831"] = {
            "tid": 9831,
            "pid": 9831,
            "starttime": 111,
            "pid_starttime": 111,
            "policy": SCHED_NORMAL,
            "nice": 0,
            "priority": 0,
            "flags": 0,
            "uclamp_min": 0,
            "uclamp_max": 1024,
            "ioprio": None,
            "owned": ["ioprio"],
            "written": {"ioprio": idle_io},
        }
        self.state.dirty = True
        self.state.flush(force=True)

        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        enf.adopt_retained_state()

        # Subsequent Tier-3 pass MUST NOT overwrite saved["ioprio"] with live IDLE (24576)!
        ok = enf._apply_tier3_pid(9831, self.topo.ecore_uclamp_max)
        self.assertFalse(ok)
        self.assertIsNone(self.state.threads["9831"]["ioprio"])
        self.assertIn("ioprio", self.state.threads["9831"]["owned"])
        self.assertIn(9831, enf._pending_restore_pids)

        # 2. Non-numeric saved ioprio ("corrupt") MUST NOT raise ValueError in live restore or recover_state()!
        self.state.threads["9831"]["ioprio"] = "corrupt"
        self.state.dirty = True
        self.state.flush(force=True)

        self.assertFalse(enf._restore_thread_entry(9831, self.state.threads["9831"]))
        self.assertIn("9831", self.state.threads)
        self.assertIn("ioprio", self.state.threads["9831"]["owned"])

        res = recover_state(
            str(self.state_path),
            syscalls=self.syscalls,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
        )
        self.assertFalse(res.clean)
        self.assertEqual(res.retained_threads, 1)
        self.assertTrue(any("invalid original baseline" in e for e in res.errors))

    def test_codex_r3_10_first_pid_observation_preserves_retained_startup_retries(self):
        """R3-10: First observation of a PID in snapshot preserves adopted startup pending retries."""
        idle_io = ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)
        rel = "/user.slice/user-1000.slice/app.slice/app-r310.scope"
        _make_app_cgroup(self.cg, rel, [9841])
        _make_fake_proc(self.proc, 9841, comm="neutralapp", starttime=121, cgroup_rel=rel)
        self.syscalls.init_thread(9841, policy=SCHED_NORMAL, nice=0, ioprio=idle_io)

        orig_attr = SchedAttr()
        orig_attr.sched_policy = SCHED_NORMAL
        orig_attr.sched_nice = 0
        orig_attr.sched_util_min = 0
        orig_attr.sched_util_max = 1024
        self.state.record_thread(
            9841,
            9841,
            starttime=121,
            attr=orig_attr,
            ioprio=DEFAULT_IOPRIO_BE,
            pid_starttime=121,
            owned=("ioprio",),
            written={"ioprio": idle_io},
        )
        self.state.flush(force=True)

        enf = QosEnforcer(
            QosConfig(),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        enf.adopt_retained_state()
        self.assertIn(9841, enf._pending_restore_pids)

        # First snapshot includes 9841 as a visible neutral (Tier-2) window: MUST restore IDLE ioprio!
        snap_visible = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            windows=(WindowInfo("w1", 9841, "neutralapp", focused=False, visible=True),),
        )
        # First with transient EPERM -> MUST stay in _pending_restore_pids!
        self.syscalls.fail_tids.add(9841)
        enf.apply(snap_visible, PowerState("balanced", on_ac=True), now=1.0)
        self.assertIn(9841, enf._pending_restore_pids)
        self.assertEqual(self.syscalls.ioprios[9841], idle_io)

        # Clear EPERM -> subsequent empty snapshot restores 9841 cleanly!
        self.syscalls.fail_tids.clear()
        snap_empty = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            windows=(),
        )
        enf.apply(snap_empty, PowerState("balanced", on_ac=True), now=2.0)
        self.assertEqual(self.syscalls.ioprios[9841], DEFAULT_IOPRIO_BE)
        self.assertNotIn("9841", self.state.threads)
        self.assertNotIn(9841, enf._pending_restore_pids)

    def test_codex_r3_11_protected_policy_thread_reconciles_owned_ioprio_and_timerslack_on_promotion(self):
        """R3-11: Thread that becomes SCHED_FIFO still restores daemon-owned ioprio & timerslack on promotion."""
        rel = "/user.slice/user-1000.slice/app.slice/app-r311.scope"
        cg_dir = _make_app_cgroup(self.cg, rel, [9851])
        _make_fake_proc(self.proc, 9851, comm="audioapp", starttime=131, cgroup_rel=rel)
        (self.proc / "9851" / "timerslack_ns").write_text("50000\n", encoding="utf-8")
        self.syscalls.init_thread(9851, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on", tier3_timerslack="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        snap_hidden = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            windows=(WindowInfo("w1", 9851, "audioapp", focused=False, visible=False),),
        )
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=0.0)
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=2.0)
        self.assertEqual(ioprio_prio_class(self.syscalls.ioprios[9851]), IOPRIO_CLASS_IDLE)
        self.assertEqual((self.proc / "9851" / "timerslack_ns").read_text().strip(), "100000000")

        # Thread independently elevates itself to SCHED_FIFO priority 20 while still carrying IDLE & 100ms!
        self.syscalls.attrs[9851].sched_policy = SCHED_FIFO
        self.syscalls.attrs[9851].sched_priority = 20

        # 1. Inject EPERM on ioprio_set: promotion MUST return False (incomplete) and retain ioprio ownership!
        orig_ioprio_set = self.syscalls.ioprio_set

        def fail_ioprio_set(tid, ioprio, who=IOPRIO_WHO_PROCESS):
            if tid == 9851:
                raise OSError(errno.EPERM, "Operation not permitted")
            return orig_ioprio_set(tid, ioprio, who=who)

        snap_focus = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            focused_pid=9851,
            windows=(WindowInfo("w1", 9851, "audioapp", focused=True, visible=True),),
        )
        from unittest import mock

        with mock.patch.object(self.syscalls, "ioprio_set", side_effect=fail_ioprio_set):
            summary1 = enf.apply(snap_focus, PowerState("balanced", on_ac=True), now=3.0)
        self.assertEqual(summary1.tier1_pids, 0)
        self.assertEqual(self.syscalls.attrs[9851].sched_policy, SCHED_FIFO)
        self.assertEqual(self.syscalls.attrs[9851].sched_priority, 20)
        self.assertEqual(self.syscalls.attrs[9851].sched_util_max, 1024)
        self.assertEqual((self.proc / "9851" / "timerslack_ns").read_text().strip(), "50000")
        self.assertIn("9851", self.state.threads)
        self.assertEqual(self.state.threads["9851"]["owned"], ["ioprio"])
        self.assertIn(str(cg_dir), enf._cg_tier3_info)

        # 2. Clear EPERM -> next promotion restores ioprio cleanly, leaves SCHED_FIFO prio=20 untouched, clears state!
        summary2 = enf.apply(snap_focus, PowerState("balanced", on_ac=True), now=4.0)
        self.assertEqual(summary2.tier1_pids, 1)
        self.assertEqual(self.syscalls.attrs[9851].sched_policy, SCHED_FIFO)
        self.assertEqual(self.syscalls.attrs[9851].sched_priority, 20)
        self.assertEqual(self.syscalls.ioprios[9851], DEFAULT_IOPRIO_BE)
        self.assertNotIn("9851", self.state.threads)
        self.assertNotIn(str(cg_dir), enf._cg_tier3_info)

    def test_codex_r3_12_repeated_demotion_refreshes_relinquished_app_baselines(self):
        """R3-12: Relinquished app changes (nice=15, BE/6) become the new baseline on subsequent demotion cycles."""
        rel = "/user.slice/user-1000.slice/app.slice/app-r312.scope"
        _make_app_cgroup(self.cg, rel, [9861])
        _make_fake_proc(self.proc, 9861, comm="cycleapp", starttime=141, cgroup_rel=rel)
        self.syscalls.init_thread(9861, flags=SCHED_FLAG_RESET_ON_FORK, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)
        be6 = ioprio_prio_value(IOPRIO_CLASS_BE, 6)

        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        snap_hidden = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            windows=(WindowInfo("w1", 9861, "cycleapp", focused=False, visible=False),),
        )
        snap_focus = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            focused_pid=9861,
            windows=(WindowInfo("w1", 9861, "cycleapp", focused=True, visible=True),),
        )

        # Cycle 1: Demote to Tier 3.
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=0.0)
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=2.0)

        # App independently changes itself to SCHED_NORMAL nice=15 and BE/6!
        self.syscalls.attrs[9861].sched_policy = SCHED_NORMAL
        self.syscalls.attrs[9861].sched_nice = 15
        self.syscalls.ioprios[9861] = be6

        # Cycle 1: Promote to Tier 1 (AC active: retains uclamp ownership, relinquishes sched & ioprio!).
        enf.apply(snap_focus, PowerState("balanced", on_ac=True), now=3.0)
        self.assertEqual(self.syscalls.attrs[9861].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[9861].sched_nice, 15)
        self.assertEqual(self.syscalls.ioprios[9861], be6)
        self.assertEqual(self.syscalls.attrs[9861].sched_util_min, 256)
        self.assertIn("9861", self.state.threads)
        self.assertEqual(set(self.state.threads["9861"]["owned"]), {"uclamp_min"})

        # Cycle 2: Demote to Tier 3 AGAIN -> MUST snapshot nice=15 and BE/6 as the new baseline!
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=5.0)
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=7.0)
        self.assertEqual(self.syscalls.attrs[9861].sched_policy, SCHED_BATCH)
        self.assertEqual(self.syscalls.attrs[9861].sched_nice, 15)
        self.assertEqual(ioprio_prio_class(self.syscalls.ioprios[9861]), IOPRIO_CLASS_IDLE)
        self.assertEqual(self.state.threads["9861"]["nice"], 15)
        self.assertEqual(self.state.threads["9861"]["ioprio"], be6)

        # Cycle 2: Final restoration MUST restore nice=15 and BE/6 (NOT obsolete 0 / DEFAULT_IOPRIO_BE)!
        enf.restore_all()
        self.assertEqual(self.syscalls.attrs[9861].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[9861].sched_nice, 15)
        self.assertEqual(self.syscalls.ioprios[9861], be6)
        self.assertEqual(self.syscalls.attrs[9861].sched_util_min, 0)
        self.assertEqual(self.syscalls.attrs[9861].sched_util_max, 1024)

    def test_codex_r3_13_indeterminate_timerslack_read_retains_ownership_and_descendant_metadata(self):
        """R3-13: EIO reading timerslack_ns never writes through blindly and retains ownership & _cg_tier3_info."""
        import builtins
        from unittest import mock

        rel = "/user.slice/user-1000.slice/app.slice/app-r313.scope"
        cg_dir = _make_app_cgroup(self.cg, rel, [9871])
        _make_fake_proc(self.proc, 9871, comm="slackparent", starttime=151, cgroup_rel=rel)
        (self.proc / "9871" / "timerslack_ns").write_text("50000\n", encoding="utf-8")
        self.syscalls.init_thread(9871, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        enf = QosEnforcer(
            QosConfig(tier3_timerslack="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        snap_hidden = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            windows=(WindowInfo("w1", 9871, "slackapp", focused=False, visible=False),),
        )
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=0.0)
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=2.0)
        self.assertEqual((self.proc / "9871" / "timerslack_ns").read_text().strip(), "100000000")

        # App changes its own timerslack to 200ms; spawn descendant 9872 inheriting 100ms!
        (self.proc / "9871" / "timerslack_ns").write_text("200000000\n", encoding="utf-8")
        _make_fake_proc(self.proc, 9872, comm="slackchild", starttime=152, cgroup_rel=rel, ppid=9871)
        (self.proc / "9872" / "timerslack_ns").write_text("100000000\n", encoding="utf-8")
        (cg_dir / "cgroup.procs").write_text("9871\n9872\n", encoding="utf-8")
        (cg_dir / "cgroup.threads").write_text("9871\n9872\n", encoding="utf-8")
        self.syscalls.init_thread(9872, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)
        self.state.flush(force=True)

        real_open = builtins.open
        slack_9871 = str(self.proc / "9871" / "timerslack_ns")
        slack_9872 = str(self.proc / "9872" / "timerslack_ns")

        def fail_slack_read(path, *a, **kw):
            if str(path) in (slack_9871, slack_9872):
                raise OSError(errno.EIO, "Input/output error")
            return real_open(path, *a, **kw)

        # 1. Crash recovery (--recover) under EIO MUST NOT overwrite 200ms and MUST retain record!
        with mock.patch("builtins.open", side_effect=fail_slack_read):
            res = recover_state(
                str(self.state_path),
                syscalls=self.syscalls,
                proc_root=str(self.proc),
                cgroup_root=str(self.cg),
            )
        self.assertFalse(res.clean)
        self.assertEqual(res.retained_threads, 1)
        self.assertEqual((self.proc / "9871" / "timerslack_ns").read_text().strip(), "200000000")

        # 2. Live restore & descendant reconciliation under EIO MUST NOT clobber 200ms or consume _cg_tier3_info!
        with mock.patch("builtins.open", side_effect=fail_slack_read):
            self.assertEqual(enf._restore_owned_timerslack(9871, self.state.threads["9871"]), "error")
            self.assertEqual((self.proc / "9871" / "timerslack_ns").read_text().strip(), "200000000")
            self.assertIn("timerslack_ns", self.state.threads["9871"]["owned"])

            desc_ok = enf._reconcile_cgroup_tier3_descendants(str(cg_dir), skip_pids={9871}, allow_consume=True)
            self.assertFalse(desc_ok)
            self.assertIn(str(cg_dir), enf._cg_tier3_info)

        # 3. Once EIO clears: 9871 preserves app's 200ms, 9872 restores inherited 100ms -> 50000, _cg_tier3_info consumed!
        enf.restore_all()
        self.assertEqual((self.proc / "9871" / "timerslack_ns").read_text().strip(), "200000000")
        self.assertEqual((self.proc / "9872" / "timerslack_ns").read_text().strip(), "50000")
        self.assertNotIn("9871", self.state.threads)
        self.assertNotIn(str(cg_dir), enf._cg_tier3_info)

    def test_codex_r4_07_invalid_utf8_deep_nesting_malformed_structure_and_initial_blocked_shutdown(self):
        """R4-07: Invalid UTF-8, RecursionError, malformed maps, and pre-load shutdown NEVER delete state.json."""
        from aurora_qos.adapters.base import CompositorAdapter
        from aurora_qos.daemon import QosDaemon, UserSession
        from aurora_qos.power import PowerMonitor
        from aurora_qos.state import STATE_ERROR

        class _EmptyAdapter(CompositorAdapter):
            name = "fake"
            has_visibility = True

            def connect(self) -> bool:
                return True

            def poll_events(self, timeout: float = 0.0) -> bool:
                return False

            def snapshot(self) -> DesktopSnapshot:
                return DesktopSnapshot("fake", None, "fake", windows=(), has_visibility=True)

            def close(self) -> None:
                pass

        # 1. Invalid UTF-8 bytes -> load_status() returns STATE_ERROR (no uncaught UnicodeDecodeError!),
        #    and QosDaemon.step() + QosDaemon.shutdown() NEVER unlink the unreadable file!
        utf8_path = self.base / "invalid-utf8-state.json"
        raw_bad = b"\xff\xfe\x80\x81invalid-utf8"
        utf8_path.write_bytes(raw_bad)
        self.assertEqual(StateStore(str(utf8_path)).load_status(), STATE_ERROR)
        res_utf8 = recover_state(str(utf8_path), syscalls=self.syscalls, proc_root=str(self.proc))
        self.assertFalse(res_utf8.clean)
        self.assertTrue(res_utf8.load_failed)
        self.assertEqual(utf8_path.read_bytes(), raw_bad)

        daemon = QosDaemon(
            QosConfig(compositor_rt="off"),
            state_path=str(utf8_path),
            status_path=str(self.base / "status-r407.json"),
            cpu_root=str(self.base / "no-cpu"),
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            syscalls=self.syscalls,
            power_monitor=PowerMonitor(profile_reader=lambda: "balanced", ac_reader=lambda: True),
            adapter=_EmptyAdapter(),
            session=UserSession(1000, 1000, str(self.base), None, None),
            persist_state=True,
            write_status=False,
        )
        # Persistent startup begins blocked BEFORE recover_stale_state() even runs!
        self.assertTrue(daemon._state_load_blocked)
        daemon.shutdown()
        self.assertTrue(utf8_path.exists())
        self.assertEqual(utf8_path.read_bytes(), raw_bad)

        self.assertFalse(daemon.step(now=1.0))
        self.assertTrue(daemon._state_load_blocked)
        daemon.shutdown()
        self.assertTrue(utf8_path.exists())
        self.assertEqual(utf8_path.read_bytes(), raw_bad)

        # 2. Excessive JSON nesting (RecursionError) -> STATE_ERROR, file untouched.
        deep_path = self.base / "deep-nesting-state.json"
        deep_text = ("[" * 2500) + ("]" * 2500)
        deep_path.write_text(deep_text, encoding="utf-8")
        self.assertEqual(StateStore(str(deep_path)).load_status(), STATE_ERROR)
        self.assertEqual(deep_path.read_text(encoding="utf-8"), deep_text)

        # 3. Malformed recovery structures -> STATE_ERROR!
        malformed_payloads = [
            '{"version": true, "threads": {}, "cgroups": {}}',
            '{"version": 1, "threads": null, "cgroups": {}}',
            '{"version": 1, "threads": {"1": "bad"}, "cgroups": {}}',
            '{"version": 1, "threads": {"1": {"owned": "sched"}}, "cgroups": {}}',
            '{"version": 1, "threads": {"1": {"written": []}}, "cgroups": {}}',
            '{"version": 1, "threads": {}, "cgroups": {"/cg": {"cpu.weight": 100}}}',
            '{"version": 1, "threads": {}, "cgroups": {}, "compositor": {"written": []}}',
        ]
        for idx, body in enumerate(malformed_payloads):
            p = self.base / f"malformed-{idx}.json"
            p.write_text(body, encoding="utf-8")
            self.assertEqual(StateStore(str(p)).load_status(), STATE_ERROR, f"payload {idx}: {body}")

    def test_codex_r4_09_missing_or_empty_task_dir_and_indeterminate_uid_retain_metadata(self):
        """R4-09: Missing/empty /proc/<pid>/task with live leader & EIO UID inspection retain inheritance metadata."""
        import builtins
        import shutil
        from unittest import mock
        from aurora_qos.enforcer import _list_tids_for_pid_checked

        rel = "/user.slice/user-1000.slice/app.slice/app-r409.scope"
        cg_dir = _make_app_cgroup(self.cg, rel, [9901])
        _make_fake_proc(self.proc, 9901, comm="lead", starttime=201, cgroup_rel=rel, tids=[9901])
        (self.proc / "9901" / "timerslack_ns").write_text("50000\n", encoding="utf-8")
        self.syscalls.init_thread(9901, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        # 1. Missing or empty /proc/<pid>/task while leader stat is live MUST return ([pid], False)!
        shutil.rmtree(self.proc / "9901" / "task")
        self.assertEqual(_list_tids_for_pid_checked(9901, proc_root=str(self.proc)), ([9901], False))
        (self.proc / "9901" / "task").mkdir()
        self.assertEqual(_list_tids_for_pid_checked(9901, proc_root=str(self.proc)), ([9901], False))
        # Confirmed gone leader returns ([], True).
        self.assertEqual(_list_tids_for_pid_checked(99999, proc_root=str(self.proc)), ([], True))

        # Restore task dir & demote leader 9901 to Tier 3 (with timerslack + thread demotion).
        _make_fake_proc(self.proc, 9901, comm="lead", starttime=201, cgroup_rel=rel, tids=[9901])
        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on", tier3_timerslack="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        snap_hidden = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            windows=(WindowInfo("w1", 9901, "r409app", focused=False, visible=False),),
        )
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=0.0)
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=2.0)

        # Spawn sibling 9902 inheriting Tier-3 settings (BATCH, nice 10, IDLE, 100ms slack).
        _make_fake_proc(self.proc, 9901, comm="lead", starttime=201, cgroup_rel=rel, tids=[9901, 9902])
        (self.proc / "9902" / "timerslack_ns").write_text("100000000\n", encoding="utf-8")
        self.syscalls.fork_worker(9901, 9902)

        # 2. Missing task dir during _restore_pid(9901) MUST return False and retain inheritance metadata!
        shutil.rmtree(self.proc / "9901" / "task")
        self.assertFalse(enf._restore_pid(9901))
        self.assertIn(9901, enf._pending_restore_pids)
        self.assertIn((9901, 201), enf._pid_tier3_written)

        # Restore task dir, then inject transient EIO reading /proc/9902/status (UID inspection)!
        _make_fake_proc(self.proc, 9901, comm="lead", starttime=201, cgroup_rel=rel, tids=[9901, 9902])
        real_open = builtins.open
        status_9902 = str(self.proc / "9902" / "status")

        def fail_uid_read(path, *a, **kw):
            if str(path) == status_9902:
                raise OSError(errno.EIO, "Input/output error")
            return real_open(path, *a, **kw)

        with mock.patch("builtins.open", side_effect=fail_uid_read):
            self.assertFalse(enf._restore_pid(9901))
            self.assertIn(9901, enf._pending_restore_pids)
            self.assertIn((9901, 201), enf._pid_tier3_written)
            self.assertEqual(ioprio_prio_class(self.syscalls.ioprios[9902]), IOPRIO_CLASS_IDLE)
            self.assertEqual((self.proc / "9902" / "timerslack_ns").read_text().strip(), "100000000")

            # Also verify promotion (_apply_tier1_pid) under indeterminate UID retains PID & cgroup metadata!
            snap_focus = DesktopSnapshot(
                adapter="kwin",
                compositor_pid=500,
                compositor_name="kwin_wayland",
                has_visibility=True,
                focused_pid=9901,
                windows=(WindowInfo("w1", 9901, "r409app", focused=True, visible=True),),
            )
            summary = enf.apply(snap_focus, PowerState("balanced", on_ac=True), now=3.0)
            self.assertEqual(summary.tier1_pids, 0)
            self.assertIn(9901, enf._pending_restore_pids)
            self.assertIn((9901, 201), enf._pid_tier3_written)
            self.assertIn(str(cg_dir), enf._cg_tier3_info)

        # 3. Once UID read recovers, retry restores sibling 9902 completely and clears pending metadata!
        self.assertTrue(enf._restore_pid(9901))
        self.assertNotIn(9901, enf._pending_restore_pids)
        self.assertNotIn((9901, 201), enf._pid_tier3_written)
        self.assertEqual(self.syscalls.attrs[9902].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[9902].sched_nice, 0)
        self.assertEqual(self.syscalls.ioprios[9902], DEFAULT_IOPRIO_BE)
        self.assertEqual((self.proc / "9902" / "timerslack_ns").read_text().strip(), "50000")

    def test_codex_r4_10_partial_cgroup_application_restored_by_disappearance_and_restore_all(self):
        """R4-10: Partial cgroup write (cpu.weight ok, io.weight fails) enters pending & restores cleanly."""
        from unittest import mock
        from aurora_qos import enforcer as enf_mod

        rel = "/user.slice/user-1000.slice/app.slice/app-r410.scope"
        cg_dir = _make_app_cgroup(self.cg, rel, [9911])
        bg_dir = self.cg / "user.slice/user-1000.slice/user@1000.service/background.slice"
        bg_dir.mkdir(parents=True, exist_ok=True)
        (bg_dir / "cgroup.procs").write_text("", encoding="utf-8")
        (bg_dir / "cgroup.threads").write_text("", encoding="utf-8")
        (bg_dir / "cpu.uclamp.max").write_text("max\n", encoding="utf-8")

        _make_fake_proc(self.proc, 9911, comm="partialcg", starttime=211, cgroup_rel=rel)
        self.syscalls.init_thread(9911, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        enf = QosEnforcer(
            QosConfig(background_slice_ecore_cap="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        real_write_cg = enf_mod._write_cgroup_file
        io_weight_path = str(cg_dir / "io.weight")

        def fail_io_weight(path, value, **kwargs):
            if str(path) == io_weight_path:
                return False
            return real_write_cg(path, value, **kwargs)

        # 1. Partial Tier-3 cgroup application: cpu.weight -> 20 succeeds, io.weight fails!
        with mock.patch("aurora_qos.enforcer._write_cgroup_file", side_effect=fail_io_weight):
            ok = enf._apply_tier3_cgroup(str(cg_dir), None)
        self.assertFalse(ok)
        self.assertEqual((cg_dir / "cpu.weight").read_text().strip(), "20")
        self.assertIn(str(cg_dir), enf._pending_restore_cgroups)
        self.assertIn(str(cg_dir), self.state.cgroups)

        # restore_all() MUST restore cpu.weight back to 100!
        enf.restore_all()
        self.assertEqual((cg_dir / "cpu.weight").read_text().strip(), "100")
        self.assertNotIn(str(cg_dir), self.state.cgroups)
        self.assertNotIn(str(cg_dir), enf._pending_restore_cgroups)

        # 2. Repeat partial cgroup application, then window disappears while background.slice stays capped:
        #    disappearance reconciliation restores app cgroup from state.cgroups while preserving bg.slice!
        snap_hidden = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            windows=(WindowInfo("w1", 9911, "partialcg", focused=False, visible=False),),
        )
        with mock.patch("aurora_qos.enforcer._write_cgroup_file", side_effect=fail_io_weight):
            enf.apply(snap_hidden, PowerState("balanced", on_ac=False), background_slice_dir=str(bg_dir), now=0.0)
            enf.apply(snap_hidden, PowerState("balanced", on_ac=False), background_slice_dir=str(bg_dir), now=2.0)
        self.assertEqual((cg_dir / "cpu.weight").read_text().strip(), "20")
        self.assertIn(str(bg_dir), enf._background_slice_capped)

        # Even if _pending_restore_cgroups were cleared, state.cgroups ensures disappearance reconciliation restores it!
        enf._pending_restore_cgroups.clear()
        snap_empty = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            windows=(),
        )
        enf.apply(snap_empty, PowerState("balanced", on_ac=False), background_slice_dir=str(bg_dir), now=3.0)
        self.assertEqual((cg_dir / "cpu.weight").read_text().strip(), "100")
        self.assertNotIn(str(cg_dir), self.state.cgroups)
        # background.slice cap remained preserved separately!
        self.assertIn(str(bg_dir), enf._background_slice_capped)
        self.assertNotEqual((bg_dir / "cpu.uclamp.max").read_text().strip(), "max")

        enf.restore_all()
        self.assertEqual((bg_dir / "cpu.uclamp.max").read_text().strip(), "max")
        self.assertEqual(self.state.cgroups, {})

    def test_codex_r4_11_failed_initial_demotion_refreshes_exclusion_snapshot_until_first_success(self):
        """R4-11: Failed first demotion refreshes pre-demotion exclusions until first inheritable write succeeds."""
        idle_io = ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)
        rel = "/user.slice/user-1000.slice/app.slice/app-r411.scope"
        cg_dir = _make_app_cgroup(self.cg, rel, [9921])
        _make_fake_proc(self.proc, 9921, comm="retryapp", starttime=221, cgroup_rel=rel, tids=[9921])
        self.syscalls.init_thread(9921, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )

        # 1. First demotion attempt: ALL inheritable writes fail with EPERM!
        self.syscalls.fail_tids.add(9921)
        ok1 = enf._apply_tier3_pid(9921, self.topo.ecore_uclamp_max)
        self.assertFalse(ok1)
        self.assertNotIn((9921, 221), enf._pid_tier3_written)

        # 2. Before retry, sibling 9922 starts with its OWN SCHED_BATCH, nice=12, and BE/6 (plus a
        #    non-competing target check on 9923; note R7-09 also protects competing unchanged origins!).
        be6 = ioprio_prio_value(IOPRIO_CLASS_BE, 6)
        _make_fake_proc(self.proc, 9921, comm="retryapp", starttime=221, cgroup_rel=rel, tids=[9921, 9922])
        (cg_dir / "cgroup.threads").write_text("9921\n9922\n", encoding="utf-8")
        self.syscalls.init_thread(9922, policy=SCHED_BATCH, nice=12, ioprio=be6)

        # 3. Clear EPERM and retry: exclusion snapshot MUST refresh to include 9922 BEFORE leader mutates,
        #    and freeze right after leader's first successful write!
        self.syscalls.fail_tids.clear()
        ok2 = enf._apply_tier3_pid(9921, self.topo.ecore_uclamp_max)
        self.assertTrue(ok2)
        self.assertEqual(self.state.threads["9922"]["policy"], SCHED_BATCH)
        self.assertEqual(self.state.threads["9922"]["nice"], 12)
        self.assertEqual(self.state.threads["9922"]["ioprio"], be6)

        # 4. Sibling 9923 spawned AFTER successful demotion MUST inherit leader's clean baseline!
        _make_fake_proc(self.proc, 9921, comm="retryapp", starttime=221, cgroup_rel=rel, tids=[9921, 9922, 9923])
        (cg_dir / "cgroup.threads").write_text("9921\n9922\n9923\n", encoding="utf-8")
        self.syscalls.fork_worker(9921, 9923)
        self.assertTrue(enf._apply_tier3_pid(9921, self.topo.ecore_uclamp_max))
        self.assertEqual(self.state.threads["9923"]["policy"], SCHED_NORMAL)
        self.assertEqual(self.state.threads["9923"]["nice"], 0)
        self.assertEqual(self.state.threads["9923"]["ioprio"], DEFAULT_IOPRIO_BE)

        # 5. Restoration: 9921 & 9923 -> NORMAL/0/BE4, while pre-first-success 9922 keeps BATCH/12/BE6!
        enf.restore_all()
        self.assertEqual(self.syscalls.attrs[9921].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.ioprios[9921], DEFAULT_IOPRIO_BE)
        self.assertEqual(self.syscalls.attrs[9922].sched_policy, SCHED_BATCH)
        self.assertEqual(self.syscalls.attrs[9922].sched_nice, 12)
        self.assertEqual(self.syscalls.ioprios[9922], be6)
        self.assertEqual(self.syscalls.attrs[9923].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.ioprios[9923], DEFAULT_IOPRIO_BE)

    def test_codex_r4_12_failed_retry_preserves_pending_only_crash_recovery_ownership(self):
        """R4-12: Aborting a failed retry restores prior pending_written & owned bits without losing recovery state."""
        from unittest import mock

        idle_io = ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)
        rel = "/user.slice/user-1000.slice/app.slice/app-r412.scope"
        _make_app_cgroup(self.cg, rel, [9931])
        _make_fake_proc(self.proc, 9931, comm="pendingio", starttime=231, cgroup_rel=rel)
        (self.proc / "9931" / "timerslack_ns").write_text("50000000\n", encoding="utf-8")
        # Live thread actually has IDLE ioprio + 50ms slack from pre-crash write that succeeded before crash!
        self.syscalls.init_thread(9931, policy=SCHED_NORMAL, nice=0, ioprio=idle_io)

        # Adopted pending-only crash-recovery record (NO "written" key, ONLY "pending_written")!
        self.state.threads["9931"] = {
            "tid": 9931,
            "pid": 9931,
            "starttime": 231,
            "pid_starttime": 231,
            "policy": SCHED_NORMAL,
            "nice": 0,
            "priority": 0,
            "flags": 0,
            "uclamp_min": 0,
            "uclamp_max": 1024,
            "ioprio": DEFAULT_IOPRIO_BE,
            "timerslack_ns": 50_000,
            "owned": ["ioprio", "timerslack_ns"],
            "pending_written": {"ioprio": idle_io, "timerslack_ns": 50_000_000},
        }
        self.state.dirty = True
        self.state.flush(force=True)

        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on", tier3_timerslack="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        enf.adopt_retained_state()

        # Startup restore fails AND renewed Tier-3 demotion (targeting IDLE + 100ms) ALSO fails!
        self.syscalls.fail_tids.add(9931)
        with mock.patch("aurora_qos.enforcer.write_proc_timerslack_ns", return_value=False):
            self.assertFalse(enf._restore_pid(9931))
            self.assertFalse(enf._apply_tier3_pid(9931, self.topo.ecore_uclamp_max, timerslack_ns=100_000_000))

        # Earlier pending-only ownership AND exact prior pending_written values MUST survive intact!
        rec = self.state.threads["9931"]
        self.assertIn("ioprio", rec["owned"])
        self.assertIn("timerslack_ns", rec["owned"])
        self.assertEqual(rec["pending_written"]["ioprio"], idle_io)
        self.assertEqual(rec["pending_written"]["timerslack_ns"], 50_000_000)

        # Once EPERM clears, restore_all() restores both IDLE -> BE/4 and 50ms -> 50us cleanly!
        self.syscalls.fail_tids.clear()
        enf.restore_all()
        self.assertEqual(self.syscalls.ioprios[9931], DEFAULT_IOPRIO_BE)
        self.assertEqual((self.proc / "9931" / "timerslack_ns").read_text().strip(), "50000")
        self.assertNotIn("9931", self.state.threads)

    def test_codex_r4_13_enforcer_and_recovery_reject_invalid_ioprio_encodings(self):
        """R4-13: Invalid/oversized ioprio baselines are retained on recovery and refused for new ownership."""
        from aurora_qos.syscalls import IOPRIO_CLASS_INVALID, IOPRIO_CLASS_SHIFT, IOPRIO_HINT_SHIFT

        rel = "/user.slice/user-1000.slice/app.slice/app-r413.scope"
        _make_app_cgroup(self.cg, rel, [9941, 9942])
        _make_fake_proc(self.proc, 9941, comm="badio", starttime=241, cgroup_rel=rel)
        _make_fake_proc(self.proc, 9942, comm="hintio", starttime=242, cgroup_rel=rel)

        oversized = (1 << 32) + DEFAULT_IOPRIO_BE
        invalid_cls = IOPRIO_CLASS_INVALID << IOPRIO_CLASS_SHIFT
        none_with_level = 3

        # 1. Live ioprio_get returning oversized/invalid encoding MUST NOT acquire new I/O ownership!
        self.syscalls.init_thread(9941, policy=SCHED_NORMAL, nice=0, ioprio=oversized)
        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        ok = enf._apply_tier3_pid(9941, self.topo.ecore_uclamp_max)
        self.assertFalse(ok)
        self.assertEqual(self.syscalls.ioprios[9941], oversized)
        if "9941" in self.state.threads:
            self.assertNotIn("ioprio", self.state.threads["9941"].get("owned", []))

        # 2. Owned record with oversized, invalid-class, NONE-with-level, or invalid written ioprio
        #    MUST be retained and reported by recover_state()!
        for bad_orig, bad_written in (
            (oversized, ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)),
            (invalid_cls, ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)),
            (none_with_level, ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)),
            (DEFAULT_IOPRIO_BE, oversized),
        ):
            p = self.base / f"state-r413-{bad_orig}-{bad_written}.json"
            s = StateStore(str(p))
            s.threads["9941"] = {
                "tid": 9941,
                "pid": 9941,
                "starttime": 241,
                "pid_starttime": 241,
                "policy": SCHED_NORMAL,
                "nice": 0,
                "priority": 0,
                "flags": 0,
                "uclamp_min": 0,
                "uclamp_max": 1024,
                "ioprio": bad_orig,
                "owned": ["ioprio"],
                "written": {"ioprio": bad_written},
            }
            s.dirty = True
            s.flush(force=True)
            res = recover_state(str(p), syscalls=self.syscalls, proc_root=str(self.proc), cgroup_root=str(self.cg))
            self.assertFalse(res.clean)
            self.assertEqual(res.retained_threads, 1)

        # 3. Valid ioprio WITH hint bits IS accepted, demoted, and restored preserving hint bits!
        hinted_be4 = (IOPRIO_CLASS_BE << IOPRIO_CLASS_SHIFT) | (5 << IOPRIO_HINT_SHIFT) | 4
        self.syscalls.init_thread(9942, policy=SCHED_NORMAL, nice=0, ioprio=hinted_be4)
        self.assertTrue(enf._apply_tier3_pid(9942, self.topo.ecore_uclamp_max))
        self.assertEqual(ioprio_prio_class(self.syscalls.ioprios[9942]), IOPRIO_CLASS_IDLE)
        self.assertTrue(enf._restore_pid(9942))
        self.assertEqual(self.syscalls.ioprios[9942], hinted_be4)

    def test_codex_r4_14_failed_inherited_inspection_blocks_boost_and_reconciles_partial_and_rt_siblings(self):
        """R4-14: Failed inherited inspection never falls through to boost, and partial-record RT sibling restores ioprio."""
        import builtins
        from unittest import mock

        idle_io = ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)

        # Case 1: New sibling inherits Tier-3 settings; first foreground timerslack inspection returns EIO.
        rel1 = "/user.slice/user-1000.slice/app.slice/app-r414a.scope"
        _make_app_cgroup(self.cg, rel1, [9951])
        _make_fake_proc(self.proc, 9951, comm="inh1", starttime=251, cgroup_rel=rel1, tids=[9951])
        (self.proc / "9951" / "timerslack_ns").write_text("50000\n", encoding="utf-8")
        self.syscalls.init_thread(9951, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        enf1 = QosEnforcer(
            QosConfig(tier3_thread_demotion="on", tier3_timerslack="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        snap1_hidden = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            windows=(WindowInfo("w1", 9951, "inh1", focused=False, visible=False),),
        )
        enf1.apply(snap1_hidden, PowerState("balanced", on_ac=False), now=0.0)
        enf1.apply(snap1_hidden, PowerState("balanced", on_ac=False), now=2.0)

        # Spawn sibling 9952 inheriting BATCH, nice 10, IDLE, 100ms timer slack (uclamp_max resets on fork!).
        _make_fake_proc(self.proc, 9951, comm="inh1", starttime=251, cgroup_rel=rel1, tids=[9951, 9952])
        (self.proc / "9952" / "timerslack_ns").write_text("100000000\n", encoding="utf-8")
        self.syscalls.fork_worker(9951, 9952)
        self.syscalls.attrs[9952].sched_flags |= SCHED_FLAG_RESET_ON_FORK

        snap1_focus = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            focused_pid=9951,
            windows=(WindowInfo("w1", 9951, "inh1", focused=True, visible=True),),
        )
        real_open = builtins.open
        slack_9952 = str(self.proc / "9952" / "timerslack_ns")

        def fail_9952_slack(path, *a, **kw):
            if str(path) == slack_9952:
                raise OSError(errno.EIO, "Input/output error")
            return real_open(path, *a, **kw)

        # First foreground promotion hits EIO reading 9952's timerslack_ns -> MUST NOT boost 9952 & MUST stay pending!
        with mock.patch("builtins.open", side_effect=fail_9952_slack):
            summary1 = enf1.apply(snap1_focus, PowerState("balanced", on_ac=True), now=3.0)
        self.assertEqual(summary1.tier1_pids, 0)
        self.assertEqual(self.syscalls.attrs[9952].sched_util_min, 0)
        self.assertIn(9951, enf1._pending_restore_pids)
        self.assertIn((9952, 251), enf1._pending_inherited_tids)

        # Second promotion (EIO cleared) MUST restore ALL inherited attrs on 9952 AND then apply foreground boost!
        summary2 = enf1.apply(snap1_focus, PowerState("balanced", on_ac=True), now=3.5)
        self.assertEqual(summary2.tier1_pids, 1)
        self.assertEqual(self.syscalls.attrs[9952].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[9952].sched_nice, 0)
        self.assertEqual(self.syscalls.attrs[9952].sched_util_max, 1024)
        self.assertEqual(self.syscalls.attrs[9952].sched_util_min, 256)
        self.assertEqual(self.syscalls.ioprios[9952], DEFAULT_IOPRIO_BE)
        self.assertEqual((self.proc / "9952" / "timerslack_ns").read_text().strip(), "50000")
        self.assertNotIn((9952, 251), enf1._pending_inherited_tids)

        # Case 2: Hidden sibling's inherited I/O inspection fails while sched+uclamp are recorded;
        #         sibling later elevates to SCHED_FIFO -> promotion MUST still restore IDLE -> BE/4!
        rel2 = "/user.slice/user-1000.slice/app.slice/app-r414b.scope"
        _make_app_cgroup(self.cg, rel2, [9955])
        _make_fake_proc(self.proc, 9955, comm="inh2", starttime=255, cgroup_rel=rel2, tids=[9955])
        self.syscalls.init_thread(9955, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        enf2 = QosEnforcer(
            QosConfig(tier3_thread_demotion="on"),
            self.topo,
            self.syscalls,
            StateStore(str(self.base / "state-r414b.json")),
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        snap2_hidden = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            windows=(WindowInfo("w2", 9955, "inh2", focused=False, visible=False),),
        )
        enf2.apply(snap2_hidden, PowerState("balanced", on_ac=False), now=10.0)
        enf2.apply(snap2_hidden, PowerState("balanced", on_ac=False), now=12.0)

        # Spawn hidden sibling 9956 inheriting Tier-3 settings (uclamp_max resets to 1024 under RESET_ON_FORK);
        # inject EIO on ioprio_get(9956) during Tier-3 pass so sched+uclamp get applied while ioprio stays pending!
        _make_fake_proc(self.proc, 9955, comm="inh2", starttime=255, cgroup_rel=rel2, tids=[9955, 9956])
        self.syscalls.fork_worker(9955, 9956)
        self.syscalls.fail_ioprio_get_tids.add(9956)
        enf2.apply(snap2_hidden, PowerState("balanced", on_ac=False), now=13.0)
        # Partial record exists with sched+uclamp owned (NOT ioprio), AND unresolved ioprio is tracked!
        self.assertIn("9956", enf2.state.threads)
        self.assertNotIn("ioprio", enf2.state.threads["9956"].get("owned", []))
        self.assertIn((9956, 255), enf2._pending_inherited_tids)

        # Sibling 9956 elevates itself to SCHED_FIFO prio 20!
        self.syscalls.attrs[9956].sched_policy = SCHED_FIFO
        self.syscalls.attrs[9956].sched_priority = 20

        snap2_focus = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            focused_pid=9955,
            windows=(WindowInfo("w2", 9955, "inh2", focused=True, visible=True),),
        )
        # While ioprio_get(9956) still fails with EIO, promotion MUST report incomplete & keep unresolved pending!
        summary_fail = enf2.apply(snap2_focus, PowerState("balanced", on_ac=True), now=14.0)
        self.assertEqual(summary_fail.tier1_pids, 0)
        self.assertEqual(self.syscalls.attrs[9956].sched_policy, SCHED_FIFO)
        self.assertEqual(self.syscalls.ioprios[9956], idle_io)
        self.assertIn((9956, 255), enf2._pending_inherited_tids)

        # Once ioprio_get(9956) recovers, promotion restores IDLE -> BE/4, keeps FIFO prio 20, and clears all state!
        self.syscalls.fail_ioprio_get_tids.clear()
        summary_ok = enf2.apply(snap2_focus, PowerState("balanced", on_ac=True), now=15.0)
        self.assertEqual(summary_ok.tier1_pids, 1)
        self.assertEqual(self.syscalls.attrs[9956].sched_policy, SCHED_FIFO)
        self.assertEqual(self.syscalls.attrs[9956].sched_priority, 20)
        self.assertEqual(self.syscalls.attrs[9956].sched_util_max, 1024)
        self.assertEqual(self.syscalls.ioprios[9956], DEFAULT_IOPRIO_BE)
        self.assertNotIn("9956", enf2.state.threads)
        self.assertNotIn((9956, 255), enf2._pending_inherited_tids)

    def test_codex_r4_15_partial_crash_recovery_and_independent_uclamp_reacquisition(self):
        """R4-15: Partial crash recovery prunes released written keys; uclamp_min & uclamp_max refresh independently."""
        from unittest import mock

        idle_io = ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)
        be6 = ioprio_prio_value(IOPRIO_CLASS_BE, 6)

        # Case 1: Partial crash recovery restores ioprio & timerslack while sched fails with EPERM.
        rel1 = "/user.slice/user-1000.slice/app.slice/app-r415a.scope"
        _make_app_cgroup(self.cg, rel1, [9961])
        _make_fake_proc(self.proc, 9961, comm="partrec", starttime=261, cgroup_rel=rel1)
        (self.proc / "9961" / "timerslack_ns").write_text("100000000\n", encoding="utf-8")
        self.syscalls.init_thread(
            9961,
            policy=SCHED_BATCH,
            nice=10,
            umax=self.topo.ecore_uclamp_max,
            ioprio=idle_io,
        )

        orig_attr = SchedAttr()
        orig_attr.sched_policy = SCHED_NORMAL
        orig_attr.sched_nice = 0
        orig_attr.sched_util_min = 0
        orig_attr.sched_util_max = 1024
        p1 = self.base / "state-r415a.json"
        s1 = StateStore(str(p1))
        s1.record_thread(
            9961,
            9961,
            starttime=261,
            attr=orig_attr,
            ioprio=DEFAULT_IOPRIO_BE,
            timerslack_ns=50_000,
            pid_starttime=261,
            owned=("sched", "uclamp", "ioprio", "timerslack_ns"),
            written={
                "policy": SCHED_BATCH,
                "nice": 10,
                "uclamp_max": self.topo.ecore_uclamp_max,
                "ioprio": idle_io,
                "timerslack_ns": 100_000_000,
            },
        )
        s1.flush(force=True)

        orig_sched_setattr = self.syscalls.sched_setattr

        def fail_sched_only(tid, attr):
            if tid == 9961:
                raise OSError(errno.EPERM, "Operation not permitted")
            return orig_sched_setattr(tid, attr)

        with mock.patch.object(self.syscalls, "sched_setattr", side_effect=fail_sched_only):
            res = recover_state(str(p1), syscalls=self.syscalls, proc_root=str(self.proc), cgroup_root=str(self.cg))
        self.assertFalse(res.clean)
        self.assertEqual(self.syscalls.ioprios[9961], DEFAULT_IOPRIO_BE)
        self.assertEqual((self.proc / "9961" / "timerslack_ns").read_text().strip(), "50000")

        reloaded = StateStore(str(p1))
        self.assertTrue(reloaded.load())
        rec = reloaded.threads["9961"]
        self.assertNotIn("ioprio", rec["owned"])
        self.assertNotIn("timerslack_ns", rec["owned"])
        self.assertNotIn("ioprio", rec.get("written", {}))
        self.assertNotIn("timerslack_ns", rec.get("written", {}))

        # App externally picks BE/6 and 200ms timer slack -> subsequent Tier-3 reacquisition MUST use those!
        self.syscalls.ioprios[9961] = be6
        (self.proc / "9961" / "timerslack_ns").write_text("200000000\n", encoding="utf-8")
        enf1 = QosEnforcer(
            QosConfig(tier3_thread_demotion="on", tier3_timerslack="on"),
            self.topo,
            self.syscalls,
            reloaded,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        enf1.adopt_retained_state()
        self.assertTrue(enf1._apply_tier3_pid(9961, self.topo.ecore_uclamp_max, timerslack_ns=100_000_000))
        self.assertEqual(reloaded.threads["9961"]["ioprio"], be6)
        self.assertEqual((self.proc / "9961" / "timerslack_ns").read_text().strip(), "200000000")

        # Final restore MUST restore BE/6 and preserve 200ms (NEVER stale BE/4 or 50us)!
        enf1.restore_all()
        self.assertEqual(self.syscalls.ioprios[9961], be6)
        self.assertEqual((self.proc / "9961" / "timerslack_ns").read_text().strip(), "200000000")
        self.assertEqual(self.syscalls.attrs[9961].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[9961].sched_nice, 0)

        # Case 2: Foreground promotion releases uclamp_max while retaining uclamp_min;
        #         app changes uclamp_max to 800 -> later Tier-3 cap MUST restore to 800 (NOT stale 1024)!
        rel2 = "/user.slice/user-1000.slice/app.slice/app-r415b.scope"
        _make_app_cgroup(self.cg, rel2, [9962])
        _make_fake_proc(self.proc, 9962, comm="uclampapp", starttime=262, cgroup_rel=rel2)
        self.syscalls.init_thread(9962, policy=SCHED_NORMAL, nice=0, flags=SCHED_FLAG_RESET_ON_FORK, umin=0, umax=1024, ioprio=DEFAULT_IOPRIO_BE)

        enf2 = QosEnforcer(
            QosConfig(),
            self.topo,
            self.syscalls,
            StateStore(str(self.base / "state-r415b.json")),
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        snap2_hidden = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            windows=(WindowInfo("w2", 9962, "uclampapp", focused=False, visible=False),),
        )
        snap2_focus = DesktopSnapshot(
            adapter="kwin",
            compositor_pid=500,
            compositor_name="kwin_wayland",
            has_visibility=True,
            focused_pid=9962,
            windows=(WindowInfo("w2", 9962, "uclampapp", focused=True, visible=True),),
        )

        # Cycle 1: Tier 3 caps uclamp_max=520, then Tier 1 restores uclamp_max=1024 & sets uclamp_min=256.
        enf2.apply(snap2_hidden, PowerState("balanced", on_ac=False), now=0.0)
        enf2.apply(snap2_hidden, PowerState("balanced", on_ac=False), now=2.0)
        self.assertEqual(self.syscalls.attrs[9962].sched_util_max, self.topo.ecore_uclamp_max)

        enf2.apply(snap2_focus, PowerState("balanced", on_ac=True), now=3.0)
        self.assertEqual(self.syscalls.attrs[9962].sched_util_min, 256)
        self.assertEqual(self.syscalls.attrs[9962].sched_util_max, 1024)

        # Application independently sets uclamp_max=800 while foreground!
        self.syscalls.attrs[9962].sched_util_max = 800

        # Cycle 2: Tier 3 caps uclamp_max=520 -> MUST capture 800 as the refreshed uclamp_max baseline!
        enf2.apply(snap2_hidden, PowerState("balanced", on_ac=False), now=5.0)
        enf2.apply(snap2_hidden, PowerState("balanced", on_ac=False), now=7.0)
        self.assertEqual(self.syscalls.attrs[9962].sched_util_max, self.topo.ecore_uclamp_max)
        self.assertEqual(enf2.state.threads["9962"]["uclamp_max"], 800)

        # Also verify the reverse: while hidden (uclamp_min released), app sets uclamp_min=100!
        self.syscalls.attrs[9962].sched_util_min = 100
        enf2.apply(snap2_focus, PowerState("balanced", on_ac=True), now=8.0)
        self.assertEqual(self.syscalls.attrs[9962].sched_util_max, 800)
        self.assertEqual(self.syscalls.attrs[9962].sched_util_min, 256)
        self.assertEqual(enf2.state.threads["9962"]["uclamp_min"], 100)

        # Final restore restores uclamp_min=100 and uclamp_max=800 (NOT stale 0 / 1024)!
        enf2.restore_all()
        self.assertEqual(self.syscalls.attrs[9962].sched_util_min, 100)
        self.assertEqual(self.syscalls.attrs[9962].sched_util_max, 800)

    def test_codex_r5_01_malformed_recovery_metadata_null_maps_unicode_key_nul_path_version_owned(self):
        """R5-01: Reject null written/pending maps/values, non-ASCII keys, NUL paths, bad version & unknown owned."""
        import json
        from aurora_qos.state import STATE_ERROR, STATE_LOADED, _restore_single_thread, inspect_expected_written_values

        be6 = ioprio_prio_value(IOPRIO_CLASS_BE, 6)
        rel = "/user.slice/user-1000.slice/app.slice/app-r501.scope"
        _make_app_cgroup(self.cg, rel, [9971])
        _make_fake_proc(self.proc, 9971, comm="r501app", starttime=271, cgroup_rel=rel)
        self.syscalls.init_thread(9971, policy=SCHED_NORMAL, nice=0, ioprio=be6)

        base_thread = {
            "tid": 9971,
            "pid": 9971,
            "starttime": 271,
            "policy": SCHED_NORMAL,
            "nice": 0,
            "priority": 0,
            "flags": 0,
            "uclamp_min": 0,
            "uclamp_max": 1024,
            "ioprio": DEFAULT_IOPRIO_BE,
            "owned": ["ioprio"],
        }
        malformed_cases = [
            {"version": 1, "threads": {"9971": {**base_thread, "written": None}}, "cgroups": {}},
            {"version": 1, "threads": {"9971": {**base_thread, "pending_written": None}}, "cgroups": {}},
            {"version": 1, "threads": {"9971": {**base_thread, "written": {"ioprio": None}}}, "cgroups": {}},
            {"version": 1, "threads": {"²": {"pid": 1, "starttime": 1, "owned": ["ioprio"]}}, "cgroups": {}},
            {"version": 1, "threads": {"01": {"tid": 1, "pid": 1, "starttime": 1}}, "cgroups": {}},
            {"version": 1, "threads": {}, "cgroups": {"/sys/fs/cgroup/bad\x00path": {"cpu.weight": "100"}}},
            {"version": 2, "threads": {}, "cgroups": {}},
            {"version": 1, "threads": {"9971": {**base_thread, "owned": ["unknown_attr"]}}, "cgroups": {}},
        ]
        for idx, payload in enumerate(malformed_cases):
            p = self.base / f"state-r501-{idx}.json"
            p.write_text(json.dumps(payload), encoding="utf-8")
            st = StateStore(str(p))
            self.assertEqual(st.load_status(), STATE_ERROR, f"case {idx} must be STATE_ERROR")
            res = recover_state(str(p), syscalls=self.syscalls, proc_root=str(self.proc), cgroup_root=str(self.cg))
            self.assertFalse(res.clean)
            self.assertTrue(res.load_failed)
            # Live BE/6 MUST NEVER be overwritten!
            self.assertEqual(self.syscalls.ioprios[9971], be6)

        # Defense in depth: in-memory null written map or null attribute value flagged invalid & never overwrites BE/6!
        for bad_entry in (
            {**base_thread, "written": None},
            {**base_thread, "written": {"ioprio": None}},
        ):
            _vals, has_bad = inspect_expected_written_values(bad_entry, "ioprio")
            self.assertTrue(has_bad)
            status = _restore_single_thread(9971, dict(bad_entry), self.syscalls, str(self.proc))
            self.assertTrue(status.startswith("error:"))
            self.assertEqual(self.syscalls.ioprios[9971], be6)

        # Top-level "compositor": null remains valid!
        ok_p = self.base / "state-r501-ok.json"
        ok_p.write_text(json.dumps({"version": 1, "threads": {}, "cgroups": {}, "compositor": None}), encoding="utf-8")
        self.assertEqual(StateStore(str(ok_p)).load_status(), STATE_LOADED)

    def test_codex_r5_02_failed_retry_preserves_pending_only_evidence_on_disk_across_crash(self):
        """R5-02: Replacing pending-only 50ms with 100ms persists BOTH values before write so crash recovery restores 50us."""
        from unittest import mock

        rel = "/user.slice/user-1000.slice/app.slice/app-r502.scope"
        _make_app_cgroup(self.cg, rel, [9972])
        _make_fake_proc(self.proc, 9972, comm="r502app", starttime=272, cgroup_rel=rel)
        (self.proc / "9972" / "timerslack_ns").write_text("50000000\n", encoding="utf-8")
        self.syscalls.init_thread(9972, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        p = self.base / "state-r502.json"
        s = StateStore(str(p))
        s.threads["9972"] = {
            "tid": 9972,
            "pid": 9972,
            "starttime": 272,
            "pid_starttime": 272,
            "uid": 1000,
            "policy": SCHED_NORMAL,
            "nice": 0,
            "priority": 0,
            "flags": 0,
            "uclamp_min": 0,
            "uclamp_max": 1024,
            "ioprio": DEFAULT_IOPRIO_BE,
            "timerslack_ns": 50_000,
            "owned": ["timerslack_ns"],
            "pending_written": {"timerslack_ns": 50_000_000},
        }
        s.dirty = True
        s.flush(force=True)

        enf = QosEnforcer(
            QosConfig(tier3_timerslack="on"),
            self.topo,
            self.syscalls,
            s,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        enf.adopt_retained_state()

        # Live inspection failure (EIO) while reconciling pending-only ownership MUST defer reacquisition!
        with mock.patch(
            "aurora_qos.enforcer.inspect_proc_timerslack_ns",
            return_value=("error", None),
        ):
            self.assertFalse(enf._apply_tier3_pid(9972, None, timerslack_ns=100_000_000))
        self.assertEqual(s.threads["9972"]["pending_written"]["timerslack_ns"], 50_000_000)

        # Capture disk state.json RIGHT inside failed write_proc_timerslack_ns (simulating crash BEFORE abort flush!).
        pre_crash_bytes: list[bytes] = []

        def fail_write_and_snapshot(_tid, _val, proc_root="/proc"):
            pre_crash_bytes.append(p.read_bytes())
            return False

        with mock.patch("aurora_qos.enforcer.write_proc_timerslack_ns", side_effect=fail_write_and_snapshot):
            self.assertFalse(enf._apply_tier3_pid(9972, None, timerslack_ns=100_000_000))
        self.assertEqual(len(pre_crash_bytes), 1)

        # Simulate crash immediately after the failed write (using the pre-mutation flushed file on disk):
        crash_p = self.base / "state-r502-crash.json"
        crash_p.write_bytes(pre_crash_bytes[0])
        res = recover_state(str(crash_p), syscalls=self.syscalls, proc_root=str(self.proc), cgroup_root=str(self.cg))
        self.assertTrue(res.clean)
        self.assertEqual((self.proc / "9972" / "timerslack_ns").read_text().strip(), "50000")
        self.assertFalse(crash_p.exists())

    def test_codex_r5_05_pending_inherited_persists_across_shutdown_and_recovers_independently(self):
        """R5-05: Unresolved inherited sibling persists in state.json across shutdown() and recovers via --recover."""
        from aurora_qos.adapters.base import CompositorAdapter
        from aurora_qos.daemon import QosDaemon, UserSession
        from aurora_qos.power import PowerMonitor

        idle_io = ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)
        rel = "/user.slice/user-1000.slice/app.slice/app-r505.scope"
        _make_app_cgroup(self.cg, rel, [9975])
        _make_fake_proc(self.proc, 9975, comm="r505parent", starttime=275, cgroup_rel=rel, tids=[9975])
        (self.proc / "9975" / "timerslack_ns").write_text("50000\n", encoding="utf-8")
        self.syscalls.init_thread(9975, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        snap_hidden = DesktopSnapshot(
            "kwin", 500, "kwin_wayland",
            windows=(WindowInfo("w1", 9975, "r505app", focused=False, visible=False),),
            has_visibility=True,
        )
        snap_focus = DesktopSnapshot(
            "kwin", 500, "kwin_wayland",
            focused_pid=9975,
            windows=(WindowInfo("w1", 9975, "r505app", focused=True, visible=True),),
            has_visibility=True,
        )
        snaps = [snap_hidden, snap_hidden, snap_focus]

        class _SeqAdapter(CompositorAdapter):
            name = "fake"
            has_visibility = True
            def connect(self) -> bool: return True
            def poll_events(self, timeout: float = 0.0) -> bool: return False
            def snapshot(self) -> DesktopSnapshot: return snaps.pop(0) if snaps else snap_focus
            def close(self) -> None: pass

        state_file = self.base / "state-r505.json"
        daemon = QosDaemon(
            QosConfig(compositor_rt="off", tier3_thread_demotion="on", tier3_timerslack="on"),
            state_path=str(state_file),
            status_path=str(self.base / "status-r505.json"),
            cpu_root=str(self.base / "no-cpu"),
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            syscalls=self.syscalls,
            power_monitor=PowerMonitor(profile_reader=lambda: "balanced", ac_reader=lambda: True),
            adapter=_SeqAdapter(),
            session=UserSession(1000, 1000, str(self.base), None, None),
            persist_state=True,
            write_status=False,
        )
        # Demote parent 9975 on AC (BATCH, nice 10, IDLE, 50ms slack).
        self.assertTrue(daemon.step(now=0.0))
        self.assertTrue(daemon.step(now=2.0))
        self.assertEqual((self.proc / "9975" / "timerslack_ns").read_text().strip(), "50000000")

        # Spawn sibling 9976 inheriting BATCH/10, IDLE, 50ms slack; inject persistent EIO on ioprio_get(9976)!
        _make_fake_proc(self.proc, 9975, comm="r505parent", starttime=275, cgroup_rel=rel, tids=[9975, 9976])
        (self.proc / "9976" / "timerslack_ns").write_text("50000000\n", encoding="utf-8")
        self.syscalls.fork_worker(9975, 9976)
        self.syscalls.fail_ioprio_get_tids.add(9976)

        # Promote: MUST immediately reconcile inspectable sched & timerslack while persisting pending ioprio!
        self.assertTrue(daemon.step(now=3.0))
        self.assertEqual(self.syscalls.attrs[9976].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[9976].sched_nice, 0)
        self.assertEqual((self.proc / "9976" / "timerslack_ns").read_text().strip(), "50000")
        self.assertEqual(self.syscalls.attrs[9976].sched_util_min, 0)
        self.assertIn("9976", daemon.state.pending_inherited)

        # Clean shutdown while EIO persists MUST NOT unlink state.json!
        daemon.shutdown()
        self.assertTrue(state_file.exists())
        disk = StateStore(str(state_file))
        self.assertTrue(disk.load())
        self.assertIn("9976", disk.pending_inherited)
        self.assertEqual(self.syscalls.ioprios[9976], idle_io)

        # Once EIO clears, --recover (recover_state) restores sibling 9976's IDLE -> BE/4 and deletes state.json!
        self.syscalls.fail_ioprio_get_tids.clear()
        res = recover_state(str(state_file), syscalls=self.syscalls, proc_root=str(self.proc), cgroup_root=str(self.cg))
        self.assertTrue(res.clean)
        self.assertEqual(self.syscalls.ioprios[9976], DEFAULT_IOPRIO_BE)
        self.assertFalse(state_file.exists())

    def test_codex_r5_06_timerslack_inheritance_preserved_across_ac_to_battery_target_change(self):
        """R5-06: Sibling inheriting 50ms AC slack is still restored to 50us after parent switches to 100ms battery."""
        rel = "/user.slice/user-1000.slice/app.slice/app-r506.scope"
        _make_app_cgroup(self.cg, rel, [9977])
        _make_fake_proc(self.proc, 9977, comm="r506app", starttime=277, cgroup_rel=rel, tids=[9977])
        (self.proc / "9977" / "timerslack_ns").write_text("50000\n", encoding="utf-8")
        self.syscalls.init_thread(9977, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        enf = QosEnforcer(
            QosConfig(tier3_timerslack="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        snap_hidden = DesktopSnapshot(
            "kwin", 500, "kwin_wayland",
            windows=(WindowInfo("w1", 9977, "r506app", focused=False, visible=False),),
            has_visibility=True,
        )
        # 1. AC demotion -> parent gets 50ms.
        enf.apply(snap_hidden, PowerState("balanced", on_ac=True), now=0.0)
        enf.apply(snap_hidden, PowerState("balanced", on_ac=True), now=2.0)
        self.assertEqual((self.proc / "9977" / "timerslack_ns").read_text().strip(), "50000000")

        # 2. Sibling 9978 spawns inheriting 50ms; battery demotion transitions parent to 100ms!
        _make_fake_proc(self.proc, 9977, comm="r506app", starttime=277, cgroup_rel=rel, tids=[9977, 9978])
        (self.proc / "9978" / "timerslack_ns").write_text("50000000\n", encoding="utf-8")
        self.syscalls.init_thread(9978, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=3.0)
        self.assertEqual((self.proc / "9977" / "timerslack_ns").read_text().strip(), "100000000")
        self.assertEqual((self.proc / "9978" / "timerslack_ns").read_text().strip(), "100000000")
        self.assertEqual(self.state.threads["9978"]["timerslack_ns"], 50_000)

        # 3. Also add a 3rd sibling 9979 that inherited 50ms and was never seen until restoration!
        _make_fake_proc(self.proc, 9977, comm="r506app", starttime=277, cgroup_rel=rel, tids=[9977, 9978, 9979])
        (self.proc / "9979" / "timerslack_ns").write_text("50000000\n", encoding="utf-8")
        self.syscalls.init_thread(9979, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        # 4. Restore: ALL three (9977, 9978, 9979) MUST return to 50us!
        enf.restore_all()
        for tid in (9977, 9978, 9979):
            self.assertEqual((self.proc / str(tid) / "timerslack_ns").read_text().strip(), "50000", tid)

    def test_codex_r5_07_session_switch_preserves_and_restores_previous_uid_ownership(self):
        """R5-07: Switching active desktop session from UID 1000 to UID 1001 still restores pending UID 1000 ownership."""
        rel_1000 = "/user.slice/user-1000.slice/app.slice/app-u1000.scope"
        rel_1001 = "/user.slice/user-1001.slice/app.slice/app-u1001.scope"
        _make_app_cgroup(self.cg, rel_1000, [9980])
        _make_app_cgroup(self.cg, rel_1001, [9981])
        _make_fake_proc(self.proc, 9980, comm="u1000app", starttime=280, cgroup_rel=rel_1000, uid=1000)
        _make_fake_proc(self.proc, 9981, comm="u1001app", starttime=281, cgroup_rel=rel_1001, uid=1001)
        self.syscalls.init_thread(9980, flags=SCHED_FLAG_RESET_ON_FORK, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)
        self.syscalls.init_thread(9981, flags=SCHED_FLAG_RESET_ON_FORK, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        enf = QosEnforcer(
            QosConfig(),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            session_uid=1000,
        )
        snap_1000 = DesktopSnapshot(
            "kwin", 500, "kwin_wayland",
            focused_pid=9980,
            windows=(WindowInfo("w1", 9980, "u1000app", focused=True, visible=True),),
            has_visibility=True,
        )
        enf.apply(snap_1000, PowerState("balanced", on_ac=True), now=1.0, session_uid=1000)
        self.assertEqual(self.syscalls.attrs[9980].sched_util_min, 256)
        self.assertEqual(self.state.threads["9980"]["uid"], 1000)

        # Transient EPERM during session teardown leaves 9980 pending!
        self.syscalls.fail_tids.add(9980)
        enf.restore_all()
        self.assertIn(9980, enf._pending_restore_pids)
        self.assertIn("9980", self.state.threads)
        self.assertEqual(self.syscalls.attrs[9980].sched_util_min, 256)

        # Session switches to UID 1001! Still failing EPERM -> MUST NOT discard UID 1000's record!
        enf.session_uid = 1001
        snap_1001 = DesktopSnapshot(
            "kwin", 501, "kwin_wayland",
            focused_pid=9981,
            windows=(WindowInfo("w2", 9981, "u1001app", focused=True, visible=True),),
            has_visibility=True,
        )
        enf.apply(snap_1001, PowerState("balanced", on_ac=True), now=2.0, session_uid=1001)
        self.assertIn("9980", self.state.threads)
        self.assertIn(9980, enf._pending_restore_pids)
        self.assertEqual(self.syscalls.attrs[9980].sched_util_min, 256)
        self.assertEqual(self.syscalls.attrs[9981].sched_util_min, 256)

        # Clear EPERM under UID 1001 -> old UID 1000 record is cleanly restored against its recorded UID 1000!
        self.syscalls.fail_tids.clear()
        enf.apply(snap_1001, PowerState("balanced", on_ac=True), now=3.0, session_uid=1001)
        self.assertEqual(self.syscalls.attrs[9980].sched_util_min, 0)
        self.assertNotIn("9980", self.state.threads)
        self.assertNotIn(9980, enf._pending_restore_pids)

    def test_codex_r5_08_cgroup_rt_protection_fails_closed_on_sched_getattr_errors(self):
        """R5-08: _cgroup_has_rt_member() fails closed on EIO/EACCES and continues only on ESRCH."""
        from unittest import mock

        rel = "/user.slice/user-1000.slice/app.slice/app-r508.scope"
        cg_dir = _make_app_cgroup(self.cg, rel, [9982])
        _make_fake_proc(self.proc, 9982, comm="r508app", starttime=282, cgroup_rel=rel)
        self.syscalls.init_thread(9982, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        enf = QosEnforcer(
            QosConfig(),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            session_uid=1000,
        )
        self.assertFalse(enf._cgroup_has_rt_member(str(cg_dir)))

        # EIO on sched_getattr MUST fail closed (True -> refuses to cap cgroup to E-cores)!
        orig_getattr = self.syscalls.sched_getattr

        def eio_getattr(tid):
            if tid == 9982:
                raise OSError(errno.EIO, "Input/output error")
            return orig_getattr(tid)

        with mock.patch.object(self.syscalls, "sched_getattr", side_effect=eio_getattr):
            self.assertTrue(enf._cgroup_has_rt_member(str(cg_dir)))
            enf._apply_tier3_cgroup(str(cg_dir), self.topo.ecore_uclamp_max)
        self.assertEqual((cg_dir / "cpu.uclamp.max").read_text().strip(), "max")

        # Confirmed disappearance (ESRCH) still returns False (safe).
        del self.syscalls.attrs[9982]
        self.assertFalse(enf._cgroup_has_rt_member(str(cg_dir)))

    def test_codex_r5_09_independent_uclamp_transitions_and_no_bogus_focus_removal_inference(self):
        """R5-09: Per-key uclamp continuity across Tier-3 transitions & no bogus Tier-1 sibling inference."""
        # 1. Max-only Tier-3 ownership -> remove cap while keeping sched demotion: MUST preserve app uclamp_min=222!
        rel1 = "/user.slice/user-1000.slice/app.slice/app-r509a.scope"
        _make_app_cgroup(self.cg, rel1, [9983])
        _make_fake_proc(self.proc, 9983, comm="r509a", starttime=283, cgroup_rel=rel1)
        self.syscalls.init_thread(9983, policy=SCHED_NORMAL, nice=0, flags=SCHED_FLAG_RESET_ON_FORK, umin=30, umax=960, ioprio=DEFAULT_IOPRIO_BE)

        enf1 = QosEnforcer(
            QosConfig(tier3_thread_demotion="on"),
            self.topo,
            self.syscalls,
            StateStore(str(self.base / "state-r509a.json")),
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        self.assertTrue(enf1._apply_tier3_pid(9983, self.topo.ecore_uclamp_max))
        self.assertEqual(self.syscalls.attrs[9983].sched_util_max, self.topo.ecore_uclamp_max)
        # App independently sets uclamp_min=222 while hidden!
        self.syscalls.attrs[9983].sched_util_min = 222
        # Remove cap (ecore_cap=None, still thread_demotion=True) -> MUST restore uclamp_max=960 & KEEP uclamp_min=222!
        self.assertTrue(enf1._apply_tier3_pid(9983, None))
        self.assertEqual(self.syscalls.attrs[9983].sched_util_max, 960)
        self.assertEqual(self.syscalls.attrs[9983].sched_util_min, 222)

        # 2. Min-only foreground ownership -> uncapped Tier 3: MUST preserve app uclamp_max=810!
        rel2 = "/user.slice/user-1000.slice/app.slice/app-r509b.scope"
        _make_app_cgroup(self.cg, rel2, [9984])
        _make_fake_proc(self.proc, 9984, comm="r509b", starttime=284, cgroup_rel=rel2)
        self.syscalls.init_thread(9984, policy=SCHED_NORMAL, nice=0, flags=SCHED_FLAG_RESET_ON_FORK, umin=30, umax=960, ioprio=DEFAULT_IOPRIO_BE)

        enf2 = QosEnforcer(
            QosConfig(tier3_thread_demotion="on"),
            self.topo,
            self.syscalls,
            StateStore(str(self.base / "state-r509b.json")),
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        self.assertTrue(enf2._apply_tier1_pid(9984, PowerState("balanced", on_ac=True)))
        self.assertEqual(self.syscalls.attrs[9984].sched_util_min, 256)
        # App independently changes uclamp_max to 810 while foreground!
        self.syscalls.attrs[9984].sched_util_max = 810
        # Transition to uncapped Tier 3 -> MUST restore uclamp_min=30 & KEEP uclamp_max=810!
        self.assertTrue(enf2._apply_tier3_pid(9984, None))
        self.assertEqual(self.syscalls.attrs[9984].sched_util_min, 30)
        self.assertEqual(self.syscalls.attrs[9984].sched_util_max, 810)

        # 3. Unrecorded sibling at focus removal with (256, 800) MUST NOT be overwritten with parent baseline (30, 960)!
        rel3 = "/user.slice/user-1000.slice/app.slice/app-r509c.scope"
        _make_app_cgroup(self.cg, rel3, [9985])
        _make_fake_proc(self.proc, 9985, comm="r509c", starttime=285, cgroup_rel=rel3, tids=[9985])
        self.syscalls.init_thread(9985, policy=SCHED_NORMAL, nice=0, flags=SCHED_FLAG_RESET_ON_FORK, umin=30, umax=960, ioprio=DEFAULT_IOPRIO_BE)

        enf3 = QosEnforcer(
            QosConfig(),
            self.topo,
            self.syscalls,
            StateStore(str(self.base / "state-r509c.json")),
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            session_uid=1000,
        )
        self.assertTrue(enf3._apply_tier1_pid(9985, PowerState("balanced", on_ac=True)))
        self.assertEqual(self.syscalls.attrs[9985].sched_util_min, 256)
        # Unrecorded sibling 9986 independently has uclamp_min=256, uclamp_max=800!
        _make_fake_proc(self.proc, 9985, comm="r509c", starttime=285, cgroup_rel=rel3, tids=[9985, 9986])
        self.syscalls.init_thread(9986, policy=SCHED_NORMAL, nice=0, umin=256, umax=800, ioprio=DEFAULT_IOPRIO_BE)
        self.assertTrue(enf3._restore_pid(9985))
        self.assertEqual(self.syscalls.attrs[9985].sched_util_min, 30)
        self.assertEqual(self.syscalls.attrs[9986].sched_util_min, 256)
        self.assertEqual(self.syscalls.attrs[9986].sched_util_max, 800)

    def test_codex_r5_10_uclamp_validate_preserves_stricter_ceiling_and_falls_back_on_einval(self):
        """R5-10: Never submit uclamp_min > uclamp_max; preserve stricter app ceiling & fall back on EINVAL."""
        from aurora_qos.syscalls import SCHED_FLAG_UTIL_CLAMP_MAX, SCHED_FLAG_UTIL_CLAMP_MIN

        class _ValidatingSyscalls(FakeSyscalls):
            def sched_setattr(self, tid: int, attr: SchedAttr) -> None:
                if tid in self.attrs:
                    cur = self.attrs[tid]
                    eff_min = (
                        (0 if attr.sched_util_min == UCLAMP_RESET else attr.sched_util_min)
                        if (attr.sched_flags & SCHED_FLAG_UTIL_CLAMP_MIN)
                        else cur.sched_util_min
                    )
                    eff_max = (
                        (1024 if attr.sched_util_max == UCLAMP_RESET else attr.sched_util_max)
                        if (attr.sched_flags & SCHED_FLAG_UTIL_CLAMP_MAX)
                        else cur.sched_util_max
                    )
                    if eff_min > eff_max:
                        raise OSError(errno.EINVAL, "Invalid uclamp_min > uclamp_max")
                return super().sched_setattr(tid, attr)

        vsys = _ValidatingSyscalls()
        rel = "/user.slice/user-1000.slice/app.slice/app-r510.scope"
        _make_app_cgroup(self.cg, rel, [9987, 9988])
        _make_fake_proc(self.proc, 9987, comm="r510a", starttime=287, cgroup_rel=rel)
        _make_fake_proc(self.proc, 9988, comm="r510b", starttime=288, cgroup_rel=rel)

        # 1. Pre-existing saved record with orig uclamp_max=128 and Tier-3 uclamp_max=500 -> foreground promotion
        #    on AC (wants min=256) MUST NOT submit (256, 128) -> EINVAL; MUST restore uclamp_max=128 cleanly!
        vsys.init_thread(9987, policy=SCHED_NORMAL, nice=0, umin=0, umax=500, ioprio=DEFAULT_IOPRIO_BE)
        st = StateStore(str(self.base / "state-r510.json"))
        st.threads["9987"] = {
            "tid": 9987,
            "pid": 9987,
            "starttime": 287,
            "pid_starttime": 287,
            "uid": 1000,
            "policy": SCHED_NORMAL,
            "nice": 0,
            "priority": 0,
            "flags": 0,
            "uclamp_min": 0,
            "uclamp_max": 128,
            "ioprio": None,
            "owned": ["uclamp"],
            "written": {"uclamp_max": 500, "flags": 1},
        }
        enf = QosEnforcer(
            QosConfig(),
            self.topo,
            vsys,
            st,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        self.assertTrue(enf._apply_tier1_pid(9987, PowerState("balanced", on_ac=True)))
        self.assertEqual(vsys.attrs[9987].sched_util_max, 128)
        self.assertLessEqual(vsys.attrs[9987].sched_util_min, 128)

        # 2. Thread with stricter ceiling uclamp_max=128 under Tier 3 (ecore_cap=520): NEVER raise to 520!
        vsys.init_thread(9988, policy=SCHED_NORMAL, nice=0, umin=0, umax=128, ioprio=DEFAULT_IOPRIO_BE)
        self.assertTrue(enf._apply_tier3_pid(9988, self.topo.ecore_uclamp_max))
        self.assertEqual(vsys.attrs[9988].sched_util_max, 128)

        # 3. Concurrent EINVAL on combined Tier-1 restore+boost falls back immediately to restoration-only!
        from unittest import mock
        _make_fake_proc(self.proc, 9988, comm="r510b", starttime=288, cgroup_rel=rel)
        vsys.init_thread(9988, flags=SCHED_FLAG_RESET_ON_FORK, policy=SCHED_NORMAL, nice=0, umin=0, umax=500, ioprio=DEFAULT_IOPRIO_BE)
        st.threads["9988"] = {
            "tid": 9988,
            "pid": 9988,
            "starttime": 288,
            "pid_starttime": 288,
            "uid": 1000,
            "policy": SCHED_NORMAL,
            "nice": 0,
            "priority": 0,
            "flags": SCHED_FLAG_RESET_ON_FORK,
            "uclamp_min": 0,
            "uclamp_max": 1024,
            "ioprio": None,
            "owned": ["uclamp"],
            "written": {"uclamp_max": 500, "flags": 1},
        }
        orig_set = vsys.sched_setattr
        call_count = [0]

        def einval_on_boost_only(tid, attr):
            if tid == 9988:
                call_count[0] += 1
                if attr.sched_flags & SCHED_FLAG_UTIL_CLAMP_MIN:
                    raise OSError(errno.EINVAL, "Concurrent ceiling shrunk")
            return orig_set(tid, attr)

        with mock.patch.object(vsys, "sched_setattr", side_effect=einval_on_boost_only):
            self.assertTrue(enf._apply_tier1_pid(9988, PowerState("balanced", on_ac=True)))
        self.assertEqual(call_count[0], 2)
        self.assertEqual(vsys.attrs[9988].sched_util_max, 1024)
        self.assertEqual(vsys.attrs[9988].sched_util_min, 0)
        self.assertNotIn("9988", st.threads)

    def test_codex_r5_13_indeterminate_cgroup_attr_lookup_never_caches_success(self):
        """R5-13: EACCES on cgroup attr lookup never masquerades as absence or caches a successful Tier-1 key."""
        from unittest import mock

        rel = "/user.slice/user-1000.slice/app.slice/app-r513.scope"
        cg_dir = _make_app_cgroup(self.cg, rel, [9989])
        _make_fake_proc(self.proc, 9989, comm="r513app", starttime=289, cgroup_rel=rel)
        self.syscalls.init_thread(9989, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        enf = QosEnforcer(
            QosConfig(),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            session_uid=1000,
        )
        self.assertTrue(enf._apply_tier3_cgroup(str(cg_dir), None))
        self.assertEqual((cg_dir / "cpu.weight").read_text().strip(), "20")

        real_lstat = os.lstat
        cw_path = str(cg_dir / "cpu.weight")

        def eacces_lstat(path, *a, **kw):
            if str(path) == cw_path:
                raise OSError(errno.EACCES, "Permission denied")
            return real_lstat(path, *a, **kw)

        with mock.patch("aurora_qos.enforcer.os.lstat", side_effect=eacces_lstat):
            ok = enf._apply_tier1_cgroup(str(cg_dir), PowerState("balanced", on_ac=True))
        self.assertFalse(ok)
        self.assertNotIn(str(cg_dir), enf._applied_cg_state)
        self.assertEqual((cg_dir / "cpu.weight").read_text().strip(), "20")

        # Once EACCES clears, next Tier-1 pass runs (not suppressed by cache!) and raises cpu.weight to 200!
        self.assertTrue(enf._apply_tier1_cgroup(str(cg_dir), PowerState("balanced", on_ac=True)))
        self.assertEqual((cg_dir / "cpu.weight").read_text().strip(), "200")

    def test_codex_r5_14_equal_cgroup_attr_not_recorded_as_owned_while_preserving_existing(self):
        """R5-14: _set_cgroup_attr checks equality before recording fresh ownership, preserving pre-existing records."""
        rel = "/user.slice/user-1000.slice/app.slice/app-r514.scope"
        cg_dir = _make_app_cgroup(self.cg, rel, [9990])
        (cg_dir / "cpu.weight").write_text("200\n", encoding="utf-8")

        enf = QosEnforcer(
            QosConfig(),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            session_uid=1000,
        )
        # 1. Attribute already equals target "200" with no prior ownership -> MUST NOT record ownership!
        self.assertTrue(enf._set_cgroup_attr(str(cg_dir), "cpu.weight", "200"))
        self.assertIsNone(self.state.get_cgroup_original(str(cg_dir), "cpu.weight"))
        # External change to "150" followed by restore_all() MUST leave "150" untouched!
        (cg_dir / "cpu.weight").write_text("150\n", encoding="utf-8")
        enf.restore_all()
        self.assertEqual((cg_dir / "cpu.weight").read_text().strip(), "150")

        # 2. Pre-existing ownership ("150" -> "200") followed by repeat write ("200") preserves original "150"!
        self.assertTrue(enf._set_cgroup_attr(str(cg_dir), "cpu.weight", "200"))
        self.assertEqual(self.state.get_cgroup_original(str(cg_dir), "cpu.weight"), "150")
        self.assertTrue(enf._set_cgroup_attr(str(cg_dir), "cpu.weight", "200"))
        self.assertEqual(self.state.get_cgroup_original(str(cg_dir), "cpu.weight"), "150")
        enf.restore_all()
        self.assertEqual((cg_dir / "cpu.weight").read_text().strip(), "150")

    def test_codex_r5_15_same_pass_exclusion_refresh_after_failed_sched_before_ioprio(self):
        """R5-15: Sibling appearing after failed sched_setattr and before first successful ioprio_set is excluded."""
        from unittest import mock

        idle_io = ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)
        rel = "/user.slice/user-1000.slice/app.slice/app-r515.scope"
        cg_dir = _make_app_cgroup(self.cg, rel, [9991])
        _make_fake_proc(self.proc, 9991, comm="r515app", starttime=291, cgroup_rel=rel, tids=[9991])
        self.syscalls.init_thread(9991, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )

        # Fail leader's sched_setattr AND spawn sibling 9992 with its OWN IDLE ioprio right before ioprio_set runs!
        def fail_sched_and_spawn_sibling(tid, _attr):
            if tid == 9991:
                _make_fake_proc(self.proc, 9991, comm="r515app", starttime=291, cgroup_rel=rel, tids=[9991, 9992])
                (cg_dir / "cgroup.threads").write_text("9991\n9992\n", encoding="utf-8")
                self.syscalls.init_thread(9992, policy=SCHED_NORMAL, nice=0, ioprio=idle_io)
                raise OSError(errno.EPERM, "Operation not permitted")

        with mock.patch.object(self.syscalls, "sched_setattr", side_effect=fail_sched_and_spawn_sibling):
            enf._apply_tier3_pid(9991, self.topo.ecore_uclamp_max)

        # Leader's ioprio_set succeeded AFTER refreshing exclusions -> 9992 MUST be in pre_tids & keep IDLE!
        self.assertEqual(self.syscalls.ioprios[9991], idle_io)
        self.assertIn((9992, 291), enf._pid_pre_tier3_tids[(9991, 291)])

        enf.restore_all()
        self.assertEqual(self.syscalls.ioprios[9991], DEFAULT_IOPRIO_BE)
        self.assertEqual(self.syscalls.ioprios[9992], idle_io)

    def test_codex_r5_16_invalid_live_ioprio_retained_as_indeterminate_error(self):
        """R5-16: Invalid live ioprio_get() (e.g. 65536) retains ownership instead of discarding the record."""
        idle_io = ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)
        rel = "/user.slice/user-1000.slice/app.slice/app-r516.scope"
        _make_app_cgroup(self.cg, rel, [9993])
        _make_fake_proc(self.proc, 9993, comm="r516app", starttime=293, cgroup_rel=rel)
        # Live ioprio_get returns invalid 65536 (0x10000)!
        self.syscalls.init_thread(9993, policy=SCHED_NORMAL, nice=0, ioprio=0x10000)

        p = self.base / "state-r516.json"
        s = StateStore(str(p))
        s.threads["9993"] = {
            "tid": 9993,
            "pid": 9993,
            "starttime": 293,
            "pid_starttime": 293,
            "uid": 1000,
            "policy": SCHED_NORMAL,
            "nice": 0,
            "priority": 0,
            "flags": 0,
            "uclamp_min": 0,
            "uclamp_max": 1024,
            "ioprio": DEFAULT_IOPRIO_BE,
            "owned": ["ioprio"],
            "written": {"ioprio": idle_io},
        }
        s.dirty = True
        s.flush(force=True)

        # 1. Crash recovery MUST retain record & report clean=False!
        res = recover_state(str(p), syscalls=self.syscalls, proc_root=str(self.proc), cgroup_root=str(self.cg))
        self.assertFalse(res.clean)
        self.assertEqual(res.retained_threads, 1)
        self.assertTrue(p.exists())

        # 2. Live _restore_owned_ioprio MUST return "error" and retain ownership!
        enf = QosEnforcer(
            QosConfig(),
            self.topo,
            self.syscalls,
            s,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            session_uid=1000,
        )
        self.assertEqual(enf._restore_owned_ioprio(9993, s.threads["9993"]), "error")
        self.assertIn("ioprio", s.threads["9993"]["owned"])

    def test_codex_r5_17_pending_unrecorded_tid_cleaned_after_leader_exit_or_reuse(self):
        """R5-17: Pending unrecorded sibling is cleaned up on confirmed exit or TID reuse even after leader exits."""
        import shutil

        idle_io = ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)
        rel = "/user.slice/user-1000.slice/app.slice/app-r517.scope"
        _make_app_cgroup(self.cg, rel, [9994])
        _make_fake_proc(self.proc, 9994, comm="r517lead", starttime=294, cgroup_rel=rel, tids=[9994, 9995])
        self.syscalls.init_thread(9994, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)
        self.syscalls.fork_worker(9994, 9995)

        enf = QosEnforcer(
            QosConfig(),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            session_uid=1000,
        )
        base = {
            "policy": SCHED_NORMAL,
            "nice": 0,
            "priority": 0,
            "flags": 0,
            "uclamp_min": 0,
            "uclamp_max": 1024,
            "ioprio": DEFAULT_IOPRIO_BE,
            "pid_starttime": 294,
            "uid": 1000,
        }
        enf._record_pending_inherited(9994, 9995, 294, base, {"ioprio": idle_io}, pid_starttime=294, uid=1000)
        self.assertIn((9995, 294), enf._pending_inherited_tids)
        self.assertIn("9995", self.state.pending_inherited)

        # Case A: Both leader 9994 and pending sibling 9995 exit -> single _restore_pid(9994) cleans up completely!
        shutil.rmtree(self.proc / "9994")
        shutil.rmtree(self.proc / "9995")
        self.assertTrue(enf._restore_pid(9994))
        self.assertNotIn((9995, 294), enf._pending_inherited_tids)
        self.assertNotIn("9995", self.state.pending_inherited)
        self.assertNotIn(9994, enf._pending_restore_pids)

        # Case B: Leader exited, pending sibling TID 9995 reused with a DIFFERENT starttime (999) -> cleaned up!
        enf._record_pending_inherited(9994, 9995, 294, base, {"ioprio": idle_io}, pid_starttime=294, uid=1000)
        _make_fake_proc(self.proc, 9995, comm="reused", starttime=999, cgroup_rel=rel, tids=[9995])
        self.assertTrue(enf._restore_pid(9994))
        self.assertNotIn((9995, 294), enf._pending_inherited_tids)
        self.assertNotIn("9995", self.state.pending_inherited)
        self.assertNotIn(9994, enf._pending_restore_pids)

    def test_codex_r6_04_inherited_50ms_timerslack_survives_battery_transition_crash(self):
        """R6-04: Newly observed sibling inheriting 50ms persists BOTH written=50ms & pending=100ms before write."""
        from unittest import mock

        rel = "/user.slice/user-1000.slice/app.slice/app-r604.scope"
        _make_app_cgroup(self.cg, rel, [10001])
        _make_fake_proc(self.proc, 10001, comm="r604app", starttime=301, cgroup_rel=rel, tids=[10001])
        (self.proc / "10001" / "timerslack_ns").write_text("50000\n", encoding="utf-8")
        self.syscalls.init_thread(10001, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        p = self.base / "state-r604.json"
        s = StateStore(str(p))
        enf = QosEnforcer(
            QosConfig(tier3_timerslack="on"),
            self.topo,
            self.syscalls,
            s,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        # 1. AC demotion -> leader gets 50ms.
        self.assertTrue(enf._apply_tier3_pid(10001, None, timerslack_ns=50_000_000))
        self.assertEqual((self.proc / "10001" / "timerslack_ns").read_text().strip(), "50000000")

        # 2. Sibling 10002 spawns inheriting 50ms; battery pass requests 100ms!
        _make_fake_proc(self.proc, 10001, comm="r604app", starttime=301, cgroup_rel=rel, tids=[10001, 10002])
        (self.proc / "10002" / "timerslack_ns").write_text("50000000\n", encoding="utf-8")
        self.syscalls.init_thread(10002, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        crashed_bytes: list[bytes] = []
        from aurora_qos.state import write_proc_timerslack_ns as real_write_ts

        def crash_before_sibling_write(tid, val, proc_root="/proc"):
            if tid == 10002:
                crashed_bytes.append(p.read_bytes())
                return False
            return real_write_ts(tid, val, proc_root=proc_root)

        with mock.patch("aurora_qos.enforcer.write_proc_timerslack_ns", side_effect=crash_before_sibling_write):
            enf._apply_tier3_pid(10001, None, timerslack_ns=100_000_000)

        self.assertEqual(len(crashed_bytes), 1)
        crash_file = self.base / "state-r604-crash.json"
        crash_file.write_bytes(crashed_bytes[0])
        disk = StateStore(str(crash_file))
        self.assertTrue(disk.load())
        self.assertEqual(disk.threads["10002"]["timerslack_ns"], 50_000)
        self.assertEqual(disk.threads["10002"]["written"]["timerslack_ns"], 50_000_000)
        self.assertEqual(disk.threads["10002"]["pending_written"]["timerslack_ns"], 100_000_000)

        # Crash recovery MUST restore BOTH leader AND sibling 10002 (still at 50ms!) back to 50us!
        res = recover_state(str(crash_file), syscalls=self.syscalls, proc_root=str(self.proc), cgroup_root=str(self.cg))
        self.assertTrue(res.clean)
        self.assertEqual((self.proc / "10002" / "timerslack_ns").read_text().strip(), "50000")

    def test_codex_r6_05_sched_getattr_eio_reconciles_readable_attrs_and_persists_pending_inherited(self):
        """R6-05: sched_getattr() EIO still restores readable ioprio/timerslack & persists sched_rules in pending_inherited."""
        from unittest import mock

        idle_io = ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)
        rel = "/user.slice/user-1000.slice/app.slice/app-r605.scope"
        _make_app_cgroup(self.cg, rel, [10003])
        _make_fake_proc(self.proc, 10003, comm="r605app", starttime=303, cgroup_rel=rel, tids=[10003])
        (self.proc / "10003" / "timerslack_ns").write_text("50000\n", encoding="utf-8")
        self.syscalls.init_thread(10003, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        p = self.base / "state-r605.json"
        s = StateStore(str(p))
        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on", tier3_timerslack="on"),
            self.topo,
            self.syscalls,
            s,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        self.assertTrue(enf._apply_tier3_pid(10003, None, timerslack_ns=50_000_000))

        # Spawn sibling 10004 inheriting BATCH/10, IDLE, 50ms; inject EIO on sched_getattr(10004)!
        _make_fake_proc(self.proc, 10003, comm="r605app", starttime=303, cgroup_rel=rel, tids=[10003, 10004])
        (self.proc / "10004" / "timerslack_ns").write_text("50000000\n", encoding="utf-8")
        self.syscalls.fork_worker(10003, 10004)

        orig_getattr = self.syscalls.sched_getattr

        def eio_10004(tid):
            if tid == 10004:
                raise OSError(errno.EIO, "Input/output error")
            return orig_getattr(tid)

        with mock.patch.object(self.syscalls, "sched_getattr", side_effect=eio_10004):
            self.assertFalse(enf._apply_tier1_pid(10003, PowerState("balanced", on_ac=True)))
            enf.restore_all()

        # Readable ioprio & timerslack MUST already be restored; unresolved sched MUST persist in pending_inherited!
        self.assertEqual(self.syscalls.ioprios[10004], DEFAULT_IOPRIO_BE)
        self.assertEqual((self.proc / "10004" / "timerslack_ns").read_text().strip(), "50000")
        self.assertIn("10004", s.pending_inherited)
        self.assertFalse(s.is_empty())
        s.flush(force=True)

        # Once EIO clears, recover_state() restores sibling 10004's BATCH/10 -> SCHED_NORMAL/0 and unlinks state!
        res = recover_state(str(p), syscalls=self.syscalls, proc_root=str(self.proc), cgroup_root=str(self.cg))
        self.assertTrue(res.clean)
        self.assertEqual(self.syscalls.attrs[10004].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[10004].sched_nice, 0)
        self.assertFalse(p.exists())

    def test_codex_r6_06_first_pid_observation_preserves_retained_pending_inherited_retry(self):
        """R6-06: First PID observation in _reconcile_retained_pid_records keeps pending_inherited scheduled."""
        idle_io = ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)
        rel = "/user.slice/user-1000.slice/app.slice/app-r606.scope"
        _make_app_cgroup(self.cg, rel, [10005])
        _make_fake_proc(self.proc, 10005, comm="r606app", starttime=305, cgroup_rel=rel, tids=[10005, 10006])
        self.syscalls.init_thread(10005, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)
        self.syscalls.init_thread(10006, policy=SCHED_NORMAL, nice=0, ioprio=idle_io)

        p = self.base / "state-r606.json"
        s = StateStore(str(p))
        s.record_pending_inherited(
            10006,
            10005,
            305,
            {"ioprio": DEFAULT_IOPRIO_BE, "uid": 1000},
            {"ioprio": idle_io},
            pid_starttime=305,
            uid=1000,
        )
        s.flush(force=True)

        enf = QosEnforcer(
            QosConfig(),
            self.topo,
            self.syscalls,
            s,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            session_uid=1000,
        )
        enf.adopt_retained_state()
        self.assertIn(10005, enf._pending_restore_pids)

        # First neutral snapshot triggers _ensure_pid_generation -> _reconcile_retained_pid_records -> MUST restore 10006!
        snap_neutral = DesktopSnapshot(
            "kwin", 500, "kwin_wayland",
            windows=(WindowInfo("w1", 10005, "r606app", focused=False, visible=True),),
            has_visibility=True,
        )
        enf.apply(snap_neutral, PowerState("balanced", on_ac=True), now=1.0)
        self.assertEqual(self.syscalls.ioprios[10006], DEFAULT_IOPRIO_BE)
        self.assertNotIn("10006", s.pending_inherited)
        self.assertNotIn(10005, enf._pending_restore_pids)

    def test_codex_r6_07_cached_tier3_thread_becoming_fifo_invalidates_cache_and_restores_and_reapplies_on_cfs(self):
        """R6-07: Cached Tier-3 thread becoming SCHED_FIFO immediately lifts cap/IDLE/slack & reapplies when CFS returns."""
        idle_io = ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)
        rel = "/user.slice/user-1000.slice/app.slice/app-r607.scope"
        cg_dir = _make_app_cgroup(self.cg, rel, [10007])
        _make_fake_proc(self.proc, 10007, comm="r607app", starttime=307, cgroup_rel=rel, tids=[10007])
        (self.proc / "10007" / "timerslack_ns").write_text("50000\n", encoding="utf-8")
        self.syscalls.init_thread(10007, flags=SCHED_FLAG_RESET_ON_FORK, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on", tier3_timerslack="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        snap_hidden = DesktopSnapshot(
            "kwin", 500, "kwin_wayland",
            windows=(WindowInfo("w1", 10007, "r607app", focused=False, visible=False),),
            has_visibility=True,
        )
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=0.0)
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=2.0)
        self.assertEqual(self.syscalls.attrs[10007].sched_util_max, self.topo.ecore_uclamp_max)
        self.assertEqual(self.syscalls.ioprios[10007], idle_io)
        self.assertEqual((self.proc / "10007" / "timerslack_ns").read_text().strip(), "100000000")

        # Thread becomes SCHED_FIFO while tier & power stay IDENTICAL (cache hit path)!
        self.syscalls.attrs[10007].sched_policy = SCHED_FIFO
        self.syscalls.attrs[10007].sched_priority = 10
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=3.0)
        self.assertEqual(self.syscalls.attrs[10007].sched_policy, SCHED_FIFO)
        self.assertEqual(self.syscalls.attrs[10007].sched_priority, 10)
        self.assertEqual(self.syscalls.attrs[10007].sched_nice, 0)
        self.assertEqual(self.syscalls.attrs[10007].sched_util_max, 1024)
        self.assertEqual(self.syscalls.ioprios[10007], DEFAULT_IOPRIO_BE)
        self.assertEqual((self.proc / "10007" / "timerslack_ns").read_text().strip(), "50000")
        self.assertEqual((cg_dir / "cpu.uclamp.max").read_text().strip(), "max")

        # Thread later returns to SCHED_NORMAL -> cache MUST revalidate and reapply Tier 3!
        self.syscalls.attrs[10007].sched_policy = SCHED_NORMAL
        self.syscalls.attrs[10007].sched_priority = 0
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=4.0)
        self.assertEqual(self.syscalls.attrs[10007].sched_policy, SCHED_BATCH)
        self.assertEqual(self.syscalls.attrs[10007].sched_nice, 10)
        self.assertEqual(self.syscalls.attrs[10007].sched_util_max, self.topo.ecore_uclamp_max)
        self.assertEqual(self.syscalls.ioprios[10007], idle_io)

        self.assertEqual(self.syscalls.attrs[10007].sched_nice, 10)
        enf.apply(self._kwin_snapshot(10007, visible=True), PowerState("balanced", on_ac=False), now=5.0)
        self.assertEqual(self.syscalls.attrs[10007].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[10007].sched_nice, 0)
        enf.restore_all()
        self.assertEqual(self.syscalls.attrs[10007].sched_nice, 0)

    def test_codex_r6_08_repeated_tier3_relinquishes_independent_nice_ioprio_and_timerslack_changes(self):
        """R6-08: Repeated Tier-3 pass relinquishes app nice=16, ioprio=BE/6, timerslack=200ms changes."""
        be6 = ioprio_prio_value(IOPRIO_CLASS_BE, 6)
        rel = "/user.slice/user-1000.slice/app.slice/app-r608.scope"
        _make_app_cgroup(self.cg, rel, [10008])
        _make_fake_proc(self.proc, 10008, comm="r608app", starttime=308, cgroup_rel=rel, tids=[10008])
        (self.proc / "10008" / "timerslack_ns").write_text("50000\n", encoding="utf-8")
        self.syscalls.init_thread(10008, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on", tier3_timerslack="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        snap_hidden = DesktopSnapshot(
            "kwin", 500, "kwin_wayland",
            windows=(WindowInfo("w1", 10008, "r608app", focused=False, visible=False),),
            has_visibility=True,
        )
        # AC hidden pass: BATCH/10, IDLE, 50ms.
        enf.apply(snap_hidden, PowerState("balanced", on_ac=True), now=0.0)
        enf.apply(snap_hidden, PowerState("balanced", on_ac=True), now=2.0)

        self.assertEqual(self.syscalls.attrs[10008].sched_policy, SCHED_BATCH)
        self.assertEqual(self.syscalls.attrs[10008].sched_nice, 10)

        # App independently sets nice=16, ioprio=BE/6, timerslack=200ms while hidden!
        self.syscalls.attrs[10008].sched_nice = 16
        self.syscalls.ioprios[10008] = be6
        (self.proc / "10008" / "timerslack_ns").write_text("200000000\n", encoding="utf-8")

        # Battery transition triggers another Tier-3 pass (wants nice>=10, IDLE, 100ms):
        enf.apply(snap_hidden, PowerState("balanced", on_ac=False), now=3.0)
        # The new hidden pass retains BATCH and refreshes the application
        # baseline before reapplying IDLE for the remainder of Tier 3.
        self.assertEqual(self.syscalls.attrs[10008].sched_policy, SCHED_BATCH)
        self.assertEqual(self.syscalls.attrs[10008].sched_nice, 16)
        saved = self.state.threads["10008"]
        self.assertEqual((saved["policy"], saved["nice"], saved["ioprio"]), (SCHED_NORMAL, 16, be6))
        self.assertEqual(ioprio_prio_class(self.syscalls.ioprios[10008]), IOPRIO_CLASS_IDLE)
        self.assertEqual((self.proc / "10008" / "timerslack_ns").read_text().strip(), "200000000")

        # Lift Aurora's BATCH policy and preserve the application's nice, I/O and timer choices.
        enf.restore_all()
        self.assertEqual(self.syscalls.attrs[10008].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[10008].sched_nice, 16)
        self.assertEqual(self.syscalls.ioprios[10008], be6)
        self.assertEqual((self.proc / "10008" / "timerslack_ns").read_text().strip(), "200000000")

    def test_codex_r6_09_heterogeneous_worker_inheritance_preserves_worker_nice_and_unchanged_attrs(self):
        """R6-09: Sibling inheriting worker's SCHED_BATCH/14 restores to nice 14 (NOT leader's nice 0); unchanged IDLE not registered."""
        idle_io = ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)
        rel = "/user.slice/user-1000.slice/app.slice/app-r609.scope"
        _make_app_cgroup(self.cg, rel, [10009])
        _make_fake_proc(self.proc, 10009, comm="r609app", starttime=309, cgroup_rel=rel, tids=[10009, 10010])
        self.syscalls.init_thread(10009, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)
        self.syscalls.init_thread(10010, policy=SCHED_NORMAL, nice=14, ioprio=idle_io)

        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        self.assertTrue(enf._apply_tier3_pid(10009, None))
        self.assertEqual((self.syscalls.attrs[10009].sched_policy, self.syscalls.attrs[10009].sched_nice), (SCHED_BATCH, 10))
        self.assertEqual((self.syscalls.attrs[10010].sched_policy, self.syscalls.attrs[10010].sched_nice), (SCHED_BATCH, 14))
        # Worker 10010 originally had IDLE ioprio: must NOT own ioprio!
        self.assertNotIn("ioprio", self.state.threads["10010"].get("owned", []))

        # New sibling 10011 inherits worker 10010's SCHED_BATCH/14!
        _make_fake_proc(self.proc, 10009, comm="r609app", starttime=309, cgroup_rel=rel, tids=[10009, 10010, 10011])
        self.syscalls.init_thread(10011, policy=SCHED_BATCH, nice=14, ioprio=DEFAULT_IOPRIO_BE)

        enf.restore_all()
        self.assertEqual((self.syscalls.attrs[10009].sched_policy, self.syscalls.attrs[10009].sched_nice), (SCHED_NORMAL, 0))
        self.assertEqual((self.syscalls.attrs[10010].sched_policy, self.syscalls.attrs[10010].sched_nice), (SCHED_NORMAL, 14))
        self.assertEqual(self.syscalls.ioprios[10010], idle_io)
        # Sibling 10011 MUST restore to SCHED_NORMAL nice 14 (NOT leader's nice 0)!
        self.assertEqual((self.syscalls.attrs[10011].sched_policy, self.syscalls.attrs[10011].sched_nice), (SCHED_NORMAL, 14))

    def test_codex_r6_10_reset_on_fork_uclamp_max_never_treated_as_inheritable(self):
        """R6-10: Unrecorded sibling independently using uclamp_max == ecore_cap is NEVER overwritten on restore."""
        rel = "/user.slice/user-1000.slice/app.slice/app-r610.scope"
        _make_app_cgroup(self.cg, rel, [10012])
        _make_fake_proc(self.proc, 10012, comm="r610app", starttime=312, cgroup_rel=rel, tids=[10012])
        self.syscalls.init_thread(10012, policy=SCHED_NORMAL, nice=0, flags=SCHED_FLAG_RESET_ON_FORK, umin=0, umax=960, ioprio=DEFAULT_IOPRIO_BE)

        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        self.assertTrue(enf._apply_tier3_pid(10012, self.topo.ecore_uclamp_max))
        self.assertEqual(self.syscalls.attrs[10012].sched_util_max, self.topo.ecore_uclamp_max)

        # Sibling 10013 independently sets uclamp_max == ecore_uclamp_max!
        _make_fake_proc(self.proc, 10012, comm="r610app", starttime=312, cgroup_rel=rel, tids=[10012, 10013])
        self.syscalls.init_thread(
            10013, policy=SCHED_NORMAL, nice=0, umin=0, umax=self.topo.ecore_uclamp_max, ioprio=DEFAULT_IOPRIO_BE
        )
        enf.restore_all()
        self.assertEqual(self.syscalls.attrs[10012].sched_util_max, 960)
        self.assertEqual(self.syscalls.attrs[10013].sched_util_max, self.topo.ecore_uclamp_max)

    def test_codex_r6_11_canonical_string_ids_normalized_and_oversized_decimal_rejected_cleanly(self):
        """R6-11: Canonical string IDs normalize to int on load; 5000-digit key returns STATE_ERROR without ValueError."""
        import json
        from aurora_qos.state import STATE_ERROR, STATE_LOADED

        rel = "/user.slice/user-1000.slice/app.slice/app-r611.scope"
        _make_app_cgroup(self.cg, rel, [10014])
        _make_fake_proc(self.proc, 10014, comm="r611app", starttime=314, cgroup_rel=rel, tids=[10014, 10015])
        self.syscalls.init_thread(10014, policy=SCHED_NORMAL, nice=0, umin=0, ioprio=DEFAULT_IOPRIO_BE)
        self.syscalls.init_thread(10015, policy=SCHED_NORMAL, nice=0, umin=256, ioprio=DEFAULT_IOPRIO_BE)

        # 1. Oversized 5000-digit decimal key -> STATE_ERROR cleanly (no ValueError)!
        huge_key = "1" * 5000
        p_huge = self.base / "state-r611-huge.json"
        p_huge.write_text(json.dumps({"version": 1, "threads": {huge_key: {}}, "cgroups": {}}), encoding="utf-8")
        self.assertEqual(StateStore(str(p_huge)).load_status(), STATE_ERROR)

        # 2. Canonical string compositor & non-leader thread IDs normalize to ints and recover cleanly!
        p_str = self.base / "state-r611-str.json"
        p_str.write_text(
            json.dumps(
                {
                    "version": 1,
                    "threads": {
                        "10015": {
                            "tid": "10015",
                            "pid": "10014",
                            "uid": "1000",
                            "starttime": 314,
                            "policy": SCHED_NORMAL,
                            "nice": 0,
                            "priority": 0,
                            "flags": 0,
                            "uclamp_min": 0,
                            "uclamp_max": 1024,
                            "owned": ["uclamp"],
                            "written": {"uclamp_min": 256},
                        }
                    },
                    "cgroups": {},
                    "compositor": {
                        "pid": "10014",
                        "tid": "10014",
                        "starttime": 314,
                        "policy": SCHED_NORMAL,
                        "nice": 0,
                        "priority": 0,
                        "flags": 0,
                        "uclamp_min": 0,
                        "uclamp_max": 1024,
                        "exe": "/usr/bin/Hyprland",
                        "owned": ["sched"],
                        "written": {"policy": 2, "priority": 5},
                    },
                }
            ),
            encoding="utf-8",
        )
        st = StateStore(str(p_str))
        self.assertEqual(st.load_status(), STATE_LOADED)
        self.assertIs(type(st.threads["10015"]["pid"]), int)
        self.assertIs(type(st.threads["10015"]["uid"]), int)
        self.assertIs(type(st.compositor["tid"]), int)
        self.assertIs(type(st.compositor["pid"]), int)

        enf = QosEnforcer(QosConfig(), self.topo, self.syscalls, st, proc_root=str(self.proc), cgroup_root=str(self.cg), session_uid=1000)
        enf.adopt_retained_state()
        self.assertIn(10014, enf._pending_restore_pids)

        res = recover_state(str(p_str), syscalls=self.syscalls, proc_root=str(self.proc), cgroup_root=str(self.cg))
        self.assertTrue(res.clean)
        self.assertEqual(self.syscalls.attrs[10015].sched_util_min, 0)

    def test_codex_r6_12_list_valued_pending_rejected_in_load_and_in_memory_list_promotion_safe(self):
        """R6-12: load_status() rejects list-valued thread/compositor pending_written; in-memory promotion handles lists safely."""
        import json
        from aurora_qos.state import STATE_ERROR, STATE_LOADED

        p_thread_list = self.base / "state-r612-t.json"
        p_thread_list.write_text(
            json.dumps({"version": 1, "threads": {"1": {"pending_written": {"timerslack_ns": [50_000_000]}}}, "cgroups": {}}),
            encoding="utf-8",
        )
        self.assertEqual(StateStore(str(p_thread_list)).load_status(), STATE_ERROR)

        p_comp_list = self.base / "state-r612-c.json"
        p_comp_list.write_text(
            json.dumps({"version": 1, "threads": {}, "cgroups": {}, "compositor": {"pending_written": {"uclamp_min": [512]}}}),
            encoding="utf-8",
        )
        self.assertEqual(StateStore(str(p_comp_list)).load_status(), STATE_ERROR)

        # pending_inherited still allows historical lists!
        p_inh_list = self.base / "state-r612-inh.json"
        p_inh_list.write_text(
            json.dumps(
                {
                    "version": 1,
                    "threads": {},
                    "cgroups": {},
                    "pending_inherited": {
                        "1": {
                            "tid": 1,
                            "pid": 1,
                            "starttime": 1,
                            "baseline": {"timerslack_ns": 50_000},
                            "written": {"timerslack_ns": [50_000_000, 100_000_000]},
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        self.assertEqual(StateStore(str(p_inh_list)).load_status(), STATE_LOADED)

        # Defense in depth: in-memory list-valued pending_written promotes live-matched member cleanly!
        s = StateStore(str(self.base / "state-r612-mem.json"))
        s.threads["1"] = {"pending_written": {"timerslack_ns": [50_000_000, 75_000_000]}}
        s.promote_pending_to_written(1, ("timerslack_ns",), live_values={"timerslack_ns": 50_000_000})
        self.assertEqual(s.threads["1"]["written"]["timerslack_ns"], 50_000_000)

        s.compositor = {"pending_written": {"uclamp_min": [512, 256]}}
        s.promote_compositor_pending_to_written(("uclamp_min",), live_values={"uclamp_min": 512})
        self.assertEqual(s.compositor["written"]["uclamp_min"], 512)

    def test_codex_r6_14_tier3_fallbacks_restore_reset_on_fork_and_never_leave_fg_boost_stuck(self):
        """R6-14: Tier-3 fallbacks & incompatible caps preserve application RESET_ON_FORK and never leave fg uclamp_min=256 active."""
        from unittest import mock
        from aurora_qos.syscalls import SCHED_FLAG_RESET_ON_FORK, SCHED_FLAG_UTIL_CLAMP_MAX

        rel = "/user.slice/user-1000.slice/app.slice/app-r614.scope"
        _make_app_cgroup(self.cg, rel, [10016, 10017, 10018])
        _make_fake_proc(self.proc, 10016, comm="r614a", starttime=316, cgroup_rel=rel)
        _make_fake_proc(self.proc, 10017, comm="r614b", starttime=317, cgroup_rel=rel)
        _make_fake_proc(self.proc, 10018, comm="r614c", starttime=318, cgroup_rel=rel)

        # Case A: Foreground->hidden injected EINVAL restores uclamp_min=0 and preserves the application reset flag.
        self.syscalls.init_thread(10016, policy=SCHED_NORMAL, nice=0, umin=0, umax=1024, flags=SCHED_FLAG_RESET_ON_FORK, ioprio=DEFAULT_IOPRIO_BE)
        enf_a = QosEnforcer(QosConfig(), self.topo, self.syscalls, StateStore(str(self.base / "state-r614a.json")), proc_root=str(self.proc), cgroup_root=str(self.cg), foreground_busy_fn=lambda _: True, session_uid=1000)
        self.assertTrue(enf_a._apply_tier1_pid(10016, PowerState("balanced", on_ac=True)))
        self.assertEqual(self.syscalls.attrs[10016].sched_util_min, 256)
        self.assertEqual(self.syscalls.attrs[10016].sched_flags & SCHED_FLAG_RESET_ON_FORK, SCHED_FLAG_RESET_ON_FORK)

        orig_set = self.syscalls.sched_setattr

        def einval_on_umax(tid, attr):
            if tid == 10016 and (attr.sched_flags & SCHED_FLAG_UTIL_CLAMP_MAX):
                raise OSError(errno.EINVAL, "Cap rejected")
            return orig_set(tid, attr)

        with mock.patch.object(self.syscalls, "sched_setattr", side_effect=einval_on_umax):
            enf_a._apply_tier3_pid(10016, self.topo.ecore_uclamp_max)
        enf_a.restore_all()
        self.assertEqual(self.syscalls.attrs[10016].sched_util_min, 0)
        self.assertEqual(self.syscalls.attrs[10016].sched_flags & SCHED_FLAG_RESET_ON_FORK, SCHED_FLAG_RESET_ON_FORK)
        self.assertTrue(enf_a.state.is_empty())

        # Case B: App independently raises uclamp_min=600 (> ecore_cap) while hidden transition runs. Keep the application reset flag.
        self.syscalls.init_thread(10017, policy=SCHED_NORMAL, nice=0, umin=0, umax=1024, flags=SCHED_FLAG_RESET_ON_FORK, ioprio=DEFAULT_IOPRIO_BE)
        enf_b = QosEnforcer(QosConfig(), self.topo, self.syscalls, StateStore(str(self.base / "state-r614b.json")), proc_root=str(self.proc), cgroup_root=str(self.cg), foreground_busy_fn=lambda _: True, session_uid=1000)
        self.assertTrue(enf_b._apply_tier1_pid(10017, PowerState("balanced", on_ac=True)))
        self.syscalls.attrs[10017].sched_util_min = 600
        self.assertTrue(enf_b._apply_tier3_pid(10017, self.topo.ecore_uclamp_max))
        self.assertEqual(self.syscalls.attrs[10017].sched_util_min, 600)
        self.assertEqual(self.syscalls.attrs[10017].sched_flags & SCHED_FLAG_RESET_ON_FORK, SCHED_FLAG_RESET_ON_FORK)

        # Case C: Thread demotion enabled + combined EINVAL -> MUST NOT leave foreground uclamp_min=256 active!
        self.syscalls.init_thread(10018, policy=SCHED_NORMAL, nice=0, umin=0, umax=1024, flags=SCHED_FLAG_RESET_ON_FORK, ioprio=DEFAULT_IOPRIO_BE)
        enf_c = QosEnforcer(QosConfig(tier3_thread_demotion="on"), self.topo, self.syscalls, StateStore(str(self.base / "state-r614c.json")), proc_root=str(self.proc), cgroup_root=str(self.cg), foreground_busy_fn=lambda _: True, session_uid=1000)
        self.assertTrue(enf_c._apply_tier1_pid(10018, PowerState("balanced", on_ac=True)))

        def einval_on_umax_c(tid, attr):
            if tid == 10018 and (attr.sched_flags & SCHED_FLAG_UTIL_CLAMP_MAX):
                raise OSError(errno.EINVAL, "Combined cap rejected")
            return orig_set(tid, attr)

        with mock.patch.object(self.syscalls, "sched_setattr", side_effect=einval_on_umax_c):
            enf_c._apply_tier3_pid(10018, self.topo.ecore_uclamp_max)
        self.assertEqual(self.syscalls.attrs[10018].sched_util_min, 0)
        self.assertEqual(self.syscalls.attrs[10018].sched_policy, SCHED_BATCH)
        self.assertEqual(self.syscalls.attrs[10018].sched_nice, 10)

    def test_codex_r6_15_stronger_app_thread_and_cgroup_clamp_constraints_preserved(self):
        """R6-15: Never weaken stronger thread uclamp_min (200/400 vs 128) or raise stricter cgroup uclamp.max (12.50 vs 40.53)."""
        rel = "/user.slice/user-1000.slice/app.slice/app-r615.scope"
        cg_dir = _make_app_cgroup(self.cg, rel, [10019, 10020])
        _make_fake_proc(self.proc, 10019, comm="r615a", starttime=319, cgroup_rel=rel)
        _make_fake_proc(self.proc, 10020, comm="r615b", starttime=320, cgroup_rel=rel)

        enf = QosEnforcer(
            QosConfig(),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        # 1. Thread with orig uclamp_min=200 boosted on AC to 256 -> battery (wants 128) restores 200, NOT 128!
        self.syscalls.init_thread(10019, policy=SCHED_NORMAL, nice=0, flags=SCHED_FLAG_RESET_ON_FORK, umin=200, umax=1024, ioprio=DEFAULT_IOPRIO_BE)
        self.assertTrue(enf._apply_tier1_pid(10019, PowerState("balanced", on_ac=True)))
        self.assertEqual(self.syscalls.attrs[10019].sched_util_min, 256)
        self.assertTrue(enf._apply_tier1_pid(10019, PowerState("balanced", on_ac=False)))
        self.assertEqual(self.syscalls.attrs[10019].sched_util_min, 200)

        # 2. Thread independently raises uclamp_min=400 -> battery (wants 128) keeps 400!
        self.syscalls.init_thread(10020, policy=SCHED_NORMAL, nice=0, umin=0, umax=1024, ioprio=DEFAULT_IOPRIO_BE)
        self.assertTrue(enf._apply_tier1_pid(10020, PowerState("balanced", on_ac=True)))
        self.syscalls.attrs[10020].sched_util_min = 400
        self.assertTrue(enf._apply_tier1_pid(10020, PowerState("balanced", on_ac=False)))
        self.assertEqual(self.syscalls.attrs[10020].sched_util_min, 400)

        # 3. Cgroup with stricter cpu.uclamp.max=12.50 -> Tier 3 (wants 40.53) preserves 12.50!
        (cg_dir / "cpu.uclamp.max").write_text("12.50\n", encoding="utf-8")
        self.assertTrue(enf._apply_tier3_cgroup(str(cg_dir), self.topo.ecore_uclamp_max))
        self.assertEqual((cg_dir / "cpu.uclamp.max").read_text().strip(), "12.50")

        # 4. Cgroup with stronger cpu.uclamp.min=50.00 -> Tier 1 battery (wants 12.50) preserves 50.00!
        (cg_dir / "cpu.uclamp.min").write_text("50.00\n", encoding="utf-8")
        self.assertTrue(enf._apply_tier1_cgroup(str(cg_dir), PowerState("balanced", on_ac=False)))
        self.assertEqual((cg_dir / "cpu.uclamp.min").read_text().strip(), "50.00")

    def test_codex_r6_16_indeterminate_memory_low_read_never_caches_tier1_success(self):
        """R6-16: Ancestor memory.low EIO returns incomplete Tier-1, never caches success, and applies once cleared."""
        import builtins
        from unittest import mock

        user_slice = self.cg / "user.slice"
        user_1000 = user_slice / "user-1000.slice"
        app_slice = user_1000 / "app.slice"
        rel = "/user.slice/user-1000.slice/app.slice/app-r616.scope"
        cg_dir = _make_app_cgroup(self.cg, rel, [10021])
        for d in (user_slice, user_1000, app_slice):
            (d / "memory.low").write_text("536870912\n", encoding="utf-8")
        (cg_dir / "memory.low").write_text("0\n", encoding="utf-8")
        (cg_dir / "memory.current").write_text("209715200\n", encoding="utf-8")

        enf = QosEnforcer(
            QosConfig(memory_low=True),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            session_uid=1000,
        )
        real_open = builtins.open
        anc_ml = str(app_slice / "memory.low")

        def eio_ancestor_ml(path, *a, **kw):
            if str(path) == anc_ml:
                raise OSError(errno.EIO, "Input/output error")
            return real_open(path, *a, **kw)

        with mock.patch("builtins.open", side_effect=eio_ancestor_ml):
            self.assertFalse(enf._apply_tier1_cgroup(str(cg_dir), PowerState("balanced", on_ac=True)))
        self.assertNotIn(str(cg_dir), enf._applied_cg_state)
        self.assertEqual((cg_dir / "memory.low").read_text().strip(), "0")

        # Once EIO clears, repeated Tier-1 pass applies guarded 209715200!
        self.assertTrue(enf._apply_tier1_cgroup(str(cg_dir), PowerState("balanced", on_ac=True)))
        self.assertEqual((cg_dir / "memory.low").read_text().strip(), "209715200")

    def test_codex_r6_17_cgroup_restore_and_recover_preserve_external_changes_and_legacy_compat(self):
        """R6-17: External cgroup change (20 -> 175) is relinquished by BOTH live restore and recover_state; legacy strings still restore."""
        rel = "/user.slice/user-1000.slice/app.slice/app-r617.scope"
        cg_dir = _make_app_cgroup(self.cg, rel, [10022])
        (cg_dir / "cpu.weight").write_text("150\n", encoding="utf-8")

        p = self.base / "state-r617.json"
        s = StateStore(str(p))
        enf = QosEnforcer(
            QosConfig(),
            self.topo,
            self.syscalls,
            s,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            session_uid=1000,
        )
        # 1. Live restore relinquishes external change 20 -> 175 (never overwrites with 150)!
        self.assertTrue(enf._set_cgroup_attr(str(cg_dir), "cpu.weight", "20"))
        self.assertEqual((cg_dir / "cpu.weight").read_text().strip(), "20")
        (cg_dir / "cpu.weight").write_text("175\n", encoding="utf-8")
        enf.restore_all()
        self.assertEqual((cg_dir / "cpu.weight").read_text().strip(), "175")
        self.assertNotIn(str(cg_dir), s.cgroups)

        # 2. Crash recovery relinquishes external change 20 -> 175 too!
        (cg_dir / "cpu.weight").write_text("150\n", encoding="utf-8")
        self.assertTrue(enf._set_cgroup_attr(str(cg_dir), "cpu.weight", "20"))
        s.flush(force=True)
        (cg_dir / "cpu.weight").write_text("175\n", encoding="utf-8")
        res = recover_state(str(p), syscalls=self.syscalls, proc_root=str(self.proc), cgroup_root=str(self.cg))
        self.assertTrue(res.clean)
        self.assertEqual((cg_dir / "cpu.weight").read_text().strip(), "175")

        # 3. Legacy bare-string cgroup entry still restores unconditionally!
        (cg_dir / "cpu.weight").write_text("20\n", encoding="utf-8")
        p_leg = self.base / "state-r617-leg.json"
        s_leg = StateStore(str(p_leg))
        s_leg.cgroups[str(cg_dir)] = {"cpu.weight": "150"}
        s_leg.dirty = True
        s_leg.flush(force=True)
        res_leg = recover_state(str(p_leg), syscalls=self.syscalls, proc_root=str(self.proc), cgroup_root=str(self.cg))
        self.assertTrue(res_leg.clean)
        self.assertEqual((cg_dir / "cpu.weight").read_text().strip(), "150")

    def test_codex_r6_18_post_flush_exclusion_refresh_catches_sibling_spawned_during_flush(self):
        """R6-18: Sibling spawned DURING first persistence flush is captured by post-flush exclusion refresh before syscall."""
        from unittest import mock

        idle_io = ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)
        rel = "/user.slice/user-1000.slice/app.slice/app-r618.scope"
        cg_dir = _make_app_cgroup(self.cg, rel, [10023])
        _make_fake_proc(self.proc, 10023, comm="r618app", starttime=323, cgroup_rel=rel, tids=[10023])
        self.syscalls.init_thread(10023, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        p = self.base / "state-r618.json"
        s = StateStore(str(p))
        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on"),
            self.topo,
            self.syscalls,
            s,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
            persist_state=True,
        )
        orig_flush = s.flush
        spawned = [False]

        def flush_and_spawn(force: bool = False):
            res = orig_flush(force=force)
            if not spawned[0]:
                spawned[0] = True
                # Sibling 10024 appears DURING persistence flush with its OWN BATCH/10 + IDLE!
                _make_fake_proc(self.proc, 10023, comm="r618app", starttime=323, cgroup_rel=rel, tids=[10023, 10024])
                (cg_dir / "cgroup.threads").write_text("10023\n10024\n", encoding="utf-8")
                self.syscalls.init_thread(10024, policy=SCHED_BATCH, nice=10, ioprio=idle_io)
            return res

        with mock.patch.object(s, "flush", side_effect=flush_and_spawn):
            self.assertTrue(enf._apply_tier3_pid(10023, None))

        # Sibling 10024 MUST be in BOTH PID and cgroup pre-demotion exclusions!
        self.assertIn((10024, 323), enf._pid_pre_tier3_tids[(10023, 323)])
        self.assertIn((10024, 323), enf._cg_tier3_info[str(cg_dir)]["pre_tids"])

        enf.restore_all()
        self.assertEqual(self.syscalls.attrs[10023].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[10023].sched_nice, 0)
        self.assertEqual(self.syscalls.ioprios[10023], DEFAULT_IOPRIO_BE)
        # Sibling 10024 MUST keep its own BATCH/10 + IDLE!
        self.assertEqual(self.syscalls.attrs[10024].sched_policy, SCHED_BATCH)
        self.assertEqual(self.syscalls.attrs[10024].sched_nice, 10)
        self.assertEqual(self.syscalls.ioprios[10024], idle_io)

    def test_codex_r6_19_tier3_sweeps_exited_pending_inherited_tids_while_hidden(self):
        """R6-19: Exited hidden sibling's retained state.threads and pending_inherited entries are swept during Tier 3."""
        import shutil

        idle_io = ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)
        rel = "/user.slice/user-1000.slice/app.slice/app-r619.scope"
        _make_app_cgroup(self.cg, rel, [10025])
        _make_fake_proc(self.proc, 10025, comm="r619app", starttime=325, cgroup_rel=rel, tids=[10025])
        self.syscalls.init_thread(10025, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        self.assertTrue(enf._apply_tier3_pid(10025, None))

        # Spawn hidden sibling 10026; inject ioprio_get EIO so it gets partial thread record + pending_inherited!
        _make_fake_proc(self.proc, 10025, comm="r619app", starttime=325, cgroup_rel=rel, tids=[10025, 10026])
        self.syscalls.fork_worker(10025, 10026)
        self.syscalls.fail_ioprio_get_tids.add(10026)
        self.assertFalse(enf._apply_tier3_pid(10025, None))
        self.assertIn("10026", self.state.threads)
        self.assertIn("10026", self.state.pending_inherited)
        self.assertIn((10026, 325), enf._pending_inherited_tids)

        # Sibling 10026 exits while leader 10025 remains hidden!
        shutil.rmtree(self.proc / "10026")
        shutil.rmtree(self.proc / "10025" / "task" / "10026")
        self.syscalls.fail_ioprio_get_tids.clear()

        # Next Tier-3 pass MUST sweep exited 10026 from BOTH state.threads AND pending_inherited!
        self.assertTrue(enf._apply_tier3_pid(10025, None))
        self.assertNotIn("10026", self.state.threads)
        self.assertNotIn("10026", self.state.pending_inherited)
        self.assertNotIn((10026, 325), enf._pending_inherited_tids)

    def test_codex_r7_01_thread_becoming_fifo_during_flush_aborts_tier3_and_retry(self):
        """R7-01: Thread entering SCHED_FIFO during primary or EINVAL-retry persistence flush aborts without overwriting FIFO."""
        from unittest import mock
        from aurora_qos.syscalls import SCHED_FLAG_UTIL_CLAMP_MAX

        rel = "/user.slice/user-1000.slice/app.slice/app-r701.scope"
        _make_app_cgroup(self.cg, rel, [11001, 11002])
        _make_fake_proc(self.proc, 11001, comm="r701a", starttime=401, cgroup_rel=rel)
        _make_fake_proc(self.proc, 11002, comm="r701b", starttime=402, cgroup_rel=rel)
        self.syscalls.init_thread(11001, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)
        self.syscalls.init_thread(11002, flags=SCHED_FLAG_RESET_ON_FORK, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        # 1. Primary Tier-3 flush: thread 11001 becomes SCHED_FIFO/10 mid-flush -> MUST NOT overwrite with BATCH/10!
        p1 = self.base / "state-r701a.json"
        s1 = StateStore(str(p1))
        enf1 = QosEnforcer(
            QosConfig(tier3_thread_demotion="on"),
            self.topo,
            self.syscalls,
            s1,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
            persist_state=True,
        )
        orig_flush1 = s1.flush
        flipped1 = [False]

        def flush_flip_fifo1(force: bool = False):
            res = orig_flush1(force=force)
            if not flipped1[0]:
                flipped1[0] = True
                self.syscalls.attrs[11001].sched_policy = SCHED_FIFO
                self.syscalls.attrs[11001].sched_priority = 10
            return res

        with mock.patch.object(s1, "flush", side_effect=flush_flip_fifo1):
            enf1._apply_tier3_pid(11001, None)
        self.assertEqual(self.syscalls.attrs[11001].sched_policy, SCHED_FIFO)
        self.assertEqual(self.syscalls.attrs[11001].sched_priority, 10)
        self.assertNotIn("11001", s1.threads)

        # 2. Fallback EINVAL retry flush: thread 11002 becomes SCHED_FIFO/10 during tx_retry flush -> MUST NOT overwrite!
        p2 = self.base / "state-r701b.json"
        s2 = StateStore(str(p2))
        enf2 = QosEnforcer(
            QosConfig(tier3_thread_demotion="on"),
            self.topo,
            self.syscalls,
            s2,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
            persist_state=True,
        )
        orig_flush2 = s2.flush
        orig_set2 = self.syscalls.sched_setattr
        flush_count2 = [0]

        def flush_flip_on_retry(force: bool = False):
            res = orig_flush2(force=force)
            flush_count2[0] += 1
            # First flush = initial combined tx; second flush = abort; third flush = tx_retry!
            if flush_count2[0] == 3:
                self.syscalls.attrs[11002].sched_policy = SCHED_FIFO
                self.syscalls.attrs[11002].sched_priority = 10
            return res

        def einval_combined(tid, attr):
            if tid == 11002 and (attr.sched_flags & SCHED_FLAG_UTIL_CLAMP_MAX):
                raise OSError(errno.EINVAL, "Cap rejected")
            return orig_set2(tid, attr)

        with mock.patch.object(s2, "flush", side_effect=flush_flip_on_retry), \
             mock.patch.object(self.syscalls, "sched_setattr", side_effect=einval_combined):
            enf2._apply_tier3_pid(11002, self.topo.ecore_uclamp_max)
        self.assertEqual(self.syscalls.attrs[11002].sched_policy, SCHED_FIFO)
        self.assertEqual(self.syscalls.attrs[11002].sched_priority, 10)
        self.assertNotIn("11002", s2.threads)

    def test_codex_r7_04_crash_inside_first_ioprio_set_preserves_pending_inherited_sched_rules(self):
        """R7-04: Crash injected inside first ioprio_set preserves atomically persisted pending_inherited sched rules."""
        from unittest import mock

        idle_io = ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)
        rel = "/user.slice/user-1000.slice/app.slice/app-r704.scope"
        _make_app_cgroup(self.cg, rel, [11003])
        _make_fake_proc(self.proc, 11003, comm="r704app", starttime=403, cgroup_rel=rel, tids=[11003])
        (self.proc / "11003" / "timerslack_ns").write_text("50000\n", encoding="utf-8")
        self.syscalls.init_thread(11003, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        p = self.base / "state-r704.json"
        s = StateStore(str(p))
        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on", tier3_timerslack="on"),
            self.topo,
            self.syscalls,
            s,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
            persist_state=True,
        )
        self.assertTrue(enf._apply_tier3_pid(11003, None, timerslack_ns=50_000_000))

        # Spawn sibling 11004 inheriting BATCH/10, IDLE, 50ms.
        _make_fake_proc(self.proc, 11003, comm="r704app", starttime=403, cgroup_rel=rel, tids=[11003, 11004])
        (self.proc / "11004" / "timerslack_ns").write_text("50000000\n", encoding="utf-8")
        self.syscalls.fork_worker(11003, 11004)

        orig_get = self.syscalls.sched_getattr
        orig_ioset = self.syscalls.ioprio_set

        def eio_sched_11004(tid):
            if tid == 11004:
                raise OSError(errno.EIO, "sched_getattr EIO")
            return orig_get(tid)

        def crash_on_11004_ioset(tid, ioprio, who=IOPRIO_WHO_PROCESS):
            if tid == 11004:
                raise RuntimeError("simulated crash inside first ioprio_set")
            return orig_ioset(tid, ioprio, who)

        with mock.patch.object(self.syscalls, "sched_getattr", side_effect=eio_sched_11004), \
             mock.patch.object(self.syscalls, "ioprio_set", side_effect=crash_on_11004_ioset):
            with self.assertRaises(RuntimeError):
                enf._apply_tier1_pid(11003, PowerState("balanced", on_ac=True))

        # Recover from exact persisted image while sched_getattr(11004) STILL returns EIO -> clean MUST be False!
        with mock.patch.object(self.syscalls, "sched_getattr", side_effect=eio_sched_11004):
            res1 = recover_state(str(p), syscalls=self.syscalls, proc_root=str(self.proc), cgroup_root=str(self.cg))
        self.assertFalse(res1.clean)
        self.assertEqual(self.syscalls.ioprios[11004], DEFAULT_IOPRIO_BE)
        self.assertEqual((self.proc / "11004" / "timerslack_ns").read_text().strip(), "50000")
        self.assertEqual(self.syscalls.attrs[11004].sched_policy, SCHED_BATCH)
        self.assertEqual(self.syscalls.attrs[11004].sched_nice, 10)

        # Once EIO clears, second recovery MUST restore sibling 11004 to NORMAL/0 and report clean=True!
        res2 = recover_state(str(p), syscalls=self.syscalls, proc_root=str(self.proc), cgroup_root=str(self.cg))
        self.assertTrue(res2.clean)
        self.assertEqual(self.syscalls.attrs[11004].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[11004].sched_nice, 0)
        self.assertFalse(p.exists())

    def test_codex_r7_05_continuously_hidden_pid_reconciles_startup_pending_inherited_records(self):
        """R7-05: Continuously hidden PID reconciles startup retained pending_inherited records even with demotion/slack off."""
        import json

        idle_io = ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)
        rel = "/user.slice/user-1000.slice/app.slice/app-r705.scope"
        _make_app_cgroup(self.cg, rel, [11005])
        _make_fake_proc(self.proc, 11005, comm="r705app", starttime=405, cgroup_rel=rel, tids=[11005, 11006])
        (self.proc / "11005" / "timerslack_ns").write_text("50000\n", encoding="utf-8")
        (self.proc / "11006" / "timerslack_ns").write_text("50000000\n", encoding="utf-8")
        self.syscalls.init_thread(11005, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)
        self.syscalls.init_thread(11006, policy=SCHED_BATCH, nice=10, ioprio=idle_io)

        p = self.base / "state-r705.json"
        p.write_text(
            json.dumps(
                {
                    "version": 1,
                    "threads": {},
                    "cgroups": {},
                    "pending_inherited": {
                        "11006": {
                            "tid": 11006,
                            "pid": 11005,
                            "uid": 1000,
                            "starttime": 405,
                            "baseline": {"policy": SCHED_NORMAL, "nice": 0, "ioprio": DEFAULT_IOPRIO_BE, "timerslack_ns": 50_000},
                            "sched_rules": [{"written_policy": SCHED_BATCH, "written_nice": 10, "policy": SCHED_NORMAL, "nice": 0}],
                            "written": {
                                "ioprio": [idle_io],
                                "timerslack_ns": [50_000_000],
                            },
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        s = StateStore(str(p))
        self.assertTrue(s.load())
        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="off", tier3_timerslack="off"),
            self.topo,
            self.syscalls,
            s,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
            persist_state=True,
        )
        enf.adopt_retained_state()

        snap = DesktopSnapshot(
            adapter="hyprland",
            compositor_pid=500,
            compositor_name="Hyprland",
            has_visibility=True,
            focused_pid=None,
            windows=(WindowInfo("w1", 11005, "r705app", focused=False, visible=False),),
        )
        for now in (0.0, 2.0, 4.0, 10.0):
            enf.apply(snap, PowerState("balanced", on_ac=True), now=now)

        self.assertEqual(self.syscalls.attrs[11006].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[11006].sched_nice, 0)
        self.assertEqual(self.syscalls.ioprios[11006], DEFAULT_IOPRIO_BE)
        self.assertEqual((self.proc / "11006" / "timerslack_ns").read_text().strip(), "50000")
        self.assertNotIn("11006", s.pending_inherited)
        self.assertNotIn((11006, 405), enf._pending_inherited_tids)
        enf.restore_all()
        self.assertTrue(s.is_empty())

    def test_codex_r7_06_multi_baseline_timerslack_and_ioprio_rules_serialize_and_recover(self):
        """R7-06: Distinct unambiguous timerslack_rules & ioprio_rules serialize independently and recover cleanly."""
        import builtins
        from unittest import mock

        be6 = ioprio_prio_value(IOPRIO_CLASS_BE, 6)
        be7 = ioprio_prio_value(IOPRIO_CLASS_BE, 7)
        idle_io = ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)
        rel = "/user.slice/user-1000.slice/app.slice/app-r706.scope"
        _make_app_cgroup(self.cg, rel, [11007])
        _make_fake_proc(self.proc, 11007, comm="r706app", starttime=407, cgroup_rel=rel, tids=[11007, 11008])
        (self.proc / "11007" / "timerslack_ns").write_text("50000\n", encoding="utf-8")
        (self.proc / "11008" / "timerslack_ns").write_text("70000000\n", encoding="utf-8")
        self.syscalls.init_thread(11007, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)
        self.syscalls.init_thread(11008, policy=SCHED_NORMAL, nice=0, ioprio=be6)

        p = self.base / "state-r706.json"
        s = StateStore(str(p))
        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="off", tier3_timerslack="on"),
            self.topo,
            self.syscalls,
            s,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
            persist_state=True,
        )
        # AC pass writes 50ms on 11007 (baseline 50us); 11008 already 70ms (> 50ms) stays unchanged.
        self.assertTrue(enf._apply_tier3_pid(11007, None, timerslack_ns=50_000_000))
        # Let 11007 have independent 120ms before battery so 50ms->50us and 100ms->70ms are both unambiguous!
        (self.proc / "11007" / "timerslack_ns").write_text("120000000\n", encoding="utf-8")
        self.assertTrue(enf._apply_tier3_pid(11007, None, timerslack_ns=100_000_000))
        self.assertEqual((self.proc / "11008" / "timerslack_ns").read_text().strip(), "100000000")

        # Spawn sibling 11009 inheriting 100ms; inject EIO reading 11009/timerslack_ns during restore_all!
        _make_fake_proc(self.proc, 11007, comm="r706app", starttime=407, cgroup_rel=rel, tids=[11007, 11008, 11009])
        (self.proc / "11009" / "timerslack_ns").write_text("100000000\n", encoding="utf-8")
        self.syscalls.init_thread(11009, policy=SCHED_NORMAL, nice=0, ioprio=be6)

        real_open = builtins.open
        ts_11009 = str(self.proc / "11009" / "timerslack_ns")

        def eio_ts_11009(path, *a, **kw):
            if str(path) == ts_11009:
                raise OSError(errno.EIO, "timerslack EIO")
            return real_open(path, *a, **kw)

        with mock.patch("builtins.open", side_effect=eio_ts_11009):
            enf.restore_all()
        s.flush(force=True)

        # Persisted pending_inherited["11009"] MUST preserve BOTH unambiguous timerslack_rules!
        self.assertIn("11009", s.pending_inherited)
        ts_rules = s.pending_inherited["11009"].get("timerslack_rules", [])
        pairs = {(r["written_timerslack_ns"], r["timerslack_ns"]) for r in ts_rules}
        self.assertIn((50_000_000, 50_000), pairs)
        self.assertIn((100_000_000, 70_000_000), pairs)

        # Also verify multi-baseline ioprio_rules round-trip & recovery on StateStore!
        _make_fake_proc(self.proc, 11010, comm="r706io", starttime=410, cgroup_rel=rel)
        self.syscalls.init_thread(11010, policy=SCHED_NORMAL, nice=0, ioprio=be7)
        s.record_pending_inherited(
            11010,
            pid=11010,
            starttime=410,
            uid=1000,
            baseline={},
            written={},
            ioprio_rules=[
                {"written_ioprio": idle_io, "ioprio": DEFAULT_IOPRIO_BE},
                {"written_ioprio": be7, "ioprio": be6},
            ],
        )
        s.flush(force=True)

        res = recover_state(str(p), syscalls=self.syscalls, proc_root=str(self.proc), cgroup_root=str(self.cg))
        self.assertTrue(res.clean)
        self.assertEqual((self.proc / "11009" / "timerslack_ns").read_text().strip(), "70000000")
        self.assertEqual(self.syscalls.ioprios[11010], be6)

    def test_codex_r7_07_per_target_exclusions_and_immutable_pre_pass_evidence(self):
        """R7-07: Per-target exclusion freeze and immutable pre-pass evidence prevent false sibling ownership claims."""
        from unittest import mock

        # Case 1: Sibling spawned during first timerslack flush (after sched already succeeded) keeps independent 50ms slack!
        rel1 = "/user.slice/user-1000.slice/app.slice/app-r707a.scope"
        cg1 = _make_app_cgroup(self.cg, rel1, [11011])
        _make_fake_proc(self.proc, 11011, comm="r707a", starttime=411, cgroup_rel=rel1, tids=[11011])
        (self.proc / "11011" / "timerslack_ns").write_text("50000\n", encoding="utf-8")
        self.syscalls.init_thread(11011, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        p1 = self.base / "state-r707a.json"
        s1 = StateStore(str(p1))
        enf1 = QosEnforcer(
            QosConfig(tier3_thread_demotion="on", tier3_timerslack="on"),
            self.topo,
            self.syscalls,
            s1,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
            persist_state=True,
        )
        orig_flush1 = s1.flush
        spawned1 = [False]

        def spawn_during_slack_flush(force: bool = False):
            res = orig_flush1(force=force)
            # Trigger specifically when leader 11011 stages pending_written["timerslack_ns"]!
            t_ent = s1.threads.get("11011") or {}
            pw = t_ent.get("pending_written") or {}
            if not spawned1[0] and "timerslack_ns" in pw:
                spawned1[0] = True
                _make_fake_proc(self.proc, 11011, comm="r707a", starttime=411, cgroup_rel=rel1, tids=[11011, 11012])
                (cg1 / "cgroup.threads").write_text("11011\n11012\n", encoding="utf-8")
                (self.proc / "11012" / "timerslack_ns").write_text("50000000\n", encoding="utf-8")
                self.syscalls.fork_worker(11011, 11012)
            return res

        with mock.patch.object(s1, "flush", side_effect=spawn_during_slack_flush):
            self.assertTrue(enf1._apply_tier3_pid(11011, None, timerslack_ns=50_000_000))
        self.assertTrue(spawned1[0])
        enf1.restore_all()
        # Sibling 11012 inherited BATCH/10 (sched had already succeeded), so sched restores to NORMAL/0;
        # but 50ms timerslack predated leader's first timerslack write, so 50ms MUST be preserved!
        self.assertEqual(self.syscalls.attrs[11012].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[11012].sched_nice, 0)
        self.assertEqual((self.proc / "11012" / "timerslack_ns").read_text().strip(), "50000000")

        # Case 2: Sibling already using 100ms before leader's first battery write in the same pass keeps 100ms!
        rel2 = "/user.slice/user-1000.slice/app.slice/app-r707b.scope"
        _make_app_cgroup(self.cg, rel2, [11013])
        _make_fake_proc(self.proc, 11013, comm="r707b", starttime=413, cgroup_rel=rel2, tids=[11013, 11014])
        (self.proc / "11013" / "timerslack_ns").write_text("50000\n", encoding="utf-8")
        (self.proc / "11014" / "timerslack_ns").write_text("100000000\n", encoding="utf-8")
        self.syscalls.init_thread(11013, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)
        self.syscalls.init_thread(11014, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        enf2 = QosEnforcer(
            QosConfig(tier3_thread_demotion="off", tier3_timerslack="on"),
            self.topo,
            self.syscalls,
            StateStore(str(self.base / "state-r707b.json")),
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        # AC pass: leader 11013 -> 50ms; sibling 11014 already 100ms (unchanged, unrecorded).
        self.assertTrue(enf2._apply_tier3_pid(11013, None, timerslack_ns=50_000_000))
        # Battery pass: leader 11013 -> 100ms BEFORE sibling 11014 is processed in the same loop!
        self.assertTrue(enf2._apply_tier3_pid(11013, None, timerslack_ns=100_000_000))
        enf2.restore_all()
        self.assertEqual((self.proc / "11013" / "timerslack_ns").read_text().strip(), "50000")
        self.assertEqual((self.proc / "11014" / "timerslack_ns").read_text().strip(), "100000000")

    def test_codex_r7_08_relinquished_attr_not_reclaimed_by_historical_inheritance(self):
        """R7-08: Once an app independently changes a daemon-written attr back to a historical target, inheritance never reclaims it."""
        idle_io = ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)
        rel = "/user.slice/user-1000.slice/app.slice/app-r708.scope"
        _make_app_cgroup(self.cg, rel, [11015])
        _make_fake_proc(self.proc, 11015, comm="r708app", starttime=415, cgroup_rel=rel, tids=[11015])
        (self.proc / "11015" / "timerslack_ns").write_text("50000\n", encoding="utf-8")
        self.syscalls.init_thread(11015, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on", tier3_timerslack="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        # AC pass: leader 11015 -> BATCH/10, IDLE, 50ms.
        self.assertTrue(enf._apply_tier3_pid(11015, None, timerslack_ns=50_000_000))

        # Spawn sibling 11016 inheriting 50ms (and BATCH/10, IDLE).
        _make_fake_proc(self.proc, 11015, comm="r708app", starttime=415, cgroup_rel=rel, tids=[11015, 11016])
        (self.proc / "11016" / "timerslack_ns").write_text("50000000\n", encoding="utf-8")
        self.syscalls.fork_worker(11015, 11016)

        # Battery pass: Aurora recognizes 11016's inherited 50ms and updates it to 100ms (preserving 50us baseline).
        self.assertTrue(enf._apply_tier3_pid(11015, None, timerslack_ns=100_000_000))
        self.assertEqual((self.proc / "11016" / "timerslack_ns").read_text().strip(), "100000000")

        # App independently changes sibling 11016's timerslack back to 50ms (historical target!).
        (self.proc / "11016" / "timerslack_ns").write_text("50000000\n", encoding="utf-8")
        # Repeated Tier-3 pass on AC (target 50ms) relinquishes 100ms and MUST NOT reclaim 50ms from historical evidence!
        self.assertTrue(enf._apply_tier3_pid(11015, None, timerslack_ns=50_000_000))
        # Even if battery later raises 50ms -> 100ms, the verified baseline is now 50ms (NOT 50us)!
        self.assertTrue(enf._apply_tier3_pid(11015, None, timerslack_ns=100_000_000))
        self.assertEqual((self.proc / "11016" / "timerslack_ns").read_text().strip(), "100000000")

        enf.restore_all()
        self.assertEqual((self.proc / "11016" / "timerslack_ns").read_text().strip(), "50000000")
        self.assertEqual((self.proc / "11015" / "timerslack_ns").read_text().strip(), "50000")

    def test_codex_r7_09_worker_unchanged_idle_not_overwritten_by_leader_evidence(self):
        """R7-09: Worker's legitimate unchanged IDLE is preserved on worker's sibling while leader's sibling restores BE/4."""
        idle_io = ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)
        rel = "/user.slice/user-1000.slice/app.slice/app-r709.scope"
        _make_app_cgroup(self.cg, rel, [11017])
        _make_fake_proc(self.proc, 11017, comm="r709app", starttime=417, cgroup_rel=rel, tids=[11017, 11018])
        # Leader starts NORMAL/0 + BE/4; Worker starts NORMAL/14 + intentional IDLE!
        self.syscalls.init_thread(11017, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)
        self.syscalls.init_thread(11018, policy=SCHED_NORMAL, nice=14, ioprio=idle_io)

        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        self.assertTrue(enf._apply_tier3_pid(11017, None))
        self.assertEqual(self.syscalls.attrs[11017].sched_policy, SCHED_BATCH)
        self.assertEqual(self.syscalls.attrs[11017].sched_nice, 10)
        self.assertEqual(self.syscalls.ioprios[11017], idle_io)
        self.assertEqual(self.syscalls.attrs[11018].sched_policy, SCHED_BATCH)
        self.assertEqual(self.syscalls.attrs[11018].sched_nice, 14)
        self.assertEqual(self.syscalls.ioprios[11018], idle_io)

        # Spawn 11019 from worker (BATCH/14, IDLE) AND 11020 from leader (BATCH/10, IDLE)!
        _make_fake_proc(self.proc, 11017, comm="r709app", starttime=417, cgroup_rel=rel, tids=[11017, 11018, 11019, 11020])
        self.syscalls.fork_worker(11018, 11019)
        self.syscalls.fork_worker(11017, 11020)

        enf.restore_all()
        # Worker sibling 11019: sched restores to NORMAL/14, intentional IDLE MUST be preserved!
        self.assertEqual(self.syscalls.attrs[11019].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[11019].sched_nice, 14)
        self.assertEqual(self.syscalls.ioprios[11019], idle_io)
        # Leader sibling 11020: uniquely identified leader provenance -> BOTH NORMAL/0 AND BE/4 restored!
        self.assertEqual(self.syscalls.attrs[11020].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[11020].sched_nice, 0)
        self.assertEqual(self.syscalls.ioprios[11020], DEFAULT_IOPRIO_BE)

    def test_codex_r7_10_preexisting_child_outside_scope_and_same_tick_rejected_by_ppid_fallback(self):
        """R7-10: Pre-existing child outside parent scope and same-tick child are rejected by PPID fallback; post-write child restores."""
        idle_io = ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)
        rel_p = "/user.slice/user-1000.slice/app.slice/app-r710-parent.scope"
        rel_c = "/user.slice/user-1000.slice/app.slice/app-r710-child.scope"
        _make_app_cgroup(self.cg, rel_p, [11021])
        _make_app_cgroup(self.cg, rel_c, [11022, 11023, 11024])

        # Compute exact uptime tick using SC_CLK_TCK so starttime comparisons are deterministic!
        hz = int(os.sysconf("SC_CLK_TCK"))
        (self.proc / "uptime").write_text("5.00 5.00\n", encoding="utf-8")
        write_tick = int(5.0 * hz)

        # Parent (starttime=100) and pre-existing child 11022 (starttime=120) already exist before demotion!
        _make_fake_proc(self.proc, 11021, comm="r710parent", starttime=100, cgroup_rel=rel_p)
        _make_fake_proc(self.proc, 11022, comm="r710old", starttime=120, cgroup_rel=rel_c, ppid=11021)
        self.syscalls.init_thread(11021, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)
        self.syscalls.init_thread(11022, policy=SCHED_BATCH, nice=10, ioprio=idle_io)

        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        # Demote parent 11021 (child 11022 was never in any snapshot!)
        self.assertTrue(enf._apply_tier3_pid(11021, None))

        # Also create same-tick child 11023 (starttime == write_tick) and strictly post-write child 11024!
        _make_fake_proc(self.proc, 11023, comm="r710same", starttime=write_tick, cgroup_rel=rel_c, ppid=11021)
        _make_fake_proc(self.proc, 11024, comm="r710new", starttime=write_tick + 50, cgroup_rel=rel_c, ppid=11021)
        self.syscalls.init_thread(11023, policy=SCHED_BATCH, nice=10, ioprio=idle_io)
        self.syscalls.fork_worker(11021, 11024)

        # Promote all three children:
        self.assertTrue(enf._apply_tier1_pid(11022, PowerState("balanced", on_ac=True)))
        self.assertTrue(enf._apply_tier1_pid(11023, PowerState("balanced", on_ac=True)))
        self.assertTrue(enf._apply_tier1_pid(11024, PowerState("balanced", on_ac=True)))

        # Pre-existing 11022 and same-tick 11023 MUST keep their legitimate BATCH/10 + IDLE!
        self.assertEqual(self.syscalls.attrs[11022].sched_policy, SCHED_BATCH)
        self.assertEqual(self.syscalls.attrs[11022].sched_nice, 10)
        self.assertEqual(self.syscalls.ioprios[11022], idle_io)
        self.assertEqual(self.syscalls.attrs[11023].sched_policy, SCHED_BATCH)
        self.assertEqual(self.syscalls.attrs[11023].sched_nice, 10)
        self.assertEqual(self.syscalls.ioprios[11023], idle_io)
        # Strictly post-write child 11024 MUST be restored to NORMAL/0 + BE/4!
        self.assertEqual(self.syscalls.attrs[11024].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[11024].sched_nice, 0)
        self.assertEqual(self.syscalls.ioprios[11024], DEFAULT_IOPRIO_BE)

    def test_codex_r7_11_tier3_sched_only_einval_retry_preserves_existing_uclamp_max_ownership(self):
        """R7-11: Successful sched-only Tier-3 EINVAL retry preserves existing uclamp_max ownership and restores 1024."""
        from unittest import mock
        from aurora_qos.state import OWNED_UCLAMP_MAX
        from aurora_qos.syscalls import SCHED_FLAG_UTIL_CLAMP_MAX

        rel = "/user.slice/user-1000.slice/app.slice/app-r711.scope"
        _make_app_cgroup(self.cg, rel, [11025])
        _make_fake_proc(self.proc, 11025, comm="r711app", starttime=425, cgroup_rel=rel)
        self.syscalls.init_thread(11025, flags=SCHED_FLAG_RESET_ON_FORK, policy=SCHED_NORMAL, nice=0, umin=0, umax=1024, ioprio=DEFAULT_IOPRIO_BE)

        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="off"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        # Initial Tier 3 applies uclamp_max = 415.
        self.assertTrue(enf._apply_tier3_pid(11025, self.topo.ecore_uclamp_max))
        self.assertEqual(self.syscalls.attrs[11025].sched_util_max, self.topo.ecore_uclamp_max)
        self.assertIn(OWNED_UCLAMP_MAX, self.state.threads["11025"]["owned"])

        # Enable thread demotion and inject EINVAL whenever SCHED_FLAG_UTIL_CLAMP_MAX is requested!
        enf.config = QosConfig(tier3_thread_demotion="on")
        orig_set = self.syscalls.sched_setattr

        def einval_on_umax(tid, attr):
            if tid == 11025 and (attr.sched_flags & SCHED_FLAG_UTIL_CLAMP_MAX):
                raise OSError(errno.EINVAL, "Combined cap rejected")
            return orig_set(tid, attr)

        with mock.patch.object(self.syscalls, "sched_setattr", side_effect=einval_on_umax):
            enf._apply_tier3_pid(11025, self.topo.ecore_uclamp_max)

        # Sched-only retry succeeded (BATCH/10), uclamp_max stays 415, AND OWNED_UCLAMP_MAX MUST be preserved!
        self.assertEqual(self.syscalls.attrs[11025].sched_policy, SCHED_BATCH)
        self.assertEqual(self.syscalls.attrs[11025].sched_nice, 10)
        self.assertEqual(self.syscalls.attrs[11025].sched_util_max, self.topo.ecore_uclamp_max)
        self.assertIn(OWNED_UCLAMP_MAX, self.state.threads["11025"]["owned"])
        self.assertEqual(self.state.threads["11025"]["written"]["uclamp_max"], self.topo.ecore_uclamp_max)

        enf.restore_all()
        self.assertEqual(self.syscalls.attrs[11025].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[11025].sched_nice, 0)
        self.assertEqual(self.syscalls.attrs[11025].sched_util_max, 1024)
        self.assertTrue(self.state.is_empty())

    def test_codex_r7_12_relinquishing_fg_uclamp_min_never_overwrites_unowned_uclamp_max(self):
        """R7-12: App selecting (400, 600) after AC (256, 1024) boost keeps (400, 600) on battery switch (never raises max to 1024)."""
        from aurora_qos.state import OWNED_UCLAMP, OWNED_UCLAMP_MIN
        from aurora_qos.syscalls import SCHED_FLAG_RESET_ON_FORK

        rel = "/user.slice/user-1000.slice/app.slice/app-r712.scope"
        _make_app_cgroup(self.cg, rel, [11026])
        _make_fake_proc(self.proc, 11026, comm="r712app", starttime=426, cgroup_rel=rel)
        self.syscalls.init_thread(11026, policy=SCHED_NORMAL, nice=0, umin=0, umax=1024, flags=SCHED_FLAG_RESET_ON_FORK, ioprio=DEFAULT_IOPRIO_BE)

        enf = QosEnforcer(
            QosConfig(),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        self.assertTrue(enf._apply_tier1_pid(11026, PowerState("balanced", on_ac=True)))
        self.assertEqual(self.syscalls.attrs[11026].sched_util_min, 256)
        self.assertIn(OWNED_UCLAMP_MIN, self.state.threads["11026"]["owned"])
        self.assertNotIn(OWNED_UCLAMP, self.state.threads["11026"]["owned"])

        # App independently sets (400, 600).
        self.syscalls.attrs[11026].sched_util_min = 400
        self.syscalls.attrs[11026].sched_util_max = 600

        # Battery transition MUST relinquish uclamp_min AND restore RESET_ON_FORK=0 without touching uclamp_max=600!
        self.assertTrue(enf._apply_tier1_pid(11026, PowerState("balanced", on_ac=False)))
        self.assertEqual(self.syscalls.attrs[11026].sched_util_min, 400)
        self.assertEqual(self.syscalls.attrs[11026].sched_util_max, 600)
        self.assertEqual(self.syscalls.attrs[11026].sched_flags & SCHED_FLAG_RESET_ON_FORK, SCHED_FLAG_RESET_ON_FORK)
        self.assertTrue(self.state.is_empty())

    def test_codex_r7_15_sched_getattr_eio_still_restores_directly_owned_ioprio_and_timerslack(self):
        """R7-15: Directly recorded Tier-3 thread with sched_getattr EIO still restores owned ioprio & timerslack on focus."""
        from unittest import mock

        idle_io = ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)
        rel = "/user.slice/user-1000.slice/app.slice/app-r715.scope"
        _make_app_cgroup(self.cg, rel, [11027])
        _make_fake_proc(self.proc, 11027, comm="r715app", starttime=427, cgroup_rel=rel)
        (self.proc / "11027" / "timerslack_ns").write_text("50000\n", encoding="utf-8")
        self.syscalls.init_thread(11027, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on", tier3_timerslack="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        self.assertTrue(enf._apply_tier3_pid(11027, None, timerslack_ns=50_000_000))
        self.assertEqual(self.syscalls.attrs[11027].sched_policy, SCHED_BATCH)
        self.assertEqual(self.syscalls.attrs[11027].sched_nice, 10)
        self.assertEqual(self.syscalls.ioprios[11027], idle_io)
        self.assertEqual((self.proc / "11027" / "timerslack_ns").read_text().strip(), "50000000")

        orig_get = self.syscalls.sched_getattr

        def eio_11027(tid):
            if tid == 11027:
                raise OSError(errno.EIO, "sched_getattr EIO")
            return orig_get(tid)

        with mock.patch.object(self.syscalls, "sched_getattr", side_effect=eio_11027):
            self.assertFalse(enf._apply_tier1_pid(11027, PowerState("balanced", on_ac=True)))
        # Directly owned ioprio and timerslack MUST already be restored while sched stays pending!
        self.assertEqual(self.syscalls.ioprios[11027], DEFAULT_IOPRIO_BE)
        self.assertEqual((self.proc / "11027" / "timerslack_ns").read_text().strip(), "50000")
        self.assertIn("11027", self.state.threads)
        self.assertIn(11027, enf._pending_restore_pids)

        # Once EIO clears, retry finishes scheduler restoration!
        self.assertTrue(enf._apply_tier1_pid(11027, PowerState("balanced", on_ac=True)))
        self.assertEqual(self.syscalls.attrs[11027].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[11027].sched_nice, 0)

    def test_codex_r7_16_sched_idle_and_sched_ext_restore_cgroup_and_bg_slice_ecore_cap(self):
        """R7-16: Cached hidden thread entering SCHED_IDLE or SCHED_EXT restores cgroup & background.slice cpu.uclamp.max."""
        rel = "/user.slice/user-1000.slice/app.slice/app-r716.scope"
        cg_dir = _make_app_cgroup(self.cg, rel, [11028])
        bg_rel = "/user.slice/user-1000.slice/background.slice"
        bg_dir = _make_app_cgroup(self.cg, bg_rel, [11029])
        _make_fake_proc(self.proc, 11028, comm="r716app", starttime=428, cgroup_rel=rel)
        _make_fake_proc(self.proc, 11029, comm="r716bg", starttime=429, cgroup_rel=bg_rel)
        self.syscalls.init_thread(11028, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)
        self.syscalls.init_thread(11029, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        enf = QosEnforcer(
            QosConfig(background_slice_ecore_cap="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        # Apply & cache Tier-3 cgroup cap and background.slice cap.
        self.assertTrue(enf._apply_tier3_cgroup(str(cg_dir), self.topo.ecore_uclamp_max))
        self.assertTrue(enf.enforce_background_slice(str(bg_dir), power=PowerState("balanced", on_ac=True)))
        self.assertNotEqual((cg_dir / "cpu.uclamp.max").read_text().strip(), "max")
        self.assertNotEqual((bg_dir / "cpu.uclamp.max").read_text().strip(), "max")

        for prot_pol in (SCHED_IDLE, SCHED_EXT):
            self.syscalls.attrs[11028].sched_policy = prot_pol
            self.syscalls.attrs[11029].sched_policy = prot_pol
            self.assertTrue(enf._apply_tier3_cgroup(str(cg_dir), self.topo.ecore_uclamp_max))
            self.assertFalse(enf.enforce_background_slice(str(bg_dir), power=PowerState("balanced", on_ac=True)))
            self.assertEqual((cg_dir / "cpu.uclamp.max").read_text().strip(), "max")
            self.assertEqual((bg_dir / "cpu.uclamp.max").read_text().strip(), "max")

            # Returning to SCHED_NORMAL re-applies the caps cleanly.
            self.syscalls.attrs[11028].sched_policy = SCHED_NORMAL
            self.syscalls.attrs[11029].sched_policy = SCHED_NORMAL
            self.assertTrue(enf._apply_tier3_cgroup(str(cg_dir), self.topo.ecore_uclamp_max))
            self.assertTrue(enf.enforce_background_slice(str(bg_dir), power=PowerState("balanced", on_ac=True)))
            self.assertNotEqual((cg_dir / "cpu.uclamp.max").read_text().strip(), "max")
            self.assertNotEqual((bg_dir / "cpu.uclamp.max").read_text().strip(), "max")

    def test_codex_r7_17_reset_on_fork_ownership_preserved_independently_of_clamps_and_uclamp_support(self):
        """R7-17: Relinquishing uclamp_max still restores owned RESET_ON_FORK, even when uclamp_supported=False."""
        from aurora_qos.state import OWNED_RESET_ON_FORK, OWNED_UCLAMP_MAX
        from aurora_qos.syscalls import SCHED_FLAG_RESET_ON_FORK

        rel = "/user.slice/user-1000.slice/app.slice/app-r717.scope"
        _make_app_cgroup(self.cg, rel, [11030, 11031])
        _make_fake_proc(self.proc, 11030, comm="r717a", starttime=430, cgroup_rel=rel)
        _make_fake_proc(self.proc, 11031, comm="r717b", starttime=431, cgroup_rel=rel)

        # Part A: Capped thread independently lowers ceiling 415 -> 210; next pass relinquishes uclamp_max & restores flags=0!
        self.syscalls.init_thread(11030, policy=SCHED_NORMAL, nice=0, umin=0, umax=1024, flags=SCHED_FLAG_RESET_ON_FORK, ioprio=DEFAULT_IOPRIO_BE)
        enf = QosEnforcer(
            QosConfig(),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        self.assertTrue(enf._apply_tier3_pid(11030, self.topo.ecore_uclamp_max))
        self.assertEqual(self.syscalls.attrs[11030].sched_util_max, self.topo.ecore_uclamp_max)
        self.assertEqual(self.syscalls.attrs[11030].sched_flags & SCHED_FLAG_RESET_ON_FORK, SCHED_FLAG_RESET_ON_FORK)
        # Earlier releases could have installed this flag. Model the old
        # ownership explicitly, because new enforcement never claims it.
        self.assertNotIn(OWNED_RESET_ON_FORK, self.state.threads["11030"]["owned"])
        self.state.threads["11030"]["flags"] = 0
        self.state.mark_thread_owned(11030, (OWNED_RESET_ON_FORK,))
        self.assertIn(OWNED_RESET_ON_FORK, self.state.threads["11030"]["owned"])
        self.assertIn(OWNED_UCLAMP_MAX, self.state.threads["11030"]["owned"])

        self.syscalls.attrs[11030].sched_util_max = 210
        self.assertTrue(enf._apply_tier3_pid(11030, self.topo.ecore_uclamp_max))
        self.assertEqual(self.syscalls.attrs[11030].sched_util_max, 210)
        self.assertEqual(self.syscalls.attrs[11030].sched_flags & SCHED_FLAG_RESET_ON_FORK, 0)
        self.assertNotIn("11030", self.state.threads)

        # Part B: Crash recovery with uclamp_supported=False STILL restores OWNED_RESET_ON_FORK!
        self.syscalls.init_thread(11031, policy=SCHED_NORMAL, nice=0, umin=0, umax=210, flags=SCHED_FLAG_RESET_ON_FORK, ioprio=DEFAULT_IOPRIO_BE)
        p = self.base / "state-r717b.json"
        s = StateStore(str(p))
        s.threads["11031"] = {
            "tid": 11031,
            "pid": 11031,
            "uid": 1000,
            "starttime": 431,
            "policy": SCHED_NORMAL,
            "nice": 0,
            "priority": 0,
            "flags": 0,
            "uclamp_min": 0,
            "uclamp_max": 1024,
            "owned": [OWNED_RESET_ON_FORK, OWNED_UCLAMP_MAX],
            "written": {"flags": SCHED_FLAG_RESET_ON_FORK, "uclamp_max": self.topo.ecore_uclamp_max},
        }
        s.dirty = True
        s.flush(force=True)
        self.syscalls.uclamp_supported = False
        try:
            res = recover_state(str(p), syscalls=self.syscalls, proc_root=str(self.proc), cgroup_root=str(self.cg))
        finally:
            self.syscalls.uclamp_supported = True
        self.assertTrue(res.clean)
        self.assertEqual(self.syscalls.attrs[11031].sched_flags & SCHED_FLAG_RESET_ON_FORK, 0)
        self.assertEqual(self.syscalls.attrs[11031].sched_util_max, 210)

    def test_codex_r7_18_cached_tier1_revalidates_ancestor_memory_low_changes_and_errors(self):
        """R7-18: Cached Tier-1 cgroup revalidates ancestor memory.low; zero restores leaf, EIO invalidates cache."""
        import builtins
        from unittest import mock

        user_slice = self.cg / "user.slice"
        user_1000 = user_slice / "user-1000.slice"
        app_slice = user_1000 / "app.slice"
        rel = "/user.slice/user-1000.slice/app.slice/app-r718.scope"
        cg_dir = _make_app_cgroup(self.cg, rel, [11032])
        for d in (user_slice, user_1000, app_slice):
            (d / "memory.low").write_text("536870912\n", encoding="utf-8")
        (cg_dir / "memory.low").write_text("0\n", encoding="utf-8")
        (cg_dir / "memory.current").write_text("209715200\n", encoding="utf-8")

        enf = QosEnforcer(
            QosConfig(memory_low=True),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            session_uid=1000,
        )
        pwr = PowerState("balanced", on_ac=True)
        # Apply and cache Tier-1 protection (200 MiB).
        self.assertTrue(enf._apply_tier1_cgroup(str(cg_dir), pwr))
        self.assertEqual((cg_dir / "memory.low").read_text().strip(), "209715200")
        self.assertIn(str(cg_dir), enf._applied_cg_state)

        # Case A: Ancestor changes memory.low to 0 while power state is unchanged -> MUST restore leaf to 0!
        (app_slice / "memory.low").write_text("0\n", encoding="utf-8")
        self.assertTrue(enf._apply_tier1_cgroup(str(cg_dir), pwr))
        self.assertEqual((cg_dir / "memory.low").read_text().strip(), "0")

        # Case B: Restore ancestor to 512 MiB, re-apply & cache, then inject ancestor EIO -> MUST return False & uncache!
        (app_slice / "memory.low").write_text("536870912\n", encoding="utf-8")
        self.assertTrue(enf._apply_tier1_cgroup(str(cg_dir), pwr))
        self.assertEqual((cg_dir / "memory.low").read_text().strip(), "209715200")
        self.assertIn(str(cg_dir), enf._applied_cg_state)

        real_open = builtins.open
        anc_ml = str(app_slice / "memory.low")

        def eio_anc(path, *a, **kw):
            if str(path) == anc_ml:
                raise OSError(errno.EIO, "ancestor EIO")
            return real_open(path, *a, **kw)

        with mock.patch("builtins.open", side_effect=eio_anc):
            self.assertFalse(enf._apply_tier1_cgroup(str(cg_dir), pwr))
        self.assertNotIn(str(cg_dir), enf._applied_cg_state)
        self.assertIn("memory.low", self.state.cgroups.get(str(cg_dir), {}))

    def test_codex_r7_19_legacy_cgroup_conversion_preserves_live_target_and_rejects_targetless_modern_dict(self):
        """R7-19: Converting legacy bare-string cgroup preserves verified live written target; targetless modern dict -> STATE_ERROR."""
        import json
        from unittest import mock
        from aurora_qos.state import STATE_ERROR

        rel = "/user.slice/user-1000.slice/app.slice/app-r719.scope"
        cg_dir = _make_app_cgroup(self.cg, rel, [11033])

        # Scenario A: Legacy bare string "150" + live "20" -> Tier-1 stages pending "200" and crashes before write -> recovers "150"!
        (cg_dir / "cpu.weight").write_text("20\n", encoding="utf-8")
        p_a = self.base / "state-r719a.json"
        p_a.write_text(
            json.dumps({"version": 1, "threads": {}, "cgroups": {str(cg_dir): {"cpu.weight": "150"}}}),
            encoding="utf-8",
        )
        s_a = StateStore(str(p_a))
        self.assertTrue(s_a.load())
        enf_a = QosEnforcer(
            QosConfig(),
            self.topo,
            self.syscalls,
            s_a,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            session_uid=1000,
            persist_state=True,
        )
        with mock.patch("aurora_qos.enforcer._write_cgroup_file", side_effect=RuntimeError("crash before cpu.weight write")):
            with self.assertRaises(RuntimeError):
                enf_a._set_cgroup_attr(str(cg_dir), "cpu.weight", "200")
        # Live value is still "20", persisted entry MUST retain written="20" alongside pending_written="200"!
        self.assertEqual((cg_dir / "cpu.weight").read_text().strip(), "20")
        res_a = recover_state(str(p_a), syscalls=self.syscalls, proc_root=str(self.proc), cgroup_root=str(self.cg))
        self.assertTrue(res_a.clean)
        self.assertEqual((cg_dir / "cpu.weight").read_text().strip(), "150")

        # Scenario B: Targetless modern dict {"original": "150"} -> STATE_ERROR and never overwrites live "175"!
        (cg_dir / "cpu.weight").write_text("175\n", encoding="utf-8")
        p_b = self.base / "state-r719b.json"
        p_b.write_text(
            json.dumps({"version": 1, "threads": {}, "cgroups": {str(cg_dir): {"cpu.weight": {"original": "150"}}}}),
            encoding="utf-8",
        )
        self.assertEqual(StateStore(str(p_b)).load_status(), STATE_ERROR)
        res_b = recover_state(str(p_b), syscalls=self.syscalls, proc_root=str(self.proc), cgroup_root=str(self.cg))
        self.assertFalse(res_b.clean)
        self.assertEqual((cg_dir / "cpu.weight").read_text().strip(), "175")

    def test_codex_r7_20_immediate_numeric_tid_reuse_sweeps_stale_pending_inherited_generation(self):
        """R7-20: Immediate numeric TID reuse sweeps stale (tid, old_starttime) pending_inherited generation cleanly."""
        idle_io = ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)
        rel = "/user.slice/user-1000.slice/app.slice/app-r720.scope"
        _make_app_cgroup(self.cg, rel, [12345])
        _make_fake_proc(self.proc, 12345, comm="r720app", starttime=300, cgroup_rel=rel, tids=[12345])
        self.syscalls.init_thread(12345, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        enf = QosEnforcer(
            QosConfig(tier3_thread_demotion="on"),
            self.topo,
            self.syscalls,
            self.state,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=1000,
        )
        self.assertTrue(enf._apply_tier3_pid(12345, None))

        # Spawn sibling 12346 with starttime=301; fail ioprio_get so pending_inherited (12346, 301) is recorded!
        _make_fake_proc(self.proc, 12345, comm="r720app", starttime=300, cgroup_rel=rel, tids=[12345, 12346])
        stat_301 = "12346 (r720app) " + " ".join(["S", "0"] + ["0"] * 17 + ["301"] + ["0"] * 10) + "\n"
        (self.proc / "12346" / "stat").write_text(stat_301, encoding="utf-8")
        self.syscalls.fork_worker(12345, 12346)
        self.syscalls.fail_ioprio_get_tids.add(12346)
        self.assertFalse(enf._apply_tier3_pid(12345, None))
        self.assertIn((12346, 301), enf._pending_inherited_tids)
        self.assertIn("12346", self.state.pending_inherited)
        self.assertEqual(self.state.pending_inherited["12346"]["starttime"], 301)

        # Sibling 12346 exits and numeric TID 12346 is IMMEDIATELY reused within PID 12345 with starttime=302!
        self.syscalls.fail_ioprio_get_tids.clear()
        stat_302 = "12346 (r720app) " + " ".join(["S", "0"] + ["0"] * 17 + ["302"] + ["0"] * 10) + "\n"
        (self.proc / "12346" / "stat").write_text(stat_302, encoding="utf-8")
        self.syscalls.init_thread(12346, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)

        # Focusing PID 12345 MUST sweep stale (12346, 301) and return True cleanly!
        self.assertTrue(enf._apply_tier1_pid(12345, PowerState("balanced", on_ac=True)))
        self.assertNotIn((12346, 301), enf._pending_inherited_tids)
        self.assertNotIn("12346", self.state.pending_inherited)

    def test_codex_r7_22_consistent_uid_bounds_across_writer_loader_and_recovery(self):
        """R7-22: High valid Linux UID (3000000000) succeeds across acquire/persist/load/recover; invalid UIDs rejected everywhere."""
        import json
        from aurora_qos.state import STATE_ERROR, STATE_LOADED, parse_valid_uid

        high_uid = 3_000_000_000
        self.assertEqual(parse_valid_uid(high_uid), high_uid)
        self.assertIsNone(parse_valid_uid(0))
        self.assertIsNone(parse_valid_uid(0xFFFFFFFF))
        self.assertIsNone(parse_valid_uid(5_000_000_000))

        rel = f"/user.slice/user-{high_uid}.slice/app.slice/app-r722.scope"
        _make_app_cgroup(self.cg, rel, [11034])
        _make_fake_proc(self.proc, 11034, comm="r722app", starttime=434, cgroup_rel=rel, uid=high_uid)
        self.syscalls.init_thread(11034, flags=SCHED_FLAG_RESET_ON_FORK, policy=SCHED_NORMAL, nice=0, umin=0, umax=1024, ioprio=DEFAULT_IOPRIO_BE)

        p = self.base / "state-r722.json"
        s = StateStore(str(p))
        enf = QosEnforcer(
            QosConfig(),
            self.topo,
            self.syscalls,
            s,
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            foreground_busy_fn=lambda _: True,
            session_uid=high_uid,
            persist_state=True,
        )
        self.assertTrue(enf._apply_tier1_pid(11034, PowerState("balanced", on_ac=True)))
        self.assertEqual(self.syscalls.attrs[11034].sched_util_min, 256)
        self.assertEqual(s.threads["11034"]["uid"], high_uid)

        # Persisted file MUST load cleanly AND recover cleanly!
        s_reload = StateStore(str(p))
        self.assertEqual(s_reload.load_status(), STATE_LOADED)
        self.assertEqual(s_reload.threads["11034"]["uid"], high_uid)
        res = recover_state(str(p), syscalls=self.syscalls, proc_root=str(self.proc), cgroup_root=str(self.cg))
        self.assertTrue(res.clean)
        self.assertEqual(self.syscalls.attrs[11034].sched_util_min, 0)

        # Out-of-range UIDs (0xFFFFFFFF / 5000000000) MUST be rejected by BOTH writer and loader!
        s_bad = StateStore(str(self.base / "state-r722-bad.json"))
        s_bad.record_thread(11034, 11034, 434, self.syscalls.attrs[11034], DEFAULT_IOPRIO_BE, uid=0xFFFFFFFF)
        self.assertNotIn("uid", s_bad.threads["11034"])
        p_bad = self.base / "state-r722-bad-load.json"
        p_bad.write_text(
            json.dumps({"version": 1, "threads": {"11034": {"uid": 5_000_000_000}}, "cgroups": {}}),
            encoding="utf-8",
        )
        self.assertEqual(StateStore(str(p_bad)).load_status(), STATE_ERROR)


    def _inheritance_fixture(self, pid=12000, **config):
        self.rel = f"/user.slice/user-1000.slice/app.slice/app-{pid}.scope"
        self.scope = _make_app_cgroup(self.cg, self.rel, [pid])
        self.leader = pid
        self.idle_io = ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)
        self._add_worker(pid, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)
        return QosEnforcer(
            QosConfig(**config), self.topo, self.syscalls, self.state, proc_root=str(self.proc),
            cgroup_root=str(self.cg), session_uid=1000,
        )

    def _add_worker(self, tid, *, policy=SCHED_BATCH, nice=10, ioprio=None, slack=50_000):
        _make_fake_proc(self.proc, self.leader, comm="worker", starttime=600, cgroup_rel=self.rel, tids=[tid])
        self.syscalls.init_thread(tid, policy=policy, nice=nice,
                                  ioprio=self.idle_io if ioprio is None else ioprio)
        (self.proc / str(tid) / "timerslack_ns").write_text(str(slack))

    def test_f4_preserve_external_cgroup_change_and_replacement_during_flush(self):
        from unittest import mock

        enf = self._inheritance_fixture()
        cap = self.scope / "cpu.uclamp.max"
        flush = self.state.flush
        for replace in (False, True):
            cap.write_text("max")

            def change(*args, **kwargs):
                result = flush(*args, **kwargs)
                if str(self.scope) in self.state.cgroups:
                    if replace:
                        self.scope.rename(self.scope.with_name("retired.scope"))
                        _make_app_cgroup(self.cg, self.rel, [self.leader])
                    else:
                        cap.write_text("12.50")
                return result

            with mock.patch.object(self.state, "flush", side_effect=change):
                self.assertFalse(enf._set_cgroup_attr(
                    str(self.scope), "cpu.uclamp.max", "40.53", preserve_mode="max_cap"
                ))
            self.assertTrue(enf._restore_cgroup_attr(str(self.scope), "cpu.uclamp.max"))
            self.assertEqual(cap.read_text().strip(), "max" if replace else "12.50")
            self.assertNotIn(str(self.scope), self.state.cgroups)

    def test_f4_replacement_during_first_weight_flush_aborts_the_whole_group(self):
        from unittest import mock

        for pid, focus in ((12100, False), (12110, True)):
            enf = self._inheritance_fixture(pid)
            enf.demotion_grace_seconds = 0
            snap = DesktopSnapshot(
                adapter="kwin", compositor_pid=500, compositor_name="kwin_wayland", has_visibility=True,
                focused_pid=pid if focus else None,
                windows=(WindowInfo("w", pid, "editor", focused=focus, visible=focus),),
            )
            flushed = False
            flush = self.state.flush

            def replace(*args, **kwargs):
                nonlocal flushed
                result = flush(*args, **kwargs)
                if not flushed and "cpu.weight" in self.state.cgroups.get(str(self.scope), {}):
                    flushed = True
                    self.scope.rename(self.scope.with_name(f"old-{pid}.scope"))
                    _make_app_cgroup(self.cg, self.rel, [pid + 1])
                    _make_fake_proc(self.proc, pid + 1, comm="media", starttime=700, cgroup_rel=self.rel)
                    self.syscalls.init_thread(pid + 1, policy=SCHED_FIFO, prio=10)
                return result

            with mock.patch.object(self.state, "flush", side_effect=replace):
                enf.apply(snap, PowerState("balanced", on_ac=focus))
            self.assertTrue(flushed)
            self.assertNotIn(str(self.scope), self.state.cgroups)
            self.assertNotIn(str(self.scope), enf._applied_cg_state)
            for name, value in (("cpu.weight", "100"), ("io.weight", "default 100"),
                                ("cpu.uclamp.min", "0.00"), ("cpu.uclamp.max", "max"), ("memory.low", "0")):
                self.assertEqual((self.scope / name).read_text().strip(), value)
            enf.restore_all()

    def test_f4_cgroup_replaced_during_earlier_classified_transaction(self):
        from unittest import mock

        for pid, focus in ((12120, False), (12130, True)):
            enf = self._inheritance_fixture(pid)
            enf.demotion_grace_seconds = 0
            if focus:
                # Only existing application reset flags allow per-thread clamps.
                self.syscalls.attrs[pid].sched_flags = SCHED_FLAG_RESET_ON_FORK
                target = self.scope
                snap = self._kwin_snapshot(pid, focused=True)
            else:
                target = _make_app_cgroup(self.cg, f"{self.rel}.second.service", [pid + 1])
                _make_fake_proc(self.proc, pid + 1, comm="editor", starttime=703,
                                cgroup_rel=f"{self.rel}.second.service")
                self.syscalls.init_thread(pid + 1)
                snap = self._kwin_snapshot(pid, pid + 1)
            flush = self.state.flush
            flushed = False

            def replace(*args, **kwargs):
                nonlocal flushed
                result = flush(*args, **kwargs)
                if not flushed and (
                    (focus and str(pid) in self.state.threads)
                    or (not focus and "cpu.weight" in self.state.cgroups.get(str(self.scope), {}))
                ):
                    flushed = True
                    target.rename(target.with_name(f"retired-{pid}.scope"))
                    path = "/" + str(target.relative_to(self.cg))
                    _make_app_cgroup(self.cg, path, [pid + 2])
                    _make_fake_proc(self.proc, pid + 2, comm="video", starttime=704, cgroup_rel=path)
                    self.syscalls.init_thread(pid + 2)
                return result

            with mock.patch.object(self.state, "flush", side_effect=replace):
                enf.apply(snap, PowerState("balanced", on_ac=focus))
            self.assertTrue(flushed)
            self.assertNotIn(str(target), self.state.cgroups)
            self.assertNotIn(str(target), enf._applied_cg_state)
            for name, value in (("cpu.weight", "100"), ("io.weight", "default 100"),
                                ("cpu.uclamp.min", "0.00"), ("cpu.uclamp.max", "max"), ("memory.low", "0")):
                self.assertEqual((target / name).read_text().strip(), value)
            enf.restore_all()

    def test_f4_restart_gets_new_demotion_grace_even_without_an_empty_snapshot(self):
        from unittest import mock

        for pid, later_flush in ((12500, False), (12510, True)):
            enf = self._inheritance_fixture(pid)
            sibling = _make_app_cgroup(self.cg, f"{self.rel}.second.service", [pid + 1])
            _make_fake_proc(self.proc, pid + 1, comm="index", starttime=700,
                            cgroup_rel=f"{self.rel}.second.service")
            self.syscalls.init_thread(pid + 1)
            snap = self._kwin_snapshot(pid, pid + 1)
            power = PowerState("balanced", on_ac=False)
            enf.apply(snap, power, now=0.0)
            self.assertEqual(enf.demotion_grace_seconds, 1.5)
            trigger = str(sibling if later_flush else self.scope)
            flush = self.state.flush
            restarted = False

            def recreate():
                _make_app_cgroup(self.cg, self.rel, [pid + 2])
                _make_fake_proc(self.proc, pid + 2, comm="editor", starttime=702, cgroup_rel=self.rel)
                self.syscalls.init_thread(pid + 2)

            def restart(*args, **kwargs):
                nonlocal restarted
                result = flush(*args, **kwargs)
                if not restarted and "cpu.weight" in self.state.cgroups.get(trigger, {}):
                    restarted = True
                    self.scope.rename(self.scope.with_name(f"retired-{pid}.scope"))
                    if later_flush:
                        recreate()
                return result

            with mock.patch.object(self.state, "flush", side_effect=restart):
                enf.apply(snap, power, now=1.6)
            self.assertTrue(restarted)
            if not later_flush:
                recreate()
            snap = self._kwin_snapshot(pid + 2, pid + 1)
            for now in (1.8, 3.2):
                enf.apply(snap, power, now=now)
                self.assertNotIn(str(self.scope), self.state.cgroups)
                self.assertNotIn(str(self.scope), enf._applied_cg_state)
                self.assertEqual((self.scope / "cpu.weight").read_text().strip(), "100")
                self.assertEqual((self.scope / "io.weight").read_text().strip(), "default 100")
                self.assertEqual((self.scope / "cpu.uclamp.max").read_text().strip(), "max")
            enf.apply(snap, power, now=3.4)
            self.assertEqual((self.scope / "cpu.weight").read_text().strip(), "20")
            self.assertEqual((self.scope / "cpu.uclamp.max").read_text().strip(), "40.53")
            enf.restore_all()

    def test_f4_restart_during_classification_or_before_tier_handler(self):
        from unittest import mock
        from aurora_qos import enforcer

        for idx, (classification, focus) in enumerate((
            (False, False), (False, True), (True, False), (True, True),
        )):
            with self.subTest(classification=classification, focus=focus):
                pid = 13600 + 10 * idx
                enf = self._inheritance_fixture(pid)
                second = f"{self.rel}.second.service"
                _make_app_cgroup(self.cg, second, [pid + 1])
                _make_fake_proc(self.proc, pid + 1, comm="index", starttime=700, cgroup_rel=second)
                self.syscalls.init_thread(pid + 1)
                snap = self._kwin_snapshot(pid, pid + 1, focused=focus)
                power = PowerState("balanced", on_ac=focus)
                enf.apply(snap, power, now=0.0)
                enf.apply(snap, power, now=1.6)
                self.assertEqual((self.scope / "cpu.weight").read_text().strip(), "200" if focus else "20")
                restarted = False
                target = enforcer if classification else enf
                method = "is_tier0_pid" if classification else (
                    "_apply_tier1_cgroup" if focus else "_apply_tier3_cgroup"
                )
                original = getattr(target, method)

                def restart(first, *args, **kwargs):
                    nonlocal restarted
                    if not restarted and first == (pid + 1 if classification else str(self.scope)):
                        restarted = True
                        self.scope.rename(self.scope.with_name(f"retired-{pid}.scope"))
                        _make_app_cgroup(self.cg, self.rel, [pid + 2])
                        _make_fake_proc(self.proc, pid + 2, comm="editor", starttime=702, cgroup_rel=self.rel)
                        self.syscalls.init_thread(pid + 2)
                    return original(first, *args, **kwargs)

                def assert_neutral():
                    for name, value in (("cpu.weight", "100"), ("io.weight", "default 100"),
                                        ("cpu.uclamp.min", "0.00"), ("cpu.uclamp.max", "max"), ("memory.low", "0")):
                        self.assertEqual((self.scope / name).read_text().strip(), value)

                with mock.patch.object(target, method, side_effect=restart):
                    enf.apply(snap, power, now=2.0)
                self.assertTrue(restarted)
                assert_neutral()
                self.assertNotIn(str(self.scope), enf._hidden_cg_since)
                if classification and not focus:
                    hidden = self._kwin_snapshot(pid + 2, pid + 1)
                    for now in (2.2, 3.51):
                        enf.apply(hidden, power, now=now)
                        assert_neutral()
                        self.assertEqual(enf._hidden_cg_since[str(self.scope)], 2.2)
                        self.assertEqual(enf._hidden_pid_since[pid + 2], 2.2)
                    enf.apply(hidden, power, now=3.8)
                    self.assertEqual((self.scope / "cpu.weight").read_text().strip(), "20")
                enf.apply(self._kwin_snapshot(pid + 2, visible=True), power, now=4.0)
                assert_neutral()
                enf.restore_all()
                assert_neutral()

    def test_f4_background_subgroups_recheck_eligibility_after_persistence(self):
        from unittest import mock

        for pid, during_sibling, empty in ((12200, False, False), (12210, True, False),
                                           (12220, False, True), (12230, True, True)):
            enf = self._inheritance_fixture(pid)
            rel = f"/user.slice/user-1000.slice/user@1000.service/bg-{pid}.slice/background.slice"
            bg = _make_app_cgroup(self.cg, rel, [])
            for suffix, name in enumerate(("audio", "index", "video")):
                path = f"{rel}/{name}.service"
                _make_app_cgroup(self.cg, path, [pid + suffix])
                _make_fake_proc(self.proc, pid + suffix, comm=name, starttime=701, cgroup_rel=path)
                self.syscalls.init_thread(pid + suffix, policy=SCHED_FIFO if suffix == 0 else SCHED_NORMAL)
            video, index = bg / "video.service", bg / "index.service"
            trigger = str(index if during_sibling else video)
            flushed = False
            flush = self.state.flush

            def become_protected(*args, **kwargs):
                nonlocal flushed
                result = flush(*args, **kwargs)
                if not flushed and "cpu.uclamp.max" in self.state.cgroups.get(trigger, {}):
                    flushed = True
                    if empty:
                        (video / "cgroup.procs").write_text("")
                        (video / "cgroup.threads").write_text("")
                        return result
                    if during_sibling:
                        video.rename(bg.parent / "old-video.service")
                        _make_app_cgroup(self.cg, f"{rel}/video.service", [pid + 2])
                    self.syscalls.init_thread(pid + 2, policy=SCHED_FIFO, prio=10)
                return result

            with mock.patch.object(self.state, "flush", side_effect=become_protected):
                self.assertTrue(enf.enforce_background_slice(str(bg), power=PowerState("balanced", on_ac=False)))
            self.assertTrue(flushed)
            self.assertNotIn(str(video), self.state.cgroups)
            self.assertNotIn(str(video), enf._background_slice_capped)
            self.assertEqual((video / "cpu.uclamp.max").read_text().strip(), "max")
            self.assertEqual((index / "cpu.uclamp.max").read_text().strip(), "40.53")
            enf.restore_all()

    def test_f4_background_cap_ownership_does_not_follow_replaced_service(self):
        from unittest import mock

        for n, (action, during_restore) in enumerate((
            ("ac", False), ("ac", True), ("stop", False), ("stop", True),
            ("restart", False), ("restart", True), ("battery", False),
        )):
            with self.subTest(action=action, during_restore=during_restore):
                pid = 13600 + n * 10
                self.state = StateStore(str(self.state_path))
                enf = self._inheritance_fixture(pid)
                rel = f"/user.slice/user-1000.slice/user@1000.service/bg-{pid}.slice/background.slice"
                bg = _make_app_cgroup(self.cg, rel, [])
                for suffix, name in enumerate(("audio", "video")):
                    path = f"{rel}/{name}.service"
                    _make_app_cgroup(self.cg, path, [pid + suffix])
                    _make_fake_proc(self.proc, pid + suffix, comm=name, starttime=701, cgroup_rel=path)
                    self.syscalls.init_thread(pid + suffix, policy=SCHED_FIFO if not suffix else SCHED_NORMAL)
                video = bg / "video.service"
                cap = video / "cpu.uclamp.max"
                battery = PowerState("balanced", on_ac=False)
                self.assertTrue(enf.enforce_background_slice(str(bg), power=battery))
                self.assertEqual(cap.read_text().strip(), "40.53")
                expected = "12.50" if during_restore else "40.53"
                replaced = False

                def replace():
                    nonlocal replaced
                    replaced = True
                    video.rename(bg.parent / "old-video.service")
                    path = f"{rel}/video.service"
                    _make_app_cgroup(self.cg, path, [pid + 2])
                    _make_fake_proc(self.proc, pid + 2, comm="video", starttime=702, cgroup_rel=path)
                    self.syscalls.init_thread(pid + 2)
                    cap.write_text(expected)

                if not during_restore:
                    replace()
                real_open = os.open

                def replace_before_write(path, flags, *args, **kwargs):
                    if not replaced and os.path.basename(path) == cap.name and flags & os.O_WRONLY:
                        replace()
                    return real_open(path, flags, *args, **kwargs)

                with mock.patch("os.open", side_effect=replace_before_write):
                    if action == "restart":
                        result = recover_state(str(self.state_path), self.syscalls, str(self.proc), str(self.cg))
                        self.assertTrue(result.clean, result.errors)
                        self.assertFalse(self.state_path.exists())
                    else:
                        if action == "battery":
                            enf.enforce_background_slice(str(bg), power=battery)
                            self.assertNotIn(str(video), self.state.cgroups)
                        if action != "stop":
                            enf.enforce_background_slice(str(bg), power=PowerState("balanced", on_ac=True))
                        enf.restore_all()
                        self.assertNotIn(str(video), self.state.cgroups)
                        self.assertNotIn(str(video), enf._background_slice_capped)
                self.assertTrue(replaced)
                self.assertEqual(cap.read_text().strip(), expected)

    def test_f4_restarted_background_app_retains_its_own_cap_record(self):
        from unittest import mock

        for idx, (original, extra_battery) in enumerate((
            ("max", False), ("75.00", False), ("max", True), ("75.00", True),
        )):
            with self.subTest(original=original, extra_battery=extra_battery):
                pid = 13700 + idx * 10
                enf = self._inheritance_fixture(pid)
                snap = self._kwin_snapshot(pid, focused=True)
                rel = f"/user.slice/user-1000.slice/user@1000.service/bg-{pid}.slice/background.slice"
                bg = _make_app_cgroup(self.cg, rel, [])
                for suffix, name in enumerate(("audio", "app-video"), start=1):
                    path = f"{rel}/{name}.service"
                    _make_app_cgroup(self.cg, path, [pid + suffix])
                    _make_fake_proc(self.proc, pid + suffix, comm=name, starttime=701, cgroup_rel=path)
                    self.syscalls.init_thread(pid + suffix, policy=SCHED_FIFO if suffix == 1 else SCHED_NORMAL)
                video = bg / "app-video.service"
                cap = video / "cpu.uclamp.max"
                battery = PowerState("balanced", on_ac=False)
                enf.apply(snap, battery, background_slice_dir=str(bg))
                self.assertEqual(cap.read_text().strip(), "40.53")
                tier1 = enf._apply_tier1_cgroup

                def restart(*args, **kwargs):
                    video.rename(bg.parent / "old-video.service")
                    path = f"{rel}/app-video.service"
                    _make_app_cgroup(self.cg, path, [pid + 3])
                    _make_fake_proc(self.proc, pid + 3, comm="video", starttime=702, cgroup_rel=path)
                    self.syscalls.init_thread(pid + 3)
                    cap.write_text(original)
                    return tier1(*args, **kwargs)

                with mock.patch.object(enf, "_apply_tier1_cgroup", side_effect=restart):
                    enf.apply(snap, battery, background_slice_dir=str(bg))
                group = video.stat()
                for step in range(1 + int(extra_battery)):
                    if step:
                        enf.apply(snap, battery, background_slice_dir=str(bg))
                    self.assertEqual(cap.read_text().strip(), "40.53")
                    self.assertIn(str(video), self.state.cgroups)
                    record = self.state.cgroups[str(video)][cap.name]
                    self.assertEqual(record["group_id"], [group.st_dev, group.st_ino])
                    self.assertEqual(record["original"], original)
                enf.apply(snap, PowerState("balanced", on_ac=True), background_slice_dir=str(bg))
                self.assertEqual(cap.read_text().strip(), original)
                self.assertNotIn(str(video), self.state.cgroups)
                enf.restore_all()
                self.assertEqual(cap.read_text().strip(), original)

    def test_f5_protected_worker_is_competing_ioprio_origin(self):
        enf = self._inheritance_fixture(tier3_thread_demotion="on")
        self._add_worker(12001, policy=SCHED_IDLE, nice=0)
        self.assertTrue(enf._apply_tier3_pid(12000, None))
        self._add_worker(12002, policy=SCHED_IDLE, nice=0)
        self._add_worker(12003)
        self.assertTrue(enf._restore_pid(12000))
        self.assertEqual(self.syscalls.ioprios[12002], self.idle_io)
        self.assertEqual(self.syscalls.ioprios[12003], DEFAULT_IOPRIO_BE)

    def test_f5_unchanged_slack_retained_when_worker_also_needs_clamp(self):
        enf = self._inheritance_fixture(tier3_timerslack="on")
        self._add_worker(12001, policy=SCHED_NORMAL, nice=0, slack=100_000_000)
        self.syscalls.attrs[12001].sched_flags = SCHED_FLAG_RESET_ON_FORK
        self.assertTrue(enf._apply_tier3_pid(12000, 415, timerslack_ns=100_000_000))
        self.assertEqual(self.syscalls.attrs[12001].sched_util_max, 415)
        self._add_worker(12002, policy=SCHED_NORMAL, nice=0, slack=100_000_000)
        self.assertTrue(enf._restore_pid(12000))
        self.assertEqual((self.proc / "12002" / "timerslack_ns").read_text().strip(), "100000000")
        self.assertEqual((self.proc / "12000" / "timerslack_ns").read_text().strip(), "50000")

    def test_f6_partial_inherited_read_retains_scheduler_resolved_rule_across_restart(self):
        enf = self._inheritance_fixture(tier3_thread_demotion="on")
        self._add_worker(12001, policy=SCHED_NORMAL, nice=14)
        self.assertTrue(enf._apply_tier3_pid(12000, None))
        self._add_worker(12002)
        self.syscalls.fail_ioprio_get_tids.add(12002)
        self.assertFalse(enf._restore_pid(12000))
        self.assertEqual(self.syscalls.attrs[12002].sched_policy, SCHED_NORMAL)
        saved = StateStore(str(self.state_path))
        self.assertTrue(saved.load())
        self.assertEqual(saved.pending_inherited["12002"]["ioprio_rules"],
                         [{"written_ioprio": self.idle_io, "ioprio": DEFAULT_IOPRIO_BE}])
        self.syscalls.fail_ioprio_get_tids.clear()
        result = recover_state(str(self.state_path), self.syscalls, str(self.proc), str(self.cg))
        self.assertTrue(result.clean, result.errors)
        self.assertEqual(self.syscalls.ioprios[12002], DEFAULT_IOPRIO_BE)

    def test_f7_worker_born_during_parent_restoration_and_promotion(self):
        from unittest import mock

        for pid, focus in ((12000, False), (12010, True)):
            enf = self._inheritance_fixture(pid, tier3_thread_demotion="on")
            self.assertTrue(enf._apply_tier3_pid(pid, None))
            original = self.syscalls.sched_setattr

            def fork_then_restore(tid, attr):
                if tid == pid:
                    self._add_worker(pid + 1)
                original(tid, attr)

            with mock.patch.object(self.syscalls, "sched_setattr", side_effect=fork_then_restore):
                if focus:
                    self.assertTrue(enf._apply_tier1_pid(pid, PowerState("balanced", on_ac=True)))
                else:
                    self.assertTrue(enf._restore_pid(pid))
            self.assertEqual(self.syscalls.attrs[pid + 1].sched_policy, SCHED_NORMAL)
            self.assertEqual(self.syscalls.ioprios[pid + 1], DEFAULT_IOPRIO_BE)
            self.assertNotIn(str(pid), self.state.inheritance_sources)
            enf.restore_all()

    def test_f7_prior_worker_is_preserved_before_source_redemotion(self):
        from itertools import chain, product
        from unittest import mock
        from aurora_qos import enforcer

        cases = chain(
            product(("policy", "nice", "io", "slack"), ("late", "interrupt")),
            product(("protected", "protected-no-slack"), ("late", "another-hidden", "restart")),
        )
        for idx, (change, timing) in enumerate(cases):
            with self.subTest(change=change, timing=timing):
                pid = 13700 + 10 * idx
                self.state = StateStore(str(self.state_path))
                protected = change.startswith("protected")
                competing = change == "nice" or protected
                slack_target = None if change in ("io", "protected-no-slack") else 100_000_000
                enf = self._inheritance_fixture(pid, tier3_thread_demotion="on",
                                                tier3_timerslack="on" if slack_target else "off")
                if competing:
                    self._add_worker(pid + 1, policy=SCHED_IDLE, nice=14, slack=100_000_000)
                self.assertTrue(enf._apply_tier3_pid(pid, None, timerslack_ns=slack_target))
                worker = pid + 2
                born = False
                new_io = ioprio_prio_value(IOPRIO_CLASS_BE, 7)
                cap = self.topo.ecore_uclamp_max if change in ("io", "slack") else None

                def spawn_then_change():
                    nonlocal born
                    born = True
                    self._add_worker(worker, slack=slack_target or 50_000)
                    self.syscalls.fork_worker(pid, worker)
                    leader = self.syscalls.attrs[pid]
                    if protected:
                        leader.sched_policy = SCHED_IDLE
                    elif change == "nice":
                        leader.sched_nice = 12
                    elif change == "policy":
                        leader.sched_policy = SCHED_NORMAL
                    elif change == "io":
                        self.syscalls.ioprios[pid] = new_io
                    elif change == "slack":
                        (self.proc / str(pid) / "timerslack_ns").write_text("25000000")

                if timing == "interrupt":
                    spawn_then_change()
                    replace = os.replace

                    def interrupt(src, dest):
                        replace(src, dest)
                        field = {"io": "ioprio", "slack": "timerslack_ns"}.get(change)
                        if field is None or field in self.state.threads[str(pid)].get("pending_written", {}):
                            self.assertNotIn(str(worker), self.state.threads)
                            raise RuntimeError("stopped on renewed intent")

                    with mock.patch("aurora_qos.state.os.replace", side_effect=interrupt):
                        with self.assertRaisesRegex(RuntimeError, "stopped on renewed intent"):
                            enf._apply_tier3_pid(pid, cap, timerslack_ns=slack_target)
                else:
                    read = enforcer._list_tids_for_pid_checked

                    def after_enumeration(*args, **kwargs):
                        result = read(*args, **kwargs)
                        if not born:
                            spawn_then_change()
                        return result

                    with mock.patch.object(enforcer, "_list_tids_for_pid_checked", side_effect=after_enumeration):
                        enf._apply_tier3_pid(pid, cap, timerslack_ns=slack_target)
                    if timing == "another-hidden":
                        enf._apply_tier3_pid(pid, cap, timerslack_ns=slack_target)
                self.assertTrue(born)
                if timing in ("interrupt", "restart"):
                    result = recover_state(str(self.state_path), self.syscalls, str(self.proc), str(self.cg))
                    self.assertTrue(result.clean, result.errors)
                    enf = QosEnforcer(enf.config, self.topo, self.syscalls, result.retained_store,
                                      proc_root=str(self.proc), cgroup_root=str(self.cg), session_uid=1000)
                for focused in (True, False):
                    enf.apply(self._kwin_snapshot(pid, visible=True, focused=focused),
                              PowerState("balanced", on_ac=False))
                leader = self.syscalls.attrs[pid]
                if protected:
                    self.assertEqual(leader.sched_policy, SCHED_IDLE)
                else:
                    # A policy-only change retains the daemon-written +10.
                    # Only an independent nice change replaces the original.
                    expected = {"nice": (SCHED_NORMAL, 12), "policy": (SCHED_NORMAL, 0)}
                    self.assertEqual((leader.sched_policy, leader.sched_nice), expected.get(change, (SCHED_NORMAL, 0)))
                self.assertEqual(self.syscalls.ioprios[pid], new_io if change == "io" else DEFAULT_IOPRIO_BE)
                self.assertEqual(int((self.proc / str(pid) / "timerslack_ns").read_text()),
                                 25_000_000 if change == "slack" else 50_000)
                attr = self.syscalls.attrs[worker]
                self.assertEqual((attr.sched_policy, attr.sched_nice), (SCHED_NORMAL, 0))
                self.assertEqual(self.syscalls.ioprios[worker], DEFAULT_IOPRIO_BE)
                self.assertEqual(int((self.proc / str(worker) / "timerslack_ns").read_text()), 50_000)
                if competing:
                    self.assertEqual(self.syscalls.ioprios[pid + 1], self.idle_io)
                    self.assertEqual(int((self.proc / str(pid + 1) / "timerslack_ns").read_text()), 100_000_000)

    def test_f7_competing_origin_worker_born_after_scheduler_or_io_restoration(self):
        from itertools import product
        from unittest import mock

        cases = product(("focus", "neutral", "restart"), ((False, False), (False, True), (True, True)))
        for idx, (mode, (after_io, slack_enabled)) in enumerate(cases):
            with self.subTest(mode=mode, after_io=after_io, slack_enabled=slack_enabled):
                pid = 13800 + 10 * idx
                self.state = StateStore(str(self.state_path))
                enf = self._inheritance_fixture(pid, tier3_thread_demotion="on",
                                                tier3_timerslack="on" if slack_enabled else "off")
                self._add_worker(pid + 1, policy=SCHED_IDLE, nice=14, slack=100_000_000)
                self.assertTrue(enf._apply_tier3_pid(pid, None, timerslack_ns=100_000_000 if slack_enabled else None))
                worker = pid + 2
                # This worker already had the restored scheduler before
                # release. Its matching I/O and slack are independent.
                self._add_worker(pid + 3, policy=SCHED_NORMAL, nice=0, slack=100_000_000)
                original = self.syscalls.ioprio_set

                def restore_io(tid, *args, **kwargs):
                    if after_io:
                        original(tid, *args, **kwargs)
                    if tid == pid:
                        self.assertEqual(self.syscalls.attrs[tid].sched_policy, SCHED_NORMAL)
                        slack = int((self.proc / str(tid) / "timerslack_ns").read_text())
                        self._add_worker(worker, slack=slack)
                        self.syscalls.fork_worker(pid, worker)
                    if not after_io:
                        original(tid, *args, **kwargs)

                with mock.patch.object(self.syscalls, "ioprio_set", side_effect=restore_io):
                    if mode == "restart":
                        result = recover_state(str(self.state_path), self.syscalls, str(self.proc), str(self.cg))
                        self.assertTrue(result.clean, result.errors)
                        enf = QosEnforcer(enf.config, self.topo, self.syscalls, result.retained_store,
                                          proc_root=str(self.proc), cgroup_root=str(self.cg), session_uid=1000)
                    else:
                        enf.apply(self._kwin_snapshot(pid, visible=True, focused=mode == "focus"),
                                  PowerState("balanced", on_ac=False))
                for focused in (True, False):
                    enf.apply(self._kwin_snapshot(pid, visible=True, focused=focused),
                              PowerState("balanced", on_ac=False))
                self.assertEqual(self.syscalls.ioprios[worker], DEFAULT_IOPRIO_BE)
                self.assertEqual(int((self.proc / str(worker) / "timerslack_ns").read_text()), 50_000)
                for sibling in (pid + 1, pid + 3):
                    self.assertEqual(self.syscalls.ioprios[sibling], self.idle_io)
                    self.assertEqual(int((self.proc / str(sibling) / "timerslack_ns").read_text()), 100_000_000)

    def test_f7_restart_discovers_unrecorded_sibling_and_respects_exclusions(self):
        enf = self._inheritance_fixture(tier3_thread_demotion="on")
        self._add_worker(12001, policy=SCHED_NORMAL, nice=14)
        self.assertTrue(enf._apply_tier3_pid(12000, None))
        self._add_worker(12002)
        self._add_worker(12003, nice=14)
        res = recover_state(str(self.state_path), self.syscalls, str(self.proc), str(self.cg))
        self.assertTrue(res.clean, res.errors)
        self.assertEqual(self.syscalls.attrs[12002].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.ioprios[12002], DEFAULT_IOPRIO_BE)
        self.assertEqual(self.syscalls.attrs[12003].sched_nice, 14)
        self.assertEqual(self.syscalls.ioprios[12003], self.idle_io)
        self.assertEqual(self.syscalls.ioprios[12001], self.idle_io)

    def _kwin_snapshot(self, *pids, visible=False, focused=False):
        return DesktopSnapshot(
            adapter="kwin", compositor_pid=500, compositor_name="kwin_wayland", has_visibility=True,
            focused_pid=pids[0] if focused else None,
            windows=tuple(WindowInfo(str(pid), pid, "editor", focused=focused and pid == pids[0],
                                     visible=visible or focused) for pid in pids),
        )

    def test_f5_slack_only_distinct_scheduler_origins(self):
        for pid, mode in ((12300, "neutral"), (12310, "focus"), (12320, "restart")):
            enf = self._inheritance_fixture(pid, tier3_timerslack="on")
            self._add_worker(pid + 1, policy=SCHED_NORMAL, nice=14, slack=100_000_000)
            self.assertTrue(enf._apply_tier3_pid(pid, None, timerslack_ns=100_000_000))
            self._add_worker(pid + 2, policy=SCHED_NORMAL, nice=0, slack=100_000_000)
            self._add_worker(pid + 3, policy=SCHED_NORMAL, nice=14, slack=100_000_000)
            if mode == "restart":
                result = recover_state(str(self.state_path), self.syscalls, str(self.proc), str(self.cg))
                self.assertTrue(result.clean, result.errors)
            else:
                enf.apply(self._kwin_snapshot(pid, visible=True, focused=mode == "focus"),
                          PowerState("balanced", on_ac=False))
            self.assertEqual((self.proc / str(pid + 2) / "timerslack_ns").read_text().strip(), "50000")
            self.assertEqual((self.proc / str(pid + 3) / "timerslack_ns").read_text().strip(), "100000000")
            enf.restore_all()

    def test_f5_windowless_helper_workers_are_not_window_owner_descendants(self):
        for pid, focus in ((12400, False), (12410, True)):
            enf = self._inheritance_fixture(pid, tier3_thread_demotion="on")
            enf.demotion_grace_seconds = 0
            self.scope = _make_app_cgroup(self.cg, self.rel, [pid, pid + 1])
            self.leader = pid + 1
            self._add_worker(pid + 1, policy=SCHED_IDLE, nice=0)
            power = PowerState("balanced", on_ac=False)
            enf.apply(self._kwin_snapshot(pid), power)
            self.assertEqual(self.syscalls.ioprios[pid], self.idle_io)
            self._add_worker(pid + 2, policy=SCHED_IDLE, nice=0)
            enf.apply(self._kwin_snapshot(pid, visible=True, focused=focus), power)
            self.assertEqual(self.syscalls.ioprios[pid], DEFAULT_IOPRIO_BE)
            self.assertEqual(self.syscalls.ioprios[pid + 2], self.idle_io)
            enf.restore_all()

    def test_f6_same_pass_cgroup_retry_keeps_narrowed_rule(self):
        from unittest import mock

        enf = self._inheritance_fixture(tier3_thread_demotion="on")
        enf.demotion_grace_seconds = 0
        self._add_worker(12001, policy=SCHED_NORMAL, nice=14)
        power = PowerState("balanced", on_ac=False)
        enf.apply(self._kwin_snapshot(12000), power)
        self._add_worker(12002)
        failed = False
        read = self.syscalls.ioprio_get

        def fail_once(tid, **kwargs):
            nonlocal failed
            if not failed and tid == 12002:
                failed = True
                raise OSError(errno.EIO, "transient read")
            return read(tid, **kwargs)

        with mock.patch.object(self.syscalls, "ioprio_get", side_effect=fail_once):
            enf.apply(self._kwin_snapshot(12000, visible=True), power)
        self.assertTrue(failed)
        self.assertEqual(self.syscalls.attrs[12002].sched_policy, SCHED_NORMAL)
        if self.syscalls.ioprios[12002] == self.idle_io:
            self.assertIn("12002", self.state.pending_inherited)
        enf.apply(self._kwin_snapshot(12000, visible=True), power)
        self.assertEqual(self.syscalls.ioprios[12002], DEFAULT_IOPRIO_BE)

    def test_f6_shared_scope_preserves_each_window_owner_baseline(self):
        enf = self._inheritance_fixture(tier3_thread_demotion="on")
        enf.demotion_grace_seconds = 0
        _make_app_cgroup(self.cg, self.rel, [12000, 12010])
        self.leader = 12010
        self._add_worker(12010, policy=SCHED_NORMAL, nice=5, ioprio=DEFAULT_IOPRIO_BE)
        power = PowerState("balanced", on_ac=False)
        enf.apply(self._kwin_snapshot(12000, 12010), power)
        for self.leader in (12000, 12010):
            self.assertEqual(self.syscalls.attrs[self.leader].sched_policy, SCHED_BATCH)
            self.assertEqual(self.syscalls.attrs[self.leader].sched_nice, 10)
            self._add_worker(self.leader + 1)
        enf.apply(self._kwin_snapshot(12000, 12010, visible=True), power)
        for tid, nice in ((12001, 0), (12011, 5)):
            self.assertEqual(self.syscalls.attrs[tid].sched_policy, SCHED_NORMAL)
            self.assertEqual(self.syscalls.attrs[tid].sched_nice, nice)

    def test_f7_restart_mid_first_pass_recovers_already_demoted_leader_worker(self):
        from unittest import mock

        enf = self._inheritance_fixture(tier3_thread_demotion="on")
        self._add_worker(12001, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)
        flush = self.state.flush

        def interrupt(*args, **kwargs):
            result = flush(*args, **kwargs)
            if self.state.threads.get("12001", {}).get("pending_written"):
                self.assertEqual(self.syscalls.ioprios[12000], self.idle_io)
                self._add_worker(12002)
                raise RuntimeError("daemon stopped")
            return result

        with mock.patch.object(self.state, "flush", side_effect=interrupt):
            with self.assertRaisesRegex(RuntimeError, "daemon stopped"):
                enf._apply_tier3_pid(12000, None)
        result = recover_state(str(self.state_path), self.syscalls, str(self.proc), str(self.cg))
        self.assertTrue(result.clean, result.errors)
        self.assertEqual(self.syscalls.attrs[12002].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.ioprios[12002], DEFAULT_IOPRIO_BE)

    def test_f7_restart_at_source_commit_recovers_only_changed_origins(self):
        from unittest import mock

        for idx, (kind, published) in enumerate((
            ("sched", False), ("ioprio", False), ("slack", False),
            ("ioprio", True), ("slack", True),
        )):
            with self.subTest(kind=kind, published=published):
                pid = 13300 + 10 * idx
                self.state = StateStore(str(self.state_path))
                enf = self._inheritance_fixture(
                    pid, tier3_thread_demotion="off" if kind == "slack" else "on",
                    tier3_timerslack="on" if kind == "slack" else "off",
                )
                self._add_worker(pid + 1, policy=SCHED_NORMAL if kind == "slack" else SCHED_IDLE,
                                 nice=14, slack=100_000_000)
                replace = os.replace

                def interrupt(src, dest):
                    mutated = (
                        self.syscalls.attrs[pid].sched_nice == 10 if kind == "sched" else
                        self.syscalls.ioprios[pid] == self.idle_io if kind == "ioprio" else
                        int((self.proc / str(pid) / "timerslack_ns").read_text()) == 100_000_000
                    )
                    if not mutated or published:
                        replace(src, dest)
                    if mutated:
                        raise RuntimeError("daemon stopped")

                with mock.patch("aurora_qos.state.os.replace", side_effect=interrupt):
                    with self.assertRaisesRegex(RuntimeError, "daemon stopped"):
                        enf._apply_tier3_pid(pid, None, timerslack_ns=100_000_000 if kind == "slack" else None)
                for parent in (pid, pid + 1):
                    slack = int((self.proc / str(parent) / "timerslack_ns").read_text())
                    self._add_worker(parent + 2, slack=slack)
                    self.syscalls.fork_worker(parent, parent + 2)
                result = recover_state(str(self.state_path), self.syscalls, str(self.proc), str(self.cg))
                self.assertTrue(result.clean, result.errors)
                self.assertEqual(self.syscalls.attrs[pid + 2].sched_policy, SCHED_NORMAL)
                self.assertEqual(self.syscalls.attrs[pid + 2].sched_nice, 0)
                self.assertEqual(self.syscalls.ioprios[pid + 2], DEFAULT_IOPRIO_BE)
                self.assertEqual(self.syscalls.ioprios[pid + 3], self.idle_io)
                self.assertEqual((self.proc / str(pid + 2) / "timerslack_ns").read_text().strip(), "50000")
                self.assertEqual((self.proc / str(pid + 3) / "timerslack_ns").read_text().strip(), "100000000")

    def test_f7_worker_survives_source_change_or_exit_before_recovery(self):
        from unittest import mock

        for idx, (kind, exited) in enumerate((
            ("sched", False), ("ioprio", False), ("sched", True), ("ioprio", True),
        )):
            with self.subTest(kind=kind, exited=exited):
                pid = 13500 + 10 * idx
                self.state = StateStore(str(self.state_path))
                enf = self._inheritance_fixture(pid, tier3_thread_demotion="on")
                origin = pid + 1 if exited else pid
                if exited:
                    # Only the nonleader is an eligible demotion source.
                    self.syscalls.init_thread(pid, policy=SCHED_IDLE, ioprio=DEFAULT_IOPRIO_BE)
                    self._add_worker(origin, policy=SCHED_NORMAL, nice=0, ioprio=DEFAULT_IOPRIO_BE)
                replace = os.replace

                def interrupt(src, dest):
                    if (self.syscalls.attrs[origin].sched_nice == 10 if kind == "sched"
                            else self.syscalls.ioprios[origin] == self.idle_io):
                        raise RuntimeError("stopped before source commit")
                    replace(src, dest)

                with mock.patch("aurora_qos.state.os.replace", side_effect=interrupt):
                    with self.assertRaisesRegex(RuntimeError, "stopped before source commit"):
                        enf._apply_tier3_pid(pid, None)
                self._add_worker(pid + 2)
                self.syscalls.fork_worker(origin, pid + 2)
                if exited:
                    (self.proc / str(pid) / "task" / str(origin)).rmdir()
                    (self.proc / str(origin)).rename(self.proc / f"gone-{origin}")
                    del self.syscalls.attrs[origin]
                    del self.syscalls.ioprios[origin]
                elif kind == "sched":
                    self.syscalls.attrs[origin].sched_nice = 12
                else:
                    self.syscalls.ioprios[origin] = DEFAULT_IOPRIO_BE
                result = recover_state(str(self.state_path), self.syscalls, str(self.proc), str(self.cg))
                self.assertTrue(result.clean, result.errors)
                restarted = QosEnforcer(
                    enf.config, self.topo, self.syscalls, result.retained_store, proc_root=str(self.proc),
                    cgroup_root=str(self.cg), session_uid=1000,
                )
                for focus in (True, False):
                    restarted.apply(self._kwin_snapshot(pid, visible=True, focused=focus),
                                    PowerState("balanced", on_ac=False))
                worker = self.syscalls.attrs[pid + 2]
                self.assertEqual((worker.sched_policy, worker.sched_nice), (SCHED_NORMAL, 0))
                self.assertEqual(self.syscalls.ioprios[pid + 2], DEFAULT_IOPRIO_BE)
                if exited:
                    self.assertEqual(self.syscalls.attrs[pid].sched_policy, SCHED_IDLE)
                elif kind == "sched":
                    self.assertEqual(self.syscalls.attrs[pid].sched_nice, 12)
                else:
                    self.assertEqual(self.syscalls.ioprios[pid], DEFAULT_IOPRIO_BE)

    def test_f7_worker_forked_at_single_scheduler_commit(self):
        from unittest import mock

        for pid, restore in ((13400, False), (13410, True)):
            with self.subTest(restore=restore):
                self.state = StateStore(str(self.state_path))
                enf = self._inheritance_fixture(pid, tier3_thread_demotion="on")
                if restore:
                    self.assertTrue(enf._apply_tier3_pid(pid, None))
                method = "sched_setattr"
                original = getattr(self.syscalls, method)

                def fork_then_stop(tid, *args, **kwargs):
                    original(tid, *args, **kwargs)
                    self.assertEqual(self.syscalls.attrs[tid].sched_policy, SCHED_NORMAL if restore else SCHED_BATCH)
                    self.assertEqual(self.syscalls.attrs[tid].sched_nice, 0 if restore else 10)
                    self._add_worker(pid + 1)
                    self.syscalls.fork_worker(pid, pid + 1)
                    raise RuntimeError("daemon stopped")

                with mock.patch.object(self.syscalls, method, side_effect=fork_then_stop):
                    with self.assertRaisesRegex(RuntimeError, "daemon stopped"):
                        if restore:
                            enf._restore_pid(pid)
                        else:
                            enf._apply_tier3_pid(pid, None)
                result = recover_state(str(self.state_path), self.syscalls, str(self.proc), str(self.cg))
                self.assertTrue(result.clean, result.errors)
                for tid in (pid, pid + 1):
                    self.assertEqual(self.syscalls.attrs[tid].sched_policy, SCHED_NORMAL)
                    self.assertEqual(self.syscalls.attrs[tid].sched_nice, 0)
                    self.assertEqual(self.syscalls.ioprios[tid], DEFAULT_IOPRIO_BE)

    def test_f8_second_hidden_pass_preserves_independent_worker_reset(self):
        power = PowerState("balanced", on_ac=False)
        for pid, mode in ((13100, "neutral"), (13110, "focus"), (13120, "restart")):
            with self.subTest(mode=mode):
                enf = self._inheritance_fixture(pid, tier3_thread_demotion="on")
                enf.demotion_grace_seconds = 0
                self.syscalls.init_thread(pid, nice=-4, flags=SCHED_FLAG_RESET_ON_FORK, ioprio=DEFAULT_IOPRIO_BE)
                enf.apply(self._kwin_snapshot(pid), power)
                self.assertEqual(self.syscalls.attrs[pid].sched_policy, SCHED_BATCH)
                self.assertEqual(self.syscalls.attrs[pid].sched_nice, 10)
                for worker in (pid + 1, pid + 2):
                    self._add_worker(worker)
                    self.syscalls.fork_worker(pid, worker)
                self.syscalls.attrs[pid + 2].sched_flags = SCHED_FLAG_RESET_ON_FORK
                enf.apply(self._kwin_snapshot(pid), power)
                saved = self.state.threads[str(pid + 2)]
                self.assertIn("sched", saved["owned"])
                self.assertNotIn("reset_on_fork", saved["owned"])
                if mode == "restart":
                    result = recover_state(str(self.state_path), self.syscalls, str(self.proc), str(self.cg))
                    self.assertTrue(result.clean, result.errors)
                else:
                    enf.apply(self._kwin_snapshot(pid, visible=True, focused=mode == "focus"), power)
                for worker, expected in ((pid + 1, 0), (pid + 2, SCHED_FLAG_RESET_ON_FORK)):
                    live = self.syscalls.attrs[worker]
                    self.assertEqual((live.sched_policy, live.sched_nice), (SCHED_NORMAL, 0))
                    self.assertEqual(live.sched_flags & SCHED_FLAG_RESET_ON_FORK, expected)
                enf.restore_all()

    def test_f5_f8_slack_origins_match_child_scheduler_after_fork_reset(self):
        for pid, mode in ((13200, "neutral"), (13210, "focus"), (13220, "restart")):
            with self.subTest(mode=mode):
                enf = self._inheritance_fixture(pid, tier3_timerslack="on")
                self.syscalls.init_thread(pid, nice=-4, flags=SCHED_FLAG_RESET_ON_FORK, ioprio=DEFAULT_IOPRIO_BE)
                self._add_worker(pid + 1, policy=SCHED_NORMAL, nice=14, slack=100_000_000)
                self.assertTrue(enf._apply_tier3_pid(pid, None, timerslack_ns=100_000_000))
                for parent in (pid, pid + 1):
                    inherited_slack = int((self.proc / str(parent) / "timerslack_ns").read_text())
                    self.assertEqual(inherited_slack, 100_000_000)
                    self._add_worker(parent + 2, slack=inherited_slack)
                    self.syscalls.fork_worker(parent, parent + 2)
                self.assertEqual(self.syscalls.attrs[pid + 2].sched_nice, 0)
                self.assertEqual(self.syscalls.attrs[pid + 3].sched_nice, 14)
                if mode == "restart":
                    result = recover_state(str(self.state_path), self.syscalls, str(self.proc), str(self.cg))
                    self.assertTrue(result.clean, result.errors)
                else:
                    enf.apply(self._kwin_snapshot(pid, visible=True, focused=mode == "focus"),
                              PowerState("balanced", on_ac=False))
                self.assertEqual((self.proc / str(pid + 2) / "timerslack_ns").read_text().strip(), "50000")
                self.assertEqual((self.proc / str(pid + 3) / "timerslack_ns").read_text().strip(), "100000000")
                enf.restore_all()

    def test_f8_inherited_baseline_obeys_parent_fork_reset(self):
        from aurora_qos.syscalls import SCHED_FLAG_RESET_ON_FORK

        enf = self._inheritance_fixture(tier3_thread_demotion="on")
        self.syscalls.init_thread(12000, nice=-4, flags=SCHED_FLAG_RESET_ON_FORK, ioprio=DEFAULT_IOPRIO_BE)
        self.assertTrue(enf._apply_tier3_pid(12000, None))
        self._add_worker(12001)
        self._add_worker(12002)
        self.syscalls.attrs[12002].sched_flags = SCHED_FLAG_RESET_ON_FORK
        self.assertTrue(enf._restore_pid(12000))
        self.assertEqual(self.syscalls.attrs[12000].sched_nice, -4)
        self.assertEqual(self.syscalls.attrs[12000].sched_flags, SCHED_FLAG_RESET_ON_FORK)
        self.assertEqual(self.syscalls.attrs[12001].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[12001].sched_nice, 0)
        self.assertEqual(self.syscalls.attrs[12001].sched_flags, 0)
        self.assertEqual(self.syscalls.attrs[12002].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[12002].sched_nice, 0)
        self.assertEqual(self.syscalls.attrs[12002].sched_flags, SCHED_FLAG_RESET_ON_FORK)


if __name__ == "__main__":
    unittest.main()
