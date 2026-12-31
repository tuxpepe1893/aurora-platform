import errno
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "power") not in sys.path:
    sys.path.insert(0, str(ROOT / "power"))

from aurora_qos.adapters.base import CompositorAdapter, DesktopSnapshot, WindowInfo
from aurora_qos.compositor_rt import (
    COMPOSITOR_RT_PRIORITY,
    CompositorRTManager,
    check_binary_gate,
    check_drm_hardware_gate,
    check_rt_starvation_protection,
)
from aurora_qos.config import QosConfig
from aurora_qos.daemon import QosDaemon, UserSession, discover_user_session
from aurora_qos.power import PowerMonitor, PowerState
from aurora_qos.state import StateStore, recover_state
from aurora_qos.syscalls import (
    SCHED_BATCH,
    SCHED_FIFO,
    SCHED_FLAG_RESET_ON_FORK,
    SCHED_FLAG_UTIL_CLAMP_MIN,
    SCHED_NORMAL,
    SCHED_RR,
    SchedAttr,
    SyscallOps,
    UCLAMP_RESET,
)


class FakeSyscalls(SyscallOps):
    def __init__(self):
        self.uclamp_supported = True
        self.attrs: dict[int, SchedAttr] = {}
        self.set_calls: list[tuple[int, SchedAttr]] = []
        self.fail_tids: set[int] = set()

    def init_thread(
        self,
        tid: int,
        policy: int = SCHED_NORMAL,
        nice: int = 0,
        prio: int = 0,
        umin: int = 0,
        umax: int = 1024,
        flags: int = 0,
    ):
        a = SchedAttr()
        a.sched_policy = policy
        a.sched_nice = nice
        a.sched_priority = prio
        a.sched_flags = flags
        a.sched_util_min = umin
        a.sched_util_max = umax
        self.attrs[tid] = a

    def sched_getattr(self, tid: int) -> SchedAttr:
        if tid not in self.attrs:
            raise OSError(errno.ESRCH, "No such process")
        return self.attrs[tid].clone()

    def sched_setattr(self, tid: int, attr: SchedAttr) -> None:
        if tid in self.fail_tids:
            raise OSError(errno.EAGAIN, "Temporary failure")
        if tid not in self.attrs:
            raise OSError(errno.ESRCH, "No such process")
        from aurora_qos.syscalls import (
            SCHED_FLAG_KEEP_PARAMS,
            SCHED_FLAG_KEEP_POLICY,
            SCHED_FLAG_RESET_ON_FORK,
            SCHED_FLAG_UTIL_CLAMP_MAX,
            SCHED_FLAG_UTIL_CLAMP_MIN,
        )

        cur = self.attrs[tid].clone()
        if not (attr.sched_flags & SCHED_FLAG_KEEP_POLICY):
            cur.sched_policy = attr.sched_policy
            cur.sched_flags = attr.sched_flags
        if not (attr.sched_flags & SCHED_FLAG_KEEP_PARAMS):
            cur.sched_nice = attr.sched_nice
            cur.sched_priority = attr.sched_priority
        if attr.sched_flags & SCHED_FLAG_UTIL_CLAMP_MIN:
            cur.sched_util_min = 0 if attr.sched_util_min == UCLAMP_RESET else attr.sched_util_min
        if attr.sched_flags & SCHED_FLAG_UTIL_CLAMP_MAX:
            cur.sched_util_max = 1024 if attr.sched_util_max == UCLAMP_RESET else attr.sched_util_max
        self.attrs[tid] = cur
        self.set_calls.append((tid, attr.clone()))

    def ioprio_get(self, tid: int, who: int = 1) -> int:
        return 0

    def ioprio_set(self, tid: int, ioprio: int, who: int = 1) -> None:
        pass


class CompositorRTTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.proc = self.base / "proc"
        self.drm = self.base / "drm"
        self.sysctl = self.base / "sysctl"
        self.debug_sched = self.base / "debug_sched"
        self.cpu_root = self.base / "cpu"
        self.state_path = self.base / "state.json"
        for d in (self.proc, self.drm, self.sysctl, self.debug_sched, self.cpu_root):
            d.mkdir(parents=True)
        (self.cpu_root / "online").write_text("0-3\n", encoding="utf-8")

        # Default passing DRM hardware render node (apple) and legacy RT throttling.
        render = self.drm / "renderD128" / "device"
        render.mkdir(parents=True)
        (render / "uevent").write_text("DRIVER=apple\n", encoding="utf-8")
        (self.sysctl / "sched_rt_period_us").write_text("1000000\n", encoding="utf-8")
        (self.sysctl / "sched_rt_runtime_us").write_text("950000\n", encoding="utf-8")

        self.syscalls = FakeSyscalls()
        self.state = StateStore(str(self.state_path))

    def tearDown(self):
        self.tmp.cleanup()

    def _make_compositor_proc(self, pid: int, exe_target: str, starttime: int = 1234, tids=None, schedstat_ns: int = 0):
        pdir = self.proc / str(pid)
        pdir.mkdir(parents=True, exist_ok=True)
        os.symlink(exe_target, pdir / "exe")
        stat_fields = ["S"] + ["0"] * 18 + [str(starttime)] + ["0"] * 10
        (pdir / "stat").write_text(f"{pid} ({Path(exe_target).name}) " + " ".join(stat_fields) + "\n", encoding="utf-8")
        for tid in (tids or [pid]):
            tdir = pdir / "task" / str(tid)
            tdir.mkdir(parents=True, exist_ok=True)
            (tdir / "schedstat").write_text(f"{schedstat_ns} 0 1\n", encoding="utf-8")

    def _mock_root_stat(self, mode=0o100755, uid=0):
        st = os.stat_result((mode, 1, 1, 1, uid, 0, 1024, 0, 0, 0))
        real_stat = os.stat

        def _fake_stat(path, *args, **kwargs):
            s = str(path)
            if (
                s.endswith("/exe")
                or s.startswith("/usr/bin/")
                or s.startswith("/bin/")
                or s.startswith("/run/current-system/sw/bin/")
                or s.startswith("/nix/store/")
                or s == "/tmp/Hyprland"
            ):
                return st
            return real_stat(path, *args, **kwargs)

        return mock.patch("aurora_qos.compositor_rt.os.stat", side_effect=_fake_stat)

    def _manager(self, enabled=True):
        return CompositorRTManager(
            self.syscalls,
            self.state,
            enabled=enabled,
            proc_root=str(self.proc),
            drm_root=str(self.drm),
            proc_sys_kernel=str(self.sysctl),
            debug_sched=str(self.debug_sched),
            cpu_root=str(self.cpu_root),
        )

    def test_gnome_shell_explicitly_excluded(self):
        self._make_compositor_proc(501, "/usr/bin/gnome-shell")
        self.syscalls.init_thread(501)
        mgr = self._manager()
        with self._mock_root_stat():
            self.assertFalse(mgr.ensure_promoted(501, PowerState("balanced", on_ac=True), active=True, now=1.0))
        self.assertEqual(self.syscalls.set_calls, [])
        self.assertIn("excluded", mgr.last_gate_reason)

    def test_already_rt_kwin_and_already_rt_hyprland_never_touched(self):
        # kwin_wayland is explicitly excluded AND already RT -> zero syscalls.
        self._make_compositor_proc(502, "/usr/bin/kwin_wayland", tids=[502, 503])
        self.syscalls.init_thread(502, policy=SCHED_RR, prio=1)
        self.syscalls.init_thread(503, policy=SCHED_NORMAL)
        mgr = self._manager()
        with self._mock_root_stat():
            self.assertFalse(mgr.ensure_promoted(502, PowerState("balanced", on_ac=True), active=True, now=1.0))
        self.assertEqual(self.syscalls.set_calls, [])
        self.assertEqual(self.syscalls.attrs[502].sched_policy, SCHED_RR)

        # Allowlisted Hyprland with an existing RT thread -> untouched and never downgraded!
        self._make_compositor_proc(504, "/usr/bin/Hyprland", tids=[504, 505])
        self.syscalls.init_thread(504, policy=SCHED_NORMAL)
        self.syscalls.init_thread(505, policy=SCHED_FIFO, prio=10)
        with self._mock_root_stat():
            self.assertFalse(mgr.ensure_promoted(504, PowerState("balanced", on_ac=True), active=True, now=1.0))
        self.assertEqual(self.syscalls.set_calls, [])
        self.assertEqual(self.syscalls.attrs[505].sched_policy, SCHED_FIFO)

    def test_allowlisted_compositors_promote_and_respect_power_saver_and_battery_idle(self):
        for idx, exe in enumerate(("/usr/bin/Hyprland", "/usr/bin/sway", "/run/current-system/sw/bin/niri"), start=600):
            self._make_compositor_proc(idx, exe, starttime=100 + idx)
            self.syscalls.init_thread(idx, policy=SCHED_NORMAL)
            mgr = self._manager()
            with self._mock_root_stat():
                ok = mgr.ensure_promoted(idx, PowerState("balanced", on_ac=True), active=True, now=10.0)
            self.assertTrue(ok, exe)
            self.assertEqual(self.syscalls.attrs[idx].sched_policy, SCHED_RR)
            self.assertEqual(self.syscalls.attrs[idx].sched_priority, COMPOSITOR_RT_PRIORITY)
            self.assertTrue(self.syscalls.attrs[idx].sched_flags & SCHED_FLAG_RESET_ON_FORK)
            self.assertTrue(self.syscalls.attrs[idx].sched_flags & SCHED_FLAG_UTIL_CLAMP_MIN)
            self.assertEqual(self.syscalls.attrs[idx].sched_util_min, 512)

            # Switch to power-saver -> uclamp_min drops to 0.
            mgr.ensure_promoted(idx, PowerState("power-saver", on_ac=True), active=True, now=11.0)
            self.assertEqual(self.syscalls.attrs[idx].sched_util_min, 0)

            # Battery idle -> uclamp_min is 0.
            mgr.ensure_promoted(idx, PowerState("balanced", on_ac=False), active=False, now=12.0)
            self.assertEqual(self.syscalls.attrs[idx].sched_util_min, 0)

            # Clean restore back to CFS.
            self.assertTrue(mgr.restore())
            self.assertEqual(self.syscalls.attrs[idx].sched_policy, SCHED_NORMAL)

    def test_gate_failures_and_fair_server_support(self):
        # 1. Software-only DRM (vgem/vkms) blocks promotion.
        (self.drm / "renderD128" / "device" / "uevent").write_text("DRIVER=vkms\n", encoding="utf-8")
        ok, _ = check_drm_hardware_gate(str(self.drm))
        self.assertFalse(ok)

        # 2. Legacy rt_runtime == -1 without fair_server blocks promotion.
        (self.sysctl / "sched_rt_runtime_us").write_text("-1\n", encoding="utf-8")
        ok_rt, _ = check_rt_starvation_protection(str(self.sysctl), str(self.debug_sched), str(self.cpu_root))
        self.assertFalse(ok_rt)

        # 3. Linux 6.12+/7.x fair_server satisfies RT starvation protection when ALL online CPUs are active!
        for c in range(4):
            fs_cpu = self.debug_sched / "fair_server" / f"cpu{c}"
            fs_cpu.mkdir(parents=True)
            (fs_cpu / "runtime").write_text("50000000\n", encoding="utf-8")
            (fs_cpu / "period").write_text("1000000000\n", encoding="utf-8")
        ok_fs, reason = check_rt_starvation_protection(str(self.sysctl), str(self.debug_sched), str(self.cpu_root))
        self.assertTrue(ok_fs)
        self.assertIn("fair_server", reason)

        # 4. Untrusted binary path or group-writable binary fails Gate 1.
        (self.drm / "renderD128" / "device" / "uevent").write_text("DRIVER=apple\n", encoding="utf-8")
        self._make_compositor_proc(701, "/tmp/Hyprland")
        self.syscalls.init_thread(701)
        mgr = self._manager()
        with self._mock_root_stat():
            self.assertFalse(mgr.ensure_promoted(701, PowerState("balanced", on_ac=True), active=True, now=1.0))

        self._make_compositor_proc(702, "/usr/bin/Hyprland")
        self.syscalls.init_thread(702)
        with self._mock_root_stat(mode=0o100775, uid=0):  # group-writable!
            self.assertFalse(mgr.ensure_promoted(702, PowerState("balanced", on_ac=True), active=True, now=1.0))

    def test_schedstat_runaway_watchdog_demotes_for_session_without_killing(self):
        pid = 801
        self._make_compositor_proc(pid, "/usr/bin/Hyprland", starttime=4242, schedstat_ns=1_000_000_000)
        self.syscalls.init_thread(pid, policy=SCHED_NORMAL)
        mgr = self._manager()

        with self._mock_root_stat():
            self.assertTrue(mgr.ensure_promoted(pid, PowerState("balanced", on_ac=True), active=True, now=10.0))
        self.assertEqual(mgr.promoted_pid, pid)

        schedstat_file = self.proc / str(pid) / "task" / str(pid) / "schedstat"
        # Normal usage: +0.2 s CPU in 0.5 s wall -> safe.
        schedstat_file.write_text("1200000000 0 2\n", encoding="utf-8")
        self.assertFalse(mgr.check_watchdog(now=10.5))
        self.assertEqual(mgr.promoted_pid, pid)

        # Runaway spin: +1.6 s CPU inside 1.8 s wall -> triggers demotion!
        schedstat_file.write_text("2600000000 0 3\n", encoding="utf-8")
        self.assertTrue(mgr.check_watchdog(now=11.8))
        self.assertIsNone(mgr.promoted_pid)
        self.assertEqual(self.syscalls.attrs[pid].sched_policy, SCHED_NORMAL)

        # Cannot be re-promoted for the remainder of the session!
        with self._mock_root_stat():
            self.assertFalse(mgr.ensure_promoted(pid, PowerState("balanced", on_ac=True), active=True, now=20.0))
        self.assertIn("watchdog", mgr.last_gate_reason)

    def test_exe_inode_mismatch_rejected_by_binary_gate(self):
        self._make_compositor_proc(705, "/usr/bin/Hyprland")
        self.syscalls.init_thread(705)
        st_proc = os.stat_result((0o100755, 1111, 10, 1, 0, 0, 1024, 0, 0, 0))
        st_path = os.stat_result((0o100755, 2222, 10, 1, 0, 0, 1024, 0, 0, 0))

        def fake_stat(path, *_args, **_kwargs):
            if str(path).endswith("/exe"):
                return st_proc
            return st_path

        with mock.patch("aurora_qos.compositor_rt.os.stat", side_effect=fake_stat):
            ok, reason, _ = check_binary_gate(705, proc_root=str(self.proc))
        self.assertFalse(ok)
        self.assertIn("inode", reason)

    def test_no_rlimit_rttime_in_compositor_rt(self):
        src = (ROOT / "power" / "aurora_qos" / "compositor_rt.py").read_text(encoding="utf-8")
        self.assertNotIn("prlimit64", src)
        self.assertNotIn("setrlimit", src)

    def test_fair_server_no_false_positives(self):
        (self.sysctl / "sched_rt_runtime_us").write_text("-1\n", encoding="utf-8")
        (self.cpu_root / "online").write_text("0-2\n", encoding="utf-8")
        for c in range(4):
            fs_cpu = self.debug_sched / "fair_server" / f"cpu{c}"
            fs_cpu.mkdir(parents=True, exist_ok=True)
            (fs_cpu / "runtime").write_text("50000000\n", encoding="utf-8")
            (fs_cpu / "period").write_text("1000000000\n", encoding="utf-8")

        # 1. Offline cpu3 having runtime=0 is fine when all online CPUs (0-2) are active.
        (self.debug_sched / "fair_server" / "cpu3" / "runtime").write_text("0\n", encoding="utf-8")
        ok, _ = check_rt_starvation_protection(str(self.sysctl), str(self.debug_sched), str(self.cpu_root))
        self.assertTrue(ok)

        # 2. NO_FAIR_SERVER in sched/features MUST override active fair_server/cpu* directories!
        (self.debug_sched / "features").write_text("GENTLE_FAIR_SLEEPERS NO_FAIR_SERVER\n", encoding="utf-8")
        ok, reason = check_rt_starvation_protection(str(self.sysctl), str(self.debug_sched), str(self.cpu_root))
        self.assertFalse(ok)
        self.assertIn("NO_FAIR_SERVER", reason)

        # 3. Single online CPU with runtime == 0 MUST fail even if FAIR_SERVER is in sched/features (no fallthrough!).
        (self.debug_sched / "features").write_text("GENTLE_FAIR_SLEEPERS FAIR_SERVER\n", encoding="utf-8")
        (self.debug_sched / "fair_server" / "cpu2" / "runtime").write_text("0\n", encoding="utf-8")
        ok, reason = check_rt_starvation_protection(str(self.sysctl), str(self.debug_sched), str(self.cpu_root))
        self.assertFalse(ok)
        self.assertIn("cpu2", reason)

        # 4. All online CPUs runtime == 0 with FAIR_SERVER in sched/features MUST still fail (no fallthrough!).
        for c in range(3):
            (self.debug_sched / "fair_server" / f"cpu{c}" / "runtime").write_text("0\n", encoding="utf-8")
        ok, _ = check_rt_starvation_protection(str(self.sysctl), str(self.debug_sched), str(self.cpu_root))
        self.assertFalse(ok)

        # 5. Missing fair_server directory for an online CPU MUST fail.
        (self.cpu_root / "online").write_text("0-4\n", encoding="utf-8")
        for c in range(4):
            (self.debug_sched / "fair_server" / f"cpu{c}" / "runtime").write_text("50000000\n", encoding="utf-8")
        ok, reason = check_rt_starvation_protection(str(self.sysctl), str(self.debug_sched), str(self.cpu_root))
        self.assertFalse(ok)
        self.assertIn("cpu4", reason)

    def test_watchdog_catches_gt_2s_stall_and_ignores_benign_stall(self):
        pid = 805
        self._make_compositor_proc(pid, "/usr/bin/Hyprland", starttime=5555, schedstat_ns=1_000_000_000)
        self.syscalls.init_thread(pid, policy=SCHED_NORMAL)
        mgr = self._manager()

        with self._mock_root_stat():
            self.assertTrue(mgr.ensure_promoted(pid, PowerState("balanced", on_ac=True), active=True, now=10.0))

        schedstat_file = self.proc / str(pid) / "task" / str(pid) / "schedstat"
        # Benign 4.0 s stall with only 0.4 s CPU (10% burn rate) -> must NOT false-positive.
        schedstat_file.write_text("1400000000 0 2\n", encoding="utf-8")
        self.assertFalse(mgr.check_watchdog(now=14.0))
        self.assertEqual(mgr.promoted_pid, pid)

        # Runaway 3.0 s stall (> 2.0 s WATCHDOG_WINDOW_SECONDS) burning 2.8 s CPU (93% rate) -> MUST trigger!
        schedstat_file.write_text("4200000000 0 3\n", encoding="utf-8")
        self.assertTrue(mgr.check_watchdog(now=17.0))
        self.assertIsNone(mgr.promoted_pid)
        self.assertEqual(self.syscalls.attrs[pid].sched_policy, SCHED_NORMAL)
        self.assertIn((pid, 5555), mgr.demoted_sessions)

    def test_restore_retains_promoted_pid_until_sched_setattr_succeeds(self):
        pid = 806
        self._make_compositor_proc(pid, "/usr/bin/Hyprland", starttime=6666, schedstat_ns=1_000_000_000)
        self.syscalls.init_thread(pid, policy=SCHED_NORMAL)
        mgr = self._manager()

        with self._mock_root_stat():
            self.assertTrue(mgr.ensure_promoted(pid, PowerState("balanced", on_ac=True), active=True, now=10.0))
        self.assertEqual(mgr.promoted_pid, pid)

        # Transient failure on restore MUST keep promoted_pid and persisted state intact.
        self.syscalls.fail_tids.add(pid)
        self.assertFalse(mgr.restore())
        self.assertEqual(mgr.promoted_pid, pid)
        self.assertIsNotNone(self.state.compositor)
        self.assertEqual(self.syscalls.attrs[pid].sched_policy, SCHED_RR)

        # Once transient error clears, retry restore succeeds and clears promoted_pid + state.
        self.syscalls.fail_tids.discard(pid)
        self.assertTrue(mgr.restore())
        self.assertIsNone(mgr.promoted_pid)
        self.assertIsNone(self.state.compositor)
        self.assertEqual(self.syscalls.attrs[pid].sched_policy, SCHED_NORMAL)

    def test_codex_r3_02_compositor_rt_persistence_gating_indeterminate_stat_and_no_overwrite(self):
        """R3-02: Persist before SCHED_RR, retain on EIO starttime reads, never overwrite unresolved record."""
        import builtins

        pid1 = 808
        pid2 = 809
        self._make_compositor_proc(pid1, "/usr/bin/Hyprland", starttime=8801, schedstat_ns=1_000_000_000)
        self._make_compositor_proc(pid2, "/usr/bin/Hyprland", starttime=8802, schedstat_ns=1_000_000_000)
        self.syscalls.init_thread(pid1, policy=SCHED_NORMAL)
        self.syscalls.init_thread(pid2, policy=SCHED_NORMAL)
        mgr = self._manager()

        # 1. Failed StateStore.flush() (ENOSPC) MUST block SCHED_RR promotion completely!
        with self._mock_root_stat(), mock.patch.object(
            self.state, "flush", side_effect=OSError(errno.ENOSPC, "No space left on device")
        ):
            ok = mgr.ensure_promoted(pid1, PowerState("balanced", on_ac=True), active=True, now=10.0)
        self.assertFalse(ok)
        self.assertEqual(self.syscalls.set_calls, [])
        self.assertIsNone(mgr.promoted_pid)
        self.assertIsNone(self.state.compositor)
        self.assertEqual(self.syscalls.attrs[pid1].sched_policy, SCHED_NORMAL)

        # 2. Succeeding promotion MUST persist state.json IMMEDIATELY before SCHED_RR!
        with self._mock_root_stat():
            ok = mgr.ensure_promoted(pid1, PowerState("balanced", on_ac=True), active=True, now=11.0)
        self.assertTrue(ok)
        self.assertEqual(mgr.promoted_pid, pid1)
        self.assertEqual(self.syscalls.attrs[pid1].sched_policy, SCHED_RR)
        self.assertTrue(self.state_path.exists())
        disk_store = StateStore(str(self.state_path))
        self.assertTrue(disk_store.load())
        self.assertIsNotNone(disk_store.compositor)
        self.assertEqual(disk_store.compositor["pid"], pid1)

        # 3. Indeterminate EIO on /proc/<pid1>/stat MUST retain ownership across watchdog, update_uclamp, restore!
        real_open = builtins.open
        stat_pid1 = str(self.proc / str(pid1) / "stat")

        def eio_open(path, *args, **kwargs):
            if str(path) == stat_pid1:
                raise OSError(errno.EIO, "Input/output error")
            return real_open(path, *args, **kwargs)

        with mock.patch("builtins.open", side_effect=eio_open):
            self.assertFalse(mgr.check_watchdog(now=12.0))
            self.assertEqual(mgr.promoted_pid, pid1)
            self.assertIsNotNone(self.state.compositor)

            self.assertFalse(mgr.update_uclamp(PowerState("power-saver", on_ac=True), active=True))
            self.assertEqual(mgr.promoted_pid, pid1)
            self.assertIsNotNone(self.state.compositor)

            self.assertFalse(mgr.restore())
            self.assertEqual(mgr.promoted_pid, pid1)
            self.assertIsNotNone(self.state.compositor)
            self.assertEqual(self.syscalls.attrs[pid1].sched_policy, SCHED_RR)

            # 4. A new compositor pid2 MUST NOT overwrite unresolved pid1 record!
            with self._mock_root_stat():
                self.assertFalse(mgr.ensure_promoted(pid2, PowerState("balanced", on_ac=True), active=True, now=13.0))
            self.assertEqual(mgr.promoted_pid, pid1)
            self.assertEqual(self.state.compositor["pid"], pid1)
            self.assertEqual(self.syscalls.attrs[pid2].sched_policy, SCHED_NORMAL)

        # 5. Also verify fresh manager (promoted_pid=None) with EIO during adoption blocks pid2 overwrite!
        mgr2 = self._manager()
        with mock.patch("builtins.open", side_effect=eio_open), self._mock_root_stat():
            self.assertFalse(mgr2.ensure_promoted(pid2, PowerState("balanced", on_ac=True), active=True, now=14.0))
        self.assertIsNotNone(self.state.compositor)
        self.assertEqual(self.state.compositor["pid"], pid1)
        self.assertEqual(self.syscalls.attrs[pid2].sched_policy, SCHED_NORMAL)

        # 6. Once EIO clears, mgr2 adopts & restores pid1 cleanly, and THEN promotes pid2!
        with self._mock_root_stat():
            self.assertTrue(mgr2.ensure_promoted(pid2, PowerState("balanced", on_ac=True), active=True, now=15.0))
        self.assertEqual(self.syscalls.attrs[pid1].sched_policy, SCHED_NORMAL)
        self.assertEqual(mgr2.promoted_pid, pid2)
        self.assertEqual(self.syscalls.attrs[pid2].sched_policy, SCHED_RR)
        self.assertEqual(self.state.compositor["pid"], pid2)


class _StaticPowerMonitor(PowerMonitor):
    def __init__(self, state: PowerState):
        self._fixed = state

    def current(self, now: float | None = None) -> PowerState:
        return self._fixed


class _ScriptedAdapter(CompositorAdapter):
    name = "hyprland"
    has_visibility = True

    def __init__(self, snapshots: list[DesktopSnapshot | None]):
        self._snapshots = list(snapshots)
        self.closed = False
        self.connected = False

    def connect(self) -> bool:
        self.connected = True
        return True

    def poll_events(self, timeout: float = 0.0) -> bool:
        return False

    def snapshot(self) -> DesktopSnapshot | None:
        if not self._snapshots:
            return None
        return self._snapshots.pop(0)

    def close(self) -> None:
        self.closed = True


class DaemonSafetyAndRediscoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.proc = self.base / "proc"
        self.cg = self.base / "cgroup"
        self.drm = self.base / "drm"
        self.sysctl = self.base / "sysctl"
        self.debug_sched = self.base / "debug_sched"
        self.cpu_root = self.base / "cpu"
        self.run_dir = self.base / "run"
        for d in (self.proc, self.cg, self.drm, self.sysctl, self.debug_sched, self.cpu_root, self.run_dir):
            d.mkdir(parents=True)

        render = self.drm / "renderD128" / "device"
        render.mkdir(parents=True)
        (render / "uevent").write_text("DRIVER=apple\n", encoding="utf-8")
        (self.sysctl / "sched_rt_period_us").write_text("1000000\n", encoding="utf-8")
        (self.sysctl / "sched_rt_runtime_us").write_text("950000\n", encoding="utf-8")

        self.syscalls = FakeSyscalls()

    def tearDown(self):
        self.tmp.cleanup()

    def _make_proc(self, pid: int, comm: str, *, uid: int = 1000, starttime: int = 500, exe_target: str | None = None, schedstat_ns: int = 0):
        pdir = self.proc / str(pid)
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / "comm").write_text(comm + "\n", encoding="utf-8")
        (pdir / "cmdline").write_bytes(comm.encode("utf-8") + b"\x00")
        (pdir / "status").write_text(f"Name:\t{comm}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n", encoding="utf-8")
        (pdir / "cgroup").write_text(f"0::/user.slice/user-{uid}.slice/app.slice\n", encoding="utf-8")
        if exe_target is not None:
            os.symlink(exe_target, pdir / "exe")
        stat_fields = ["S"] + ["0"] * 18 + [str(starttime)] + ["0"] * 10
        (pdir / "stat").write_text(f"{pid} ({comm}) " + " ".join(stat_fields) + "\n", encoding="utf-8")
        tdir = pdir / "task" / str(pid)
        tdir.mkdir(parents=True, exist_ok=True)
        (tdir / "schedstat").write_text(f"{schedstat_ns} 0 1\n", encoding="utf-8")

    def test_hung_rt_compositor_triggers_watchdog_when_snapshot_returns_none(self):
        comp_pid = 850
        self._make_proc(comp_pid, "Hyprland", uid=1000, starttime=900, exe_target="/usr/bin/Hyprland", schedstat_ns=1_000_000_000)
        self._make_proc(901, "firefox", uid=1000, starttime=901)
        self.syscalls.init_thread(comp_pid, policy=SCHED_NORMAL)
        self.syscalls.init_thread(901, policy=SCHED_NORMAL)

        snap_ok = DesktopSnapshot(
            adapter="hyprland",
            compositor_pid=comp_pid,
            compositor_name="Hyprland",
            has_visibility=True,
            focused_pid=901,
            windows=(WindowInfo("w1", 901, "firefox", focused=True, visible=True),),
        )
        adapter = _ScriptedAdapter([snap_ok, None])
        session = UserSession(uid=1000, gid=1000, runtime_dir=str(self.base), app_slice_dir=None, background_slice_dir=None)

        st_root = os.stat_result((0o100755, 1, 1, 1, 0, 0, 1024, 0, 0, 0))
        real_stat = os.stat

        def fake_stat(path, *args, **kwargs):
            s = str(path)
            if s.endswith("/exe") or s == "/usr/bin/Hyprland":
                return st_root
            return real_stat(path, *args, **kwargs)

        daemon = QosDaemon(
            QosConfig(),
            state_path=str(self.run_dir / "state.json"),
            status_path=str(self.run_dir / "status.json"),
            cpu_root=str(self.cpu_root),
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            drm_root=str(self.drm),
            proc_sys_kernel=str(self.sysctl),
            debug_sched=str(self.debug_sched),
            syscalls=self.syscalls,
            power_monitor=_StaticPowerMonitor(PowerState("balanced", on_ac=True)),
            adapter=adapter,
            session=session,
        )

        try:
            with mock.patch("aurora_qos.compositor_rt.os.stat", side_effect=fake_stat):
                self.assertTrue(daemon.step(now=10.0, force_status=True))
            self.assertEqual(self.syscalls.attrs[comp_pid].sched_policy, SCHED_RR)
            self.assertEqual(daemon.compositor_rt.promoted_pid, comp_pid)

            # Verify status.json is 0644 and state.json is 0600!
            self.assertEqual(os.stat(self.run_dir / "status.json").st_mode & 0o777, 0o644)
            self.assertEqual(os.stat(self.run_dir / "state.json").st_mode & 0o777, 0o600)

            # Now compositor hangs (spins +1.7s CPU in 1.8s wall) AND stops answering IPC (snapshot() -> None).
            (self.proc / str(comp_pid) / "task" / str(comp_pid) / "schedstat").write_text("2700000000 0 2\n", encoding="utf-8")
            self.assertFalse(daemon.step(now=11.8))

            # Watchdog MUST have fired before early return, demoting to CFS and recording demoted_sessions!
            self.assertIsNone(daemon.compositor_rt.promoted_pid)
            self.assertEqual(self.syscalls.attrs[comp_pid].sched_policy, SCHED_NORMAL)
            self.assertIn((comp_pid, 900), daemon.compositor_rt.demoted_sessions)
            self.assertEqual(daemon.compositor_rt.last_gate_reason, "demoted by runaway watchdog")
        finally:
            daemon.shutdown()

    def test_adapter_loss_restores_stale_state_and_rediscovers_restarted_compositor(self):
        self._make_proc(910, "fgapp", uid=1000, starttime=101)
        self._make_proc(911, "hiddenapp", uid=1000, starttime=102)
        self.syscalls.init_thread(910, policy=SCHED_NORMAL)
        self.syscalls.init_thread(911, policy=SCHED_NORMAL, flags=SCHED_FLAG_RESET_ON_FORK)

        snap_hidden = DesktopSnapshot(
            adapter="hyprland",
            compositor_pid=None,
            compositor_name="Hyprland",
            has_visibility=True,
            focused_pid=910,
            windows=(
                WindowInfo("w1", 910, "fgapp", focused=True, visible=True),
                WindowInfo("w2", 911, "hiddenapp", focused=False, visible=False),
            ),
        )
        snap_restarted = DesktopSnapshot(
            adapter="hyprland",
            compositor_pid=None,
            compositor_name="Hyprland",
            has_visibility=True,
            focused_pid=911,
            windows=(WindowInfo("w2", 911, "hiddenapp", focused=True, visible=True),),
        )

        # First adapter succeeds for 2 ticks (demotes 911), then loses IPC (returns None).
        adapter1 = _ScriptedAdapter([snap_hidden, snap_hidden, None])
        # Second adapter represents the restarted compositor discovered on the next tick.
        adapter2 = _ScriptedAdapter([snap_restarted])
        adapters = [adapter1, adapter2]
        selected_count = [0]

        def fake_select(_cfg, _sess):
            selected_count[0] += 1
            a = adapters.pop(0)
            a.connect()
            return a

        session = UserSession(uid=1000, gid=1000, runtime_dir=str(self.base), app_slice_dir=None, background_slice_dir=None)
        daemon = QosDaemon(
            QosConfig(compositor_rt="off", tier3_thread_demotion="on"),
            state_path=str(self.run_dir / "state.json"),
            status_path=str(self.run_dir / "status.json"),
            cpu_root=str(self.cpu_root),
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            syscalls=self.syscalls,
            power_monitor=_StaticPowerMonitor(PowerState("balanced", on_ac=True)),
            session_discoverer=lambda: session,
            adapter_selector=fake_select,
        )

        try:
            # Tick 1 & 2: discover adapter1 and demote 911 after 1.5s grace.
            self.assertTrue(daemon.step(now=1.0))
            self.assertTrue(daemon.step(now=3.0))
            self.assertEqual(selected_count[0], 1)
            self.assertEqual(self.syscalls.attrs[911].sched_policy, SCHED_BATCH)
            self.assertEqual(self.syscalls.attrs[911].sched_nice, 10)

            # Tick 3: adapter1 returns None -> stale Tier-3 state MUST be restored and adapter cleared!
            self.assertFalse(daemon.step(now=4.0))
            self.assertTrue(adapter1.closed)
            self.assertIsNone(daemon.adapter)
            self.assertEqual(self.syscalls.attrs[911].sched_policy, SCHED_NORMAL)
            self.assertEqual(self.syscalls.attrs[911].sched_nice, 0)

            # Tick 4: next tick MUST immediately rediscover restarted compositor (adapter2)!
            self.assertTrue(daemon.step(now=4.5))
            self.assertEqual(selected_count[0], 2)
            self.assertIs(daemon.adapter, adapter2)
            self.assertEqual(self.syscalls.attrs[911].sched_util_min, 256)
        finally:
            daemon.shutdown()

    def test_once_mode_disables_compositor_rt_skips_state_json_and_restores(self):
        comp_pid = 860
        self._make_proc(comp_pid, "Hyprland", uid=1000, starttime=800, exe_target="/usr/bin/Hyprland")
        self._make_proc(920, "firefox", uid=1000, starttime=801)
        self.syscalls.init_thread(comp_pid, policy=SCHED_NORMAL)
        self.syscalls.init_thread(920, policy=SCHED_NORMAL)

        # Pre-populate a running daemon's state.json and status.json to ensure --once never touches them!
        state_file = self.run_dir / "state.json"
        status_file = self.run_dir / "status.json"
        sentinel = '{"sentinel": true}\n'
        status_sentinel = '{"running_daemon": true}\n'
        state_file.write_text(sentinel, encoding="utf-8")
        status_file.write_text(status_sentinel, encoding="utf-8")

        snap = DesktopSnapshot(
            adapter="hyprland",
            compositor_pid=comp_pid,
            compositor_name="Hyprland",
            has_visibility=True,
            focused_pid=920,
            windows=(WindowInfo("w1", 920, "firefox", focused=True, visible=True),),
        )
        session = UserSession(uid=1000, gid=1000, runtime_dir=str(self.base), app_slice_dir=None, background_slice_dir=None)
        st_root = os.stat_result((0o100755, 1, 1, 1, 0, 0, 1024, 0, 0, 0))

        daemon = QosDaemon(
            QosConfig(compositor_rt="auto"),
            state_path=str(state_file),
            status_path=str(status_file),
            cpu_root=str(self.cpu_root),
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            drm_root=str(self.drm),
            proc_sys_kernel=str(self.sysctl),
            debug_sched=str(self.debug_sched),
            syscalls=self.syscalls,
            power_monitor=_StaticPowerMonitor(PowerState("balanced", on_ac=True)),
            adapter=_ScriptedAdapter([snap]),
            session=session,
        )

        real_stat = os.stat

        def fake_stat(path, *args, **kwargs):
            s = str(path)
            if s.endswith("/exe") or s == "/usr/bin/Hyprland":
                return st_root
            return real_stat(path, *args, **kwargs)

        with mock.patch("aurora_qos.compositor_rt.os.stat", side_effect=fake_stat):
            rc = daemon.run(once=True)

        self.assertEqual(rc, 0)
        # Compositor must NEVER be promoted in --once mode.
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_policy, SCHED_NORMAL)
        # Running daemon's state.json and status.json must be completely untouched!
        self.assertEqual(state_file.read_text(encoding="utf-8"), sentinel)
        self.assertEqual(status_file.read_text(encoding="utf-8"), status_sentinel)
        # Focused app boost must be cleanly restored on exit!
        self.assertEqual(self.syscalls.attrs[920].sched_util_min, 0)

    def test_daemon_step_samples_post_snapshot_monotonic_time_for_watchdog(self):
        comp_pid = 870
        self._make_proc(comp_pid, "Hyprland", uid=1000, starttime=700, exe_target="/usr/bin/Hyprland", schedstat_ns=1_000_000_000)
        self._make_proc(930, "firefox", uid=1000, starttime=701)
        self.syscalls.init_thread(comp_pid, policy=SCHED_NORMAL)
        self.syscalls.init_thread(930, policy=SCHED_NORMAL)

        clock_now = [100.0]
        schedstat_path = self.proc / str(comp_pid) / "task" / str(comp_pid) / "schedstat"

        class _SlowStallingAdapter(CompositorAdapter):
            name = "hyprland"
            has_visibility = True

            def __init__(self):
                self.calls = 0

            def connect(self) -> bool:
                return True

            def poll_events(self, timeout: float = 0.0) -> bool:
                return False

            def snapshot(self) -> DesktopSnapshot | None:
                self.calls += 1
                if self.calls == 1:
                    return DesktopSnapshot(
                        adapter="hyprland",
                        compositor_pid=comp_pid,
                        compositor_name="Hyprland",
                        has_visibility=True,
                        focused_pid=930,
                        windows=(WindowInfo("w1", 930, "firefox", focused=True, visible=True),),
                    )
                # Simulate a 2.8 s IPC stall caused by a spinning SCHED_RR compositor!
                clock_now[0] += 2.8
                schedstat_path.write_text("3600000000 0 2\n", encoding="utf-8")
                return None

            def close(self) -> None:
                pass

        session = UserSession(uid=1000, gid=1000, runtime_dir=str(self.base), app_slice_dir=None, background_slice_dir=None)
        st_root = os.stat_result((0o100755, 1, 1, 1, 0, 0, 1024, 0, 0, 0))
        real_stat = os.stat

        def fake_stat(path, *args, **kwargs):
            s = str(path)
            if s.endswith("/exe") or s == "/usr/bin/Hyprland":
                return st_root
            return real_stat(path, *args, **kwargs)

        daemon = QosDaemon(
            QosConfig(),
            state_path=str(self.run_dir / "state.json"),
            status_path=str(self.run_dir / "status.json"),
            cpu_root=str(self.cpu_root),
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            drm_root=str(self.drm),
            proc_sys_kernel=str(self.sysctl),
            debug_sched=str(self.debug_sched),
            syscalls=self.syscalls,
            power_monitor=_StaticPowerMonitor(PowerState("balanced", on_ac=True)),
            adapter=_SlowStallingAdapter(),
            session=session,
            clock=lambda: clock_now[0],
        )

        try:
            with mock.patch("aurora_qos.compositor_rt.os.stat", side_effect=fake_stat):
                self.assertTrue(daemon.step(force_status=True))
            self.assertEqual(daemon.compositor_rt.promoted_pid, comp_pid)

            # Second step starts at t=100.0 (same timestamp!), stalls 2.8 s inside snapshot() -> post-snapshot clock is 102.8!
            self.assertFalse(daemon.step())
            self.assertIsNone(daemon.compositor_rt.promoted_pid)
            self.assertEqual(self.syscalls.attrs[comp_pid].sched_policy, SCHED_NORMAL)
            self.assertIn((comp_pid, 700), daemon.compositor_rt.demoted_sessions)
        finally:
            daemon.shutdown()

    def test_crash_restart_recovers_stale_state_and_adopts_retained_compositor(self):
        comp_pid = 880
        stale_pid = 940
        self._make_proc(comp_pid, "Hyprland", uid=1000, starttime=1200, exe_target="/usr/bin/Hyprland", schedstat_ns=500_000_000)
        self._make_proc(stale_pid, "oldapp", uid=1000, starttime=1201)
        cg_app = self.cg / "user.slice" / "user-1000.slice" / "app.slice" / "app-old.scope"
        cg_app.mkdir(parents=True)
        (cg_app / "cpu.weight").write_text("20\n", encoding="utf-8")

        # Simulate state left behind after a SIGKILL crash: compositor is still SCHED_RR, oldapp is SCHED_BATCH.
        self.syscalls.init_thread(comp_pid, policy=SCHED_RR, prio=5)
        self.syscalls.init_thread(stale_pid, policy=SCHED_BATCH, nice=10)

        state_file = self.run_dir / "state.json"
        pre_crash = StateStore(str(state_file))
        orig_cfs = SchedAttr()
        orig_cfs.sched_policy = SCHED_NORMAL
        orig_cfs.sched_nice = 0
        orig_cfs.sched_util_min = 0
        orig_cfs.sched_util_max = 1024
        pre_crash.record_compositor(comp_pid, comp_pid, 1200, orig_cfs, "/usr/bin/Hyprland")
        pre_crash.record_thread(stale_pid, stale_pid, 1201, orig_cfs, ioprio=None)
        pre_crash.record_cgroup_attr(str(cg_app), "cpu.weight", "100")
        pre_crash.flush(force=True)

        snap = DesktopSnapshot(
            adapter="hyprland",
            compositor_pid=comp_pid,
            compositor_name="Hyprland",
            has_visibility=True,
            focused_pid=None,
            windows=(),
        )
        session = UserSession(uid=1000, gid=1000, runtime_dir=str(self.base), app_slice_dir=None, background_slice_dir=None)
        st_root = os.stat_result((0o100755, 1, 1, 1, 0, 0, 1024, 0, 0, 0))
        real_stat = os.stat

        def fake_stat(path, *args, **kwargs):
            s = str(path)
            if s.endswith("/exe") or s == "/usr/bin/Hyprland":
                return st_root
            return real_stat(path, *args, **kwargs)

        # Fresh QosDaemon after crash-restart (without external --recover):
        daemon = QosDaemon(
            QosConfig(compositor_rt="auto"),
            state_path=str(state_file),
            status_path=str(self.run_dir / "status.json"),
            cpu_root=str(self.cpu_root),
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            drm_root=str(self.drm),
            proc_sys_kernel=str(self.sysctl),
            debug_sched=str(self.debug_sched),
            syscalls=self.syscalls,
            power_monitor=_StaticPowerMonitor(PowerState("balanced", on_ac=True)),
            adapter=_ScriptedAdapter([snap]),
            session=session,
            persist_state=True,
        )
        try:
            with mock.patch("aurora_qos.compositor_rt.os.stat", side_effect=fake_stat):
                self.assertTrue(daemon.step(now=10.0))
            # Stale demoted PID and cgroup MUST be restored on startup!
            self.assertEqual(self.syscalls.attrs[stale_pid].sched_policy, SCHED_NORMAL)
            self.assertEqual((cg_app / "cpu.weight").read_text().strip(), "100")
            # Compositor MUST NOT be orphaned into already_rt_pids; it is actively promoted & watchdogged!
            self.assertEqual(daemon.compositor_rt.already_rt_pids, set())
            self.assertEqual(daemon.compositor_rt.promoted_pid, comp_pid)
            self.assertEqual(self.syscalls.attrs[comp_pid].sched_policy, SCHED_RR)
        finally:
            daemon.shutdown()
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_policy, SCHED_NORMAL)

        # Also verify transient restore failure adopts live RT compositor into promoted_pid + watchdog!
        self.syscalls.init_thread(comp_pid, policy=SCHED_RR, prio=5)
        pre_crash2 = StateStore(str(state_file))
        pre_crash2.record_compositor(comp_pid, comp_pid, 1200, orig_cfs, "/usr/bin/Hyprland")
        pre_crash2.flush(force=True)
        self.syscalls.fail_tids.add(comp_pid)
        daemon2 = QosDaemon(
            QosConfig(compositor_rt="auto"),
            state_path=str(state_file),
            status_path=str(self.run_dir / "status.json"),
            cpu_root=str(self.cpu_root),
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            drm_root=str(self.drm),
            proc_sys_kernel=str(self.sysctl),
            debug_sched=str(self.debug_sched),
            syscalls=self.syscalls,
            power_monitor=_StaticPowerMonitor(PowerState("balanced", on_ac=True)),
            adapter=_ScriptedAdapter([snap]),
            session=session,
            persist_state=True,
        )
        try:
            daemon2.recover_stale_state(now=20.0)
            self.assertEqual(daemon2.compositor_rt.promoted_pid, comp_pid)
            self.assertEqual(daemon2.compositor_rt.already_rt_pids, set())
            self.syscalls.fail_tids.discard(comp_pid)
            # Watchdog can now trigger and demote the adopted compositor!
            (self.proc / str(comp_pid) / "task" / str(comp_pid) / "schedstat").write_text("2300000000 0 2\n", encoding="utf-8")
            self.assertTrue(daemon2.compositor_rt.check_watchdog(now=21.5))
            self.assertEqual(self.syscalls.attrs[comp_pid].sched_policy, SCHED_NORMAL)
        finally:
            daemon2.shutdown()

    def test_discover_user_session_prefers_logind_active_and_excludes_greeter(self):
        run_user = self.base / "run_user"
        systemd_run = self.base / "run_systemd"
        seats = systemd_run / "seats"
        sessions = systemd_run / "sessions"
        for d in (run_user / "42", run_user / "1000", seats, sessions):
            d.mkdir(parents=True)

        # Both GDM (uid 42) and human user (uid 1000) have wayland-0 + bus sockets (identical score!).
        for uid_s in ("42", "1000"):
            (run_user / uid_s / "wayland-0").write_text("", encoding="utf-8")
            (run_user / uid_s / "bus").write_text("", encoding="utf-8")

        real_lstat = os.lstat

        def fake_lstat(path, *args, **kwargs):
            st = real_lstat(path, *args, **kwargs)
            p = str(path)
            if p == str(run_user / "42"):
                return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, 42, 42, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))
            if p == str(run_user / "1000"):
                return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, 1000, 1000, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))
            return st

        # 1. With systemd-logind: seat0 ACTIVE=2 (user 1000), session 1 is greeter (uid 42) -> picks 1000!
        (seats / "seat0").write_text("ACTIVE=2\nACTIVE_UID=1000\n", encoding="utf-8")
        (sessions / "1").write_text("UID=42\nTYPE=wayland\nCLASS=greeter\nSTATE=online\nSEAT=seat0\n", encoding="utf-8")
        (sessions / "2").write_text("UID=1000\nTYPE=wayland\nCLASS=user\nSTATE=active\nSEAT=seat0\n", encoding="utf-8")
        with mock.patch("aurora_qos.daemon.os.lstat", side_effect=fake_lstat):
            sess = discover_user_session(str(run_user), str(self.cg), systemd_run_root=str(systemd_run))
        self.assertIsNotNone(sess)
        self.assertEqual(sess.uid, 1000)

        # 2. If seat0 ACTIVE is only the greeter (no logged-in user), do NOT attach to uid 42!
        (seats / "seat0").write_text("ACTIVE=1\nACTIVE_UID=42\n", encoding="utf-8")
        (sessions / "2").unlink()
        (run_user / "1000" / "wayland-0").unlink()
        (run_user / "1000" / "bus").unlink()
        (run_user / "1000").rmdir()
        with mock.patch("aurora_qos.daemon.os.lstat", side_effect=fake_lstat):
            sess_greeter_only = discover_user_session(str(run_user), str(self.cg), systemd_run_root=str(systemd_run))
        self.assertIsNone(sess_greeter_only)

        # 3. Fallback without /run/systemd: still excludes uid 42 (< 1000) and picks uid 1000!
        (run_user / "1000").mkdir()
        (run_user / "1000" / "wayland-0").write_text("", encoding="utf-8")
        (run_user / "1000" / "bus").write_text("", encoding="utf-8")
        with mock.patch("aurora_qos.daemon.os.lstat", side_effect=fake_lstat):
            sess_fb = discover_user_session(str(run_user), str(self.cg), systemd_run_root=str(self.base / "no-systemd"))
        self.assertIsNotNone(sess_fb)
        self.assertEqual(sess_fb.uid, 1000)

        # 4. Symlinked or wrong-UID-owned /run/user/1000 is rejected via lstat()!
        symlink_root = self.base / "run_user_symlink"
        symlink_root.mkdir()
        target_dir = self.base / "target_dir"
        target_dir.mkdir()
        os.symlink(str(target_dir), symlink_root / "1000")
        self.assertIsNone(discover_user_session(str(symlink_root), str(self.cg), systemd_run_root=str(self.base / "no-systemd")))

        # Wrong owner (e.g. owned by uid 999 instead of 1000):
        def fake_wrong_owner(path, *args, **kwargs):
            st = real_lstat(path, *args, **kwargs)
            if str(path) == str(run_user / "1000"):
                return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, 999, 999, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))
            return st

        with mock.patch("aurora_qos.daemon.os.lstat", side_effect=fake_wrong_owner):
            self.assertIsNone(discover_user_session(str(run_user), str(self.cg), systemd_run_root=str(self.base / "no-systemd")))

    def test_dynamic_background_slice_change_does_not_teardown_session(self):
        self._make_proc(950, "fgapp", uid=1000, starttime=150)
        self.syscalls.init_thread(950, policy=SCHED_NORMAL)

        snap = DesktopSnapshot(
            adapter="hyprland",
            compositor_pid=None,
            compositor_name="Hyprland",
            has_visibility=True,
            focused_pid=950,
            windows=(WindowInfo("w1", 950, "fgapp", focused=True, visible=True),),
        )
        adapter = _ScriptedAdapter([snap, snap])
        selected = [0]

        def fake_select(_cfg, _sess):
            selected[0] += 1
            adapter.connect()
            return adapter

        sessions_seq = [
            UserSession(uid=1000, gid=1000, runtime_dir=str(self.base), app_slice_dir=None, background_slice_dir=None),
            UserSession(
                uid=1000,
                gid=1000,
                runtime_dir=str(self.base),
                app_slice_dir=None,
                background_slice_dir=str(self.cg / "user.slice/user-1000.slice/user@1000.service/background.slice"),
            ),
        ]
        idx = [0]

        def fake_discover():
            s = sessions_seq[min(idx[0], len(sessions_seq) - 1)]
            idx[0] += 1
            return s

        daemon = QosDaemon(
            QosConfig(compositor_rt="off"),
            state_path=str(self.run_dir / "state.json"),
            status_path=str(self.run_dir / "status.json"),
            cpu_root=str(self.cpu_root),
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            syscalls=self.syscalls,
            power_monitor=_StaticPowerMonitor(PowerState("balanced", on_ac=True)),
            session_discoverer=fake_discover,
            adapter_selector=fake_select,
            persist_state=False,
        )
        try:
            self.assertTrue(daemon.step(now=1.0))
            self.assertEqual(selected[0], 1)
            self.assertFalse(adapter.closed)
            # 6 seconds later: session check runs and background_slice_dir appears -> NO teardown/reconnect!
            self.assertTrue(daemon.step(now=7.0))
            self.assertEqual(selected[0], 1)
            self.assertFalse(adapter.closed)
            self.assertIsNotNone(daemon.session.background_slice_dir)
        finally:
            daemon.shutdown()

    def test_codex_r4_08_failed_recovery_persistence_never_resurrects_or_deadlocks_compositor(self):
        """R4-08: flush_failed retains post-recovery store (no stale reload) & non-RT record never deadlocks promotion."""
        from aurora_qos.syscalls import SCHED_FLAG_RESET_ON_FORK, SCHED_IDLE

        comp_pid = 880
        self._make_proc(
            comp_pid,
            "Hyprland",
            uid=1000,
            starttime=1880,
            exe_target="/usr/bin/Hyprland",
            schedstat_ns=1_000_000_000,
        )
        self.syscalls.init_thread(
            comp_pid,
            policy=SCHED_RR,
            prio=5,
            umin=512,
            umax=1024,
            flags=SCHED_FLAG_RESET_ON_FORK,
        )
        state_file = self.run_dir / "state-r408.json"

        # Save a REAL post-promotion compositor record with written={"policy": SCHED_RR, "priority": 5, ...}.
        orig_cfs = SchedAttr()
        orig_cfs.sched_policy = SCHED_NORMAL
        orig_cfs.sched_nice = 0
        orig_cfs.sched_priority = 0
        orig_cfs.sched_flags = 0
        orig_cfs.sched_util_min = 0
        orig_cfs.sched_util_max = 1024
        pre_crash = StateStore(str(state_file))
        pre_crash.record_compositor(
            comp_pid,
            comp_pid,
            1880,
            orig_cfs,
            "/usr/bin/Hyprland",
            written={
                "policy": SCHED_RR,
                "priority": 5,
                "flags": SCHED_FLAG_RESET_ON_FORK,
                "uclamp_min": 512,
            },
        )
        pre_crash.flush(force=True)

        snap = DesktopSnapshot(
            adapter="hyprland",
            compositor_pid=comp_pid,
            compositor_name="Hyprland",
            has_visibility=True,
            focused_pid=None,
            windows=(),
        )
        adapter = _ScriptedAdapter([snap, snap, snap])
        session = UserSession(
            uid=1000,
            gid=1000,
            runtime_dir=str(self.base),
            app_slice_dir=None,
            background_slice_dir=None,
        )
        st_root = os.stat_result((0o100755, 1, 1, 1, 0, 0, 1024, 0, 0, 0))
        real_stat = os.stat

        def fake_stat(path, *args, **kwargs):
            s = str(path)
            if s.endswith("/exe") or s == "/usr/bin/Hyprland":
                return st_root
            return real_stat(path, *args, **kwargs)

        daemon = QosDaemon(
            QosConfig(compositor_rt="auto"),
            state_path=str(state_file),
            status_path=str(self.run_dir / "status-r408.json"),
            cpu_root=str(self.cpu_root),
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            drm_root=str(self.drm),
            proc_sys_kernel=str(self.sysctl),
            debug_sched=str(self.debug_sched),
            syscalls=self.syscalls,
            power_monitor=_StaticPowerMonitor(PowerState("balanced", on_ac=True)),
            adapter=adapter,
            session=session,
            persist_state=True,
            write_status=False,
        )

        # 1. Startup recovery restores SCHED_RR -> SCHED_NORMAL, then clearing state.json fails with EIO!
        real_unlink = os.unlink

        def fail_state_unlink(path, *args, **kwargs):
            if str(path) == str(state_file):
                raise OSError(errno.EIO, "Input/output error")
            return real_unlink(path, *args, **kwargs)

        with mock.patch("os.stat", side_effect=fake_stat), mock.patch("os.unlink", side_effect=fail_state_unlink):
            self.assertFalse(daemon.step(now=1.0))
            # Compositor WAS restored to CFS, exact post-recovery store is empty, stale file NOT reloaded!
            self.assertEqual(self.syscalls.attrs[comp_pid].sched_policy, SCHED_NORMAL)
            self.assertEqual(self.syscalls.attrs[comp_pid].sched_util_min, 0)
            self.assertIsNone(daemon.state.compositor)
            self.assertTrue(daemon._pending_recovery_flush)
            self.assertFalse(daemon._startup_recovered)
            self.assertTrue(state_file.exists())
            # While EIO persists, another step() retries unlink and still blocks new acquisition!
            self.assertFalse(daemon.step(now=2.0))
            self.assertEqual(self.syscalls.attrs[comp_pid].sched_policy, SCHED_NORMAL)
            self.assertIsNone(daemon.compositor_rt.promoted_pid)

        # 2. Once EIO clears, step() finishes deleting stale file and promotes compositor without deadlock!
        with mock.patch("os.stat", side_effect=fake_stat):
            self.assertTrue(daemon.step(now=3.0))
        self.assertFalse(daemon._pending_recovery_flush)
        self.assertTrue(daemon._startup_recovered)
        self.assertEqual(daemon.compositor_rt.promoted_pid, comp_pid)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_policy, SCHED_RR)
        daemon.shutdown()
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_policy, SCHED_NORMAL)

        # 3. Direct CompositorRTManager reconciliation of a retained NON-RT record (promoted_pid is None):
        #    External nice=-5 MUST be preserved while daemon-written uclamp_min=512 + RESET_ON_FORK are cleared,
        #    and promotion MUST NOT deadlock afterwards!
        self.syscalls.init_thread(
            comp_pid,
            policy=SCHED_NORMAL,
            nice=-5,
            umin=512,
            umax=1024,
            flags=SCHED_FLAG_RESET_ON_FORK,
        )
        store_nonrt = StateStore(str(self.run_dir / "state-nonrt.json"))
        store_nonrt.record_compositor(
            comp_pid,
            comp_pid,
            1880,
            orig_cfs,
            "/usr/bin/Hyprland",
            written={"policy": SCHED_RR, "priority": 5, "flags": SCHED_FLAG_RESET_ON_FORK, "uclamp_min": 512},
        )
        mgr = CompositorRTManager(
            self.syscalls,
            store_nonrt,
            enabled=True,
            persist_state=True,
            proc_root=str(self.proc),
            drm_root=str(self.drm),
            proc_sys_kernel=str(self.sysctl),
            debug_sched=str(self.debug_sched),
            cpu_root=str(self.cpu_root),
        )
        # First with EPERM on sched_setattr -> retains unresolved record and blocks new promotion.
        self.syscalls.fail_tids.add(comp_pid)
        with mock.patch("os.stat", side_effect=fake_stat):
            self.assertFalse(mgr.ensure_promoted(comp_pid, PowerState("balanced", on_ac=True), active=True, now=4.0))
        self.assertIsNotNone(store_nonrt.compositor)
        self.assertIsNone(mgr.promoted_pid)

        # Clear EPERM -> restore() reconciles non-RT record independently of promoted_pid, preserving nice=-5!
        self.syscalls.fail_tids.clear()
        self.assertTrue(mgr.restore())
        self.assertIsNone(store_nonrt.compositor)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_nice, -5)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_util_min, 0)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_flags & SCHED_FLAG_RESET_ON_FORK, 0)

        # Now promotion succeeds cleanly!
        with mock.patch("os.stat", side_effect=fake_stat):
            self.assertTrue(mgr.ensure_promoted(comp_pid, PowerState("balanced", on_ac=True), active=True, now=5.0))
        self.assertEqual(mgr.promoted_pid, comp_pid)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_policy, SCHED_RR)

        # 4. Retained record whose live policy became SCHED_IDLE (non-RT protected) STILL restores uclamp_min via KEEP_ALL!
        self.syscalls.init_thread(comp_pid, policy=SCHED_IDLE, nice=0, umin=512, umax=1024)
        store_idle = StateStore(str(self.run_dir / "state-idle.json"))
        store_idle.record_compositor(
            comp_pid,
            comp_pid,
            1880,
            orig_cfs,
            "/usr/bin/Hyprland",
            written={"policy": SCHED_RR, "priority": 5, "flags": SCHED_FLAG_RESET_ON_FORK, "uclamp_min": 512},
        )
        mgr_idle = CompositorRTManager(
            self.syscalls,
            store_idle,
            enabled=True,
            persist_state=False,
            proc_root=str(self.proc),
            drm_root=str(self.drm),
            proc_sys_kernel=str(self.sysctl),
            debug_sched=str(self.debug_sched),
            cpu_root=str(self.cpu_root),
        )
        self.assertTrue(mgr_idle.reconcile_retained_state(now=6.0))
        self.assertIsNone(store_idle.compositor)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_policy, SCHED_IDLE)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_util_min, 0)

    def test_codex_r5_03_compositor_uclamp_update_persists_write_ahead_before_syscall(self):
        """R5-03: update_uclamp() persists pending_written['uclamp_min'] BEFORE sched_setattr for crash recovery."""
        comp_pid = 881
        self._make_proc(
            comp_pid,
            "Hyprland",
            uid=1000,
            starttime=1881,
            exe_target="/usr/bin/Hyprland",
            schedstat_ns=1_000_000_000,
        )
        self.syscalls.init_thread(comp_pid, policy=SCHED_NORMAL, nice=0, umin=30, umax=960)
        state_file = self.run_dir / "state-r503.json"
        store = StateStore(str(state_file))
        mgr = CompositorRTManager(
            self.syscalls,
            store,
            enabled=True,
            persist_state=True,
            proc_root=str(self.proc),
            drm_root=str(self.drm),
            proc_sys_kernel=str(self.sysctl),
            debug_sched=str(self.debug_sched),
            cpu_root=str(self.cpu_root),
        )
        st_root = os.stat_result((0o100755, 1, 1, 1, 0, 0, 1024, 0, 0, 0))
        real_stat = os.stat

        def fake_stat(path, *args, **kwargs):
            s = str(path)
            if s.endswith("/exe") or s == "/usr/bin/Hyprland":
                return st_root
            return real_stat(path, *args, **kwargs)

        with mock.patch("os.stat", side_effect=fake_stat):
            self.assertTrue(mgr.ensure_promoted(comp_pid, PowerState("balanced", on_ac=True), active=True, now=1.0))
        store.flush(force=True)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_util_min, 512)

        # Capture exact on-disk state.json DURING sched_setattr (simulating crash before commit flush!).
        crashed_disk_bytes: list[bytes] = []
        orig_setattr = self.syscalls.sched_setattr

        def capture_then_apply(tid, attr):
            if tid == comp_pid:
                crashed_disk_bytes.append(state_file.read_bytes())
            return orig_setattr(tid, attr)

        with mock.patch.object(self.syscalls, "sched_setattr", side_effect=capture_then_apply):
            self.assertTrue(mgr.update_uclamp(PowerState("balanced", on_ac=False), active=True))
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_util_min, 256)
        self.assertEqual(len(crashed_disk_bytes), 1)

        # Simulate crash immediately after sched_setattr applied 256 (before commit flush):
        crash_file = self.run_dir / "state-r503-crashed.json"
        crash_file.write_bytes(crashed_disk_bytes[0])
        disk_check = StateStore(str(crash_file))
        self.assertTrue(disk_check.load())
        self.assertEqual(disk_check.compositor["written"]["uclamp_min"], 512)
        self.assertEqual(disk_check.compositor["pending_written"]["uclamp_min"], 256)

        # Recovery MUST restore BOTH SCHED_NORMAL AND uclamp_min=30 (NOT leave 256 active)!
        res = recover_state(str(crash_file), syscalls=self.syscalls, proc_root=str(self.proc), cgroup_root=str(self.cg))
        self.assertTrue(res.clean)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_util_min, 30)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_util_max, 960)
        self.assertFalse(crash_file.exists())

    def test_codex_r5_04_compositor_restore_and_update_preserve_external_sched_and_uclamp_max(self):
        """R5-04: Active restore() and update_uclamp() relinquish external SCHED_FIFO/uclamp_max changes."""
        comp_pid = 882
        self._make_proc(
            comp_pid,
            "Hyprland",
            uid=1000,
            starttime=1882,
            exe_target="/usr/bin/Hyprland",
            schedstat_ns=1_000_000_000,
        )
        st_root = os.stat_result((0o100755, 1, 1, 1, 0, 0, 1024, 0, 0, 0))
        real_stat = os.stat

        def fake_stat(path, *args, **kwargs):
            s = str(path)
            if s.endswith("/exe") or s == "/usr/bin/Hyprland":
                return st_root
            return real_stat(path, *args, **kwargs)

        # Case A: External change to SCHED_FIFO prio 4 & uclamp_max=810 -> restore() preserves them, restores uclamp_min!
        self.syscalls.init_thread(comp_pid, policy=SCHED_NORMAL, nice=0, umin=30, umax=960)
        store_a = StateStore(str(self.run_dir / "state-r504a.json"))
        mgr_a = CompositorRTManager(
            self.syscalls,
            store_a,
            enabled=True,
            persist_state=True,
            proc_root=str(self.proc),
            drm_root=str(self.drm),
            proc_sys_kernel=str(self.sysctl),
            debug_sched=str(self.debug_sched),
            cpu_root=str(self.cpu_root),
        )
        with mock.patch("os.stat", side_effect=fake_stat):
            self.assertTrue(mgr_a.ensure_promoted(comp_pid, PowerState("balanced", on_ac=True), active=True, now=1.0))
        self.syscalls.attrs[comp_pid].sched_policy = SCHED_FIFO
        self.syscalls.attrs[comp_pid].sched_priority = 4
        self.syscalls.attrs[comp_pid].sched_util_max = 810

        self.assertTrue(mgr_a.restore())
        self.assertIsNone(mgr_a.promoted_pid)
        self.assertIsNone(store_a.compositor)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_policy, SCHED_FIFO)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_priority, 4)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_util_max, 810)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_util_min, 30)

        # Case B: External change to SCHED_FIFO prio 4 & uclamp_max=810 -> update_uclamp() NEVER reimposes SCHED_RR!
        self.syscalls.init_thread(comp_pid, policy=SCHED_NORMAL, nice=0, umin=30, umax=960)
        store_b = StateStore(str(self.run_dir / "state-r504b.json"))
        mgr_b = CompositorRTManager(
            self.syscalls,
            store_b,
            enabled=True,
            persist_state=True,
            proc_root=str(self.proc),
            drm_root=str(self.drm),
            proc_sys_kernel=str(self.sysctl),
            debug_sched=str(self.debug_sched),
            cpu_root=str(self.cpu_root),
        )
        with mock.patch("os.stat", side_effect=fake_stat):
            self.assertTrue(mgr_b.ensure_promoted(comp_pid, PowerState("balanced", on_ac=True), active=True, now=2.0))
        self.syscalls.attrs[comp_pid].sched_policy = SCHED_FIFO
        self.syscalls.attrs[comp_pid].sched_priority = 4
        self.syscalls.attrs[comp_pid].sched_util_max = 810

        self.assertFalse(mgr_b.update_uclamp(PowerState("balanced", on_ac=False), active=True))
        self.assertIsNone(mgr_b.promoted_pid)
        self.assertIsNone(store_b.compositor)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_policy, SCHED_FIFO)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_priority, 4)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_util_max, 810)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_util_min, 30)

        # Case C: External change to SCHED_FIFO prio 4, uclamp_max=810, AND uclamp_min=400 -> restore() makes ZERO syscalls!
        self.syscalls.init_thread(comp_pid, policy=SCHED_NORMAL, nice=0, umin=30, umax=960)
        store_c = StateStore(str(self.run_dir / "state-r504c.json"))
        mgr_c = CompositorRTManager(
            self.syscalls,
            store_c,
            enabled=True,
            persist_state=True,
            proc_root=str(self.proc),
            drm_root=str(self.drm),
            proc_sys_kernel=str(self.sysctl),
            debug_sched=str(self.debug_sched),
            cpu_root=str(self.cpu_root),
        )
        with mock.patch("os.stat", side_effect=fake_stat):
            self.assertTrue(mgr_c.ensure_promoted(comp_pid, PowerState("balanced", on_ac=True), active=True, now=3.0))
        self.syscalls.attrs[comp_pid].sched_policy = SCHED_FIFO
        self.syscalls.attrs[comp_pid].sched_priority = 4
        self.syscalls.attrs[comp_pid].sched_util_max = 810
        self.syscalls.attrs[comp_pid].sched_util_min = 400
        calls_before = len(self.syscalls.set_calls)

        self.assertTrue(mgr_c.restore())
        self.assertEqual(len(self.syscalls.set_calls), calls_before)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_policy, SCHED_FIFO)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_util_min, 400)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_util_max, 810)

    def test_codex_r6_01_compositor_crash_recovery_clamps_and_einval_sched_only_fallback(self):
        """R6-01: Crash recovery validates (uclamp_min, uclamp_max) and falls back to sched-only on EINVAL."""
        from aurora_qos.syscalls import SCHED_FLAG_UTIL_CLAMP_MAX

        class _KernelValidatingSyscalls(FakeSyscalls):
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
                        raise OSError(errno.EINVAL, "uclamp_min > uclamp_max")
                return super().sched_setattr(tid, attr)

        comp_pid = 890
        self._make_proc(comp_pid, "Hyprland", uid=1000, starttime=1890, exe_target="/usr/bin/Hyprland")
        vsys = _KernelValidatingSyscalls()

        # Case A: orig uclamp_min=400, battery promoted to SCHED_RR/5 with uclamp_min=256,
        # compositor lowers unowned uclamp_max=300 -> recover_state() constrains uclamp_min=300 & demotes to CFS!
        vsys.init_thread(comp_pid, policy=SCHED_RR, prio=COMPOSITOR_RT_PRIORITY, umin=256, umax=300, flags=SCHED_FLAG_RESET_ON_FORK)
        sf_a = self.run_dir / "state-r601a.json"
        st_a = StateStore(str(sf_a))
        st_a.compositor = {
            "pid": comp_pid,
            "tid": comp_pid,
            "starttime": 1890,
            "policy": SCHED_NORMAL,
            "nice": 0,
            "priority": 0,
            "flags": 0,
            "uclamp_min": 400,
            "uclamp_max": 1024,
            "exe": "/usr/bin/Hyprland",
            "owned": ["sched", "uclamp_min"],
            "written": {"policy": SCHED_RR, "priority": COMPOSITOR_RT_PRIORITY, "flags": SCHED_FLAG_RESET_ON_FORK, "uclamp_min": 256},
        }
        st_a.dirty = True
        st_a.flush(force=True)
        res_a = recover_state(str(sf_a), syscalls=vsys, proc_root=str(self.proc), cgroup_root=str(self.cg))
        self.assertTrue(res_a.clean)
        self.assertEqual(vsys.attrs[comp_pid].sched_policy, SCHED_NORMAL)
        self.assertEqual(vsys.attrs[comp_pid].sched_priority, 0)
        self.assertEqual(vsys.attrs[comp_pid].sched_util_min, 300)
        self.assertEqual(vsys.attrs[comp_pid].sched_util_max, 300)
        self.assertFalse(sf_a.exists())

        # Case B: Concurrent EINVAL on clamp restore -> MUST immediately retry scheduler-only restoration
        # so compositor is NEVER left stuck in SCHED_RR/5, while retaining ONLY unresolved clamp ownership!
        vsys.init_thread(comp_pid, policy=SCHED_RR, prio=COMPOSITOR_RT_PRIORITY, umin=256, umax=500, flags=SCHED_FLAG_RESET_ON_FORK)
        sf_b = self.run_dir / "state-r601b.json"
        st_b = StateStore(str(sf_b))
        st_b.compositor = {
            "pid": comp_pid,
            "tid": comp_pid,
            "starttime": 1890,
            "policy": SCHED_NORMAL,
            "nice": 0,
            "priority": 0,
            "flags": 0,
            "uclamp_min": 400,
            "uclamp_max": 1024,
            "exe": "/usr/bin/Hyprland",
            "owned": ["sched", "uclamp_min"],
            "written": {"policy": SCHED_RR, "priority": COMPOSITOR_RT_PRIORITY, "flags": SCHED_FLAG_RESET_ON_FORK, "uclamp_min": 256},
        }
        st_b.dirty = True
        st_b.flush(force=True)
        orig_set = vsys.sched_setattr

        def einval_on_clamp(tid, attr):
            if tid == comp_pid and (attr.sched_flags & (SCHED_FLAG_UTIL_CLAMP_MIN | SCHED_FLAG_UTIL_CLAMP_MAX)):
                raise OSError(errno.EINVAL, "Concurrent clamp constraint")
            return orig_set(tid, attr)

        with mock.patch.object(vsys, "sched_setattr", side_effect=einval_on_clamp):
            res_b = recover_state(str(sf_b), syscalls=vsys, proc_root=str(self.proc), cgroup_root=str(self.cg))
        self.assertFalse(res_b.clean)
        self.assertEqual(vsys.attrs[comp_pid].sched_policy, SCHED_NORMAL)
        self.assertEqual(vsys.attrs[comp_pid].sched_priority, 0)
        self.assertIsNotNone(res_b.retained_store.compositor)
        self.assertEqual(res_b.retained_store.compositor["owned"], ["uclamp_min"])

    def test_codex_r6_02_disabled_compositor_rt_retried_across_steps_without_session_or_pid(self):
        """R6-02: Disabled compositor_rt retries mandatory demotion on every step even with no session or pid=None."""
        comp_pid = 891
        self._make_proc(
            comp_pid,
            "Hyprland",
            uid=1000,
            starttime=1891,
            exe_target="/usr/bin/Hyprland",
            schedstat_ns=1_000_000_000,
        )
        self.syscalls.init_thread(
            comp_pid,
            policy=SCHED_RR,
            prio=COMPOSITOR_RT_PRIORITY,
            umin=512,
            umax=1024,
            flags=SCHED_FLAG_RESET_ON_FORK,
        )
        state_file = self.run_dir / "state-r602.json"
        st = StateStore(str(state_file))
        st.compositor = {
            "pid": comp_pid,
            "tid": comp_pid,
            "starttime": 1891,
            "policy": SCHED_NORMAL,
            "nice": 0,
            "priority": 0,
            "flags": 0,
            "uclamp_min": 0,
            "uclamp_max": 1024,
            "exe": "/usr/bin/Hyprland",
            "owned": ["sched", "uclamp_min"],
            "written": {"policy": SCHED_RR, "priority": COMPOSITOR_RT_PRIORITY, "flags": SCHED_FLAG_RESET_ON_FORK, "uclamp_min": 512},
        }
        st.dirty = True
        st.flush(force=True)

        class _NoPidFallbackAdapter(CompositorAdapter):
            name = "fallback"
            has_visibility = False
            def connect(self) -> bool: return True
            def poll_events(self, timeout: float = 0.0) -> bool: return False
            def snapshot(self) -> DesktopSnapshot:
                return DesktopSnapshot(adapter="fallback", compositor_pid=None, compositor_name="", windows=(), has_visibility=False)
            def close(self) -> None: pass

        # Transient EPERM during startup recovery -> daemon adopts compositor with compositor_rt="off".
        self.syscalls.fail_tids.add(comp_pid)
        daemon = QosDaemon(
            QosConfig(compositor_rt="off"),
            state_path=str(state_file),
            status_path=str(self.run_dir / "status-r602.json"),
            cpu_root=str(self.cpu_root),
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            drm_root=str(self.drm),
            proc_sys_kernel=str(self.sysctl),
            debug_sched=str(self.debug_sched),
            syscalls=self.syscalls,
            power_monitor=PowerMonitor(profile_reader=lambda: "balanced", ac_reader=lambda: True),
            adapter=_NoPidFallbackAdapter(),
            session=UserSession(1000, 1000, str(self.base), None, None),
            persist_state=True,
            write_status=False,
        )
        daemon.step(now=1.0)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_policy, SCHED_RR)
        self.assertEqual(daemon.compositor_rt.promoted_pid, comp_pid)

        # Clear transient failure -> next step MUST immediately demote compositor even with compositor_pid=None!
        self.syscalls.fail_tids.clear()
        daemon.step(now=2.0)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_util_min, 0)
        self.assertIsNone(daemon.compositor_rt.promoted_pid)
        self.assertIsNone(daemon.state.compositor)
        self.assertFalse(state_file.exists())

    def test_codex_r6_03_legacy_compositor_recovery_and_adoption_conservative_signature(self):
        """R6-03: Legacy compositor records require SCHED_RR/5, known uclamp_min target, and NEVER restore uclamp_max."""
        comp_pid = 892
        self._make_proc(comp_pid, "Hyprland", uid=1000, starttime=1892, exe_target="/usr/bin/Hyprland")
        legacy_comp = {
            "pid": comp_pid,
            "tid": comp_pid,
            "starttime": 1892,
            "policy": SCHED_NORMAL,
            "nice": 0,
            "priority": 0,
            "flags": 0,
            "uclamp_min": 0,
            "uclamp_max": 960,
            "exe": "/usr/bin/Hyprland",
        }

        # Case A: External SCHED_FIFO/4 with (400, 810) -> recover_state() AND adoption MUST preserve ALL of them!
        self.syscalls.init_thread(comp_pid, policy=SCHED_FIFO, prio=4, umin=400, umax=810)
        sf_a = self.run_dir / "state-r603a.json"
        st_a = StateStore(str(sf_a))
        st_a.compositor = dict(legacy_comp)
        st_a.dirty = True
        st_a.flush(force=True)
        res_a = recover_state(str(sf_a), syscalls=self.syscalls, proc_root=str(self.proc), cgroup_root=str(self.cg))
        self.assertTrue(res_a.clean)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_policy, SCHED_FIFO)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_priority, 4)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_util_min, 400)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_util_max, 810)

        # Adoption via reconcile_retained_state() MUST NOT adopt external SCHED_FIFO/4!
        st_adopt = StateStore(str(self.run_dir / "state-r603-adopt.json"))
        st_adopt.compositor = dict(legacy_comp)
        mgr = CompositorRTManager(
            self.syscalls,
            st_adopt,
            enabled=True,
            persist_state=False,
            proc_root=str(self.proc),
            drm_root=str(self.drm),
            proc_sys_kernel=str(self.sysctl),
            debug_sched=str(self.debug_sched),
            cpu_root=str(self.cpu_root),
        )
        self.assertTrue(mgr.reconcile_retained_state(now=1.0))
        self.assertIsNone(mgr.promoted_pid)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_policy, SCHED_FIFO)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_util_min, 400)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_util_max, 810)

        # Case B: True legacy Aurora SCHED_RR/5 + uclamp_min=512 + custom uclamp_max=810 -> demotes to CFS & uclamp_min=0
        # while NEVER touching uclamp_max=810!
        self.syscalls.init_thread(comp_pid, policy=SCHED_RR, prio=COMPOSITOR_RT_PRIORITY, umin=512, umax=810, flags=SCHED_FLAG_RESET_ON_FORK)
        sf_b = self.run_dir / "state-r603b.json"
        st_b = StateStore(str(sf_b))
        st_b.compositor = dict(legacy_comp)
        st_b.dirty = True
        st_b.flush(force=True)
        res_b = recover_state(str(sf_b), syscalls=self.syscalls, proc_root=str(self.proc), cgroup_root=str(self.cg))
        self.assertTrue(res_b.clean)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_util_min, 0)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_util_max, 810)

    def test_codex_r6_13_active_compositor_ownership_relinquished_before_fast_path(self):
        """R6-13: Live inspection runs before unchanged-desired fast path; relinquished uclamp/sched never re-imposed."""
        comp_pid = 893
        self._make_proc(
            comp_pid,
            "Hyprland",
            uid=1000,
            starttime=1893,
            exe_target="/usr/bin/Hyprland",
            schedstat_ns=1_000_000_000,
        )
        st_root = os.stat_result((0o100755, 1, 1, 1, 0, 0, 1024, 0, 0, 0))
        real_stat = os.stat

        def fake_stat(path, *args, **kwargs):
            s = str(path)
            if s.endswith("/exe") or s == "/usr/bin/Hyprland":
                return st_root
            return real_stat(path, *args, **kwargs)

        # Case A: Independent uclamp_min change prunes persisted ownership even when desired is unchanged (AC active=512)!
        self.syscalls.init_thread(comp_pid, policy=SCHED_NORMAL, nice=0, umin=30, umax=960)
        store_a = StateStore(str(self.run_dir / "state-r613a.json"))
        mgr_a = CompositorRTManager(
            self.syscalls,
            store_a,
            enabled=True,
            persist_state=True,
            proc_root=str(self.proc),
            drm_root=str(self.drm),
            proc_sys_kernel=str(self.sysctl),
            debug_sched=str(self.debug_sched),
            cpu_root=str(self.cpu_root),
        )
        with mock.patch("os.stat", side_effect=fake_stat):
            self.assertTrue(mgr_a.ensure_promoted(comp_pid, PowerState("balanced", on_ac=True), active=True, now=1.0))
        # Compositor changes uclamp_min to 400; calling update_uclamp with SAME AC power (desired=512) MUST inspect & prune!
        self.syscalls.attrs[comp_pid].sched_util_min = 400
        self.assertFalse(mgr_a.update_uclamp(PowerState("balanced", on_ac=True), active=True))
        self.assertNotIn("uclamp_min", store_a.compositor.get("owned", []))
        self.assertNotIn("uclamp_min", store_a.compositor.get("written", {}))
        # Later compositor itself picks 512 (matching old target!) -> battery update & restore MUST leave 512 untouched!
        self.syscalls.attrs[comp_pid].sched_util_min = 512
        self.assertFalse(mgr_a.update_uclamp(PowerState("balanced", on_ac=False), active=True))
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_util_min, 512)
        self.assertTrue(mgr_a.restore())
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_util_min, 512)

        # Case B: External transition back to SCHED_NORMAL with unchanged desired=512 is immediately detected AND
        # blocks automatic re-promotion on subsequent ensure_promoted() until reset_eligibility()!
        self.syscalls.init_thread(comp_pid, policy=SCHED_NORMAL, nice=0, umin=30, umax=960)
        store_b = StateStore(str(self.run_dir / "state-r613b.json"))
        mgr_b = CompositorRTManager(
            self.syscalls,
            store_b,
            enabled=True,
            persist_state=True,
            proc_root=str(self.proc),
            drm_root=str(self.drm),
            proc_sys_kernel=str(self.sysctl),
            debug_sched=str(self.debug_sched),
            cpu_root=str(self.cpu_root),
        )
        with mock.patch("os.stat", side_effect=fake_stat):
            self.assertTrue(mgr_b.ensure_promoted(comp_pid, PowerState("balanced", on_ac=True), active=True, now=2.0))
            self.syscalls.attrs[comp_pid].sched_policy = SCHED_NORMAL
            self.syscalls.attrs[comp_pid].sched_priority = 0
            # Same power state (desired == 512) -> MUST detect external policy change & relinquish!
            self.assertFalse(mgr_b.ensure_promoted(comp_pid, PowerState("balanced", on_ac=True), active=True, now=3.0))
            self.assertIsNone(mgr_b.promoted_pid)
            self.assertEqual(self.syscalls.attrs[comp_pid].sched_util_min, 30)
            # Subsequent pass MUST NOT auto re-promote this generation!
            self.assertFalse(mgr_b.ensure_promoted(comp_pid, PowerState("balanced", on_ac=True), active=True, now=4.0))
            self.assertEqual(self.syscalls.attrs[comp_pid].sched_policy, SCHED_NORMAL)

    def test_codex_r7_01_compositor_generation_change_during_flush_aborts_promotion(self):
        """R7-01 (compositor): Replacing compositor generation 1234->1235 during persistence flush aborts RT promotion."""
        comp_pid = 895
        self._make_proc(comp_pid, "Hyprland", uid=1000, starttime=1234, exe_target="/usr/bin/Hyprland", schedstat_ns=0)
        self.syscalls.init_thread(comp_pid, policy=SCHED_NORMAL, nice=0, umin=0, umax=1024)
        real_stat = os.stat
        exe_link = str(self.proc / str(comp_pid) / "exe")

        def fake_stat(path, *a, **kw):
            if str(path) in (exe_link, "/usr/bin/Hyprland"):
                return os.stat_result((stat.S_IFREG | 0o755, 7701, 1, 1, 0, 0, 100, 0, 0, 0))
            return real_stat(path, *a, **kw)

        store = StateStore(str(self.run_dir / "state-r701.json"))
        mgr = CompositorRTManager(
            self.syscalls,
            store,
            enabled=True,
            persist_state=True,
            proc_root=str(self.proc),
            drm_root=str(self.drm),
            proc_sys_kernel=str(self.sysctl),
            debug_sched=str(self.debug_sched),
            cpu_root=str(self.cpu_root),
        )
        orig_flush = store.flush
        replaced = [False]

        def flush_and_replace_gen(force: bool = False):
            res = orig_flush(force=force)
            if not replaced[0]:
                replaced[0] = True
                # Compositor exits and PID is reused with new generation starttime=1235 DURING flush!
                self._make_proc(comp_pid, "Hyprland", uid=1000, starttime=1235, exe_target="/usr/bin/Hyprland", schedstat_ns=0)
            return res

        with mock.patch("os.stat", side_effect=fake_stat), mock.patch.object(store, "flush", side_effect=flush_and_replace_gen):
            self.assertFalse(mgr.ensure_promoted(comp_pid, PowerState("balanced", on_ac=True), active=True, now=1.0))

        # Replacement generation 1235 MUST NOT have been promoted to SCHED_RR/5!
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_policy, SCHED_NORMAL)
        self.assertIsNone(mgr.promoted_pid)
        self.assertIsNone(store.compositor)

    def test_codex_r7_02_pending_recovery_flush_does_not_block_mandatory_rt_demotion(self):
        """R7-02: Under compositor_rt=off + ENOSPC flush failure, step() and watchdog ticks still demote RR/5."""
        comp_pid = 896
        self._make_proc(
            comp_pid, "Hyprland", uid=1000, starttime=1896, exe_target="/usr/bin/Hyprland", schedstat_ns=1_000_000_000
        )
        self.syscalls.init_thread(
            comp_pid, policy=SCHED_RR, prio=COMPOSITOR_RT_PRIORITY, umin=512, umax=1024, flags=SCHED_FLAG_RESET_ON_FORK
        )
        state_file = self.run_dir / "state-r702.json"
        st = StateStore(str(state_file))
        st.compositor = {
            "pid": comp_pid,
            "tid": comp_pid,
            "starttime": 1896,
            "policy": SCHED_NORMAL,
            "nice": 0,
            "priority": 0,
            "flags": 0,
            "uclamp_min": 0,
            "uclamp_max": 1024,
            "exe": "/usr/bin/Hyprland",
            "owned": ["sched", "uclamp_min"],
            "written": {"policy": SCHED_RR, "priority": COMPOSITOR_RT_PRIORITY, "flags": SCHED_FLAG_RESET_ON_FORK, "uclamp_min": 512},
        }
        st.dirty = True
        st.flush(force=True)

        daemon = QosDaemon(
            QosConfig(compositor_rt="off"),
            state_path=str(state_file),
            status_path=str(self.run_dir / "status-r702.json"),
            cpu_root=str(self.cpu_root),
            proc_root=str(self.proc),
            cgroup_root=str(self.cg),
            drm_root=str(self.drm),
            proc_sys_kernel=str(self.sysctl),
            debug_sched=str(self.debug_sched),
            syscalls=self.syscalls,
            session_discoverer=lambda: None,
            persist_state=True,
            write_status=False,
        )

        # Initial step: BOTH sched_setattr fails (EPERM) AND state persistence fails (ENOSPC)!
        self.syscalls.fail_tids.add(comp_pid)
        with mock.patch("aurora_qos.state._atomic_write_json", side_effect=OSError(errno.ENOSPC, "No space left")):
            self.assertFalse(daemon.step(now=1.0))
        self.assertTrue(daemon._pending_recovery_flush)
        self.assertFalse(daemon._state_load_blocked)
        self.assertTrue(daemon.compositor_rt._restore_required)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_policy, SCHED_RR)

        # Permit scheduler writes while KEEPING disk persistence failing (ENOSPC)!
        self.syscalls.fail_tids.clear()
        with mock.patch("aurora_qos.state._atomic_write_json", side_effect=OSError(errno.ENOSPC, "No space left")), \
             mock.patch("os.unlink", side_effect=OSError(errno.ENOSPC, "No space left")):
            self.assertFalse(daemon.step(now=2.0))
        # Compositor MUST ALREADY be demoted back to SCHED_NORMAL/0 despite ENOSPC!
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_priority, 0)
        self.assertIsNone(daemon.state.compositor)
        self.assertTrue(daemon._pending_recovery_flush)

        # Watchdog-only tick ALSO retries _restore_required independently!
        self.syscalls.init_thread(
            comp_pid, policy=SCHED_RR, prio=COMPOSITOR_RT_PRIORITY, umin=512, umax=1024, flags=SCHED_FLAG_RESET_ON_FORK
        )
        daemon.state.compositor = dict(st.compositor)
        daemon.compositor_rt.promoted_pid = comp_pid
        daemon.compositor_rt.promoted_starttime = 1896
        daemon.compositor_rt._restore_required = True
        self.assertTrue(daemon.compositor_rt.check_watchdog(now=3.0))
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_policy, SCHED_NORMAL)

    def test_codex_r7_03_invalid_clamp_metadata_never_strands_owned_rt_compositor(self):
        """R7-03: Valid scheduler baseline + invalid/missing uclamp_min still demotes RR/5 & retains malformed clamp."""
        comp_pid = 897
        self._make_proc(comp_pid, "Hyprland", uid=1000, starttime=1897, exe_target="/usr/bin/Hyprland")
        self.syscalls.init_thread(
            comp_pid, policy=SCHED_RR, prio=COMPOSITOR_RT_PRIORITY, umin=512, umax=1024, flags=SCHED_FLAG_RESET_ON_FORK
        )
        sf = self.run_dir / "state-r703.json"
        st = StateStore(str(sf))
        st.compositor = {
            "pid": comp_pid,
            "tid": comp_pid,
            "starttime": 1897,
            "policy": SCHED_NORMAL,
            "nice": 0,
            "priority": 0,
            "flags": 0,
            "uclamp_min": "corrupt",  # invalid original clamp baseline!
            "uclamp_max": 1024,
            "exe": "/usr/bin/Hyprland",
            "owned": ["sched", "uclamp_min"],
            "written": {"policy": SCHED_RR, "priority": COMPOSITOR_RT_PRIORITY, "flags": SCHED_FLAG_RESET_ON_FORK, "uclamp_min": 512},
        }
        st.dirty = True
        st.flush(force=True)

        # 1. Crash recovery MUST demote out of SCHED_RR/5, drop sched ownership, and retain malformed uclamp_min!
        res = recover_state(str(sf), syscalls=self.syscalls, proc_root=str(self.proc), cgroup_root=str(self.cg))
        self.assertFalse(res.clean)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_priority, 0)
        self.assertIsNotNone(res.retained_store.compositor)
        self.assertEqual(res.retained_store.compositor["owned"], ["uclamp_min"])

        # 2. Live CompositorRTManager.restore() MUST also demote RR/5 & clear promoted_pid!
        self.syscalls.init_thread(
            comp_pid, policy=SCHED_RR, prio=COMPOSITOR_RT_PRIORITY, umin=512, umax=1024, flags=SCHED_FLAG_RESET_ON_FORK
        )
        st2 = StateStore(str(self.run_dir / "state-r703b.json"))
        st2.compositor = {
            "pid": comp_pid,
            "tid": comp_pid,
            "starttime": 1897,
            "policy": SCHED_NORMAL,
            "nice": 0,
            "priority": 0,
            "flags": 0,
            "uclamp_max": 1024,  # uclamp_min completely missing!
            "exe": "/usr/bin/Hyprland",
            "owned": ["sched", "uclamp_min"],
            "written": {"policy": SCHED_RR, "priority": COMPOSITOR_RT_PRIORITY, "flags": SCHED_FLAG_RESET_ON_FORK, "uclamp_min": 512},
        }
        mgr = CompositorRTManager(
            self.syscalls, st2, enabled=False, persist_state=True, proc_root=str(self.proc),
            drm_root=str(self.drm), proc_sys_kernel=str(self.sysctl), debug_sched=str(self.debug_sched), cpu_root=str(self.cpu_root),
        )
        self.assertFalse(mgr.reconcile_retained_state(now=1.0))
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_policy, SCHED_NORMAL)
        self.assertIsNone(mgr.promoted_pid)
        self.assertEqual(st2.compositor["owned"], ["uclamp_min"])

    def test_codex_r7_13_legacy_rt_adoption_preserves_unknown_live_uclamp_min(self):
        """R7-13: Legacy RT adoption materializes explicit sched ownership & disables clamp updates for unknown uclamp_min=400."""
        comp_pid = 898
        self._make_proc(comp_pid, "Hyprland", uid=1000, starttime=1898, exe_target="/usr/bin/Hyprland", schedstat_ns=0)
        # Live compositor runs Aurora SCHED_RR/5, but with independent uclamp_min=400 (NOT in {512, 256, 0})!
        self.syscalls.init_thread(
            comp_pid, policy=SCHED_RR, prio=COMPOSITOR_RT_PRIORITY, umin=400, umax=1024, flags=SCHED_FLAG_RESET_ON_FORK
        )
        st = StateStore(str(self.run_dir / "state-r713.json"))
        # Legacy record: no 'owned', no 'written'.
        st.compositor = {
            "pid": comp_pid,
            "tid": comp_pid,
            "starttime": 1898,
            "policy": SCHED_NORMAL,
            "nice": 0,
            "priority": 0,
            "flags": 0,
            "uclamp_min": 0,
            "uclamp_max": 1024,
            "exe": "/usr/bin/Hyprland",
        }
        mgr = CompositorRTManager(
            self.syscalls, st, enabled=True, persist_state=True, proc_root=str(self.proc),
            drm_root=str(self.drm), proc_sys_kernel=str(self.sysctl), debug_sched=str(self.debug_sched), cpu_root=str(self.cpu_root),
        )
        self.assertTrue(mgr.reconcile_retained_state(now=1.0))
        self.assertEqual(mgr.promoted_pid, comp_pid)
        self.assertEqual(st.compositor["owned"], ["sched"])
        self.assertNotIn("uclamp_min", st.compositor["written"])

        # Subsequent update_uclamp(AC active -> wants 512) MUST NOT overwrite independent 400!
        self.assertFalse(mgr.update_uclamp(PowerState("balanced", on_ac=True), active=True))
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_util_min, 400)

        # Restoration demotes SCHED_RR/5 -> SCHED_NORMAL/0 while preserving uclamp_min=400!
        self.assertTrue(mgr.restore())
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_policy, SCHED_NORMAL)
        self.assertEqual(self.syscalls.attrs[comp_pid].sched_util_min, 400)

    def test_codex_r7_14_active_restore_records_external_demotion_across_missing_pid_snapshot(self):
        """R7-14: External switch to NORMAL + missing-PID snapshot + reappearance NEVER re-promotes compositor."""
        comp_pid = 899
        self._make_proc(comp_pid, "Hyprland", uid=1000, starttime=1899, exe_target="/usr/bin/Hyprland", schedstat_ns=0)
        self.syscalls.init_thread(comp_pid, policy=SCHED_NORMAL, nice=0, umin=0, umax=1024)
        real_stat = os.stat
        exe_link = str(self.proc / str(comp_pid) / "exe")

        def fake_stat(path, *a, **kw):
            if str(path) in (exe_link, "/usr/bin/Hyprland"):
                return os.stat_result((stat.S_IFREG | 0o755, 7702, 1, 1, 0, 0, 100, 0, 0, 0))
            return real_stat(path, *a, **kw)

        st = StateStore(str(self.run_dir / "state-r714.json"))
        mgr = CompositorRTManager(
            self.syscalls, st, enabled=True, persist_state=True, proc_root=str(self.proc),
            drm_root=str(self.drm), proc_sys_kernel=str(self.sysctl), debug_sched=str(self.debug_sched), cpu_root=str(self.cpu_root),
        )
        with mock.patch("os.stat", side_effect=fake_stat):
            self.assertTrue(mgr.ensure_promoted(comp_pid, PowerState("balanced", on_ac=True), active=True, now=1.0))
            self.assertEqual(self.syscalls.attrs[comp_pid].sched_policy, SCHED_RR)
            self.assertEqual(self.syscalls.attrs[comp_pid].sched_util_min, 512)

            # Compositor independently switches to SCHED_NORMAL (keeping uclamp_min=512 -> tests BOTH restore_sched=False AND restore_umin=True!).
            self.syscalls.attrs[comp_pid].sched_policy = SCHED_NORMAL
            self.syscalls.attrs[comp_pid].sched_priority = 0

            # Missing-PID snapshot triggers active restore():
            self.assertTrue(mgr.reconcile_pending_restore(active_compositor_pid=None, session_active=True, now=2.0))
            self.assertIsNone(mgr.promoted_pid)
            self.assertEqual(self.syscalls.attrs[comp_pid].sched_util_min, 0)
            self.assertIn((comp_pid, 1899), mgr._external_sched_sessions)

            # Next snapshot reporting same generation MUST NOT re-promote it back to RR/5!
            self.assertFalse(mgr.ensure_promoted(comp_pid, PowerState("balanced", on_ac=True), active=True, now=3.0))
            self.assertEqual(self.syscalls.attrs[comp_pid].sched_policy, SCHED_NORMAL)

            # Explicit reset_eligibility() re-enables promotion!
            mgr.reset_eligibility(comp_pid)
            self.assertTrue(mgr.ensure_promoted(comp_pid, PowerState("balanced", on_ac=True), active=True, now=4.0))
            self.assertEqual(self.syscalls.attrs[comp_pid].sched_policy, SCHED_RR)


if __name__ == "__main__":
    unittest.main()
