# SPDX-License-Identifier: MIT
"""Safe RT promotion and runaway watchdog for non-RT allowlisted Wayland compositors.

Safety guarantees:
- Only considers allowlisted binaries (Hyprland, sway, niri) located under trusted
  root-owned non-group/world-writable system prefixes.
- Explicitly excludes gnome-shell and kwin_wayland.
- Never touches or downgrades any compositor that already has an RT/DEADLINE thread.
- Requires a hardware DRM render node (non-vgem/vkms).
- Requires active kernel RT starvation protection (legacy 0 < rt_runtime < rt_period
  OR Linux 6.12+/7.x fair_server).
- Uses SCHED_RR priority 5 + SCHED_FLAG_RESET_ON_FORK + battery-safe uclamp_min
  (0 in power-saver or battery idle, 512 on AC active).
- Monitors /proc/<pid>/task/<pid>/schedstat and demotes back to CFS for the session
  if the promoted compositor burns > 1.5 s CPU in <= 2.0 s wall time (never kills it).
- Never touches RLIMIT_RTTIME or CPU affinity.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import errno
import os
import stat
import sys
import time
from typing import Callable

from .power import PowerState
from .state import (
    LEGACY_COMPOSITOR_UCLAMP_MINS,
    OWNED_SCHED,
    OWNED_UCLAMP,
    OWNED_UCLAMP_MIN,
    PROC_STATUS_ERROR,
    PROC_STATUS_GONE,
    PROC_STATUS_OK,
    StateStore,
    UCLAMP_OWNED_ATTRS,
    build_restore_sched_attr_checked,
    execute_selective_sched_restore,
    inspect_expected_written_values,
    inspect_proc_starttime,
    parse_valid_id,
    parse_valid_int,
    plan_selective_sched_restore,
    thread_owned_attrs,
)
from .syscalls import (
    PROTECTED_POLICIES,
    RT_POLICIES,
    SCHED_FLAG_KEEP_ALL,
    SCHED_FLAG_RESET_ON_FORK,
    SCHED_FLAG_UTIL_CLAMP_MAX,
    SCHED_FLAG_UTIL_CLAMP_MIN,
    SCHED_RR,
    SchedAttr,
    SyscallOps,
    UCLAMP_MAX_DEFAULT,
    UCLAMP_MIN_DEFAULT,
    UCLAMP_RESET,
)
from .topology import CPU_SYSFS, parse_cpulist

ALLOWLISTED_COMPOSITORS = frozenset({"Hyprland", "sway", "niri"})
EXCLUDED_COMPOSITORS = frozenset({"gnome-shell", "kwin_wayland"})
TRUSTED_EXE_PREFIXES = (
    "/usr/bin/",
    "/bin/",
    "/run/current-system/sw/bin/",
    "/nix/store/",
)
SOFTWARE_DRM_DRIVERS = frozenset({"vgem", "vkms"})

COMPOSITOR_RT_PRIORITY = 5
COMPOSITOR_UCLAMP_AC_ACTIVE = 512
COMPOSITOR_UCLAMP_BATTERY_ACTIVE = 256
COMPOSITOR_UCLAMP_IDLE_OR_SAVER = 0

WATCHDOG_WINDOW_SECONDS = 2.0
WATCHDOG_CPU_LIMIT_SECONDS = 1.5
WATCHDOG_SUSTAINED_BURN_RATE = WATCHDOG_CPU_LIMIT_SECONDS / WATCHDOG_WINDOW_SECONDS


@dataclass(frozen=True)
class CompositorRTGateResult:
    allowed: bool
    reason: str
    exe_path: str | None = None
    already_rt: bool = False


def compute_compositor_uclamp_min(power: PowerState, active: bool) -> int:
    """Battery-safe RT uclamp_min: 0 in power-saver or idle, 512 on AC active, 256 battery active."""
    if power.is_power_saver or not active:
        return COMPOSITOR_UCLAMP_IDLE_OR_SAVER
    if power.on_ac:
        return COMPOSITOR_UCLAMP_AC_ACTIVE
    return COMPOSITOR_UCLAMP_BATTERY_ACTIVE


def check_binary_gate(pid: int, proc_root: str = "/proc") -> tuple[bool, str, str | None]:
    """Gate 1: verify allowlisted compositor basename, trusted prefix, root-owned, non-writable."""
    exe_link = os.path.join(proc_root, str(pid), "exe")
    try:
        exe_path = os.readlink(exe_link)
    except OSError as exc:
        return False, f"cannot read exe link: {exc}", None

    if exe_path.endswith(" (deleted)"):
        return False, f"deleted binary rejected: {exe_path}", exe_path

    basename = os.path.basename(exe_path)
    if basename in EXCLUDED_COMPOSITORS:
        return False, f"compositor {basename!r} is explicitly excluded from RT promotion", exe_path
    if basename not in ALLOWLISTED_COMPOSITORS:
        return False, f"compositor {basename!r} is not in RT allowlist", exe_path

    if not any(exe_path.startswith(prefix) for prefix in TRUSTED_EXE_PREFIXES):
        return False, f"binary path {exe_path!r} outside trusted prefixes", exe_path

    try:
        st_proc = os.stat(exe_link)
    except OSError as exc:
        return False, f"cannot stat mapped exe {exe_link!r}: {exc}", exe_path

    if not stat.S_ISREG(st_proc.st_mode):
        return False, f"mapped exe {exe_link!r} is not a regular file", exe_path
    if st_proc.st_uid != 0:
        return False, f"mapped exe {exe_link!r} is not root-owned (uid={st_proc.st_uid})", exe_path
    if st_proc.st_mode & 0o022:
        return False, f"mapped exe {exe_link!r} is group/world writable (mode={oct(st_proc.st_mode)})", exe_path

    try:
        st_path = os.stat(exe_path)
    except OSError as exc:
        return False, f"cannot stat binary {exe_path!r}: {exc}", exe_path

    if not stat.S_ISREG(st_path.st_mode):
        return False, f"binary {exe_path!r} is not a regular file", exe_path
    if st_path.st_uid != 0:
        return False, f"binary {exe_path!r} is not root-owned (uid={st_path.st_uid})", exe_path
    if st_path.st_mode & 0o022:
        return False, f"binary {exe_path!r} is group/world writable (mode={oct(st_path.st_mode)})", exe_path
    if (st_proc.st_dev, st_proc.st_ino) != (st_path.st_dev, st_path.st_ino):
        return (
            False,
            f"mapped exe inode ({st_proc.st_dev}:{st_proc.st_ino}) does not match "
            f"{exe_path!r} ({st_path.st_dev}:{st_path.st_ino})",
            exe_path,
        )

    return True, "ok", exe_path


def _drm_node_driver(node_path: str) -> str | None:
    driver_link = os.path.join(node_path, "device", "driver")
    try:
        target = os.readlink(driver_link)
        name = os.path.basename(target)
        if name:
            return name
    except OSError:
        pass
    uevent_path = os.path.join(node_path, "device", "uevent")
    try:
        with open(uevent_path, encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("DRIVER="):
                    val = line.split("=", 1)[1].strip()
                    if val:
                        return val
    except OSError:
        pass
    return None


def check_drm_hardware_gate(drm_root: str = "/sys/class/drm") -> tuple[bool, str]:
    """Gate 2: require at least one hardware DRM renderD* node (non-vgem/vkms)."""
    try:
        entries = sorted(os.listdir(drm_root))
    except OSError as exc:
        return False, f"cannot inspect DRM sysfs {drm_root}: {exc}"

    found_drivers: list[str] = []
    for name in entries:
        if not name.startswith("renderD"):
            continue
        driver = _drm_node_driver(os.path.join(drm_root, name))
        if driver:
            found_drivers.append(driver)
            if driver.lower() not in SOFTWARE_DRM_DRIVERS:
                return True, f"hardware render node {name} ({driver})"

    if found_drivers:
        return False, f"only software DRM render nodes found: {found_drivers}"
    return False, "no hardware DRM renderD* node found"


def _read_int(path: str) -> int | None:
    try:
        with open(path, encoding="utf-8") as fh:
            return int(fh.read().strip())
    except (OSError, ValueError):
        return None


def check_rt_starvation_protection(
    proc_sys_kernel: str = "/proc/sys/kernel",
    debug_sched: str = "/sys/kernel/debug/sched",
    cpu_root: str = CPU_SYSFS,
) -> tuple[bool, str]:
    """Gate 3: require active kernel RT starvation protection (legacy throttling or fair_server)."""
    rt_period = _read_int(os.path.join(proc_sys_kernel, "sched_rt_period_us"))
    rt_runtime = _read_int(os.path.join(proc_sys_kernel, "sched_rt_runtime_us"))
    if rt_period is not None and rt_runtime is not None:
        if rt_period > 0 and 0 < rt_runtime < rt_period:
            return True, f"legacy RT throttling active ({rt_runtime}/{rt_period} us)"

    # Check sched/features FIRST for explicit NO_FAIR_SERVER disablement.
    features_tokens: list[str] | None = None
    features_path = os.path.join(debug_sched, "features")
    try:
        with open(features_path, encoding="utf-8") as fh:
            features_tokens = fh.read().split()
    except OSError:
        features_tokens = None

    if features_tokens is not None and "NO_FAIR_SERVER" in features_tokens:
        return False, "fair_server disabled (NO_FAIR_SERVER in sched/features)"

    # Linux 6.12+/7.x fair_server (DL server replaces legacy RT throttling when rt_runtime == -1).
    # When fair_server/ exists, require ALL online CPUs to have 0 < runtime < period and NEVER
    # fall through to sched/features if any online CPU has runtime == 0 or is missing.
    fair_dir = os.path.join(debug_sched, "fair_server")
    if os.path.isdir(fair_dir):
        online_cpus: list[int] | None = None
        online_path = os.path.join(cpu_root, "online")
        try:
            with open(online_path, encoding="utf-8") as fh:
                online_text = fh.read().strip()
        except FileNotFoundError:
            online_text = None
        except OSError as exc:
            return False, f"cannot read online CPU list {online_path}: {exc}"

        if online_text is not None:
            try:
                online_cpus = parse_cpulist(online_text)
            except ValueError as exc:
                return False, f"invalid online CPU list {online_text!r}: {exc}"
            if not online_cpus:
                return False, "online CPU list is empty"

        try:
            fair_entries = sorted(
                name
                for name in os.listdir(fair_dir)
                if name.startswith("cpu")
                and name[3:].isdigit()
                and os.path.isdir(os.path.join(fair_dir, name))
            )
        except OSError as exc:
            return False, f"cannot inspect fair_server directory: {exc}"

        if online_cpus is not None:
            target_cpus = [f"cpu{c}" for c in online_cpus]
        elif fair_entries:
            target_cpus = fair_entries
        else:
            return False, "fair_server directory has no cpu* entries"

        for cpu_entry in target_cpus:
            cdir = os.path.join(fair_dir, cpu_entry)
            if not os.path.isdir(cdir):
                return False, f"fair_server missing entry for online {cpu_entry}"
            runtime = _read_int(os.path.join(cdir, "runtime"))
            period = _read_int(os.path.join(cdir, "period"))
            if runtime is None or period is None or period <= 0 or not (0 < runtime < period):
                return False, f"fair_server inactive on {cpu_entry} ({runtime}/{period})"

        return True, f"fair_server active on all {len(target_cpus)} online CPUs"

    if features_tokens is not None and "FAIR_SERVER" in features_tokens:
        return True, "fair_server enabled in sched features"

    return False, "no active kernel RT starvation protection (rt_runtime throttling or fair_server)"


def list_process_tids_checked(pid: int, proc_root: str = "/proc") -> tuple[list[int], bool]:
    """List TIDs under /proc/<pid>/task, distinguishing gone vs incomplete/indeterminate read."""
    task_dir = os.path.join(proc_root, str(pid), "task")
    try:
        names = os.listdir(task_dir)
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ESRCH):
            st_status, _ = inspect_proc_starttime(pid, proc_root=proc_root)
            if st_status == PROC_STATUS_GONE:
                return [], True
            return [pid], False
        return [pid], False
    tids = sorted(int(name) for name in names if name.isdigit())
    if tids:
        return tids, True
    st_status, _ = inspect_proc_starttime(pid, proc_root=proc_root)
    if st_status == PROC_STATUS_GONE:
        return [], True
    return [pid], False


def list_process_tids(pid: int, proc_root: str = "/proc") -> list[int]:
    tids, _ = list_process_tids_checked(pid, proc_root=proc_root)
    return tids if tids else [pid]


def read_schedstat_run_ns(pid: int, tid: int | None = None, proc_root: str = "/proc") -> int | None:
    """Read cumulative CPU run time in nanoseconds (field 0 of schedstat)."""
    target_tid = pid if tid is None else tid
    paths = (
        os.path.join(proc_root, str(pid), "task", str(target_tid), "schedstat"),
        os.path.join(proc_root, str(target_tid), "schedstat"),
    )
    for path in paths:
        try:
            with open(path, encoding="utf-8") as fh:
                parts = fh.read().split()
            if parts:
                return int(parts[0])
        except (OSError, ValueError):
            continue
    return None


class CompositorRTManager:
    """Manages safe RT promotion and runaway watchdog for one Wayland compositor."""

    def __init__(
        self,
        syscalls: SyscallOps,
        state: StateStore,
        *,
        enabled: bool = True,
        persist_state: bool = True,
        proc_root: str = "/proc",
        drm_root: str = "/sys/class/drm",
        proc_sys_kernel: str = "/proc/sys/kernel",
        debug_sched: str = "/sys/kernel/debug/sched",
        cpu_root: str = CPU_SYSFS,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.syscalls = syscalls
        self.state = state
        self.enabled = enabled
        self.persist_state = persist_state
        self.proc_root = proc_root
        self.drm_root = drm_root
        self.proc_sys_kernel = proc_sys_kernel
        self.debug_sched = debug_sched
        self.cpu_root = cpu_root
        self._clock = clock

        self.promoted_pid: int | None = None
        self.promoted_starttime: int | None = None
        self.promoted_exe: str | None = None
        self.current_uclamp_min: int | None = None
        self.already_rt_pids: set[tuple[int, int]] = set()
        self.demoted_sessions: set[tuple[int, int]] = set()
        self._external_sched_sessions: set[tuple[int, int]] = set()
        self._restore_required: bool = False
        self._samples: deque[tuple[float, int]] = deque()
        self.last_gate_reason: str = "uninitialized"

    def reset_eligibility(self, pid: int | None = None) -> None:
        """Explicitly clear session-scoped RT promotion blocks (R6-13)."""
        if pid is None:
            self.already_rt_pids.clear()
            self.demoted_sessions.clear()
            self._external_sched_sessions.clear()
        else:
            self.already_rt_pids = {k for k in self.already_rt_pids if k[0] != pid}
            self.demoted_sessions = {k for k in self.demoted_sessions if k[0] != pid}
            self._external_sched_sessions = {k for k in self._external_sched_sessions if k[0] != pid}

    def _persist_before_mutation(self) -> bool:
        """Flush recorded compositor baseline to disk BEFORE executing RT promotion."""
        if not self.persist_state or not self.state.dirty:
            return True
        try:
            self.state.flush()
            return True
        except OSError:
            self.state.dirty = True
            return False

    def _clear_promoted(self) -> None:
        self.promoted_pid = None
        self.promoted_starttime = None
        self.promoted_exe = None
        self.current_uclamp_min = None
        self._restore_required = False
        self._samples.clear()

    def reconcile_retained_state(self, now: float | None = None) -> bool:
        """Adopt a still-RT retained compositor OR reconcile a retained non-RT compositor record.

        Enforces conservative legacy SCHED_RR/5 signature checks (R6-03), shared effective
        uclamp validation & EINVAL scheduler-only fallback (R6-01), and mandatory demotion when
        compositor_rt is disabled (R6-02).
        """
        if self.promoted_pid is not None:
            return True
        saved = self.state.compositor
        if saved is None:
            return True
        if not isinstance(saved, dict):
            self.last_gate_reason = "malformed persisted compositor record"
            return False
        pid = parse_valid_id(saved.get("pid"))
        tid = parse_valid_id(saved.get("tid", pid))
        starttime = parse_valid_int(saved.get("starttime"), min_val=0)
        if pid is None or tid is None or starttime is None:
            self.last_gate_reason = "malformed persisted compositor record"
            return False

        st_status, cur_start = inspect_proc_starttime(tid, proc_root=self.proc_root)
        if st_status == PROC_STATUS_GONE:
            self.state.forget_compositor()
            return True
        if st_status != PROC_STATUS_OK or cur_start is None:
            self.last_gate_reason = "indeterminate starttime inspection during compositor reconciliation"
            return False
        if cur_start != starttime:
            self.state.forget_compositor()
            return True
        try:
            cur_attr = self.syscalls.sched_getattr(tid)
        except OSError as exc:
            if exc.errno == errno.ESRCH:
                self.state.forget_compositor()
                return True
            self.last_gate_reason = f"sched_getattr failed during compositor reconciliation: {exc}"
            return False

        exp_policy, exp_policy_bad = inspect_expected_written_values(saved, "policy")
        exp_priority, exp_priority_bad = inspect_expected_written_values(saved, "priority")
        if exp_policy_bad or exp_priority_bad:
            self.last_gate_reason = "malformed saved compositor written metadata"
            return False

        # Conservative adoption signature (R6-03): modern records require matching written policy/prio;
        # legacy records require the exact Aurora SCHED_RR/5 signature (never adopt external SCHED_FIFO!).
        has_sched_written = bool(exp_policy or exp_priority)
        owned_now = thread_owned_attrs(saved)
        if OWNED_SCHED not in owned_now:
            matches_our_rt = False
        elif has_sched_written:
            matches_our_rt = (
                cur_attr.sched_policy in RT_POLICIES
                and (not exp_policy or int(cur_attr.sched_policy) in exp_policy)
                and (not exp_priority or int(cur_attr.sched_priority) in exp_priority)
            )
        else:
            matches_our_rt = (
                int(cur_attr.sched_policy) == SCHED_RR
                and int(cur_attr.sched_priority) == COMPOSITOR_RT_PRIORITY
            )

        if matches_our_rt:
            t = self._clock() if now is None else now
            # R7-13: Materialize explicit ownership & written evidence on legacy RT adoption;
            # acquire uclamp_min ownership ONLY if live uclamp_min matches a known legacy target!
            if not isinstance(saved.get("owned"), list) or not has_sched_written:
                mat_owned: list[str] = [OWNED_SCHED]
                mat_written: dict[str, int] = dict(saved.get("written") or {})
                mat_written["policy"] = int(cur_attr.sched_policy)
                mat_written["priority"] = int(cur_attr.sched_priority)
                if int(cur_attr.sched_flags) & SCHED_FLAG_RESET_ON_FORK:
                    mat_written["flags"] = SCHED_FLAG_RESET_ON_FORK
                live_umin = int(cur_attr.sched_util_min)
                orig_umin = parse_valid_int(saved.get("uclamp_min"), min_val=0)
                if (
                    self.syscalls.uclamp_supported
                    and orig_umin is not None
                    and live_umin in LEGACY_COMPOSITOR_UCLAMP_MINS
                ):
                    mat_owned.append(OWNED_UCLAMP_MIN)
                    mat_written["uclamp_min"] = live_umin
                else:
                    mat_written.pop("uclamp_min", None)
                saved["owned"] = sorted(mat_owned)
                saved["written"] = mat_written
                self.state.dirty = True
                self._persist_before_mutation()
                owned_now = set(mat_owned)

            self.promoted_pid = pid
            self.promoted_starttime = starttime
            exe = saved.get("exe")
            self.promoted_exe = str(exe) if exe else None
            owns_adopted_umin = self.syscalls.uclamp_supported and bool(owned_now & UCLAMP_OWNED_ATTRS)
            self.current_uclamp_min = int(cur_attr.sched_util_min) if owns_adopted_umin else None
            self._samples.clear()
            run_ns = read_schedstat_run_ns(pid, pid, proc_root=self.proc_root)
            if run_ns is not None:
                self._samples.append((t, run_ns))
            if not self.enabled:
                # RT is disabled: mark mandatory restore & attempt immediately while keeping watchdog active (R6-02)!
                self._restore_required = True
                if self.restore():
                    self.last_gate_reason = "restored retained RT compositor (RT disabled)"
                    return True
                self.last_gate_reason = "retained RT compositor pending mandatory restore (RT disabled)"
                return False
            self.last_gate_reason = "adopted promoted compositor from persisted state"
            return True

        # Retained compositor does NOT match our RT promotion (e.g. already CFS, or externally changed
        # to SCHED_FIFO/4): execute selective restoration with conservative legacy & EINVAL handling (R6-01, R6-03).
        if cur_attr.sched_policy in RT_POLICIES:
            self.already_rt_pids.add((pid, starttime))
        status, released, pruned, _relinq, err = execute_selective_sched_restore(
            tid,
            saved,
            cur_attr,
            owned_now,
            self.syscalls,
            proc_root=self.proc_root,
            include_uclamp=self.syscalls.uclamp_supported,
            allow_legacy_rt=True,
        )
        if status == "gone":
            self.state.forget_compositor()
            return True
        if status == "ok":
            self.state.forget_compositor()
            return True
        if status == "partial":
            self.state.clear_compositor_owned(released, pruned)
            self._persist_before_mutation()
            self.last_gate_reason = err or "retained compositor partial restore"
            return False
        self.last_gate_reason = err or "retained compositor selective restore failed"
        return False

    def reconcile_pending_restore(
        self,
        *,
        active_compositor_pid: int | None = None,
        session_active: bool = True,
        allow_unknown_active: bool = False,
        now: float | None = None,
    ) -> bool:
        """Retry mandatory compositor demotion/reconciliation independently of active promotion (R6-02)."""
        t = self._clock() if now is None else now
        if self.promoted_pid is None and self.state.compositor is not None:
            if not self.reconcile_retained_state(now=t):
                return False
        if self.promoted_pid is None:
            return True

        must_restore = (
            self._restore_required
            or not self.enabled
            or not session_active
            or (self.promoted_pid, self.promoted_starttime) in self.demoted_sessions
            or (
                not allow_unknown_active
                and (active_compositor_pid is None or active_compositor_pid != self.promoted_pid)
            )
            or (
                allow_unknown_active
                and active_compositor_pid is not None
                and active_compositor_pid != self.promoted_pid
            )
        )
        if must_restore:
            self._restore_required = True
            return self.restore()
        return True

    @staticmethod
    def _clamp_restore_attr_for_live(cur_attr: SchedAttr, attr: SchedAttr) -> None:
        """Ensure restored uclamp_min never exceeds effective uclamp_max (kernel uclamp_validate)."""
        if not (attr.sched_flags & SCHED_FLAG_UTIL_CLAMP_MIN):
            return
        eff_min = UCLAMP_MIN_DEFAULT if attr.sched_util_min == UCLAMP_RESET else int(attr.sched_util_min)
        if attr.sched_flags & SCHED_FLAG_UTIL_CLAMP_MAX:
            eff_max = UCLAMP_MAX_DEFAULT if attr.sched_util_max == UCLAMP_RESET else int(attr.sched_util_max)
        else:
            eff_max = int(cur_attr.sched_util_max)
        if eff_min > eff_max:
            attr.sched_util_min = UCLAMP_RESET if eff_max == UCLAMP_MIN_DEFAULT else eff_max

    def adopt_from_state(self, now: float | None = None) -> bool:
        """Adopt a live previously-promoted RT compositor from state.json so it is never orphaned."""
        if self.promoted_pid is not None:
            return True
        if self.state.compositor is None:
            return False
        self.reconcile_retained_state(now=now)
        return self.promoted_pid is not None

    def evaluate_gates(self, pid: int) -> CompositorRTGateResult:
        if not self.enabled:
            return CompositorRTGateResult(False, "disabled by config/flag")

        st_status, starttime = inspect_proc_starttime(pid, proc_root=self.proc_root)
        if st_status == PROC_STATUS_GONE:
            return CompositorRTGateResult(False, f"compositor pid {pid} does not exist")
        if st_status != PROC_STATUS_OK or starttime is None:
            return CompositorRTGateResult(False, f"cannot inspect starttime for compositor pid {pid}")

        session_key = (pid, starttime)
        if session_key in self.demoted_sessions:
            return CompositorRTGateResult(False, "compositor demoted by runaway watchdog this session")
        if session_key in self._external_sched_sessions:
            return CompositorRTGateResult(False, "compositor scheduler policy externally changed this session")
        if session_key in self.already_rt_pids:
            return CompositorRTGateResult(False, "compositor already uses RT scheduling", already_rt=True)

        ok, reason, exe_path = check_binary_gate(pid, proc_root=self.proc_root)
        if not ok:
            return CompositorRTGateResult(False, reason, exe_path=exe_path)

        # Gate 4: never touch or downgrade any compositor that already has an RT/DEADLINE thread.
        tids, tids_complete = list_process_tids_checked(pid, proc_root=self.proc_root)
        if not tids_complete:
            return CompositorRTGateResult(
                False,
                f"incomplete thread enumeration for compositor pid {pid}",
                exe_path=exe_path,
            )
        for tid in tids:
            try:
                cur = self.syscalls.sched_getattr(tid)
            except OSError as exc:
                if exc.errno == errno.ESRCH:
                    continue
                return CompositorRTGateResult(False, f"sched_getattr({tid}) failed: {exc}", exe_path=exe_path)
            if cur.sched_policy in RT_POLICIES:
                if self.promoted_pid == pid and self.promoted_starttime == starttime and tid == pid:
                    continue
                self.already_rt_pids.add(session_key)
                return CompositorRTGateResult(
                    False,
                    f"compositor thread {tid} already runs RT policy {cur.sched_policy}",
                    exe_path=exe_path,
                    already_rt=True,
                )

        ok_drm, reason_drm = check_drm_hardware_gate(drm_root=self.drm_root)
        if not ok_drm:
            return CompositorRTGateResult(False, reason_drm, exe_path=exe_path)

        ok_rt, reason_rt = check_rt_starvation_protection(
            proc_sys_kernel=self.proc_sys_kernel,
            debug_sched=self.debug_sched,
            cpu_root=self.cpu_root,
        )
        if not ok_rt:
            return CompositorRTGateResult(False, reason_rt, exe_path=exe_path)

        return CompositorRTGateResult(True, "all safety gates passed", exe_path=exe_path)

    def _revalidate_before_promote(
        self,
        pid: int,
        starttime: int,
        expected_exe: str | None,
        orig_attr: SchedAttr,
        uclamp_min: int,
    ) -> tuple[bool, str]:
        """Revalidate generation, binary gate, and live non-RT status AFTER persistence flush (R7-01)."""
        st_re, start_re = inspect_proc_starttime(pid, proc_root=self.proc_root)
        if st_re != PROC_STATUS_OK or start_re != starttime:
            return False, "compositor identity changed during state persistence"

        ok_bin, reason_bin, exe_re = check_binary_gate(pid, proc_root=self.proc_root)
        if not ok_bin or (expected_exe is not None and exe_re != expected_exe):
            return False, f"compositor binary changed during state persistence: {reason_bin}"

        tids_re, complete_re = list_process_tids_checked(pid, proc_root=self.proc_root)
        if not complete_re:
            return False, "incomplete thread enumeration during post-flush revalidation"
        for tid in tids_re:
            try:
                t_attr = self.syscalls.sched_getattr(tid)
            except OSError as exc:
                if exc.errno == errno.ESRCH:
                    continue
                return False, f"post-flush sched_getattr({tid}) failed: {exc}"
            if t_attr.sched_policy in RT_POLICIES:
                self.already_rt_pids.add((pid, starttime))
                return False, f"compositor thread {tid} became RT during state persistence"

        try:
            cur_re = self.syscalls.sched_getattr(pid)
        except OSError as exc:
            return False, f"post-flush sched_getattr({pid}) failed: {exc}"
        if cur_re.sched_policy in RT_POLICIES:
            self.already_rt_pids.add((pid, starttime))
            return False, "compositor became RT during state persistence"
        if (
            int(cur_re.sched_policy) != int(orig_attr.sched_policy)
            or int(cur_re.sched_nice) != int(orig_attr.sched_nice)
            or int(cur_re.sched_priority) != int(orig_attr.sched_priority)
        ):
            return False, "compositor scheduler attributes changed during state persistence"
        if self.syscalls.uclamp_supported and uclamp_min > int(cur_re.sched_util_max):
            return False, "compositor uclamp_max tightened during state persistence"
        return True, "ok"

    def ensure_promoted(
        self,
        pid: int | None,
        power: PowerState,
        active: bool = True,
        now: float | None = None,
    ) -> bool:
        """Promote an eligible non-RT compositor or update its battery-safe uclamp_min."""
        t = self._clock() if now is None else now
        if pid is None or pid <= 0:
            self.reconcile_pending_restore(active_compositor_pid=None, session_active=True, now=t)
            return False

        st_status, starttime = inspect_proc_starttime(pid, proc_root=self.proc_root)
        if st_status != PROC_STATUS_OK or starttime is None:
            self.reconcile_pending_restore(active_compositor_pid=pid, session_active=True, now=t)
            return False

        # If persisted state holds a previously promoted compositor (e.g. after crash-restart),
        # adopt it if still RT or reconcile & clear if already non-RT so stale records never deadlock.
        if self.promoted_pid is None and self.state.compositor is not None:
            if not self.reconcile_retained_state(now=t):
                return False

        # Already promoted this exact compositor instance: verify live ownership & keep uclamp_min in sync.
        if self.promoted_pid == pid and self.promoted_starttime == starttime:
            if (pid, starttime) in self.demoted_sessions or not self.enabled or self._restore_required:
                self._restore_required = True
                self.restore()
                return False
            self.update_uclamp(power, active)
            return self.promoted_pid == pid

        # If a different compositor PID was previously promoted, restore/clear it first.
        # NEVER overwrite an unresolved previous compositor record!
        if self.promoted_pid is not None and (self.promoted_pid != pid or self.promoted_starttime != starttime):
            self._restore_required = True
            self.restore()
            if self.promoted_pid is not None:
                self.last_gate_reason = "previous promoted compositor restoration still pending"
                return False

        if self.state.compositor is not None:
            self.last_gate_reason = "unresolved persisted compositor record blocks new promotion"
            return False

        gate = self.evaluate_gates(pid)
        self.last_gate_reason = gate.reason
        if not gate.allowed:
            return False

        try:
            orig_attr = self.syscalls.sched_getattr(pid)
        except OSError as exc:
            self.last_gate_reason = f"sched_getattr failed: {exc}"
            return False

        if orig_attr.sched_policy in RT_POLICIES:
            self.already_rt_pids.add((pid, starttime))
            self.last_gate_reason = "compositor became RT concurrently"
            return False

        uclamp_min = compute_compositor_uclamp_min(power, active)
        if self.syscalls.uclamp_supported:
            uclamp_min = min(uclamp_min, int(orig_attr.sched_util_max))
        new_attr = SchedAttr()
        new_attr.sched_policy = SCHED_RR
        new_attr.sched_priority = COMPOSITOR_RT_PRIORITY
        new_attr.sched_flags = SCHED_FLAG_RESET_ON_FORK
        if self.syscalls.uclamp_supported:
            new_attr.sched_flags |= SCHED_FLAG_UTIL_CLAMP_MIN
            new_attr.sched_util_min = uclamp_min

        written_comp: dict[str, int] = {
            "policy": SCHED_RR,
            "priority": COMPOSITOR_RT_PRIORITY,
            "flags": SCHED_FLAG_RESET_ON_FORK,
        }
        owned_comp: list[str] = [OWNED_SCHED]
        if self.syscalls.uclamp_supported:
            written_comp["uclamp_min"] = uclamp_min
            owned_comp.append(OWNED_UCLAMP_MIN)
        self.state.record_compositor(
            pid=pid,
            tid=pid,
            starttime=starttime,
            attr=orig_attr,
            exe=gate.exe_path or "",
            owned=owned_comp,
        )
        tx_init = self.state.begin_compositor_write(written_comp)
        if not self._persist_before_mutation():
            self.state.abort_compositor_write(tuple(written_comp.keys()), rollback=tx_init)
            self.state.forget_compositor()
            self.state.dirty = True
            self.last_gate_reason = "compositor state persistence failed"
            return False
        # R7-01: Revalidate generation, binary eligibility, and live non-RT status AFTER persistence!
        revalid_ok, revalid_reason = self._revalidate_before_promote(
            pid, starttime, gate.exe_path, orig_attr, uclamp_min
        )
        if not revalid_ok:
            self.state.abort_compositor_write(tuple(written_comp.keys()), rollback=tx_init)
            self.state.forget_compositor()
            self._persist_before_mutation()
            self.last_gate_reason = revalid_reason
            return False
        try:
            self.syscalls.sched_setattr(pid, new_attr)
        except OSError as exc:
            self.state.abort_compositor_write(tuple(written_comp.keys()), rollback=tx_init)
            self.state.forget_compositor()
            self._persist_before_mutation()
            self.last_gate_reason = f"sched_setattr failed: {exc}"
            return False
        self.state.commit_compositor_write(tuple(written_comp.keys()))

        self.promoted_pid = pid
        self.promoted_starttime = starttime
        self.promoted_exe = gate.exe_path
        self.current_uclamp_min = uclamp_min if self.syscalls.uclamp_supported else None
        self._restore_required = False
        self._samples.clear()
        run_ns = read_schedstat_run_ns(pid, pid, proc_root=self.proc_root)
        if run_ns is not None:
            self._samples.append((t, run_ns))
        return True

    def update_uclamp(self, power: PowerState, active: bool) -> bool:
        if self.promoted_pid is None:
            return False

        # Verify starttime & live ownership BEFORE any unchanged-desired fast path (R6-13)!
        st_status, cur_start = inspect_proc_starttime(self.promoted_pid, proc_root=self.proc_root)
        if st_status == PROC_STATUS_ERROR:
            return False
        if st_status == PROC_STATUS_GONE or cur_start != self.promoted_starttime:
            self._clear_promoted()
            self.state.forget_compositor()
            return False

        # Read live scheduler attributes BEFORE updating: never reimpose SCHED_RR or overwrite
        # independently changed policy, priority, or uclamp_min (R5-03, R5-04, R6-13).
        try:
            cur_attr = self.syscalls.sched_getattr(self.promoted_pid)
        except OSError as exc:
            if exc.errno == errno.ESRCH:
                self._clear_promoted()
                self.state.forget_compositor()
            return False

        saved = self.state.compositor
        owns_umin = self.syscalls.uclamp_supported
        if isinstance(saved, dict):
            exp_policy, exp_policy_bad = inspect_expected_written_values(saved, "policy")
            exp_priority, exp_priority_bad = inspect_expected_written_values(saved, "priority")
            exp_umin, exp_umin_bad = inspect_expected_written_values(saved, "uclamp_min")
            if exp_policy_bad or exp_priority_bad or exp_umin_bad:
                return False
            sched_still_ours = (
                (int(cur_attr.sched_policy) in exp_policy if exp_policy else cur_attr.sched_policy == SCHED_RR)
                and (
                    int(cur_attr.sched_priority) in exp_priority
                    if exp_priority
                    else cur_attr.sched_priority == COMPOSITOR_RT_PRIORITY
                )
            )
            if not sched_still_ours:
                # External scheduler change detected (FIFO or CFS): mark generation ineligible for
                # auto re-promotion, prune sched ownership, and selectively restore remaining clamps (R6-13)!
                if self.promoted_starttime is not None:
                    self._external_sched_sessions.add((self.promoted_pid, self.promoted_starttime))
                    if cur_attr.sched_policy in RT_POLICIES:
                        self.already_rt_pids.add((self.promoted_pid, self.promoted_starttime))
                self.state.clear_compositor_owned((OWNED_SCHED,), ("policy", "priority"))
                self._restore_required = True
                self.restore()
                return False

            saved_owned = thread_owned_attrs(saved)
            owns_umin = self.syscalls.uclamp_supported and (
                OWNED_UCLAMP_MIN in saved_owned or OWNED_UCLAMP in saved_owned
            )
            if owns_umin and exp_umin and int(cur_attr.sched_util_min) not in exp_umin:
                # Compositor independently changed its own uclamp_min: permanently relinquish clamp
                # ownership and prune uclamp_min from BOTH written and pending_written (R6-13)!
                self.state.clear_compositor_owned(
                    (OWNED_UCLAMP, OWNED_UCLAMP_MIN),
                    ("uclamp_min",),
                    refresh_baseline={"uclamp_min": int(cur_attr.sched_util_min)},
                )
                self._persist_before_mutation()
                self.current_uclamp_min = None
                return False

            if not owns_umin:
                self.current_uclamp_min = None
                return False

            pmap = saved.get("pending_written")
            if isinstance(pmap, dict):
                promote_keys: list[str] = []
                live_vals: dict[str, int] = {
                    "policy": int(cur_attr.sched_policy),
                    "priority": int(cur_attr.sched_priority),
                    "flags": int(cur_attr.sched_flags),
                    "uclamp_min": int(cur_attr.sched_util_min),
                }
                for pk in ("policy", "priority", "uclamp_min"):
                    if pk in pmap:
                        pv = pmap[pk]
                        if isinstance(pv, list):
                            if any(parse_valid_int(item) == live_vals[pk] for item in pv):
                                promote_keys.append(pk)
                        elif parse_valid_int(pv) == live_vals[pk]:
                            promote_keys.append(pk)
                if "flags" in pmap:
                    pf = pmap["flags"]
                    cur_reset = int(cur_attr.sched_flags) & SCHED_FLAG_RESET_ON_FORK
                    if isinstance(pf, list):
                        if any(
                            parse_valid_int(item, min_val=0) is not None
                            and (int(item) & SCHED_FLAG_RESET_ON_FORK) == cur_reset
                            for item in pf
                        ):
                            promote_keys.append("flags")
                            live_vals["flags"] = cur_reset
                    elif (
                        parse_valid_int(pf, min_val=0) is not None
                        and (int(pf) & SCHED_FLAG_RESET_ON_FORK) == cur_reset
                    ):
                        promote_keys.append("flags")
                if promote_keys:
                    self.state.promote_compositor_pending_to_written(promote_keys, live_values=live_vals)
        elif cur_attr.sched_policy != SCHED_RR or cur_attr.sched_priority != COMPOSITOR_RT_PRIORITY:
            if self.promoted_starttime is not None:
                self._external_sched_sessions.add((self.promoted_pid, self.promoted_starttime))
            self._clear_promoted()
            return False

        if not self.syscalls.uclamp_supported or not owns_umin:
            return False

        desired = compute_compositor_uclamp_min(power, active)
        eff_desired = min(desired, int(cur_attr.sched_util_max))
        if eff_desired == int(cur_attr.sched_util_min):
            self.current_uclamp_min = eff_desired
            return False

        # Write-ahead transaction: persist pending_written["uclamp_min"] BEFORE syscall (R5-03)!
        tx = self.state.begin_compositor_write({"uclamp_min": eff_desired})
        if not self._persist_before_mutation():
            self.state.abort_compositor_write(("uclamp_min",), rollback=tx)
            self.state.dirty = True
            return False

        # R7-01: Revalidate generation & live scheduler/uclamp state AFTER persistence flush!
        st_re, start_re = inspect_proc_starttime(self.promoted_pid, proc_root=self.proc_root)
        if st_re == PROC_STATUS_GONE or (st_re == PROC_STATUS_OK and start_re != self.promoted_starttime):
            self.state.abort_compositor_write(("uclamp_min",), rollback=tx)
            self._clear_promoted()
            self.state.forget_compositor()
            self._persist_before_mutation()
            return False
        if st_re != PROC_STATUS_OK:
            self.state.abort_compositor_write(("uclamp_min",), rollback=tx)
            self._persist_before_mutation()
            return False
        try:
            cur_re = self.syscalls.sched_getattr(self.promoted_pid)
        except OSError as exc:
            self.state.abort_compositor_write(("uclamp_min",), rollback=tx)
            if exc.errno == errno.ESRCH:
                self._clear_promoted()
                self.state.forget_compositor()
            self._persist_before_mutation()
            return False
        if (
            int(cur_re.sched_policy) != int(cur_attr.sched_policy)
            or int(cur_re.sched_priority) != int(cur_attr.sched_priority)
            or int(cur_re.sched_util_min) != int(cur_attr.sched_util_min)
            or eff_desired > int(cur_re.sched_util_max)
        ):
            self.state.abort_compositor_write(("uclamp_min",), rollback=tx)
            self._persist_before_mutation()
            if (
                int(cur_re.sched_policy) != int(cur_attr.sched_policy)
                or int(cur_re.sched_priority) != int(cur_attr.sched_priority)
            ) and self.promoted_starttime is not None:
                self._external_sched_sessions.add((self.promoted_pid, self.promoted_starttime))
                if cur_re.sched_policy in RT_POLICIES:
                    self.already_rt_pids.add((self.promoted_pid, self.promoted_starttime))
            return False

        # Use SCHED_FLAG_KEEP_ALL so update_uclamp can NEVER reimpose SCHED_RR or overwrite uclamp_max!
        attr = SchedAttr()
        attr.sched_flags = SCHED_FLAG_KEEP_ALL | SCHED_FLAG_UTIL_CLAMP_MIN
        attr.sched_util_min = eff_desired
        try:
            self.syscalls.sched_setattr(self.promoted_pid, attr)
        except OSError as exc:
            if exc.errno == errno.ESRCH:
                self._clear_promoted()
                self.state.forget_compositor()
                return False
            self.state.abort_compositor_write(("uclamp_min",), rollback=tx)
            self._persist_before_mutation()
            return False

        self.state.commit_compositor_write(("uclamp_min",))
        self.current_uclamp_min = eff_desired
        return True

    def check_watchdog(self, now: float | None = None) -> bool:
        """Check schedstat CPU runtime; demote back to CFS if > 1.5 s CPU in <= 2.0 s wall time.

        Also retries mandatory restoration when _restore_required or compositor_rt is disabled (R7-02).
        Returns True if the watchdog triggered a demotion or completed a mandatory restore retry.
        """
        t = self._clock() if now is None else now
        if self.promoted_pid is None and self.state.compositor is not None:
            reconciled = self.reconcile_retained_state(now=t)
            if self.promoted_pid is None:
                return bool(reconciled and not self.enabled)
        if self.promoted_pid is None or self.promoted_starttime is None:
            return False

        pid = self.promoted_pid
        starttime = self.promoted_starttime

        st_status, cur_start = inspect_proc_starttime(pid, proc_root=self.proc_root)
        if st_status == PROC_STATUS_ERROR:
            # Indeterminate inspection failure: retain ownership & retry next tick!
            return False
        if st_status == PROC_STATUS_GONE or cur_start != starttime:
            self._clear_promoted()
            self.state.forget_compositor()
            return False

        # If watchdog flagged this session OR mandatory restoration is required (e.g. RT disabled),
        # keep retrying restoration on every watchdog tick until it succeeds (R7-02)!
        if (pid, starttime) in self.demoted_sessions or self._restore_required or not self.enabled:
            self._restore_required = True
            restored = self.restore()
            if (pid, starttime) in self.demoted_sessions:
                self.last_gate_reason = (
                    "demoted by runaway watchdog"
                    if restored
                    else "watchdog demotion pending (restore failed)"
                )
            else:
                self.last_gate_reason = (
                    "mandatory compositor restore completed"
                    if restored
                    else "mandatory compositor restore pending (restore failed)"
                )
            return restored

        run_ns = read_schedstat_run_ns(pid, pid, proc_root=self.proc_root)
        if run_ns is None:
            return False

        # Evaluate CPU burn against ALL retained samples BEFORE pruning old samples.
        # If a runaway SCHED_RR compositor or slow IPC stalls aurora-qos for > 2.0 s,
        # checking sustained burn rate against pre-stall samples catches the runaway
        # instead of blindly pruning the window empty.
        for sample_t, sample_ns in self._samples:
            wall_delta = t - sample_t
            if wall_delta <= 0.0:
                continue
            cpu_delta_s = (run_ns - sample_ns) / 1_000_000_000.0
            if wall_delta <= WATCHDOG_WINDOW_SECONDS:
                exceeded = cpu_delta_s > WATCHDOG_CPU_LIMIT_SECONDS
            else:
                exceeded = (
                    cpu_delta_s > WATCHDOG_CPU_LIMIT_SECONDS
                    and (cpu_delta_s / wall_delta) > WATCHDOG_SUSTAINED_BURN_RATE
                )
            if exceeded:
                print(
                    f"aurora-qos: compositor RT watchdog triggered for pid {pid} "
                    f"({cpu_delta_s:.2f}s CPU in {wall_delta:.2f}s); demoting to CFS for session",
                    file=sys.stderr,
                    flush=True,
                )
                self.demoted_sessions.add((pid, starttime))
                restored = self.restore()
                self.last_gate_reason = (
                    "demoted by runaway watchdog"
                    if restored
                    else "watchdog demotion pending (restore failed)"
                )
                return True

        # Prune samples strictly older than the 2.0 s sliding window after evaluation.
        while self._samples and (t - self._samples[0][0]) > WATCHDOG_WINDOW_SECONDS:
            self._samples.popleft()

        if not self._samples or self._samples[-1][0] < t:
            self._samples.append((t, run_ns))
        return False

    def restore(self) -> bool:
        """Restore compositor back to its saved original CFS attributes (never kills it)."""
        if self.promoted_pid is None and self.state.compositor is not None:
            if not self.reconcile_retained_state():
                return False
            if self.promoted_pid is None:
                return True
        if self.promoted_pid is None or self.promoted_starttime is None:
            return False

        pid = self.promoted_pid
        starttime = self.promoted_starttime
        saved = self.state.compositor

        st_status, cur_start = inspect_proc_starttime(pid, proc_root=self.proc_root)
        if st_status == PROC_STATUS_ERROR:
            # Indeterminate inspection failure: retain ownership and state for retry!
            return False
        if st_status == PROC_STATUS_GONE or cur_start != starttime:
            self._clear_promoted()
            self.state.forget_compositor()
            return False

        if saved is None:
            return False

        # Read current live attributes and execute shared selective restoration with
        # effective uclamp validation & EINVAL scheduler-only fallback (R5-04, R6-01, R6-03).
        try:
            cur_attr = self.syscalls.sched_getattr(pid)
        except OSError as exc:
            if exc.errno == errno.ESRCH:
                self._clear_promoted()
                self.state.forget_compositor()
                return False
            return False

        owned_now = thread_owned_attrs(saved)
        status, released, pruned, sched_relinq, err = execute_selective_sched_restore(
            pid,
            saved,
            cur_attr,
            owned_now,
            self.syscalls,
            proc_root=self.proc_root,
            include_uclamp=self.syscalls.uclamp_supported,
            allow_legacy_rt=True,
        )
        # R7-14: Detect confirmed external scheduler mismatch BEFORE clearing ownership so a
        # missing-PID snapshot followed by reappearance NEVER re-promotes an externally demoted compositor!
        if sched_relinq:
            self._external_sched_sessions.add((pid, starttime))
            if cur_attr.sched_policy in RT_POLICIES:
                self.already_rt_pids.add((pid, starttime))
        if status == "gone":
            self._clear_promoted()
            self.state.forget_compositor()
            return False
        if status == "partial":
            # Scheduler policy restored (demoted from RT!); retain ONLY unresolved clamp ownership (R6-01, R7-03)!
            self.state.clear_compositor_owned(released, pruned)
            self._persist_before_mutation()
            if OWNED_SCHED in released:
                self._clear_promoted()
            self.last_gate_reason = err or "compositor partial restore (clamps pending)"
            return False
        if status != "ok":
            self.last_gate_reason = err or "compositor selective restore failed"
            return False

        self._clear_promoted()
        self.state.forget_compositor()
        return True

    def status_dict(self) -> dict:
        return {
            "enabled": self.enabled,
            "promoted_pid": self.promoted_pid,
            "promoted_exe": self.promoted_exe,
            "uclamp_min": self.current_uclamp_min,
            "watchdog_demoted_count": len(self.demoted_sessions),
            "last_gate_reason": self.last_gate_reason,
        }
