# SPDX-License-Identifier: MIT
"""Main event loop, adapter discovery, and CLI entrypoint for aurora-qos."""

from __future__ import annotations

import argparse
from dataclasses import dataclass, replace as dataclass_replace
import glob
import inspect
import json
import os
import pwd
import select
import signal
import stat
import sys
import time
from typing import Callable

from . import __version__
from .adapters import (
    CgroupFallbackAdapter,
    CompositorAdapter,
    GnomeAdapter,
    HyprlandAdapter,
    KWinAdapter,
    NiriAdapter,
    SwayAdapter,
)
from .compositor_rt import CompositorRTManager
from .config import DEFAULT_CONFIG_PATH, QosConfig, load_config
from .conflict import check_conflict, detect_conflict
from .enforcer import QosEnforcer
from .pipewire import PipeWireMonitor
from .power import PowerMonitor
from .state import (
    DEFAULT_CGROUP_ROOT,
    DEFAULT_STATE_PATH,
    STATE_ERROR,
    StateStore,
    _atomic_write_json,
    is_pid_owned_by_uid,
    parse_valid_uid,
    recover_state,
)
from .syscalls import LinuxSyscallOps, SyscallOps
from .topology import CPU_SYSFS, CpuTopology, discover_topology

DEFAULT_STATUS_PATH = "/run/aurora-qos/status.json"
DEFAULT_SYSTEMD_RUN_ROOT = "/run/systemd"
WATCHDOG_POLL_SECONDS = 0.5
WATCHDOG_MIN_INTERVAL_SECONDS = 0.25
IDLE_RECONCILE_SECONDS = 5.0
REDISCOVER_INTERVAL_SECONDS = 5.0
ADAPTER_INIT_BACKOFF_INITIAL_SECONDS = 30.0
ADAPTER_INIT_BACKOFF_MAX_SECONDS = 300.0
MIN_HUMAN_UID = 1000
GRAPHICAL_SESSION_TYPES = frozenset({"wayland", "x11", "mir"})
USER_SESSION_CLASSES = frozenset({"user", "user-early", "user-incomplete"})
GREETER_USERNAMES = frozenset({"gdm", "gdm-greeter", "sddm", "greeter", "lightdm", "greetd"})


@dataclass(frozen=True)
class UserSession:
    uid: int
    gid: int
    runtime_dir: str
    app_slice_dir: str | None
    background_slice_dir: str | None

    def same_identity(self, other: UserSession | None) -> bool:
        """Compare stable session identity, ignoring dynamic cgroup slice creation/removal."""
        if other is None:
            return False
        return (
            self.uid == other.uid
            and self.gid == other.gid
            and self.runtime_dir == other.runtime_dir
        )


def _read_kv_file(path: str) -> dict[str, str]:
    data: dict[str, str] = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                data[k.strip()] = v.strip()
    except OSError:
        return {}
    return data


def _verify_run_user_dir(rdir: str, uid: int) -> bool:
    """Verify /run/user/<uid> via lstat: real directory (not symlink) owned by valid non-root uid (R7-22)."""
    uid_int = parse_valid_uid(uid)
    if uid_int is None:
        return False
    try:
        st = os.lstat(rdir)
    except OSError:
        return False
    if not stat.S_ISDIR(st.st_mode):
        return False
    if st.st_uid != uid_int:
        return False
    return True


def _is_greeter_username(uid: int) -> bool:
    try:
        name = pwd.getpwuid(uid).pw_name
    except KeyError:
        return False
    return name in GREETER_USERNAMES or name.startswith("gdm-greeter")


def _score_runtime_dir(rdir: str) -> int:
    score = 0
    if glob.glob(os.path.join(rdir, "wayland-*")):
        score += 10
    if os.path.isdir(os.path.join(rdir, "hypr")):
        score += 5
    if glob.glob(os.path.join(rdir, "sway-ipc.*.sock")) or glob.glob(os.path.join(rdir, "niri.*.sock")):
        score += 5
    if os.path.exists(os.path.join(rdir, "bus")):
        score += 2
    return score


def _build_user_session(uid: int, rdir: str, cgroup_root: str) -> UserSession:
    try:
        gid = pwd.getpwuid(uid).pw_gid
    except KeyError:
        try:
            gid = os.lstat(rdir).st_gid
        except OSError:
            gid = uid

    user_service_dir = os.path.join(cgroup_root, "user.slice", f"user-{uid}.slice", f"user@{uid}.service")
    app_slice = os.path.join(user_service_dir, "app.slice")
    bg_slice = os.path.join(user_service_dir, "background.slice")

    return UserSession(
        uid=uid,
        gid=gid,
        runtime_dir=rdir,
        app_slice_dir=app_slice if os.path.isdir(app_slice) else None,
        background_slice_dir=bg_slice if os.path.isdir(bg_slice) else None,
    )


def _discover_logind_graphical_session(
    run_user_root: str,
    cgroup_root: str,
    systemd_run_root: str,
    min_uid: int,
) -> UserSession | None:
    """Zero-fork query of systemd-logind /run/systemd/seats and /run/systemd/sessions."""
    seats_dir = os.path.join(systemd_run_root, "seats")
    sessions_dir = os.path.join(systemd_run_root, "sessions")

    def _validate_session_kv(kv: dict[str, str]) -> tuple[int, str] | None:
        if not kv:
            return None
        if kv.get("REMOTE") == "1":
            return None
        stype = kv.get("TYPE", "").lower()
        if stype not in GRAPHICAL_SESSION_TYPES:
            return None
        sclass = kv.get("CLASS", "").lower()
        if sclass and sclass not in USER_SESSION_CLASSES:
            return None
        uid_str = kv.get("UID", "")
        uid = parse_valid_uid(uid_str)
        if uid is None:
            return None
        if not sclass and uid < min_uid:
            return None
        if _is_greeter_username(uid):
            return None
        rdir = os.path.join(run_user_root, str(uid))
        if not _verify_run_user_dir(rdir, uid):
            return None
        return uid, rdir

    # 1. Prefer the active graphical session on seat0 (then other local seats).
    if os.path.isdir(seats_dir) and os.path.isdir(sessions_dir):
        try:
            seat_names = sorted(os.listdir(seats_dir))
        except OSError:
            seat_names = []
        if "seat0" in seat_names:
            seat_names.remove("seat0")
            seat_names.insert(0, "seat0")
        for seat_name in seat_names:
            if not seat_name.startswith("seat"):
                continue
            seat_path = os.path.join(seats_dir, seat_name)
            if os.path.islink(seat_path) or not os.path.isfile(seat_path):
                continue
            seat_kv = _read_kv_file(seat_path)
            active_sid = seat_kv.get("ACTIVE", "")
            if not active_sid or "/" in active_sid or active_sid in (".", ".."):
                continue
            sess_path = os.path.join(sessions_dir, active_sid)
            if os.path.islink(sess_path) or not os.path.isfile(sess_path):
                continue
            validated = _validate_session_kv(_read_kv_file(sess_path))
            if validated is not None:
                uid, rdir = validated
                return _build_user_session(uid, rdir, cgroup_root)

    # 2. Scan /run/systemd/sessions for an active graphical user session (never greeters).
    if os.path.isdir(sessions_dir):
        try:
            session_names = sorted(os.listdir(sessions_dir))
        except OSError:
            session_names = []
        logind_candidates: list[tuple[int, int, str]] = []
        for sname in session_names:
            if sname.startswith(".") or sname.endswith(".ref"):
                continue
            sess_path = os.path.join(sessions_dir, sname)
            if os.path.islink(sess_path) or not os.path.isfile(sess_path):
                continue
            kv = _read_kv_file(sess_path)
            validated = _validate_session_kv(kv)
            if validated is None:
                continue
            uid, rdir = validated
            is_active = kv.get("STATE", "").lower() == "active" or kv.get("ACTIVE") == "1"
            score = (100 if is_active else 0) + (20 if kv.get("SEAT") == "seat0" else 0) + _score_runtime_dir(rdir)
            if is_active or score > 0:
                logind_candidates.append((score, -uid, rdir))
        if logind_candidates:
            logind_candidates.sort(reverse=True)
            _, neg_uid, rdir = logind_candidates[0]
            return _build_user_session(-neg_uid, rdir, cgroup_root)

    return None


def discover_user_session(
    run_user_root: str = "/run/user",
    cgroup_root: str = DEFAULT_CGROUP_ROOT,
    systemd_run_root: str = DEFAULT_SYSTEMD_RUN_ROOT,
    min_uid: int = MIN_HUMAN_UID,
) -> UserSession | None:
    """Locate the active graphical user session via systemd-logind, with hardened /run/user fallback."""
    if not os.path.isdir(run_user_root):
        return None

    logind_session = _discover_logind_graphical_session(
        run_user_root=run_user_root,
        cgroup_root=cgroup_root,
        systemd_run_root=systemd_run_root,
        min_uid=min_uid,
    )
    if logind_session is not None:
        return logind_session

    candidates: list[tuple[int, int, str]] = []
    try:
        entries = sorted(os.listdir(run_user_root))
    except OSError:
        return None

    for name in entries:
        uid = parse_valid_uid(name)
        if uid is None or uid < min_uid or _is_greeter_username(uid):
            continue
        rdir = os.path.join(run_user_root, name)
        if not _verify_run_user_dir(rdir, uid):
            continue
        score = _score_runtime_dir(rdir)
        candidates.append((score, -uid, rdir))

    if not candidates:
        return None
    candidates.sort(reverse=True)
    _, neg_uid, rdir = candidates[0]
    return _build_user_session(-neg_uid, rdir, cgroup_root)


def _find_compositor_pid_by_name(
    names: tuple[str, ...],
    proc_root: str = "/proc",
    expected_uid: int | None = None,
) -> int | None:
    try:
        it = os.scandir(proc_root)
    except OSError:
        return None
    with it:
        for entry in it:
            if not entry.name.isdigit():
                continue
            try:
                with open(os.path.join(entry.path, "comm"), encoding="utf-8", errors="replace") as fh:
                    comm = fh.read().strip()
            except OSError:
                continue
            if comm not in names:
                continue
            pid = int(entry.name)
            if expected_uid is not None and not is_pid_owned_by_uid(pid, expected_uid, proc_root=proc_root):
                continue
            return pid
    return None


def select_adapter(
    config: QosConfig,
    session: UserSession | None,
    *,
    proc_root: str = "/proc",
    cgroup_root: str = DEFAULT_CGROUP_ROOT,
    skip_adapters: frozenset[str] = frozenset(),
    on_connect_failure: Callable[[str], None] | None = None,
) -> CompositorAdapter:
    """Discover and connect the highest-priority compositor adapter.

    Auto order: Hyprland -> Sway -> Niri -> KWin -> GNOME -> Fallback.
    """
    uid = session.uid if session else None
    gid = session.gid if session else None
    rdir = session.runtime_dir if session else ""
    app_slice = session.app_slice_dir if session else None

    def _build(name: str) -> CompositorAdapter | None:
        if name == "hyprland":
            return HyprlandAdapter(rdir, expected_uid=uid, proc_root=proc_root) if rdir else None
        if name == "sway":
            return SwayAdapter(rdir, expected_uid=uid, proc_root=proc_root) if rdir else None
        if name == "niri":
            return NiriAdapter(rdir, expected_uid=uid, proc_root=proc_root) if rdir else None
        if name == "kwin":
            if session is None:
                return None
            return KWinAdapter(
                session.uid,
                session.gid,
                session.runtime_dir,
                compositor_pid=_find_compositor_pid_by_name(
                    ("kwin_wayland",), proc_root=proc_root, expected_uid=session.uid
                ),
                proc_root=proc_root,
            )
        if name == "gnome":
            if session is None:
                return None
            return GnomeAdapter(
                session.uid,
                session.gid,
                session.runtime_dir,
                compositor_pid=_find_compositor_pid_by_name(
                    ("gnome-shell",), proc_root=proc_root, expected_uid=session.uid
                ),
                proc_root=proc_root,
            )
        if name == "fallback":
            return CgroupFallbackAdapter(
                app_slice_dir=app_slice,
                proc_root=proc_root,
                expected_uid=uid,
                cgroup_root=cgroup_root,
            )
        return None

    if config.adapter != "auto":
        order = [config.adapter]
        if config.adapter != "fallback":
            order.append("fallback")
    else:
        order = ["hyprland", "sway", "niri", "kwin", "gnome", "fallback"]

    if skip_adapters:
        order = [name for name in order if name == "fallback" or name not in skip_adapters]

    for name in order:
        adapter = _build(name)
        if adapter is None:
            continue
        if adapter.connect():
            return adapter
        adapter.close()
        if name != "fallback" and on_connect_failure is not None:
            on_connect_failure(name)

    fallback = CgroupFallbackAdapter(
        app_slice_dir=app_slice,
        proc_root=proc_root,
        expected_uid=uid,
        cgroup_root=cgroup_root,
    )
    fallback.connect()
    return fallback


class QosDaemon:
    """Orchestrates adapters, PipeWire monitor, power state, compositor RT, and enforcer."""

    def __init__(
        self,
        config: QosConfig,
        *,
        state_path: str = DEFAULT_STATE_PATH,
        status_path: str = DEFAULT_STATUS_PATH,
        cpu_root: str = CPU_SYSFS,
        proc_root: str = "/proc",
        cgroup_root: str = DEFAULT_CGROUP_ROOT,
        run_user_root: str = "/run/user",
        systemd_run_root: str = DEFAULT_SYSTEMD_RUN_ROOT,
        drm_root: str = "/sys/class/drm",
        proc_sys_kernel: str = "/proc/sys/kernel",
        debug_sched: str = "/sys/kernel/debug/sched",
        syscalls: SyscallOps | None = None,
        power_monitor: PowerMonitor | None = None,
        adapter: CompositorAdapter | None = None,
        session: UserSession | None = None,
        session_discoverer=None,
        adapter_selector=None,
        persist_state: bool = True,
        write_status: bool = True,
        adapter_init_backoff_seconds: float = ADAPTER_INIT_BACKOFF_INITIAL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.config = config
        self.state_path = state_path
        self.status_path = status_path
        self.proc_root = proc_root
        self.cgroup_root = cgroup_root
        self.run_user_root = run_user_root
        self.systemd_run_root = systemd_run_root
        self.persist_state = persist_state
        self._write_status_enabled = write_status
        self._clock = clock
        self._startup_recovered = False
        # Block all persistence/unlink operations until startup confirms STATE_MISSING or STATE_LOADED.
        self._state_load_blocked = bool(persist_state)
        self._pending_recovery_flush = False

        self.topology: CpuTopology = discover_topology(cpu_root=cpu_root)
        self.syscalls: SyscallOps = syscalls or LinuxSyscallOps()
        self.state = StateStore(state_path)

        self.power_monitor = power_monitor or PowerMonitor()
        self.compositor_rt = CompositorRTManager(
            self.syscalls,
            self.state,
            enabled=(config.compositor_rt != "off"),
            persist_state=persist_state,
            proc_root=proc_root,
            drm_root=drm_root,
            proc_sys_kernel=proc_sys_kernel,
            debug_sched=debug_sched,
            cpu_root=cpu_root,
            clock=clock,
        )
        self.enforcer = QosEnforcer(
            config,
            self.topology,
            self.syscalls,
            self.state,
            proc_root=proc_root,
            cgroup_root=cgroup_root,
            clock=clock,
            session_uid=session.uid if session is not None else None,
            persist_state=persist_state,
        )

        self._injected_adapter = adapter
        self._session_discoverer = session_discoverer
        self._adapter_selector = adapter_selector
        self.adapter: CompositorAdapter | None = adapter
        self.session: UserSession | None = session
        self.pipewire: PipeWireMonitor | None = None
        self._stop = False
        self._last_rediscover: float = 0.0
        self._last_session_check: float = 0.0
        self._last_status_write: float = 0.0
        self._last_status_payload: dict | None = None
        self._last_full_step: float = 0.0
        self._last_watchdog_check: float = 0.0
        self._adapter_init_backoff_seconds: float = max(0.0, float(adapter_init_backoff_seconds))
        self._adapter_backoff_until: dict[str, float] = {}
        self._adapter_backoff_delay: dict[str, float] = {}
        self._adapter_init_failures: dict[str, int] = {}

    def request_stop(self, *_args) -> None:
        self._stop = True

    def _retry_pending_recovery_flush(self) -> bool:
        """Retry flushing/clearing the exact post-recovery StateStore before allowing new acquisition."""
        if not self._pending_recovery_flush:
            return True
        if self.state.is_empty():
            try:
                self.state.clear_file()
            except OSError:
                return False
        else:
            self.state.dirty = True
            try:
                self.state.flush(force=True)
            except OSError:
                return False
        self._pending_recovery_flush = False
        return True

    def recover_stale_state(self, now: float | None = None) -> None:
        """Recover pre-crash baselines from state.json and adopt any retained records for retry.

        - On unreadable/corrupted state.json (STATE_ERROR), retains the file untouched on disk
          and keeps _state_load_blocked=True so shutdown/step never unlink or overwrite it.
        - On flush_failed after in-memory recovery, retains the exact post-recovery StateStore
          (never reloading the stale pre-recovery file from disk) and retries persisting/clearing
          it before permitting new ownership acquisition.
        """
        if not self.persist_state:
            self._startup_recovered = True
            self._state_load_blocked = False
            self._pending_recovery_flush = False
            return

        if self._pending_recovery_flush:
            if not self._retry_pending_recovery_flush():
                return
            self._state_load_blocked = False
            self._startup_recovered = True
            self.enforcer.adopt_retained_state()
            if self.state.compositor is not None:
                self.compositor_rt.reconcile_retained_state(now=now)
            return

        res = recover_state(
            state_path=self.state_path,
            syscalls=self.syscalls,
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            for_daemon=True,
        )
        if res.load_failed:
            self._state_load_blocked = True
            self._startup_recovered = False
            return

        # Populate self.state from the exact post-recovery store (never reload stale disk state).
        if res.retained_store is not None:
            self.state.threads = {
                k: {
                    fk: (dict(fv) if isinstance(fv, dict) else list(fv) if isinstance(fv, list) else fv)
                    for fk, fv in v.items()
                }
                for k, v in res.retained_store.threads.items()
            }
            self.state.cgroups = {
                k: {ak: (dict(av) if isinstance(av, dict) else av) for ak, av in v.items()}
                for k, v in res.retained_store.cgroups.items()
            }
            self.state.compositor = (
                {
                    fk: (dict(fv) if isinstance(fv, dict) else list(fv) if isinstance(fv, list) else fv)
                    for fk, fv in res.retained_store.compositor.items()
                }
                if res.retained_store.compositor is not None
                else None
            )
            self.state.inheritance_sources = dict(res.retained_store.inheritance_sources)
            self.state.recent_forks = dict(res.retained_store.recent_forks)
            self.state.pending_inherited = {
                k: {
                    fk: (dict(fv) if isinstance(fv, dict) else list(fv) if isinstance(fv, list) else fv)
                    for fk, fv in v.items()
                }
                for k, v in res.retained_store.pending_inherited.items()
            }
        else:
            self.state.threads.clear()
            self.state.cgroups.clear()
            self.state.compositor = None
            self.state.pending_inherited.clear()
            self.state.inheritance_sources.clear()
            self.state.recent_forks.clear()
        self.state.dirty = False

        self._state_load_blocked = False
        self.enforcer.adopt_retained_state()
        if self.state.compositor is not None:
            self.compositor_rt.reconcile_retained_state(now=now)

        if res.flush_failed:
            if not self.state.is_empty():
                self.state.dirty = True
            self._pending_recovery_flush = True
            self._startup_recovered = False
            return

        self._pending_recovery_flush = False
        self._startup_recovered = True

    def _discover_session(self) -> UserSession | None:
        if self._session_discoverer is not None:
            return self._session_discoverer()
        return discover_user_session(
            run_user_root=self.run_user_root,
            cgroup_root=self.cgroup_root,
            systemd_run_root=self.systemd_run_root,
        )

    def _active_backoff_adapters(self, now: float) -> frozenset[str]:
        expired = [name for name, until in self._adapter_backoff_until.items() if now >= until]
        for name in expired:
            del self._adapter_backoff_until[name]
        return frozenset(self._adapter_backoff_until.keys())

    def _record_adapter_init_failure(self, adapter_name: str, now: float) -> None:
        if not adapter_name or adapter_name == "fallback" or self._adapter_init_backoff_seconds <= 0:
            return
        self._adapter_init_failures[adapter_name] = self._adapter_init_failures.get(adapter_name, 0) + 1
        prev_delay = self._adapter_backoff_delay.get(adapter_name)
        if prev_delay is None:
            delay = min(ADAPTER_INIT_BACKOFF_MAX_SECONDS, self._adapter_init_backoff_seconds)
        else:
            delay = min(ADAPTER_INIT_BACKOFF_MAX_SECONDS, prev_delay * 2.0)
        self._adapter_backoff_delay[adapter_name] = delay
        self._adapter_backoff_until[adapter_name] = now + delay

    def _reset_adapter_backoff(self, adapter_name: str) -> None:
        self._adapter_backoff_until.pop(adapter_name, None)
        self._adapter_backoff_delay.pop(adapter_name, None)
        self._adapter_init_failures.pop(adapter_name, None)

    def _build_fallback_adapter(self) -> CgroupFallbackAdapter:
        fallback = CgroupFallbackAdapter(
            app_slice_dir=self.session.app_slice_dir if self.session else None,
            proc_root=self.proc_root,
            expected_uid=self.session.uid if self.session else None,
            cgroup_root=self.cgroup_root,
        )
        fallback.connect()
        return fallback

    def _select_adapter(self, now: float) -> CompositorAdapter:
        skipped = self._active_backoff_adapters(now)
        if self._adapter_selector is not None:
            if self.config.adapter != "auto" and self.config.adapter in skipped:
                return self._build_fallback_adapter()
            params = inspect.signature(self._adapter_selector).parameters
            if "skip_adapters" in params:
                candidate = self._adapter_selector(self.config, self.session, skip_adapters=skipped)
            else:
                candidate = self._adapter_selector(self.config, self.session)
            if candidate is None:
                if self.config.adapter != "auto":
                    self._record_adapter_init_failure(self.config.adapter, now)
                return self._build_fallback_adapter()
            if candidate.name != "fallback" and candidate.name in skipped:
                candidate.close()
                return self._build_fallback_adapter()
            return candidate
        return select_adapter(
            self.config,
            self.session,
            proc_root=self.proc_root,
            cgroup_root=self.cgroup_root,
            skip_adapters=skipped,
            on_connect_failure=lambda name: self._record_adapter_init_failure(name, now),
        )

    def _flush_or_clear_state(self) -> None:
        if not self.persist_state or self._state_load_blocked:
            return
        if self.state.is_empty():
            try:
                self.state.clear_file()
                self._pending_recovery_flush = False
            except OSError:
                pass
        else:
            try:
                self.state.flush(force=self._pending_recovery_flush)
                self._pending_recovery_flush = False
            except OSError:
                pass

    def _ensure_session_and_adapter(self, now: float) -> None:
        if self._injected_adapter is not None:
            if self.adapter is None:
                self.adapter = self._injected_adapter
                self.adapter.connect()
            return

        adapter_missing = self.adapter is None
        adapter_fallback = self.adapter is not None and self.adapter.name == "fallback"
        rediscover_due = (
            self._last_rediscover == 0.0
            or (now - self._last_rediscover) >= REDISCOVER_INTERVAL_SECONDS
        )
        session_check_due = (
            self._last_session_check == 0.0
            or (now - self._last_session_check) >= REDISCOVER_INTERVAL_SECONDS
        )

        if not (adapter_missing or self.session is None or (adapter_fallback and rediscover_due) or session_check_due):
            return

        self._last_session_check = now
        new_session = self._discover_session()
        identity_changed = (new_session is None) != (self.session is None) or (
            new_session is not None and not new_session.same_identity(self.session)
        )
        if identity_changed:
            if self.session is not None:
                # Session logged out or switched user: cleanly restore before re-binding.
                self.enforcer.restore_all()
                self.compositor_rt.restore()
                self._flush_or_clear_state()
                if self.adapter is not None:
                    self.adapter.close()
                    self.adapter = None
            self.session = new_session
            self.enforcer.session_uid = new_session.uid if new_session is not None else None
            self._adapter_backoff_until.clear()
            self._adapter_backoff_delay.clear()
            self._adapter_init_failures.clear()
            if self.pipewire is not None:
                self.pipewire.close()
                self.pipewire = None
            if self.session is not None:
                self.pipewire = PipeWireMonitor(
                    self.session.uid,
                    self.session.gid,
                    self.session.runtime_dir,
                    proc_root=self.proc_root,
                )
                self.pipewire.start(now=now)
            self._last_rediscover = 0.0
            rediscover_due = True
        elif new_session != self.session:
            # Same user session: only dynamic slice directories (e.g. background.slice) changed.
            self.session = new_session
            if isinstance(self.adapter, CgroupFallbackAdapter) and new_session is not None:
                self.adapter.app_slice_dir = new_session.app_slice_dir

        if self.session is None:
            if self.adapter is not None:
                self.adapter.close()
                self.adapter = None
            return

        if self.adapter is None or (self.adapter.name == "fallback" and rediscover_due):
            self._last_rediscover = now
            candidate = self._select_adapter(now)
            if self.adapter is None or candidate.name != self.adapter.name:
                if self.adapter is not None:
                    self.adapter.close()
                self.adapter = candidate
            else:
                candidate.close()

    def _enforce_background_slice_standalone(
        self,
        now: float,
        audio_pids: frozenset[int],
        compositor_pid: int | None = None,
    ) -> bool:
        """Reconcile background.slice independently of compositor snapshot acquisition."""
        if self.session is None or not self.session.background_slice_dir:
            return False
        power = self.power_monitor.current(now=now)
        capped = self.enforcer.enforce_background_slice(
            self.session.background_slice_dir,
            active_audio_pids=audio_pids,
            compositor_pid=compositor_pid,
            session_uid=self.session.uid,
            power=power,
        )
        self._flush_or_clear_state()
        return capped

    def _write_status(self, summary, power, audio_pids: frozenset[int], now: float, force: bool = False) -> None:
        if not self._write_status_enabled:
            return
        if not force and (now - self._last_status_write) < 1.0:
            return
        payload = {
            "version": __version__,
            "pid": os.getpid(),
            "adapter": self.adapter.name if self.adapter else None,
            "has_visibility": self.adapter.has_visibility if self.adapter else False,
            "power": {"profile": power.profile, "on_ac": power.on_ac},
            "topology": self.topology.to_dict(),
            "compositor_rt": self.compositor_rt.status_dict(),
            "active_audio_pids": sorted(audio_pids),
            "enforcement": {
                "tier1_pids": summary.tier1_pids,
                "tier2_pids": summary.tier2_pids,
                "tier3_pids": summary.tier3_pids,
                "tier3_pending_grace": summary.tier3_pending_grace,
                "tier1_cgroups": summary.tier1_cgroups,
                "tier3_cgroups": summary.tier3_cgroups,
                "background_slice_capped": summary.background_slice_capped,
                "last_promotion_ms": round(summary.last_promotion_ms, 3),
            },
        }
        comparable = dict(payload)
        comparable["enforcement"] = {
            k: v for k, v in payload["enforcement"].items() if k != "last_promotion_ms"
        }
        if not force and self._last_status_payload == comparable:
            self._last_status_write = now
            return
        self._last_status_write = now
        self._last_status_payload = comparable
        try:
            _atomic_write_json(self.status_path, payload, mode=0o644)
        except OSError:
            pass

    def step(self, now: float | None = None, force_status: bool = False) -> bool:
        t = self._clock() if now is None else now
        if self.persist_state and (
            not self._startup_recovered
            or self._state_load_blocked
            or self._pending_recovery_flush
        ):
            self.recover_stale_state(now=t)
            if self._state_load_blocked or self._pending_recovery_flush:
                self.compositor_rt.check_watchdog(now=t)
                if not self._state_load_blocked:
                    # R7-02: Even while recovery flush is failing (e.g. ENOSPC), execute mandatory
                    # compositor demotion whenever a valid retained record is already in memory,
                    # preserving updated post-restore state for the next persistence retry!
                    self.compositor_rt.reconcile_pending_restore(
                        active_compositor_pid=(
                            getattr(self.adapter, "compositor_pid", None) if self.adapter is not None else None
                        ),
                        session_active=True,
                        allow_unknown_active=True,
                        now=t,
                    )
                    self._retry_pending_recovery_flush()
                self._last_watchdog_check = t
                self._last_full_step = t
                return False
        self._ensure_session_and_adapter(t)
        if self.pipewire is not None:
            self.pipewire.poll_read(now=t)
        audio_pids = self.pipewire.active_pids(now=t) if self.pipewire is not None else frozenset()

        if self.adapter is None:
            self.compositor_rt.check_watchdog(now=t)
            self.compositor_rt.reconcile_pending_restore(
                active_compositor_pid=None,
                session_active=(self.session is not None),
                now=t,
            )
            self.enforcer.retry_pending_restores()
            self._enforce_background_slice_standalone(t, audio_pids)
            self._flush_or_clear_state()
            self._last_watchdog_check = t
            self._last_full_step = t
            return False

        snap = self.adapter.snapshot()
        # Sample fresh monotonic time AFTER adapter.snapshot() returns so slow or hung
        # compositor IPC queries never feed a stale pre-snapshot timestamp to the watchdog.
        t_snap = self._clock() if now is None else now
        if snap is None:
            # ALWAYS check the compositor RT runaway watchdog FIRST (so a runaway compositor is
            # permanently recorded in demoted_sessions for the session), then retry mandatory
            # compositor restoration (R6-02).
            self.compositor_rt.check_watchdog(now=t_snap)
            self.compositor_rt.reconcile_pending_restore(
                active_compositor_pid=getattr(self.adapter, "compositor_pid", None),
                session_active=(self.session is not None),
                allow_unknown_active=self.adapter.is_waiting_for_initial_snapshot(),
                now=t_snap,
            )
            if self.adapter.is_waiting_for_initial_snapshot():
                self.enforcer.retry_pending_restores()
                self._enforce_background_slice_standalone(
                    t_snap,
                    audio_pids,
                    compositor_pid=getattr(self.adapter, "compositor_pid", None),
                )
                self._flush_or_clear_state()
                self._last_full_step = t_snap
                return False
            timed_out_init = not self.adapter.had_initial_snapshot()
            failed_name = self.adapter.name
            self.enforcer.restore_all()
            self.compositor_rt.restore()
            self._flush_or_clear_state()
            if self._injected_adapter is None:
                self.adapter.close()
                self.adapter = None
                self._last_rediscover = 0.0
                if timed_out_init:
                    self._record_adapter_init_failure(failed_name, t_snap)
                    if self.session is not None:
                        self._last_rediscover = t_snap
                        self.adapter = self._select_adapter(t_snap)
            self._enforce_background_slice_standalone(t_snap, audio_pids)
            self._last_watchdog_check = t_snap
            self._last_full_step = t_snap
            return False

        self._reset_adapter_backoff(self.adapter.name)

        power = self.power_monitor.current(now=t_snap)

        # Mandatory compositor restoration retry + RT promotion + runaway watchdog (R6-02).
        interactive_active = bool(snap.focused_pid or snap.active_cgroups)
        self.compositor_rt.reconcile_pending_restore(
            active_compositor_pid=snap.compositor_pid,
            session_active=True,
            now=t_snap,
        )
        self.compositor_rt.ensure_promoted(snap.compositor_pid, power, active=interactive_active, now=t_snap)
        self.compositor_rt.check_watchdog(now=t_snap)

        bg_slice = self.session.background_slice_dir if self.session else None
        eff_uid = self.session.uid if self.session is not None else self.enforcer.session_uid
        summary = self.enforcer.apply(
            snap,
            power,
            active_audio_pids=audio_pids,
            background_slice_dir=bg_slice,
            now=t_snap,
            session_uid=eff_uid,
        )

        self._flush_or_clear_state()

        self._last_watchdog_check = t_snap
        self._last_full_step = t_snap
        self._write_status(summary, power, audio_pids, t_snap, force=force_status)
        return True

    def shutdown(self) -> None:
        try:
            self.enforcer.restore_all(handoff=True)
        finally:
            try:
                self.compositor_rt.restore()
            finally:
                if self.pipewire is not None:
                    self.pipewire.close()
                    self.pipewire = None
                if self.adapter is not None:
                    self.adapter.close()
                    self.adapter = None
                if self.persist_state and not self._state_load_blocked:
                    self.state.handoff_recent_forks()
                    if self.state.is_empty():
                        try:
                            self.state.clear_file()
                            self._pending_recovery_flush = False
                        except OSError:
                            pass
                    else:
                        try:
                            self.state.flush(force=True)
                            self._pending_recovery_flush = False
                        except OSError:
                            pass

    def run(self, once: bool = False) -> int:
        signal.signal(signal.SIGTERM, self.request_stop)
        signal.signal(signal.SIGINT, self.request_stop)

        if once:
            # --once never leaves an unmonitored SCHED_RR compositor and never overwrites
            # a running daemon's state.json or status.json; restore cleanly on exit.
            prev_rt = self.compositor_rt.enabled
            prev_rt_persist = self.compositor_rt.persist_state
            prev_persist = self.persist_state
            prev_enforcer_persist = self.enforcer.persist_state
            prev_status = self._write_status_enabled
            self.compositor_rt.enabled = False
            self.compositor_rt.persist_state = False
            self.persist_state = False
            self.enforcer.persist_state = False
            self._write_status_enabled = False
            try:
                self.step(force_status=False)
                return 0
            finally:
                self.shutdown()
                self.compositor_rt.enabled = prev_rt
                self.compositor_rt.persist_state = prev_rt_persist
                self.persist_state = prev_persist
                self.enforcer.persist_state = prev_enforcer_persist
                self._write_status_enabled = prev_status

        try:
            if self.persist_state and not self._startup_recovered:
                self.recover_stale_state()
            self.step(force_status=True)
            while not self._stop:
                now = self._clock()
                rt_watchdog_active = (
                    self.compositor_rt.promoted_pid is not None
                    or self.compositor_rt._restore_required
                    or (self.state.compositor is not None and not self.compositor_rt.enabled)
                )
                reconcile_interval = (
                    REDISCOVER_INTERVAL_SECONDS if self.adapter is None else IDLE_RECONCILE_SECONDS
                )
                reconcile_rem = max(0.05, (self._last_full_step + reconcile_interval) - now)
                timeout = WATCHDOG_POLL_SECONDS if rt_watchdog_active else reconcile_rem
                if reconcile_rem < timeout:
                    timeout = reconcile_rem
                was_waiting = self.adapter is not None and self.adapter.is_waiting_for_initial_snapshot()
                if was_waiting:
                    timeout = min(timeout, 1.0)
                grace_rem = self.enforcer.next_grace_deadline(now=now)
                if grace_rem is not None and grace_rem < timeout:
                    timeout = max(0.05, grace_rem)

                watch_fds: list[int] = []
                adapter_fd = self.adapter.fileno() if self.adapter is not None else None
                pw_fd = self.pipewire.fileno() if self.pipewire is not None else None
                if adapter_fd is not None:
                    watch_fds.append(adapter_fd)
                if pw_fd is not None:
                    watch_fds.append(pw_fd)

                event_changed = False
                if watch_fds:
                    try:
                        ready, _, _ = select.select(watch_fds, [], [], timeout)
                    except (InterruptedError, ValueError, OSError):
                        ready = []
                    if self._stop:
                        break
                    if adapter_fd is not None and adapter_fd in ready and self.adapter is not None:
                        if self.adapter.poll_events(timeout=0.0) or self.adapter.fileno() is None:
                            event_changed = True
                    if pw_fd is not None and pw_fd in ready and self.pipewire is not None:
                        if self.pipewire.poll_read() or self.pipewire.fileno() is None:
                            event_changed = True
                elif self.adapter is not None:
                    if self.adapter.poll_events(timeout=timeout):
                        event_changed = True
                else:
                    time.sleep(timeout)

                if self._stop:
                    break

                now_after = self._clock()
                grace_expired = self.enforcer.next_grace_deadline(now=now_after) == 0
                waiting_expired = was_waiting and (self.adapter is None or not self.adapter.is_waiting_for_initial_snapshot())
                reconcile_due = (now_after - self._last_full_step) >= reconcile_interval
                if event_changed or grace_expired or waiting_expired or reconcile_due:
                    self.step()
                elif rt_watchdog_active and (now_after - self._last_watchdog_check) >= WATCHDOG_MIN_INTERVAL_SECONDS:
                    # Pure watchdog tick: only read the 40-byte compositor schedstat file;
                    # skip compositor IPC snapshots, enforcer walks, and status.json writes.
                    self._last_watchdog_check = now_after
                    if self.compositor_rt.check_watchdog(now=now_after):
                        self._flush_or_clear_state()
                        self.step(force_status=True)
            return 0
        finally:
            self.shutdown()


def print_status(status_path: str = DEFAULT_STATUS_PATH, cpu_root: str = CPU_SYSFS) -> int:
    try:
        with open(status_path, encoding="utf-8") as fh:
            data = json.load(fh)
        print(json.dumps(data, indent=2, sort_keys=True))
        return 0
    except (OSError, ValueError):
        topo = discover_topology(cpu_root=cpu_root)
        conflict = detect_conflict()
        fallback = {
            "version": __version__,
            "running": False,
            "conflict": {"has_conflict": conflict.has_conflict, "reasons": conflict.reasons},
            "topology": topo.to_dict(),
        }
        print(json.dumps(fallback, indent=2, sort_keys=True))
        return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aurora-qos",
        description="Adaptive foreground and efficiency-core QoS scheduler for Apple silicon.",
    )
    parser.add_argument(
        "--check-conflict",
        action="store_true",
        help="Check for conflicting omarchy-mac-focus-boost.service and exit 0 (clear) or 1 (conflict).",
    )
    parser.add_argument(
        "--recover",
        action="store_true",
        help="Restore all recorded thread, compositor, and cgroup baselines from /run/aurora-qos/state.json.",
    )
    parser.add_argument(
        "--status",
        action="store_true",
        help="Print current aurora-qos status as JSON.",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run a single discovery and enforcement pass, then exit.",
    )
    parser.add_argument(
        "--config",
        default=DEFAULT_CONFIG_PATH,
        metavar="PATH",
        help=f"Path to configuration file (default: {DEFAULT_CONFIG_PATH}).",
    )
    parser.add_argument(
        "--no-compositor-rt",
        action="store_true",
        help="Disable safe compositor RT promotion for this run.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.check_conflict:
        return check_conflict()

    if args.recover:
        res = recover_state(state_path=DEFAULT_STATE_PATH)
        if not res.clean:
            for err in res.errors:
                print(f"aurora-qos: recover: {err}", file=sys.stderr, flush=True)
            return 1
        return 0

    if args.status:
        return print_status()

    cfg = load_config(args.config)
    if args.no_compositor_rt or args.once:
        cfg = dataclass_replace(cfg, compositor_rt="off")

    daemon = QosDaemon(cfg, persist_state=not args.once, write_status=not args.once)
    return daemon.run(once=args.once)
