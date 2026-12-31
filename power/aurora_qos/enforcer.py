# SPDX-License-Identifier: MIT
"""4-tier QoS classifier and work-conserving enforcer for aurora-qos.

Strictly adheres to the Aurora power ownership contract:
- Owns ONLY per-thread scheduler attributes / ioprio_set and per-app cgroup v2 weights,
  uclamp, and ancestor-guarded memory.low.
- NEVER writes cpufreq governors/limits, RT sysctls, EAS sysctls, workqueue
  cpumasks, BORE sysctls, CPU affinity, or RLIMIT_RTTIME.
"""

from __future__ import annotations

from dataclasses import dataclass
import errno
import math
import os
import stat
import time
from typing import Callable, Iterable

from .adapters.base import DesktopSnapshot
from .config import QosConfig
from .power import PowerState
from .state import (
    DEFAULT_CGROUP_ROOT,
    OWNED_IOPRIO,
    OWNED_RESET_ON_FORK,
    OWNED_SCHED,
    OWNED_TIMERSLACK,
    OWNED_UCLAMP,
    OWNED_UCLAMP_MAX,
    OWNED_UCLAMP_MIN,
    PROC_STATUS_ERROR,
    PROC_STATUS_GONE,
    PROC_STATUS_OK,
    SCHED_RELATED_OWNED_ATTRS,
    StateStore,
    SchedulerRelease,
    PartialFairUpdate,
    apply_sched_update,
    prepare_attribute_restore,
    fair_transition_in_progress,
    retained_fair_baseline,
    UCLAMP_OWNED_ATTRS,
    _list_tids_for_pid_checked,
    _open_nofollow_read,
    restore_new_siblings,
    build_restore_sched_attr,
    build_restore_uclamp_attr,
    execute_selective_sched_restore,
    expected_written_values,
    extract_io_weight_default,
    inspect_expected_written_values,
    inspect_proc_ppid_starttime,
    inspect_proc_starttime,
    inspect_proc_timerslack_ns,
    inspect_proc_uids,
    is_cgroup_owned_by_uid,
    is_pid_owned_by_uid,
    normalize_cgroup_attr_value,
    parse_canonical_pos_int_str,
    parse_cgroup_uclamp_pct,
    parse_valid_id,
    parse_valid_int,
    parse_valid_ioprio,
    parse_valid_uid,
    plan_selective_sched_restore,
    read_proc_ppid,
    read_proc_starttime,
    read_proc_timerslack_ns,
    read_proc_uids,
    thread_owned_attrs,
    write_proc_timerslack_ns,
)
from .syscalls import (
    IOPRIO_CLASS_BE,
    IOPRIO_CLASS_IDLE,
    IOPRIO_WHO_PROCESS,
    PROTECTED_POLICIES,
    RT_POLICIES,
    SCHED_BATCH,
    SCHED_FLAG_KEEP_ALL,
    SCHED_FLAG_RESET_ON_FORK,
    SCHED_FLAG_UTIL_CLAMP_MAX,
    SCHED_FLAG_UTIL_CLAMP_MIN,
    SCHED_NORMAL,
    SchedAttr,
    SyscallOps,
    UCLAMP_MAX_DEFAULT,
    UCLAMP_MIN_DEFAULT,
    UCLAMP_RESET,
    ioprio_prio_value,
)
from .topology import CpuTopology

TIER_SHIELD = 0
TIER_FOCUSED = 1
TIER_NEUTRAL = 2
TIER_HIDDEN = 3

DEMOTION_GRACE_SECONDS = 1.5

TIER1_CPU_WEIGHT = "200"
TIER1_IO_WEIGHT = "default 200"
TIER3_CPU_WEIGHT = "20"
TIER3_IO_WEIGHT = "default 20"

TIER1_UCLAMP_MIN_AC = 256
TIER1_UCLAMP_MIN_BATTERY = 128
TIER1_UCLAMP_MIN_POWER_SAVER = 0

# XNU App Nap / Background timer coalescing parity (osfmk/arm/arm_timer.c:
# timer_coalesce_bg_ns_max = 100 ms, LATENCY_QOS_TIER_3 = 75 ms).
DEFAULT_TIMERSLACK_NS = 50_000
TIER3_TIMERSLACK_NS_AC = 50_000_000
TIER3_TIMERSLACK_NS_BATTERY = 100_000_000

TIER1_MEMORY_LOW_MAX_BYTES = 512 * 1024 * 1024
TIER1_MEMORY_LOW_MIN_BYTES = 64 * 1024 * 1024

TERMINAL_CLASSES = frozenset({
    "alacritty",
    "com.mitchellh.ghostty",
    "com.raggesilver.blackbox",
    "contour",
    "foot",
    "footclient",
    "ghostty",
    "gnome-terminal",
    "gnome-terminal-server",
    "kitty",
    "konsole",
    "kwi",
    "org.codeberg.dnkl.foot",
    "org.contourterminal.contour",
    "org.gnome.console",
    "org.gnome.ptyxis",
    "org.gnome.terminal",
    "org.kde.konsole",
    "org.kde.kwi",
    "org.wezfurlong.wezterm",
    "ptyxis",
    "rio",
    "st",
    "st-256color",
    "terminator",
    "tilix",
    "urxvt",
    "wezterm",
    "wezterm-gui",
    "xfce4-terminal",
    "xterm",
})

# Developer IDEs / editors / agent hosts that spawn compilers, LSP servers, and
# independent child workloads which must not inherit 100 ms timerslack or be
# E-core starved when the foreground app is idle.
IDE_CLASSES = frozenset({
    "antigravity",
    "code",
    "code-oss",
    "codium",
    "cursor",
    "dev.zed.zed",
    "emacs",
    "jetbrains-clion",
    "jetbrains-goland",
    "jetbrains-idea",
    "jetbrains-pycharm",
    "jetbrains-rustrover",
    "jetbrains-webstorm",
    "neovide",
    "sublime_text",
    "vscodium",
    "windsurf",
    "zed",
})

BUILD_HOST_CLASSES = TERMINAL_CLASSES | IDE_CLASSES

DEFAULT_IOPRIO_BE = ioprio_prio_value(IOPRIO_CLASS_BE, 4)

_TIER0_BASE_COMMS = frozenset({
    "Hyprland",
    "NetworkManager",
    "Xwayland",
    "aurora-power-budget",
    "aurora-power-modes",
    "aurora-qos",
    "bluetoothd",
    "dbus-broker",
    "dbus-broker-launch",
    "dbus-daemon",
    "gdm",
    "gdm-wayland-session",
    "gnome-shell",
    "greetd",
    "iwd",
    "kwin_wayland",
    "niri",
    "pipewire",
    "pipewire-pulse",
    "polkitd",
    "rtkit-daemon",
    "sddm",
    "seatd",
    "sshd",
    "sway",
    "systemd",
    "tailscaled",
    "wireplumber",
    "wpa_supplicant",
})

# Linux /proc/<pid>/comm is truncated to 15 chars (TASK_COMM_LEN - 1); match both full and 15-char forms.
TIER0_EXACT_COMMS = _TIER0_BASE_COMMS | frozenset(c[:15] for c in _TIER0_BASE_COMMS)

TIER0_COMM_PREFIXES = (
    "aurora-",
    "systemd-",
    "xdg-desktop-por",
    "gdm-wayland-ses",
    "dbus-broker-lau",
)

TIER0_PROTECTED_CGROUP_SEGMENTS = frozenset({
    "init.scope",
    "session.slice",
    "system.slice",
})

TIER0_PROTECTED_CGROUP_UNITS = frozenset({
    "aurora-display-light.service",
    "aurora-kbd-light.service",
    "aurora-power-budget.service",
    "aurora-power-modes.service",
    "aurora-qos.service",
})

TIER0_PROTECTED_CGROUP_UNIT_PREFIXES = (
    "aurora-",
    "xdg-desktop-portal",
    "pipewire",
    "wireplumber",
    "dbus-",
)


def is_tier0_cgroup(cg_dir: str | None) -> bool:
    """True when cg_dir belongs to a protected slice or core/Aurora service unit."""
    if not cg_dir:
        return False
    parts = [p for p in os.path.normpath(cg_dir).strip("/").split("/") if p]
    if not parts:
        return False
    if set(parts) & TIER0_PROTECTED_CGROUP_SEGMENTS:
        return True
    for seg in parts:
        if seg in TIER0_PROTECTED_CGROUP_UNITS:
            return True
        if seg.startswith("user-runtime-dir@"):
            return True
        if seg.endswith((".service", ".scope")) and not seg.startswith("app-"):
            for prefix in TIER0_PROTECTED_CGROUP_UNIT_PREFIXES:
                if seg.startswith(prefix):
                    return True
    return False


def read_proc_comm(pid: int, proc_root: str = "/proc") -> str:
    try:
        with open(os.path.join(proc_root, str(pid), "comm"), encoding="utf-8", errors="replace") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def read_proc_cgroup_path(
    pid: int,
    proc_root: str = "/proc",
    cgroup_root: str = DEFAULT_CGROUP_ROOT,
) -> str | None:
    """Resolve the cgroup v2 directory path for pid, or None if unreadable."""
    cg_file = os.path.join(proc_root, str(pid), "cgroup")
    try:
        with open(cg_file, encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except OSError:
        return None
    for line in lines:
        line = line.strip()
        # Unified cgroup v2 line has hierarchy-ID 0 and empty controllers: "0::/user.slice/..."
        if line.startswith("0::"):
            rel = line[3:].lstrip("/")
            if not rel:
                return None
            return os.path.normpath(os.path.join(cgroup_root, rel))
    return None


def is_isolated_app_cgroup(cg_dir: str | None) -> bool:
    """True only for dedicated per-app scopes/services (never shared slices or user-0.slice)."""
    if not cg_dir:
        return False
    parts = set(os.path.normpath(cg_dir).strip("/").split("/"))
    if "user-0.slice" in parts or (parts & TIER0_PROTECTED_CGROUP_SEGMENTS):
        return False
    base = os.path.basename(cg_dir.rstrip("/"))
    if base in TIER0_PROTECTED_CGROUP_SEGMENTS or base.endswith(".slice"):
        return False
    return base.startswith("app-") and (base.endswith(".scope") or base.endswith(".service"))


UID_CHECK_MATCH = "match"
UID_CHECK_MISMATCH = "mismatch"
UID_CHECK_GONE = "gone"
UID_CHECK_ERROR = "error"


def inspect_pid_uid_access(
    pid: int,
    expected_uid: int | None,
    proc_root: str = "/proc",
) -> str:
    """Tri/quad-state UID check distinguishing MATCH, MISMATCH, GONE, and indeterminate ERROR (R7-22)."""
    if pid <= 0:
        return UID_CHECK_MISMATCH
    uid_status, uids = inspect_proc_uids(pid, proc_root=proc_root)
    if uid_status == PROC_STATUS_GONE:
        st_status, _ = inspect_proc_starttime(pid, proc_root=proc_root)
        if st_status == PROC_STATUS_GONE:
            return UID_CHECK_GONE
        return UID_CHECK_ERROR
    if uid_status != PROC_STATUS_OK or uids is None:
        return UID_CHECK_ERROR
    real_uid = parse_valid_uid(uids[0])
    eff_uid = parse_valid_uid(uids[1])
    if real_uid is None or eff_uid is None:
        return UID_CHECK_MISMATCH
    if expected_uid is not None:
        exp_u = parse_valid_uid(expected_uid)
        if exp_u is None or real_uid != exp_u or eff_uid != exp_u:
            return UID_CHECK_MISMATCH
    return UID_CHECK_MATCH


def is_pid_allowed_for_uid(pid: int, expected_uid: int | None, proc_root: str = "/proc") -> bool:
    """Verify PID ownership: strict match to valid non-root expected_uid, and never root/invalid UID (R7-22)."""
    if pid <= 0:
        return False
    if expected_uid is not None:
        return is_pid_owned_by_uid(pid, expected_uid, proc_root=proc_root)
    uids = read_proc_uids(pid, proc_root=proc_root)
    if uids is not None and (parse_valid_uid(uids[0]) is None or parse_valid_uid(uids[1]) is None):
        return False
    return True


def is_cgroup_allowed_for_uid(
    cg_dir: str | None,
    expected_uid: int | None,
    cgroup_root: str = DEFAULT_CGROUP_ROOT,
) -> bool:
    """Verify cgroup ownership: strictly under /user.slice/user-<uid>.slice/ and never user-0.slice."""
    if not cg_dir:
        return False
    if expected_uid is not None:
        return is_cgroup_owned_by_uid(cg_dir, expected_uid, cgroup_root=cgroup_root)
    parts = set(os.path.normpath(cg_dir).strip("/").split("/"))
    if "user-0.slice" in parts or (parts & TIER0_PROTECTED_CGROUP_SEGMENTS):
        return False
    return True


def is_tier0_pid(
    pid: int,
    *,
    comm: str | None = None,
    cgroup_dir: str | None = None,
    compositor_pid: int | None = None,
    self_pid: int | None = None,
    proc_root: str = "/proc",
) -> bool:
    """Hard shield for kernel threads, core system daemons, audio, portals, and compositors."""
    if pid <= 2:
        return True
    if self_pid is not None and pid == self_pid:
        return True
    if compositor_pid is not None and pid == compositor_pid:
        return True

    # Kernel threads have an empty /proc/<pid>/cmdline and no /proc/<pid>/exe.
    if comm is None:
        comm = read_proc_comm(pid, proc_root=proc_root)
        cmdline_path = os.path.join(proc_root, str(pid), "cmdline")
        exe_path = os.path.join(proc_root, str(pid), "exe")
        try:
            with open(cmdline_path, "rb") as fh:
                empty_cmd = len(fh.read(1)) == 0
        except OSError:
            empty_cmd = False
        if empty_cmd and not os.path.exists(exe_path):
            return True

    if comm in TIER0_EXACT_COMMS:
        return True
    for prefix in TIER0_COMM_PREFIXES:
        if comm.startswith(prefix):
            return True

    if cgroup_dir and is_tier0_cgroup(cgroup_dir):
        return True

    return False


@dataclass(frozen=True)
class ClassificationResult:
    pid_tiers: dict[int, int]
    pid_app_ids: dict[int, set[str]]
    cgroup_tiers: dict[str, int]
    cgroup_app_ids: dict[str, set[str]]
    foreground_pids: frozenset[int]


def _merge_min_tier(mapping: dict, key, tier: int) -> None:
    prev = mapping.get(key)
    if prev is None or tier < prev:
        mapping[key] = tier


def classify_apps(
    snapshot: DesktopSnapshot,
    *,
    active_audio_pids: set[int] | frozenset[int] = frozenset(),
    pid_to_cgroup: dict[int, str | None] | None = None,
    tier0_check: Callable[[int], bool] | None = None,
    cgroup_to_pids: dict[str, list[int]] | None = None,
) -> ClassificationResult:
    """Classify PIDs and app cgroups into Tiers 0-3 with minimum-tier overlap resolution.

    Guarantees:
    - Tier 0 (shield) always wins over Tiers 1-3.
    - Minimum tier wins when one PID or cgroup maps to multiple windows/roles.
    - Tier 3 is NEVER assigned when snapshot.has_visibility is False.
    - Active PipeWire audio PIDs are at least Tier 2 (never Tier 3).
    """
    pid_cg = pid_to_cgroup or {}
    cg_pids = cgroup_to_pids or {}
    pid_tiers: dict[int, int] = {}
    pid_app_ids: dict[int, set[str]] = {}
    cgroup_tiers: dict[str, int] = {}
    cgroup_app_ids: dict[str, set[str]] = {}
    foreground_pids: set[int] = set()

    def _is_t0(pid: int) -> bool:
        if tier0_check is not None:
            return tier0_check(pid)
        return is_tier0_pid(
            pid,
            cgroup_dir=pid_cg.get(pid),
            compositor_pid=snapshot.compositor_pid,
            self_pid=os.getpid(),
        )

    # 1. Classify windows reported by the compositor adapter.
    for win in snapshot.windows:
        if win.pid <= 0:
            continue
        if win.app_id:
            pid_app_ids.setdefault(win.pid, set()).add(win.app_id.lower())
        if _is_t0(win.pid):
            tier = TIER_SHIELD
        elif win.focused:
            tier = TIER_FOCUSED
            foreground_pids.add(win.pid)
        elif win.visible or win.pinned:
            tier = TIER_NEUTRAL
        elif snapshot.has_visibility:
            tier = TIER_HIDDEN
        else:
            # Never guess hidden windows when the adapter lacks visibility data.
            tier = TIER_NEUTRAL
        _merge_min_tier(pid_tiers, win.pid, tier)

    # 2. Focused PID directly from snapshot (if not already in windows list).
    if snapshot.focused_pid and snapshot.focused_pid > 0:
        if _is_t0(snapshot.focused_pid):
            _merge_min_tier(pid_tiers, snapshot.focused_pid, TIER_SHIELD)
        else:
            _merge_min_tier(pid_tiers, snapshot.focused_pid, TIER_FOCUSED)
            foreground_pids.add(snapshot.focused_pid)

    # 3. Fallback adapter active app cgroups -> Tier 1 boost (never Tier 3).
    for cg_dir in snapshot.active_cgroups:
        if not is_isolated_app_cgroup(cg_dir):
            continue
        _merge_min_tier(cgroup_tiers, cg_dir, TIER_FOCUSED)
        for pid in cg_pids.get(cg_dir, ()):
            if _is_t0(pid):
                _merge_min_tier(pid_tiers, pid, TIER_SHIELD)
                _merge_min_tier(cgroup_tiers, cg_dir, TIER_SHIELD)
            else:
                _merge_min_tier(pid_tiers, pid, TIER_FOCUSED)
                foreground_pids.add(pid)

    # 4. Active PipeWire audio streams: keep at least Tier 2 (never Tier 3).
    for pid in active_audio_pids:
        if pid <= 0:
            continue
        if _is_t0(pid):
            _merge_min_tier(pid_tiers, pid, TIER_SHIELD)
        else:
            _merge_min_tier(pid_tiers, pid, TIER_NEUTRAL)

    # 5. Propagate minimum-tier overlap across shared isolated app cgroups.
    for pid, tier in list(pid_tiers.items()):
        cg_dir = pid_cg.get(pid)
        if not is_isolated_app_cgroup(cg_dir):
            continue
        assert cg_dir is not None
        _merge_min_tier(cgroup_tiers, cg_dir, tier)
        app_ids = pid_app_ids.get(pid)
        if app_ids:
            cgroup_app_ids.setdefault(cg_dir, set()).update(app_ids)

    # Propagate resolved cgroup minimum tier back to sibling PIDs in that cgroup so
    # an audio or focused sibling protects the entire app scope from partial demotion.
    for pid in list(pid_tiers):
        cg_dir = pid_cg.get(pid)
        if cg_dir and cg_dir in cgroup_tiers:
            _merge_min_tier(pid_tiers, pid, cgroup_tiers[cg_dir])

    return ClassificationResult(
        pid_tiers=pid_tiers,
        pid_app_ids=pid_app_ids,
        cgroup_tiers=cgroup_tiers,
        cgroup_app_ids=cgroup_app_ids,
        foreground_pids=frozenset(foreground_pids),
    )


def _cgroup_attr_status(path: str) -> str:
    """Check cgroup attribute presence, distinguishing OK, confirmed GONE, and indeterminate ERROR (R5-13)."""
    try:
        os.lstat(path)
        return PROC_STATUS_OK
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ENODEV, errno.ENOTDIR):
            return PROC_STATUS_GONE
        return PROC_STATUS_ERROR


def _new_evidence() -> dict:
    """Create a provenance-linked inherited evidence store (R6-09, R6-10, R7-06, R7-09).

    Never tracks reset-on-fork uclamp_max (R6-10). Maps each daemon-written target to the
    set of distinct originating clean baselines that produced it, plus legitimate pre-existing
    unchanged targets and per-source profiles to prevent cross-worker false attribution (R7-09).
    """
    return {
        "sched_map": {},         # dict[tuple[int, int], set[tuple[int, int, int, int]]]
        "ioprio_map": {},        # dict[int, set[int]]
        "slack_map": {},         # dict[int, set[int]]
        "unchanged_sched": set(),   # set[tuple[int, int]]
        "unchanged_ioprio": set(),  # set[int]
        "unchanged_slack": set(),   # set[int]
        "source_profiles": {},      # dict[tuple[int, int], dict]
    }


def _evidence_nonempty(ev: dict | None) -> bool:
    if not ev:
        return False
    return bool(ev.get("sched_map") or ev.get("ioprio_map") or ev.get("slack_map"))


def _evidence_has_target(ev: dict | None, target_key: tuple) -> bool:
    if not ev or not target_key:
        return False
    kind = target_key[0]
    if kind == "sched" and len(target_key) == 3:
        return (int(target_key[1]), int(target_key[2])) in (ev.get("sched_map") or {})
    if kind == "ioprio" and len(target_key) == 2:
        return int(target_key[1]) in (ev.get("ioprio_map") or {})
    if kind == "timerslack_ns" and len(target_key) == 2:
        return int(target_key[1]) in (ev.get("slack_map") or {})
    return False


def _copy_evidence(ev: dict | None) -> dict:
    out = _new_evidence()
    if not ev:
        return out
    for k, s in (ev.get("sched_map") or {}).items():
        if s:
            out["sched_map"][k] = set(s)
    for k, s in (ev.get("ioprio_map") or {}).items():
        if s:
            out["ioprio_map"][k] = set(s)
    for k, s in (ev.get("slack_map") or {}).items():
        if s:
            out["slack_map"][k] = set(s)
    out["unchanged_sched"].update(ev.get("unchanged_sched") or ())
    out["unchanged_ioprio"].update(ev.get("unchanged_ioprio") or ())
    out["unchanged_slack"].update(ev.get("unchanged_slack") or ())
    for pk, pv in (ev.get("source_profiles") or {}).items():
        if isinstance(pv, dict):
            out["source_profiles"][pk] = dict(pv)
    return out


def _merge_evidence(dst: dict, src: dict | None) -> dict:
    if not src:
        return dst
    for k, s in (src.get("sched_map") or {}).items():
        if s:
            dst["sched_map"].setdefault(k, set()).update(s)
    for k, s in (src.get("ioprio_map") or {}).items():
        if s:
            dst["ioprio_map"].setdefault(k, set()).update(s)
    for k, s in (src.get("slack_map") or {}).items():
        if s:
            dst["slack_map"].setdefault(k, set()).update(s)
    dst.setdefault("unchanged_sched", set()).update(src.get("unchanged_sched") or ())
    dst.setdefault("unchanged_ioprio", set()).update(src.get("unchanged_ioprio") or ())
    dst.setdefault("unchanged_slack", set()).update(src.get("unchanged_slack") or ())
    dst_profs = dst.setdefault("source_profiles", {})
    for pk, pv in (src.get("source_profiles") or {}).items():
        if isinstance(pv, dict):
            merged_p = dict(dst_profs.get(pk) or {})
            merged_p.update(pv)
            dst_profs[pk] = merged_p
    return dst


def _merge_tier3_delta(dst: dict, delta: dict) -> dict:
    """Replace a source's prior scheduler baseline on renewed demotion.

    Existing workers were staged under the old rules before the source
    changed. Keep an old origin only if a different source still uses it.
    """
    profiles = dst.get("source_profiles") or {}
    for key, updated in delta["source_profiles"].items():
        prior = profiles.get(key)
        target = updated.get("sched")
        if not prior or not updated.get("sched_orig") or prior.get("sched") != target:
            continue
        previous = prior.get("sched_orig")
        if previous and previous != updated["sched_orig"] and not any(
            other != key and profile.get("sched") == target and profile.get("sched_orig") == previous
            for other, profile in profiles.items()
        ):
            dst["sched_map"].get(target, set()).discard(previous)
    return _merge_evidence(dst, delta)


def _filter_evidence_for_tid(
    ev: dict | None,
    tid_key: tuple[int, int],
    pre_tids_by_target: dict[tuple, set[tuple[int, int]]] | None,
) -> dict:
    """Filter provenance evidence per (attr, target) exclusion set for tid_key (R7-07)."""
    out = _new_evidence()
    if not ev:
        return out
    excl = pre_tids_by_target or {}
    for (wp, wn), s in (ev.get("sched_map") or {}).items():
        if s and tid_key not in excl.get(("sched", wp, wn), ()):
            out["sched_map"][(wp, wn)] = set(s)
    for w_io, s in (ev.get("ioprio_map") or {}).items():
        if s and tid_key not in excl.get(("ioprio", w_io), ()):
            out["ioprio_map"][w_io] = set(s)
    for w_sl, s in (ev.get("slack_map") or {}).items():
        if s and tid_key not in excl.get(("timerslack_ns", w_sl), ()):
            out["slack_map"][w_sl] = set(s)
    out["unchanged_sched"].update(ev.get("unchanged_sched") or ())
    out["unchanged_ioprio"].update(ev.get("unchanged_ioprio") or ())
    out["unchanged_slack"].update(ev.get("unchanged_slack") or ())
    for pk, pv in (ev.get("source_profiles") or {}).items():
        if isinstance(pv, dict):
            out["source_profiles"][pk] = dict(pv)
    return out


def _fork_sched_tuple(policy: int, nice: int, flags: int) -> tuple[int, int]:
    """Return the child's scheduler identity after Linux sched_fork()."""
    if flags & SCHED_FLAG_RESET_ON_FORK:
        if policy in RT_POLICIES:
            return SCHED_NORMAL, 0
        nice = max(nice, 0)
    return policy, nice


def _lookup_inherited_sched(ev: dict | None, policy: int, nice: int) -> tuple[int, int, int, int] | None:
    """Return unique unambiguous originating clean (policy, nice, priority, flags) for (policy, nice) (R6-09, R7-09)."""
    if not ev:
        return None
    key = (int(policy), int(nice))
    if key in (ev.get("unchanged_sched") or ()):
        return None
    bases = (ev.get("sched_map") or {}).get(key)
    if bases and len(bases) == 1:
        return next(iter(bases))
    return None


def _policy_only_sources(ev: dict) -> set[int]:
    return {wn for (wp, wn), bases in ev["sched_map"].items()
            if wp == SCHED_BATCH and 10 <= wn <= 19 and (SCHED_NORMAL, wn, 0, 0) in bases}


def _first_existing_batch(ev: dict) -> int:
    """Lowest nice inherited from a source that already had BATCH."""
    competing = {wn for wp, wn in ev["unchanged_sched"] if wp == SCHED_BATCH}
    competing.update(wn for (wp, wn), bases in ev["sched_map"].items()
                     if wp == SCHED_BATCH and any(op != SCHED_NORMAL for op, *_ in bases))
    return min(competing, default=20)


def _policy_only_nice_changes(ev: dict) -> dict[int, list[int]]:
    """Allow a sibling to lower its priority without taking ownership of BATCH.

    Decide this while all original sources are available. A pre-existing
    BATCH source, or a demotion that changed only nice, can produce the
    same worker without inheriting our policy. Exact targets take priority.
    """
    scheds = ev["sched_map"]
    sources = _policy_only_sources(ev)
    if not sources:
        return {}
    first_batch = _first_existing_batch(ev)
    result = {}
    for source in sources:
        higher = [n for n in range(source + 1, first_batch)
                  if (SCHED_BATCH, n) not in scheds]
        if higher:
            result[source] = higher
    return result


def _source_schedulers(profile: dict, restoring: bool) -> set[tuple[int, int]]:
    """A worker can fork after scheduler restoration, before I/O and slack."""
    scheds = {profile["sched"]} if "sched" in profile else set()
    if restoring and profile.get("sched_orig") is not None:
        scheds.add(profile["sched_orig"][:2])
    return scheds


def _with_policy_only_io(ev: dict) -> dict:
    """An exact scheduler target cannot disambiguate I/O after a nice increase."""
    sources = _policy_only_sources(ev)
    if not sources or not ev["ioprio_map"]:
        return ev
    lowest = min(sources)
    profiles = dict(ev["source_profiles"])
    for key, profile in profiles.items():
        sched = profile.get("sched")
        if not sched or sched[0] != SCHED_BATCH:
            continue
        # An existing BATCH thread may also lower its priority. Count
        # its I/O alongside every policy-only source that can reach the
        # same pair, even where the scheduler itself must stay BATCH.
        original = profile.get("sched_orig")
        if sched[1] in sources or sched in ev["unchanged_sched"] or (original and original[0] == SCHED_BATCH):
            profiles[key] = dict(profile, io_higher_nice=range(max(lowest, sched[1] + 1), 20))
    return dict(ev, source_profiles=profiles)


def _io_source_schedulers(profile: dict, restoring: bool) -> set[tuple[int, int]]:
    scheds = _source_schedulers(profile, restoring)
    scheds.update((SCHED_BATCH, n) for n in profile.get("io_higher_nice", ()))
    return scheds


def _lookup_inherited_ioprio(
    ev: dict | None,
    ioprio_val: int,
    *,
    cur_sched: tuple[int, int] | None = None,
    restoring: bool = False,
) -> int | None:
    """Resolve inherited ioprio baseline using scheduler provenance & competing-origin checks (R7-09)."""
    if not ev:
        return None
    io_val = int(ioprio_val)
    bases = (ev.get("ioprio_map") or {}).get(io_val)
    if not bases:
        return None
    profiles = ev.get("source_profiles") or {}
    if cur_sched is not None and profiles:
        matching_profs = [p for p in profiles.values() if isinstance(p, dict)
                          and cur_sched in _io_source_schedulers(p, restoring)]
        if matching_profs:
            io_profs = [p for p in matching_profs if p.get("ioprio") == io_val]
            if io_profs:
                if any(p.get("ioprio_orig") is None for p in io_profs):
                    return None
                origs = {int(p["ioprio_orig"]) for p in io_profs}
                return next(iter(origs)) if len(origs) == 1 else None
    if io_val in (ev.get("unchanged_ioprio") or ()):
        return None
    if len(bases) == 1:
        return next(iter(bases))
    return None


def _lookup_inherited_slack(
    ev: dict | None,
    slack_val: int,
    *,
    cur_sched: tuple[int, int] | None = None,
    restoring: bool = False,
) -> int | None:
    """Resolve inherited timerslack baseline using scheduler provenance & competing-origin checks (R7-09)."""
    if not ev:
        return None
    sl_val = int(slack_val)
    bases = (ev.get("slack_map") or {}).get(sl_val)
    if not bases:
        return None
    profiles = ev.get("source_profiles") or {}
    if cur_sched is not None and profiles:
        matching_profs = [p for p in profiles.values() if isinstance(p, dict)
                          and cur_sched in _source_schedulers(p, restoring)]
        if matching_profs:
            sl_profs = [p for p in matching_profs if p.get("slack") == sl_val]
            if sl_profs:
                if any(p.get("slack_orig") is None for p in sl_profs):
                    return None
                origs = {int(p["slack_orig"]) for p in sl_profs}
                return next(iter(origs)) if len(origs) == 1 else None
    if sl_val in (ev.get("unchanged_slack") or ()):
        return None
    if len(bases) == 1:
        return next(iter(bases))
    return None


def _narrow_inheritance(ev: dict, sched: tuple[int, int]) -> None:
    """Resolve competing I/O and slack origins before changing this scheduler tuple.

    The chosen rules must survive a partial read, a scheduler restore and a
    daemon restart. Never re-evaluate them against the restored policy.
    """
    for key, lookup in (("ioprio", _lookup_inherited_ioprio), ("slack", _lookup_inherited_slack)):
        mapping = ev[key + "_map"]
        for target in list(mapping):
            original = lookup(ev, target, cur_sched=sched)
            if original is None:
                del mapping[target]
            else:
                mapping[target] = {original}
        ev["unchanged_" + key].clear()
    ev["source_profiles"].clear()


def _evidence_to_pending_payload(
    ev: dict | None,
) -> tuple[dict, dict[str, set[int]], list[dict], list[dict], list[dict]]:
    """Serialize per-target inherited evidence into (baseline, written_map, sched_rules, ioprio_rules, timerslack_rules) (R7-06)."""
    base: dict = {}
    written: dict[str, set[int]] = {}
    sched_rules: list[dict] = []
    ioprio_rules: list[dict] = []
    timerslack_rules: list[dict] = []
    if not ev:
        return base, written, sched_rules, ioprio_rules, timerslack_rules
    unch_sched = ev.get("unchanged_sched") or ()
    for (wp, wn), orig_set in sorted((ev.get("sched_map") or {}).items()):
        if (wp, wn) in unch_sched:
            continue
        for op, on, opr, ofl in sorted(orig_set):
            sched_rules.append(
                {
                    "written_policy": int(wp),
                    "written_nice": int(wn),
                    "policy": int(op),
                    "nice": int(on),
                    "priority": int(opr),
                    "flags": int(ofl),
                }
            )
    unch_io = ev.get("unchanged_ioprio") or ()
    for w_io, orig_set in sorted((ev.get("ioprio_map") or {}).items()):
        if w_io in unch_io:
            continue
        for orig_io in sorted(orig_set):
            ioprio_rules.append(
                {
                    "written_ioprio": int(w_io),
                    "ioprio": int(orig_io),
                }
            )
    unch_sl = ev.get("unchanged_slack") or ()
    for w_sl, orig_set in sorted((ev.get("slack_map") or {}).items()):
        if w_sl in unch_sl:
            continue
        for orig_sl in sorted(orig_set):
            timerslack_rules.append(
                {
                    "written_timerslack_ns": int(w_sl),
                    "timerslack_ns": int(orig_sl),
                }
            )

    return base, written, sched_rules, ioprio_rules, timerslack_rules


def _pending_payload_to_evidence(
    baseline: dict | None,
    written: dict | None,
    sched_rules: list[dict] | None = None,
    ioprio_rules: list[dict] | None = None,
    timerslack_rules: list[dict] | None = None,
) -> dict:
    """Reconstruct provenance evidence from a persisted or legacy pending_inherited payload (R7-06)."""
    ev = _new_evidence()
    base = baseline if isinstance(baseline, dict) else {}
    wmap = written if isinstance(written, dict) else {}
    if isinstance(sched_rules, list) and sched_rules:
        for r in sched_rules:
            if not isinstance(r, dict):
                continue
            wp = parse_valid_int(r.get("written_policy"), min_val=0)
            wn = parse_valid_int(r.get("written_nice"))
            op = parse_valid_int(r.get("policy"), min_val=0)
            on = parse_valid_int(r.get("nice"))
            opr = parse_valid_int(r.get("priority", 0), min_val=0)
            ofl = parse_valid_int(r.get("flags", 0), min_val=0)
            if wp is not None and wn is not None and op is not None and on is not None and opr is not None and ofl is not None:
                ev["sched_map"].setdefault((wp, wn), set()).add((op, on, opr, ofl))
    elif "policy" in wmap and "nice" in wmap:
        op = parse_valid_int(base.get("policy"), min_val=0)
        on = parse_valid_int(base.get("nice"))
        opr = parse_valid_int(base.get("priority", 0), min_val=0) or 0
        ofl = parse_valid_int(base.get("flags", 0), min_val=0) or 0
        if op is not None and on is not None:
            for wp in _as_int_set(wmap.get("policy")):
                for wn in _as_int_set(wmap.get("nice")):
                    ev["sched_map"].setdefault((wp, wn), set()).add((op, on, opr, ofl))
    if isinstance(ioprio_rules, list) and ioprio_rules:
        for r in ioprio_rules:
            if not isinstance(r, dict):
                continue
            w_io = parse_valid_ioprio(r.get("written_ioprio"))
            o_io = parse_valid_ioprio(r.get("ioprio"))
            if w_io is not None and o_io is not None:
                ev["ioprio_map"].setdefault(w_io, set()).add(o_io)
    elif "ioprio" in wmap:
        orig_io = parse_valid_ioprio(base.get("ioprio"))
        if orig_io is not None:
            for w_io in _as_int_set(wmap.get("ioprio")):
                if parse_valid_ioprio(w_io) is not None:
                    ev["ioprio_map"].setdefault(w_io, set()).add(orig_io)
    if isinstance(timerslack_rules, list) and timerslack_rules:
        for r in timerslack_rules:
            if not isinstance(r, dict):
                continue
            w_sl = parse_valid_int(r.get("written_timerslack_ns"), min_val=0)
            o_sl = parse_valid_int(r.get("timerslack_ns"), min_val=0)
            if w_sl is not None and o_sl is not None:
                ev["slack_map"].setdefault(w_sl, set()).add(o_sl)
    elif "timerslack_ns" in wmap:
        orig_sl = parse_valid_int(base.get("timerslack_ns"), min_val=0)
        if orig_sl is not None:
            for w_sl in _as_int_set(wmap.get("timerslack_ns")):
                if w_sl >= 0:
                    ev["slack_map"].setdefault(w_sl, set()).add(orig_sl)
    return ev


def _as_int_set(val) -> set[int]:
    if isinstance(val, (set, frozenset, list, tuple)):
        out: set[int] = set()
        for item in val:
            iv = parse_valid_int(item)
            if iv is not None:
                out.add(iv)
        return out
    iv = parse_valid_int(val)
    return {iv} if iv is not None else set()


def _copy_written_sets(wmap: dict | None) -> dict[str, set[int]]:
    if not wmap:
        return {}
    out: dict[str, set[int]] = {}
    for k, v in wmap.items():
        s = _as_int_set(v)
        if s:
            out[k] = s
    return out


def _effective_uclamp_pair(cur_attr: SchedAttr, attr: SchedAttr) -> tuple[int, int]:
    """Compute post-syscall (uclamp_min, uclamp_max) matching linux/kernel/sched/syscalls.c:uclamp_validate()."""
    if attr.sched_flags & SCHED_FLAG_UTIL_CLAMP_MIN:
        eff_min = UCLAMP_MIN_DEFAULT if attr.sched_util_min == UCLAMP_RESET else int(attr.sched_util_min)
    else:
        eff_min = int(cur_attr.sched_util_min)
    if attr.sched_flags & SCHED_FLAG_UTIL_CLAMP_MAX:
        eff_max = UCLAMP_MAX_DEFAULT if attr.sched_util_max == UCLAMP_RESET else int(attr.sched_util_max)
    else:
        eff_max = int(cur_attr.sched_util_max)
    return eff_min, eff_max


def _read_cgroup_file_checked(path: str, *, dir_fd: int | None = None) -> tuple[str, str | None]:
    """Read a cgroup file, distinguishing confirmed disappearance from indeterminate errors."""
    try:
        if dir_fd is not None:
            return PROC_STATUS_OK, _open_nofollow_read(os.path.basename(path), dir_fd=dir_fd).strip()
        with open(path, encoding="utf-8") as fh:
            return PROC_STATUS_OK, fh.read().strip()
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ENODEV, errno.ENOTDIR):
            return PROC_STATUS_GONE, None
        return PROC_STATUS_ERROR, None


def _read_cgroup_file(path: str) -> str | None:
    status, val = _read_cgroup_file_checked(path)
    return val if status == PROC_STATUS_OK else None


def _write_cgroup_file(path: str, value: str, *, dir_fd: int | None = None) -> bool:
    flags = os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(os.path.basename(path) if dir_fd is not None else path, flags, dir_fd=dir_fd)
        try:
            os.write(fd, value.encode("utf-8"))
        finally:
            os.close(fd)
        return True
    except OSError:
        return False


def _parse_cgroup_memory_value(raw: str | None) -> int | None:
    """Parse cgroup v2 memory.low/memory.current: returns int bytes, -1 for 'max', or None."""
    if raw is None or not raw:
        return None
    if raw == "max":
        return -1
    try:
        return int(raw)
    except ValueError:
        return None


MEM_LOW_UNAVAILABLE = "unavailable"


def inspect_ancestor_guarded_memory_low(
    cg_dir: str,
    cgroup_root: str = DEFAULT_CGROUP_ROOT,
) -> tuple[str, int | None]:
    """Compute a safe memory.low value with tri-state status: ('ok', val), ('unavailable', None), or ('error', None).

    Distinguishes confirmed absence/zero ancestor protection ('unavailable') from indeterminate
    read failures ('error') so Tier-1 never falsely caches success on EIO/EACCES (R6-16).
    """
    root_real = os.path.realpath(cgroup_root)
    cur = os.path.dirname(os.path.realpath(cg_dir))
    ancestor_limits: list[int] = []

    while cur != root_real and cur.startswith(root_real + os.sep):
        st, raw = _read_cgroup_file_checked(os.path.join(cur, "memory.low"))
        if st == PROC_STATUS_GONE:
            return MEM_LOW_UNAVAILABLE, None
        if st != PROC_STATUS_OK:
            return PROC_STATUS_ERROR, None
        parsed = _parse_cgroup_memory_value(raw)
        if parsed is None:
            return PROC_STATUS_ERROR, None
        if parsed == 0:
            return MEM_LOW_UNAVAILABLE, None
        if parsed > 0:
            ancestor_limits.append(parsed)
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent

    mc_st, mc_raw = _read_cgroup_file_checked(os.path.join(cg_dir, "memory.current"))
    if mc_st == PROC_STATUS_ERROR:
        return PROC_STATUS_ERROR, None
    mem_current: int | None = None
    if mc_st == PROC_STATUS_OK:
        mem_current = _parse_cgroup_memory_value(mc_raw)
        if mem_current is None:
            return PROC_STATUS_ERROR, None

    if mem_current is not None and mem_current > 0:
        desired = max(TIER1_MEMORY_LOW_MIN_BYTES, min(mem_current, TIER1_MEMORY_LOW_MAX_BYTES))
    else:
        desired = TIER1_MEMORY_LOW_MIN_BYTES

    if ancestor_limits:
        desired = min(desired, min(ancestor_limits))

    return (PROC_STATUS_OK, desired) if desired > 0 else (MEM_LOW_UNAVAILABLE, None)


def compute_ancestor_guarded_memory_low(
    cg_dir: str,
    cgroup_root: str = DEFAULT_CGROUP_ROOT,
) -> int | None:
    """Return guarded memory.low bytes if available, or None."""
    status, val = inspect_ancestor_guarded_memory_low(cg_dir, cgroup_root=cgroup_root)
    return val if status == PROC_STATUS_OK else None


def _iter_cgroup_dirs(cg_dir: str) -> tuple[list[str], bool]:
    """Return (dirs, complete) for cg_dir and all non-symlink descendant cgroup v2 directories."""
    if not cg_dir:
        return [], True
    try:
        st = os.lstat(cg_dir)
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ENODEV, errno.ENOTDIR):
            return [], True
        return [], False
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return [], True
    dirs: list[str] = []
    ok = True

    def _on_walk_error(exc: OSError) -> None:
        nonlocal ok
        if exc.errno not in (errno.ENOENT, errno.ENODEV, errno.ENOTDIR):
            ok = False

    try:
        for root, subdirs, _files in os.walk(cg_dir, followlinks=False, onerror=_on_walk_error):
            if os.path.islink(root):
                subdirs[:] = []
                continue
            subdirs[:] = sorted(d for d in subdirs if not os.path.islink(os.path.join(root, d)))
            dirs.append(root)
    except OSError as exc:
        if exc.errno not in (errno.ENOENT, errno.ENODEV, errno.ENOTDIR):
            ok = False
    return dirs, ok


def read_cgroup_pids_checked(cg_dir: str) -> tuple[list[int], bool]:
    """Read cgroup.procs returning (pids, complete), distinguishing gone vs read error."""
    status, raw = _read_cgroup_file_checked(os.path.join(cg_dir, "cgroup.procs"))
    if status == PROC_STATUS_GONE:
        return [], True
    if status != PROC_STATUS_OK or raw is None:
        return [], False
    out: list[int] = []
    for line in raw.splitlines():
        line = line.strip()
        if line.isdigit():
            out.append(int(line))
    return out, True


def read_cgroup_pids(cg_dir: str) -> list[int]:
    pids, _ = read_cgroup_pids_checked(cg_dir)
    return pids


def _read_cgroup_subtree_pid_entries(cg_dir: str) -> tuple[list[tuple[str, int]], bool]:
    """Walk cg_dir and all descendant cgroups without following symlinks, returning ((dir, pid), complete)."""
    dirs, ok = _iter_cgroup_dirs(cg_dir)
    entries: list[tuple[str, int]] = []
    seen: set[int] = set()
    for d in dirs:
        pids, pids_ok = read_cgroup_pids_checked(d)
        if not pids_ok:
            ok = False
        for pid in pids:
            if pid not in seen:
                seen.add(pid)
                entries.append((d, pid))
    return entries, ok


def read_cgroup_subtree_pids(cg_dir: str) -> list[int]:
    """Collect unique PIDs from cg_dir and all descendant cgroup v2 directories."""
    entries, _ = _read_cgroup_subtree_pid_entries(cg_dir)
    return [pid for _, pid in entries]


def _read_single_cgroup_tids_checked(cg_dir: str, proc_root: str = "/proc") -> tuple[list[int], bool]:
    status, raw = _read_cgroup_file_checked(os.path.join(cg_dir, "cgroup.threads"))
    complete = status != PROC_STATUS_ERROR
    tids: list[int] = []
    seen: set[int] = set()
    if status == PROC_STATUS_OK and raw:
        for line in raw.splitlines():
            s = line.strip()
            if s.isdigit():
                tid = int(s)
                if tid not in seen:
                    seen.add(tid)
                    tids.append(tid)
    # Also include /proc/<pid>/task for every PID in cgroup.procs so pre-existing
    # sibling threads are never missed if cgroup.threads is absent, empty, or lagging.
    pids, pids_ok = read_cgroup_pids_checked(cg_dir)
    if not pids_ok:
        complete = False
    for pid in pids:
        sub, sub_ok = _list_tids_for_pid_checked(pid, proc_root=proc_root)
        if not sub_ok:
            complete = False
        for tid in sub:
            if tid not in seen:
                seen.add(tid)
                tids.append(tid)
    return tids, complete


def _read_single_cgroup_tids(cg_dir: str, proc_root: str = "/proc") -> list[int]:
    tids, _ = _read_single_cgroup_tids_checked(cg_dir, proc_root=proc_root)
    return tids


def read_cgroup_tids_checked(cg_dir: str, proc_root: str = "/proc") -> tuple[list[int], bool]:
    """Collect unique TIDs across cg_dir and all descendant cgroup v2 directories with completeness."""
    dirs, ok = _iter_cgroup_dirs(cg_dir)
    tids: list[int] = []
    seen: set[int] = set()
    for d in dirs:
        sub_tids, sub_ok = _read_single_cgroup_tids_checked(d, proc_root=proc_root)
        if not sub_ok:
            ok = False
        for tid in sub_tids:
            if tid not in seen:
                seen.add(tid)
                tids.append(tid)
    return tids, ok


def read_cgroup_tids(cg_dir: str, proc_root: str = "/proc") -> list[int]:
    """Collect unique TIDs across cg_dir and all descendant cgroup v2 directories."""
    tids, _ = read_cgroup_tids_checked(cg_dir, proc_root=proc_root)
    return tids


def _list_tids_for_pid(pid: int, proc_root: str = "/proc") -> list[int]:
    tids, _ = _list_tids_for_pid_checked(pid, proc_root=proc_root)
    return tids if tids else [pid]


def compute_tier1_uclamp_min(power: PowerState) -> int:
    if power.is_power_saver:
        return TIER1_UCLAMP_MIN_POWER_SAVER
    return TIER1_UCLAMP_MIN_AC if power.on_ac else TIER1_UCLAMP_MIN_BATTERY


def compute_tier3_timerslack_ns(config: QosConfig, power: PowerState) -> int | None:
    # Disabled unless explicitly opted in ("on"): Linux fork() copies timer_slack_ns
    # into child->default_timer_slack_ns irreversibly through current procfs ABI.
    if config.tier3_timerslack != "on":
        return None
    if not power.on_ac or power.is_power_saver:
        return TIER3_TIMERSLACK_NS_BATTERY
    return TIER3_TIMERSLACK_NS_AC


@dataclass
class EnforcementSummary:
    tier1_pids: int = 0
    tier2_pids: int = 0
    tier3_pids: int = 0
    tier3_pending_grace: int = 0
    tier1_cgroups: int = 0
    tier3_cgroups: int = 0
    background_slice_capped: bool = False
    last_promotion_ms: float = 0.0


class QosEnforcer:
    """Applies 4-tier scheduler, I/O, and cgroup QoS policies safely and work-conservingly."""

    def __init__(
        self,
        config: QosConfig,
        topology: CpuTopology,
        syscalls: SyscallOps,
        state: StateStore,
        *,
        proc_root: str = "/proc",
        cgroup_root: str = DEFAULT_CGROUP_ROOT,
        demotion_grace_seconds: float = DEMOTION_GRACE_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        foreground_busy_fn: Callable[[frozenset[int]], bool] | None = None,
        session_uid: int | None = None,
        persist_state: bool = True,
    ):
        self.config = config
        self.topology = topology
        self.syscalls = syscalls
        self.state = state
        self.proc_root = proc_root
        self.cgroup_root = cgroup_root
        self.demotion_grace_seconds = demotion_grace_seconds
        self._clock = clock
        self._foreground_busy_fn = foreground_busy_fn
        self.session_uid = session_uid
        self._current_session_uid: int | None = session_uid
        self.persist_state = persist_state
        self._scheduler_release = SchedulerRelease(state, proc_root, persist_state)

        self._hidden_pid_since: dict[int, float] = {}
        self._hidden_cg_since: dict[str, float] = {}
        self._app_group_generations: dict[str, tuple[int, int]] = {}
        # The time that the last pass went by.
        self._applied_at = self._clock()
        self._pid_generation: dict[int, int] = {}
        self._applied_pid_state: dict[int, tuple] = {}
        self._applied_pid_tids: dict[int, set[tuple[int, int]]] = {}
        self._applied_pid_protected_tids: dict[int, set[tuple[int, int]]] = {}
        self._applied_cg_state: dict[str, tuple] = {}
        self._pending_restore_pids: set[int] = set()
        self._pending_restore_cgroups: set[str] = set()
        self._pre_demotion_pid_baseline: dict[tuple[int, int], dict] = {}
        self._pid_tier3_written: dict[tuple[int, int], dict] = {}
        self._pid_pre_target_tids: dict[tuple[int, int], dict[tuple, set[tuple[int, int]]]] = {}
        self._pid_pre_target_ppid: dict[tuple[int, int], dict[tuple, dict]] = {}
        self._pid_owner_uid: dict[tuple[int, int], int] = {}
        self._pending_inherited_tids: dict[tuple[int, int], tuple[int, dict, dict]] = {}
        self._relinquished_attrs: dict[tuple[int, int], set[str]] = {}
        self._cg_tier3_info: dict[str, dict] = {}
        self._prev_fg_cpu_ticks: dict[int, tuple[float, int]] = {}
        self._background_slice_capped: set[str] = set()

    @property
    def _pid_pre_tier3_tids(self) -> dict[tuple[int, int], set[tuple[int, int]]]:
        """Read-only union view across per-target PID exclusion sets for diagnostics & compatibility."""
        out: dict[tuple[int, int], set[tuple[int, int]]] = {}
        for gen_key, tmap in self._pid_pre_target_tids.items():
            merged: set[tuple[int, int]] = set()
            for s in tmap.values():
                merged.update(s)
            out[gen_key] = merged
        return out

    def _resolve_tid_uid(self, tid: int) -> int | None:
        sess_uid = parse_valid_uid(self._current_session_uid)
        if sess_uid is not None:
            return sess_uid
        status, uids = inspect_proc_uids(tid, proc_root=self.proc_root)
        if status == PROC_STATUS_OK and uids is not None and uids[0] == uids[1]:
            return parse_valid_uid(uids[0])
        return None

    def _mark_attr_relinquished(self, tid: int, starttime: int | None, attr_name: str) -> None:
        """Record that an independent application change was observed for (tid, starttime, attr) (R7-08)."""
        if starttime is None:
            return
        self._relinquished_attrs.setdefault((int(tid), int(starttime)), set()).add(attr_name)

    def _strip_relinquished_evidence(self, tid_key: tuple[int, int], ev: dict | None) -> dict:
        """Remove any attributes independently relinquished by tid_key so historical evidence never reclaims them (R7-08)."""
        out = _copy_evidence(ev)
        rel = self._relinquished_attrs.get(tid_key)
        if not rel:
            return out
        if OWNED_SCHED in rel:
            out["sched_map"].clear()
        if OWNED_IOPRIO in rel:
            out["ioprio_map"].clear()
        if OWNED_TIMERSLACK in rel:
            out["slack_map"].clear()
        return out

    def _persist_before_mutation(self) -> bool:
        """Flush newly recorded baselines/ownership to disk BEFORE applying any mutation.

        Returns True iff persistence is disabled or the atomic state flush succeeded.
        On failure, retains dirty state and returns False so callers abort the mutation.
        """
        if not self.persist_state or not self.state.dirty:
            return True
        try:
            self.state.flush()
            return True
        except OSError:
            self.state.dirty = True
            return False

    def adopt_retained_state(self) -> None:
        """Schedule retained post-recovery thread, pending_inherited, and cgroup records for retry."""
        self._pending_restore_pids.update(int(key) for key in self.state.inheritance_sources)
        for key, entry in list(self.state.threads.items()):
            raw_pid = entry.get("pid", entry.get("tid", key))
            pid = parse_valid_id(raw_pid)
            if pid is not None and pid > 0:
                self._pending_restore_pids.add(pid)
        for key, prec in list(self.state.pending_inherited.items()):
            tid = parse_valid_id(prec.get("tid", key))
            pid = parse_valid_id(prec.get("pid"))
            st = parse_valid_int(prec.get("starttime"), min_val=0)
            base = prec.get("baseline")
            ev = _pending_payload_to_evidence(
                base,
                prec.get("written"),
                prec.get("sched_rules"),
                prec.get("ioprio_rules"),
                prec.get("timerslack_rules"),
            )
            if tid is not None and pid is not None and st is not None and isinstance(base, dict) and _evidence_nonempty(ev):
                merged_base = dict(base)
                rec_uid = parse_valid_uid(prec.get("uid"))
                if rec_uid is not None and merged_base.get("uid") is None:
                    merged_base["uid"] = rec_uid
                if prec.get("pid_starttime") is not None and merged_base.get("pid_starttime") is None:
                    merged_base["pid_starttime"] = prec["pid_starttime"]
                self._pending_inherited_tids[(tid, st)] = (pid, merged_base, ev)
                self._pending_restore_pids.add(pid)
        for cg_dir in list(self.state.cgroups):
            self._pending_restore_cgroups.add(cg_dir)

    def retry_pending_restores(self) -> None:
        """Independently retry retained restoration records outside desktop snapshot presence."""
        if not self._pending_restore_pids and not self._pending_restore_cgroups:
            return
        restored_pids: set[int] = set()
        failed_cgroups: set[str] = set()
        for pid in sorted(list(self._pending_restore_pids)):
            cg_dir = read_proc_cgroup_path(pid, proc_root=self.proc_root, cgroup_root=self.cgroup_root)
            if self._restore_pid(pid):
                restored_pids.add(pid)
            elif cg_dir:
                failed_cgroups.add(cg_dir)
        for cg_dir in sorted(list(self._pending_restore_cgroups)):
            self._restore_cgroup(
                cg_dir,
                skip_pids=restored_pids,
                parents_ok=(cg_dir not in failed_cgroups),
            )

    def _is_foreground_busy(self, foreground_pids: frozenset[int], now: float) -> bool:
        if self._foreground_busy_fn is not None:
            return bool(self._foreground_busy_fn(foreground_pids))
        if not foreground_pids:
            return False
        busy = False
        # Lightweight /proc/<pid>/stat utime+stime delta check (> 15% of one core).
        for pid in foreground_pids:
            stat_path = os.path.join(self.proc_root, str(pid), "stat")
            try:
                with open(stat_path, encoding="utf-8", errors="replace") as fh:
                    raw = fh.read()
            except OSError:
                continue
            rparen = raw.rfind(")")
            if rparen < 0:
                continue
            fields = raw[rparen + 1 :].split()
            if len(fields) <= 12:
                continue
            try:
                ticks = int(fields[11]) + int(fields[12])
            except ValueError:
                continue
            prev = self._prev_fg_cpu_ticks.get(pid)
            self._prev_fg_cpu_ticks[pid] = (now, ticks)
            if prev is not None:
                dt = now - prev[0]
                if dt > 0.05:
                    hz = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
                    util = (ticks - prev[1]) / (dt * hz)
                    if util >= 0.15:
                        busy = True
        # Prune stale PIDs from cache.
        for stale in list(self._prev_fg_cpu_ticks):
            if stale not in foreground_pids:
                del self._prev_fg_cpu_ticks[stale]
        return busy

    def _should_apply_tier3_ecore_cap(
        self,
        app_ids: set[str] | frozenset[str],
        power: PowerState,
        foreground_busy: bool,
    ) -> bool:
        if not self.topology.is_asymmetric or self.topology.ecore_uclamp_max is None:
            return False
        if self.config.tier3_ecore_cap == "off":
            return False
        if not (foreground_busy or not power.on_ac):
            return False
        is_build_host = any(cls.lower() in BUILD_HOST_CLASSES for cls in app_ids)
        if is_build_host and (not foreground_busy or (power.on_ac and self.config.terminal_ac_exempt)):
            return False
        return True

    def _cgroup_has_rt_member(self, cg_dir: str) -> bool:
        dirs, walk_ok = _iter_cgroup_dirs(cg_dir)
        if not walk_ok:
            # Fail closed if a descendant cgroup could not be inspected.
            return True
        seen: set[int] = set()
        for d in dirs:
            tids, tids_ok = _read_single_cgroup_tids_checked(d, proc_root=self.proc_root)
            if not tids_ok:
                return True
            for tid in tids:
                if tid in seen:
                    continue
                seen.add(tid)
                try:
                    attr = self.syscalls.sched_getattr(tid)
                except OSError as exc:
                    if exc.errno == errno.ESRCH or isinstance(exc, ProcessLookupError):
                        continue
                    # Fail closed on indeterminate scheduler inspection errors (R5-08).
                    return True
                if attr.sched_policy in PROTECTED_POLICIES:
                    return True
        return False

    def _discard_replaced_cgroup(self, cg_dir: str, replacement: os.stat_result | None = None) -> None:
        # A path reused by systemd has no relationship to our old writes.
        # Do not restore the previous group's weights on the replacement.
        self._applied_cg_state.pop(cg_dir, None)
        self._hidden_cg_since.pop(cg_dir, None)
        self._app_group_generations.pop(cg_dir, None)
        self._pending_restore_cgroups.discard(cg_dir)
        self._cg_tier3_info.pop(cg_dir, None)
        # Background enforcement runs after app classification and may have
        # already capped the replacement. Keep its baseline and AC retry.
        for attr_name, entry in list(self.state.cgroups.get(cg_dir, {}).items()):
            if (replacement is not None and isinstance(entry, dict)
                    and entry.get("group_id") == [replacement.st_dev, replacement.st_ino]):
                continue
            self.state.forget_cgroup_attr(cg_dir, attr_name)
        if "cpu.uclamp.max" not in self.state.cgroups.get(cg_dir, {}):
            self._background_slice_capped.discard(cg_dir)
        self._persist_before_mutation()

    def _set_cgroup_attr(
        self,
        cg_dir: str,
        attr_name: str,
        value: str,
        *,
        preserve_mode: str | None = None,
        expected_group: os.stat_result | None = None,
        eligible: Callable[[str], bool] | None = None,
    ) -> bool:
        """Write a cgroup v2 attribute with write-ahead target tracking & constraint preservation (R5-14, R6-15, R6-17).

        preserve_mode:
        - 'max_cap': preserve stricter (lower) existing cpu.uclamp.max percentage
        - 'min_boost': preserve stronger (higher) existing cpu.uclamp.min percentage
        - 'mem_low_boost': preserve stronger (higher or 'max') existing memory.low bytes
        """
        if not is_cgroup_allowed_for_uid(cg_dir, self._current_session_uid, cgroup_root=self.cgroup_root):
            return False
        # Pin the cgroup through persistence. The path can be reused by systemd.
        try:
            fd = os.open(cg_dir, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
        except OSError:
            return False
        try:
            if expected_group is not None and not os.path.samestat(expected_group, os.fstat(fd)):
                self._discard_replaced_cgroup(cg_dir)
                return False
            if eligible is not None and not eligible(cg_dir):
                return False
            return self._set_pinned_cgroup_attr(fd, cg_dir, attr_name, value, preserve_mode, eligible)
        finally:
            os.close(fd)

    def _set_pinned_cgroup_attr(
        self, fd: int, cg_dir: str, attr_name: str, value: str, preserve_mode: str | None,
        eligible: Callable[[str], bool] | None,
    ) -> bool:
        path = os.path.join(cg_dir, attr_name)
        group = os.fstat(fd)
        if not self.state.cgroup_attr_matches(cg_dir, attr_name, group):
            self.state.forget_cgroup_attr(cg_dir, attr_name)
        st, raw_cur = _read_cgroup_file_checked(path, dir_fd=fd)
        if st != PROC_STATUS_OK or raw_cur is None:
            return False
        cur = raw_cur
        if attr_name == "io.weight":
            cur = extract_io_weight_default(cur)
            if cur is None:
                return False
        cur_norm = normalize_cgroup_attr_value(attr_name, cur)
        val_norm = normalize_cgroup_attr_value(attr_name, value)
        if cur_norm is None or val_norm is None:
            return False

        # Reconcile any pre-existing ownership against live value: if an external manager modified
        # the attribute away from our known written/pending targets, relinquish stale ownership and
        # refresh the baseline from the current live value (R6-17).
        orig_existing = self.state.get_cgroup_original(cg_dir, attr_name)
        exp_targets, has_meta = self.state.expected_cgroup_written_values(cg_dir, attr_name)
        if orig_existing is not None and has_meta:
            if cur_norm not in exp_targets:
                self.state.forget_cgroup_attr(cg_dir, attr_name)
                orig_existing = None
                exp_targets = set()
                has_meta = False
            else:
                cg_entry = self.state.cgroups.get(cg_dir, {}).get(attr_name)
                if isinstance(cg_entry, dict) and isinstance(cg_entry.get("pending_written"), str):
                    if normalize_cgroup_attr_value(attr_name, cg_entry["pending_written"]) == cur_norm:
                        self.state.promote_cgroup_pending_to_written(cg_dir, attr_name)

        # Preserve stricter existing application ceilings / stronger existing boosts (R6-15)!
        if preserve_mode == "max_cap":
            target_pct = parse_cgroup_uclamp_pct(val_norm)
            if target_pct is None:
                return False
            if orig_existing is None:
                live_pct = parse_cgroup_uclamp_pct(cur_norm)
                if live_pct is None:
                    return False
                if live_pct <= target_pct:
                    return True
            else:
                orig_pct = parse_cgroup_uclamp_pct(orig_existing)
                if orig_pct is not None and orig_pct <= target_pct:
                    return self._restore_cgroup_attr(cg_dir, attr_name)
        elif preserve_mode == "min_boost":
            target_pct = parse_cgroup_uclamp_pct(val_norm)
            if target_pct is None:
                return False
            if orig_existing is None:
                live_pct = parse_cgroup_uclamp_pct(cur_norm)
                if live_pct is None:
                    return False
                if live_pct >= target_pct:
                    return True
            else:
                orig_pct = parse_cgroup_uclamp_pct(orig_existing)
                if orig_pct is not None and orig_pct >= target_pct:
                    return self._restore_cgroup_attr(cg_dir, attr_name)
        elif preserve_mode == "mem_low_boost":
            target_bytes = _parse_cgroup_memory_value(val_norm)
            if target_bytes is None or target_bytes <= 0:
                return False
            if orig_existing is None:
                live_bytes = _parse_cgroup_memory_value(cur_norm)
                if live_bytes is None:
                    return False
                if live_bytes == -1 or live_bytes >= target_bytes:
                    return True
            else:
                orig_bytes = _parse_cgroup_memory_value(orig_existing)
                if orig_bytes is not None and (orig_bytes == -1 or orig_bytes >= target_bytes):
                    return self._restore_cgroup_attr(cg_dir, attr_name)

        # Check equality BEFORE recording fresh ownership; preserves any pre-existing record (R5-14).
        if cur_norm == val_norm:
            return True

        tx = self.state.begin_cgroup_write(
            cg_dir,
            attr_name,
            cur,
            value,
            group=group,
            existing_written=(cur if (orig_existing is not None and not has_meta) else None),
        )
        if not self._persist_before_mutation():
            self.state.abort_cgroup_write(cg_dir, attr_name, tx)
            self.state.dirty = True
            return False
        # The earlier eligibility and baseline are valid only while the same
        # cgroup still has the value we inspected before the atomic flush.
        still_eligible = eligible is None or eligible(cg_dir)
        live_status, live_raw = _read_cgroup_file_checked(path, dir_fd=fd)
        try:
            same_group = os.path.samestat(os.fstat(fd), os.lstat(cg_dir))
        except OSError as exc:
            same_group = False if exc.errno in (errno.ENOENT, errno.ENODEV, errno.ENOTDIR) else None
        live_norm = normalize_cgroup_attr_value(attr_name, live_raw)
        if not same_group or not still_eligible or live_status != PROC_STATUS_OK or live_norm != cur_norm:
            self.state.abort_cgroup_write(cg_dir, attr_name, tx)
            if same_group is False:
                self._discard_replaced_cgroup(cg_dir)
                return False
            if live_norm is not None and live_norm != cur_norm:
                self.state.forget_cgroup_attr(cg_dir, attr_name)
            self._persist_before_mutation()
            return False
        ok = _write_cgroup_file(path, value, dir_fd=fd)
        if not ok:
            self.state.abort_cgroup_write(cg_dir, attr_name, tx)
            self._persist_before_mutation()
            return False
        self.state.commit_cgroup_write(cg_dir, attr_name)
        return True

    def _restore_cgroup_attr(self, cg_dir: str, attr_name: str) -> bool:
        """Restore one cgroup attribute selectively, preserving external changes (R6-17)."""
        if self.state.get_cgroup_original(cg_dir, attr_name) is None:
            return True
        try:
            self.state.restore_cgroup_attr(cg_dir, attr_name)
        except OSError:
            return False
        self.state.forget_cgroup_attr(cg_dir, attr_name)
        return True

    def _invalidate_pid_generation(self, pid: int, new_leader_start: int | None = None) -> None:
        """Invalidate all cached state and confirmed-stale baselines for a departed or reused PID generation."""
        self.state.take_recent_forks(pid)
        source = self.state.inheritance_sources.get(str(pid))
        if source is not None and source["pid_starttime"] != new_leader_start:
            del self.state.inheritance_sources[str(pid)]
            self.state.dirty = True
        self._applied_pid_state.pop(pid, None)
        self._applied_pid_tids.pop(pid, None)
        self._applied_pid_protected_tids.pop(pid, None)
        self._hidden_pid_since.pop(pid, None)
        self._prev_fg_cpu_ticks.pop(pid, None)
        self._pending_restore_pids.discard(pid)
        for key in [
            k for k in self._pre_demotion_pid_baseline
            if k[0] == pid and (new_leader_start is None or k[1] != new_leader_start)
        ]:
            del self._pre_demotion_pid_baseline[key]
        for key in [
            k for k in self._pid_tier3_written
            if k[0] == pid and (new_leader_start is None or k[1] != new_leader_start)
        ]:
            del self._pid_tier3_written[key]
        for key in [
            k for k in self._pid_pre_target_tids
            if k[0] == pid and (new_leader_start is None or k[1] != new_leader_start)
        ]:
            del self._pid_pre_target_tids[key]
        for key in [
            k for k in self._pid_pre_target_ppid
            if k[0] == pid and (new_leader_start is None or k[1] != new_leader_start)
        ]:
            del self._pid_pre_target_ppid[key]
        for key in [
            k for k in self._pid_owner_uid
            if k[0] == pid and (new_leader_start is None or k[1] != new_leader_start)
        ]:
            del self._pid_owner_uid[key]
        for tid_key, (rec_pid, _base, _w) in list(self._pending_inherited_tids.items()):
            if rec_pid != pid:
                continue
            cand_tid, cand_st = tid_key
            t_status, live_st = inspect_proc_starttime(cand_tid, proc_root=self.proc_root)
            if t_status == PROC_STATUS_ERROR:
                self._pending_restore_pids.add(pid)
                continue
            if t_status == PROC_STATUS_GONE or live_st != cand_st:
                self._forget_pending_inherited_key(tid_key)
                self._relinquished_attrs.pop(tid_key, None)
            else:
                self._pending_restore_pids.add(pid)
        for tid_key in [k for k in self._relinquished_attrs if k[0] == pid and (new_leader_start is None or k[1] != new_leader_start)]:
            del self._relinquished_attrs[tid_key]

        for key, entry in list(self.state.threads.items()):
            if entry.get("pid") != pid:
                continue
            raw_tid = entry.get("tid", key)
            tid = parse_canonical_pos_int_str(raw_tid) if isinstance(raw_tid, str) else parse_valid_int(raw_tid, min_val=1)
            if tid is None:
                continue
            saved_tid_start = parse_valid_int(entry.get("starttime"), min_val=0)
            entry_pid_start = parse_valid_int(entry.get("pid_starttime"), min_val=0)
            if saved_tid_start is None:
                self._pending_restore_pids.add(pid)
                continue
            st_status, cur_tid_start = inspect_proc_starttime(tid, proc_root=self.proc_root)
            if st_status == PROC_STATUS_ERROR:
                # Indeterminate /proc inspection failure: retain recovery record!
                self._pending_restore_pids.add(pid)
                continue
            stale_gen = (
                new_leader_start is not None
                and (
                    (entry_pid_start is not None and entry_pid_start != new_leader_start)
                    or (entry_pid_start is None and tid == pid and saved_tid_start != new_leader_start)
                    or (entry_pid_start is None and tid != pid)
                )
            )
            if st_status == PROC_STATUS_GONE or cur_tid_start != saved_tid_start or stale_gen:
                self.state.forget_thread(tid)

    def _reconcile_retained_pid_records(self, pid: int, leader_start: int) -> None:
        """On first observation of pid, prune ONLY confirmed-stale ordinary AND inherited records (R6-06)."""
        has_retained = False
        for key, entry in list(self.state.threads.items()):
            entry_pid = parse_valid_id(entry.get("pid"))
            if entry_pid != pid and key != str(pid):
                continue
            tid = parse_valid_id(entry.get("tid", key))
            if tid is None:
                has_retained = True
                continue
            saved_tid_start = parse_valid_int(entry.get("starttime"), min_val=0)
            entry_pid_start = parse_valid_int(entry.get("pid_starttime"), min_val=0)
            if saved_tid_start is None:
                has_retained = True
                continue
            st_status, cur_tid_start = inspect_proc_starttime(tid, proc_root=self.proc_root)
            if st_status == PROC_STATUS_ERROR:
                has_retained = True
                continue
            stale_gen = (
                (entry_pid_start is not None and entry_pid_start != leader_start)
                or (entry_pid_start is None and tid == pid and saved_tid_start != leader_start)
            )
            if st_status == PROC_STATUS_GONE or cur_tid_start != saved_tid_start or stale_gen:
                self.state.forget_thread(tid)
            else:
                has_retained = True

        # Also inspect retained pending_inherited records belonging to pid so startup inherited
        # recovery is NEVER unscheduled on first observation (R6-06)!
        checked_pending: set[tuple[int, int]] = set()
        for tid_key, (rec_pid, p_base, _p_ev) in list(self._pending_inherited_tids.items()):
            if rec_pid != pid:
                continue
            checked_pending.add(tid_key)
            cand_tid, cand_st = tid_key
            p_pid_st = parse_valid_int(p_base.get("pid_starttime"), min_val=0)
            st_status, cur_tid_start = inspect_proc_starttime(cand_tid, proc_root=self.proc_root)
            if st_status == PROC_STATUS_ERROR:
                has_retained = True
                continue
            stale_gen = (p_pid_st is not None and p_pid_st != leader_start) or (
                p_pid_st is None and cand_tid == pid and cand_st != leader_start
            )
            if st_status == PROC_STATUS_GONE or cur_tid_start != cand_st or stale_gen:
                self._forget_pending_inherited_key(tid_key)
            else:
                has_retained = True

        for key, prec in list(self.state.pending_inherited.items()):
            rec_pid = parse_valid_id(prec.get("pid"))
            if rec_pid != pid:
                continue
            cand_tid = parse_valid_id(prec.get("tid", key))
            cand_st = parse_valid_int(prec.get("starttime"), min_val=0)
            if cand_tid is None or cand_st is None:
                has_retained = True
                continue
            if (cand_tid, cand_st) in checked_pending:
                continue
            p_pid_st = parse_valid_int(prec.get("pid_starttime"), min_val=0)
            st_status, cur_tid_start = inspect_proc_starttime(cand_tid, proc_root=self.proc_root)
            if st_status == PROC_STATUS_ERROR:
                has_retained = True
                continue
            stale_gen = (p_pid_st is not None and p_pid_st != leader_start) or (
                p_pid_st is None and cand_tid == pid and cand_st != leader_start
            )
            if st_status == PROC_STATUS_GONE or cur_tid_start != cand_st or stale_gen:
                self._forget_pending_inherited_key((cand_tid, cand_st))
            else:
                has_retained = True

        if has_retained or self._has_pending_inherited_for_pid(pid):
            self._pending_restore_pids.add(pid)
        else:
            self._pending_restore_pids.discard(pid)

    def _sweep_disappeared_pid_records(
        self,
        pid: int,
        leader_start: int,
        live_tid_set: set[int],
    ) -> bool:
        """Sweep disappeared AND immediately reused ordinary/pending_inherited TID generations for pid (R6-19, R7-20).

        Compares retained (tid, starttime) generations against live starttimes even when numeric tid
        remains in live_tid_set, removing confirmed-mismatched generations while preserving indeterminate reads.
        """
        sweep_ok = True
        st_cache: dict[int, tuple[str, int | None]] = {}

        def _get_live_st(cand: int) -> tuple[str, int | None]:
            cached = st_cache.get(cand)
            if cached is None:
                cached = inspect_proc_starttime(cand, proc_root=self.proc_root)
                st_cache[cand] = cached
            return cached

        for key, entry in list(self.state.threads.items()):
            if parse_valid_id(entry.get("pid")) != pid:
                continue
            rec_tid = parse_valid_id(entry.get("tid", key))
            if rec_tid is None:
                sweep_ok = False
                continue
            st_status, cur_st = _get_live_st(rec_tid)
            saved_rec_st = parse_valid_int(entry.get("starttime"), min_val=0)
            saved_pid_st = parse_valid_int(entry.get("pid_starttime"), min_val=0)
            if st_status == PROC_STATUS_GONE or (
                st_status == PROC_STATUS_OK
                and (
                    (saved_rec_st is not None and cur_st != saved_rec_st)
                    or (saved_pid_st is not None and saved_pid_st != leader_start)
                )
            ):
                self.state.forget_thread(rec_tid)
                if saved_rec_st is not None:
                    self._relinquished_attrs.pop((rec_tid, saved_rec_st), None)
            elif st_status == PROC_STATUS_ERROR or rec_tid not in live_tid_set:
                sweep_ok = False

        checked_pending: set[tuple[int, int]] = set()
        for tid_key, (rec_pid, p_base, _p_ev) in list(self._pending_inherited_tids.items()):
            if rec_pid != pid:
                continue
            cand_tid, cand_st = tid_key
            checked_pending.add(tid_key)
            p_pid_st = parse_valid_int(p_base.get("pid_starttime"), min_val=0)
            st_status, cur_st = _get_live_st(cand_tid)
            if st_status == PROC_STATUS_GONE or (
                st_status == PROC_STATUS_OK
                and (cur_st != cand_st or (p_pid_st is not None and p_pid_st != leader_start))
            ):
                self._forget_pending_inherited_key(tid_key)
                self._relinquished_attrs.pop(tid_key, None)
            elif st_status == PROC_STATUS_ERROR or cand_tid not in live_tid_set:
                sweep_ok = False

        for key, prec in list(self.state.pending_inherited.items()):
            if parse_valid_id(prec.get("pid")) != pid:
                continue
            cand_tid = parse_valid_id(prec.get("tid", key))
            cand_st = parse_valid_int(prec.get("starttime"), min_val=0)
            if cand_tid is None or cand_st is None:
                sweep_ok = False
                continue
            if (cand_tid, cand_st) in checked_pending:
                continue
            p_pid_st = parse_valid_int(prec.get("pid_starttime"), min_val=0)
            st_status, cur_st = _get_live_st(cand_tid)
            if st_status == PROC_STATUS_GONE or (
                st_status == PROC_STATUS_OK
                and (cur_st != cand_st or (p_pid_st is not None and p_pid_st != leader_start))
            ):
                self._forget_pending_inherited_key((cand_tid, cand_st))
                self._relinquished_attrs.pop((cand_tid, cand_st), None)
            elif st_status == PROC_STATUS_ERROR or cand_tid not in live_tid_set:
                sweep_ok = False

        return sweep_ok

    def _ensure_pid_generation(self, pid: int) -> int | None:
        """Read leader starttime and invalidate the PID generation ONLY on confirmed exit or reuse."""
        st_status, leader_start = inspect_proc_starttime(pid, proc_root=self.proc_root)
        if st_status == PROC_STATUS_ERROR:
            # Indeterminate inspection failure (e.g. EIO/EACCES): do NOT invalidate records!
            return None
        if st_status == PROC_STATUS_GONE or leader_start is None:
            if pid in self._pid_generation:
                self._invalidate_pid_generation(pid, new_leader_start=None)
                self._pid_generation.pop(pid, None)
            return None
        prev_start = self._pid_generation.get(pid)
        if prev_start is None:
            # First observation in this run: validate retained records without dropping pending retries!
            self._reconcile_retained_pid_records(pid, leader_start)
            self._pid_generation[pid] = leader_start
        elif prev_start != leader_start:
            # Confirmed PID reuse: invalidate stale generation caches and records.
            self._invalidate_pid_generation(pid, new_leader_start=leader_start)
            self._pid_generation[pid] = leader_start
        return leader_start

    @staticmethod
    def _merge_clean_baseline(existing: dict | None, source: dict) -> dict:
        """Merge non-None validated pre-mutation baseline fields without overwriting existing clean values."""
        merged = dict(existing) if existing is not None else {}
        for field in (
            "policy",
            "nice",
            "priority",
            "flags",
            "uclamp_min",
            "uclamp_max",
            "ioprio",
            "timerslack_ns",
            "pid",
            "pid_starttime",
        ):
            if merged.get(field) is None and source.get(field) is not None:
                merged[field] = source[field]
        return merged

    def _update_clean_pid_baseline(self, pid: int, leader_start: int, source: dict) -> dict:
        gen_key = (pid, leader_start)
        merged = self._merge_clean_baseline(self._pre_demotion_pid_baseline.get(gen_key), source)
        self._pre_demotion_pid_baseline[gen_key] = merged
        return merged

    def _refresh_clean_pid_baseline_fields(
        self,
        pid: int | None,
        leader_start: int | None,
        tid: int,
        updates: dict,
    ) -> None:
        """Overwrite specific generation-scoped baseline fields when leader's app-owned attr changes."""
        if pid is None or leader_start is None or tid != pid or not updates:
            return
        gen_key = (pid, leader_start)
        existing = self._pre_demotion_pid_baseline.get(gen_key)
        if existing is None:
            return
        for k, v in updates.items():
            existing[k] = v

    def _find_clean_pid_baseline(self, pid: int, leader_starttime: int) -> dict | None:
        """Return a validated pre-mutation baseline strictly belonging to (pid, leader_starttime)."""
        merged: dict | None = None
        cached = self._pre_demotion_pid_baseline.get((pid, leader_starttime))
        if cached is not None:
            merged = dict(cached)

        leader = self.state.threads.get(str(pid))
        if (
            leader is not None
            and leader.get("pid") == pid
            and leader.get("starttime") == leader_starttime
            and leader.get("pid_starttime") in (None, leader_starttime)
        ):
            merged = self._merge_clean_baseline(merged, leader)

        for key, entry in list(self.state.threads.items()):
            if entry.get("pid") != pid:
                continue
            if entry.get("pid_starttime") != leader_starttime:
                continue
            raw_tid = entry.get("tid", key)
            cand_tid = parse_canonical_pos_int_str(raw_tid) if isinstance(raw_tid, str) else parse_valid_int(raw_tid, min_val=1)
            if cand_tid is None:
                continue
            st_status, cand_start = inspect_proc_starttime(cand_tid, proc_root=self.proc_root)
            if st_status == PROC_STATUS_OK and cand_start == entry.get("starttime"):
                merged = self._merge_clean_baseline(merged, entry)
        return merged

    def _record_pending_inherited(
        self,
        pid: int,
        tid: int,
        tid_start: int,
        baseline: dict | None,
        evidence_or_written: dict,
        *,
        pid_starttime: int | None = None,
        uid: int | None = None,
        flush: bool = True,
    ) -> None:
        """Persist generation-bound unresolved inherited evidence in memory AND StateStore (R5-05, R6-05, R6-09, R7-04, R7-06)."""
        if "sched_map" in evidence_or_written or "ioprio_map" in evidence_or_written or "slack_map" in evidence_or_written:
            ev = _copy_evidence(evidence_or_written)
        else:
            ev = _pending_payload_to_evidence(baseline, evidence_or_written)
        if not _evidence_nonempty(ev):
            return
        eff_uid = parse_valid_uid(uid)
        if eff_uid is None and isinstance(baseline, dict):
            eff_uid = parse_valid_uid(baseline.get("uid"))
        if eff_uid is None:
            eff_uid = self._resolve_tid_uid(tid)
        p_base, p_written, p_rules, p_io_rules, p_sl_rules = _evidence_to_pending_payload(ev)
        if not p_written and not p_rules and not p_io_rules and not p_sl_rules:
            return
        clean_base = dict(baseline) if isinstance(baseline, dict) else {}
        clean_base.update({k: v for k, v in p_base.items() if v is not None})
        if eff_uid is not None and clean_base.get("uid") is None:
            clean_base["uid"] = eff_uid
        if pid_starttime is not None and clean_base.get("pid_starttime") is None:
            clean_base["pid_starttime"] = int(pid_starttime)

        tid_key = (tid, tid_start)
        existing = self._pending_inherited_tids.get(tid_key)
        if existing is not None:
            _prev_pid, prev_base, prev_ev = existing
            merged_base = self._merge_clean_baseline(prev_base, clean_base)
            if eff_uid is not None and merged_base.get("uid") is None:
                merged_base["uid"] = eff_uid
            merged_ev = _merge_evidence(_copy_evidence(prev_ev), ev)
            self._pending_inherited_tids[tid_key] = (pid, merged_base, merged_ev)
        else:
            self._pending_inherited_tids[tid_key] = (pid, clean_base, ev)

        cur_base, cur_ev = self._pending_inherited_tids[tid_key][1], self._pending_inherited_tids[tid_key][2]
        ser_base, ser_written, ser_rules, ser_io_rules, ser_sl_rules = _evidence_to_pending_payload(cur_ev)
        store_base = dict(cur_base)
        store_base.update({k: v for k, v in ser_base.items() if v is not None})
        self.state.record_pending_inherited(
            tid,
            pid,
            tid_start,
            store_base,
            ser_written,
            pid_starttime=pid_starttime,
            uid=eff_uid,
            sched_rules=ser_rules or None,
            ioprio_rules=ser_io_rules or None,
            timerslack_rules=ser_sl_rules or None,
        )
        if flush:
            self._persist_before_mutation()
        self._pending_restore_pids.add(pid)

    def _clear_pending_inherited_keys(self, tid: int, tid_start: int, keys: Iterable[str]) -> None:
        key_list = list(keys)
        if not key_list:
            return
        tid_key = (tid, tid_start)
        existing = self._pending_inherited_tids.get(tid_key)
        if existing is not None:
            rec_pid, base, ev = existing
            for k in key_list:
                if k in ("policy", "nice", "sched_rules"):
                    ev["sched_map"].clear()
                elif k in ("ioprio", "ioprio_rules"):
                    ev["ioprio_map"].clear()
                elif k in ("timerslack_ns", "timerslack_rules"):
                    ev["slack_map"].clear()
            if not _evidence_nonempty(ev):
                self._pending_inherited_tids.pop(tid_key, None)
            else:
                self._pending_inherited_tids[tid_key] = (rec_pid, base, ev)
        self.state.clear_pending_inherited_keys(tid, key_list)

    def _forget_pending_inherited_key(self, tid_key: tuple[int, int]) -> None:
        self._pending_inherited_tids.pop(tid_key, None)
        rec = self.state.pending_inherited.get(str(tid_key[0]))
        if rec is not None and rec.get("starttime") == tid_key[1]:
            self.state.forget_pending_inherited(tid_key[0])

    def _has_pending_inherited_for_pid(self, pid: int) -> bool:
        if any(rec_pid == pid for rec_pid, _base, _ev in self._pending_inherited_tids.values()):
            return True
        return any(parse_valid_id(prec.get("pid")) == pid for prec in self.state.pending_inherited.values())

    def _unowned_inherited_evidence(
        self,
        saved: dict | None,
        inherited_ev: dict | None,
        *,
        tid_key: tuple[int, int] | None = None,
    ) -> dict:
        """Return provenance-linked inherited evidence NOT already covered by saved's owned or relinquished attrs (R6-09, R6-10, R7-08)."""
        ev = self._strip_relinquished_evidence(tid_key, inherited_ev) if tid_key is not None else _copy_evidence(inherited_ev)
        if not _evidence_nonempty(ev):
            return _new_evidence()
        if saved is None:
            return ev
        owned = thread_owned_attrs(saved)
        if OWNED_SCHED in owned:
            ev["sched_map"].clear()
        if OWNED_IOPRIO in owned:
            ev["ioprio_map"].clear()
        if OWNED_TIMERSLACK in owned:
            ev["slack_map"].clear()
        return ev

    def _reconcile_pending_inherited_tid(
        self,
        tid: int,
        pid: int,
        leader_start: int | None,
        tid_start: int,
        cur_attr: SchedAttr | None,
    ) -> bool:
        tid_key = (tid, tid_start)
        pending = self._pending_inherited_tids.get(tid_key)
        if pending is None:
            return True
        _rec_pid, base, ev = pending
        owner_uid = parse_valid_uid(base.get("uid"))
        ok = self._restore_exact_inherited_tid(
            tid,
            pid,
            leader_start,
            tid_start,
            cur_attr,
            ev,
            owner_uid=owner_uid,
        )
        if ok:
            self._forget_pending_inherited_key(tid_key)
        return ok

    def _snapshot_existing_children_for_ppid(
        self,
        parent_pid: int,
        parent_start: int,
        parent_pre_tids: set[tuple[int, int]],
    ) -> dict:
        """Capture complete pre-existing-child snapshot + birth-tick lower bound for PPID fallback (R7-10)."""
        pre_children: set[tuple[int, int]] = set()
        max_pre_start = int(parent_start)
        for _t, st in parent_pre_tids:
            if st > max_pre_start:
                max_pre_start = st
        complete = True
        try:
            with os.scandir(self.proc_root) as it:
                for entry in it:
                    if not entry.name.isdigit():
                        continue
                    cand_pid = parse_valid_id(entry.name)
                    if cand_pid is None or cand_pid == parent_pid:
                        continue
                    st_status, ppid, st = inspect_proc_ppid_starttime(cand_pid, proc_root=self.proc_root)
                    if st_status == PROC_STATUS_GONE:
                        continue
                    if st_status != PROC_STATUS_OK or st is None:
                        complete = False
                        continue
                    if ppid == parent_pid:
                        pre_children.add((cand_pid, st))
                        if st > max_pre_start:
                            max_pre_start = st
        except OSError:
            complete = False

        uptime_ticks: int | None = None
        uptime_path = os.path.join(self.proc_root, "uptime")
        try:
            with open(uptime_path, encoding="utf-8") as fh:
                parts = fh.read().split()
            if parts:
                uptime_s = float(parts[0])
                if uptime_s >= 0.0 and uptime_s == uptime_s:
                    hz = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
                    uptime_ticks = int(math.ceil(uptime_s * hz))
                else:
                    complete = False
            else:
                complete = False
        except FileNotFoundError:
            uptime_ticks = None
        except (OSError, ValueError):
            complete = False

        return {
            "complete": complete,
            "pre_children": pre_children,
            "parent_start": int(parent_start),
            "max_pre_start": max_pre_start,
            "uptime_ticks": uptime_ticks,
        }

    def _ensure_pre_tier3_exclusions_fresh(
        self,
        pid: int,
        leader_start: int,
        cg_dir: str | None,
        *,
        target_key: tuple | None = None,
    ) -> bool:
        """Refresh pre-demotion (tid, starttime) & PPID child exclusions per (attr, target) until THAT
        target's first successful mutation, then freeze that specific target (R4-11, R5-15, R6-18, R7-07, R7-10)."""
        gen_key = (pid, leader_start)
        pid_ev = self._pid_tier3_written.get(gen_key)
        cg_isolated = bool(cg_dir and is_isolated_app_cgroup(cg_dir))
        cg_info = self._cg_tier3_info.get(cg_dir) if cg_isolated and cg_dir else None
        if target_key is None:
            pid_frozen = _evidence_nonempty(pid_ev)
            cg_frozen = (not cg_isolated) or bool(cg_info is not None and _evidence_nonempty(cg_info.get("written")))
        else:
            pid_frozen = _evidence_has_target(pid_ev, target_key)
            cg_frozen = (not cg_isolated) or bool(
                cg_info is not None and _evidence_has_target(cg_info.get("written"), target_key)
            )
        if pid_frozen and cg_frozen:
            return True
        ok = True
        if not pid_frozen:
            cur_tids, cur_complete = _list_tids_for_pid_checked(pid, proc_root=self.proc_root)
            if not self._snapshot_pid_pre_tier3_tids(
                pid, leader_start, cur_tids, cur_complete, target_key=target_key
            ):
                ok = False
        if cg_isolated and cg_dir and not cg_frozen:
            if not self._snapshot_cg_pre_tier3_tids(cg_dir, target_key=target_key):
                ok = False
            elif ok:
                cg_info2 = self._cg_tier3_info.get(cg_dir)
                if cg_info2 is not None:
                    pid_excl_map = self._pid_pre_target_tids.get(gen_key, {})
                    tkey_eff = target_key if target_key is not None else ("__init__",)
                    if target_key is None or not _evidence_has_target(cg_info2.get("written"), target_key):
                        cg_info2.setdefault("pre_tids_by_target", {}).setdefault(tkey_eff, set()).update(
                            pid_excl_map.get(tkey_eff, ())
                        )
                        cg_info2.setdefault("pre_tids", set()).update(pid_excl_map.get(tkey_eff, ()))
        return ok

    def _reconcile_pending_before_write(
        self,
        tid: int,
        entry: dict,
        cur_attr: SchedAttr,
        keys: Iterable[str],
    ) -> bool:
        """Reconcile previous pending-only writes against live attributes BEFORE replacing intent (R5-02, R6-12).

        Promotes any live-matched pending key (scalar or list member) into confirmed `written` so
        BOTH the previous live daemon-written value and the new pending intent are persisted before
        mutating. Returns False to defer reacquisition if live inspection fails or is invalid.
        """
        pmap = entry.get("pending_written")
        if not isinstance(pmap, dict) or not pmap:
            return True
        wmap = entry.get("written") if isinstance(entry.get("written"), dict) else {}
        to_promote: list[str] = []
        live_values: dict[str, int] = {}
        for k in keys:
            if k not in pmap:
                continue
            prev_vals = _as_int_set(pmap[k])
            if not prev_vals:
                return False
            if k == "policy":
                lv = int(cur_attr.sched_policy)
                if lv in prev_vals:
                    to_promote.append(k)
                    live_values[k] = lv
            elif k == "nice":
                lv = int(cur_attr.sched_nice)
                if lv in prev_vals:
                    to_promote.append(k)
                    live_values[k] = lv
            elif k == "flags":
                cur_reset = int(cur_attr.sched_flags) & SCHED_FLAG_RESET_ON_FORK
                for pv in prev_vals:
                    if (pv & SCHED_FLAG_RESET_ON_FORK) == cur_reset:
                        to_promote.append(k)
                        live_values[k] = pv
                        break
            elif k == "uclamp_min":
                lv = int(cur_attr.sched_util_min)
                if lv in prev_vals:
                    to_promote.append(k)
                    live_values[k] = lv
            elif k == "uclamp_max":
                lv = int(cur_attr.sched_util_max)
                if lv in prev_vals:
                    to_promote.append(k)
                    live_values[k] = lv
            elif k == "ioprio":
                if k in wmap and parse_valid_ioprio(wmap[k]) in prev_vals:
                    continue
                try:
                    raw_io = self.syscalls.ioprio_get(tid, who=IOPRIO_WHO_PROCESS)
                except OSError:
                    return False
                live_io = parse_valid_ioprio(raw_io)
                if live_io is None:
                    return False
                if live_io in prev_vals:
                    to_promote.append(k)
                    live_values[k] = live_io
            elif k == "timerslack_ns":
                if k in wmap and parse_valid_int(wmap[k], min_val=0) in prev_vals:
                    continue
                ts_status, live_sl = inspect_proc_timerslack_ns(tid, proc_root=self.proc_root)
                if ts_status != PROC_STATUS_OK or live_sl is None:
                    return False
                if live_sl in prev_vals:
                    to_promote.append(k)
                    live_values[k] = int(live_sl)
        if to_promote:
            self.state.promote_pending_to_written(tid, to_promote, live_values=live_values)
        return True

    def _snapshot_pid_pre_tier3_tids(
        self,
        pid: int,
        leader_start: int,
        live_tids: list[int],
        tids_complete: bool,
        *,
        target_key: tuple | None = None,
    ) -> bool:
        """Record existing (tid, starttime) generations & PPID children BEFORE target_key's first write (R7-07, R7-10)."""
        gen_key = (pid, leader_start)
        tkey = target_key if target_key is not None else ("__init__",)
        if target_key is not None and _evidence_has_target(self._pid_tier3_written.get(gen_key), target_key):
            return True
        if target_key is None and _evidence_nonempty(self._pid_tier3_written.get(gen_key)):
            return True
        if not tids_complete:
            if gen_key in self._pid_pre_target_tids:
                self._pid_pre_target_tids[gen_key].pop(tkey, None)
            if gen_key in self._pid_pre_target_ppid:
                self._pid_pre_target_ppid[gen_key].pop(tkey, None)
            return False
        pre_tids: set[tuple[int, int]] = set()
        for tid in live_tids:
            st_status, st = inspect_proc_starttime(tid, proc_root=self.proc_root)
            if st_status == PROC_STATUS_ERROR:
                if gen_key in self._pid_pre_target_tids:
                    self._pid_pre_target_tids[gen_key].pop(tkey, None)
                if gen_key in self._pid_pre_target_ppid:
                    self._pid_pre_target_ppid[gen_key].pop(tkey, None)
                return False
            if st_status == PROC_STATUS_OK and st is not None:
                pre_tids.add((tid, st))
        self._pid_pre_target_tids.setdefault(gen_key, {})[tkey] = pre_tids
        if target_key is not None:
            self._pid_pre_target_ppid.setdefault(gen_key, {})[tkey] = self._snapshot_existing_children_for_ppid(
                pid, leader_start, pre_tids
            )
        return True

    def _snapshot_cg_pre_tier3_tids(
        self,
        cg_dir: str,
        *,
        target_key: tuple | None = None,
    ) -> bool:
        """Record existing (tid, starttime) members BEFORE target_key's first write in cg_dir (R7-07)."""
        if not is_isolated_app_cgroup(cg_dir):
            return True
        tkey = target_key if target_key is not None else ("__init__",)
        existing_info = self._cg_tier3_info.get(cg_dir)
        if existing_info is not None:
            if target_key is not None and _evidence_has_target(existing_info.get("written"), target_key):
                return True
            if target_key is None and _evidence_nonempty(existing_info.get("written")):
                return True
        cg_tids, tids_complete = read_cgroup_tids_checked(cg_dir, proc_root=self.proc_root)
        if not tids_complete:
            if existing_info is not None:
                existing_info.setdefault("pre_tids_by_target", {}).pop(tkey, None)
                if not _evidence_nonempty(existing_info.get("written")) and not existing_info["pre_tids_by_target"]:
                    self._cg_tier3_info.pop(cg_dir, None)
            return False
        pre_tids: set[tuple[int, int]] = set()
        for tid in cg_tids:
            st_status, st = inspect_proc_starttime(tid, proc_root=self.proc_root)
            if st_status == PROC_STATUS_ERROR:
                if existing_info is not None:
                    existing_info.setdefault("pre_tids_by_target", {}).pop(tkey, None)
                return False
            if st_status == PROC_STATUS_OK and st is not None:
                pre_tids.add((tid, st))
        info = self._cg_tier3_info.setdefault(
            cg_dir,
            {
                "pre_tids": set(),
                "pre_tids_by_target": {},
                "baseline": None,
                "written": _new_evidence(),
                "uid": parse_valid_uid(self._current_session_uid),
            },
        )
        info.setdefault("pre_tids_by_target", {})[tkey] = pre_tids
        merged_pre: set[tuple[int, int]] = set()
        for s in info["pre_tids_by_target"].values():
            merged_pre.update(s)
        info["pre_tids"] = merged_pre
        return True

    def _record_unchanged_tier3_attr(
        self,
        pid: int,
        leader_start: int,
        cg_dir: str | None,
        source_tid_key: tuple[int, int],
        *,
        sched_unchanged: tuple[int, int] | None = None,
        profile_sched: tuple[int, int] | None = None,
        ioprio: int | None = None,
        slack: int | None = None,
    ) -> None:
        """Record legitimate pre-existing unchanged target values & source provenance (R7-09).

        Only marks sched in unchanged_sched when sched_unchanged is passed; profile_sched merely
        records the thread's post-Tier-3 scheduler tuple on its source profile for disambiguation.
        """
        if sched_unchanged is None and ioprio is None and slack is None:
            return
        gen_key = (pid, leader_start)
        p_ev = self._pid_tier3_written.setdefault(gen_key, _new_evidence())
        prof = p_ev.setdefault("source_profiles", {}).setdefault(source_tid_key, {})
        if sched_unchanged is not None:
            sc_u = (int(sched_unchanged[0]), int(sched_unchanged[1]))
            p_ev.setdefault("unchanged_sched", set()).add(sc_u)
            prof["sched"] = sc_u
            prof.setdefault("sched_orig", None)
        elif profile_sched is not None and "sched" not in prof:
            prof["sched"] = (int(profile_sched[0]), int(profile_sched[1]))
        if ioprio is not None:
            p_ev.setdefault("unchanged_ioprio", set()).add(int(ioprio))
            prof["ioprio"] = int(ioprio)
            prof["ioprio_orig"] = None
        if slack is not None:
            p_ev.setdefault("unchanged_slack", set()).add(int(slack))
            prof["slack"] = int(slack)
            prof["slack_orig"] = None

        if cg_dir and is_isolated_app_cgroup(cg_dir):
            info = self._cg_tier3_info.setdefault(
                cg_dir,
                {
                    "pre_tids_by_target": {},
                    "baseline": None,
                    "written": _new_evidence(),
                    "uid": parse_valid_uid(self._current_session_uid),
                },
            )
            cg_ev = info.setdefault("written", _new_evidence())
            cg_prof = cg_ev.setdefault("source_profiles", {}).setdefault(source_tid_key, {})
            if sched_unchanged is not None:
                sc_u = (int(sched_unchanged[0]), int(sched_unchanged[1]))
                cg_ev.setdefault("unchanged_sched", set()).add(sc_u)
                cg_prof["sched"] = sc_u
                cg_prof.setdefault("sched_orig", None)
            elif profile_sched is not None and "sched" not in cg_prof:
                cg_prof["sched"] = (int(profile_sched[0]), int(profile_sched[1]))
            if ioprio is not None:
                cg_ev.setdefault("unchanged_ioprio", set()).add(int(ioprio))
                cg_prof["ioprio"] = int(ioprio)
                cg_prof["ioprio_orig"] = None
            if slack is not None:
                cg_ev.setdefault("unchanged_slack", set()).add(int(slack))
                cg_prof["slack"] = int(slack)
                cg_prof["slack_orig"] = None

    def _tier3_evidence_delta(
        self, baseline: dict, written: dict[str, int],
        source_tid_key: tuple[int, int] | None, profile_sched: tuple[int, int] | None,
        *, io_source_runtime: int | None = None,
    ) -> dict:
        """Use exactly the same fork rules for write-ahead and confirmed ownership."""
        delta = _new_evidence()
        src_prof: dict = {}
        if "policy" in written and "nice" in written:
            w_pol = parse_valid_int(written["policy"], min_val=0)
            w_nice = parse_valid_int(written["nice"])
            orig_pol = parse_valid_int(baseline.get("policy"), min_val=0)
            orig_nice = parse_valid_int(baseline.get("nice"))
            orig_prio = parse_valid_int(baseline.get("priority", 0), min_val=0)
            orig_flags = parse_valid_int(baseline.get("flags", 0), min_val=0)
            if (
                w_pol is not None
                and w_nice is not None
                and orig_pol is not None
                and orig_nice is not None
                and orig_prio is not None
                and orig_flags is not None
                and (orig_pol, orig_nice) != (w_pol, w_nice)
            ):
                # sched_fork() clears reset-on-fork in the child and resets
                # negative nice. Leave the direct parent's baseline intact.
                if orig_flags & SCHED_FLAG_RESET_ON_FORK:
                    orig_flags &= ~SCHED_FLAG_RESET_ON_FORK
                    orig_nice = max(0, orig_nice)
                delta["sched_map"].setdefault((w_pol, w_nice), set()).add(
                    (orig_pol, orig_nice, orig_prio, orig_flags)
                )
                src_prof["sched"] = (w_pol, w_nice)
                src_prof["sched_orig"] = (orig_pol, orig_nice, orig_prio, orig_flags)
        if "ioprio" in written:
            w_io = parse_valid_ioprio(written["ioprio"])
            orig_io = parse_valid_ioprio(baseline.get("ioprio"))
            if w_io is not None and orig_io is not None and orig_io != w_io:
                delta["ioprio_map"].setdefault(w_io, set()).add(orig_io)
                src_prof["ioprio"] = w_io
                src_prof["ioprio_orig"] = orig_io
                src_prof["io_source_runtime"] = io_source_runtime
        if "timerslack_ns" in written:
            w_sl = parse_valid_int(written["timerslack_ns"], min_val=0)
            orig_sl = parse_valid_int(baseline.get("timerslack_ns"), min_val=0)
            if w_sl is not None and orig_sl is not None and w_sl > orig_sl:
                delta["slack_map"].setdefault(w_sl, set()).add(orig_sl)
                src_prof["slack"] = w_sl
                src_prof["slack_orig"] = orig_sl

        if source_tid_key is not None and src_prof:
            if profile_sched is not None:
                src_prof.setdefault("sched", profile_sched)
            delta["source_profiles"][source_tid_key] = src_prof

        return delta

    def _record_tier3_written(
        self,
        pid: int,
        leader_start: int,
        cg_dir: str | None,
        baseline: dict,
        written: dict[str, int],
        *,
        source_tid_key: tuple[int, int] | None = None,
        profile_sched: tuple[int, int] | None = None,
        io_source_runtime: int | None = None,
    ) -> None:
        """Record provenance-linked inheritable Tier-3 evidence (R5-06, R6-09, R6-10, R7-09).

        - Never records reset-on-fork uclamp_max (R6-10).
        - Never registers unchanged attributes as daemon-created inheritance evidence (R6-09).
        - Links each written (policy, nice) tuple, ioprio, and timerslack_ns to its exact
          originating clean baseline and per-source profile (R6-09, R7-09).
        """
        if not written:
            return
        delta = self._tier3_evidence_delta(baseline, written, source_tid_key, profile_sched,
                                           io_source_runtime=io_source_runtime)
        if not _evidence_nonempty(delta):
            return

        gen_key = (pid, leader_start)
        clean_pid_base = self._update_clean_pid_baseline(pid, leader_start, baseline)
        owner_uid = parse_valid_uid(baseline.get("uid"))
        if owner_uid is None:
            owner_uid = self._resolve_tid_uid(pid)
        if owner_uid is not None:
            self._pid_owner_uid.setdefault(gen_key, owner_uid)
            if clean_pid_base.get("uid") is None:
                clean_pid_base["uid"] = owner_uid

        p_ev = self._pid_tier3_written.setdefault(gen_key, _new_evidence())
        _merge_tier3_delta(p_ev, delta)

        if cg_dir and is_isolated_app_cgroup(cg_dir):
            info = self._cg_tier3_info.setdefault(
                cg_dir,
                {"pre_tids_by_target": {}, "baseline": None, "written": _new_evidence(), "uid": owner_uid},
            )
            if info.get("uid") is None and owner_uid is not None:
                info["uid"] = owner_uid
            info["baseline"] = self._merge_clean_baseline(info.get("baseline"), clean_pid_base)
            if not isinstance(info.get("written"), dict) or "sched_map" not in info["written"]:
                info["written"] = _new_evidence()
            _merge_tier3_delta(info["written"], delta)

        # Publish newly confirmed targets together with the parent's direct
        # record. A daemon restart may occur before we reach the next worker.
        self._save_inheritance_sources(pid, leader_start)

    def _filter_ppid_evidence(
        self,
        parent_pid: int,
        parent_gen: int,
        child_pid: int,
        child_leader_start: int,
        tid: int,
        tid_start: int,
        cg_dir: str | None,
    ) -> dict:
        """Conservatively filter PPID inheritance evidence using complete pre-existing-child & birth-tick snapshots (R7-10)."""
        out = _new_evidence()
        parent_key = (parent_pid, parent_gen)
        parent_ev = self._pid_tier3_written.get(parent_key)
        if not _evidence_nonempty(parent_ev):
            return out
        ppid_map = self._pid_pre_target_ppid.get(parent_key) or {}
        parent_excl = self._pid_pre_target_tids.get(parent_key) or {}
        cg_excl = self._cg_tier3_info.get(cg_dir, {}).get("pre_tids_by_target", {}) if cg_dir else {}
        parent_cg = read_proc_cgroup_path(parent_pid, proc_root=self.proc_root, cgroup_root=self.cgroup_root)
        parent_cg_excl = self._cg_tier3_info.get(parent_cg, {}).get("pre_tids_by_target", {}) if parent_cg else {}
        tid_key = (tid, tid_start)
        child_key = (child_pid, child_leader_start)

        def _ppid_target_allowed(tkey: tuple) -> bool:
            pinfo = ppid_map.get(tkey)
            if not isinstance(pinfo, dict) or not pinfo.get("complete"):
                return False
            pre_children = pinfo.get("pre_children") or ()
            if child_key in pre_children or tid_key in pre_children:
                return False
            p_start = pinfo.get("parent_start")
            if p_start is None or child_leader_start <= p_start or tid_start <= p_start:
                return False
            max_pre = pinfo.get("max_pre_start")
            if max_pre is not None and (child_leader_start <= max_pre or tid_start <= max_pre):
                return False
            up_ticks = pinfo.get("uptime_ticks")
            if up_ticks is not None and (child_leader_start <= up_ticks or tid_start <= up_ticks):
                return False
            if tid_key in parent_excl.get(tkey, ()):
                return False
            if tid_key in cg_excl.get(tkey, ()) or tid_key in parent_cg_excl.get(tkey, ()):
                return False
            return True

        assert parent_ev is not None
        for (wp, wn), s in (parent_ev.get("sched_map") or {}).items():
            if s and _ppid_target_allowed(("sched", wp, wn)):
                out["sched_map"][(wp, wn)] = set(s)
        for w_io, s in (parent_ev.get("ioprio_map") or {}).items():
            if s and _ppid_target_allowed(("ioprio", w_io)):
                out["ioprio_map"][w_io] = set(s)
        for w_sl, s in (parent_ev.get("slack_map") or {}).items():
            if s and _ppid_target_allowed(("timerslack_ns", w_sl)):
                out["slack_map"][w_sl] = set(s)
        out["unchanged_sched"].update(parent_ev.get("unchanged_sched") or ())
        out["unchanged_ioprio"].update(parent_ev.get("unchanged_ioprio") or ())
        out["unchanged_slack"].update(parent_ev.get("unchanged_slack") or ())
        for pk, pv in (parent_ev.get("source_profiles") or {}).items():
            if isinstance(pv, dict):
                out["source_profiles"][pk] = dict(pv)
        return out

    def _find_inherited_tier3_source(
        self,
        pid: int,
        tid: int,
        leader_start: int,
        tid_start: int,
        cg_dir: str | None,
        *,
        snapshot_pid_ev: dict | None = None,
        snapshot_cg_ev: dict | None = None,
        snapshot_pid_excl: dict[tuple, set[tuple[int, int]]] | None = None,
        snapshot_cg_excl: dict[tuple, set[tuple[int, int]]] | None = None,
        use_snapshot_only: bool = False,
    ) -> dict | None:
        """Identify provenance-linked inherited evidence for a newly spawned sibling/child (R5-06, R6-09, R6-10, R7-07, R7-08, R7-10)."""
        gen_key = (pid, leader_start)
        tid_key = (tid, tid_start)

        if use_snapshot_only:
            pid_ev_raw = _copy_evidence(snapshot_pid_ev)
            pid_excl = snapshot_pid_excl if snapshot_pid_excl is not None else self._pid_pre_target_tids.get(gen_key, {})
        else:
            pid_ev_raw = _merge_evidence(_copy_evidence(self._pid_tier3_written.get(gen_key)), snapshot_pid_ev)
            pid_excl = self._pid_pre_target_tids.get(gen_key, {})

        pid_filtered = _filter_evidence_for_tid(pid_ev_raw, tid_key, pid_excl)
        nice_changes = _policy_only_nice_changes(pid_ev_raw)
        pid_filtered = _with_policy_only_io(pid_filtered)
        for source, higher in nice_changes.items():
            if (SCHED_BATCH, source) in pid_filtered["sched_map"]:
                for nice in higher:
                    pid_filtered["sched_map"][(SCHED_BATCH, nice)] = {(SCHED_NORMAL, nice, 0, 0)}
        pid_filtered = self._strip_relinquished_evidence(tid_key, pid_filtered)
        if _evidence_nonempty(pid_filtered):
            # A new thread of a known process inherits from that process.
            # Other window owners in the same scope are unrelated origins.
            return pid_filtered

        cg_filtered = _new_evidence()
        if cg_dir and cg_dir in self._cg_tier3_info:
            info = self._cg_tier3_info[cg_dir]
            if use_snapshot_only:
                cg_ev_raw = _copy_evidence(snapshot_cg_ev)
                cg_excl = snapshot_cg_excl if snapshot_cg_excl is not None else info.get("pre_tids_by_target", {})
            else:
                cg_ev_raw = _merge_evidence(_copy_evidence(info.get("written")), snapshot_cg_ev)
                cg_excl = info.get("pre_tids_by_target", {})
            # A process already present when a different PID was demoted
            # cannot pass that PID's change on to its future threads.
            cg_filtered = _filter_evidence_for_tid(cg_ev_raw, gen_key, cg_excl)
            cg_filtered = _filter_evidence_for_tid(cg_filtered, tid_key, cg_excl)
            cg_filtered = self._strip_relinquished_evidence(tid_key, cg_filtered)

        if _evidence_nonempty(cg_filtered):
            return cg_filtered

        ppid = read_proc_ppid(pid, proc_root=self.proc_root)
        if ppid is not None and ppid != pid:
            parent_gen = self._pid_generation.get(ppid)
            if parent_gen is not None and _evidence_nonempty(self._pid_tier3_written.get((ppid, parent_gen))):
                ppid_ev = self._filter_ppid_evidence(
                    ppid, parent_gen, pid, leader_start, tid, tid_start, cg_dir
                )
                ppid_ev = self._strip_relinquished_evidence(tid_key, ppid_ev)
                if _evidence_nonempty(ppid_ev):
                    return ppid_ev

        return None

    def _revalidate_thread_before_mutation(
        self,
        pid: int,
        tid: int,
        leader_start: int,
        tid_start: int,
        *,
        expected_uid: int | None,
        expected_attr: SchedAttr | None = None,
        require_unprotected: bool = True,
        check_sched_unchanged: bool = False,
        check_umin: int | None = None,
        check_umax: int | None = None,
        check_ioprio: int | None = None,
        check_timerslack: int | None = None,
    ) -> tuple[str, SchedAttr | None]:
        """Revalidate leader/target generation, UID, and live scheduler eligibility AFTER persistence flush (R7-01).

        Returns ('ok', fresh_attr), ('gone', None), ('mismatch', None), or ('error', None).
        """
        ls_st, cur_ls = inspect_proc_starttime(pid, proc_root=self.proc_root)
        if ls_st == PROC_STATUS_GONE:
            return "gone", None
        if ls_st != PROC_STATUS_OK or cur_ls is None:
            return "error", None
        if cur_ls != leader_start:
            return "mismatch", None

        if tid != pid:
            ts_st, cur_ts = inspect_proc_starttime(tid, proc_root=self.proc_root)
            if ts_st == PROC_STATUS_GONE:
                return "gone", None
            if ts_st != PROC_STATUS_OK or cur_ts is None:
                return "error", None
            if cur_ts != tid_start:
                return "mismatch", None
        elif cur_ls != tid_start:
            return "mismatch", None

        uid_res = inspect_pid_uid_access(tid, expected_uid, proc_root=self.proc_root)
        if uid_res == UID_CHECK_GONE:
            return "gone", None
        if uid_res == UID_CHECK_ERROR:
            return "error", None
        if uid_res != UID_CHECK_MATCH:
            return "mismatch", None

        try:
            fresh_attr = self.syscalls.sched_getattr(tid)
        except OSError as exc:
            if exc.errno == errno.ESRCH:
                return "gone", None
            return "error", None

        if require_unprotected and fresh_attr.sched_policy in PROTECTED_POLICIES:
            return "mismatch", None
        if check_sched_unchanged and expected_attr is not None:
            if (
                int(fresh_attr.sched_policy) != int(expected_attr.sched_policy)
                or int(fresh_attr.sched_nice) != int(expected_attr.sched_nice)
                or int(fresh_attr.sched_priority) != int(expected_attr.sched_priority)
                or int(fresh_attr.sched_runtime) != int(expected_attr.sched_runtime)
                or (fresh_attr.sched_flags ^ expected_attr.sched_flags) & SCHED_FLAG_RESET_ON_FORK
            ):
                return "mismatch", None
        if check_umin is not None and int(fresh_attr.sched_util_min) != int(check_umin):
            return "mismatch", None
        if check_umax is not None and int(fresh_attr.sched_util_max) != int(check_umax):
            return "mismatch", None

        if check_ioprio is not None:
            try:
                raw_io = self.syscalls.ioprio_get(tid, who=IOPRIO_WHO_PROCESS)
            except OSError as exc:
                if exc.errno == errno.ESRCH:
                    return "gone", None
                return "error", None
            live_io = parse_valid_ioprio(raw_io)
            if live_io is None:
                return "error", None
            if live_io != int(check_ioprio):
                return "mismatch", None

        if check_timerslack is not None:
            sl_st, live_sl = inspect_proc_timerslack_ns(tid, proc_root=self.proc_root)
            if sl_st == PROC_STATUS_GONE:
                re_st, re_ts = inspect_proc_starttime(tid, proc_root=self.proc_root)
                if re_st == PROC_STATUS_GONE:
                    return "gone", None
                if re_st == PROC_STATUS_OK and re_ts != tid_start:
                    return "mismatch", None
                return "error", None
            if sl_st != PROC_STATUS_OK or live_sl is None:
                return "error", None
            if int(live_sl) != int(check_timerslack):
                return "mismatch", None

        return "ok", fresh_attr

    def _fallback_sched_attr(
        self, pid: int, tid: int, leader_start: int, starttime: int, expected: SchedAttr, tid_uid: int | None
    ) -> SchedAttr | None:
        """Recheck identity and scheduler after a failed write or persistence barrier.

        A clamp may have changed, so plan restoration against the new snapshot.
        A changed policy, generation or UID ends this pass for the thread.
        """
        status, fresh = self._revalidate_thread_before_mutation(
            pid, tid, leader_start, starttime,
            expected_uid=tid_uid,
            expected_attr=expected,
            check_sched_unchanged=True,
        )
        if status == "gone":
            self.state.forget_thread(tid)
        return fresh if status == "ok" else None

    @staticmethod
    def _can_safely_uclamp_thread(cur_attr: SchedAttr, saved: dict | None = None) -> bool:
        """Use the cgroup alone unless the application already resets on fork.

        Enabling this flag would reset custom fair slices and both clamps in
        children, including ones set between passes. It would also prevent
        ordinary applications from updating their scheduler with flags=0.
        """
        return (
            cur_attr.sched_policy not in PROTECTED_POLICIES
            and bool(cur_attr.sched_flags & SCHED_FLAG_RESET_ON_FORK)
            and (
                saved is None
                or bool((parse_valid_int(saved.get("flags")) or 0) & SCHED_FLAG_RESET_ON_FORK)
            )
        )

    @staticmethod
    def _build_uclamp_only_attr(
        cur_attr: SchedAttr,
        *,
        uclamp_min: int | None,
        uclamp_max: int | None,
    ) -> SchedAttr:
        """Build a non-inheritable SchedAttr changing ONLY uclamp while preserving live policy/nice.

        Marks _clamp_only=True so LinuxSyscallOps EOPNOTSUPP fallback cannot apply RESET_ON_FORK
        as a sole unintended mutation (R7-17).
        """
        attr = SchedAttr()
        attr.sched_policy = int(cur_attr.sched_policy)
        attr.sched_nice = int(cur_attr.sched_nice)
        attr.sched_priority = int(cur_attr.sched_priority)
        # Preserve both the live reset flag and the fair scheduling slice.
        flags = SCHED_FLAG_KEEP_ALL | SCHED_FLAG_RESET_ON_FORK
        if uclamp_min is not None:
            flags |= SCHED_FLAG_UTIL_CLAMP_MIN
            attr.sched_util_min = uclamp_min
        if uclamp_max is not None:
            flags |= SCHED_FLAG_UTIL_CLAMP_MAX
            attr.sched_util_max = uclamp_max
        attr.sched_flags = flags
        attr._clamp_only = True
        return attr

    def _sync_relinquished_sched_baseline(
        self,
        tid: int,
        entry: dict,
        cur_attr: SchedAttr,
        *,
        include_flags: bool,
    ) -> None:
        """Refresh saved sched baseline and mark generation relinquished after independent app change (R7-08)."""
        self._mark_attr_relinquished(tid, parse_valid_int(entry.get("starttime"), min_val=0), OWNED_SCHED)
        # The input snapshot predates any single-field release during promotion.
        baseline = retained_fair_baseline(entry, cur_attr) or (cur_attr.sched_policy, cur_attr.sched_nice)
        updates: dict[str, int] = {
            "policy": baseline[0],
            "nice": baseline[1],
            "priority": int(cur_attr.sched_priority),
        }
        if include_flags:
            updates["flags"] = int(cur_attr.sched_flags) & SCHED_FLAG_RESET_ON_FORK
        self.state.refresh_thread_baseline(tid, **updates)
        pid_val = parse_valid_int(entry.get("pid"), min_val=1)
        pid_start = parse_valid_int(entry.get("pid_starttime"), min_val=0)
        if pid_start is None and pid_val is not None:
            pid_start = self._pid_generation.get(pid_val)
        self._refresh_clean_pid_baseline_fields(pid_val, pid_start, tid, updates)

    def _restore_owned_ioprio(self, tid: int, entry: dict) -> str:
        """Restore daemon-owned ioprio iff live value still matches daemon's write.

        Returns 'ok', 'gone', or 'error'. Preserves malformed/incomplete records and app changes.
        """
        orig_ioprio = parse_valid_ioprio(entry.get("ioprio"))
        exp_ioprios, exp_io_bad = inspect_expected_written_values(entry, "ioprio")
        if orig_ioprio is None or exp_io_bad:
            return "error"
        if exp_ioprios:
            try:
                raw_cur_ioprio = self.syscalls.ioprio_get(tid, who=IOPRIO_WHO_PROCESS)
            except OSError as exc:
                if exc.errno == errno.ESRCH:
                    return "gone"
                return "error"
            cur_ioprio = parse_valid_ioprio(raw_cur_ioprio)
            if cur_ioprio is None:
                # Invalid live ioprio encoding: treat as indeterminate inspection error (R5-16)!
                return "error"
            if cur_ioprio not in exp_ioprios:
                # App independently changed its I/O priority: preserve, refresh baseline, & record relinquishment (R7-08)!
                self._mark_attr_relinquished(tid, parse_valid_int(entry.get("starttime"), min_val=0), OWNED_IOPRIO)
                self.state.clear_thread_owned(tid, (OWNED_IOPRIO,), ("ioprio",))
                self.state.refresh_thread_baseline(tid, ioprio=cur_ioprio)
                pid_val = parse_valid_int(entry.get("pid"), min_val=1)
                pid_start = parse_valid_int(entry.get("pid_starttime"), min_val=0)
                if pid_start is None and pid_val is not None:
                    pid_start = self._pid_generation.get(pid_val)
                self._refresh_clean_pid_baseline_fields(pid_val, pid_start, tid, {"ioprio": cur_ioprio})
                return "ok"
        try:
            self.syscalls.ioprio_set(tid, orig_ioprio, who=IOPRIO_WHO_PROCESS)
        except OSError as exc:
            if exc.errno == errno.ESRCH:
                return "gone"
            return "error"
        self.state.clear_thread_owned(tid, (OWNED_IOPRIO,), ("ioprio",))
        return "ok"

    def _restore_owned_timerslack(self, tid: int, entry: dict) -> str:
        """Restore daemon-owned timerslack_ns iff live value still matches confirmed/pending write.

        Returns 'ok', 'gone', 'reused', or 'error'. Preserves malformed records, app changes,
        and retains ownership on indeterminate timerslack inspection failures.
        """
        orig_slack = parse_valid_int(entry.get("timerslack_ns"), min_val=0)
        exp_slacks, exp_slack_bad = inspect_expected_written_values(entry, "timerslack_ns")
        if orig_slack is None or exp_slack_bad:
            return "error"
        saved_start = parse_valid_int(entry.get("starttime"), min_val=0)
        if exp_slacks:
            ts_status, cur_slack = inspect_proc_timerslack_ns(tid, proc_root=self.proc_root)
            if ts_status == PROC_STATUS_GONE:
                st_status, recheck = inspect_proc_starttime(tid, proc_root=self.proc_root)
                if st_status == PROC_STATUS_GONE:
                    return "gone"
                if st_status == PROC_STATUS_OK and saved_start is not None and recheck != saved_start:
                    return "reused"
                return "error"
            if ts_status != PROC_STATUS_OK or cur_slack is None:
                return "error"
            if cur_slack not in exp_slacks:
                # Thread modified its own timer slack away from daemon-written/pending value; preserve & mark relinquished (R7-08)!
                self._mark_attr_relinquished(tid, saved_start, OWNED_TIMERSLACK)
                self.state.clear_thread_owned(tid, (OWNED_TIMERSLACK,), ("timerslack_ns",))
                self.state.refresh_thread_baseline(tid, timerslack_ns=int(cur_slack))
                pid_val = parse_valid_int(entry.get("pid"), min_val=1)
                pid_start = parse_valid_int(entry.get("pid_starttime"), min_val=0)
                if pid_start is None and pid_val is not None:
                    pid_start = self._pid_generation.get(pid_val)
                self._refresh_clean_pid_baseline_fields(
                    pid_val, pid_start, tid, {"timerslack_ns": int(cur_slack)}
                )
                return "ok"
        if write_proc_timerslack_ns(tid, orig_slack, proc_root=self.proc_root):
            self.state.clear_thread_owned(tid, (OWNED_TIMERSLACK,), ("timerslack_ns",))
            return "ok"
        st_status, recheck = inspect_proc_starttime(tid, proc_root=self.proc_root)
        if st_status == PROC_STATUS_GONE:
            return "gone"
        if st_status == PROC_STATUS_OK and saved_start is not None and recheck != saved_start:
            return "reused"
        return "error"

    def _restore_thread_entry(self, tid: int, entry: dict) -> bool:
        """Restore all daemon-owned attributes for a recorded thread. Retains entry on error/indeterminate stat."""
        st_status, cur_start = inspect_proc_starttime(tid, proc_root=self.proc_root)
        if st_status == PROC_STATUS_GONE:
            self.state.forget_thread(tid)
            return True
        if st_status != PROC_STATUS_OK or cur_start is None:
            return False
        saved_start = parse_valid_int(entry.get("starttime"), min_val=0)
        if saved_start is None:
            return False
        if cur_start != saved_start:
            self.state.forget_thread(tid)
            return True

        # Restore against the thread's recorded acquisition UID independently of active session UID (R5-07, R7-22)!
        rec_uid = parse_valid_uid(entry.get("uid"))
        expected_uid = rec_uid if rec_uid is not None else self._current_session_uid
        uid_res = inspect_pid_uid_access(tid, expected_uid, proc_root=self.proc_root)
        if uid_res == UID_CHECK_ERROR:
            return False
        if uid_res in (UID_CHECK_GONE, UID_CHECK_MISMATCH):
            self.state.forget_thread(tid)
            return True

        owned = thread_owned_attrs(entry)
        if not owned:
            self.state.forget_thread(tid)
            return True

        all_ok = True

        has_uclamp_owned = bool(owned & UCLAMP_OWNED_ATTRS)
        want_sched_block = (
            OWNED_SCHED in owned
            or OWNED_RESET_ON_FORK in owned
            or (has_uclamp_owned and self.syscalls.uclamp_supported)
        )
        if want_sched_block:
            try:
                cur_attr = self.syscalls.sched_getattr(tid)
            except OSError as exc:
                if exc.errno == errno.ESRCH:
                    self.state.forget_thread(tid)
                    return True
                all_ok = False
            else:
                status, released, pruned, sched_relinq, _err = execute_selective_sched_restore(
                    tid,
                    entry,
                    cur_attr,
                    owned,
                    self.syscalls,
                    proc_root=self.proc_root,
                    release=self._scheduler_release,
                    include_uclamp=self.syscalls.uclamp_supported,
                )
                if status == "gone":
                    self.state.forget_thread(tid)
                    return True
                if status == "ok":
                    if sched_relinq:
                        self._sync_relinquished_sched_baseline(tid, entry, cur_attr, include_flags=True)
                    self.state.clear_thread_owned(tid, released, pruned)
                elif status == "partial":
                    # Scheduler/reset restored independently; retain ONLY unresolved clamp ownership (R6-01, R7-03)!
                    if sched_relinq:
                        self._sync_relinquished_sched_baseline(tid, entry, cur_attr, include_flags=False)
                    self.state.clear_thread_owned(tid, released, pruned)
                    all_ok = False
                else:
                    all_ok = False
        if has_uclamp_owned and not self.syscalls.uclamp_supported:
            rem_owned = thread_owned_attrs(entry)
            prune_uc = ("uclamp_min", "uclamp_max")
            if OWNED_SCHED not in rem_owned and OWNED_RESET_ON_FORK not in rem_owned:
                prune_uc = ("flags", "uclamp_min", "uclamp_max")
            self.state.clear_thread_owned(tid, UCLAMP_OWNED_ATTRS, prune_uc)

        if OWNED_IOPRIO in owned:
            ioprio_status = self._restore_owned_ioprio(tid, entry)
            if ioprio_status == "gone":
                self.state.forget_thread(tid)
                return True
            if ioprio_status != "ok":
                all_ok = False

        if OWNED_TIMERSLACK in owned:
            slack_status = self._restore_owned_timerslack(tid, entry)
            if slack_status in ("gone", "reused"):
                self.state.forget_thread(tid)
                return True
            if slack_status != "ok":
                all_ok = False

        if all_ok and not thread_owned_attrs(entry):
            self.state.forget_thread(tid)
        return all_ok

    def _restore_exact_inherited_tid(
        self,
        tid: int,
        pid: int,
        leader_start: int | None,
        tid_start: int,
        cur_attr: SchedAttr | None,
        evidence: dict,
        *,
        owner_uid: int | None = None,
    ) -> bool:
        """Reconcile each inherited attribute independently with atomic staging of failed_ev + matches (R5-05, R6-05, R7-04, R7-09)."""
        tid_key = (tid, tid_start)
        ev = self._strip_relinquished_evidence(tid_key, evidence)
        pending = self._pending_inherited_tids.get(tid_key)
        if pending is not None and evidence is not pending[2]:
            # A PID pass may already have narrowed a pending rule against
            # the pre-restore scheduler. Never replace it with broader
            # cgroup evidence evaluated against the restored scheduler.
            for field in ("sched_map", "ioprio_map", "slack_map"):
                if pending[2][field]:
                    ev[field].clear()
        if not _evidence_nonempty(ev):
            return True

        matching_owned: list[str] = []
        matching_written: dict[str, int] = {}
        matching_base: dict = {}
        failed_ev = _new_evidence()
        clean_keys: list[str] = []

        eff_uid = parse_valid_uid(owner_uid)
        if eff_uid is None:
            eff_uid = self._resolve_tid_uid(tid)

        cur_sched: tuple[int, int] | None = (
            (int(cur_attr.sched_policy), int(cur_attr.sched_nice)) if cur_attr is not None else None
        )
        if cur_sched is not None:
            # A previous attempt may have retained the entire unresolved set.
            # Replace it atomically with this attempt's narrowed rules below.
            for field, attr in (("ioprio_map", "ioprio"), ("slack_map", "timerslack_ns")):
                if ev[field]:
                    self._clear_pending_inherited_keys(tid, tid_start, (attr,))
            _narrow_inheritance(ev, cur_sched)

        if ev["sched_map"]:
            if cur_attr is None:
                for k, s in ev["sched_map"].items():
                    failed_ev["sched_map"][k] = set(s)
            elif cur_attr.sched_policy in PROTECTED_POLICIES:
                clean_keys.extend(("policy", "nice", "sched_rules"))
            else:
                orig_sched = _lookup_inherited_sched(ev, int(cur_attr.sched_policy), int(cur_attr.sched_nice))
                if orig_sched is not None:
                    op, on, opr, ofl = orig_sched
                    matching_owned.append(OWNED_SCHED)
                    matching_written["policy"] = int(cur_attr.sched_policy)
                    matching_written["nice"] = int(cur_attr.sched_nice)
                    matching_base.update({"policy": op, "nice": on, "priority": opr, "flags": ofl})
                else:
                    clean_keys.extend(("policy", "nice", "sched_rules"))

        if ev["ioprio_map"]:
            try:
                raw_cur_ioprio = self.syscalls.ioprio_get(tid, who=IOPRIO_WHO_PROCESS)
            except OSError as exc:
                if exc.errno == errno.ESRCH:
                    self._forget_pending_inherited_key(tid_key)
                    return True
                for k, s in ev["ioprio_map"].items():
                    failed_ev["ioprio_map"][k] = set(s)
            else:
                cur_ioprio = parse_valid_ioprio(raw_cur_ioprio)
                if cur_ioprio is None:
                    for k, s in ev["ioprio_map"].items():
                        failed_ev["ioprio_map"][k] = set(s)
                else:
                    orig_io = _lookup_inherited_ioprio(ev, cur_ioprio, cur_sched=cur_sched)
                    if orig_io is not None:
                        matching_owned.append(OWNED_IOPRIO)
                        matching_written["ioprio"] = cur_ioprio
                        matching_base["ioprio"] = orig_io
                    elif (
                        cur_attr is None
                        and cur_ioprio in ev["ioprio_map"]
                        and bool(ev.get("source_profiles"))
                        and any(
                            isinstance(p, dict) and p.get("ioprio") == cur_ioprio and p.get("ioprio_orig") is not None
                            for p in ev["source_profiles"].values()
                        )
                    ):
                        # Wait for sched_getattr to disambiguate competing origins (R7-09).
                        for k, s in ev["ioprio_map"].items():
                            failed_ev["ioprio_map"][k] = set(s)
                    else:
                        clean_keys.extend(("ioprio", "ioprio_rules"))

        if ev["slack_map"]:
            ts_status, cur_slack = inspect_proc_timerslack_ns(tid, proc_root=self.proc_root)
            if ts_status == PROC_STATUS_GONE:
                recheck_status, recheck_start = inspect_proc_starttime(tid, proc_root=self.proc_root)
                if recheck_status == PROC_STATUS_GONE or (
                    recheck_status == PROC_STATUS_OK and recheck_start != tid_start
                ):
                    self._forget_pending_inherited_key(tid_key)
                    return True
                for k, s in ev["slack_map"].items():
                    failed_ev["slack_map"][k] = set(s)
            elif ts_status != PROC_STATUS_OK or cur_slack is None:
                for k, s in ev["slack_map"].items():
                    failed_ev["slack_map"][k] = set(s)
            else:
                orig_sl = _lookup_inherited_slack(ev, int(cur_slack), cur_sched=cur_sched)
                if orig_sl is not None:
                    matching_owned.append(OWNED_TIMERSLACK)
                    matching_written["timerslack_ns"] = int(cur_slack)
                    matching_base["timerslack_ns"] = orig_sl
                elif (
                    cur_attr is None
                    and int(cur_slack) in ev["slack_map"]
                    and bool(ev.get("source_profiles"))
                    and any(
                        isinstance(p, dict) and p.get("slack") == int(cur_slack) and p.get("slack_orig") is not None
                        for p in ev["source_profiles"].values()
                    )
                ):
                    for k, s in ev["slack_map"].items():
                        failed_ev["slack_map"][k] = set(s)
                else:
                    clean_keys.extend(("timerslack_ns", "timerslack_rules"))

        # Preserve competing-origin / source_profiles metadata inside failed_ev when retaining for retry.
        if _evidence_nonempty(failed_ev):
            failed_ev["unchanged_sched"].update(ev.get("unchanged_sched") or ())
            failed_ev["unchanged_ioprio"].update(ev.get("unchanged_ioprio") or ())
            failed_ev["unchanged_slack"].update(ev.get("unchanged_slack") or ())
            for pk, pv in (ev.get("source_profiles") or {}).items():
                if isinstance(pv, dict):
                    failed_ev["source_profiles"][pk] = dict(pv)

        # R7-04: Stage BOTH matching_owned (in state.threads) AND failed_ev (in state.pending_inherited)
        # and flush BOTH sections atomically BEFORE executing ANY readable restoration syscall!
        had_existing_thread = str(tid) in self.state.threads
        prev_thread_copy = (
            {
                fk: (dict(fv) if isinstance(fv, dict) else list(fv) if isinstance(fv, list) else fv)
                for fk, fv in self.state.threads[str(tid)].items()
            }
            if had_existing_thread
            else None
        )

        if matching_owned:
            self.state.record_thread_from_baseline(
                tid,
                pid,
                tid_start,
                matching_base,
                pid_starttime=leader_start,
                uid=eff_uid,
                owned=matching_owned,
                written=matching_written,
            )

        if _evidence_nonempty(failed_ev):
            self._record_pending_inherited(
                pid,
                tid,
                tid_start,
                None,
                failed_ev,
                pid_starttime=leader_start,
                uid=eff_uid,
                flush=False,
            )

        # Remove ONLY confirmed non-matching keys (and keys that are about to be durably staged in state.threads,
        # never removing any key still in failed_ev!).
        pending_clear_now: list[str] = []
        for ck in clean_keys:
            if ck in ("policy", "nice", "sched_rules") and failed_ev["sched_map"]:
                continue
            if ck in ("ioprio", "ioprio_rules") and failed_ev["ioprio_map"]:
                continue
            if ck in ("timerslack_ns", "timerslack_rules") and failed_ev["slack_map"]:
                continue
            pending_clear_now.append(ck)
        if matching_owned:
            if OWNED_SCHED in matching_owned and not failed_ev["sched_map"]:
                pending_clear_now.extend(("policy", "nice", "sched_rules"))
            if OWNED_IOPRIO in matching_owned and not failed_ev["ioprio_map"]:
                pending_clear_now.extend(("ioprio", "ioprio_rules"))
            if OWNED_TIMERSLACK in matching_owned and not failed_ev["slack_map"]:
                pending_clear_now.extend(("timerslack_ns", "timerslack_rules"))

        if matching_owned or _evidence_nonempty(failed_ev):
            if pending_clear_now:
                self._clear_pending_inherited_keys(tid, tid_start, pending_clear_now)
            if not self._persist_before_mutation():
                # Atomic pre-mutation flush failed: restore prior thread entry and keep ALL unresolved
                # evidence (matching + failed) staged in pending_inherited without calling any syscall!
                if had_existing_thread and prev_thread_copy is not None:
                    self.state.threads[str(tid)] = prev_thread_copy
                else:
                    self.state.forget_thread(tid)
                rollback_ev = _copy_evidence(failed_ev)
                if OWNED_SCHED in matching_owned:
                    rollback_ev["sched_map"].setdefault(
                        (matching_written["policy"], matching_written["nice"]), set()
                    ).add((matching_base["policy"], matching_base["nice"], matching_base["priority"], matching_base["flags"]))
                if OWNED_IOPRIO in matching_owned:
                    rollback_ev["ioprio_map"].setdefault(matching_written["ioprio"], set()).add(matching_base["ioprio"])
                if OWNED_TIMERSLACK in matching_owned:
                    rollback_ev["slack_map"].setdefault(matching_written["timerslack_ns"], set()).add(matching_base["timerslack_ns"])
                if _evidence_nonempty(rollback_ev):
                    self._record_pending_inherited(
                        pid,
                        tid,
                        tid_start,
                        None,
                        rollback_ev,
                        pid_starttime=leader_start,
                        uid=eff_uid,
                        flush=False,
                    )
                self.state.dirty = True
                self._pending_restore_pids.add(pid)
                return False

            restore_ok = True
            if matching_owned:
                entry = self.state.threads.get(str(tid))
                if entry is not None:
                    if not self._restore_thread_entry(tid, entry):
                        restore_ok = False
            if _evidence_nonempty(failed_ev):
                return False
            return restore_ok

        if pending_clear_now:
            self._clear_pending_inherited_keys(tid, tid_start, pending_clear_now)
        return True

    def _inheritance_source(self, pid: int, leader_start: int, ev: dict | None) -> dict | None:
        """Keep the unambiguous child rules, including scheduler-specific alternatives."""
        key = (pid, leader_start)
        uid = self._pid_owner_uid.get(key)
        if not _evidence_nonempty(ev) or uid is None:
            return None
        exclusions = self._pid_pre_target_tids.get(key, {})
        targets: list[dict] = []
        # At and above this nice value an existing BATCH source can
        # produce the same worker as a policy-only demotion. I/O can
        # still be restored if all possible origins agree on its value.
        ambiguous_batch = max(min(_policy_only_sources(ev), default=20), _first_existing_batch(ev))

        def add(kind: str, target: tuple, rule: dict, sched=None, *, restore_only: bool = False,
                higher_nice: list[int] | None = None) -> None:
            if target not in exclusions:
                return
            excluded = exclusions[target] | {
                gen for gen, attrs in self._relinquished_attrs.items() if target[0] in attrs
            }
            targets.append({"kind": kind, "rule": rule, "sched": list(sched) if sched else None,
                            "excluded": [list(gen) for gen in sorted(excluded)]})
            if restore_only:
                targets[-1]["restore_only"] = True
            if higher_nice:
                targets[-1]["higher_nice"] = higher_nice
            if kind == "ioprio_rules" and sched is not None and (
                (sched[0] == SCHED_NORMAL and sched[1] < 10)
                or (sched[0] == SCHED_BATCH and sched[1] >= ambiguous_batch)
            ):
                # Require a matching fork even when no scheduler change
                # can be reversed, including the older-kernel fallback.
                sources = [
                    [tid, start, sched[1], profile["io_source_runtime"]]
                    for (tid, start), profile in ev["source_profiles"].items()
                    if profile.get("io_source_runtime") is not None
                    and sched in _io_source_schedulers(profile, False)
                    and profile.get("ioprio") == rule["written_ioprio"]
                    and profile.get("ioprio_orig") == rule["ioprio"]
                ]
                if sources:
                    targets[-1]["io_only_sources"] = sources

        for wp, wn in sorted(ev["sched_map"]):
            original = _lookup_inherited_sched(ev, wp, wn)
            if original:
                op, on, priority, flags = original
                add("sched_rules", ("sched", wp, wn),
                    dict(written_policy=wp, written_nice=wn, policy=op, nice=on, priority=priority, flags=flags))
        # Use the original policy-only target's exclusions even when the
        # worker (or its parent) has since chosen a larger nice value.
        nice_changes = _policy_only_nice_changes(ev)
        for wn, higher in sorted(nice_changes.items()):
            add("sched_rules", ("sched", SCHED_BATCH, wn),
                dict(written_policy=SCHED_BATCH, written_nice=wn, policy=SCHED_NORMAL,
                     nice=wn, priority=0, flags=0), higher_nice=higher)
        ev = _with_policy_only_io(ev)
        profiles = ev["source_profiles"].values()
        independent_io = ambiguous_batch < 20 or any(
            p.get("io_source_runtime") is not None and p["sched"][0] == SCHED_NORMAL for p in profiles
        )
        for attr, field, kind, lookup, schedulers in (
            ("ioprio", "ioprio_map", "ioprio_rules", _lookup_inherited_ioprio, _io_source_schedulers),
            ("timerslack_ns", "slack_map", "timerslack_rules", _lookup_inherited_slack, _source_schedulers),
        ):
            for written in sorted(ev[field]):
                # An I/O-only source requires an exact child match even
                # when other sources share its I/O baseline.
                if (kind == "ioprio_rules" and independent_io) or lookup(ev, written) is None:
                    scheds = sorted({sc for p in profiles for sc in schedulers(p, True)})
                else:
                    scheds = [None]
                for sched in scheds:
                    original = lookup(ev, written, cur_sched=sched)
                    restore_only = original is None
                    if restore_only:
                        original = lookup(ev, written, cur_sched=sched, restoring=True)
                    if original is not None:
                        add(kind, (attr, written), {"written_" + attr: written, attr: original},
                            sched, restore_only=restore_only)
        return {"uid": uid, "pid_starttime": leader_start, "targets": targets}

    def _snapshot_competing_origins(
        self, pid: int, leader_start: int, cg_dir: str | None,
        source: tuple[int, int], target: tuple, before: set[tuple[int, int]],
    ) -> bool:
        """Inspect existing workers before publishing the first rule for this target."""
        for tid, start in sorted(before - {source}):
            status = inspect_pid_uid_access(tid, self._current_session_uid, proc_root=self.proc_root)
            if status == UID_CHECK_ERROR:
                return False
            if status != UID_CHECK_MATCH:
                continue
            try:
                attr = self.syscalls.sched_getattr(tid)
                profile = _fork_sched_tuple(attr.sched_policy, attr.sched_nice, attr.sched_flags)
                if target[0] == OWNED_SCHED:
                    if profile != target[1:]:
                        continue
                    values = {"sched_unchanged": profile}
                elif target[0] == OWNED_IOPRIO:
                    io = parse_valid_ioprio(self.syscalls.ioprio_get(tid, who=IOPRIO_WHO_PROCESS))
                    if io is None:
                        return False
                    if io != target[1]:
                        continue
                    values = {"ioprio": io}
                else:
                    status, slack = inspect_proc_timerslack_ns(tid, proc_root=self.proc_root)
                    if status != PROC_STATUS_OK:
                        return False
                    if slack != target[1]:
                        continue
                    values = {"slack": slack}
            except OSError as exc:
                if exc.errno == errno.ESRCH:
                    continue
                return False
            if inspect_proc_starttime(tid, self.proc_root) != (PROC_STATUS_OK, start):
                return False
            self._record_unchanged_tier3_attr(
                pid, leader_start, cg_dir, (tid, start), profile_sched=profile, **values
            )
        return True

    def _persist_inheritable_write(
        self, pid: int, leader_start: int, cg_dir: str | None, tid_key: tuple[int, int],
        target: tuple, saved: dict, sched: tuple[int, int],
        *, io_source_runtime: int | None = None,
    ) -> bool:
        """Stage sibling rules in the same atomic write as the parent mutation.

        Recovery matches each new worker independently. A source can exit or
        change priority after a fork, so its current value cannot establish
        whether its worker needs restoration. Refresh exclusions if the
        flush itself saw new TIDs.
        """
        key = (pid, leader_start)
        written = ({"policy": target[1], "nice": target[2]} if target[0] == OWNED_SCHED
                   else {target[0]: target[1]})
        delta = self._tier3_evidence_delta(saved, written, tid_key, sched, io_source_runtime=io_source_runtime)
        if not _evidence_nonempty(delta):
            return self._persist_before_mutation()
        for _ in range(3):
            before = set(self._pid_pre_target_tids.get(key, {}).get(target, ()))
            if (not _evidence_has_target(self._pid_tier3_written.get(key), target)
                    and not self._snapshot_competing_origins(pid, leader_start, cg_dir, tid_key, target, before)):
                return False
            projected = _merge_tier3_delta(_copy_evidence(self._pid_tier3_written.get(key)), delta)
            source = self._inheritance_source(pid, leader_start, projected)
            previous = self.state.inheritance_sources.get(str(pid))
            if source is not None:
                if source["targets"]:
                    self.state.inheritance_sources[str(pid)] = source
                else:
                    self.state.inheritance_sources.pop(str(pid), None)
                self.state.dirty = True
            try:
                if not self._persist_before_mutation():
                    return False
            finally:
                # The in-memory transaction stays at the last confirmed
                # generation until commit, so a rejected write rolls back.
                if previous is None:
                    self.state.inheritance_sources.pop(str(pid), None)
                else:
                    self.state.inheritance_sources[str(pid)] = previous
            if not self._ensure_pre_tier3_exclusions_fresh(pid, leader_start, cg_dir, target_key=target):
                return False
            if before == self._pid_pre_target_tids.get(key, {}).get(target, set()):
                return True
        return False

    def _save_inheritance_sources(self, pid: int, leader_start: int) -> bool:
        source = self._inheritance_source(pid, leader_start, self._pid_tier3_written.get((pid, leader_start)))
        if source is None:
            return True
        if not source["targets"]:
            if self.state.inheritance_sources.pop(str(pid), None) is None:
                return True
        elif source != self.state.inheritance_sources.get(str(pid)):
            self.state.inheritance_sources[str(pid)] = source
        else:
            return self._persist_before_mutation()
        self.state.dirty = True
        return self._persist_before_mutation()

    def _prepare_attribute_restore(self, pid: int) -> bool:
        source = self.state.inheritance_sources.get(str(pid))
        if not source or not any(item.get("restore_only") for item in source["targets"]):
            return True
        previous = [dict(item) for item in source["targets"]]
        try:
            if not prepare_attribute_restore(pid, self.state, self.proc_root) or self._persist_before_mutation():
                return True
        except OSError:
            pass
        source["targets"] = previous
        self._pending_restore_pids.add(pid)
        return False

    def _known_generations(self, pid: int, leader_start: int | None, tids: list[int]) -> set[tuple[int, int]]:
        """Snapshot TID generations before any source can be restored."""
        if str(pid) not in self.state.inheritance_sources:
            return set()
        if (pid, leader_start) not in self._pid_tier3_written:
            # Adoption after a failed recovery. Only durable records will be
            # processed by the first pass without the live provenance map.
            return {(rec["tid"], parse_valid_int(rec.get("starttime"), min_val=0))
                    for section in (self.state.threads, self.state.pending_inherited)
                    for rec in section.values() if rec.get("pid") == pid}
        return {(tid, start) for tid in tids
                if (start := read_proc_starttime(tid, self.proc_root)) is not None}

    def _stage_existing_siblings(self, pid: int, leader_start: int) -> bool:
        """Keep existing workers under the old source before refreshing its baseline.

        A worker can appear after the pass's first TID snapshot and before
        we observe a change to its parent's attributes. The next intent must
        include that worker's previous rules, even if the daemon stops.
        """
        source = self.state.inheritance_sources.get(str(pid))
        if source is None or source["pid_starttime"] != leader_start:
            return True
        seen = {(rec["tid"], rec["starttime"]) for section in (self.state.threads, self.state.pending_inherited)
                for rec in section.values() if rec.get("pid") == pid}

        def stage(tid: int, start: int, rules: dict) -> bool:
            self._record_pending_inherited(
                pid, tid, start, None, _pending_payload_to_evidence({}, {}, **rules),
                pid_starttime=leader_start, uid=source["uid"], flush=False,
            )
            return True

        return restore_new_siblings(pid, source, seen, self.syscalls, self.proc_root, stage)

    def _finish_inheritance(self, pid: int, seen: set[tuple[int, int]]) -> bool:
        source = self.state.inheritance_sources.get(str(pid))
        if source is None:
            return True

        def restore(tid: int, start: int, rules: dict) -> bool:
            try:
                current = self.syscalls.sched_getattr(tid)
            except OSError as exc:
                if exc.errno == errno.ESRCH:
                    return True
                current = None
            return self._restore_exact_inherited_tid(
                tid, pid, source["pid_starttime"], start, current,
                _pending_payload_to_evidence({}, {}, **rules), owner_uid=source["uid"],
            )

        if not restore_new_siblings(pid, source, seen, self.syscalls, self.proc_root, restore,
                                    recent_forks=self.state.recent_forks):
            return False
        del self.state.inheritance_sources[str(pid)]
        self.state.dirty = True
        return True

    def _stage_released_workers(
        self, pid: int, leader_start: int | None, tids: list[int], complete: bool,
        *, handoff: bool = False,
    ) -> bool:
        """Transfer late sibling matches to ordinary ownership before any new tier writes.

        A worker first discovered on another hidden pass needs its original
        baseline just as much as one discovered on focus. Stage the entire
        group before retiring the release records so an unrelated leader
        write cannot erase a later worker's recovery evidence on disk.
        """
        late = self.state.recent_forks.get(pid)
        if late is None:
            return True
        if not complete or leader_start is None:
            return False
        if late.pid_starttime != leader_start or self._current_session_uid not in (None, late.uid):
            self.state.take_recent_forks(pid)
            return True
        checked = set()
        for tid in tids:
            if tid == pid:
                continue
            status, start = inspect_proc_starttime(tid, self.proc_root)
            if status == PROC_STATUS_GONE:
                continue
            if status != PROC_STATUS_OK or start is None:
                return False
            gen = (tid, start)
            if handoff:
                checked.add(gen)
            if (gen in self._pending_inherited_tids
                    or self.state.threads.get(str(tid), {}).get("starttime") == start
                    or self.state.pending_inherited.get(str(tid), {}).get("starttime") == start):
                continue
            uid_status = inspect_pid_uid_access(tid, late.uid, proc_root=self.proc_root)
            if uid_status == UID_CHECK_ERROR:
                return False
            if uid_status != UID_CHECK_MATCH:
                continue
            try:
                current = self.syscalls.sched_getattr(tid)
                if current.sched_policy in PROTECTED_POLICIES:
                    continue
                sched = (current.sched_policy, current.sched_nice)
                rules = late.matching_rules(gen, current)
                if not rules:
                    continue
                ev = self._strip_relinquished_evidence(gen, _pending_payload_to_evidence({}, {}, **rules))
                base = current.clone()
                owned = []
                written = {}
                original = _lookup_inherited_sched(ev, *sched)
                if original is not None:
                    base.sched_policy, base.sched_nice, base.sched_priority, _ = original
                    owned.append(OWNED_SCHED)
                    written.update(policy=sched[0], nice=sched[1])
                original_io = None
                if ev["ioprio_map"]:
                    io = parse_valid_ioprio(self.syscalls.ioprio_get(tid, who=IOPRIO_WHO_PROCESS))
                    if io is None:
                        return False
                    original_io = _lookup_inherited_ioprio(ev, io, cur_sched=sched)
                    if original_io is not None:
                        owned.append(OWNED_IOPRIO)
                        written["ioprio"] = io
            except OSError as exc:
                if exc.errno == errno.ESRCH:
                    continue
                return False
            if owned:
                self.state.record_thread(tid, pid, start, base, original_io, pid_starttime=leader_start,
                                         uid=late.uid, owned=owned, written=written)
        if handoff and late.targets:
            # Shutdown can itself race task publication. Transfer only
            # the unseen generations to the next application pass.
            for _, excluded in late.targets:
                excluded.update(checked)
            late.pinned.clear()
            late.handoff = True
            self.state.dirty = True
        else:
            self.state.take_recent_forks(pid)
        return self._persist_before_mutation()

    def _restore_pid(self, pid: int, *, handoff: bool = False) -> bool:
        st_status, leader_start = inspect_proc_starttime(pid, proc_root=self.proc_root)
        prev_entry = self._applied_pid_state.get(pid)
        prev_gen = prev_entry[0] if prev_entry is not None else self._pid_generation.get(pid)

        same_generation = (
            st_status == PROC_STATUS_OK
            and leader_start is not None
            and (prev_gen is None or prev_gen == leader_start)
        )
        existing_baseline = (
            self._find_clean_pid_baseline(pid, leader_start)
            if same_generation and leader_start is not None
            else None
        )
        pid_owner_uid = (
            self._pid_owner_uid.get((pid, leader_start))
            if same_generation and leader_start is not None
            else None
        )
        if pid_owner_uid is None and existing_baseline is not None:
            pid_owner_uid = parse_valid_uid(existing_baseline.get("uid"))

        if st_status == PROC_STATUS_OK and leader_start is not None:
            tids, tids_complete = _list_tids_for_pid_checked(pid, proc_root=self.proc_root)
        else:
            tids, tids_complete = [], True

        recorded_for_pid = []
        for k, entry in list(self.state.threads.items()):
            if parse_valid_id(entry.get("pid")) == pid or k == str(pid):
                rec_tid = parse_valid_id(entry.get("tid", k))
                if rec_tid is not None:
                    recorded_for_pid.append(rec_tid)
        for (p_tid, _p_st), (rec_pid, _b, _ev) in list(self._pending_inherited_tids.items()):
            if rec_pid == pid:
                recorded_for_pid.append(p_tid)
        for k, prec in list(self.state.pending_inherited.items()):
            if parse_valid_id(prec.get("pid")) == pid:
                rec_tid = parse_valid_id(prec.get("tid", k))
                if rec_tid is not None:
                    recorded_for_pid.append(rec_tid)

        pid_cg = (
            read_proc_cgroup_path(pid, proc_root=self.proc_root, cgroup_root=self.cgroup_root)
            if st_status == PROC_STATUS_OK and leader_start is not None
            else None
        )
        pid_ok = (st_status != PROC_STATUS_ERROR) and tids_complete
        if not self._prepare_attribute_restore(pid):
            return False
        seen = self._known_generations(pid, leader_start, tids)
        if same_generation and not self._stage_released_workers(
            pid, leader_start, tids, tids_complete, handoff=handoff
        ):
            self._pending_restore_pids.add(pid)
            return False
        for tid in sorted(set(tids) | set(recorded_for_pid)):
            entry = self.state.threads.get(str(tid))
            if entry is not None:
                entry_uid = parse_valid_uid(entry.get("uid"))
                pre_tid_status, pre_tid_start = inspect_proc_starttime(tid, proc_root=self.proc_root)
                missing_ev = _new_evidence()
                if (
                    same_generation
                    and leader_start is not None
                    and pre_tid_status == PROC_STATUS_OK
                    and pre_tid_start is not None
                ):
                    src_ev = self._find_inherited_tier3_source(pid, tid, leader_start, pre_tid_start, pid_cg)
                    if _evidence_nonempty(src_ev):
                        missing_ev = self._unowned_inherited_evidence(
                            entry, src_ev, tid_key=(tid, pre_tid_start)
                        )

                if not self._restore_thread_entry(tid, entry):
                    pid_ok = False
                # Reconcile pending or unrecorded inherited attributes independently of leader availability AND sched_getattr errors (R4-14, R5-17, R6-05)!
                pending_keys = [k for k in self._pending_inherited_tids if k[0] == tid]
                tid_status, tid_start = inspect_proc_starttime(tid, proc_root=self.proc_root)
                if tid_status == PROC_STATUS_GONE:
                    for pk in pending_keys:
                        self._forget_pending_inherited_key(pk)
                elif tid_status == PROC_STATUS_ERROR:
                    if pending_keys or _evidence_nonempty(missing_ev):
                        pid_ok = False
                elif tid_status == PROC_STATUS_OK and tid_start is not None:
                    for pk in pending_keys:
                        if pk[1] != tid_start:
                            self._forget_pending_inherited_key(pk)
                    has_pending_inh = (tid, tid_start) in self._pending_inherited_tids
                    if has_pending_inh or _evidence_nonempty(missing_ev):
                        p_uid = entry_uid
                        if has_pending_inh:
                            p_base_uid = parse_valid_uid(self._pending_inherited_tids[(tid, tid_start)][1].get("uid"))
                            if p_base_uid is not None:
                                p_uid = p_base_uid
                        if p_uid is None:
                            p_uid = pid_owner_uid if pid_owner_uid is not None else self._current_session_uid
                        uid_res = inspect_pid_uid_access(tid, p_uid, proc_root=self.proc_root)
                        if uid_res == UID_CHECK_ERROR:
                            pid_ok = False
                        elif uid_res == UID_CHECK_MATCH:
                            cur_attr: SchedAttr | None = None
                            try:
                                cur_attr = self.syscalls.sched_getattr(tid)
                            except OSError as exc:
                                if exc.errno == errno.ESRCH:
                                    self._forget_pending_inherited_key((tid, tid_start))
                                    continue
                                pid_ok = False
                            if has_pending_inh:
                                eff_ls = leader_start if same_generation else None
                                if not self._reconcile_pending_inherited_tid(tid, pid, eff_ls, tid_start, cur_attr):
                                    pid_ok = False
                            if _evidence_nonempty(missing_ev) and leader_start is not None:
                                if not self._restore_exact_inherited_tid(
                                    tid,
                                    pid,
                                    leader_start,
                                    tid_start,
                                    cur_attr,
                                    missing_ev,
                                    owner_uid=p_uid,
                                ):
                                    pid_ok = False
                        elif uid_res in (UID_CHECK_GONE, UID_CHECK_MISMATCH):
                            self._forget_pending_inherited_key((tid, tid_start))
                continue

            # Independently inspect/clean any pending inherited TID even if leader exited/reused OR sched_getattr fails (R5-17, R6-05)!
            pending_keys = [k for k in self._pending_inherited_tids if k[0] == tid]
            if pending_keys:
                tid_status, tid_start = inspect_proc_starttime(tid, proc_root=self.proc_root)
                if tid_status == PROC_STATUS_GONE:
                    for pk in pending_keys:
                        self._forget_pending_inherited_key(pk)
                    continue
                if tid_status == PROC_STATUS_ERROR:
                    pid_ok = False
                    continue
                if tid_status == PROC_STATUS_OK and tid_start is not None:
                    for pk in pending_keys:
                        if pk[1] != tid_start:
                            self._forget_pending_inherited_key(pk)
                    if (tid, tid_start) in self._pending_inherited_tids:
                        _rpid, p_base, _pev = self._pending_inherited_tids[(tid, tid_start)]
                        p_uid = parse_valid_uid(p_base.get("uid"))
                        if p_uid is None:
                            p_uid = pid_owner_uid if pid_owner_uid is not None else self._current_session_uid
                        uid_res = inspect_pid_uid_access(tid, p_uid, proc_root=self.proc_root)
                        if uid_res == UID_CHECK_ERROR:
                            pid_ok = False
                            continue
                        if uid_res != UID_CHECK_MATCH:
                            self._forget_pending_inherited_key((tid, tid_start))
                            continue
                        cur_attr = None
                        try:
                            cur_attr = self.syscalls.sched_getattr(tid)
                        except OSError as exc:
                            if exc.errno == errno.ESRCH:
                                self._forget_pending_inherited_key((tid, tid_start))
                                continue
                            pid_ok = False
                        eff_ls = (
                            leader_start
                            if (same_generation and leader_start is not None)
                            else parse_valid_int(p_base.get("pid_starttime"), min_val=0)
                        )
                        if not self._reconcile_pending_inherited_tid(tid, pid, eff_ls, tid_start, cur_attr):
                            pid_ok = False
                            continue
                if not same_generation or leader_start is None:
                    continue

            # Unrecorded live TID of the same process generation: identify inheritance source
            # BEFORE mandatory sched_getattr() so EIO still reconciles readable attrs and persists
            # unresolved sched inheritance (R6-05, R6-09, R6-10)!
            if not same_generation or leader_start is None:
                continue
            tid_status, tid_start = inspect_proc_starttime(tid, proc_root=self.proc_root)
            if tid_status == PROC_STATUS_ERROR:
                pid_ok = False
                continue
            if tid_status != PROC_STATUS_OK or tid_start is None:
                continue
            expected_uid = pid_owner_uid if pid_owner_uid is not None else self._current_session_uid
            uid_res = inspect_pid_uid_access(tid, expected_uid, proc_root=self.proc_root)
            if uid_res == UID_CHECK_ERROR:
                pid_ok = False
                continue
            if uid_res != UID_CHECK_MATCH:
                continue

            src_ev = self._find_inherited_tier3_source(pid, tid, leader_start, tid_start, pid_cg)
            if not _evidence_nonempty(src_ev):
                continue

            cur_attr = None
            try:
                cur_attr = self.syscalls.sched_getattr(tid)
            except OSError as exc:
                if exc.errno == errno.ESRCH:
                    continue
                pid_ok = False

            if not self._restore_exact_inherited_tid(
                tid,
                pid,
                leader_start,
                tid_start,
                cur_attr,
                src_ev,
                owner_uid=expected_uid,
            ):
                pid_ok = False

        if pid_ok and not self._has_pending_inherited_for_pid(pid) and self._finish_inheritance(pid, seen):
            self._applied_pid_state.pop(pid, None)
            self._applied_pid_tids.pop(pid, None)
            self._applied_pid_protected_tids.pop(pid, None)
            self._pending_restore_pids.discard(pid)
            if st_status == PROC_STATUS_OK and leader_start is not None:
                self._pid_tier3_written.pop((pid, leader_start), None)
                self._pid_pre_target_tids.pop((pid, leader_start), None)
                self._pid_pre_target_ppid.pop((pid, leader_start), None)
                self._pre_demotion_pid_baseline.pop((pid, leader_start), None)
                self._pid_owner_uid.pop((pid, leader_start), None)
            elif st_status == PROC_STATUS_GONE:
                self._pid_generation.pop(pid, None)
                for key in [k for k in self._pid_tier3_written if k[0] == pid]:
                    del self._pid_tier3_written[key]
                for key in [k for k in self._pid_pre_target_tids if k[0] == pid]:
                    del self._pid_pre_target_tids[key]
                for key in [k for k in self._pid_pre_target_ppid if k[0] == pid]:
                    del self._pid_pre_target_ppid[key]
                for key in [k for k in self._pre_demotion_pid_baseline if k[0] == pid]:
                    del self._pre_demotion_pid_baseline[key]
                for key in [k for k in self._pid_owner_uid if k[0] == pid]:
                    del self._pid_owner_uid[key]
        else:
            self._pending_restore_pids.add(pid)
            self._applied_pid_state.pop(pid, None)
            self._applied_pid_tids.pop(pid, None)
            self._applied_pid_protected_tids.pop(pid, None)
            pid_ok = False
        return pid_ok

    def _reconcile_cgroup_tier3_descendants(
        self,
        cg_dir: str,
        *,
        skip_pids: set[int] | frozenset[int] = frozenset(),
        allow_consume: bool = True,
    ) -> bool:
        """Reconcile descendants ONLY if inheritable Tier-3 writes were applied in cg_dir (R6-05, R6-09, R6-10, R7-07)."""
        info = self._cg_tier3_info.get(cg_dir)
        if not info or not _evidence_nonempty(info.get("written")):
            if allow_consume:
                self._cg_tier3_info.pop(cg_dir, None)
            return True
        if not cg_dir:
            if allow_consume:
                self._cg_tier3_info.pop(cg_dir, None)
            return True
        try:
            st_cg = os.lstat(cg_dir)
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENODEV, errno.ENOTDIR):
                if allow_consume:
                    self._cg_tier3_info.pop(cg_dir, None)
                return True
            return False
        if not stat.S_ISDIR(st_cg.st_mode):
            if allow_consume:
                self._cg_tier3_info.pop(cg_dir, None)
            return True

        member_entries, walk_ok = _read_cgroup_subtree_pid_entries(cg_dir)
        if not walk_ok:
            return False

        pre_tids_by_target: dict[tuple, set[tuple[int, int]]] = info.get("pre_tids_by_target") or {}
        baseline = info.get("baseline") if isinstance(info.get("baseline"), dict) else {}
        cg_ev_all = _copy_evidence(info["written"])
        cg_owner_uid = parse_valid_uid(info.get("uid"))
        if cg_owner_uid is None:
            cg_owner_uid = parse_valid_uid(baseline.get("uid"))
        expected_uid = cg_owner_uid if cg_owner_uid is not None else self._current_session_uid
        all_ok = True

        for sub_dir, member_pid in member_entries:
            if member_pid in skip_pids or member_pid in self._applied_pid_state:
                continue
            uid_res = inspect_pid_uid_access(member_pid, expected_uid, proc_root=self.proc_root)
            if uid_res == UID_CHECK_ERROR:
                all_ok = False
                continue
            if uid_res != UID_CHECK_MATCH:
                continue
            if is_tier0_pid(
                member_pid,
                cgroup_dir=sub_dir,
                self_pid=os.getpid(),
                proc_root=self.proc_root,
            ):
                continue

            m_status, member_leader_start = inspect_proc_starttime(member_pid, proc_root=self.proc_root)
            if m_status == PROC_STATUS_GONE:
                continue
            if m_status != PROC_STATUS_OK or member_leader_start is None:
                all_ok = False
                continue

            member_ev = _filter_evidence_for_tid(
                cg_ev_all, (member_pid, member_leader_start), pre_tids_by_target
            )
            member_tids, tids_complete = _list_tids_for_pid_checked(member_pid, proc_root=self.proc_root)
            if not tids_complete:
                all_ok = False

            for tid in member_tids:
                t_status, tid_start = inspect_proc_starttime(tid, proc_root=self.proc_root)
                if t_status == PROC_STATUS_GONE:
                    continue
                if t_status != PROC_STATUS_OK or tid_start is None:
                    all_ok = False
                    continue
                tid_uid_res = inspect_pid_uid_access(tid, expected_uid, proc_root=self.proc_root)
                if tid_uid_res == UID_CHECK_ERROR:
                    all_ok = False
                    continue
                if tid_uid_res != UID_CHECK_MATCH:
                    continue
                cg_ev_tid = _filter_evidence_for_tid(member_ev, (tid, tid_start), pre_tids_by_target)
                cg_ev_tid = self._strip_relinquished_evidence((tid, tid_start), cg_ev_tid)
                if not _evidence_nonempty(cg_ev_tid) and (tid, tid_start) not in self._pending_inherited_tids:
                    continue
                saved = self.state.threads.get(str(tid))
                if saved is not None:
                    missing_ev = self._unowned_inherited_evidence(saved, cg_ev_tid, tid_key=(tid, tid_start))
                    if not self._restore_thread_entry(tid, saved):
                        self._pending_restore_pids.add(member_pid)
                        all_ok = False
                    if (tid, tid_start) in self._pending_inherited_tids or _evidence_nonempty(missing_ev):
                        cur_attr: SchedAttr | None = None
                        try:
                            cur_attr = self.syscalls.sched_getattr(tid)
                        except OSError as exc:
                            if exc.errno == errno.ESRCH:
                                self._forget_pending_inherited_key((tid, tid_start))
                                continue
                            all_ok = False
                        if (tid, tid_start) in self._pending_inherited_tids:
                            if not self._reconcile_pending_inherited_tid(
                                tid, member_pid, member_leader_start, tid_start, cur_attr
                            ):
                                all_ok = False
                        if _evidence_nonempty(missing_ev):
                            if not self._restore_exact_inherited_tid(
                                tid,
                                member_pid,
                                member_leader_start,
                                tid_start,
                                cur_attr,
                                missing_ev,
                                owner_uid=expected_uid,
                            ):
                                all_ok = False
                    continue
                # Identify inheritance BEFORE sched_getattr so EIO still reconciles readable attrs & persists sched (R6-05)!
                cur_attr = None
                try:
                    cur_attr = self.syscalls.sched_getattr(tid)
                except OSError as exc:
                    if exc.errno == errno.ESRCH:
                        continue
                    all_ok = False
                if not self._restore_exact_inherited_tid(
                    tid,
                    member_pid,
                    member_leader_start,
                    tid_start,
                    cur_attr,
                    cg_ev_tid,
                    owner_uid=expected_uid,
                ):
                    if str(tid) in self.state.threads:
                        self._pending_restore_pids.add(member_pid)
                    all_ok = False

        if allow_consume and all_ok:
            self._cg_tier3_info.pop(cg_dir, None)
        return all_ok

    def _restore_cgroup(
        self,
        cg_dir: str,
        *,
        skip_pids: set[int] | frozenset[int] = frozenset(),
        parents_ok: bool = True,
    ) -> bool:
        cg_ok = True
        for attr_name in ("cpu.weight", "io.weight", "memory.low", "cpu.uclamp.min", "cpu.uclamp.max"):
            if not self._restore_cgroup_attr(cg_dir, attr_name):
                cg_ok = False
        desc_ok = self._reconcile_cgroup_tier3_descendants(
            cg_dir,
            skip_pids=skip_pids,
            allow_consume=(parents_ok and cg_ok),
        )
        all_ok = cg_ok and desc_ok and parents_ok
        if all_ok:
            self._applied_cg_state.pop(cg_dir, None)
            self._pending_restore_cgroups.discard(cg_dir)
        else:
            self._pending_restore_cgroups.add(cg_dir)
            self._applied_cg_state.pop(cg_dir, None)
        return all_ok

    def _apply_tier1_pid(
        self,
        pid: int,
        power: PowerState,
        *,
        cg_dir: str | None = None,
    ) -> bool:
        leader_start = self._ensure_pid_generation(pid)
        if leader_start is None:
            return False
        if cg_dir is None:
            cg_dir = read_proc_cgroup_path(pid, proc_root=self.proc_root, cgroup_root=self.cgroup_root)

        uclamp_min = compute_tier1_uclamp_min(power)
        desired_state = (
            leader_start,
            (TIER_FOCUSED, uclamp_min if self.syscalls.uclamp_supported else None, None),
        )
        prev_entry = self._applied_pid_state.get(pid)
        same_state = prev_entry == desired_state
        already_tids = self._applied_pid_tids.get(pid, set()) if same_state else set()
        prev_protected_tids = self._applied_pid_protected_tids.get(pid, set()) if same_state else set()
        new_applied_tids: set[tuple[int, int]] = set()
        new_protected_tids: set[tuple[int, int]] = set()
        live_tids, tids_complete = _list_tids_for_pid_checked(pid, proc_root=self.proc_root)
        all_tids_ok = tids_complete
        live_tid_set = set(live_tids)
        if not self._prepare_attribute_restore(pid):
            return False
        seen = self._known_generations(pid, leader_start, live_tids)
        if not self._stage_released_workers(pid, leader_start, live_tids, tids_complete):
            return False
        if not self._sweep_disappeared_pid_records(pid, leader_start, live_tid_set):
            all_tids_ok = False

        # Always scan /proc/<pid>/task so newly spawned threads inherit clean baselines and convergence.
        for tid in live_tids:
            st_status, starttime = inspect_proc_starttime(tid, proc_root=self.proc_root)
            if st_status == PROC_STATUS_GONE:
                self.state.forget_thread(tid)
                continue
            if st_status != PROC_STATUS_OK or starttime is None:
                all_tids_ok = False
                continue
            tid_key = (tid, starttime)
            # R7-20: Prune stale in-memory/persistent pending_inherited generations for reused numeric tid!
            for stale_pk in [k for k in self._pending_inherited_tids if k[0] == tid and k[1] != starttime]:
                self._forget_pending_inherited_key(stale_pk)
                self._relinquished_attrs.pop(stale_pk, None)
            p_rec = self.state.pending_inherited.get(str(tid))
            if p_rec is not None and p_rec.get("starttime") != starttime:
                self.state.forget_pending_inherited(tid)

            saved = self.state.threads.get(str(tid))
            if saved is not None:
                saved_st = parse_valid_int(saved.get("starttime"), min_val=0)
                saved_pid_st = parse_valid_int(saved.get("pid_starttime"), min_val=0)
                if saved_st is None:
                    all_tids_ok = False
                    continue
                if saved_st != starttime or (saved_pid_st is not None and saved_pid_st != leader_start):
                    self.state.forget_thread(tid)
                    saved = None

            uid_res = inspect_pid_uid_access(tid, self._current_session_uid, proc_root=self.proc_root)
            if uid_res == UID_CHECK_ERROR:
                all_tids_ok = False
                continue
            if uid_res == UID_CHECK_GONE:
                self.state.forget_thread(tid)
                self._forget_pending_inherited_key(tid_key)
                continue
            if uid_res != UID_CHECK_MATCH:
                continue
            tid_uid = self._resolve_tid_uid(tid)
            if tid_uid is not None:
                self._pid_owner_uid.setdefault((pid, leader_start), tid_uid)

            # Identify inheritance source BEFORE mandatory sched_getattr() so EIO still reconciles
            # readable ioprio/timerslack & persists unresolved sched inheritance (R6-05)!
            inherited_ev = self._find_inherited_tier3_source(pid, tid, leader_start, starttime, cg_dir)

            # Revalidate live protected-policy status BEFORE accepting cached per-TID success (R6-07)!
            try:
                cur_attr = self.syscalls.sched_getattr(tid)
            except OSError as exc:
                if exc.errno == errno.ESRCH:
                    self.state.forget_thread(tid)
                    self._forget_pending_inherited_key(tid_key)
                    continue
                all_tids_ok = False
                # R7-15: Independently restore directly recorded readable ioprio & timerslack_ns even
                # when sched_getattr fails with EIO, preserving unresolved sched/clamp metadata!
                if saved is not None:
                    saved_owned_err = thread_owned_attrs(saved)
                    tid_gone_err = False
                    if OWNED_IOPRIO in saved_owned_err:
                        io_st = self._restore_owned_ioprio(tid, saved)
                        if io_st == "gone":
                            self.state.forget_thread(tid)
                            self._forget_pending_inherited_key(tid_key)
                            tid_gone_err = True
                    if not tid_gone_err and OWNED_TIMERSLACK in saved_owned_err:
                        sl_st = self._restore_owned_timerslack(tid, saved)
                        if sl_st in ("gone", "reused"):
                            self.state.forget_thread(tid)
                            self._forget_pending_inherited_key(tid_key)
                            tid_gone_err = True
                    if tid_gone_err:
                        continue
                    if not thread_owned_attrs(saved):
                        self.state.forget_thread(tid)
                        saved = None
                if tid_key in self._pending_inherited_tids:
                    self._reconcile_pending_inherited_tid(tid, pid, leader_start, starttime, None)
                missing_on_err = self._unowned_inherited_evidence(saved, inherited_ev, tid_key=tid_key)
                if _evidence_nonempty(missing_on_err):
                    self._restore_exact_inherited_tid(
                        tid, pid, leader_start, starttime, None, missing_on_err, owner_uid=tid_uid
                    )
                continue

            is_protected = cur_attr.sched_policy in PROTECTED_POLICIES
            was_protected = tid_key in prev_protected_tids
            allowed_boost_owned = (
                (UCLAMP_OWNED_ATTRS | {OWNED_RESET_ON_FORK}) if uclamp_min > 0 else set()
            )
            pending_non_uclamp = (
                saved is not None
                and bool(thread_owned_attrs(saved) - allowed_boost_owned)
            )
            if (
                tid_key in already_tids
                and not is_protected
                and not was_protected
                and not pending_non_uclamp
                and not self._saved_sched_drifted(saved, cur_attr)
                and tid_key not in self._pending_inherited_tids
                and not _evidence_nonempty(self._unowned_inherited_evidence(saved, inherited_ev, tid_key=tid_key))
            ):
                new_applied_tids.add(tid_key)
                continue

            if is_protected:
                # Never mutate scheduler policy/priority or apply Tier-1 boost to RT/DL threads,
                # but STILL independently reconcile daemon-owned AND unresolved inherited ioprio,
                # timerslack_ns, and KEEP_ALL uclamp (R3-11, R4-14, R5-05, R6-07)!
                rt_ok = True
                missing_ev = self._unowned_inherited_evidence(saved, inherited_ev, tid_key=tid_key)
                if saved is not None:
                    if not self._restore_thread_entry(tid, saved):
                        rt_ok = False
                if tid_key in self._pending_inherited_tids:
                    if not self._reconcile_pending_inherited_tid(tid, pid, leader_start, starttime, cur_attr):
                        rt_ok = False
                if _evidence_nonempty(missing_ev):
                    if not self._restore_exact_inherited_tid(
                        tid, pid, leader_start, starttime, cur_attr, missing_ev, owner_uid=tid_uid
                    ):
                        rt_ok = False
                if rt_ok:
                    new_applied_tids.add(tid_key)
                    new_protected_tids.add(tid_key)
                else:
                    all_tids_ok = False
                continue

            # Reconcile any previously failed or unowned inherited inspection BEFORE proceeding to boost (R4-14, R5-05)!
            if tid_key in self._pending_inherited_tids:
                if not self._reconcile_pending_inherited_tid(tid, pid, leader_start, starttime, cur_attr):
                    all_tids_ok = False
                    continue
                saved = self.state.threads.get(str(tid))
                try:
                    cur_attr = self.syscalls.sched_getattr(tid)
                except OSError as exc:
                    if exc.errno != errno.ESRCH:
                        all_tids_ok = False
                    continue

            if saved is not None:
                missing_ev = self._unowned_inherited_evidence(saved, inherited_ev, tid_key=tid_key)
                if _evidence_nonempty(missing_ev):
                    if not self._restore_exact_inherited_tid(
                        tid, pid, leader_start, starttime, cur_attr, missing_ev, owner_uid=tid_uid
                    ):
                        all_tids_ok = False
                        continue
                    saved = self.state.threads.get(str(tid))
                    try:
                        cur_attr = self.syscalls.sched_getattr(tid)
                    except OSError as exc:
                        if exc.errno != errno.ESRCH:
                            all_tids_ok = False
                        continue

            if saved is not None:
                owned = thread_owned_attrs(saved)
                tid_ok = True

                # Selective restore of owned scheduler/uclamp/reset + optional non-inheritable Tier-1 uclamp_min.
                action, restore_attr = plan_selective_sched_restore(
                    saved,
                    cur_attr,
                    owned,
                    include_uclamp=self.syscalls.uclamp_supported,
                )
                if action == "malformed":
                    # R7-03: Still restore any independently valid scheduler/reset ownership while retaining malformed clamps!
                    st_m, rel_m, pr_m, rq_m, _err_m = execute_selective_sched_restore(
                        tid,
                        saved,
                        cur_attr,
                        owned,
                        self.syscalls,
                        proc_root=self.proc_root,
                        release=self._scheduler_release,
                        include_uclamp=self.syscalls.uclamp_supported,
                    )
                    if st_m == "gone":
                        self.state.forget_thread(tid)
                        continue
                    if st_m in ("ok", "partial"):
                        if rq_m:
                            self._sync_relinquished_sched_baseline(tid, saved, cur_attr, include_flags=False)
                        self.state.clear_thread_owned(tid, rel_m, pr_m)
                    tid_ok = False
                else:
                    exp_pol_t1, _ = inspect_expected_written_values(saved, "policy")
                    exp_nic_t1, _ = inspect_expected_written_values(saved, "nice")
                    sched_relinquished = (
                        OWNED_SCHED in owned
                        and (
                            action == "skip"
                            or (
                                (bool(exp_pol_t1) and int(cur_attr.sched_policy) not in exp_pol_t1)
                                or (bool(exp_nic_t1) and int(cur_attr.sched_nice) not in exp_nic_t1)
                            )
                        )
                    )
                    if action == "apply" and restore_attr is not None:
                        eff_policy = restore_attr.sched_policy if not (restore_attr.sched_flags & SCHED_FLAG_KEEP_ALL) else cur_attr.sched_policy
                        eff_nice = restore_attr.sched_nice if not (restore_attr.sched_flags & SCHED_FLAG_KEEP_ALL) else cur_attr.sched_nice
                        eff_flags = restore_attr.sched_flags
                    else:
                        eff_policy = cur_attr.sched_policy
                        eff_nice = cur_attr.sched_nice
                        eff_flags = cur_attr.sched_flags

                    can_boost = (
                        uclamp_min > 0
                        and self.syscalls.uclamp_supported
                        and eff_policy not in PROTECTED_POLICIES
                        and (eff_nice >= 0 or bool(eff_flags & SCHED_FLAG_RESET_ON_FORK))
                        and self._can_safely_uclamp_thread(cur_attr, saved)
                    )

                    # Validate post-transition (uclamp_min, uclamp_max) against kernel uclamp_validate()
                    # AND preserve stronger existing application minimums (R5-10, R6-08, R6-15, R7-12)!
                    exp_umin_set, exp_umin_bad = inspect_expected_written_values(saved, "uclamp_min")
                    exp_umax_set, exp_umax_bad = inspect_expected_written_values(saved, "uclamp_max")
                    has_uc_owned = bool(owned & UCLAMP_OWNED_ATTRS)
                    has_explicit_owned = isinstance(saved.get("owned"), list)
                    legacy_uclamp = (
                        OWNED_UCLAMP in owned
                        and not has_explicit_owned
                        and not (exp_umin_set or exp_umax_set or exp_umin_bad or exp_umax_bad)
                    )
                    has_umin_ownership = bool(exp_umin_set) or exp_umin_bad or legacy_uclamp or (OWNED_UCLAMP_MIN in owned)
                    has_umax_ownership = bool(exp_umax_set) or exp_umax_bad or legacy_uclamp or (OWNED_UCLAMP_MAX in owned)

                    # R7-12: Relinquish externally changed uclamp_min cleanly, dropping OWNED_UCLAMP_MIN
                    # (and generic OWNED_UCLAMP unless uclamp_max is still explicitly owned) together with "uclamp_min"!
                    if has_umin_ownership and exp_umin_set and int(cur_attr.sched_util_min) not in exp_umin_set:
                        self.state.refresh_thread_baseline(tid, uclamp_min=int(cur_attr.sched_util_min))
                        self._refresh_clean_pid_baseline_fields(
                            pid, leader_start, tid, {"uclamp_min": int(cur_attr.sched_util_min)}
                        )
                        drop_uc_min_attrs = (
                            (OWNED_UCLAMP_MIN, OWNED_UCLAMP) if not has_umax_ownership else (OWNED_UCLAMP_MIN,)
                        )
                        if has_umax_ownership and OWNED_UCLAMP in owned and OWNED_UCLAMP_MAX not in owned:
                            self.state.mark_thread_owned(tid, (OWNED_UCLAMP_MAX,))
                            drop_uc_min_attrs = (OWNED_UCLAMP_MIN, OWNED_UCLAMP)
                        self.state.clear_thread_owned(tid, drop_uc_min_attrs, ("uclamp_min",))
                        owned = thread_owned_attrs(saved)
                        exp_umin_set = set()
                        has_umin_ownership = False
                        # Re-plan selective restore now that uclamp_min ownership was relinquished (R7-12)!
                        action, restore_attr = plan_selective_sched_restore(
                            saved,
                            cur_attr,
                            owned,
                            include_uclamp=self.syscalls.uclamp_supported,
                        )

                    eff_boost_min = uclamp_min
                    if can_boost:
                        if action == "apply" and restore_attr is not None:
                            _, post_restore_max = _effective_uclamp_pair(cur_attr, restore_attr)
                        elif has_uc_owned and exp_umax_set and int(cur_attr.sched_util_max) in exp_umax_set:
                            orig_max_chk = parse_valid_int(saved.get("uclamp_max"), min_val=0)
                            post_restore_max = orig_max_chk if orig_max_chk is not None else UCLAMP_MAX_DEFAULT
                        else:
                            post_restore_max = int(cur_attr.sched_util_max)

                        verified_app_min = (
                            parse_valid_int(saved.get("uclamp_min"), min_val=0)
                            if has_umin_ownership
                            else int(cur_attr.sched_util_min)
                        )
                        if verified_app_min is None:
                            verified_app_min = int(cur_attr.sched_util_min)

                        # R6-15: NEVER weaken an app's stronger uclamp_min (e.g. orig 200 or live 400 -> 128)!
                        eff_boost_min = min(max(verified_app_min, uclamp_min), post_restore_max)
                        if eff_boost_min <= 0 or eff_boost_min <= verified_app_min:
                            can_boost = False

                    if can_boost:
                        if not self._reconcile_pending_before_write(tid, saved, cur_attr, ("uclamp_min", "flags")):
                            tid_ok = False
                            can_boost = False

                    if can_boost:
                        if not has_umin_ownership:
                            self.state.refresh_thread_baseline(
                                tid,
                                uclamp_min=int(cur_attr.sched_util_min),
                            )
                            self._refresh_clean_pid_baseline_fields(
                                pid,
                                leader_start,
                                tid,
                                {"uclamp_min": int(cur_attr.sched_util_min)},
                            )
                        if not has_umax_ownership:
                            self.state.refresh_thread_baseline(
                                tid,
                                uclamp_max=int(cur_attr.sched_util_max),
                            )
                            self._refresh_clean_pid_baseline_fields(
                                pid,
                                leader_start,
                                tid,
                                {"uclamp_max": int(cur_attr.sched_util_max)},
                            )
                        boost_owned_attrs = [OWNED_UCLAMP_MIN]
                        tx_boost = self.state.begin_thread_write(
                            tid,
                            boost_owned_attrs,
                            pending={"uclamp_min": eff_boost_min, "flags": SCHED_FLAG_RESET_ON_FORK},
                        )
                        if not self._persist_before_mutation():
                            self.state.abort_thread_write(
                                tid,
                                ("uclamp_min", "flags"),
                                unconfirmed_owned=boost_owned_attrs,
                                rollback=tx_boost,
                            )
                            self.state.dirty = True
                            tid_ok = False
                            # Still lift any owned Tier-3 demotion without adding the unpersisted boost.
                            if action == "apply" and restore_attr is not None:
                                fb_cur_attr = self._fallback_sched_attr(pid, tid, leader_start, starttime, cur_attr, tid_uid)
                                if fb_cur_attr is None:
                                    all_tids_ok = False
                                    continue
                                status_fb, rel_fb, pr_fb, rq_fb, _err_fb = execute_selective_sched_restore(
                                    tid, saved, fb_cur_attr, owned, self.syscalls, proc_root=self.proc_root,
                                    release=self._scheduler_release,
                                    include_uclamp=self.syscalls.uclamp_supported
                                )
                                if status_fb == "gone":
                                    self.state.forget_thread(tid)
                                    continue
                                if status_fb in ("ok", "partial"):
                                    if rq_fb:
                                        self._sync_relinquished_sched_baseline(tid, saved, cur_attr, include_flags=False)
                                    self.state.clear_thread_owned(tid, rel_fb, pr_fb)
                        else:
                            # R7-01: Revalidate generation, UID, and live scheduler attrs AFTER persistence flush!
                            rev_st, _fresh = self._revalidate_thread_before_mutation(
                                pid,
                                tid,
                                leader_start,
                                starttime,
                                expected_uid=tid_uid,
                                expected_attr=cur_attr,
                                require_unprotected=True,
                                check_sched_unchanged=True,
                                check_umin=int(cur_attr.sched_util_min),
                                check_umax=int(cur_attr.sched_util_max),
                            )
                            if rev_st == "gone":
                                self.state.abort_thread_write(
                                    tid,
                                    ("uclamp_min", "flags"),
                                    unconfirmed_owned=boost_owned_attrs,
                                    rollback=tx_boost,
                                )
                                self.state.forget_thread(tid)
                                self._persist_before_mutation()
                                continue
                            if rev_st != "ok":
                                self.state.abort_thread_write(
                                    tid,
                                    ("uclamp_min", "flags"),
                                    unconfirmed_owned=boost_owned_attrs,
                                    rollback=tx_boost,
                                )
                                if not thread_owned_attrs(saved):
                                    self.state.forget_thread(tid)
                                self._persist_before_mutation()
                                all_tids_ok = False
                                continue
                            else:
                                if action == "apply" and restore_attr is not None:
                                    boost_attr = restore_attr.clone()
                                    boost_attr.sched_flags |= (
                                        SCHED_FLAG_RESET_ON_FORK | SCHED_FLAG_UTIL_CLAMP_MIN
                                    )
                                    boost_attr.sched_util_min = eff_boost_min
                                else:
                                    orig_max = parse_valid_int(saved.get("uclamp_max"), min_val=0)
                                    if orig_max is None:
                                        orig_max = UCLAMP_MAX_DEFAULT
                                    boost_attr = self._build_uclamp_only_attr(
                                        cur_attr,
                                        uclamp_min=eff_boost_min,
                                        uclamp_max=(
                                            UCLAMP_RESET if orig_max == UCLAMP_MAX_DEFAULT else orig_max
                                        ) if (has_uc_owned and exp_umax_set and cur_attr.sched_util_max in exp_umax_set) else None,
                                    )
                                try:
                                    apply_sched_update(
                                        tid, saved, cur_attr, boost_attr, self.syscalls, self.proc_root,
                                        release=self._scheduler_release,
                                    )
                                except PartialFairUpdate as partial:
                                    all_tids_ok = False
                                    continue
                                except OSError as exc:
                                    if exc.errno == errno.ESRCH:
                                        self.state.forget_thread(tid)
                                        continue
                                    self.state.abort_thread_write(
                                        tid,
                                        ("uclamp_min", "flags"),
                                        unconfirmed_owned=boost_owned_attrs,
                                        rollback=tx_boost,
                                    )
                                    self._persist_before_mutation()
                                    # If combined boost hit EINVAL (e.g. concurrent stricter ceiling), re-read fresh
                                    # live attributes and fall back immediately through shared selective restoration!
                                    restored_fallback = False
                                    if exc.errno == errno.EINVAL:
                                        fb_cur_attr = self._fallback_sched_attr(pid, tid, leader_start, starttime, cur_attr, tid_uid)
                                        if fb_cur_attr is None:
                                            all_tids_ok = False
                                            continue
                                        status_fb, rel_fb, pr_fb, rq_fb, _err_fb = execute_selective_sched_restore(
                                            tid,
                                            saved,
                                            fb_cur_attr,
                                            thread_owned_attrs(saved),
                                            self.syscalls,
                                            proc_root=self.proc_root,
                                            release=self._scheduler_release,
                                            include_uclamp=self.syscalls.uclamp_supported,
                                        )
                                        if status_fb == "gone":
                                            self.state.forget_thread(tid)
                                            continue
                                        if status_fb == "ok":
                                            if rq_fb:
                                                self._sync_relinquished_sched_baseline(
                                                    tid, saved, fb_cur_attr, include_flags=(action == "skip")
                                                )
                                            self.state.clear_thread_owned(tid, rel_fb, pr_fb)
                                            restored_fallback = True
                                        elif status_fb == "partial":
                                            self.state.clear_thread_owned(tid, rel_fb, pr_fb)
                                    if not restored_fallback:
                                        tid_ok = False
                                else:
                                    if sched_relinquished:
                                        self._sync_relinquished_sched_baseline(
                                            tid, saved, cur_attr, include_flags=False
                                        )
                                    if exp_umax_set and cur_attr.sched_util_max not in exp_umax_set:
                                        self.state.refresh_thread_baseline(
                                            tid, uclamp_max=int(cur_attr.sched_util_max)
                                        )
                                        self._refresh_clean_pid_baseline_fields(
                                            pid, leader_start, tid, {"uclamp_max": int(cur_attr.sched_util_max)}
                                        )
                                    self.state.commit_thread_write(
                                        tid,
                                        ("uclamp_min", "flags"),
                                        clear_written_keys=("policy", "nice", "priority", "uclamp_max"),
                                    )
                                    self.state.clear_thread_owned(
                                        tid,
                                        (OWNED_SCHED, OWNED_UCLAMP, OWNED_UCLAMP_MAX),
                                        ("policy", "nice", "priority", "uclamp_max"),
                                    )
                    elif tid_ok:
                        status_r, rel_r, pr_r, rq_r, _err_r = execute_selective_sched_restore(
                            tid,
                            saved,
                            cur_attr,
                            owned,
                            self.syscalls,
                            proc_root=self.proc_root,
                            release=self._scheduler_release,
                            include_uclamp=self.syscalls.uclamp_supported,
                        )
                        if status_r == "gone":
                            self.state.forget_thread(tid)
                            continue
                        if status_r == "ok":
                            if rq_r:
                                self._sync_relinquished_sched_baseline(
                                    tid, saved, cur_attr, include_flags=(action == "skip")
                                )
                            self.state.clear_thread_owned(tid, rel_r, pr_r)
                        elif status_r == "partial":
                            self.state.clear_thread_owned(tid, rel_r, pr_r)
                            tid_ok = False
                        else:
                            tid_ok = False

                if OWNED_IOPRIO in owned:
                    ioprio_status = self._restore_owned_ioprio(tid, saved)
                    if ioprio_status == "gone":
                        self.state.forget_thread(tid)
                        continue
                    if ioprio_status != "ok":
                        tid_ok = False

                if OWNED_TIMERSLACK in owned:
                    slack_status = self._restore_owned_timerslack(tid, saved)
                    if slack_status in ("gone", "reused"):
                        self.state.forget_thread(tid)
                        continue
                    if slack_status != "ok":
                        tid_ok = False

                if tid_ok:
                    if not thread_owned_attrs(saved):
                        self.state.forget_thread(tid)
                    new_applied_tids.add(tid_key)
                else:
                    all_tids_ok = False
                continue

            # Newly observed (unrecorded) thread in Tier 1:
            if _evidence_nonempty(inherited_ev):
                if not self._restore_exact_inherited_tid(
                    tid, pid, leader_start, starttime, cur_attr, inherited_ev, owner_uid=tid_uid
                ):
                    # NEVER fall through into foreground boost when inherited restoration fails (R4-14, R5-05)!
                    all_tids_ok = False
                    continue
                try:
                    cur_attr = self.syscalls.sched_getattr(tid)
                except OSError as exc:
                    if exc.errno != errno.ESRCH:
                        all_tids_ok = False
                    continue

            if (
                uclamp_min == 0
                or not self.syscalls.uclamp_supported
                or not self._can_safely_uclamp_thread(cur_attr)
            ):
                new_applied_tids.add(tid_key)
                continue

            # R6-15: Preserve stronger existing uclamp_min and stricter uclamp_max ceiling!
            eff_new_min = min(max(int(cur_attr.sched_util_min), uclamp_min), int(cur_attr.sched_util_max))
            if eff_new_min <= int(cur_attr.sched_util_min):
                new_applied_tids.add(tid_key)
                continue

            self.state.record_thread(
                tid,
                pid,
                starttime,
                cur_attr,
                ioprio=None,
                timerslack_ns=None,
                pid_starttime=leader_start,
                uid=tid_uid,
                owned=(),
            )
            new_boost_owned = [OWNED_UCLAMP_MIN]
            self.state.begin_thread_write(
                tid,
                new_boost_owned,
                pending={"uclamp_min": eff_new_min, "flags": SCHED_FLAG_RESET_ON_FORK},
            )
            if not self._persist_before_mutation():
                self.state.forget_thread(tid)
                self.state.dirty = True
                all_tids_ok = False
                continue

            # R7-01: Revalidate generation, UID, and live scheduler eligibility AFTER persistence flush!
            rev_st, _fresh = self._revalidate_thread_before_mutation(
                pid,
                tid,
                leader_start,
                starttime,
                expected_uid=tid_uid,
                expected_attr=cur_attr,
                require_unprotected=True,
                check_sched_unchanged=True,
                check_umin=int(cur_attr.sched_util_min),
                check_umax=int(cur_attr.sched_util_max),
            )
            if rev_st != "ok":
                self.state.forget_thread(tid)
                self._persist_before_mutation()
                if rev_st != "gone":
                    all_tids_ok = False
                continue

            self._update_clean_pid_baseline(pid, leader_start, self.state.threads[str(tid)])

            boost = self._build_uclamp_only_attr(
                cur_attr,
                uclamp_min=eff_new_min,
                uclamp_max=None,
            )
            try:
                self.syscalls.sched_setattr(tid, boost)
            except OSError as exc:
                self.state.forget_thread(tid)
                self._persist_before_mutation()
                if exc.errno == errno.EINVAL:
                    new_applied_tids.add(tid_key)
                    continue
                all_tids_ok = False
                continue
            self.state.commit_thread_write(tid, ("uclamp_min", "flags"))
            new_applied_tids.add(tid_key)

        if all_tids_ok and not self._has_pending_inherited_for_pid(pid) and self._finish_inheritance(pid, seen):
            self._pid_tier3_written.pop((pid, leader_start), None)
            self._pid_pre_target_tids.pop((pid, leader_start), None)
            self._pid_pre_target_ppid.pop((pid, leader_start), None)
            self._pending_restore_pids.discard(pid)
        else:
            self._pending_restore_pids.add(pid)
            all_tids_ok = False
        self._applied_pid_state[pid] = desired_state
        self._applied_pid_tids[pid] = new_applied_tids
        self._applied_pid_protected_tids[pid] = new_protected_tids
        return all_tids_ok

    @staticmethod
    def _saved_sched_drifted(saved: dict | None, cur_attr: SchedAttr) -> bool:
        """Return True if live scheduler/clamp/flag state drifted from any expected daemon-written target (R7-17)."""
        if saved is None:
            return False
        if OWNED_RESET_ON_FORK in thread_owned_attrs(saved):
            # Release reset flags installed by older versions.
            return True
        for key, live_val in (
            ("policy", int(cur_attr.sched_policy)),
            ("nice", int(cur_attr.sched_nice)),
            ("priority", int(cur_attr.sched_priority)),
            ("uclamp_min", int(cur_attr.sched_util_min)),
            ("uclamp_max", int(cur_attr.sched_util_max)),
        ):
            exp_vals, exp_bad = inspect_expected_written_values(saved, key)
            if exp_bad or (exp_vals and live_val not in exp_vals):
                return True
        exp_flags, exp_flags_bad = inspect_expected_written_values(saved, "flags")
        if exp_flags_bad:
            return True
        if exp_flags:
            live_reset = int(cur_attr.sched_flags) & SCHED_FLAG_RESET_ON_FORK
            if live_reset not in {f & SCHED_FLAG_RESET_ON_FORK for f in exp_flags}:
                return True
        return False

    def _reconcile_pending_inherited_for_pid(self, pid: int) -> bool:
        """Reconcile any startup/retained pending_inherited entries for pid independently of Tier-3 grace (R7-05)."""
        leader_start = self._ensure_pid_generation(pid)
        all_ok = True
        for tid_key, (rec_pid, p_base, _pev) in list(self._pending_inherited_tids.items()):
            if rec_pid != pid:
                continue
            cand_tid, cand_st = tid_key
            st_status, live_st = inspect_proc_starttime(cand_tid, proc_root=self.proc_root)
            if st_status == PROC_STATUS_GONE:
                self._forget_pending_inherited_key(tid_key)
                self._relinquished_attrs.pop(tid_key, None)
                continue
            if st_status != PROC_STATUS_OK or live_st is None:
                all_ok = False
                continue
            if live_st != cand_st:
                self._forget_pending_inherited_key(tid_key)
                self._relinquished_attrs.pop(tid_key, None)
                continue
            p_uid = parse_valid_uid(p_base.get("uid"))
            if p_uid is None:
                p_uid = self._current_session_uid
            uid_res = inspect_pid_uid_access(cand_tid, p_uid, proc_root=self.proc_root)
            if uid_res == UID_CHECK_ERROR:
                all_ok = False
                continue
            if uid_res != UID_CHECK_MATCH:
                self._forget_pending_inherited_key(tid_key)
                continue
            cur_attr: SchedAttr | None = None
            try:
                cur_attr = self.syscalls.sched_getattr(cand_tid)
            except OSError as exc:
                if exc.errno == errno.ESRCH:
                    self._forget_pending_inherited_key(tid_key)
                    continue
                all_ok = False
            eff_ls = (
                leader_start
                if leader_start is not None
                else parse_valid_int(p_base.get("pid_starttime"), min_val=0)
            )
            if not self._reconcile_pending_inherited_tid(cand_tid, pid, eff_ls, cand_st, cur_attr):
                all_ok = False
        if all_ok and not self._has_pending_inherited_for_pid(pid):
            has_saved = any(
                parse_valid_id(e.get("pid")) == pid or k == str(pid)
                for k, e in self.state.threads.items()
            )
            if not has_saved:
                self._pending_restore_pids.discard(pid)
        return all_ok

    def _apply_tier3_pid(
        self,
        pid: int,
        ecore_cap: int | None,
        timerslack_ns: int | None = None,
        *,
        cg_dir: str | None = None,
        thread_demotion: bool | None = None,
    ) -> bool:
        leader_start = self._ensure_pid_generation(pid)
        if leader_start is None:
            return False
        if cg_dir is None:
            cg_dir = read_proc_cgroup_path(pid, proc_root=self.proc_root, cgroup_root=self.cgroup_root)

        use_thread_demotion = (
            (self.config.tier3_thread_demotion == "on")
            if thread_demotion is None
            else bool(thread_demotion)
        )
        eff_cap = ecore_cap if self.syscalls.uclamp_supported else None
        desired_state = (
            leader_start,
            (TIER_HIDDEN, None, eff_cap, timerslack_ns, use_thread_demotion),
        )
        same_state = self._applied_pid_state.get(pid) == desired_state
        already_tids = self._applied_pid_tids.get(pid, set()) if same_state else set()
        prev_protected_tids = self._applied_pid_protected_tids.get(pid, set()) if same_state else set()
        new_applied_tids: set[tuple[int, int]] = set()
        new_protected_tids: set[tuple[int, int]] = set()

        live_tids, tids_complete = _list_tids_for_pid_checked(pid, proc_root=self.proc_root)
        if not self._stage_released_workers(pid, leader_start, live_tids, tids_complete):
            return False
        # Process leader thread first so generation-scoped clean baselines capture leader defaults first.
        if pid in live_tids:
            live_tids = [pid] + [t for t in live_tids if t != pid]
        all_tids_ok = tids_complete
        # R6-19, R7-20: Sweep disappeared AND immediately reused ordinary/pending_inherited TIDs!
        if not self._sweep_disappeared_pid_records(pid, leader_start, set(live_tids)):
            all_tids_ok = False

        # Immutable pre-pass snapshots of provenance evidence & per-target exclusions (R5-06, R6-09, R6-10, R7-07)!
        gen_key = (pid, leader_start)
        pre_pass_pid_ev = _copy_evidence(self._pid_tier3_written.get(gen_key))
        pre_pass_pid_excl = {
            tk: set(s) for tk, s in (self._pid_pre_target_tids.get(gen_key) or {}).items()
        }
        if cg_dir and is_isolated_app_cgroup(cg_dir):
            cg_info_pre = self._cg_tier3_info.get(cg_dir) or {}
            pre_pass_cg_ev = _copy_evidence(cg_info_pre.get("written"))
            pre_pass_cg_excl = {
                tk: set(s) for tk, s in (cg_info_pre.get("pre_tids_by_target") or {}).items()
            }
        else:
            pre_pass_cg_ev = _new_evidence()
            pre_pass_cg_excl = {}

        inheritable_ready = tids_complete

        for tid in live_tids:
            st_status, starttime = inspect_proc_starttime(tid, proc_root=self.proc_root)
            if st_status == PROC_STATUS_GONE:
                self.state.forget_thread(tid)
                continue
            if st_status != PROC_STATUS_OK or starttime is None:
                all_tids_ok = False
                continue
            tid_key = (tid, starttime)
            # R7-20: Prune stale in-memory/persistent pending_inherited generations for reused numeric tid!
            for stale_pk in [k for k in self._pending_inherited_tids if k[0] == tid and k[1] != starttime]:
                self._forget_pending_inherited_key(stale_pk)
                self._relinquished_attrs.pop(stale_pk, None)
            p_rec = self.state.pending_inherited.get(str(tid))
            if p_rec is not None and p_rec.get("starttime") != starttime:
                self.state.forget_pending_inherited(tid)

            saved = self.state.threads.get(str(tid))
            if saved is not None:
                saved_st = parse_valid_int(saved.get("starttime"), min_val=0)
                saved_pid_st = parse_valid_int(saved.get("pid_starttime"), min_val=0)
                if saved_st is None:
                    all_tids_ok = False
                    continue
                if saved_st != starttime or (saved_pid_st is not None and saved_pid_st != leader_start):
                    self.state.forget_thread(tid)
                    saved = None

            uid_res = inspect_pid_uid_access(tid, self._current_session_uid, proc_root=self.proc_root)
            if uid_res == UID_CHECK_ERROR:
                all_tids_ok = False
                continue
            if uid_res == UID_CHECK_GONE:
                self.state.forget_thread(tid)
                self._forget_pending_inherited_key(tid_key)
                continue
            if uid_res != UID_CHECK_MATCH:
                continue
            tid_uid = self._resolve_tid_uid(tid)
            if tid_uid is not None:
                self._pid_owner_uid.setdefault(gen_key, tid_uid)

            # Identify inheritance source strictly from immutable pre-pass evidence BEFORE sched_getattr() (R6-05, R7-07)!
            inherited_ev = self._find_inherited_tier3_source(
                pid,
                tid,
                leader_start,
                starttime,
                cg_dir,
                snapshot_pid_ev=pre_pass_pid_ev,
                snapshot_cg_ev=pre_pass_cg_ev,
                snapshot_pid_excl=pre_pass_pid_excl,
                snapshot_cg_excl=pre_pass_cg_excl,
                use_snapshot_only=True,
            )

            # Revalidate live protected-policy status BEFORE accepting cached per-TID success (R6-07)!
            try:
                cur_attr = self.syscalls.sched_getattr(tid)
            except OSError as exc:
                if exc.errno == errno.ESRCH:
                    self.state.forget_thread(tid)
                    self._forget_pending_inherited_key(tid_key)
                    continue
                all_tids_ok = False
                # R7-05, R7-15: Still reconcile pending_inherited & dropped readable attrs on sched_getattr EIO!
                if saved is not None:
                    so_err = thread_owned_attrs(saved)
                    tid_gone_err = False
                    if OWNED_IOPRIO in so_err and not use_thread_demotion:
                        if self._restore_owned_ioprio(tid, saved) == "gone":
                            self.state.forget_thread(tid)
                            self._forget_pending_inherited_key(tid_key)
                            tid_gone_err = True
                    if not tid_gone_err and OWNED_TIMERSLACK in so_err and timerslack_ns is None:
                        if self._restore_owned_timerslack(tid, saved) in ("gone", "reused"):
                            self.state.forget_thread(tid)
                            self._forget_pending_inherited_key(tid_key)
                            tid_gone_err = True
                    if tid_gone_err:
                        continue
                    if not thread_owned_attrs(saved):
                        self.state.forget_thread(tid)
                        saved = None
                if tid_key in self._pending_inherited_tids:
                    self._reconcile_pending_inherited_tid(tid, pid, leader_start, starttime, None)
                missing_on_err = self._unowned_inherited_evidence(saved, inherited_ev, tid_key=tid_key)
                if _evidence_nonempty(missing_on_err):
                    self._record_pending_inherited(
                        pid, tid, starttime, None, missing_on_err, pid_starttime=leader_start, uid=tid_uid
                    )
                continue

            is_protected = cur_attr.sched_policy in PROTECTED_POLICIES
            was_protected = tid_key in prev_protected_tids
            if (
                tid_key in already_tids
                and not is_protected
                and not was_protected
                and not self._saved_sched_drifted(saved, cur_attr)
                and tid_key not in self._pending_inherited_tids
            ):
                new_applied_tids.add(tid_key)
                continue

            if is_protected:
                # Thread became RT/DL/IDLE/EXT (even if previously cached in Tier 3!): invalidate cache & immediately
                # restore all daemon-owned AND unresolved inherited non-sched attrs (R3-11, R4-14, R5-05, R6-07).
                # Preserve children of the former source before replacing
                # its I/O and slack evidence with the protected profile.
                if saved is not None and not self._stage_existing_siblings(pid, leader_start):
                    all_tids_ok = False
                    continue
                rt_ok = True
                rt_missing = self._unowned_inherited_evidence(saved, inherited_ev, tid_key=tid_key)
                if saved is not None:
                    if not self._restore_thread_entry(tid, saved):
                        rt_ok = False
                if tid_key in self._pending_inherited_tids:
                    if not self._reconcile_pending_inherited_tid(tid, pid, leader_start, starttime, cur_attr):
                        rt_ok = False
                if _evidence_nonempty(rt_missing):
                    if not self._restore_exact_inherited_tid(
                        tid, pid, leader_start, starttime, cur_attr, rt_missing, owner_uid=tid_uid
                    ):
                        rt_ok = False
                # A protected worker can still fork a child with legitimate
                # IDLE I/O or an existing long timer slack. Include it in the
                # same source comparison as ordinary workers.
                if rt_ok and (use_thread_demotion or timerslack_ns is not None):
                    unchanged_io = unchanged_slack = None
                    if use_thread_demotion:
                        try:
                            unchanged_io = parse_valid_ioprio(self.syscalls.ioprio_get(tid, who=IOPRIO_WHO_PROCESS))
                        except OSError:
                            pass
                        if unchanged_io is None:
                            rt_ok = False
                    if timerslack_ns is not None:
                        slack_status, unchanged_slack = inspect_proc_timerslack_ns(tid, proc_root=self.proc_root)
                        if slack_status != PROC_STATUS_OK:
                            rt_ok = False
                    self._record_unchanged_tier3_attr(
                        pid, leader_start, cg_dir, tid_key,
                        profile_sched=_fork_sched_tuple(cur_attr.sched_policy, cur_attr.sched_nice, cur_attr.sched_flags),
                        ioprio=unchanged_io, slack=unchanged_slack,
                    )
                if rt_ok:
                    new_applied_tids.add(tid_key)
                    new_protected_tids.add(tid_key)
                else:
                    all_tids_ok = False
                continue

            # R7-05: Reconcile generation-matched pending_inherited evidence BEFORE no-action & enforcement branches!
            if tid_key in self._pending_inherited_tids:
                if not self._reconcile_pending_inherited_tid(tid, pid, leader_start, starttime, cur_attr):
                    all_tids_ok = False
                    continue
                saved = self.state.threads.get(str(tid))
                try:
                    cur_attr = self.syscalls.sched_getattr(tid)
                except OSError as exc:
                    if exc.errno == errno.ESRCH:
                        self.state.forget_thread(tid)
                        continue
                    all_tids_ok = False
                    continue
                if cur_attr.sched_policy in PROTECTED_POLICIES:
                    all_tids_ok = False
                    continue

            cur_owned = thread_owned_attrs(saved) if saved is not None else set()
            want_ioprio = use_thread_demotion and inheritable_ready
            want_sched = use_thread_demotion and inheritable_ready
            if (want_sched and self.syscalls.split_fair_updates
                    and cur_attr.sched_policy == SCHED_NORMAL and cur_attr.sched_nice < 10
                    and self.syscalls.fair_slice_runtime(tid, cur_attr, self.proc_root) is None):
                # Older kernels cannot identify a custom slice equal to
                # the default. Keep the other independent controls usable.
                want_sched = False
            want_uclamp = (
                eff_cap is not None
                and self.syscalls.uclamp_supported
                and self._can_safely_uclamp_thread(cur_attr, saved)
            )
            want_slack = (timerslack_ns is not None) and inheritable_ready

            drop_sched = (OWNED_SCHED in cur_owned) and not use_thread_demotion
            drop_ioprio = (OWNED_IOPRIO in cur_owned) and not use_thread_demotion
            drop_uclamp = bool(cur_owned & UCLAMP_OWNED_ATTRS) and not want_uclamp
            drop_reset_only = (
                OWNED_RESET_ON_FORK in cur_owned
                and not want_sched
                and not want_uclamp
                and not drop_sched
                and not drop_uclamp
            )
            drop_slack = (OWNED_TIMERSLACK in cur_owned) and (timerslack_ns is None)

            if not (
                want_sched or want_ioprio or want_uclamp or want_slack
                or drop_sched or drop_ioprio or drop_uclamp or drop_reset_only or drop_slack
            ):
                if inheritable_ready and tid_key not in self._pending_inherited_tids:
                    new_applied_tids.add(tid_key)
                continue

            cur_sched_tuple = (int(cur_attr.sched_policy), int(cur_attr.sched_nice))
            # Incoming evidence matches the observed thread. Outgoing I/O
            # and slack rules match what this thread's children inherit.
            source_sched = _fork_sched_tuple(*cur_sched_tuple, cur_attr.sched_flags)
            if inherited_ev:
                _narrow_inheritance(inherited_ev, cur_sched_tuple)
            sched_corrupt = False
            uclamp_corrupt = False
            ioprio_corrupt = False
            slack_corrupt = False
            tid_ok = inheritable_ready
            ioprio_inspected = False
            ioprio_read_failed = False
            cur_ioprio_live: int | None = None
            slack_inspected = False
            slack_read_failed = False
            cur_slack_live: int | None = None
            has_umin_ownership = False
            has_umax_ownership = False
            legacy_uclamp = False
            exp_umin_vals: set[int] = set()
            exp_umax_vals: set[int] = set()

            if saved is None:
                base_attr = cur_attr.clone()
                inh_confirmed_owned: set[str] = set()
                inh_confirmed_written: dict[str, int] = {}

                # R6-04, R6-09, R6-10, R7-08, R7-09: Match provenance-linked inherited attrs!
                matched_sched = _lookup_inherited_sched(
                    inherited_ev, int(cur_attr.sched_policy), int(cur_attr.sched_nice)
                )
                if matched_sched is not None:
                    op, on, opr, ofl = matched_sched
                    base_attr.sched_policy = op
                    base_attr.sched_nice = on
                    base_attr.sched_priority = opr
                    base_attr.sched_flags = ofl
                    inh_confirmed_owned.add(OWNED_SCHED)
                    inh_confirmed_written["policy"] = int(cur_attr.sched_policy)
                    inh_confirmed_written["nice"] = int(cur_attr.sched_nice)

                orig_ioprio: int | None = None
                if want_ioprio or (inherited_ev and inherited_ev.get("ioprio_map")):
                    ioprio_inspected = True
                    try:
                        raw_ioprio = self.syscalls.ioprio_get(tid, who=IOPRIO_WHO_PROCESS)
                    except OSError:
                        raw_ioprio = None
                    cur_ioprio_live = parse_valid_ioprio(raw_ioprio)
                    if cur_ioprio_live is None:
                        ioprio_read_failed = True
                    else:
                        matched_io = _lookup_inherited_ioprio(
                            inherited_ev, cur_ioprio_live, cur_sched=cur_sched_tuple
                        )
                        if matched_io is not None:
                            orig_ioprio = matched_io
                            inh_confirmed_owned.add(OWNED_IOPRIO)
                            inh_confirmed_written["ioprio"] = cur_ioprio_live
                        elif want_ioprio:
                            orig_ioprio = cur_ioprio_live

                orig_slack: int | None = None
                if want_slack or (inherited_ev and inherited_ev.get("slack_map")):
                    slack_inspected = True
                    ts_status, cur_slack_live = inspect_proc_timerslack_ns(tid, proc_root=self.proc_root)
                    if ts_status != PROC_STATUS_OK or cur_slack_live is None:
                        slack_read_failed = True
                        cur_slack_live = None
                    else:
                        matched_sl = _lookup_inherited_slack(
                            inherited_ev, int(cur_slack_live), cur_sched=cur_sched_tuple
                        )
                        if matched_sl is not None:
                            orig_slack = matched_sl
                            inh_confirmed_owned.add(OWNED_TIMERSLACK)
                            inh_confirmed_written["timerslack_ns"] = int(cur_slack_live)
                        elif want_slack:
                            orig_slack = int(cur_slack_live)

                # Preserve stricter application ceiling: never raise uclamp_max above thread's own ceiling (R5-10)!
                if want_uclamp and eff_cap is not None and int(base_attr.sched_util_max) < int(eff_cap):
                    want_uclamp = False

                need_slack_write = (
                    want_slack
                    and orig_slack is not None
                    and int(timerslack_ns) > int(orig_slack)
                )
                need_ioprio_write = want_ioprio and orig_ioprio is not None
                if not (want_sched or need_ioprio_write or want_uclamp or need_slack_write or inh_confirmed_owned):
                    # R7-09: Record legitimate pre-existing unchanged target values before skipping!
                    unch_io = (
                        cur_ioprio_live
                        if (want_ioprio and cur_ioprio_live == ioprio_prio_value(IOPRIO_CLASS_IDLE, 0))
                        else None
                    )
                    unch_sl = (
                        int(cur_slack_live)
                        if (want_slack and cur_slack_live is not None and int(cur_slack_live) >= int(timerslack_ns))
                        else None
                    )
                    if unch_io is not None or unch_sl is not None:
                        self._record_unchanged_tier3_attr(
                            pid,
                            leader_start,
                            cg_dir,
                            tid_key,
                            profile_sched=source_sched,
                            ioprio=unch_io,
                            slack=unch_sl,
                        )
                    if _evidence_nonempty(inherited_ev):
                        unresolved_early = _new_evidence()
                        if ioprio_read_failed and inherited_ev["ioprio_map"]:
                            unresolved_early["ioprio_map"] = {k: set(s) for k, s in inherited_ev["ioprio_map"].items()}
                        if slack_read_failed and inherited_ev["slack_map"]:
                            unresolved_early["slack_map"] = {k: set(s) for k, s in inherited_ev["slack_map"].items()}
                        if _evidence_nonempty(unresolved_early):
                            self._record_pending_inherited(
                                pid, tid, starttime, None, unresolved_early, pid_starttime=leader_start, uid=tid_uid
                            )
                            all_tids_ok = False
                            continue
                    if (want_ioprio and orig_ioprio is None) or slack_read_failed:
                        all_tids_ok = False
                    elif inheritable_ready:
                        new_applied_tids.add(tid_key)
                    continue

                self.state.record_thread(
                    tid,
                    pid,
                    starttime,
                    base_attr,
                    ioprio=orig_ioprio,
                    timerslack_ns=orig_slack,
                    pid_starttime=leader_start,
                    uid=tid_uid,
                    owned=sorted(inh_confirmed_owned),
                    written=inh_confirmed_written or None,
                )
                saved = self.state.threads[str(tid)]
                cur_owned = thread_owned_attrs(saved)
                if inh_confirmed_owned:
                    if not self._persist_before_mutation():
                        tid_ok = False
                    # The worker can acquire RT scheduling or change identity
                    # during its first ownership flush, even before a direct
                    # restore without a subsequent write transaction.
                    status, fresh = self._revalidate_thread_before_mutation(
                        pid, tid, leader_start, starttime, expected_uid=tid_uid,
                        expected_attr=cur_attr, check_sched_unchanged=True,
                        check_umin=int(cur_attr.sched_util_min),
                        check_umax=int(cur_attr.sched_util_max),
                    )
                    if status != "ok" or fresh is None:
                        if status == "gone":
                            self.state.forget_thread(tid)
                        else:
                            all_tids_ok = False
                        continue
                    cur_attr = fresh
                    drop_sched = (OWNED_SCHED in cur_owned) and not use_thread_demotion
                    drop_ioprio = (OWNED_IOPRIO in cur_owned) and not use_thread_demotion
                    drop_slack = (OWNED_TIMERSLACK in cur_owned) and (timerslack_ns is None)
                if tid == pid and not _evidence_nonempty(self._pid_tier3_written.get(gen_key)):
                    self._pre_demotion_pid_baseline[gen_key] = dict(saved)
                else:
                    self._update_clean_pid_baseline(pid, leader_start, saved)
            else:
                # Existing saved record: inspect EVERY affected live attribute against BOTH confirmed
                # and pending targets BEFORE reacquisition; relinquish independent app changes, record
                # relinquishment so historical inheritance NEVER reclaims them (R7-08), refresh baselines,
                # and reassess whether a mutation is still needed (R6-04, R6-08, R6-09, R6-10, R7-12, R7-17)!
                exp_pol_vals, exp_pol_bad = inspect_expected_written_values(saved, "policy")
                exp_nic_vals, exp_nic_bad = inspect_expected_written_values(saved, "nice")
                exp_umin_vals, exp_umin_bad = inspect_expected_written_values(saved, "uclamp_min")
                exp_umax_vals, exp_umax_bad = inspect_expected_written_values(saved, "uclamp_max")
                exp_io_vals, exp_io_bad = inspect_expected_written_values(saved, "ioprio")
                exp_sl_vals, exp_sl_bad = inspect_expected_written_values(saved, "timerslack_ns")

                has_sched_ownership = (
                    OWNED_SCHED in cur_owned
                    or bool(exp_pol_vals)
                    or bool(exp_nic_vals)
                    or exp_pol_bad
                    or exp_nic_bad
                )
                has_explicit_owned = isinstance(saved.get("owned"), list)
                legacy_uclamp = (
                    OWNED_UCLAMP in cur_owned
                    and not has_explicit_owned
                    and not (exp_umin_vals or exp_umax_vals or exp_umin_bad or exp_umax_bad)
                )
                has_umin_ownership = bool(exp_umin_vals) or exp_umin_bad or legacy_uclamp or (OWNED_UCLAMP_MIN in cur_owned)
                has_umax_ownership = bool(exp_umax_vals) or exp_umax_bad or legacy_uclamp or (OWNED_UCLAMP_MAX in cur_owned)
                has_uclamp_ownership = has_umin_ownership or has_umax_ownership
                has_reset_ownership = OWNED_RESET_ON_FORK in cur_owned
                has_ioprio_ownership = (
                    OWNED_IOPRIO in cur_owned
                    or bool(exp_io_vals)
                    or exp_io_bad
                )
                has_slack_ownership = (
                    OWNED_TIMERSLACK in cur_owned
                    or bool(exp_sl_vals)
                    or exp_sl_bad
                )

                if want_sched:
                    if has_sched_ownership:
                        if (
                            parse_valid_int(saved.get("policy"), min_val=0) is None
                            or parse_valid_int(saved.get("nice")) is None
                            or exp_pol_bad
                            or exp_nic_bad
                        ):
                            sched_corrupt = True
                            tid_ok = False
                        elif (exp_pol_vals and int(cur_attr.sched_policy) not in exp_pol_vals) or (
                            exp_nic_vals and int(cur_attr.sched_nice) not in exp_nic_vals
                            and not fair_transition_in_progress(saved, cur_attr)
                        ):
                            if not self._stage_existing_siblings(pid, leader_start):
                                all_tids_ok = False
                                continue
                            # Keep ownership of a retained policy or static
                            # nice while adopting the independent change.
                            retained = retained_fair_baseline(saved, cur_attr) if OWNED_SCHED in cur_owned else None
                            if retained is None:
                                self._mark_attr_relinquished(tid, starttime, OWNED_SCHED)
                                if inherited_ev:
                                    inherited_ev["sched_map"].clear()
                                self.state.clear_thread_owned(tid, (OWNED_SCHED,), ("policy", "nice", "priority"))
                                cur_owned = thread_owned_attrs(saved)
                                has_sched_ownership = False
                            sched_updates = {
                                "policy": int(cur_attr.sched_policy) if retained is None else retained[0],
                                "nice": int(cur_attr.sched_nice) if retained is None else retained[1],
                                "priority": int(cur_attr.sched_priority),
                            }
                            if not has_uclamp_ownership and not has_reset_ownership:
                                sched_updates["flags"] = int(cur_attr.sched_flags)
                            self.state.refresh_thread_baseline(tid, **sched_updates)
                            self._refresh_clean_pid_baseline_fields(pid, leader_start, tid, sched_updates)
                    if not has_sched_ownership and not sched_corrupt:
                        matched_sched = (
                            None
                            if OWNED_SCHED in self._relinquished_attrs.get(tid_key, ())
                            else _lookup_inherited_sched(
                                inherited_ev, int(cur_attr.sched_policy), int(cur_attr.sched_nice)
                            )
                        )
                        if matched_sched is not None:
                            op, on, opr, ofl = matched_sched
                            sched_updates = {"policy": op, "nice": on, "priority": opr}
                            if not has_uclamp_ownership and not has_reset_ownership:
                                sched_updates["flags"] = ofl
                            self.state.refresh_thread_baseline(tid, **sched_updates)
                            self._refresh_clean_pid_baseline_fields(pid, leader_start, tid, sched_updates)
                            self.state.mark_thread_owned(
                                tid,
                                (OWNED_SCHED,),
                                written={"policy": int(cur_attr.sched_policy), "nice": int(cur_attr.sched_nice)},
                            )
                            cur_owned = thread_owned_attrs(saved)
                        else:
                            sched_updates = {
                                "policy": int(cur_attr.sched_policy),
                                "nice": int(cur_attr.sched_nice),
                                "priority": int(cur_attr.sched_priority),
                            }
                            if not has_uclamp_ownership and not has_reset_ownership:
                                sched_updates["flags"] = int(cur_attr.sched_flags)
                            self.state.refresh_thread_baseline(tid, **sched_updates)
                            self._refresh_clean_pid_baseline_fields(pid, leader_start, tid, sched_updates)

                if want_uclamp:
                    uclamp_updates: dict[str, int] = {}
                    if has_umin_ownership:
                        if parse_valid_int(saved.get("uclamp_min"), min_val=0) is None or exp_umin_bad:
                            uclamp_corrupt = True
                            tid_ok = False
                    else:
                        uclamp_updates["uclamp_min"] = int(cur_attr.sched_util_min)

                    if has_umax_ownership:
                        if parse_valid_int(saved.get("uclamp_max"), min_val=0) is None or exp_umax_bad:
                            uclamp_corrupt = True
                            tid_ok = False
                        elif exp_umax_vals and int(cur_attr.sched_util_max) not in exp_umax_vals:
                            # R6-08, R7-12, R7-17: App independently changed uclamp_max away from our cap:
                            # relinquish ONLY uclamp_max (keeping OWNED_RESET_ON_FORK intact!) & refresh baseline!
                            uclamp_updates["uclamp_max"] = int(cur_attr.sched_util_max)
                            drop_max_attrs = (
                                (OWNED_UCLAMP_MAX, OWNED_UCLAMP) if not has_umin_ownership else (OWNED_UCLAMP_MAX,)
                            )
                            if has_umin_ownership and OWNED_UCLAMP in cur_owned and OWNED_UCLAMP_MIN not in cur_owned:
                                self.state.mark_thread_owned(tid, (OWNED_UCLAMP_MIN,))
                                drop_max_attrs = (OWNED_UCLAMP_MAX, OWNED_UCLAMP)
                            self.state.clear_thread_owned(tid, drop_max_attrs, ("uclamp_max",))
                            cur_owned = thread_owned_attrs(saved)
                            has_umax_ownership = False
                            exp_umax_vals = set()
                    else:
                        uclamp_updates["uclamp_max"] = int(cur_attr.sched_util_max)

                    if uclamp_updates and not uclamp_corrupt:
                        self.state.refresh_thread_baseline(tid, **uclamp_updates)
                        self._refresh_clean_pid_baseline_fields(pid, leader_start, tid, uclamp_updates)

                    # Preserve stricter application ceiling: never raise uclamp_max above thread's baseline (R5-10)!
                    if not uclamp_corrupt and eff_cap is not None:
                        base_umax_chk = parse_valid_int(saved.get("uclamp_max"), min_val=0)
                        if base_umax_chk is not None and base_umax_chk < int(eff_cap):
                            want_uclamp = False
                            if has_umin_ownership or has_umax_ownership:
                                drop_uclamp = True
                            elif OWNED_RESET_ON_FORK in cur_owned and not want_sched and not drop_sched:
                                drop_reset_only = True

                if want_ioprio:
                    if has_ioprio_ownership:
                        if parse_valid_ioprio(saved.get("ioprio")) is None or exp_io_bad:
                            ioprio_corrupt = True
                            tid_ok = False
                        else:
                            ioprio_inspected = True
                            try:
                                raw_ioprio = self.syscalls.ioprio_get(tid, who=IOPRIO_WHO_PROCESS)
                            except OSError as exc:
                                if exc.errno == errno.ESRCH:
                                    self.state.forget_thread(tid)
                                    continue
                                raw_ioprio = None
                            cur_ioprio_live = parse_valid_ioprio(raw_ioprio)
                            if cur_ioprio_live is None:
                                ioprio_read_failed = True
                                ioprio_corrupt = True
                                tid_ok = False
                            elif exp_io_vals and cur_ioprio_live not in exp_io_vals:
                                # R6-08, R7-08: Independent app change -> relinquish & block historical reclaim!
                                if not self._stage_existing_siblings(pid, leader_start):
                                    all_tids_ok = False
                                    continue
                                self._mark_attr_relinquished(tid, starttime, OWNED_IOPRIO)
                                if inherited_ev:
                                    inherited_ev["ioprio_map"].clear()
                                self.state.clear_thread_owned(tid, (OWNED_IOPRIO,), ("ioprio",))
                                self.state.refresh_thread_baseline(tid, ioprio=cur_ioprio_live)
                                self._refresh_clean_pid_baseline_fields(
                                    pid, leader_start, tid, {"ioprio": cur_ioprio_live}
                                )
                                cur_owned = thread_owned_attrs(saved)
                                has_ioprio_ownership = False
                    if not has_ioprio_ownership and not ioprio_corrupt:
                        if not ioprio_inspected:
                            ioprio_inspected = True
                            try:
                                raw_ioprio = self.syscalls.ioprio_get(tid, who=IOPRIO_WHO_PROCESS)
                            except OSError as exc:
                                if exc.errno == errno.ESRCH:
                                    self.state.forget_thread(tid)
                                    continue
                                raw_ioprio = None
                            cur_ioprio_live = parse_valid_ioprio(raw_ioprio)
                        if cur_ioprio_live is None:
                            ioprio_read_failed = True
                            self.state.refresh_thread_baseline(tid, ioprio=None)
                            tid_ok = False
                        else:
                            matched_io = (
                                None
                                if OWNED_IOPRIO in self._relinquished_attrs.get(tid_key, ())
                                else _lookup_inherited_ioprio(
                                    inherited_ev, cur_ioprio_live, cur_sched=cur_sched_tuple
                                )
                            )
                            if matched_io is not None:
                                self.state.refresh_thread_baseline(tid, ioprio=matched_io)
                                self._refresh_clean_pid_baseline_fields(pid, leader_start, tid, {"ioprio": matched_io})
                                self.state.mark_thread_owned(tid, (OWNED_IOPRIO,), written={"ioprio": cur_ioprio_live})
                                cur_owned = thread_owned_attrs(saved)
                            else:
                                self.state.refresh_thread_baseline(tid, ioprio=cur_ioprio_live)
                                self._refresh_clean_pid_baseline_fields(
                                    pid, leader_start, tid, {"ioprio": cur_ioprio_live}
                                )

                if want_slack:
                    if has_slack_ownership:
                        if parse_valid_int(saved.get("timerslack_ns"), min_val=0) is None or exp_sl_bad:
                            slack_corrupt = True
                            tid_ok = False
                        else:
                            slack_inspected = True
                            ts_status, cur_slack_live = inspect_proc_timerslack_ns(tid, proc_root=self.proc_root)
                            if ts_status != PROC_STATUS_OK or cur_slack_live is None:
                                slack_read_failed = True
                                cur_slack_live = None
                                slack_corrupt = True
                                tid_ok = False
                            elif exp_sl_vals and int(cur_slack_live) not in exp_sl_vals:
                                # R6-08, R7-08: Independent app change -> relinquish & block historical reclaim!
                                if not self._stage_existing_siblings(pid, leader_start):
                                    all_tids_ok = False
                                    continue
                                self._mark_attr_relinquished(tid, starttime, OWNED_TIMERSLACK)
                                if inherited_ev:
                                    inherited_ev["slack_map"].clear()
                                self.state.clear_thread_owned(tid, (OWNED_TIMERSLACK,), ("timerslack_ns",))
                                self.state.refresh_thread_baseline(tid, timerslack_ns=int(cur_slack_live))
                                self._refresh_clean_pid_baseline_fields(
                                    pid, leader_start, tid, {"timerslack_ns": int(cur_slack_live)}
                                )
                                cur_owned = thread_owned_attrs(saved)
                                has_slack_ownership = False
                    if not has_slack_ownership and not slack_corrupt:
                        if not slack_inspected:
                            slack_inspected = True
                            ts_status, cur_slack_live = inspect_proc_timerslack_ns(tid, proc_root=self.proc_root)
                            if ts_status != PROC_STATUS_OK or cur_slack_live is None:
                                slack_read_failed = True
                                cur_slack_live = None
                        if cur_slack_live is None:
                            self.state.refresh_thread_baseline(tid, timerslack_ns=None)
                            tid_ok = False
                        else:
                            matched_sl = (
                                None
                                if OWNED_TIMERSLACK in self._relinquished_attrs.get(tid_key, ())
                                else _lookup_inherited_slack(
                                    inherited_ev, int(cur_slack_live), cur_sched=cur_sched_tuple
                                )
                            )
                            if matched_sl is not None:
                                self.state.refresh_thread_baseline(tid, timerslack_ns=matched_sl)
                                self._refresh_clean_pid_baseline_fields(
                                    pid, leader_start, tid, {"timerslack_ns": matched_sl}
                                )
                                self.state.mark_thread_owned(
                                    tid, (OWNED_TIMERSLACK,), written={"timerslack_ns": int(cur_slack_live)}
                                )
                                cur_owned = thread_owned_attrs(saved)
                            else:
                                self.state.refresh_thread_baseline(tid, timerslack_ns=int(cur_slack_live))
                                self._refresh_clean_pid_baseline_fields(
                                    pid, leader_start, tid, {"timerslack_ns": int(cur_slack_live)}
                                )

                self._update_clean_pid_baseline(pid, leader_start, saved)

            written_this_tid: dict[str, int] = {}
            # BATCH and nice are inheritable, and their ownership is tracked
            # separately. Never install RESET_ON_FORK to demote a thread.
            sched_reset = int(cur_attr.sched_flags) & SCHED_FLAG_RESET_ON_FORK
            if OWNED_RESET_ON_FORK in cur_owned:
                sched_reset &= parse_valid_int(saved.get("flags"), min_val=0) or 0

            # 1. Drop previously owned timerslack_ns immediately if now exempt/disabled (#20).
            if drop_slack:
                slack_status = self._restore_owned_timerslack(tid, saved)
                if slack_status in ("gone", "reused"):
                    self.state.forget_thread(tid)
                    continue
                if slack_status != "ok":
                    tid_ok = False

            # 2. Drop previously owned ioprio if thread_demotion is now disabled (R2-06, R2-13).
            if drop_ioprio:
                ioprio_status = self._restore_owned_ioprio(tid, saved)
                if ioprio_status == "gone":
                    self.state.forget_thread(tid)
                    continue
                if ioprio_status != "ok":
                    tid_ok = False

            # 3. Scheduler / uclamp / reset_on_fork transition (R5-02..R7-17).
            if want_sched and not sched_corrupt:
                base_nice = parse_valid_int(saved.get("nice"))
                if base_nice is None:
                    base_nice = int(cur_attr.sched_nice)
                demote_nice = max(base_nice, 10)
                demote_policy = SCHED_BATCH
                sched_target_key = ("sched", demote_policy, demote_nice)
                exp_umin_rel = expected_written_values(saved, "uclamp_min")
                exp_umax_rel = expected_written_values(saved, "uclamp_max")
                has_explicit_s = isinstance(saved.get("owned"), list)
                legacy_uc_sched = (
                    OWNED_UCLAMP in cur_owned
                    and not has_explicit_s
                    and not (exp_umin_rel or exp_umax_rel)
                )
                restore_umin_sched = (
                    self.syscalls.uclamp_supported
                    and not uclamp_corrupt
                    and (
                        (bool(exp_umin_rel) and int(cur_attr.sched_util_min) in exp_umin_rel)
                        or legacy_uc_sched
                    )
                )
                orig_min_val = parse_valid_int(saved.get("uclamp_min"), min_val=0)
                if orig_min_val is None:
                    orig_min_val = UCLAMP_MIN_DEFAULT
                orig_max_val = parse_valid_int(saved.get("uclamp_max"), min_val=0)
                if orig_max_val is None:
                    orig_max_val = UCLAMP_MAX_DEFAULT
                eff_min_post = orig_min_val if restore_umin_sched else int(cur_attr.sched_util_min)

                apply_uclamp_with_sched = (
                    want_uclamp
                    and (not uclamp_corrupt)
                    and (eff_cap is not None)
                    and int(eff_cap) >= eff_min_post
                )
                sched_noop_app_owned = (
                    OWNED_SCHED not in cur_owned
                    and int(cur_attr.sched_policy) == demote_policy
                    and int(cur_attr.sched_nice) == demote_nice
                )
                if sched_noop_app_owned:
                    # R7-09: Record legitimate pre-existing unchanged (demote_policy, demote_nice)!
                    self._record_unchanged_tier3_attr(
                        pid, leader_start, cg_dir, tid_key, sched_unchanged=(demote_policy, demote_nice)
                    )
                    if apply_uclamp_with_sched and eff_cap is not None:
                        if not self._reconcile_pending_before_write(tid, saved, cur_attr, ("uclamp_max", "flags")):
                            tid_ok = False
                        else:
                            uc_only_owned: list[str] = [OWNED_UCLAMP_MAX]
                            tx_uc_only = self.state.begin_thread_write(
                                tid, uc_only_owned, pending={"uclamp_max": int(eff_cap), "flags": SCHED_FLAG_RESET_ON_FORK}
                            )
                            if not self._persist_before_mutation():
                                self.state.abort_thread_write(
                                    tid, ("uclamp_max", "flags"), unconfirmed_owned=uc_only_owned, rollback=tx_uc_only
                                )
                                self.state.dirty = True
                                tid_ok = False
                            else:
                                rev_st, _fr = self._revalidate_thread_before_mutation(
                                    pid,
                                    tid,
                                    leader_start,
                                    starttime,
                                    expected_uid=tid_uid,
                                    expected_attr=cur_attr,
                                    require_unprotected=True,
                                    check_sched_unchanged=True,
                                    check_umin=int(cur_attr.sched_util_min),
                                    check_umax=int(cur_attr.sched_util_max),
                                )
                                if rev_st == "gone":
                                    self.state.abort_thread_write(
                                        tid, ("uclamp_max", "flags"), unconfirmed_owned=uc_only_owned, rollback=tx_uc_only
                                    )
                                    self.state.forget_thread(tid)
                                    self._persist_before_mutation()
                                    continue
                                if rev_st != "ok":
                                    self.state.abort_thread_write(
                                        tid, ("uclamp_max", "flags"), unconfirmed_owned=uc_only_owned, rollback=tx_uc_only
                                    )
                                    if not thread_owned_attrs(saved):
                                        self.state.forget_thread(tid)
                                    self._persist_before_mutation()
                                    all_tids_ok = False
                                    continue
                                else:
                                    cap_only = self._build_uclamp_only_attr(
                                        cur_attr,
                                        uclamp_min=(UCLAMP_RESET if orig_min_val == UCLAMP_MIN_DEFAULT else orig_min_val) if restore_umin_sched else None,
                                        uclamp_max=int(eff_cap),
                                    )
                                    try:
                                        self.syscalls.sched_setattr(tid, cap_only)
                                    except OSError as exc:
                                        if exc.errno == errno.ESRCH:
                                            self.state.forget_thread(tid)
                                            continue
                                        self.state.abort_thread_write(
                                            tid, ("uclamp_max", "flags"), unconfirmed_owned=uc_only_owned, rollback=tx_uc_only
                                        )
                                        self._persist_before_mutation()
                                        if exc.errno == errno.EINVAL and (restore_umin_sched or drop_uclamp):
                                            fb_cur_attr = self._fallback_sched_attr(pid, tid, leader_start, starttime, cur_attr, tid_uid)
                                            if fb_cur_attr is None:
                                                all_tids_ok = False
                                                continue
                                            st_fb, rel_fb, pr_fb, _rq, _er = execute_selective_sched_restore(
                                                tid, saved, fb_cur_attr, cur_owned & (UCLAMP_OWNED_ATTRS | {OWNED_RESET_ON_FORK}), self.syscalls, proc_root=self.proc_root,
                                                release=self._scheduler_release,
                                                include_uclamp=self.syscalls.uclamp_supported
                                            )
                                            if st_fb == "gone":
                                                self.state.forget_thread(tid)
                                                continue
                                            if st_fb == "ok":
                                                self.state.clear_thread_owned(tid, rel_fb, pr_fb)
                                        tid_ok = False
                                    else:
                                        self.state.commit_thread_write(tid, ("uclamp_max", "flags"), clear_written_keys=("uclamp_min",))
                                        self.state.clear_thread_owned(tid, (OWNED_UCLAMP, OWNED_UCLAMP_MIN), ("uclamp_min",))
                    elif (restore_umin_sched or drop_uclamp or OWNED_RESET_ON_FORK in cur_owned) and (
                        cur_owned & (UCLAMP_OWNED_ATTRS | {OWNED_RESET_ON_FORK})
                    ):
                        st_r, rel_r, pr_r, _rq, _er = execute_selective_sched_restore(
                            tid,
                            saved,
                            cur_attr,
                            cur_owned & (UCLAMP_OWNED_ATTRS | {OWNED_RESET_ON_FORK}),
                            self.syscalls,
                            proc_root=self.proc_root,
                            release=self._scheduler_release,
                            include_uclamp=self.syscalls.uclamp_supported,
                        )
                        if st_r == "gone":
                            self.state.forget_thread(tid)
                            continue
                        if st_r == "ok":
                            self.state.clear_thread_owned(tid, rel_r, pr_r)
                        else:
                            tid_ok = False
                elif not self._ensure_pre_tier3_exclusions_fresh(
                    pid, leader_start, cg_dir, target_key=sched_target_key
                ):
                    tid_ok = False
                else:
                    new_owned_set = [OWNED_SCHED]
                    pending_sched: dict[str, int] = {
                        "policy": demote_policy,
                        "nice": demote_nice,
                        "flags": sched_reset,
                    }
                    if apply_uclamp_with_sched:
                        assert eff_cap is not None
                        new_owned_set.append(OWNED_UCLAMP_MAX)
                        pending_sched["uclamp_max"] = int(eff_cap)

                    if not self._reconcile_pending_before_write(
                        tid, saved, cur_attr, tuple(pending_sched.keys())
                    ):
                        tid_ok = False
                    else:
                        tx_sched = self.state.begin_thread_write(tid, new_owned_set, pending=pending_sched)
                        if not self._persist_inheritable_write(
                            pid, leader_start, cg_dir, tid_key, sched_target_key, saved, cur_sched_tuple
                        ):
                            self.state.abort_thread_write(
                                tid,
                                tuple(pending_sched.keys()),
                                unconfirmed_owned=new_owned_set,
                                rollback=tx_sched,
                            )
                            self.state.dirty = True
                            tid_ok = False
                        else:
                            # R7-01: Revalidate generation, UID, and live scheduler attrs AFTER persistence flush!
                            rev_st, _fr = self._revalidate_thread_before_mutation(
                                pid,
                                tid,
                                leader_start,
                                starttime,
                                expected_uid=tid_uid,
                                expected_attr=cur_attr,
                                require_unprotected=True,
                                check_sched_unchanged=True,
                                check_umin=int(cur_attr.sched_util_min),
                                check_umax=int(cur_attr.sched_util_max),
                            )
                            if rev_st == "gone":
                                self.state.abort_thread_write(
                                    tid,
                                    tuple(pending_sched.keys()),
                                    unconfirmed_owned=new_owned_set,
                                    rollback=tx_sched,
                                )
                                self.state.forget_thread(tid)
                                self._persist_before_mutation()
                                continue
                            if rev_st != "ok":
                                self.state.abort_thread_write(
                                    tid,
                                    tuple(pending_sched.keys()),
                                    unconfirmed_owned=new_owned_set,
                                    rollback=tx_sched,
                                )
                                if not thread_owned_attrs(saved):
                                    self.state.forget_thread(tid)
                                self._persist_before_mutation()
                                all_tids_ok = False
                                continue
                            else:
                                restore_umax_sched = False
                                attr = SchedAttr()
                                attr.sched_policy = demote_policy
                                attr.sched_nice = demote_nice
                                attr.sched_priority = 0
                                attr.sched_runtime = cur_attr.sched_runtime
                                attr.sched_flags = sched_reset
                                if self.syscalls.uclamp_supported and not uclamp_corrupt:
                                    if restore_umin_sched:
                                        attr.sched_flags |= SCHED_FLAG_UTIL_CLAMP_MIN
                                        attr.sched_util_min = UCLAMP_RESET if orig_min_val == UCLAMP_MIN_DEFAULT else orig_min_val
                                    if apply_uclamp_with_sched and eff_cap is not None:
                                        attr.sched_flags |= SCHED_FLAG_UTIL_CLAMP_MAX
                                        attr.sched_util_max = int(eff_cap)
                                    elif drop_uclamp:
                                        if (bool(exp_umax_rel) and int(cur_attr.sched_util_max) in exp_umax_rel) or legacy_uc_sched:
                                            attr.sched_flags |= SCHED_FLAG_UTIL_CLAMP_MAX
                                            attr.sched_util_max = UCLAMP_RESET if orig_max_val == UCLAMP_MAX_DEFAULT else orig_max_val
                                            restore_umax_sched = True
                                try:
                                    apply_sched_update(tid, saved, cur_attr, attr, self.syscalls, self.proc_root,
                                                       acquiring=True)
                                except PartialFairUpdate as partial:
                                    if partial.policy_applied:
                                        self._record_tier3_written(
                                            pid, leader_start, cg_dir, saved,
                                            {"policy": demote_policy, "nice": int(cur_attr.sched_nice)},
                                            source_tid_key=tid_key,
                                        )
                                    all_tids_ok = False
                                    continue
                                except OSError as exc:
                                    if exc.errno == errno.ESRCH:
                                        self.state.forget_thread(tid)
                                        continue
                                    self.state.abort_thread_write(
                                        tid,
                                        tuple(pending_sched.keys()),
                                        unconfirmed_owned=new_owned_set,
                                        rollback=tx_sched,
                                    )
                                    self._persist_before_mutation()
                                    # R6-14, R7-01, R7-11: On combined EINVAL, retry sched-only WITHOUT
                                    # clearing any untouched existing OWNED_UCLAMP_MAX / written["uclamp_max"]!
                                    handled_einval = False
                                    if exc.errno == errno.EINVAL:
                                        if apply_uclamp_with_sched:
                                            retry_owned = [OWNED_SCHED]
                                            retry_sched_pending = {
                                                "policy": demote_policy,
                                                "nice": demote_nice,
                                                "flags": sched_reset,
                                            }
                                            tx_retry = self.state.begin_thread_write(
                                                tid, retry_owned, pending=retry_sched_pending
                                            )
                                            retry_ready = self._persist_inheritable_write(
                                                pid, leader_start, cg_dir, tid_key, sched_target_key, saved, cur_sched_tuple
                                            )
                                            rev_retry = "error"
                                            if retry_ready:
                                                rev_retry, _fr_r = self._revalidate_thread_before_mutation(
                                                    pid,
                                                    tid,
                                                    leader_start,
                                                    starttime,
                                                    expected_uid=tid_uid,
                                                    expected_attr=cur_attr,
                                                    require_unprotected=True,
                                                    check_sched_unchanged=True,
                                                    check_umin=int(cur_attr.sched_util_min),
                                                    check_umax=int(cur_attr.sched_util_max),
                                                )
                                            if retry_ready and rev_retry == "ok":
                                                retry_attr = SchedAttr()
                                                retry_attr.sched_policy = demote_policy
                                                retry_attr.sched_nice = demote_nice
                                                retry_attr.sched_priority = 0
                                                retry_attr.sched_runtime = cur_attr.sched_runtime
                                                retry_attr.sched_flags = sched_reset
                                                if restore_umin_sched:
                                                    retry_attr.sched_flags |= SCHED_FLAG_UTIL_CLAMP_MIN
                                                    retry_attr.sched_util_min = (
                                                        UCLAMP_RESET if orig_min_val == UCLAMP_MIN_DEFAULT else orig_min_val
                                                    )
                                                try:
                                                    apply_sched_update(tid, saved, cur_attr, retry_attr, self.syscalls,
                                                                       self.proc_root, acquiring=True)
                                                except PartialFairUpdate as partial:
                                                    if partial.policy_applied:
                                                        self._record_tier3_written(
                                                            pid, leader_start, cg_dir, saved,
                                                            {"policy": demote_policy, "nice": int(cur_attr.sched_nice)},
                                                            source_tid_key=tid_key,
                                                        )
                                                    all_tids_ok = False
                                                    continue
                                                except OSError as exc_r:
                                                    if exc_r.errno == errno.ESRCH:
                                                        self.state.forget_thread(tid)
                                                        continue
                                                    self.state.abort_thread_write(
                                                        tid,
                                                        tuple(retry_sched_pending.keys()),
                                                        unconfirmed_owned=retry_owned,
                                                        rollback=tx_retry,
                                                    )
                                                    self._persist_before_mutation()
                                                else:
                                                    # R7-11: Commit ONLY fields actually changed by the retry;
                                                    # NEVER clear untouched previous uclamp_max ownership or target!
                                                    clear_retry_keys = ("uclamp_min",) if restore_umin_sched else ()
                                                    self.state.commit_thread_write(
                                                        tid,
                                                        tuple(retry_sched_pending.keys()),
                                                        clear_written_keys=clear_retry_keys,
                                                    )
                                                    if restore_umin_sched:
                                                        now_own_r = thread_owned_attrs(saved)
                                                        if has_umax_ownership and OWNED_UCLAMP in now_own_r and OWNED_UCLAMP_MAX not in now_own_r:
                                                            self.state.mark_thread_owned(tid, (OWNED_UCLAMP_MAX,))
                                                        drop_r = (
                                                            (OWNED_UCLAMP_MIN, OWNED_UCLAMP)
                                                            if (not has_umax_ownership or OWNED_UCLAMP_MAX in thread_owned_attrs(saved))
                                                            else (OWNED_UCLAMP_MIN,)
                                                        )
                                                        self.state.clear_thread_owned(tid, drop_r, ("uclamp_min",))
                                                    self.state.clear_thread_owned(tid, (OWNED_RESET_ON_FORK,), ())
                                                    sched_written_now = {"policy": demote_policy, "nice": demote_nice}
                                                    self._record_tier3_written(
                                                        pid, leader_start, cg_dir, saved, sched_written_now, source_tid_key=tid_key
                                                    )
                                                    written_this_tid.update(sched_written_now)
                                                    cur_sched_tuple = (demote_policy, demote_nice)
                                                    source_sched = _fork_sched_tuple(*cur_sched_tuple, sched_reset)
                                                    handled_einval = True
                                            else:
                                                self.state.abort_thread_write(
                                                    tid,
                                                    tuple(retry_sched_pending.keys()),
                                                    unconfirmed_owned=retry_owned,
                                                    rollback=tx_retry,
                                                )
                                                if rev_retry == "gone":
                                                    self.state.forget_thread(tid)
                                                    self._persist_before_mutation()
                                                    continue
                                                if not thread_owned_attrs(saved):
                                                    self.state.forget_thread(tid)
                                                self._persist_before_mutation()
                                                all_tids_ok = False
                                                continue
                                        if not handled_einval and (cur_owned & (UCLAMP_OWNED_ATTRS | {OWNED_RESET_ON_FORK})):
                                            fb_cur_attr = self._fallback_sched_attr(pid, tid, leader_start, starttime, cur_attr, tid_uid)
                                            if fb_cur_attr is None:
                                                all_tids_ok = False
                                                continue
                                            st_fb, rel_fb, pr_fb, _rq, _er = execute_selective_sched_restore(
                                                tid,
                                                saved,
                                                fb_cur_attr,
                                                cur_owned & (UCLAMP_OWNED_ATTRS | {OWNED_RESET_ON_FORK}),
                                                self.syscalls,
                                                proc_root=self.proc_root,
                                                release=self._scheduler_release,
                                                include_uclamp=self.syscalls.uclamp_supported,
                                            )
                                            if st_fb == "gone":
                                                self.state.forget_thread(tid)
                                                continue
                                            if st_fb == "ok":
                                                self.state.clear_thread_owned(tid, rel_fb, pr_fb)
                                    tid_ok = False
                                else:
                                    if exp_umin_rel and int(cur_attr.sched_util_min) not in exp_umin_rel:
                                        self.state.refresh_thread_baseline(tid, uclamp_min=int(cur_attr.sched_util_min))
                                        self._refresh_clean_pid_baseline_fields(
                                            pid, leader_start, tid, {"uclamp_min": int(cur_attr.sched_util_min)}
                                        )
                                    clear_keys_ok: list[str] = []
                                    drop_attrs_ok: list[str] = [OWNED_RESET_ON_FORK]
                                    if restore_umin_sched or (exp_umin_rel and int(cur_attr.sched_util_min) not in exp_umin_rel):
                                        clear_keys_ok.append("uclamp_min")
                                        drop_attrs_ok.append(OWNED_UCLAMP_MIN)
                                    if apply_uclamp_with_sched:
                                        # Modern OWNED_UCLAMP_MAX now recorded; retire generic OWNED_UCLAMP.
                                        drop_attrs_ok.append(OWNED_UCLAMP)
                                    elif restore_umax_sched:
                                        clear_keys_ok.append("uclamp_max")
                                        drop_attrs_ok.extend((OWNED_UCLAMP_MAX, OWNED_UCLAMP))
                                    elif not has_umax_ownership and not uclamp_corrupt:
                                        drop_attrs_ok.append(OWNED_UCLAMP)
                                    self.state.commit_thread_write(
                                        tid,
                                        tuple(pending_sched.keys()),
                                        clear_written_keys=tuple(clear_keys_ok),
                                    )
                                    if drop_attrs_ok:
                                        self.state.clear_thread_owned(tid, drop_attrs_ok, tuple(clear_keys_ok))
                                    # R6-10: NEVER record reset-on-fork uclamp_max as inheritable!
                                    sched_written_now: dict[str, int] = {
                                        "policy": demote_policy,
                                        "nice": demote_nice,
                                    }
                                    self._record_tier3_written(
                                        pid, leader_start, cg_dir, saved, sched_written_now, source_tid_key=tid_key
                                    )
                                    written_this_tid.update(sched_written_now)
                                    cur_sched_tuple = (demote_policy, demote_nice)
                                    source_sched = _fork_sched_tuple(*cur_sched_tuple, sched_reset)
            elif drop_sched:
                action, restore_attr = plan_selective_sched_restore(
                    saved,
                    cur_attr,
                    cur_owned,
                    include_uclamp=self.syscalls.uclamp_supported,
                )
                if action == "malformed":
                    st_m, rel_m, pr_m, rq_m, _er_m = execute_selective_sched_restore(
                        tid, saved, cur_attr, cur_owned, self.syscalls, proc_root=self.proc_root,
                        release=self._scheduler_release,
                        include_uclamp=self.syscalls.uclamp_supported
                    )
                    if st_m == "gone":
                        self.state.forget_thread(tid)
                        continue
                    if st_m in ("ok", "partial"):
                        if rq_m:
                            self._sync_relinquished_sched_baseline(tid, saved, cur_attr, include_flags=False)
                        self.state.clear_thread_owned(tid, rel_m, pr_m)
                    tid_ok = False
                else:
                    exp_pol_d, _ = inspect_expected_written_values(saved, "policy")
                    exp_nic_d, _ = inspect_expected_written_values(saved, "nice")
                    sched_relinquished = (
                        OWNED_SCHED in cur_owned
                        and (
                            action == "skip"
                            or (
                                (bool(exp_pol_d) and int(cur_attr.sched_policy) not in exp_pol_d)
                                or (bool(exp_nic_d) and int(cur_attr.sched_nice) not in exp_nic_d)
                            )
                        )
                    )
                    eff_min_post_drop = (
                        _effective_uclamp_pair(cur_attr, restore_attr)[0]
                        if (action == "apply" and restore_attr is not None)
                        else int(cur_attr.sched_util_min)
                    )
                    can_cap_on_drop = (
                        want_uclamp
                        and (not uclamp_corrupt)
                        and eff_cap is not None
                        and self.syscalls.uclamp_supported
                        and int(eff_cap) >= eff_min_post_drop
                        and not (
                            restore_attr is not None and restore_attr.sched_nice < 0
                            and not (restore_attr.sched_flags & SCHED_FLAG_RESET_ON_FORK)
                        )
                    )
                    if can_cap_on_drop:
                        assert eff_cap is not None
                        exp_umin_rel = expected_written_values(saved, "uclamp_min")
                        if not self._reconcile_pending_before_write(tid, saved, cur_attr, ("uclamp_max", "flags")):
                            tid_ok = False
                        else:
                            drop_cap_owned: list[str] = [OWNED_UCLAMP_MAX]
                            tx_uclamp_drop = self.state.begin_thread_write(
                                tid,
                                drop_cap_owned,
                                pending={"uclamp_max": int(eff_cap), "flags": SCHED_FLAG_RESET_ON_FORK},
                            )
                            if not self._persist_before_mutation():
                                self.state.abort_thread_write(
                                    tid,
                                    ("uclamp_max", "flags"),
                                    unconfirmed_owned=drop_cap_owned,
                                    rollback=tx_uclamp_drop,
                                )
                                self.state.dirty = True
                                tid_ok = False
                            else:
                                rev_st, _fr = self._revalidate_thread_before_mutation(
                                    pid,
                                    tid,
                                    leader_start,
                                    starttime,
                                    expected_uid=tid_uid,
                                    expected_attr=cur_attr,
                                    require_unprotected=True,
                                    check_sched_unchanged=True,
                                    check_umin=int(cur_attr.sched_util_min),
                                    check_umax=int(cur_attr.sched_util_max),
                                )
                                if rev_st == "gone":
                                    self.state.abort_thread_write(
                                        tid,
                                        ("uclamp_max", "flags"),
                                        unconfirmed_owned=drop_cap_owned,
                                        rollback=tx_uclamp_drop,
                                    )
                                    self.state.forget_thread(tid)
                                    self._persist_before_mutation()
                                    continue
                                if rev_st != "ok":
                                    self.state.abort_thread_write(
                                        tid,
                                        ("uclamp_max", "flags"),
                                        unconfirmed_owned=drop_cap_owned,
                                        rollback=tx_uclamp_drop,
                                    )
                                    if not thread_owned_attrs(saved):
                                        self.state.forget_thread(tid)
                                    self._persist_before_mutation()
                                    all_tids_ok = False
                                    continue
                                else:
                                    if action == "apply" and restore_attr is not None:
                                        cap_attr = restore_attr.clone()
                                        cap_attr.sched_flags |= SCHED_FLAG_RESET_ON_FORK | SCHED_FLAG_UTIL_CLAMP_MAX
                                        cap_attr.sched_util_max = int(eff_cap)
                                    else:
                                        cap_attr = self._build_uclamp_only_attr(
                                            cur_attr,
                                            uclamp_min=None,
                                            uclamp_max=int(eff_cap),
                                        )
                                    try:
                                        apply_sched_update(
                                            tid, saved, cur_attr, cap_attr, self.syscalls, self.proc_root,
                                            release=self._scheduler_release,
                                        )
                                    except PartialFairUpdate as partial:
                                        all_tids_ok = False
                                        continue
                                    except OSError as exc:
                                        if exc.errno == errno.ESRCH:
                                            self.state.forget_thread(tid)
                                            continue
                                        self.state.abort_thread_write(
                                            tid,
                                            ("uclamp_max", "flags"),
                                            unconfirmed_owned=drop_cap_owned,
                                            rollback=tx_uclamp_drop,
                                        )
                                        self._persist_before_mutation()
                                        if exc.errno == errno.EINVAL:
                                            fb_cur_attr = self._fallback_sched_attr(pid, tid, leader_start, starttime, cur_attr, tid_uid)
                                            if fb_cur_attr is None:
                                                all_tids_ok = False
                                                continue
                                            st_fb, rel_fb, pr_fb, rq_fb, _er = execute_selective_sched_restore(
                                                tid,
                                                saved,
                                                fb_cur_attr,
                                                cur_owned,
                                                self.syscalls,
                                                proc_root=self.proc_root,
                                                release=self._scheduler_release,
                                                include_uclamp=self.syscalls.uclamp_supported,
                                            )
                                            if st_fb == "gone":
                                                self.state.forget_thread(tid)
                                                continue
                                            if st_fb in ("ok", "partial"):
                                                if rq_fb:
                                                    self._sync_relinquished_sched_baseline(
                                                        tid, saved, cur_attr, include_flags=(action == "skip")
                                                    )
                                                self.state.clear_thread_owned(tid, rel_fb, pr_fb)
                                        tid_ok = False
                                    else:
                                        if sched_relinquished:
                                            self._sync_relinquished_sched_baseline(tid, saved, cur_attr, include_flags=False)
                                        if exp_umin_rel and int(cur_attr.sched_util_min) not in exp_umin_rel:
                                            self.state.refresh_thread_baseline(tid, uclamp_min=int(cur_attr.sched_util_min))
                                            self._refresh_clean_pid_baseline_fields(
                                                pid, leader_start, tid, {"uclamp_min": int(cur_attr.sched_util_min)}
                                            )
                                        self.state.commit_thread_write(
                                            tid,
                                            ("uclamp_max", "flags"),
                                            clear_written_keys=("policy", "nice", "priority", "uclamp_min"),
                                        )
                                        self.state.clear_thread_owned(
                                            tid,
                                            (OWNED_SCHED, OWNED_UCLAMP, OWNED_UCLAMP_MIN),
                                            ("policy", "nice", "priority", "uclamp_min"),
                                        )
                    else:
                        st_r, rel_r, pr_r, rq_r, _er = execute_selective_sched_restore(
                            tid, saved, cur_attr, cur_owned, self.syscalls, proc_root=self.proc_root,
                            release=self._scheduler_release,
                            include_uclamp=self.syscalls.uclamp_supported
                        )
                        if st_r == "gone":
                            self.state.forget_thread(tid)
                            continue
                        if st_r == "ok":
                            if rq_r:
                                self._sync_relinquished_sched_baseline(
                                    tid, saved, cur_attr, include_flags=(action == "skip")
                                )
                            self.state.clear_thread_owned(tid, rel_r, pr_r)
                        elif st_r == "partial":
                            if rq_r:
                                self._sync_relinquished_sched_baseline(tid, saved, cur_attr, include_flags=False)
                            self.state.clear_thread_owned(tid, rel_r, pr_r)
                            tid_ok = False
                        else:
                            tid_ok = False
            elif want_uclamp and (not uclamp_corrupt) and eff_cap is not None:
                exp_umin_rel = expected_written_values(saved, "uclamp_min")
                orig_min = parse_valid_int(saved.get("uclamp_min"), min_val=0)
                if orig_min is None:
                    orig_min = UCLAMP_MIN_DEFAULT
                clear_umin = (
                    bool(cur_owned & UCLAMP_OWNED_ATTRS)
                    and bool(exp_umin_rel)
                    and int(cur_attr.sched_util_min) in exp_umin_rel
                )
                eff_min_post_uc = orig_min if clear_umin else int(cur_attr.sched_util_min)
                if int(eff_cap) < eff_min_post_uc:
                    if exp_umin_rel and not clear_umin:
                        self.state.refresh_thread_baseline(tid, uclamp_min=int(cur_attr.sched_util_min))
                        self._refresh_clean_pid_baseline_fields(
                            pid, leader_start, tid, {"uclamp_min": int(cur_attr.sched_util_min)}
                        )
                    uc_owned_now = cur_owned & (UCLAMP_OWNED_ATTRS | {OWNED_RESET_ON_FORK})
                    if uc_owned_now:
                        st_r, rel_r, pr_r, _rq, _er = execute_selective_sched_restore(
                            tid, saved, cur_attr, uc_owned_now, self.syscalls, proc_root=self.proc_root,
                            release=self._scheduler_release,
                            include_uclamp=self.syscalls.uclamp_supported
                        )
                        if st_r == "gone":
                            self.state.forget_thread(tid)
                            continue
                        if st_r == "ok":
                            self.state.clear_thread_owned(tid, rel_r, pr_r)
                        else:
                            tid_ok = False
                elif not self._reconcile_pending_before_write(tid, saved, cur_attr, ("uclamp_max", "flags")):
                    tid_ok = False
                else:
                    cap_owned_attrs: list[str] = [OWNED_UCLAMP_MAX]
                    tx_uclamp = self.state.begin_thread_write(
                        tid,
                        cap_owned_attrs,
                        pending={"uclamp_max": int(eff_cap), "flags": SCHED_FLAG_RESET_ON_FORK},
                    )
                    if not self._persist_before_mutation():
                        self.state.abort_thread_write(
                            tid,
                            ("uclamp_max", "flags"),
                            unconfirmed_owned=cap_owned_attrs,
                            rollback=tx_uclamp,
                        )
                        self.state.dirty = True
                        tid_ok = False
                    else:
                        rev_st, _fr = self._revalidate_thread_before_mutation(
                            pid,
                            tid,
                            leader_start,
                            starttime,
                            expected_uid=tid_uid,
                            expected_attr=cur_attr,
                            require_unprotected=True,
                            check_sched_unchanged=True,
                            check_umin=int(cur_attr.sched_util_min),
                            check_umax=int(cur_attr.sched_util_max),
                        )
                        if rev_st == "gone":
                            self.state.abort_thread_write(
                                tid,
                                ("uclamp_max", "flags"),
                                unconfirmed_owned=cap_owned_attrs,
                                rollback=tx_uclamp,
                            )
                            self.state.forget_thread(tid)
                            self._persist_before_mutation()
                            continue
                        if rev_st != "ok":
                            self.state.abort_thread_write(
                                tid,
                                ("uclamp_max", "flags"),
                                unconfirmed_owned=cap_owned_attrs,
                                rollback=tx_uclamp,
                            )
                            if not thread_owned_attrs(saved):
                                self.state.forget_thread(tid)
                            self._persist_before_mutation()
                            all_tids_ok = False
                            continue
                        else:
                            cap_attr = self._build_uclamp_only_attr(
                                cur_attr,
                                uclamp_min=(
                                    UCLAMP_RESET if orig_min == UCLAMP_MIN_DEFAULT else orig_min
                                ) if clear_umin else None,
                                uclamp_max=int(eff_cap),
                            )
                            try:
                                apply_sched_update(
                                    tid, saved, cur_attr, cap_attr, self.syscalls, self.proc_root,
                                    release=self._scheduler_release,
                                )
                            except PartialFairUpdate as partial:
                                all_tids_ok = False
                                continue
                            except OSError as exc:
                                if exc.errno == errno.ESRCH:
                                    self.state.forget_thread(tid)
                                    continue
                                self.state.abort_thread_write(
                                    tid,
                                    ("uclamp_max", "flags"),
                                    unconfirmed_owned=cap_owned_attrs,
                                    rollback=tx_uclamp,
                                )
                                self._persist_before_mutation()
                                restored_uc_fallback = False
                                if exc.errno == errno.EINVAL and (cur_owned & (UCLAMP_OWNED_ATTRS | {OWNED_RESET_ON_FORK})):
                                    fb_cur_attr = self._fallback_sched_attr(pid, tid, leader_start, starttime, cur_attr, tid_uid)
                                    if fb_cur_attr is None:
                                        all_tids_ok = False
                                        continue
                                    st_fb, rel_fb, pr_fb, _rq, _er = execute_selective_sched_restore(
                                        tid,
                                        saved,
                                        fb_cur_attr,
                                        cur_owned & (UCLAMP_OWNED_ATTRS | {OWNED_RESET_ON_FORK}),
                                        self.syscalls,
                                        proc_root=self.proc_root,
                                        release=self._scheduler_release,
                                        include_uclamp=self.syscalls.uclamp_supported,
                                    )
                                    if st_fb == "gone":
                                        self.state.forget_thread(tid)
                                        continue
                                    if st_fb == "ok":
                                        self.state.clear_thread_owned(tid, rel_fb, pr_fb)
                                        restored_uc_fallback = True
                                if not restored_uc_fallback:
                                    tid_ok = False
                            else:
                                if exp_umin_rel and not clear_umin:
                                    self.state.refresh_thread_baseline(tid, uclamp_min=int(cur_attr.sched_util_min))
                                    self._refresh_clean_pid_baseline_fields(
                                        pid, leader_start, tid, {"uclamp_min": int(cur_attr.sched_util_min)}
                                    )
                                self.state.commit_thread_write(
                                    tid,
                                    ("uclamp_max", "flags"),
                                    clear_written_keys=("uclamp_min",),
                                )
                                self.state.clear_thread_owned(
                                    tid, (OWNED_UCLAMP, OWNED_UCLAMP_MIN), ("uclamp_min",)
                                )
            elif (drop_uclamp or drop_reset_only) and (cur_owned & (UCLAMP_OWNED_ATTRS | {OWNED_RESET_ON_FORK})):
                # R7-17: Restore owned clamps AND/OR standalone OWNED_RESET_ON_FORK even when uclamp is unsupported!
                st_r, rel_r, pr_r, _rq, _er = execute_selective_sched_restore(
                    tid,
                    saved,
                    cur_attr,
                    cur_owned & (UCLAMP_OWNED_ATTRS | {OWNED_RESET_ON_FORK}),
                    self.syscalls,
                    proc_root=self.proc_root,
                    release=self._scheduler_release,
                    include_uclamp=self.syscalls.uclamp_supported,
                )
                if st_r == "gone":
                    self.state.forget_thread(tid)
                    continue
                if st_r == "ok":
                    self.state.clear_thread_owned(tid, rel_r, pr_r)
                    if not self.syscalls.uclamp_supported and (cur_owned & UCLAMP_OWNED_ATTRS):
                        self.state.clear_thread_owned(tid, UCLAMP_OWNED_ATTRS, ("uclamp_min", "uclamp_max"))
                else:
                    tid_ok = False

            # 4. I/O priority demotion (R4-12, R4-13, R5-02, R5-15, R6-04, R6-08, R6-18, R7-01, R7-07, R7-09).
            io_source_runtime = None
            if want_ioprio and (not want_sched or source_sched[0] == SCHED_BATCH):
                # A reset parent gives the child the kernel default,
                # which can differ from its own effective slice.
                io_source_runtime = 0 if cur_attr.sched_flags & SCHED_FLAG_RESET_ON_FORK else cur_attr.sched_runtime
            if want_ioprio:
                valid_orig_ioprio = parse_valid_ioprio(saved.get("ioprio"))
                target_ioprio = ioprio_prio_value(IOPRIO_CLASS_IDLE, 0)
                ioprio_target_key = ("ioprio", target_ioprio)
                if ioprio_corrupt or valid_orig_ioprio is None:
                    tid_ok = False
                elif valid_orig_ioprio == target_ioprio and OWNED_IOPRIO not in thread_owned_attrs(saved):
                    # R6-09, R7-09: Already IDLE originally: never acquire ownership, AND record unchanged origin!
                    self._record_unchanged_tier3_attr(
                        pid, leader_start, cg_dir, tid_key, profile_sched=source_sched, ioprio=target_ioprio
                    )
                elif not self._ensure_pre_tier3_exclusions_fresh(
                    pid, leader_start, cg_dir, target_key=ioprio_target_key
                ):
                    tid_ok = False
                elif not self._reconcile_pending_before_write(tid, saved, cur_attr, ("ioprio",)):
                    tid_ok = False
                else:
                    tx_ioprio = self.state.begin_thread_write(
                        tid, (OWNED_IOPRIO,), pending={"ioprio": target_ioprio}
                    )
                    if not self._persist_inheritable_write(
                        pid, leader_start, cg_dir, tid_key, ioprio_target_key, saved, source_sched,
                        io_source_runtime=io_source_runtime,
                    ):
                        self.state.abort_thread_write(
                            tid, ("ioprio",), unconfirmed_owned=(OWNED_IOPRIO,), rollback=tx_ioprio
                        )
                        self.state.dirty = True
                        tid_ok = False
                    else:
                        # R7-01: Revalidate generation, UID, live unprotected policy, & live ioprio AFTER flush!
                        rev_st, _fr = self._revalidate_thread_before_mutation(
                            pid,
                            tid,
                            leader_start,
                            starttime,
                            expected_uid=tid_uid,
                            require_unprotected=True,
                            check_ioprio=cur_ioprio_live,
                        )
                        if rev_st == "gone":
                            self.state.abort_thread_write(
                                tid, ("ioprio",), unconfirmed_owned=(OWNED_IOPRIO,), rollback=tx_ioprio
                            )
                            self.state.forget_thread(tid)
                            self._persist_before_mutation()
                            continue
                        if rev_st != "ok":
                            self.state.abort_thread_write(
                                tid, ("ioprio",), unconfirmed_owned=(OWNED_IOPRIO,), rollback=tx_ioprio
                            )
                            if not thread_owned_attrs(saved):
                                self.state.forget_thread(tid)
                            self._persist_before_mutation()
                            all_tids_ok = False
                            continue
                        else:
                            try:
                                self.syscalls.ioprio_set(tid, target_ioprio, who=IOPRIO_WHO_PROCESS)
                            except OSError as exc:
                                if exc.errno == errno.ESRCH:
                                    self.state.forget_thread(tid)
                                    continue
                                self.state.abort_thread_write(
                                    tid, ("ioprio",), unconfirmed_owned=(OWNED_IOPRIO,), rollback=tx_ioprio
                                )
                                self._persist_before_mutation()
                                tid_ok = False
                            else:
                                self.state.commit_thread_write(tid, ("ioprio",))
                                self._record_tier3_written(
                                    pid, leader_start, cg_dir, saved, {"ioprio": target_ioprio},
                                    source_tid_key=tid_key, profile_sched=source_sched, io_source_runtime=io_source_runtime,
                                )
                                written_this_tid["ioprio"] = target_ioprio

            # 5. Timer slack coalescing (R5-02, R5-15, R6-04, R6-08, R6-18, R7-01, R7-07, R7-09).
            if want_slack:
                orig_slack = parse_valid_int(saved.get("timerslack_ns"), min_val=0)
                if slack_corrupt or orig_slack is None:
                    tid_ok = False
                elif int(timerslack_ns) > orig_slack:
                    target_slack = int(timerslack_ns)
                    slack_target_key = ("timerslack_ns", target_slack)
                    if not self._ensure_pre_tier3_exclusions_fresh(
                        pid, leader_start, cg_dir, target_key=slack_target_key
                    ):
                        tid_ok = False
                    elif not self._reconcile_pending_before_write(tid, saved, cur_attr, ("timerslack_ns",)):
                        tid_ok = False
                    else:
                        tx_slack = self.state.begin_thread_write(
                            tid,
                            (OWNED_TIMERSLACK,),
                            pending={"timerslack_ns": target_slack},
                        )
                        if not self._persist_inheritable_write(
                            pid, leader_start, cg_dir, tid_key, slack_target_key, saved, source_sched
                        ):
                            self.state.abort_thread_write(
                                tid,
                                ("timerslack_ns",),
                                unconfirmed_owned=(OWNED_TIMERSLACK,),
                                rollback=tx_slack,
                            )
                            self.state.dirty = True
                            tid_ok = False
                        else:
                            # R7-01: Revalidate generation, UID, live unprotected policy, & live timerslack AFTER flush!
                            rev_st, _fr = self._revalidate_thread_before_mutation(
                                pid,
                                tid,
                                leader_start,
                                starttime,
                                expected_uid=tid_uid,
                                require_unprotected=True,
                                check_timerslack=cur_slack_live,
                            )
                            if rev_st == "gone":
                                self.state.abort_thread_write(
                                    tid,
                                    ("timerslack_ns",),
                                    unconfirmed_owned=(OWNED_TIMERSLACK,),
                                    rollback=tx_slack,
                                )
                                self.state.forget_thread(tid)
                                self._persist_before_mutation()
                                continue
                            if rev_st != "ok":
                                self.state.abort_thread_write(
                                    tid,
                                    ("timerslack_ns",),
                                    unconfirmed_owned=(OWNED_TIMERSLACK,),
                                    rollback=tx_slack,
                                )
                                if not thread_owned_attrs(saved):
                                    self.state.forget_thread(tid)
                                self._persist_before_mutation()
                                all_tids_ok = False
                                continue
                            elif write_proc_timerslack_ns(tid, target_slack, proc_root=self.proc_root):
                                self.state.commit_thread_write(tid, ("timerslack_ns",))
                                self._record_tier3_written(
                                    pid,
                                    leader_start,
                                    cg_dir,
                                    saved,
                                    {"timerslack_ns": target_slack},
                                    source_tid_key=tid_key,
                                    profile_sched=source_sched,
                                )
                                written_this_tid["timerslack_ns"] = target_slack
                            else:
                                self.state.abort_thread_write(
                                    tid,
                                    ("timerslack_ns",),
                                    unconfirmed_owned=(OWNED_TIMERSLACK,),
                                    rollback=tx_slack,
                                )
                                self._persist_before_mutation()
                                tid_ok = False
                elif OWNED_TIMERSLACK in thread_owned_attrs(saved):
                    slack_status = self._restore_owned_timerslack(tid, saved)
                    if slack_status in ("gone", "reused"):
                        self.state.forget_thread(tid)
                        continue
                    if slack_status != "ok":
                        tid_ok = False
                else:
                    # R7-09: Thread legitimately already had >= target timerslack without daemon ownership!
                    self._record_unchanged_tier3_attr(
                        pid, leader_start, cg_dir, tid_key, profile_sched=source_sched, slack=orig_slack
                    )

            if written_this_tid:
                self._record_tier3_written(
                    pid, leader_start, cg_dir, saved, written_this_tid,
                    source_tid_key=tid_key, profile_sched=source_sched, io_source_runtime=io_source_runtime,
                )

            # Track any unresolved inherited attributes persistently & independently (R4-14, R5-05, R6-09, R6-10, R7-08, R7-09)!
            if _evidence_nonempty(inherited_ev):
                final_owned = thread_owned_attrs(saved)
                unresolved_ev = _new_evidence()
                resolved_inh_keys: list[str] = []
                if inherited_ev["sched_map"]:
                    if OWNED_SCHED in final_owned or OWNED_SCHED in self._relinquished_attrs.get(tid_key, ()):
                        resolved_inh_keys.extend(("policy", "nice", "sched_rules"))
                    elif _lookup_inherited_sched(inherited_ev, int(cur_attr.sched_policy), int(cur_attr.sched_nice)) is not None:
                        unresolved_ev["sched_map"] = {k: set(s) for k, s in inherited_ev["sched_map"].items()}
                    else:
                        resolved_inh_keys.extend(("policy", "nice", "sched_rules"))
                if inherited_ev["ioprio_map"]:
                    if OWNED_IOPRIO in final_owned or OWNED_IOPRIO in self._relinquished_attrs.get(tid_key, ()):
                        resolved_inh_keys.extend(("ioprio", "ioprio_rules"))
                    elif not ioprio_inspected or ioprio_read_failed or (
                        cur_ioprio_live is not None
                        and _lookup_inherited_ioprio(inherited_ev, cur_ioprio_live, cur_sched=cur_sched_tuple) is not None
                    ):
                        unresolved_ev["ioprio_map"] = {k: set(s) for k, s in inherited_ev["ioprio_map"].items()}
                    else:
                        resolved_inh_keys.extend(("ioprio", "ioprio_rules"))
                if inherited_ev["slack_map"]:
                    if OWNED_TIMERSLACK in final_owned or OWNED_TIMERSLACK in self._relinquished_attrs.get(tid_key, ()):
                        resolved_inh_keys.extend(("timerslack_ns", "timerslack_rules"))
                    elif not slack_inspected or slack_read_failed or (
                        cur_slack_live is not None
                        and _lookup_inherited_slack(inherited_ev, int(cur_slack_live), cur_sched=cur_sched_tuple) is not None
                    ):
                        unresolved_ev["slack_map"] = {k: set(s) for k, s in inherited_ev["slack_map"].items()}
                    else:
                        resolved_inh_keys.extend(("timerslack_ns", "timerslack_rules"))
                if resolved_inh_keys:
                    self._clear_pending_inherited_keys(tid, starttime, resolved_inh_keys)
                if _evidence_nonempty(unresolved_ev):
                    unresolved_ev["unchanged_sched"].update(inherited_ev.get("unchanged_sched") or ())
                    unresolved_ev["unchanged_ioprio"].update(inherited_ev.get("unchanged_ioprio") or ())
                    unresolved_ev["unchanged_slack"].update(inherited_ev.get("unchanged_slack") or ())
                    for pk, pv in (inherited_ev.get("source_profiles") or {}).items():
                        if isinstance(pv, dict):
                            unresolved_ev["source_profiles"][pk] = dict(pv)
                    self._record_pending_inherited(
                        pid, tid, starttime, None, unresolved_ev, pid_starttime=leader_start, uid=tid_uid
                    )
                    tid_ok = False

            if not thread_owned_attrs(saved):
                was_dirty = self.state.dirty
                self.state.forget_thread(tid)
                if was_dirty and not tid_ok:
                    self.state.dirty = True

            if tid_ok and tid_key not in self._pending_inherited_tids:
                new_applied_tids.add(tid_key)
            else:
                all_tids_ok = False

        if not self._save_inheritance_sources(pid, leader_start):
            all_tids_ok = False
        if all_tids_ok and not self._has_pending_inherited_for_pid(pid):
            self._pending_restore_pids.discard(pid)
        self._applied_pid_state[pid] = desired_state
        self._applied_pid_tids[pid] = new_applied_tids
        self._applied_pid_protected_tids[pid] = new_protected_tids
        return all_tids_ok

    def _tier_cgroup_identity(
        self, cg_dir: str, expected: os.stat_result | None,
    ) -> os.stat_result | None:
        """Keep the classification identity even if the path restarts before dispatch."""
        try:
            group = os.lstat(cg_dir)
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENODEV, errno.ENOTDIR):
                self._discard_replaced_cgroup(cg_dir)
            return None
        if not stat.S_ISDIR(group.st_mode) or (expected is not None and not os.path.samestat(expected, group)):
            self._discard_replaced_cgroup(cg_dir)
            return None
        return expected if expected is not None else group

    def _apply_tier1_cgroup(
        self, cg_dir: str, power: PowerState, *, expected_group: os.stat_result | None = None,
    ) -> bool:
        group = self._tier_cgroup_identity(cg_dir, expected_group)
        if group is None:
            return False
        prev_cg = self._applied_cg_state.get(cg_dir)
        uclamp_min = compute_tier1_uclamp_min(power)
        # R7-18: Revalidate ancestor-guarded memory.low BEFORE accepting cached Tier-1 success!
        mem_status: str | None = None
        guarded: int | None = None
        if self.config.memory_low:
            mem_status, guarded = inspect_ancestor_guarded_memory_low(cg_dir, cgroup_root=self.cgroup_root)
            if mem_status == PROC_STATUS_ERROR:
                self._applied_cg_state.pop(cg_dir, None)
                if self.state.cgroups.get(cg_dir):
                    self._pending_restore_cgroups.add(cg_dir)
                return False

        desired_key = (
            TIER_FOCUSED,
            uclamp_min,
            guarded if (self.config.memory_low and mem_status == PROC_STATUS_OK) else None,
            group.st_dev, group.st_ino,
        )
        if prev_cg == desired_key and cg_dir not in self._pending_restore_cgroups:
            return True
        self._pending_restore_cgroups.discard(cg_dir)

        # Lift any prior Tier-3 E-core cap immediately.
        restore_ok = self._restore_cgroup_attr(cg_dir, "cpu.uclamp.max")
        apply_ok = True

        cw_st = _cgroup_attr_status(os.path.join(cg_dir, "cpu.weight"))
        if cw_st == PROC_STATUS_OK:
            if not self._set_cgroup_attr(cg_dir, "cpu.weight", TIER1_CPU_WEIGHT, expected_group=group):
                apply_ok = False
        elif cw_st == PROC_STATUS_ERROR:
            apply_ok = False

        iw_st = _cgroup_attr_status(os.path.join(cg_dir, "io.weight"))
        if iw_st == PROC_STATUS_OK:
            if not self._set_cgroup_attr(cg_dir, "io.weight", TIER1_IO_WEIGHT, expected_group=group):
                apply_ok = False
        elif iw_st == PROC_STATUS_ERROR:
            apply_ok = False

        if self.syscalls.uclamp_supported:
            if uclamp_min > 0:
                um_st = _cgroup_attr_status(os.path.join(cg_dir, "cpu.uclamp.min"))
                if um_st == PROC_STATUS_OK:
                    pct = f"{(uclamp_min * 100.0) / 1024.0:.2f}"
                    if not self._set_cgroup_attr(
                        cg_dir, "cpu.uclamp.min", pct, preserve_mode="min_boost", expected_group=group
                    ):
                        apply_ok = False
                elif um_st == PROC_STATUS_ERROR:
                    apply_ok = False
            else:
                if self.state.get_cgroup_original(cg_dir, "cpu.uclamp.min") is not None:
                    if not self._restore_cgroup_attr(cg_dir, "cpu.uclamp.min"):
                        restore_ok = False

        if self.config.memory_low:
            if mem_status == PROC_STATUS_OK and guarded is not None:
                ml_st = _cgroup_attr_status(os.path.join(cg_dir, "memory.low"))
                if ml_st == PROC_STATUS_OK:
                    if not self._set_cgroup_attr(
                        cg_dir, "memory.low", str(guarded), preserve_mode="mem_low_boost", expected_group=group
                    ):
                        apply_ok = False
                elif ml_st == PROC_STATUS_ERROR:
                    apply_ok = False
            else:
                if not self._restore_cgroup_attr(cg_dir, "memory.low"):
                    restore_ok = False
        else:
            if not self._restore_cgroup_attr(cg_dir, "memory.low"):
                restore_ok = False

        if not restore_ok or (not apply_ok and bool(self.state.cgroups.get(cg_dir))):
            self._pending_restore_cgroups.add(cg_dir)
        if apply_ok and restore_ok:
            self._applied_cg_state[cg_dir] = desired_key
        else:
            self._applied_cg_state.pop(cg_dir, None)
        return restore_ok and apply_ok

    def _apply_tier3_cgroup(
        self, cg_dir: str, ecore_cap: int | None, *, expected_group: os.stat_result | None = None,
    ) -> bool:
        group = self._tier_cgroup_identity(cg_dir, expected_group)
        if group is None:
            return False
        # Never apply cpu.uclamp.max to a scope if ANY member thread is RT or DEADLINE.
        effective_cap = ecore_cap
        if effective_cap is not None and self._cgroup_has_rt_member(cg_dir):
            effective_cap = None

        desired_key = (TIER_HIDDEN, effective_cap, group.st_dev, group.st_ino)
        if self._applied_cg_state.get(cg_dir) == desired_key and cg_dir not in self._pending_restore_cgroups:
            return True
        self._pending_restore_cgroups.discard(cg_dir)

        # Restore any Tier-1 boosts first.
        restore_ok = self._restore_cgroup_attr(cg_dir, "memory.low")
        if not self._restore_cgroup_attr(cg_dir, "cpu.uclamp.min"):
            restore_ok = False

        apply_ok = True
        cw_st = _cgroup_attr_status(os.path.join(cg_dir, "cpu.weight"))
        if cw_st == PROC_STATUS_OK:
            if not self._set_cgroup_attr(cg_dir, "cpu.weight", TIER3_CPU_WEIGHT, expected_group=group):
                apply_ok = False
        elif cw_st == PROC_STATUS_ERROR:
            apply_ok = False

        iw_st = _cgroup_attr_status(os.path.join(cg_dir, "io.weight"))
        if iw_st == PROC_STATUS_OK:
            if not self._set_cgroup_attr(cg_dir, "io.weight", TIER3_IO_WEIGHT, expected_group=group):
                apply_ok = False
        elif iw_st == PROC_STATUS_ERROR:
            apply_ok = False

        if effective_cap is not None and self.syscalls.uclamp_supported:
            ux_st = _cgroup_attr_status(os.path.join(cg_dir, "cpu.uclamp.max"))
            if ux_st == PROC_STATUS_OK:
                pct = f"{(effective_cap * 100.0) / 1024.0:.2f}"
                if not self._set_cgroup_attr(
                    cg_dir, "cpu.uclamp.max", pct, preserve_mode="max_cap", expected_group=group,
                    eligible=lambda path: not self._cgroup_has_rt_member(path),
                ):
                    apply_ok = False
            elif ux_st == PROC_STATUS_ERROR:
                apply_ok = False
        else:
            if not self._restore_cgroup_attr(cg_dir, "cpu.uclamp.max"):
                restore_ok = False

        if not restore_ok or (not apply_ok and bool(self.state.cgroups.get(cg_dir))):
            self._pending_restore_cgroups.add(cg_dir)
        if apply_ok and restore_ok:
            self._applied_cg_state[cg_dir] = desired_key
        else:
            self._applied_cg_state.pop(cg_dir, None)
        return restore_ok and apply_ok

    def _bg_slice_cap_enabled(self, power: PowerState | None) -> bool:
        mode = self.config.background_slice_ecore_cap
        if isinstance(mode, bool):
            return mode
        if mode == "on":
            return True
        if mode == "off":
            return False
        # "auto": mirror macOS Background QoS on battery or in power-saver.
        if power is None:
            return False
        return (not power.on_ac) or power.is_power_saver

    def _is_bg_cgroup_subtree_eligible(
        self,
        cg_dir: str,
        *,
        is_root: bool,
        eff_uid: int | None,
        active_audio_pids: set[int] | frozenset[int],
        compositor_pid: int | None,
    ) -> bool:
        if not is_cgroup_allowed_for_uid(cg_dir, eff_uid, cgroup_root=self.cgroup_root):
            return False
        if is_tier0_cgroup(cg_dir):
            return False
        dirs, walk_ok = _iter_cgroup_dirs(cg_dir)
        if not walk_ok or not dirs:
            return False
        populated = False
        for d in dirs:
            if is_tier0_cgroup(d):
                return False
            pids, pids_ok = read_cgroup_pids_checked(d)
            if not pids_ok:
                return False
            populated |= bool(pids)
            for pid in pids:
                if not is_pid_allowed_for_uid(pid, eff_uid, proc_root=self.proc_root):
                    return False
                if pid in active_audio_pids:
                    return False
                if is_tier0_pid(
                    pid,
                    cgroup_dir=d,
                    compositor_pid=compositor_pid,
                    self_pid=os.getpid(),
                    proc_root=self.proc_root,
                ):
                    return False
        if not (is_root or populated) or self._cgroup_has_rt_member(cg_dir):
            return False
        return True

    def _collect_eligible_bg_targets(
        self,
        cg_dir: str,
        *,
        is_root: bool,
        eff_uid: int | None,
        active_audio_pids: set[int] | frozenset[int],
        compositor_pid: int | None,
        out: dict[str, os.stat_result],
    ) -> None:
        if not cg_dir or os.path.islink(cg_dir) or not os.path.isdir(cg_dir):
            return
        if not is_cgroup_allowed_for_uid(cg_dir, eff_uid, cgroup_root=self.cgroup_root):
            return
        if is_tier0_cgroup(cg_dir):
            return
        try:
            group = os.lstat(cg_dir)
        except OSError:
            return
        if self._is_bg_cgroup_subtree_eligible(
            cg_dir,
            is_root=is_root,
            eff_uid=eff_uid,
            active_audio_pids=active_audio_pids,
            compositor_pid=compositor_pid,
        ):
            out[cg_dir] = group
            return

        # Parent slice contains a protected, RT, audio, or foreign member:
        # apply E-core caps to eligible non-symlink child subgroups instead of
        # abandoning the entire background.slice cap.
        try:
            names = sorted(os.listdir(cg_dir))
        except OSError:
            return
        for name in names:
            child = os.path.join(cg_dir, name)
            if os.path.islink(child) or not os.path.isdir(child):
                continue
            self._collect_eligible_bg_targets(
                child,
                is_root=False,
                eff_uid=eff_uid,
                active_audio_pids=active_audio_pids,
                compositor_pid=compositor_pid,
                out=out,
            )

    def enforce_background_slice(
        self,
        background_slice_dir: str | None,
        *,
        active_audio_pids: set[int] | frozenset[int] = frozenset(),
        compositor_pid: int | None = None,
        session_uid: int | None = None,
        power: PowerState | None = None,
    ) -> bool:
        """Optionally cap user background.slice (or eligible child subgroups) to E-cores."""
        eff_uid = self.session_uid if session_uid is None else session_uid
        self._current_session_uid = eff_uid

        desired_capped: dict[str, os.stat_result] = {}
        should_cap = (
            bool(background_slice_dir)
            and os.path.isdir(background_slice_dir)
            and is_cgroup_allowed_for_uid(background_slice_dir, eff_uid, cgroup_root=self.cgroup_root)
            and self._bg_slice_cap_enabled(power)
            and self.topology.is_asymmetric
            and self.topology.ecore_uclamp_max is not None
            and self.syscalls.uclamp_supported
        )

        if should_cap and background_slice_dir is not None:
            self._collect_eligible_bg_targets(
                background_slice_dir,
                is_root=True,
                eff_uid=eff_uid,
                active_audio_pids=active_audio_pids,
                compositor_pid=compositor_pid,
                out=desired_capped,
            )

        # Lift caps from any previously capped slice/subgroup no longer eligible.
        for prev_dir in list(self._background_slice_capped):
            if prev_dir not in desired_capped:
                if self._restore_cgroup_attr(prev_dir, "cpu.uclamp.max"):
                    self._background_slice_capped.discard(prev_dir)

        if desired_capped and self.topology.ecore_uclamp_max is not None:
            def eligible(path: str) -> bool:
                return self._is_bg_cgroup_subtree_eligible(
                    path, is_root=(path == background_slice_dir),
                    eff_uid=eff_uid, active_audio_pids=active_audio_pids,
                    compositor_pid=compositor_pid,
                )

            pct = f"{(self.topology.ecore_uclamp_max * 100.0) / 1024.0:.2f}"
            capped_any = False
            for target_dir in sorted(desired_capped):
                if self._set_cgroup_attr(
                    target_dir, "cpu.uclamp.max", pct, preserve_mode="max_cap",
                    expected_group=desired_capped[target_dir], eligible=eligible,
                ):
                    self._background_slice_capped.add(target_dir)
                    capped_any = True
                elif target_dir in self._background_slice_capped and not eligible(target_dir):
                    if self._restore_cgroup_attr(target_dir, "cpu.uclamp.max"):
                        self._background_slice_capped.discard(target_dir)
            return capped_any

        return False

    def apply(
        self,
        snapshot: DesktopSnapshot,
        power: PowerState,
        *,
        active_audio_pids: set[int] | frozenset[int] = frozenset(),
        background_slice_dir: str | None = None,
        now: float | None = None,
        session_uid: int | None = None,
    ) -> EnforcementSummary:
        t = self._clock() if now is None else now
        self._applied_at = t
        eff_uid = self.session_uid if session_uid is None else session_uid
        self._current_session_uid = eff_uid
        summary = EnforcementSummary()

        # Strictly filter all PIDs and cgroups to session_uid (and never uid 0 / user-0.slice).
        verified_windows = tuple(
            win
            for win in snapshot.windows
            if win.pid > 0 and is_pid_allowed_for_uid(win.pid, eff_uid, proc_root=self.proc_root)
        )
        verified_focused_pid = (
            snapshot.focused_pid
            if snapshot.focused_pid
            and snapshot.focused_pid > 0
            and is_pid_allowed_for_uid(snapshot.focused_pid, eff_uid, proc_root=self.proc_root)
            else None
        )
        verified_active_cgroups = tuple(
            cg_dir
            for cg_dir in snapshot.active_cgroups
            if is_isolated_app_cgroup(cg_dir)
            and is_cgroup_allowed_for_uid(cg_dir, eff_uid, cgroup_root=self.cgroup_root)
        )
        verified_audio_pids = frozenset(
            pid
            for pid in active_audio_pids
            if pid > 0 and is_pid_allowed_for_uid(pid, eff_uid, proc_root=self.proc_root)
        )

        filtered_snapshot = DesktopSnapshot(
            adapter=snapshot.adapter,
            compositor_pid=snapshot.compositor_pid,
            compositor_name=snapshot.compositor_name,
            windows=verified_windows,
            has_visibility=snapshot.has_visibility,
            focused_pid=verified_focused_pid,
            active_cgroups=verified_active_cgroups,
            timestamp=snapshot.timestamp,
        )

        # Map relevant verified PIDs to their verified cgroups.
        candidate_pids: set[int] = set(verified_audio_pids)
        for win in verified_windows:
            candidate_pids.add(win.pid)
        if verified_focused_pid is not None:
            candidate_pids.add(verified_focused_pid)
        for pid in self.state.recent_forks.keys() - candidate_pids:
            # A live tray application can lose its last window between
            # release and publication. Let the departed-PID pass below
            # reconcile it. Startup can also have no window list yet.
            late = self.state.recent_forks[pid]
            if late.persistent or pid in self._applied_pid_state or pid in self._pending_restore_pids:
                status, leader = inspect_proc_starttime(pid, self.proc_root)
                if status == PROC_STATUS_ERROR or leader == late.pid_starttime:
                    continue
            self.state.take_recent_forks(pid)

        # Capture each application's identity during PID mapping. Later
        # classification can inspect many windows before applying this one.
        app_groups: dict[str, os.stat_result] = {}
        observed: set[str] = set()
        stale: dict[str, os.stat_result | None] = {}

        def observe_group(path: str) -> None:
            if path in observed or not is_isolated_app_cgroup(path):
                return
            observed.add(path)
            try:
                group = os.lstat(path)
            except OSError as exc:
                if exc.errno in (errno.ENOENT, errno.ENODEV, errno.ENOTDIR):
                    stale[path] = None
                return
            if not stat.S_ISDIR(group.st_mode):
                stale[path] = None
                return
            app_groups[path] = group
            previous = self._app_group_generations.get(path)
            if previous is not None and previous != (group.st_dev, group.st_ino):
                stale[path] = group

        cgroup_to_pids: dict[str, list[int]] = {}
        for cg_dir in verified_active_cgroups:
            observe_group(cg_dir)
            pids = [
                p
                for p in read_cgroup_subtree_pids(cg_dir)
                if is_pid_allowed_for_uid(p, eff_uid, proc_root=self.proc_root)
            ]
            cgroup_to_pids[cg_dir] = pids
            candidate_pids.update(pids)

        # Validate PID generations up front so reused PIDs never inherit stale baselines/grace (#21).
        generations = {pid: self._ensure_pid_generation(pid) for pid in candidate_pids}

        pid_to_cgroup: dict[int, str | None] = {}
        for pid in candidate_pids:
            cg_path = read_proc_cgroup_path(pid, proc_root=self.proc_root, cgroup_root=self.cgroup_root)
            if cg_path is not None and not is_cgroup_allowed_for_uid(
                cg_path, eff_uid, cgroup_root=self.cgroup_root
            ):
                cg_path = None
            if cg_path is not None:
                observe_group(cg_path)
            pid_to_cgroup[pid] = cg_path

        result = classify_apps(
            filtered_snapshot,
            active_audio_pids=verified_audio_pids,
            pid_to_cgroup=pid_to_cgroup,
            cgroup_to_pids=cgroup_to_pids,
            tier0_check=lambda pid: is_tier0_pid(
                pid,
                cgroup_dir=pid_to_cgroup.get(pid),
                compositor_pid=snapshot.compositor_pid,
                self_pid=os.getpid(),
                proc_root=self.proc_root,
            ),
        )

        for path in (set(self._applied_cg_state) | set(self._cg_tier3_info)
                     | set(self.state.cgroups) | set(self._hidden_cg_since)):
            observe_group(path)

        # A PID can exit or move between reading /proc/PID/cgroup and
        # observing the directory. Never start grace or boost a new
        # service using a departed application's classification.
        for pid, path in pid_to_cgroup.items():
            if path in app_groups and (
                generations[pid] is None
                or inspect_proc_starttime(pid, self.proc_root) != (PROC_STATUS_OK, generations[pid])
                or read_proc_cgroup_path(pid, self.proc_root, self.cgroup_root) != path
            ):
                app_groups.pop(path)

        # Grace and ownership belong to one generation. Capture all new
        # identities before flushing removals, which can itself take time.
        for path, replacement in stale.items():
            self._discard_replaced_cgroup(path, replacement)
        for path in self._app_group_generations.keys() - observed:
            del self._app_group_generations[path]
        for path, group in app_groups.items():
            self._app_group_generations[path] = (group.st_dev, group.st_ino)

        def current_group(path: str) -> bool:
            expected = app_groups.get(path)
            if expected is None:
                return False
            if self._tier_cgroup_identity(path, expected) is not None:
                return True
            app_groups.pop(path, None)
            return False

        fg_busy = self._is_foreground_busy(result.foreground_pids, t)

        # 1. Fast promotion FIRST (< 5 ms target):
        # Restore/promote tracked Tier-1 parent PIDs BEFORE lifting cgroups and reconciling
        # descendants so no demoted parent can fork after descendant reconciliation (#16, R2-05).
        promo_t0 = time.monotonic()
        promoted_any = False
        promoted_pids: set[int] = set()
        failed_promoted_cgroups: set[str] = set()
        tier1_cg_ok: dict[str, bool] = {}

        for pid, tier in result.pid_tiers.items():
            if tier == TIER_FOCUSED:
                self._hidden_pid_since.pop(pid, None)
                pid_cg = pid_to_cgroup.get(pid)
                if self._apply_tier1_pid(pid, power, cg_dir=pid_cg):
                    promoted_pids.add(pid)
                    summary.tier1_pids += 1
                    promoted_any = True
                elif pid_cg:
                    failed_promoted_cgroups.add(pid_cg)

        for cg_dir, tier in result.cgroup_tiers.items():
            if tier == TIER_FOCUSED:
                self._hidden_cg_since.pop(cg_dir, None)
                if not current_group(cg_dir):
                    continue
                cg_ok = self._apply_tier1_cgroup(cg_dir, power, expected_group=app_groups[cg_dir])
                tier1_cg_ok[cg_dir] = cg_ok
                if cg_ok:
                    summary.tier1_cgroups += 1
                    promoted_any = True

        for cg_dir, cg_ok in tier1_cg_ok.items():
            if not current_group(cg_dir):
                continue
            parents_ok = cg_dir not in failed_promoted_cgroups
            desc_ok = self._reconcile_cgroup_tier3_descendants(
                cg_dir,
                skip_pids=promoted_pids,
                allow_consume=(parents_ok and cg_ok),
            )
            if not (parents_ok and cg_ok and desc_ok):
                self._pending_restore_cgroups.add(cg_dir)

        if promoted_any:
            summary.last_promotion_ms = (time.monotonic() - promo_t0) * 1000.0

        # 2. Restore Tier-0 / Tier-2 / departed / failed-restore PIDs FIRST, then cgroups (#16, #19, R2-05).
        restored_pids: set[int] = set(promoted_pids)
        failed_restore_cgroups: set[str] = set(failed_promoted_cgroups)
        for pid, tier in result.pid_tiers.items():
            if tier in (TIER_SHIELD, TIER_NEUTRAL):
                self._hidden_pid_since.pop(pid, None)
                if (pid in self._applied_pid_state or pid in self._pending_restore_pids
                        or (tier == TIER_NEUTRAL and pid in self.state.recent_forks)):
                    if self._restore_pid(pid):
                        restored_pids.add(pid)
                    else:
                        pid_cg = pid_to_cgroup.get(pid)
                        if pid_cg:
                            failed_restore_cgroups.add(pid_cg)
                if tier == TIER_NEUTRAL:
                    summary.tier2_pids += 1

        for pid in list(set(self._applied_pid_state) | set(self._pending_restore_pids)):
            if pid not in result.pid_tiers:
                self._hidden_pid_since.pop(pid, None)
                pid_cg = pid_to_cgroup.get(pid) or read_proc_cgroup_path(
                    pid, proc_root=self.proc_root, cgroup_root=self.cgroup_root
                )
                if self._restore_pid(pid):
                    restored_pids.add(pid)
                elif pid_cg:
                    failed_restore_cgroups.add(pid_cg)

        bg_norm = os.path.normpath(background_slice_dir) if background_slice_dir else None

        def _is_managed_bg_slice(path: str) -> bool:
            if path in self._background_slice_capped:
                return True
            if bg_norm is not None:
                norm = os.path.normpath(path)
                if norm == bg_norm or norm.startswith(bg_norm + os.sep):
                    return True
            return False

        for cg_dir, tier in result.cgroup_tiers.items():
            if tier in (TIER_SHIELD, TIER_NEUTRAL):
                self._hidden_cg_since.pop(cg_dir, None)
                if cg_dir in app_groups and not current_group(cg_dir):
                    continue
                if (
                    cg_dir in self._applied_cg_state
                    or cg_dir in self._pending_restore_cgroups
                    or cg_dir in self._cg_tier3_info
                    or (cg_dir in self.state.cgroups and not _is_managed_bg_slice(cg_dir))
                ):
                    self._restore_cgroup(
                        cg_dir,
                        skip_pids=restored_pids,
                        parents_ok=(cg_dir not in failed_restore_cgroups),
                    )

        tracked_cgroups = (
            set(self._applied_cg_state)
            | set(self._pending_restore_cgroups)
            | set(self._cg_tier3_info)
            | {cg for cg in self.state.cgroups if not _is_managed_bg_slice(cg)}
        )
        for cg_dir in sorted(tracked_cgroups):
            if cg_dir not in result.cgroup_tiers:
                if cg_dir in app_groups and not current_group(cg_dir):
                    continue
                self._hidden_cg_since.pop(cg_dir, None)
                self._restore_cgroup(
                    cg_dir,
                    skip_pids=restored_pids,
                    parents_ok=(cg_dir not in failed_restore_cgroups),
                )

        # Prune grace timers for entries no longer in Tier 3.
        for pid in list(self._hidden_pid_since):
            if result.pid_tiers.get(pid) != TIER_HIDDEN:
                del self._hidden_pid_since[pid]
        for cg_dir in list(self._hidden_cg_since):
            if result.cgroup_tiers.get(cg_dir) != TIER_HIDDEN:
                del self._hidden_cg_since[cg_dir]

        # 3. Tier-3 demotion (ONLY when snapshot.has_visibility is True and grace elapsed).
        if snapshot.has_visibility:
            use_thread_demotion = self.config.tier3_thread_demotion == "on"
            for cg_dir, tier in result.cgroup_tiers.items():
                if tier != TIER_HIDDEN:
                    continue
                if not current_group(cg_dir):
                    continue
                first_seen = self._hidden_cg_since.setdefault(cg_dir, t)
                if (t - first_seen) < self.demotion_grace_seconds:
                    continue
                app_ids = result.cgroup_app_ids.get(cg_dir, set())
                cap = (
                    self.topology.ecore_uclamp_max
                    if self._should_apply_tier3_ecore_cap(app_ids, power, fg_busy)
                    else None
                )
                self._apply_tier3_cgroup(cg_dir, cap, expected_group=app_groups[cg_dir])
                summary.tier3_cgroups += 1

            for pid, tier in result.pid_tiers.items():
                if tier != TIER_HIDDEN:
                    continue
                first_seen = self._hidden_pid_since.setdefault(pid, t)
                if (t - first_seen) < self.demotion_grace_seconds:
                    # R7-05: Even during grace, reconcile startup-retained pending_inherited records!
                    if self._has_pending_inherited_for_pid(pid):
                        self._reconcile_pending_inherited_for_pid(pid)
                    summary.tier3_pending_grace += 1
                    continue
                cg_dir = pid_to_cgroup.get(pid)
                app_ids = set(result.pid_app_ids.get(pid, set()))
                if cg_dir:
                    app_ids.update(result.cgroup_app_ids.get(cg_dir, set()))
                cap = (
                    self.topology.ecore_uclamp_max
                    if self._should_apply_tier3_ecore_cap(app_ids, power, fg_busy)
                    else None
                )
                is_build_host = any(cls.lower() in BUILD_HOST_CLASSES for cls in app_ids)
                if is_build_host:
                    slack_ns = None
                else:
                    slack_ns = compute_tier3_timerslack_ns(self.config, power)
                self._apply_tier3_pid(
                    pid,
                    cap,
                    timerslack_ns=slack_ns,
                    cg_dir=cg_dir,
                    thread_demotion=use_thread_demotion,
                )
                summary.tier3_pids += 1

        # 4. Background.slice E-core cap (auto on battery/power-saver, or on/off via qos.conf).
        summary.background_slice_capped = self.enforce_background_slice(
            background_slice_dir,
            active_audio_pids=verified_audio_pids,
            compositor_pid=snapshot.compositor_pid,
            session_uid=eff_uid,
            power=power,
        )

        return summary

    def next_grace_deadline(self, now: float | None = None) -> float | None:
        """Return seconds until the earliest pending Tier-3 grace period expires, or None.

        0 if one has expired since the last pass, for example while that pass was still running.
        """
        t = self._clock() if now is None else now
        grace = self.demotion_grace_seconds
        pending = [
            since
            for since in (*self._hidden_pid_since.values(), *self._hidden_cg_since.values())
            if (self._applied_at - since) < grace
        ]
        return max(0.0, grace - (t - min(pending))) if pending else None

    def restore_all(self, *, handoff: bool = False) -> None:
        restored_pids: set[int] = set()
        failed_cgroups: set[str] = set()
        pids_to_restore = (
            set(self._applied_pid_state)
            | set(self._pending_restore_pids)
            | {
                pid_val
                for entry in self.state.threads.values()
                for pid_val in (parse_valid_int(entry.get("pid"), min_val=1),)
                if pid_val is not None
            }
            | {rec_pid for rec_pid, _b, _w in self._pending_inherited_tids.values()}
            | {
                pid_val
                for prec in self.state.pending_inherited.values()
                for pid_val in (parse_valid_int(prec.get("pid"), min_val=1),)
                if pid_val is not None
            }
        )
        for pid in sorted(pids_to_restore):
            pid_cg = read_proc_cgroup_path(pid, proc_root=self.proc_root, cgroup_root=self.cgroup_root)
            if self._restore_pid(pid, handoff=handoff):
                restored_pids.add(pid)
            elif pid_cg:
                failed_cgroups.add(pid_cg)
        all_cgroups = (
            set(self._applied_cg_state)
            | set(self._pending_restore_cgroups)
            | set(self._cg_tier3_info)
            | (set(self.state.cgroups) - self._background_slice_capped)
        )
        for cg_dir in sorted(all_cgroups):
            self._restore_cgroup(
                cg_dir,
                skip_pids=restored_pids,
                parents_ok=(cg_dir not in failed_cgroups),
            )
        for bg_dir in list(self._background_slice_capped):
            if self._restore_cgroup_attr(bg_dir, "cpu.uclamp.max"):
                self._background_slice_capped.discard(bg_dir)
        self._hidden_pid_since.clear()
        self._hidden_cg_since.clear()
        self._app_group_generations.clear()
        self._applied_pid_tids.clear()
        self._applied_pid_protected_tids.clear()
