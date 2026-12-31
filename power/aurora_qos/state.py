# SPDX-License-Identifier: MIT
"""Atomic state persistence and crash recovery for aurora-qos.

Persists original scheduler, I/O priority, and cgroup values under
/run/aurora-qos/state.json with 0600 permissions, O_NOFOLLOW, fsync, and
os.replace. Recovery verifies /proc/<tid>/stat starttime to avoid modifying
reused PIDs/TIDs and retains any entry whose restoration fails.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import errno
import json
import os
from typing import Callable, Iterable

from .syscalls import (
    IOPRIO_CLASS_IDLE,
    IOPRIO_WHO_PROCESS,
    PROTECTED_POLICIES,
    RT_POLICIES,
    SCHED_BATCH,
    SCHED_NORMAL,
    SCHED_FLAG_KEEP_ALL,
    SCHED_FLAG_KEEP_PARAMS,
    SCHED_FLAG_RESET_ON_FORK,
    SCHED_FLAG_UTIL_CLAMP_MAX,
    SCHED_FLAG_UTIL_CLAMP_MIN,
    SCHED_RR,
    SchedAttr,
    SyscallOps,
    UCLAMP_MAX_DEFAULT,
    UCLAMP_MIN_DEFAULT,
    UCLAMP_RESET,
    ioprio_prio_value,
    is_valid_ioprio,
    parse_valid_ioprio,
)

DEFAULT_STATE_PATH = "/run/aurora-qos/state.json"
DEFAULT_CGROUP_ROOT = "/sys/fs/cgroup"
STATE_VERSION = 1

OWNED_SCHED = "sched"
OWNED_UCLAMP = "uclamp"
OWNED_UCLAMP_MIN = "uclamp_min"
OWNED_UCLAMP_MAX = "uclamp_max"
OWNED_RESET_ON_FORK = "reset_on_fork"
OWNED_IOPRIO = "ioprio"
OWNED_TIMERSLACK = "timerslack_ns"
UCLAMP_OWNED_ATTRS = frozenset({OWNED_UCLAMP, OWNED_UCLAMP_MIN, OWNED_UCLAMP_MAX})
SCHED_RELATED_OWNED_ATTRS = frozenset(
    {OWNED_SCHED, OWNED_UCLAMP, OWNED_UCLAMP_MIN, OWNED_UCLAMP_MAX, OWNED_RESET_ON_FORK}
)
ALL_OWNED_ATTRS = frozenset(
    {
        OWNED_SCHED,
        OWNED_UCLAMP,
        OWNED_UCLAMP_MIN,
        OWNED_UCLAMP_MAX,
        OWNED_RESET_ON_FORK,
        OWNED_IOPRIO,
        OWNED_TIMERSLACK,
    }
)

LEGACY_COMPOSITOR_RT_POLICY = SCHED_RR
LEGACY_COMPOSITOR_RT_PRIORITY = 5
LEGACY_COMPOSITOR_UCLAMP_MINS = frozenset({512, 256, 0})

MAX_ID_DIGITS = 10
MAX_PID_TID = 0x7FFFFFFF
MAX_UID = 0xFFFFFFFE

PROC_STATUS_OK = "ok"
PROC_STATUS_GONE = "gone"
PROC_STATUS_ERROR = "error"

STATE_MISSING = "missing"
STATE_LOADED = "loaded"
STATE_ERROR = "error"


def parse_valid_int(val, *, min_val: int | None = None, max_val: int | None = None) -> int | None:
    """Strictly validate an integer value (rejecting bool, None, floats, and non-numeric strings)."""
    if isinstance(val, bool) or not isinstance(val, int):
        return None
    if min_val is not None and val < min_val:
        return None
    if max_val is not None and val > max_val:
        return None
    return val


def parse_canonical_pos_int_str(val, *, max_val: int = MAX_PID_TID) -> int | None:
    """Strictly validate a bounded canonical positive ASCII decimal string (R5-01, R6-11)."""
    if (
        not isinstance(val, str)
        or not val
        or len(val) > MAX_ID_DIGITS
        or val[0] == "0"
        or not val.isascii()
        or not val.isdigit()
    ):
        return None
    try:
        n = int(val)
    except ValueError:
        return None
    if n <= 0 or n > max_val or str(n) != val:
        return None
    return n


def parse_valid_id(val, *, max_val: int = MAX_PID_TID) -> int | None:
    """Validate and normalize a positive integer or canonical positive ASCII decimal ID (R6-11)."""
    n = parse_valid_int(val, min_val=1, max_val=max_val)
    if n is not None:
        return n
    return parse_canonical_pos_int_str(val, max_val=max_val)


def parse_valid_uid(val) -> int | None:
    """Validate and normalize a non-root 32-bit unsigned Linux UID (1..0xFFFFFFFE) (R7-22)."""
    n = parse_valid_int(val, min_val=1, max_val=MAX_UID)
    if n is not None:
        return n
    return parse_canonical_pos_int_str(val, max_val=MAX_UID)


def _parse_written_scalar(key: str, raw) -> int | None:
    if key == "ioprio":
        return parse_valid_ioprio(raw)
    if key in ("policy", "priority", "flags", "uclamp_min", "uclamp_max", "timerslack_ns"):
        return parse_valid_int(raw, min_val=0)
    return parse_valid_int(raw)


def _validate_written_map_structure(wmap, *, allow_lists: bool = False) -> bool:
    """Structurally validate a present written / pending_written dict (R5-01, R6-12)."""
    if not isinstance(wmap, dict):
        return False
    for wk, wv in wmap.items():
        if not isinstance(wk, str) or not wk or "\x00" in wk:
            return False
        if wv is None:
            return False
        if isinstance(wv, list):
            if not allow_lists or not wv:
                return False
            if any(isinstance(item, bool) or not isinstance(item, int) for item in wv):
                return False
        elif isinstance(wv, bool) or not isinstance(wv, int):
            return False
    return True


def _validate_sched_rules_list(raw_rules) -> list[dict] | None:
    """Validate provenance-linked inherited scheduler rules for pending_inherited (R6-05, R6-09)."""
    if not isinstance(raw_rules, list) or not raw_rules:
        return None
    normalized: list[dict] = []
    for item in raw_rules:
        if not isinstance(item, dict):
            return None
        wp = parse_valid_int(item.get("written_policy"), min_val=0)
        wn = parse_valid_int(item.get("written_nice"))
        op = parse_valid_int(item.get("policy"), min_val=0)
        on = parse_valid_int(item.get("nice"))
        opr = parse_valid_int(item.get("priority", 0), min_val=0)
        ofl = parse_valid_int(item.get("flags", 0), min_val=0)
        if wp is None or wn is None or op is None or on is None or opr is None or ofl is None:
            return None
        normalized.append(
            {
                "written_policy": wp,
                "written_nice": wn,
                "policy": op,
                "nice": on,
                "priority": opr,
                "flags": ofl,
            }
        )
    return normalized


def _validate_ioprio_rules_list(raw_rules) -> list[dict] | None:
    """Validate provenance-linked inherited ioprio rules for pending_inherited (R7-06)."""
    if not isinstance(raw_rules, list) or not raw_rules:
        return None
    normalized: list[dict] = []
    for item in raw_rules:
        if not isinstance(item, dict):
            return None
        w_io = parse_valid_ioprio(item.get("written_ioprio"))
        o_io = parse_valid_ioprio(item.get("ioprio"))
        if w_io is None or o_io is None:
            return None
        normalized.append({"written_ioprio": w_io, "ioprio": o_io})
    return normalized


def _validate_timerslack_rules_list(raw_rules) -> list[dict] | None:
    """Validate provenance-linked inherited timerslack rules for pending_inherited (R7-06)."""
    if not isinstance(raw_rules, list) or not raw_rules:
        return None
    normalized: list[dict] = []
    for item in raw_rules:
        if not isinstance(item, dict):
            return None
        w_sl = parse_valid_int(item.get("written_timerslack_ns"), min_val=0)
        o_sl = parse_valid_int(item.get("timerslack_ns"), min_val=0)
        if w_sl is None or o_sl is None:
            return None
        normalized.append({"written_timerslack_ns": w_sl, "timerslack_ns": o_sl})
    return normalized


def _valid_inheritance_sources(sources) -> bool:
    """Validate the generation, per-target exclusions and child baselines."""
    validators = {
        "sched_rules": _validate_sched_rules_list,
        "ioprio_rules": _validate_ioprio_rules_list,
        "timerslack_rules": _validate_timerslack_rules_list,
    }
    if not isinstance(sources, dict):
        return False
    for key, source in sources.items():
        if (
            parse_canonical_pos_int_str(key) is None or not isinstance(source, dict)
            or parse_valid_int(source.get("pid_starttime"), min_val=0) is None
            or parse_valid_uid(source.get("uid")) is None
            or not isinstance(source.get("targets"), list) or not source["targets"]
        ):
            return False
        for item in source["targets"]:
            if not isinstance(item, dict) or not isinstance(item.get("kind"), str):
                return False
            if "restore_only" in item and not isinstance(item["restore_only"], bool):
                return False
            validate = validators.get(item["kind"])
            if validate is None or validate([item.get("rule")]) != [item.get("rule")]:
                return False
            if "higher_nice" in item:
                rule = item["rule"]
                higher = item["higher_nice"]
                if (item["kind"] != "sched_rules" or rule["written_policy"] != SCHED_BATCH
                        or rule["policy"] != SCHED_NORMAL or rule["written_nice"] != rule["nice"]
                        or not 10 <= rule["nice"] < 19 or not isinstance(higher, list) or not higher
                        or any(parse_valid_int(n, min_val=rule["nice"] + 1, max_val=19) is None for n in higher)):
                    return False
            if "release_tick" in item and ("released_workers" not in item
                                           or parse_valid_int(item["release_tick"], min_val=0) is None):
                return False
            if (any(k in item for k in ("split_workers", "split_before", "split_profiles", "released_workers"))
                    and item["kind"] != "sched_rules"):
                return False
            profiles = item.get("split_profiles", [])
            if not isinstance(profiles, list):
                return False
            for pair in profiles:
                if (not isinstance(pair, list) or len(pair) != 2
                        or parse_valid_ioprio(pair[0]) is None
                        or (pair[1] is not None and parse_valid_int(pair[1], min_val=0) is None)):
                    return False
            for field in ("excluded", "split_workers", "split_before", "released_workers"):
                generations = item.get(field)
                if field != "excluded" and field not in item:
                    continue
                if not isinstance(generations, list):
                    return False
                for pair in generations:
                    if (not isinstance(pair, list) or len(pair) != 2
                            or parse_valid_int(pair[0], min_val=1, max_val=MAX_PID_TID) is None
                            or parse_valid_int(pair[1], min_val=0) is None):
                        return False
            sched = item.get("sched")
            if sched is not None and (
                not isinstance(sched, list) or len(sched) != 2
                or any(parse_valid_int(n) is None for n in sched)
            ):
                return False
            if "io_only_sources" in item:
                origins = item["io_only_sources"]
                if (item["kind"] != "ioprio_rules" or not isinstance(origins, list) or not origins
                        or item["rule"]["written_ioprio"] != ioprio_prio_value(IOPRIO_CLASS_IDLE)
                        or item["rule"]["ioprio"] == item["rule"]["written_ioprio"]):
                    return False
                for origin in origins:
                    if (not isinstance(origin, list) or len(origin) != 4
                            or parse_valid_int(origin[0], min_val=1, max_val=MAX_PID_TID) is None
                            or parse_valid_int(origin[1], min_val=0) is None
                            or parse_valid_int(origin[2], min_val=-20, max_val=19) is None
                            or parse_valid_int(origin[3], min_val=0) is None
                            or sched != [SCHED_NORMAL if origin[2] < 10 else SCHED_BATCH, origin[2]]):
                        return False
    return True


def normalize_cgroup_attr_value(attr_name: str, raw: str | None) -> str | None:
    """Normalize a cgroup v2 attribute value for equality and ownership comparisons (R6-15, R6-17)."""
    if raw is None or not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s or "\x00" in s:
        return None
    if attr_name == "io.weight":
        return extract_io_weight_default(s)
    if attr_name in ("cpu.uclamp.min", "cpu.uclamp.max"):
        if s == "max":
            return "max"
        try:
            val = float(s)
        except ValueError:
            return None
        if val < 0.0 or val > 100.0 or val != val:
            return None
        return f"{val:.2f}"
    if attr_name in ("cpu.weight", "memory.low"):
        if s == "max":
            return "max"
        if s.isascii() and s.isdigit() and len(s) <= 24:
            return str(int(s))
        return None
    return s


def parse_cgroup_uclamp_pct(raw: str | None) -> float | None:
    """Parse cgroup v2 cpu.uclamp.{min,max} into a float percentage in [0.0, 100.0] ('max' -> 100.0)."""
    norm = normalize_cgroup_attr_value("cpu.uclamp.max", raw)
    if norm is None:
        return None
    if norm == "max":
        return 100.0
    try:
        return float(norm)
    except ValueError:
        return None


def inspect_proc_ppid_starttime(pid: int, proc_root: str = "/proc") -> tuple[str, int | None, int | None]:
    """Inspect /proc/<pid>/stat returning (status, ppid, starttime) in a single read (R7-10)."""
    stat_path = os.path.join(proc_root, str(pid), "stat")
    try:
        with open(stat_path, encoding="utf-8", errors="replace") as fh:
            raw = fh.read()
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ESRCH):
            return PROC_STATUS_GONE, None, None
        return PROC_STATUS_ERROR, None, None
    rparen = raw.rfind(")")
    if rparen < 0:
        return PROC_STATUS_ERROR, None, None
    fields = raw[rparen + 1 :].split()
    if len(fields) <= 19:
        return PROC_STATUS_ERROR, None, None
    try:
        ppid = int(fields[1])
        st = int(fields[19])
    except ValueError:
        return PROC_STATUS_ERROR, None, None
    if st < 0:
        return PROC_STATUS_ERROR, None, None
    return PROC_STATUS_OK, (ppid if ppid > 0 else None), st


def read_proc_ppid(pid: int, proc_root: str = "/proc") -> int | None:
    """Return field 4 (ppid) from /proc/<pid>/stat, or None."""
    status, ppid, _ = inspect_proc_ppid_starttime(pid, proc_root=proc_root)
    return ppid if status == PROC_STATUS_OK else None


def inspect_proc_starttime(tid: int, proc_root: str = "/proc") -> tuple[str, int | None]:
    """Inspect /proc/<tid>/stat field 22 (starttime).

    Distinguishes confirmed disappearance (ENOENT/ESRCH -> PROC_STATUS_GONE) from
    indeterminate inspection failures (EIO/EACCES/short or malformed read -> PROC_STATUS_ERROR).
    """
    stat_path = os.path.join(proc_root, str(tid), "stat")
    try:
        with open(stat_path, encoding="utf-8", errors="replace") as fh:
            raw = fh.read()
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ESRCH):
            return PROC_STATUS_GONE, None
        return PROC_STATUS_ERROR, None
    rparen = raw.rfind(")")
    if rparen < 0:
        return PROC_STATUS_ERROR, None
    fields = raw[rparen + 1 :].split()
    # Field 3 (state) is index 0 -> field 22 (starttime) is index 19.
    if len(fields) <= 19:
        return PROC_STATUS_ERROR, None
    try:
        return PROC_STATUS_OK, int(fields[19])
    except ValueError:
        return PROC_STATUS_ERROR, None


def read_proc_starttime(tid: int, proc_root: str = "/proc") -> int | None:
    """Return field 22 (starttime in clock ticks) from /proc/<tid>/stat, or None."""
    status, val = inspect_proc_starttime(tid, proc_root=proc_root)
    return val if status == PROC_STATUS_OK else None


def inspect_proc_uids(pid: int, proc_root: str = "/proc") -> tuple[str, tuple[int, int] | None]:
    """Inspect /proc/<pid>/status Uid line, distinguishing gone vs indeterminate read error."""
    if pid <= 0:
        return PROC_STATUS_GONE, None
    status_path = os.path.join(proc_root, str(pid), "status")
    try:
        with open(status_path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.startswith("Uid:"):
                    parts = line.split()
                    if len(parts) >= 3:
                        try:
                            return PROC_STATUS_OK, (int(parts[1]), int(parts[2]))
                        except ValueError:
                            return PROC_STATUS_ERROR, None
                    return PROC_STATUS_ERROR, None
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ESRCH):
            return PROC_STATUS_GONE, None
        return PROC_STATUS_ERROR, None
    return PROC_STATUS_ERROR, None


def inspect_proc_timerslack_ns(tid: int, proc_root: str = "/proc") -> tuple[str, int | None]:
    """Inspect /proc/<tid>/timerslack_ns, distinguishing gone vs indeterminate read error."""
    path = os.path.join(proc_root, str(tid), "timerslack_ns")
    try:
        with open(path, encoding="utf-8") as fh:
            raw = fh.read().strip()
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ESRCH):
            return PROC_STATUS_GONE, None
        return PROC_STATUS_ERROR, None
    try:
        val = int(raw)
    except ValueError:
        return PROC_STATUS_ERROR, None
    if val < 0:
        return PROC_STATUS_ERROR, None
    return PROC_STATUS_OK, val


def read_proc_timerslack_ns(tid: int, proc_root: str = "/proc") -> int | None:
    """Return /proc/<tid>/timerslack_ns as an int, or None if absent/unreadable."""
    status, val = inspect_proc_timerslack_ns(tid, proc_root=proc_root)
    return val if status == PROC_STATUS_OK else None


def write_proc_timerslack_ns(tid: int, slack_ns: int, proc_root: str = "/proc") -> bool:
    """Write /proc/<tid>/timerslack_ns without following symlinks. Returns True on success."""
    if slack_ns < 0:
        return False
    path = os.path.join(proc_root, str(tid), "timerslack_ns")
    flags = os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
        try:
            os.write(fd, f"{int(slack_ns)}\n".encode("utf-8"))
        finally:
            os.close(fd)
        return True
    except OSError:
        return False


def read_proc_uids(pid: int, proc_root: str = "/proc") -> tuple[int, int] | None:
    """Return (real_uid, effective_uid) from /proc/<pid>/status, or None."""
    status, uids = inspect_proc_uids(pid, proc_root=proc_root)
    return uids if status == PROC_STATUS_OK else None


def is_pid_owned_by_uid(pid: int, expected_uid: int, proc_root: str = "/proc") -> bool:
    """True only when pid's real and effective UID both match valid non-root expected_uid (R7-22)."""
    exp_u = parse_valid_uid(expected_uid)
    if pid <= 0 or exp_u is None:
        return False
    uids = read_proc_uids(pid, proc_root=proc_root)
    if uids is None:
        return False
    real_uid = parse_valid_uid(uids[0])
    eff_uid = parse_valid_uid(uids[1])
    return real_uid == exp_u and eff_uid == exp_u


def is_cgroup_owned_by_uid(
    cg_dir: str | None,
    expected_uid: int,
    cgroup_root: str = DEFAULT_CGROUP_ROOT,
) -> bool:
    """True only when cg_dir resolves strictly under /user.slice/user-<uid>.slice/ for valid uid (R7-22)."""
    exp_u = parse_valid_uid(expected_uid)
    if not cg_dir or exp_u is None:
        return False
    user_slice = os.path.realpath(
        os.path.join(cgroup_root, "user.slice", f"user-{exp_u}.slice")
    )
    target_real = os.path.realpath(cg_dir)
    return target_real.startswith(user_slice + os.sep)


def extract_io_weight_default(raw: str | None) -> str | None:
    """Extract only the single 'default <weight>' line from cgroup v2 io.weight."""
    if not raw:
        return None
    for line in raw.splitlines():
        stripped = line.strip()
        if stripped.startswith("default "):
            parts = stripped.split()
            if len(parts) == 2 and parts[1].isascii() and parts[1].isdigit():
                return f"default {parts[1]}"
    return None


def _open_nofollow_read(path: str, *, dir_fd: int | None = None) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, dir_fd=dir_fd)
    try:
        fh = os.fdopen(fd, "r", encoding="utf-8")
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    with fh:
        return fh.read()


def _atomic_write_json(path: str, payload: dict, mode: int = 0o600) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    data = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8") + b"\n"

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    tmp_path = None
    fd = -1
    for _ in range(16):
        candidate = os.path.join(parent, f".state.{os.getpid()}.{os.urandom(6).hex()}.tmp")
        try:
            fd = os.open(candidate, flags, mode)
            tmp_path = candidate
            break
        except FileExistsError:
            continue
    if fd < 0 or tmp_path is None:
        raise OSError(errno.EEXIST, "could not allocate unique temp file for state")

    try:
        try:
            os.fchmod(fd, mode)
        except OSError:
            pass
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError(errno.EIO, "short write to state file")
            written += n
        os.fsync(fd)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    else:
        os.close(fd)

    os.replace(tmp_path, path)
    try:
        dir_fd = os.open(parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass


def build_restore_sched_attr_checked(entry: dict, include_uclamp: bool = True) -> SchedAttr | None:
    """Construct a validated restoration SchedAttr, or return None if saved fields are malformed."""
    policy = parse_valid_int(entry.get("policy"), min_val=0)
    nice = parse_valid_int(entry.get("nice", 0))
    priority = parse_valid_int(entry.get("priority", 0), min_val=0)
    raw_flags = parse_valid_int(entry.get("flags", 0), min_val=0)
    if policy is None or nice is None or priority is None or raw_flags is None:
        return None

    attr = SchedAttr()
    attr.sched_policy = policy
    attr.sched_nice = nice
    attr.sched_priority = priority
    if policy not in RT_POLICIES:
        attr.sched_runtime = parse_valid_int(entry.get("runtime"), min_val=0, max_val=(1 << 64) - 1) or 0
    flags = raw_flags & SCHED_FLAG_RESET_ON_FORK

    if include_uclamp:
        orig_min = parse_valid_int(entry.get("uclamp_min", UCLAMP_MIN_DEFAULT), min_val=0)
        orig_max = parse_valid_int(entry.get("uclamp_max", UCLAMP_MAX_DEFAULT), min_val=0)
        if orig_min is None or orig_max is None:
            return None
        flags |= SCHED_FLAG_UTIL_CLAMP_MIN | SCHED_FLAG_UTIL_CLAMP_MAX
        attr.sched_util_min = UCLAMP_RESET if orig_min == UCLAMP_MIN_DEFAULT else orig_min
        attr.sched_util_max = UCLAMP_RESET if orig_max == UCLAMP_MAX_DEFAULT else orig_max

    attr.sched_flags = flags
    return attr


def build_restore_sched_attr(entry: dict, include_uclamp: bool = True) -> SchedAttr:
    """Construct a SchedAttr that restores original policy, nice, priority, and uclamp."""
    attr = build_restore_sched_attr_checked(entry, include_uclamp=include_uclamp)
    if attr is None:
        raise ValueError("malformed saved scheduler baseline")
    return attr


def build_restore_uclamp_attr(entry: dict, cur_attr: SchedAttr | None = None) -> SchedAttr:
    """Construct a SchedAttr that restores ONLY uclamp (and original RESET_ON_FORK) without clobbering live policy/nice."""
    attr = SchedAttr()
    orig_min = int(entry.get("uclamp_min", UCLAMP_MIN_DEFAULT))
    orig_max = int(entry.get("uclamp_max", UCLAMP_MAX_DEFAULT))
    if cur_attr is not None and cur_attr.sched_policy not in PROTECTED_POLICIES:
        attr.sched_policy = int(cur_attr.sched_policy)
        attr.sched_nice = int(cur_attr.sched_nice)
        attr.sched_priority = int(cur_attr.sched_priority)
        flags = SCHED_FLAG_KEEP_PARAMS | (int(entry.get("flags", 0)) & SCHED_FLAG_RESET_ON_FORK)
    else:
        flags = SCHED_FLAG_KEEP_ALL
    attr.sched_flags = flags | SCHED_FLAG_UTIL_CLAMP_MIN | SCHED_FLAG_UTIL_CLAMP_MAX
    attr.sched_util_min = UCLAMP_RESET if orig_min == UCLAMP_MIN_DEFAULT else orig_min
    attr.sched_util_max = UCLAMP_RESET if orig_max == UCLAMP_MAX_DEFAULT else orig_max
    return attr


def thread_owned_attrs(entry: dict) -> set[str]:
    """Return the set of attributes demonstrably owned by aurora-qos for a saved thread entry."""
    raw_owned = entry.get("owned")
    if isinstance(raw_owned, list):
        return {a for a in raw_owned if isinstance(a, str) and a in ALL_OWNED_ATTRS}
    # Legacy state.json records without explicit "owned": restore all recorded fields.
    owned = {OWNED_SCHED, OWNED_UCLAMP}
    if entry.get("ioprio") is not None:
        owned.add(OWNED_IOPRIO)
    if entry.get("timerslack_ns") is not None:
        owned.add(OWNED_TIMERSLACK)
    return owned


def inspect_expected_written_values(entry: dict, key: str) -> tuple[set[int], bool]:
    """Return (valid_values, has_invalid) across confirmed written and in-flight pending_written maps.

    Explicitly present null maps (e.g. 'written': null) or explicitly present null attribute values
    (e.g. 'written': {'ioprio': null}) are flagged as invalid metadata instead of silently ignored.
    """
    out: set[int] = set()
    has_invalid = False
    for map_key in ("written", "pending_written"):
        if map_key not in entry:
            continue
        m = entry[map_key]
        if not isinstance(m, dict):
            has_invalid = True
            continue
        if key in m:
            raw = m[key]
            if raw is None:
                has_invalid = True
                continue
            if isinstance(raw, list):
                if not raw:
                    has_invalid = True
                    continue
                for item in raw:
                    parsed = _parse_written_scalar(key, item)
                    if parsed is None:
                        has_invalid = True
                    else:
                        out.add(parsed)
            else:
                parsed = _parse_written_scalar(key, raw)
                if parsed is None:
                    has_invalid = True
                else:
                    out.add(parsed)
    return out, has_invalid


def expected_written_values(entry: dict, key: str) -> set[int]:
    """Return the set of expected daemon-written integer values (confirmed + in-flight pending)."""
    vals, _ = inspect_expected_written_values(entry, key)
    return vals


def _prune_written_keys(entry: dict, keys: Iterable[str]) -> None:
    """Remove released attribute keys from written and pending_written, dropping empty maps."""
    key_tuple = tuple(keys)
    if not key_tuple:
        return
    for map_key in ("written", "pending_written"):
        wmap = entry.get(map_key)
        if isinstance(wmap, dict):
            for wk in key_tuple:
                wmap.pop(wk, None)
            if not wmap:
                entry.pop(map_key, None)


def fair_transition_in_progress(entry: dict, live: SchedAttr) -> bool:
    """Recognize a legacy two-field demotion interrupted before setpriority."""
    return (
        live.sched_policy == SCHED_BATCH
        and entry.get("policy") == SCHED_NORMAL
        and entry.get("nice") == live.sched_nice
        and SCHED_BATCH in expected_written_values(entry, "policy")
        and max(10, live.sched_nice) in expected_written_values(entry, "nice")
    )


class PartialFairUpdate(OSError):
    """A write succeeded. Retain the transaction for recovery."""

    def __init__(self, cause: OSError, policy_applied: bool):
        super().__init__(errno.EAGAIN, f"partial fair scheduler transition: {cause}")
        self.policy_applied = policy_applied


def _check_sched_identity(tid: int, entry: dict, proc_root: str) -> None:
    start = parse_valid_int(entry.get("starttime"), min_val=0)
    leader_start = parse_valid_int(entry.get("pid_starttime"), min_val=0)
    pid = parse_valid_id(entry.get("pid"))
    uid = parse_valid_uid(entry.get("uid"))
    if (
        start is None or read_proc_starttime(tid, proc_root) != start
        or (leader_start is not None and (pid is None or read_proc_starttime(pid, proc_root) != leader_start))
        or (uid is not None and not is_pid_owned_by_uid(tid, uid, proc_root))
    ):
        raise OSError(errno.EAGAIN, "cannot confirm thread identity")


def _demoted_nice_baseline(entry: dict) -> int | None:
    """Return a fair nice baseline only for an actual Aurora nice increase."""
    original = parse_valid_int(entry.get("nice"), min_val=-20, max_val=19)
    if (original is not None and original < 10
            and entry.get("policy") in (SCHED_NORMAL, SCHED_BATCH)
            and expected_written_values(entry, "policy") & {SCHED_NORMAL, SCHED_BATCH}
            and 10 in expected_written_values(entry, "nice")):
        return original
    return None


def retained_fair_baseline(entry: dict, current: SchedAttr) -> tuple[int, int] | None:
    """Preserve the application's independent change and undo only the retained field."""
    if current.sched_policy not in (SCHED_NORMAL, SCHED_BATCH) or current.sched_priority:
        return None
    if current.sched_nice == 10:
        # An entire RT grant between passes can retain static_prio.
        nice = _demoted_nice_baseline(entry)
        if nice is not None:
            return current.sched_policy, nice
    if (current.sched_policy == SCHED_BATCH and entry.get("policy") == SCHED_NORMAL
            and SCHED_BATCH in expected_written_values(entry, "policy")):
        # An application setpriority() does not undo a policy demotion.
        return SCHED_NORMAL, current.sched_nice
    return None


def _restore_rt_static_nice(
    tid: int, entry: dict, current: SchedAttr, syscalls: SyscallOps, proc_root: str,
) -> None:
    """Undo a retained fair nice without disturbing an external RT grant.

    Linux hides static_prio from sched_getattr on RT tasks. A subsequent
    sched_setscheduler back to fair scheduling will reuse that priority.
    getpriority and setpriority access it independently of RT priority.
    """
    if not syscalls.split_fair_updates or current.sched_policy not in RT_POLICIES:
        return
    original = _demoted_nice_baseline(entry)
    if original is None:
        return
    _check_sched_identity(tid, entry, proc_root)
    live = syscalls.sched_getattr(tid)
    if (live.sched_policy, live.sched_priority) != (current.sched_policy, current.sched_priority):
        raise OSError(errno.EAGAIN, "scheduler changed during RT release")
    static_nice = syscalls.get_static_nice(tid)
    if static_nice == 10:
        _check_sched_identity(tid, entry, proc_root)
        syscalls.set_fair_nice(tid, original)
        static_nice = original
    current.sched_nice = static_nice


def apply_sched_update(
    tid: int, entry: dict, current: SchedAttr, target: SchedAttr,
    syscalls: SyscallOps, proc_root: str,
    *, release: SchedulerRelease | None = None, acquiring: bool = False,
) -> None:
    """Apply an already journaled scheduler change without pinning the default slice.

    Linux reports an effective runtime even when no custom slice is set.
    Replaying that value via sched_setattr permanently fixes the slice.
    Change policy and nice together with the kernel's reported ownership
    bit. A one-field update can always use the slice-preserving interfaces.
    """
    if (
        not syscalls.split_fair_updates
        or current.sched_policy not in (SCHED_NORMAL, SCHED_BATCH)
        or target.sched_policy not in (SCHED_NORMAL, SCHED_BATCH)
        or target.sched_flags & SCHED_FLAG_KEEP_PARAMS
    ):
        syscalls.sched_setattr(tid, target)
        return
    if not -20 <= target.sched_nice <= 19 or target.sched_priority:
        raise OSError(errno.EINVAL, "invalid fair scheduling parameters")

    expected = current.clone()
    updated = False
    policy_applied = False
    reset = bool(target.sched_flags & SCHED_FLAG_RESET_ON_FORK)

    def recheck(*, check_slice=False):
        _check_sched_identity(tid, entry, proc_root)
        live = syscalls.sched_getattr(tid)
        if (
            live.sched_policy != expected.sched_policy
            or live.sched_nice != expected.sched_nice
            or live.sched_priority != expected.sched_priority
            or (check_slice and live.sched_runtime != expected.sched_runtime)
            or (live.sched_flags ^ expected.sched_flags) & SCHED_FLAG_RESET_ON_FORK
            or live.sched_util_min != expected.sched_util_min
            or live.sched_util_max != expected.sched_util_max
        ):
            raise OSError(errno.EAGAIN, "scheduler changed during fair transition")

    if target.sched_policy != current.sched_policy and target.sched_nice != current.sched_nice:
        runtime = syscalls.fair_slice_runtime(tid, current, proc_root)
        if runtime is not None:
            recheck(check_slice=True)
            atomic = target.clone()
            atomic.sched_runtime = runtime
            syscalls.sched_setattr(tid, atomic)
            if release is not None:
                try:
                    release.record(tid, entry, current, syscalls)
                except OSError as exc:
                    raise PartialFairUpdate(exc, True) from exc
            return
        if acquiring:
            raise OSError(errno.EAGAIN, "cannot preserve fair slice ownership")

    def write_policy():
        nonlocal updated, policy_applied
        if (target.sched_policy == expected.sched_policy
                and reset == bool(expected.sched_flags & SCHED_FLAG_RESET_ON_FORK)):
            return
        recheck()
        syscalls.set_fair_policy(tid, target.sched_policy, reset)
        updated = policy_applied = True
        expected.sched_policy = target.sched_policy
        expected.sched_flags = target.sched_flags & SCHED_FLAG_RESET_ON_FORK

    def write_nice():
        nonlocal updated
        if target.sched_nice == expected.sched_nice:
            return
        recheck()
        syscalls.set_fair_nice(tid, target.sched_nice)
        updated = True
        expected.sched_nice = target.sched_nice

    try:
        if target.sched_flags & (SCHED_FLAG_UTIL_CLAMP_MIN | SCHED_FLAG_UTIL_CLAMP_MAX):
            recheck()
            clamps = target.clone()
            clamps.sched_flags |= SCHED_FLAG_KEEP_ALL
            syscalls.sched_setattr(tid, clamps)
            updated = True
            if clamps.sched_flags & SCHED_FLAG_UTIL_CLAMP_MIN:
                expected.sched_util_min = UCLAMP_MIN_DEFAULT if clamps.sched_util_min == UCLAMP_RESET else clamps.sched_util_min
            if clamps.sched_flags & SCHED_FLAG_UTIL_CLAMP_MAX:
                expected.sched_util_max = UCLAMP_MAX_DEFAULT if clamps.sched_util_max == UCLAMP_RESET else clamps.sched_util_max
        # A previous journal can require both fields on an older kernel.
        # Recheck the live state before each legacy recovery write.
        write_policy()
        write_nice()
        if release is not None and (current.sched_policy, current.sched_nice) != (
            target.sched_policy, target.sched_nice
        ):
            release.record(tid, entry, current, syscalls)
    except OSError as exc:
        if updated:
            raise PartialFairUpdate(exc, policy_applied) from exc
        raise


def _plan_selective_sched_restore_internal(
    entry: dict,
    cur_attr: SchedAttr,
    owned: set[str],
    *,
    include_uclamp: bool = True,
    allow_legacy_rt: bool = False,
) -> tuple[str, SchedAttr | None, bool, set[str], set[str], tuple[str, ...]]:
    """Detailed selective scheduler/uclamp/reset_on_fork restore planner (R6-01, R6-03, R7-03, R7-12, R7-14, R7-17).

    Validates scheduler, uclamp_min, uclamp_max, and reset_on_fork baselines INDEPENDENTLY so invalid
    clamp metadata never blocks valid scheduler restoration (R7-03).

    Returns (action, attr, sched_relinquished, valid_owned, malformed_owned, pruned_valid_keys) where
    action is 'malformed' (when no valid domain exists), 'skip', or 'apply'.
    """
    sched_related = owned & SCHED_RELATED_OWNED_ATTRS
    if not include_uclamp:
        sched_related = sched_related - UCLAMP_OWNED_ATTRS
    want_sched = OWNED_SCHED in sched_related
    want_umin_attr = include_uclamp and (OWNED_UCLAMP in sched_related or OWNED_UCLAMP_MIN in sched_related)
    want_umax_attr = include_uclamp and (OWNED_UCLAMP in sched_related or OWNED_UCLAMP_MAX in sched_related)
    want_reset_attr = OWNED_RESET_ON_FORK in sched_related
    want_uclamp = want_umin_attr or want_umax_attr
    if not (want_sched or want_uclamp or want_reset_attr):
        return "skip", None, False, set(), set(), ()

    orig_policy = parse_valid_int(entry.get("policy"), min_val=0)
    orig_nice = parse_valid_int(entry.get("nice"))
    orig_priority = parse_valid_int(entry.get("priority", 0), min_val=0)
    orig_flags = parse_valid_int(entry.get("flags", 0), min_val=0)
    orig_umin = parse_valid_int(entry.get("uclamp_min"), min_val=0)
    orig_umax = parse_valid_int(entry.get("uclamp_max"), min_val=0)

    has_explicit_ownership = isinstance(entry.get("owned"), list)
    exp_policy, exp_policy_bad = inspect_expected_written_values(entry, "policy")
    exp_nice, exp_nice_bad = inspect_expected_written_values(entry, "nice")
    exp_priority, exp_priority_bad = inspect_expected_written_values(entry, "priority")
    exp_umin, exp_umin_bad = inspect_expected_written_values(entry, "uclamp_min")
    exp_umax, exp_umax_bad = inspect_expected_written_values(entry, "uclamp_max")
    exp_flags, exp_flags_bad = inspect_expected_written_values(entry, "flags")

    # Independent per-domain validation (R7-03): malformed clamp metadata must NEVER block
    # valid scheduler restoration (e.g. RT compositor demotion).
    sched_bad = want_sched and (
        orig_policy is None
        or orig_nice is None
        or orig_priority is None
        or orig_flags is None
        or exp_policy_bad
        or exp_nice_bad
        or exp_priority_bad
        or exp_flags_bad
    )
    umin_bad = want_umin_attr and (orig_umin is None or orig_flags is None or exp_umin_bad or exp_flags_bad)
    umax_bad = want_umax_attr and (orig_umax is None or orig_flags is None or exp_umax_bad or exp_flags_bad)
    reset_bad = want_reset_attr and (orig_flags is None or exp_flags_bad)

    malformed_owned: set[str] = set()
    if sched_bad:
        malformed_owned.add(OWNED_SCHED)
    if umin_bad:
        if OWNED_UCLAMP_MIN in sched_related:
            malformed_owned.add(OWNED_UCLAMP_MIN)
        if OWNED_UCLAMP in sched_related:
            malformed_owned.add(OWNED_UCLAMP)
    if umax_bad:
        if OWNED_UCLAMP_MAX in sched_related:
            malformed_owned.add(OWNED_UCLAMP_MAX)
        if OWNED_UCLAMP in sched_related:
            malformed_owned.add(OWNED_UCLAMP)
    if reset_bad:
        malformed_owned.add(OWNED_RESET_ON_FORK)

    valid_owned = sched_related - malformed_owned
    if not valid_owned:
        return "malformed", None, False, set(), malformed_owned, ()

    eff_want_sched = want_sched and not sched_bad
    eff_want_umin = want_umin_attr and not umin_bad and (OWNED_UCLAMP in valid_owned or OWNED_UCLAMP_MIN in valid_owned)
    eff_want_umax = want_umax_attr and not umax_bad and (OWNED_UCLAMP in valid_owned or OWNED_UCLAMP_MAX in valid_owned)
    eff_want_uclamp = eff_want_umin or eff_want_umax
    eff_want_reset = want_reset_attr and not reset_bad

    has_any_written = bool(exp_policy or exp_nice or exp_priority or exp_umin or exp_umax or exp_flags)
    is_genuinely_legacy = (not has_explicit_ownership) and (not has_any_written)

    assert orig_flags is not None
    orig_reset = orig_flags & SCHED_FLAG_RESET_ON_FORK
    cur_reset = int(cur_attr.sched_flags) & SCHED_FLAG_RESET_ON_FORK

    # Legacy compositor record (no owned, no written/pending_written): conservative signature rules (R6-03)!
    if allow_legacy_rt and is_genuinely_legacy:
        restore_sched = (
            eff_want_sched
            and int(cur_attr.sched_policy) == LEGACY_COMPOSITOR_RT_POLICY
            and int(cur_attr.sched_priority) == LEGACY_COMPOSITOR_RT_PRIORITY
        )
        restore_umin = (
            eff_want_umin
            and orig_umin is not None
            and int(cur_attr.sched_util_min) in LEGACY_COMPOSITOR_UCLAMP_MINS
            and int(cur_attr.sched_util_min) != orig_umin
        )
        restore_umax = False
        restore_flags = (
            not restore_sched
            and cur_attr.sched_policy not in PROTECTED_POLICIES
            and cur_reset != orig_reset
            and bool(cur_reset)
        )
    elif is_genuinely_legacy:
        # Genuinely legacy ordinary thread record (pre-ownership state.json): restore full baseline.
        restore_sched = eff_want_sched and cur_attr.sched_policy not in PROTECTED_POLICIES
        restore_umin = eff_want_umin
        restore_umax = eff_want_umax
        restore_flags = (
            not restore_sched
            and cur_attr.sched_policy not in PROTECTED_POLICIES
            and cur_reset != orig_reset
            and bool(cur_reset)
        )
    else:
        restore_sched = False
        if eff_want_sched:
            if exp_policy or exp_nice or exp_priority:
                if cur_attr.sched_policy in PROTECTED_POLICIES and int(cur_attr.sched_policy) not in exp_policy:
                    restore_sched = False
                else:
                    policy_ok = (not exp_policy) or (int(cur_attr.sched_policy) in exp_policy)
                    nice_ok = (not exp_nice) or (int(cur_attr.sched_nice) in exp_nice)
                    prio_ok = (not exp_priority) or (int(cur_attr.sched_priority) in exp_priority)
                    restore_sched = policy_ok and prio_ok and (nice_ok or fair_transition_in_progress(entry, cur_attr))
            elif allow_legacy_rt:
                restore_sched = (
                    int(cur_attr.sched_policy) == LEGACY_COMPOSITOR_RT_POLICY
                    and int(cur_attr.sched_priority) == LEGACY_COMPOSITOR_RT_PRIORITY
                )
            elif not has_explicit_ownership and cur_attr.sched_policy not in PROTECTED_POLICIES:
                restore_sched = True

        # R7-12: On modern records (has_explicit_ownership or target metadata), NEVER restore a clamp
        # without explicit matching target evidence for THAT specific clamp key!
        restore_umin = False
        restore_umax = False
        if eff_want_uclamp:
            if eff_want_umin and exp_umin:
                restore_umin = int(cur_attr.sched_util_min) in exp_umin
            elif allow_legacy_rt and not has_explicit_ownership and eff_want_umin and not exp_umin:
                restore_umin = (
                    orig_umin is not None
                    and int(cur_attr.sched_util_min) in LEGACY_COMPOSITOR_UCLAMP_MINS
                    and int(cur_attr.sched_util_min) != orig_umin
                )
            if eff_want_umax and exp_umax:
                restore_umax = int(cur_attr.sched_util_max) in exp_umax

        exp_resets = {f & SCHED_FLAG_RESET_ON_FORK for f in exp_flags}
        # A scheduler write repeats the live reset flag. Matching the
        # recorded value alone cannot establish ownership of that flag.
        restore_flags = (
            (eff_want_reset or not has_explicit_ownership or allow_legacy_rt)
            and bool(exp_resets)
            and (cur_reset in exp_resets)
            and (cur_reset != orig_reset)
            and (cur_attr.sched_policy not in PROTECTED_POLICIES)
        )

    # Exact scheduler relinquishment detection (R7-14): True whenever OWNED_SCHED was valid/owned
    # but live scheduler policy/nice/priority no longer matches Aurora's written target.
    sched_relinquished = bool(eff_want_sched and not restore_sched)
    retained = retained_fair_baseline(entry, cur_attr) if sched_relinquished else None

    # Validate effective post-restore (uclamp_min, uclamp_max) against Linux uclamp_validate() (R6-01, R7-03)!
    target_umin: int | None = None
    target_umax: int | None = None
    if restore_umin and restore_umax:
        assert orig_umin is not None and orig_umax is not None
        if orig_umin > orig_umax:
            # Clamp pair baseline is invalid, but do NOT block valid scheduler restoration (R7-03)!
            for uc_attr in (UCLAMP_OWNED_ATTRS & valid_owned):
                malformed_owned.add(uc_attr)
                valid_owned.discard(uc_attr)
            restore_umin = False
            restore_umax = False
            if not valid_owned:
                return "malformed", None, False, set(), malformed_owned, ()
        else:
            target_umin = orig_umin
            target_umax = orig_umax
    elif restore_umin:
        assert orig_umin is not None
        live_max = int(cur_attr.sched_util_max)
        target_umin = min(orig_umin, live_max)
        if target_umin == int(cur_attr.sched_util_min):
            restore_umin = False
            target_umin = None
    elif restore_umax:
        assert orig_umax is not None
        live_min = int(cur_attr.sched_util_min)
        target_umax = max(orig_umax, live_min)
        if target_umax == int(cur_attr.sched_util_max):
            restore_umax = False
            target_umax = None

    pruned_list: list[str] = []
    if OWNED_SCHED in valid_owned:
        pruned_list.extend(("policy", "nice", "priority"))
    if OWNED_UCLAMP_MIN in valid_owned or (OWNED_UCLAMP in valid_owned and not umin_bad):
        pruned_list.append("uclamp_min")
    if OWNED_UCLAMP_MAX in valid_owned or (OWNED_UCLAMP in valid_owned and not umax_bad):
        pruned_list.append("uclamp_max")
    if not malformed_owned and (
        OWNED_RESET_ON_FORK in valid_owned or OWNED_SCHED in valid_owned or bool(valid_owned & UCLAMP_OWNED_ATTRS)
    ):
        pruned_list.append("flags")
    elif OWNED_RESET_ON_FORK in valid_owned and not (malformed_owned & UCLAMP_OWNED_ATTRS):
        pruned_list.append("flags")
    pruned_valid_keys = tuple(dict.fromkeys(pruned_list))

    if not (restore_sched or retained is not None or restore_umin or restore_umax or restore_flags):
        return "skip", None, sched_relinquished, valid_owned, malformed_owned, pruned_valid_keys

    attr = SchedAttr()
    if retained is not None:
        attr.sched_policy, attr.sched_nice = retained
        attr.sched_priority = int(cur_attr.sched_priority)
        attr.sched_runtime = cur_attr.sched_runtime
        flags = orig_reset if restore_flags else cur_reset
    elif restore_sched:
        assert orig_policy is not None and orig_nice is not None and orig_priority is not None
        attr.sched_policy = orig_policy
        attr.sched_nice = orig_nice
        attr.sched_priority = orig_priority
        # Fair-to-fair demotion never owns the time slice. Preserve even
        # changes made by the application while the thread was hidden.
        if orig_policy not in RT_POLICIES:
            if cur_attr.sched_policy in RT_POLICIES:
                attr.sched_runtime = parse_valid_int(entry.get("runtime"), min_val=0, max_val=(1 << 64) - 1) or 0
            else:
                attr.sched_runtime = cur_attr.sched_runtime
        # An ordinary policy transition does not own the application's
        # reset flag. Keep a later application change when restoring it.
        flags = orig_reset if (restore_flags or is_genuinely_legacy or allow_legacy_rt) else cur_reset
    elif cur_attr.sched_policy not in PROTECTED_POLICIES:
        attr.sched_policy = int(cur_attr.sched_policy)
        attr.sched_nice = int(cur_attr.sched_nice)
        attr.sched_priority = int(cur_attr.sched_priority)
        exp_resets_chk = {f & SCHED_FLAG_RESET_ON_FORK for f in exp_flags}
        if restore_flags or (is_genuinely_legacy and not exp_resets_chk and (restore_umin or restore_umax)):
            flags = orig_reset
        else:
            flags = cur_reset
        flags |= SCHED_FLAG_KEEP_PARAMS
    else:
        flags = SCHED_FLAG_KEEP_ALL

    if restore_umin and target_umin is not None:
        flags |= SCHED_FLAG_UTIL_CLAMP_MIN
        attr.sched_util_min = UCLAMP_RESET if target_umin == UCLAMP_MIN_DEFAULT else target_umin
    if restore_umax and target_umax is not None:
        flags |= SCHED_FLAG_UTIL_CLAMP_MAX
        attr.sched_util_max = UCLAMP_RESET if target_umax == UCLAMP_MAX_DEFAULT else target_umax

    attr.sched_flags = flags
    return "apply", attr, sched_relinquished, valid_owned, malformed_owned, pruned_valid_keys


def plan_selective_sched_restore(
    entry: dict,
    cur_attr: SchedAttr,
    owned: set[str],
    *,
    include_uclamp: bool = True,
    allow_legacy_rt: bool = False,
) -> tuple[str, SchedAttr | None]:
    """Compare live scheduler/uclamp/reset_on_fork attributes against last confirmed/pending daemon writes.

    Returns:
    - ('malformed', None) if any owned baseline field is missing or invalid
    - ('skip', None) if all owned attributes were independently changed by the app
    - ('apply', SchedAttr) restoring ONLY the subset still matching daemon-written values
    """
    action, attr, _relinq, _valid, malformed, _pruned = _plan_selective_sched_restore_internal(
        entry,
        cur_attr,
        owned,
        include_uclamp=include_uclamp,
        allow_legacy_rt=allow_legacy_rt,
    )
    if malformed:
        return "malformed", None
    return action, attr


def execute_selective_sched_restore(
    tid: int,
    entry: dict,
    cur_attr: SchedAttr,
    owned: set[str],
    syscalls: SyscallOps,
    *,
    proc_root: str = "/proc",
    release: SchedulerRelease | None = None,
    include_uclamp: bool = True,
    allow_legacy_rt: bool = False,
) -> tuple[str, set[str], tuple[str, ...], bool, str | None]:
    """Execute selective scheduler/uclamp/reset_on_fork restoration with independent domain fallback (R6-01, R7-03, R7-14, R7-17).

    Returns (status, released_owned, pruned_keys, sched_relinquished, error_msg) where status is
    one of 'ok', 'partial', 'gone', 'malformed', or 'error'.
    """
    sched_related_owned = owned & SCHED_RELATED_OWNED_ATTRS
    if not include_uclamp:
        sched_related_owned = sched_related_owned - UCLAMP_OWNED_ATTRS
    if not sched_related_owned:
        return "ok", set(), (), False, None

    action, attr, sched_relinq, valid_owned, malformed_owned, pruned_keys = _plan_selective_sched_restore_internal(
        entry,
        cur_attr,
        sched_related_owned,
        include_uclamp=include_uclamp,
        allow_legacy_rt=allow_legacy_rt,
    )
    if action == "malformed":
        return "malformed", set(), (), False, f"sched({tid}): missing or invalid original baseline"
    if sched_relinq:
        try:
            _restore_rt_static_nice(tid, entry, cur_attr, syscalls, proc_root)
        except OSError as exc:
            if exc.errno == errno.ESRCH:
                return "gone", set(), (), False, None
            return "error", set(), (), False, f"restore static nice({tid}): {exc}"
    if action == "skip":
        if malformed_owned:
            return (
                "partial",
                set(valid_owned),
                pruned_keys,
                sched_relinq,
                f"sched({tid}): malformed remaining baseline retained",
            )
        return "ok", set(valid_owned), pruned_keys, sched_relinq, None
    assert attr is not None
    try:
        apply_sched_update(tid, entry, cur_attr, attr, syscalls, proc_root, release=release)
    except OSError as exc:
        if exc.errno == errno.ESRCH:
            return "gone", set(), (), False, None
        has_clamp_flags = bool(attr.sched_flags & (SCHED_FLAG_UTIL_CLAMP_MIN | SCHED_FLAG_UTIL_CLAMP_MAX))
        non_clamp_valid = valid_owned - UCLAMP_OWNED_ATTRS
        # On EINVAL with combined sched/reset + clamp restoration, immediately retry non-clamp
        # restoration so RT compositors / demoted threads are NEVER stuck in SCHED_RR/BATCH (R6-01)!
        if exc.errno == errno.EINVAL and has_clamp_flags and non_clamp_valid:
            # The rejected combined update may have raced a new thread
            # generation, a credential change or a scheduler transition.
            saved_start = parse_valid_int(entry.get("starttime"), min_val=0)
            leader_start = parse_valid_int(entry.get("pid_starttime"), min_val=0)
            leader = parse_valid_id(entry.get("pid"))
            uid = parse_valid_uid(entry.get("uid"))
            if (
                saved_start is None or read_proc_starttime(tid, proc_root) != saved_start
                or (leader_start is not None and (leader is None or read_proc_starttime(leader, proc_root) != leader_start))
                or (uid is not None and not is_pid_owned_by_uid(tid, uid, proc_root))
            ):
                return "error", set(), (), False, f"sched({tid}): cannot confirm retry identity"
            try:
                retry_live = syscalls.sched_getattr(tid)
            except OSError as retry_exc:
                if retry_exc.errno == errno.ESRCH:
                    return "gone", set(), (), False, None
                return "error", set(), (), False, f"sched_getattr({tid}): {retry_exc}"
            s_action, s_attr, s_relinq, s_valid, _s_mal, s_pruned = _plan_selective_sched_restore_internal(
                entry,
                retry_live,
                non_clamp_valid,
                include_uclamp=False,
                allow_legacy_rt=allow_legacy_rt,
            )
            if s_action == "apply" and s_attr is not None:
                try:
                    apply_sched_update(tid, entry, retry_live, s_attr, syscalls, proc_root, release=release)
                except OSError as exc2:
                    if exc2.errno == errno.ESRCH:
                        return "gone", set(), (), False, None
                    return "error", set(), (), False, f"sched_setattr({tid}): {exc}; fallback: {exc2}"
                else:
                    # Keep "flags" in written if clamp ownership remains so future clamp restore has it,
                    # unless OWNED_RESET_ON_FORK was explicitly restored.
                    safe_pruned = tuple(k for k in s_pruned if k != "flags" or OWNED_RESET_ON_FORK in s_valid)
                    return (
                        "partial",
                        set(s_valid),
                        safe_pruned,
                        s_relinq,
                        f"sched_setattr({tid}) uclamp EINVAL (scheduler policy restored): {exc}",
                    )
        return "error", set(), (), False, f"sched_setattr({tid}): {exc}"

    if malformed_owned:
        return (
            "partial",
            set(valid_owned),
            pruned_keys,
            sched_relinq,
            f"sched({tid}): scheduler restored; malformed clamp metadata retained",
        )
    return "ok", set(valid_owned), pruned_keys, sched_relinq, None


class StateStore:
    """Dirty-tracked persistent store of pre-modification baselines."""

    def __init__(self, path: str = DEFAULT_STATE_PATH):
        self.path = path
        self.threads: dict[str, dict] = {}
        self.cgroups: dict[str, dict[str, str | dict]] = {}
        self.compositor: dict | None = None
        self.pending_inherited: dict[str, dict] = {}
        self.inheritance_sources: dict[str, dict] = {}
        # The service hands unconsumed rules to the next daemon only
        # when it exits before the next application observation.
        self.recent_forks: dict[int, ReleasedForks] = {}
        self.dirty: bool = False
        self.load_error: str | None = None

    def load_status(self) -> str:
        """Load state.json, distinguishing STATE_MISSING, STATE_LOADED, and STATE_ERROR.

        Validates the entire parsed structure and normalizes all accepted IDs to ints
        before mutating any in-memory store section (R5-01, R6-11, R6-12, R6-17).
        """
        self.load_error = None
        if not isinstance(self.path, str) or "\x00" in self.path:
            self.load_error = f"state load failed: invalid path {self.path!r}"
            return STATE_ERROR
        try:
            raw = _open_nofollow_read(self.path)
        except FileNotFoundError:
            return STATE_MISSING
        except (OSError, UnicodeError, ValueError) as exc:
            self.load_error = f"state load failed ({self.path}): {exc}"
            return STATE_ERROR
        try:
            data = json.loads(raw)
        except (ValueError, TypeError, RecursionError) as exc:
            self.load_error = f"state parse failed ({self.path}): {exc}"
            return STATE_ERROR
        if not isinstance(data, dict):
            self.load_error = f"state malformed ({self.path}): root is not a JSON object"
            return STATE_ERROR
        if "version" in data:
            ver = parse_valid_int(data.get("version"), min_val=1)
            if ver != STATE_VERSION:
                self.load_error = f"state malformed ({self.path}): unsupported version {data.get('version')!r}"
                return STATE_ERROR
        threads = data.get("threads", {})
        cgroups = data.get("cgroups", {})
        compositor = data.get("compositor")
        pending_inh = data.get("pending_inherited", {})
        sources = data.get("inheritance_sources", {})
        if not _valid_inheritance_sources(sources):
            self.load_error = f"state malformed ({self.path}): invalid inheritance sources"
            return STATE_ERROR
        recent_forks = ReleasedForks.parse_records(data.get("recent_forks", {}))
        if recent_forks is None:
            self.load_error = f"state malformed ({self.path}): invalid delayed worker records"
            return STATE_ERROR
        if (
            not isinstance(threads, dict)
            or not isinstance(cgroups, dict)
            or (compositor is not None and not isinstance(compositor, dict))
            or not isinstance(pending_inh, dict)
        ):
            self.load_error = f"state malformed ({self.path}): invalid section types"
            return STATE_ERROR

        parsed_threads: dict[str, dict] = {}
        for k, v in threads.items():
            key_tid = parse_canonical_pos_int_str(k)
            if key_tid is None or not isinstance(v, dict):
                self.load_error = f"state malformed ({self.path}): invalid thread entry {k!r}"
                return STATE_ERROR
            staged_t = dict(v)
            if "tid" in staged_t:
                entry_tid = parse_valid_id(staged_t["tid"])
                if entry_tid is None or entry_tid != key_tid:
                    self.load_error = f"state malformed ({self.path}): invalid thread tid {k!r}"
                    return STATE_ERROR
                staged_t["tid"] = entry_tid
            else:
                staged_t["tid"] = key_tid
            if "pid" in staged_t:
                entry_pid = parse_valid_id(staged_t["pid"])
                if entry_pid is None:
                    self.load_error = f"state malformed ({self.path}): invalid thread pid {k!r}"
                    return STATE_ERROR
                staged_t["pid"] = entry_pid
            if "uid" in staged_t:
                entry_uid = parse_valid_uid(staged_t["uid"])
                if entry_uid is None:
                    self.load_error = f"state malformed ({self.path}): invalid thread uid {k!r}"
                    return STATE_ERROR
                staged_t["uid"] = entry_uid
            if "owned" in staged_t:
                if (
                    not isinstance(staged_t["owned"], list)
                    or not all(isinstance(x, str) and x in ALL_OWNED_ATTRS for x in staged_t["owned"])
                ):
                    self.load_error = f"state malformed ({self.path}): invalid thread owned field {k!r}"
                    return STATE_ERROR
            for mk in ("written", "pending_written"):
                if mk in staged_t:
                    if not _validate_written_map_structure(staged_t[mk], allow_lists=False):
                        self.load_error = f"state malformed ({self.path}): invalid thread {mk} field {k!r}"
                        return STATE_ERROR
                    staged_t[mk] = dict(staged_t[mk])
            parsed_threads[k] = staged_t

        parsed_cgroups: dict[str, dict[str, str | dict]] = {}
        for k, v in cgroups.items():
            if not isinstance(k, str) or not k or "\x00" in k or not isinstance(v, dict):
                self.load_error = f"state malformed ({self.path}): invalid cgroup entry {k!r}"
                return STATE_ERROR
            staged_cg: dict[str, str | dict] = {}
            for ak, av in v.items():
                if (
                    not isinstance(ak, str)
                    or not ak
                    or "\x00" in ak
                    or "/" in ak
                    or ak in (".", "..")
                ):
                    self.load_error = f"state malformed ({self.path}): invalid cgroup attr name {k!r}:{ak!r}"
                    return STATE_ERROR
                if isinstance(av, str):
                    if "\x00" in av:
                        self.load_error = f"state malformed ({self.path}): NUL in cgroup attr {k!r}:{ak!r}"
                        return STATE_ERROR
                    staged_cg[ak] = av
                elif isinstance(av, dict):
                    allowed_cg_keys = {"original", "written", "pending_written", "group_id"}
                    if "group_id" in av:
                        group_id = av["group_id"]
                        if (not isinstance(group_id, list) or len(group_id) != 2
                                or any(parse_valid_int(n, min_val=0) is None for n in group_id)):
                            self.load_error = f"state malformed ({self.path}): invalid cgroup identity {k!r}:{ak!r}"
                            return STATE_ERROR
                    if (
                        "original" not in av
                        or not set(av.keys()).issubset(allowed_cg_keys)
                        or not isinstance(av["original"], str)
                        or "\x00" in av["original"]
                        or ("written" not in av and "pending_written" not in av)
                    ):
                        self.load_error = f"state malformed ({self.path}): invalid cgroup attr record {k!r}:{ak!r}"
                        return STATE_ERROR
                    for cmk in ("written", "pending_written"):
                        if cmk in av:
                            if (
                                not isinstance(av[cmk], str)
                                or "\x00" in av[cmk]
                                or normalize_cgroup_attr_value(ak, av[cmk]) is None
                            ):
                                self.load_error = f"state malformed ({self.path}): invalid cgroup {cmk} {k!r}:{ak!r}"
                                return STATE_ERROR
                    staged_cg[ak] = dict(av)
                else:
                    self.load_error = f"state malformed ({self.path}): invalid cgroup attr value {k!r}:{ak!r}"
                    return STATE_ERROR
            parsed_cgroups[k] = staged_cg

        parsed_compositor: dict | None = None
        if compositor is not None:
            staged_c = dict(compositor)
            if "tid" in staged_c:
                comp_tid = parse_valid_id(staged_c["tid"])
                if comp_tid is None:
                    self.load_error = f"state malformed ({self.path}): invalid compositor tid field"
                    return STATE_ERROR
                staged_c["tid"] = comp_tid
            if "pid" in staged_c:
                comp_pid = parse_valid_id(staged_c["pid"])
                if comp_pid is None:
                    self.load_error = f"state malformed ({self.path}): invalid compositor pid field"
                    return STATE_ERROR
                staged_c["pid"] = comp_pid
            if "exe" in staged_c:
                if not isinstance(staged_c["exe"], str) or "\x00" in staged_c["exe"]:
                    self.load_error = f"state malformed ({self.path}): invalid compositor exe field"
                    return STATE_ERROR
            if "owned" in staged_c:
                if (
                    not isinstance(staged_c["owned"], list)
                    or not all(isinstance(x, str) and x in ALL_OWNED_ATTRS for x in staged_c["owned"])
                ):
                    self.load_error = f"state malformed ({self.path}): invalid compositor owned field"
                    return STATE_ERROR
            for mk in ("written", "pending_written"):
                if mk in staged_c:
                    if not _validate_written_map_structure(staged_c[mk], allow_lists=False):
                        self.load_error = f"state malformed ({self.path}): invalid compositor {mk} field"
                        return STATE_ERROR
                    staged_c[mk] = dict(staged_c[mk])
            parsed_compositor = staged_c

        parsed_pending_inh: dict[str, dict] = {}
        for k, v in pending_inh.items():
            key_tid = parse_canonical_pos_int_str(k)
            if key_tid is None or not isinstance(v, dict):
                self.load_error = f"state malformed ({self.path}): invalid pending_inherited entry {k!r}"
                return STATE_ERROR
            p_tid = parse_valid_id(v.get("tid"))
            p_pid = parse_valid_id(v.get("pid"))
            p_st = parse_valid_int(v.get("starttime"), min_val=0)
            if p_tid is None or p_tid != key_tid or p_pid is None or p_st is None:
                self.load_error = f"state malformed ({self.path}): invalid pending_inherited ids {k!r}"
                return STATE_ERROR
            p_pid_st = None
            if "pid_starttime" in v and v["pid_starttime"] is not None:
                p_pid_st = parse_valid_int(v["pid_starttime"], min_val=0)
                if p_pid_st is None:
                    self.load_error = f"state malformed ({self.path}): invalid pending_inherited pid_starttime {k!r}"
                    return STATE_ERROR
            p_uid = None
            if "uid" in v and v["uid"] is not None:
                p_uid = parse_valid_uid(v["uid"])
                if p_uid is None:
                    self.load_error = f"state malformed ({self.path}): invalid pending_inherited uid {k!r}"
                    return STATE_ERROR
            base = v.get("baseline")
            wmap = v.get("written", {})
            raw_rules = v.get("sched_rules")
            norm_rules = None
            if raw_rules is not None:
                norm_rules = _validate_sched_rules_list(raw_rules)
                if norm_rules is None:
                    self.load_error = f"state malformed ({self.path}): invalid pending_inherited sched_rules {k!r}"
                    return STATE_ERROR
            raw_io_rules = v.get("ioprio_rules")
            norm_io_rules = None
            if raw_io_rules is not None:
                norm_io_rules = _validate_ioprio_rules_list(raw_io_rules)
                if norm_io_rules is None:
                    self.load_error = f"state malformed ({self.path}): invalid pending_inherited ioprio_rules {k!r}"
                    return STATE_ERROR
            raw_sl_rules = v.get("timerslack_rules")
            norm_sl_rules = None
            if raw_sl_rules is not None:
                norm_sl_rules = _validate_timerslack_rules_list(raw_sl_rules)
                if norm_sl_rules is None:
                    self.load_error = f"state malformed ({self.path}): invalid pending_inherited timerslack_rules {k!r}"
                    return STATE_ERROR
            if not isinstance(base, dict) or not _validate_written_map_structure(wmap, allow_lists=True):
                self.load_error = f"state malformed ({self.path}): invalid pending_inherited payload {k!r}"
                return STATE_ERROR
            if not wmap and not norm_rules and not norm_io_rules and not norm_sl_rules:
                self.load_error = f"state malformed ({self.path}): empty pending_inherited payload {k!r}"
                return STATE_ERROR
            staged_p = {
                **dict(v),
                "tid": p_tid,
                "pid": p_pid,
                "starttime": p_st,
                "baseline": dict(base),
                "written": {
                    wk: (list(wv) if isinstance(wv, list) else wv)
                    for wk, wv in wmap.items()
                },
            }
            if p_pid_st is not None:
                staged_p["pid_starttime"] = p_pid_st
            if p_uid is not None:
                staged_p["uid"] = p_uid
            if norm_rules is not None:
                staged_p["sched_rules"] = norm_rules
            if norm_io_rules is not None:
                staged_p["ioprio_rules"] = norm_io_rules
            if norm_sl_rules is not None:
                staged_p["timerslack_rules"] = norm_sl_rules
            parsed_pending_inh[k] = staged_p

        self.threads = parsed_threads
        self.cgroups = parsed_cgroups
        self.compositor = parsed_compositor
        self.pending_inherited = parsed_pending_inh
        self.inheritance_sources = sources
        self.recent_forks = recent_forks
        self.dirty = False
        return STATE_LOADED

    def load(self) -> bool:
        return self.load_status() == STATE_LOADED

    def record_thread(
        self,
        tid: int,
        pid: int,
        starttime: int,
        attr: SchedAttr,
        ioprio: int | None,
        timerslack_ns: int | None = None,
        *,
        pid_starttime: int | None = None,
        uid: int | None = None,
        owned: Iterable[str] | None = None,
        written: dict[str, int] | None = None,
    ) -> None:
        valid_ioprio = parse_valid_ioprio(ioprio) if ioprio is not None else None
        valid_uid = parse_valid_uid(uid)
        key = str(tid)
        existing = self.threads.get(key)
        if existing is not None:
            same_tid = existing.get("starttime") == starttime
            same_gen = (
                pid_starttime is None
                or existing.get("pid_starttime") is None
                or existing.get("pid_starttime") == pid_starttime
            )
            # Keep original baseline unless PID/TID generation changed.
            if same_tid and same_gen:
                existing_owned = thread_owned_attrs(existing)
                exp_io, exp_io_bad = inspect_expected_written_values(existing, "ioprio")
                exp_sl, exp_sl_bad = inspect_expected_written_values(existing, "timerslack_ns")
                if pid_starttime is not None and existing.get("pid_starttime") is None:
                    existing["pid_starttime"] = int(pid_starttime)
                    self.dirty = True
                if valid_uid is not None and existing.get("uid") is None:
                    existing["uid"] = valid_uid
                    self.dirty = True
                if (
                    valid_ioprio is not None
                    and existing.get("ioprio") is None
                    and OWNED_IOPRIO not in existing_owned
                    and not exp_io
                    and not exp_io_bad
                ):
                    existing["ioprio"] = valid_ioprio
                    self.dirty = True
                if (
                    timerslack_ns is not None
                    and existing.get("timerslack_ns") is None
                    and OWNED_TIMERSLACK not in existing_owned
                    and not exp_sl
                    and not exp_sl_bad
                ):
                    existing["timerslack_ns"] = int(timerslack_ns)
                    self.dirty = True
                if owned is not None:
                    merged = sorted(existing_owned | {a for a in owned if a in ALL_OWNED_ATTRS})
                    if existing.get("owned") != merged:
                        existing["owned"] = merged
                        self.dirty = True
                if written:
                    wmap = dict(existing.get("written") or {})
                    changed = False
                    for wk, wv in written.items():
                        iv = int(wv)
                        if wmap.get(wk) != iv:
                            wmap[wk] = iv
                            changed = True
                    if changed:
                        existing["written"] = wmap
                        self.dirty = True
                return
        entry: dict = {
            "tid": tid,
            "pid": pid,
            "starttime": starttime,
            "policy": int(attr.sched_policy),
            "nice": int(attr.sched_nice),
            "priority": int(attr.sched_priority),
            "runtime": int(attr.sched_runtime),
            "flags": int(attr.sched_flags),
            "uclamp_min": int(attr.sched_util_min),
            "uclamp_max": int(attr.sched_util_max),
            "ioprio": valid_ioprio,
        }
        if pid_starttime is not None:
            entry["pid_starttime"] = int(pid_starttime)
        if valid_uid is not None:
            entry["uid"] = valid_uid
        if timerslack_ns is not None:
            entry["timerslack_ns"] = int(timerslack_ns)
        if owned is not None:
            entry["owned"] = sorted(a for a in owned if a in ALL_OWNED_ATTRS)
        if written:
            entry["written"] = {k: int(v) for k, v in written.items()}
        self.threads[key] = entry
        self.dirty = True

    def record_thread_from_baseline(
        self,
        tid: int,
        pid: int,
        starttime: int,
        baseline: dict,
        *,
        pid_starttime: int | None = None,
        uid: int | None = None,
        owned: Iterable[str] | None = None,
        written: dict[str, int] | None = None,
    ) -> None:
        """Seed a newly spawned TID's saved original from a validated clean baseline."""
        base_ioprio = parse_valid_ioprio(baseline.get("ioprio")) if baseline.get("ioprio") is not None else None
        base_slack = (
            parse_valid_int(baseline.get("timerslack_ns"), min_val=0)
            if baseline.get("timerslack_ns") is not None
            else None
        )
        valid_uid = parse_valid_uid(uid)
        if valid_uid is None:
            valid_uid = parse_valid_uid(baseline.get("uid"))
        key = str(tid)
        existing = self.threads.get(key)
        if existing is not None:
            same_tid = existing.get("starttime") == starttime
            same_gen = (
                pid_starttime is None
                or existing.get("pid_starttime") is None
                or existing.get("pid_starttime") == pid_starttime
            )
            if same_tid and same_gen:
                cur_owned = thread_owned_attrs(existing)
                req_owned = {a for a in (owned or ()) if a in ALL_OWNED_ATTRS}
                if pid_starttime is not None and existing.get("pid_starttime") is None:
                    existing["pid_starttime"] = int(pid_starttime)
                    self.dirty = True
                if valid_uid is not None and existing.get("uid") is None:
                    existing["uid"] = valid_uid
                    self.dirty = True
                # Populate missing baselines for newly added inherited ownership without clobbering existing owned attrs.
                exp_io, exp_io_bad = inspect_expected_written_values(existing, "ioprio")
                if (
                    OWNED_IOPRIO in req_owned
                    and OWNED_IOPRIO not in cur_owned
                    and not exp_io
                    and not exp_io_bad
                    and base_ioprio is not None
                ):
                    if existing.get("ioprio") != base_ioprio:
                        existing["ioprio"] = base_ioprio
                        self.dirty = True
                exp_sl, exp_sl_bad = inspect_expected_written_values(existing, "timerslack_ns")
                if (
                    OWNED_TIMERSLACK in req_owned
                    and OWNED_TIMERSLACK not in cur_owned
                    and not exp_sl
                    and not exp_sl_bad
                    and base_slack is not None
                ):
                    if existing.get("timerslack_ns") != base_slack:
                        existing["timerslack_ns"] = base_slack
                        self.dirty = True
                exp_pol, exp_pol_bad = inspect_expected_written_values(existing, "policy")
                exp_nic, exp_nic_bad = inspect_expected_written_values(existing, "nice")
                if (
                    OWNED_SCHED in req_owned
                    and OWNED_SCHED not in cur_owned
                    and not exp_pol
                    and not exp_pol_bad
                    and not exp_nic
                    and not exp_nic_bad
                ):
                    for fld in ("policy", "nice", "priority", "flags"):
                        bval = parse_valid_int(baseline.get(fld)) if fld == "nice" else parse_valid_int(baseline.get(fld), min_val=0)
                        if bval is not None and existing.get(fld) != bval:
                            existing[fld] = bval
                            self.dirty = True
                exp_umin, exp_umin_bad = inspect_expected_written_values(existing, "uclamp_min")
                exp_umax, exp_umax_bad = inspect_expected_written_values(existing, "uclamp_max")
                if (
                    OWNED_UCLAMP in req_owned
                    and OWNED_UCLAMP not in cur_owned
                    and not exp_umin
                    and not exp_umin_bad
                    and not exp_umax
                    and not exp_umax_bad
                ):
                    for fld in ("uclamp_min", "uclamp_max"):
                        bval = parse_valid_int(baseline.get(fld), min_val=0)
                        if bval is not None and existing.get(fld) != bval:
                            existing[fld] = bval
                            self.dirty = True
                if owned is not None:
                    merged = sorted(cur_owned | req_owned)
                    if existing.get("owned") != merged:
                        existing["owned"] = merged
                        self.dirty = True
                if written:
                    wmap = dict(existing.get("written") or {})
                    changed = False
                    for wk, wv in written.items():
                        iv = int(wv)
                        if wmap.get(wk) != iv:
                            wmap[wk] = iv
                            changed = True
                    if changed:
                        existing["written"] = wmap
                        self.dirty = True
                return
        entry: dict = {
            "tid": tid,
            "pid": pid,
            "starttime": starttime,
            "policy": int(baseline.get("policy", 0)),
            "nice": int(baseline.get("nice", 0)),
            "priority": int(baseline.get("priority", 0)),
            "flags": int(baseline.get("flags", 0)),
            "uclamp_min": int(baseline.get("uclamp_min", UCLAMP_MIN_DEFAULT)),
            "uclamp_max": int(baseline.get("uclamp_max", UCLAMP_MAX_DEFAULT)),
            "ioprio": base_ioprio,
        }
        if pid_starttime is not None:
            entry["pid_starttime"] = int(pid_starttime)
        elif baseline.get("pid_starttime") is not None:
            entry["pid_starttime"] = int(baseline["pid_starttime"])
        if valid_uid is not None:
            entry["uid"] = valid_uid
        if base_slack is not None:
            entry["timerslack_ns"] = base_slack
        if owned is not None:
            entry["owned"] = sorted(a for a in owned if a in ALL_OWNED_ATTRS)
        if written:
            entry["written"] = {k: int(v) for k, v in written.items()}
        self.threads[key] = entry
        self.dirty = True

    def promote_pending_to_written(
        self,
        tid: int,
        keys: Iterable[str],
        live_values: dict[str, int] | None = None,
    ) -> None:
        """Confirm live-matched pending_written keys into written while keeping pending_written intact (R5-02, R6-12)."""
        entry = self.threads.get(str(tid))
        if entry is None:
            return
        pmap = entry.get("pending_written")
        if not isinstance(pmap, dict):
            return
        wmap = dict(entry.get("written") or {})
        changed = False
        for k in keys:
            if k in pmap and pmap[k] is not None:
                val = pmap[k]
                iv: int | None = None
                if isinstance(val, list):
                    if live_values is not None and k in live_values:
                        lv = parse_valid_int(live_values[k])
                        if lv is not None and any(parse_valid_int(item) == lv for item in val):
                            iv = lv
                else:
                    iv = parse_valid_int(val)
                if iv is not None and wmap.get(k) != iv:
                    wmap[k] = iv
                    changed = True
        if changed:
            entry["written"] = wmap
            self.dirty = True

    def begin_thread_write(
        self,
        tid: int,
        attr_names: Iterable[str],
        pending: dict[str, int] | None = None,
    ) -> dict:
        """Record ownership and pending write intent BEFORE persisting & executing a mutation.

        Returns a rollback token capturing prior owned bits and prior pending_written values
        for the touched keys so abort_thread_write() restores the exact prior transaction state
        without destroying earlier persisted pending-only crash-recovery ownership.
        """
        entry = self.threads.get(str(tid))
        if entry is None:
            return {"exists": False}
        cur_owned = thread_owned_attrs(entry)
        attr_list = [a for a in attr_names if a in ALL_OWNED_ATTRS]
        prev_owned_had = {a: (a in cur_owned) for a in attr_list}
        prev_pmap = entry.get("pending_written")
        prev_pending: dict[str, int | None] = {}
        if pending:
            for pk in pending:
                if isinstance(prev_pmap, dict) and pk in prev_pmap:
                    prev_pending[pk] = prev_pmap[pk]
                else:
                    prev_pending[pk] = None

        merged = sorted(cur_owned | set(attr_list))
        if entry.get("owned") != merged:
            entry["owned"] = merged
            self.dirty = True
        if pending:
            pmap = dict(prev_pmap) if isinstance(prev_pmap, dict) else {}
            changed = False
            for pk, pv in pending.items():
                iv = int(pv)
                if pmap.get(pk) != iv:
                    pmap[pk] = iv
                    changed = True
            if changed:
                entry["pending_written"] = pmap
                self.dirty = True
        return {
            "exists": True,
            "prev_owned_had": prev_owned_had,
            "prev_pending": prev_pending,
        }

    def commit_thread_write(
        self,
        tid: int,
        keys: Iterable[str],
        *,
        clear_written_keys: Iterable[str] = (),
    ) -> None:
        """Move confirmed keys from pending_written into written after a syscall/write succeeds."""
        entry = self.threads.get(str(tid))
        if entry is None:
            return
        pmap = entry.get("pending_written")
        wmap = dict(entry.get("written") or {})
        w_changed = False
        if isinstance(pmap, dict):
            for k in keys:
                if k in pmap:
                    iv = int(pmap.pop(k))
                    if wmap.get(k) != iv:
                        wmap[k] = iv
                        w_changed = True
                    self.dirty = True
            for ck in clear_written_keys:
                if ck in pmap:
                    del pmap[ck]
                    self.dirty = True
            if not pmap:
                entry.pop("pending_written", None)
                self.dirty = True
        for ck in clear_written_keys:
            if ck in wmap:
                del wmap[ck]
                w_changed = True
        if w_changed:
            if wmap:
                entry["written"] = wmap
            else:
                entry.pop("written", None)
            self.dirty = True

    def abort_thread_write(
        self,
        tid: int,
        keys: Iterable[str],
        *,
        unconfirmed_owned: Iterable[str] = (),
        rollback: dict | None = None,
    ) -> None:
        """Roll back a failed pending write while preserving any earlier confirmed OR pending ownership."""
        entry = self.threads.get(str(tid))
        if entry is None:
            return
        if rollback is not None:
            if not rollback.get("exists"):
                return
            prev_pending: dict[str, int | None] = rollback.get("prev_pending") or {}
            pmap = dict(entry.get("pending_written") or {})
            p_changed = False
            for k in keys:
                old_val = prev_pending.get(k)
                if old_val is None:
                    if k in pmap:
                        del pmap[k]
                        p_changed = True
                else:
                    if pmap.get(k) != old_val:
                        pmap[k] = old_val
                        p_changed = True
            if p_changed:
                if pmap:
                    entry["pending_written"] = pmap
                else:
                    entry.pop("pending_written", None)
                self.dirty = True

            prev_owned_had: dict[str, bool] = rollback.get("prev_owned_had") or {}
            to_drop: set[str] = set()
            for attr_name in unconfirmed_owned:
                if prev_owned_had.get(attr_name, False):
                    continue
                to_drop.add(attr_name)
            if to_drop:
                cur_owned = thread_owned_attrs(entry)
                remaining = sorted(cur_owned - to_drop)
                if entry.get("owned") != remaining:
                    entry["owned"] = remaining
                    self.dirty = True
            return

        pmap = entry.get("pending_written")
        if isinstance(pmap, dict):
            for k in keys:
                if k in pmap:
                    del pmap[k]
                    self.dirty = True
            if not pmap:
                entry.pop("pending_written", None)
                self.dirty = True
        if unconfirmed_owned:
            wmap = entry.get("written") if isinstance(entry.get("written"), dict) else {}
            confirmed_keys = set(wmap.keys())
            to_drop = set()
            for attr_name in unconfirmed_owned:
                if attr_name == OWNED_SCHED and not ({"policy", "nice", "priority"} & confirmed_keys):
                    to_drop.add(attr_name)
                elif attr_name == OWNED_UCLAMP and not ({"uclamp_min", "uclamp_max"} & confirmed_keys):
                    to_drop.add(attr_name)
                elif attr_name == OWNED_UCLAMP_MIN and "uclamp_min" not in confirmed_keys:
                    to_drop.add(attr_name)
                elif attr_name == OWNED_UCLAMP_MAX and "uclamp_max" not in confirmed_keys:
                    to_drop.add(attr_name)
                elif attr_name == OWNED_RESET_ON_FORK and "flags" not in confirmed_keys:
                    to_drop.add(attr_name)
                elif attr_name == OWNED_IOPRIO and "ioprio" not in confirmed_keys:
                    to_drop.add(attr_name)
                elif attr_name == OWNED_TIMERSLACK and "timerslack_ns" not in confirmed_keys:
                    to_drop.add(attr_name)
            if to_drop:
                cur_owned = thread_owned_attrs(entry)
                remaining = sorted(cur_owned - to_drop)
                if entry.get("owned") != remaining:
                    entry["owned"] = remaining
                    self.dirty = True

    def mark_thread_owned(
        self,
        tid: int,
        attr_names: Iterable[str],
        written: dict[str, int] | None = None,
    ) -> None:
        entry = self.threads.get(str(tid))
        if entry is None:
            return
        cur_owned = thread_owned_attrs(entry)
        merged = sorted(cur_owned | {a for a in attr_names if a in ALL_OWNED_ATTRS})
        if entry.get("owned") != merged:
            entry["owned"] = merged
            self.dirty = True
        if written:
            wmap = dict(entry.get("written") or {})
            changed = False
            for wk, wv in written.items():
                iv = int(wv)
                if wmap.get(wk) != iv:
                    wmap[wk] = iv
                    changed = True
            if changed:
                entry["written"] = wmap
                self.dirty = True

    def clear_thread_owned(
        self,
        tid: int,
        attr_names: Iterable[str],
        written_keys: Iterable[str] = (),
    ) -> bool:
        """Remove restored attribute ownership; return True if any owned attributes remain."""
        entry = self.threads.get(str(tid))
        if entry is None:
            return False
        cur_owned = thread_owned_attrs(entry)
        remaining = sorted(cur_owned - set(attr_names))
        if entry.get("owned") != remaining:
            entry["owned"] = remaining
            self.dirty = True
        for map_key in ("written", "pending_written"):
            wmap = entry.get(map_key)
            if isinstance(wmap, dict) and written_keys:
                for wk in written_keys:
                    if wk in wmap:
                        del wmap[wk]
                        self.dirty = True
                if not wmap:
                    entry.pop(map_key, None)
                    self.dirty = True
        return bool(remaining)

    def refresh_thread_baseline(self, tid: int, **fields) -> None:
        """Update stored baseline fields on an existing thread entry (e.g. after relinquishment)."""
        entry = self.threads.get(str(tid))
        if entry is None:
            return
        for key, val in fields.items():
            if entry.get(key) != val:
                entry[key] = val
                self.dirty = True

    def forget_thread(self, tid: int) -> None:
        if self.threads.pop(str(tid), None) is not None:
            self.dirty = True

    def record_cgroup_attr(self, cgroup_dir: str, attr_name: str, original_value: str) -> None:
        entry = self.cgroups.setdefault(cgroup_dir, {})
        if attr_name not in entry:
            entry[attr_name] = original_value
            self.dirty = True

    def begin_cgroup_write(
        self,
        cgroup_dir: str,
        attr_name: str,
        original_value: str,
        pending_value: str,
        *,
        group: os.stat_result,
        existing_written: str | None = None,
    ) -> dict:
        """Write-ahead transaction for cgroup attributes: preserves original + confirmed written (R6-17, R7-19)."""
        cg_map = self.cgroups.setdefault(cgroup_dir, {})
        had_prev = attr_name in cg_map
        prev_raw = cg_map.get(attr_name)
        prev_copy = dict(prev_raw) if isinstance(prev_raw, dict) else prev_raw
        if isinstance(prev_raw, dict):
            rec = dict(prev_raw)
        elif isinstance(prev_raw, str):
            # R7-19: When converting a retained legacy bare-string cgroup entry, preserve its
            # verified previous live value as confirmed 'written' alongside the new pending target!
            rec = {"original": prev_raw}
            if existing_written is not None:
                rec["written"] = existing_written
        else:
            rec = {"original": original_value}
        rec["group_id"] = [group.st_dev, group.st_ino]
        rec["pending_written"] = pending_value
        if cg_map.get(attr_name) != rec:
            cg_map[attr_name] = rec
            self.dirty = True
        return {"had_prev": had_prev, "prev": prev_copy}

    def promote_cgroup_pending_to_written(self, cgroup_dir: str, attr_name: str) -> None:
        cg_map = self.cgroups.get(cgroup_dir)
        if not isinstance(cg_map, dict):
            return
        raw = cg_map.get(attr_name)
        if isinstance(raw, dict) and isinstance(raw.get("pending_written"), str):
            if raw.get("written") != raw["pending_written"]:
                raw["written"] = raw["pending_written"]
                self.dirty = True

    def commit_cgroup_write(self, cgroup_dir: str, attr_name: str) -> None:
        cg_map = self.cgroups.get(cgroup_dir)
        if not isinstance(cg_map, dict):
            return
        raw = cg_map.get(attr_name)
        if isinstance(raw, dict) and "pending_written" in raw:
            pv = raw.pop("pending_written")
            if isinstance(pv, str):
                raw["written"] = pv
            self.dirty = True

    def abort_cgroup_write(self, cgroup_dir: str, attr_name: str, rollback: dict) -> None:
        cg_map = self.cgroups.get(cgroup_dir)
        if not isinstance(cg_map, dict):
            return
        if not rollback.get("had_prev"):
            if attr_name in cg_map:
                del cg_map[attr_name]
                if not cg_map:
                    del self.cgroups[cgroup_dir]
                self.dirty = True
        else:
            prev_val = rollback.get("prev")
            if cg_map.get(attr_name) != prev_val:
                cg_map[attr_name] = dict(prev_val) if isinstance(prev_val, dict) else prev_val
                self.dirty = True

    def refresh_cgroup_original(self, cgroup_dir: str, attr_name: str, new_original: str) -> None:
        cg_map = self.cgroups.get(cgroup_dir)
        if not isinstance(cg_map, dict) or attr_name not in cg_map:
            return
        raw = cg_map[attr_name]
        if isinstance(raw, dict):
            rec = dict(raw)
            rec["original"] = new_original
            if cg_map.get(attr_name) != rec:
                cg_map[attr_name] = rec
                self.dirty = True
        elif raw != new_original:
            cg_map[attr_name] = new_original
            self.dirty = True

    def forget_cgroup_attr(self, cgroup_dir: str, attr_name: str) -> None:
        entry = self.cgroups.get(cgroup_dir)
        if entry is None:
            return
        if attr_name in entry:
            del entry[attr_name]
            if not entry:
                del self.cgroups[cgroup_dir]
            self.dirty = True

    def get_cgroup_original(self, cgroup_dir: str, attr_name: str) -> str | None:
        entry = self.cgroups.get(cgroup_dir)
        if not entry:
            return None
        val = entry.get(attr_name)
        if isinstance(val, dict):
            orig = val.get("original")
            return orig if isinstance(orig, str) else None
        return val if isinstance(val, str) else None

    def expected_cgroup_written_values(self, cgroup_dir: str, attr_name: str) -> tuple[set[str], bool]:
        """Return (normalized_expected_values, has_target_metadata) for a saved cgroup attr (R6-17)."""
        entry = self.cgroups.get(cgroup_dir)
        if not isinstance(entry, dict) or attr_name not in entry:
            return set(), False
        raw = entry[attr_name]
        if not isinstance(raw, dict):
            # Legacy bare-string cgroup entry: no written/pending_written metadata.
            return set(), False
        out: set[str] = set()
        has_meta = False
        for mk in ("written", "pending_written"):
            if mk in raw and isinstance(raw[mk], str):
                has_meta = True
                norm = normalize_cgroup_attr_value(attr_name, raw[mk])
                if norm is not None:
                    out.add(norm)
        return out, has_meta

    def cgroup_attr_matches(self, cg_dir: str, attr_name: str, group: os.stat_result) -> bool:
        """Legacy entries predate identity tracking and retain value-based checks."""
        entry = self.cgroups.get(cg_dir, {}).get(attr_name)
        return (not isinstance(entry, dict) or "group_id" not in entry
                or entry["group_id"] == [group.st_dev, group.st_ino])

    def restore_cgroup_attr(self, cg_dir: str, attr_name: str) -> bool:
        """Restore only our own writes. Return False for a departed cgroup, raise on retryable errors."""
        orig = self.get_cgroup_original(cg_dir, attr_name)
        if orig is None:
            raise OSError(errno.EINVAL, "invalid saved original")
        expected, has_meta = self.expected_cgroup_written_values(cg_dir, attr_name)
        try:
            fd = os.open(cg_dir, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
            try:
                if not self.cgroup_attr_matches(cg_dir, attr_name, os.fstat(fd)):
                    return False
                if has_meta:
                    live = normalize_cgroup_attr_value(attr_name, _open_nofollow_read(attr_name, dir_fd=fd))
                    if live is None or not expected:
                        raise OSError(errno.EINVAL, "unparseable cgroup value")
                    if live not in expected:
                        # An external manager already changed the control.
                        return True
                if attr_name == "io.weight":
                    orig = extract_io_weight_default(orig) or orig
                _write_cgroup_nofollow(attr_name, orig, dir_fd=fd)
                return True
            finally:
                os.close(fd)
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENODEV, errno.ENOTDIR):
                return False
            raise

    def record_compositor(
        self,
        pid: int,
        tid: int,
        starttime: int,
        attr: SchedAttr,
        exe: str,
        *,
        owned: Iterable[str] | None = None,
        written: dict[str, int] | None = None,
    ) -> None:
        if (
            self.compositor is not None
            and self.compositor.get("tid") == tid
            and self.compositor.get("starttime") == starttime
        ):
            if owned is not None:
                cur_o = set(self.compositor.get("owned") or ())
                merged_o = sorted(cur_o | {a for a in owned if a in ALL_OWNED_ATTRS})
                if self.compositor.get("owned") != merged_o:
                    self.compositor["owned"] = merged_o
                    self.dirty = True
            if written:
                wmap = dict(self.compositor.get("written") or {})
                changed = False
                for wk, wv in written.items():
                    iv = int(wv)
                    if wmap.get(wk) != iv:
                        wmap[wk] = iv
                        changed = True
                if changed:
                    self.compositor["written"] = wmap
                    self.dirty = True
            return
        entry: dict = {
            "pid": pid,
            "tid": tid,
            "starttime": starttime,
            "policy": int(attr.sched_policy),
            "nice": int(attr.sched_nice),
            "priority": int(attr.sched_priority),
            "runtime": int(attr.sched_runtime),
            "flags": int(attr.sched_flags),
            "uclamp_min": int(attr.sched_util_min),
            "uclamp_max": int(attr.sched_util_max),
            "exe": exe,
        }
        if owned is not None:
            entry["owned"] = sorted(a for a in owned if a in ALL_OWNED_ATTRS)
        if written:
            entry["written"] = {k: int(v) for k, v in written.items()}
        self.compositor = entry
        self.dirty = True

    def clear_compositor_owned(
        self,
        attr_names: Iterable[str],
        written_keys: Iterable[str] = (),
        *,
        refresh_baseline: dict[str, int] | None = None,
    ) -> None:
        """Relinquish specific compositor ownership keys and prune their written/pending entries (R6-13)."""
        if self.compositor is None:
            return
        drop_set = set(attr_names)
        if drop_set:
            if "owned" in self.compositor and isinstance(self.compositor["owned"], list):
                cur_owned = set(self.compositor["owned"])
            else:
                cur_owned = thread_owned_attrs(self.compositor)
            remaining = sorted(cur_owned - drop_set)
            if self.compositor.get("owned") != remaining:
                self.compositor["owned"] = remaining
                self.dirty = True
        for mk in ("written", "pending_written"):
            wmap = self.compositor.get(mk)
            if isinstance(wmap, dict) and written_keys:
                for wk in written_keys:
                    if wk in wmap:
                        del wmap[wk]
                        self.dirty = True
                if not wmap:
                    self.compositor.pop(mk, None)
                    self.dirty = True
        if refresh_baseline:
            for rk, rv in refresh_baseline.items():
                if self.compositor.get(rk) != rv:
                    self.compositor[rk] = rv
                    self.dirty = True

    def record_pending_inherited(
        self,
        tid: int,
        pid: int,
        starttime: int,
        baseline: dict,
        written: dict[str, int | Iterable[int]],
        *,
        pid_starttime: int | None = None,
        uid: int | None = None,
        sched_rules: list[dict] | None = None,
        ioprio_rules: list[dict] | None = None,
        timerslack_rules: list[dict] | None = None,
    ) -> None:
        """Persist generation-bound unresolved inherited attributes for crash/shutdown recovery (R5-05, R6-05, R6-09, R7-06)."""
        norm_rules = _validate_sched_rules_list(sched_rules) if sched_rules else None
        norm_io_rules = _validate_ioprio_rules_list(ioprio_rules) if ioprio_rules else None
        norm_sl_rules = _validate_timerslack_rules_list(timerslack_rules) if timerslack_rules else None
        if not written and not norm_rules and not norm_io_rules and not norm_sl_rules:
            return
        key = str(tid)
        valid_uid = parse_valid_uid(uid)
        if valid_uid is None:
            valid_uid = parse_valid_uid(baseline.get("uid"))
        existing = self.pending_inherited.get(key)
        same_gen = (
            existing is not None
            and existing.get("starttime") == starttime
            and (
                pid_starttime is None
                or existing.get("pid_starttime") is None
                or existing.get("pid_starttime") == pid_starttime
            )
        )
        if same_gen and existing is not None:
            merged_base = dict(existing.get("baseline") or {})
            for fld, val in baseline.items():
                if merged_base.get(fld) is None and val is not None:
                    merged_base[fld] = val
            merged_written = dict(existing.get("written") or {})
            for wk, wv in written.items():
                if wk == "uclamp_max":
                    continue
                vals: set[int] = set()
                prev = merged_written.get(wk)
                if isinstance(prev, list):
                    vals.update(int(x) for x in prev if parse_valid_int(x) is not None)
                elif parse_valid_int(prev) is not None:
                    vals.add(int(prev))
                if isinstance(wv, (set, list, tuple, frozenset)):
                    vals.update(int(x) for x in wv if parse_valid_int(x) is not None)
                elif parse_valid_int(wv) is not None:
                    vals.add(int(wv))
                if vals:
                    svals = sorted(vals)
                    merged_written[wk] = svals[0] if len(svals) == 1 else svals
            merged_rules = list(existing.get("sched_rules") or [])
            if norm_rules:
                seen_rules = {
                    (r["written_policy"], r["written_nice"], r["policy"], r["nice"], r["priority"], r["flags"])
                    for r in merged_rules
                    if isinstance(r, dict)
                }
                for r in norm_rules:
                    rk = (r["written_policy"], r["written_nice"], r["policy"], r["nice"], r["priority"], r["flags"])
                    if rk not in seen_rules:
                        merged_rules.append(dict(r))
                        seen_rules.add(rk)
            merged_io_rules = list(existing.get("ioprio_rules") or [])
            if norm_io_rules:
                seen_io = {
                    (r["written_ioprio"], r["ioprio"])
                    for r in merged_io_rules
                    if isinstance(r, dict)
                }
                for r in norm_io_rules:
                    rk = (r["written_ioprio"], r["ioprio"])
                    if rk not in seen_io:
                        merged_io_rules.append(dict(r))
                        seen_io.add(rk)
            merged_sl_rules = list(existing.get("timerslack_rules") or [])
            if norm_sl_rules:
                seen_sl = {
                    (r["written_timerslack_ns"], r["timerslack_ns"])
                    for r in merged_sl_rules
                    if isinstance(r, dict)
                }
                for r in norm_sl_rules:
                    rk = (r["written_timerslack_ns"], r["timerslack_ns"])
                    if rk not in seen_sl:
                        merged_sl_rules.append(dict(r))
                        seen_sl.add(rk)
            changed = (
                existing.get("baseline") != merged_base
                or existing.get("written") != merged_written
                or (existing.get("sched_rules") or []) != merged_rules
                or (existing.get("ioprio_rules") or []) != merged_io_rules
                or (existing.get("timerslack_rules") or []) != merged_sl_rules
                or (pid_starttime is not None and existing.get("pid_starttime") is None)
                or (valid_uid is not None and existing.get("uid") is None)
            )
            if changed:
                existing["baseline"] = merged_base
                existing["written"] = merged_written
                if merged_rules:
                    existing["sched_rules"] = merged_rules
                if merged_io_rules:
                    existing["ioprio_rules"] = merged_io_rules
                if merged_sl_rules:
                    existing["timerslack_rules"] = merged_sl_rules
                if pid_starttime is not None and existing.get("pid_starttime") is None:
                    existing["pid_starttime"] = int(pid_starttime)
                if valid_uid is not None and existing.get("uid") is None:
                    existing["uid"] = valid_uid
                self.dirty = True
            return

        norm_written: dict[str, int | list[int]] = {}
        for wk, wv in written.items():
            if wk == "uclamp_max":
                continue
            if isinstance(wv, (set, list, tuple, frozenset)):
                svals = sorted({int(x) for x in wv if parse_valid_int(x) is not None})
                if svals:
                    norm_written[wk] = svals[0] if len(svals) == 1 else svals
            elif parse_valid_int(wv) is not None:
                norm_written[wk] = int(wv)
        if not norm_written and not norm_rules and not norm_io_rules and not norm_sl_rules:
            return
        clean_base = {k: v for k, v in baseline.items() if v is not None}
        rec: dict = {
            "tid": int(tid),
            "pid": int(pid),
            "starttime": int(starttime),
            "baseline": clean_base,
            "written": norm_written,
        }
        if norm_rules:
            rec["sched_rules"] = [dict(r) for r in norm_rules]
        if norm_io_rules:
            rec["ioprio_rules"] = [dict(r) for r in norm_io_rules]
        if norm_sl_rules:
            rec["timerslack_rules"] = [dict(r) for r in norm_sl_rules]
        if pid_starttime is not None:
            rec["pid_starttime"] = int(pid_starttime)
        elif baseline.get("pid_starttime") is not None:
            p_st = parse_valid_int(baseline.get("pid_starttime"), min_val=0)
            if p_st is not None:
                rec["pid_starttime"] = p_st
        if valid_uid is not None:
            rec["uid"] = valid_uid
        self.pending_inherited[key] = rec
        self.dirty = True

    def clear_pending_inherited_keys(self, tid: int, keys: Iterable[str]) -> None:
        key = str(tid)
        rec = self.pending_inherited.get(key)
        if rec is None:
            return
        wmap = rec.get("written")
        if not isinstance(wmap, dict):
            del self.pending_inherited[key]
            self.dirty = True
            return
        changed = False
        for k in keys:
            if k in wmap:
                del wmap[k]
                changed = True
            if k in ("policy", "nice", "sched_rules") and "sched_rules" in rec:
                del rec["sched_rules"]
                changed = True
            if k in ("ioprio", "ioprio_rules") and "ioprio_rules" in rec:
                del rec["ioprio_rules"]
                changed = True
            if k in ("timerslack_ns", "timerslack_rules") and "timerslack_rules" in rec:
                del rec["timerslack_rules"]
                changed = True
        if (
            not wmap
            and not rec.get("sched_rules")
            and not rec.get("ioprio_rules")
            and not rec.get("timerslack_rules")
        ):
            del self.pending_inherited[key]
            self.dirty = True
        elif changed:
            self.dirty = True

    def forget_pending_inherited(self, tid: int) -> None:
        if self.pending_inherited.pop(str(tid), None) is not None:
            self.dirty = True

    def begin_compositor_write(self, pending: dict[str, int]) -> dict:
        """Write-ahead transaction for compositor RT updates (R5-03): preserves confirmed written map."""
        if self.compositor is None:
            return {"exists": False}
        prev_pmap = self.compositor.get("pending_written")
        prev_pending: dict[str, int | None] = {}
        for pk in pending:
            if isinstance(prev_pmap, dict) and pk in prev_pmap:
                prev_pending[pk] = prev_pmap[pk]
            else:
                prev_pending[pk] = None
        pmap = dict(prev_pmap) if isinstance(prev_pmap, dict) else {}
        changed = False
        for pk, pv in pending.items():
            iv = int(pv)
            if pmap.get(pk) != iv:
                pmap[pk] = iv
                changed = True
        if changed:
            self.compositor["pending_written"] = pmap
            self.dirty = True
        return {"exists": True, "prev_pending": prev_pending}

    def promote_compositor_pending_to_written(
        self,
        keys: Iterable[str],
        live_values: dict[str, int] | None = None,
    ) -> None:
        """Promote live-matched compositor pending_written keys into written before replacing intent (R5-03, R6-12)."""
        if self.compositor is None:
            return
        pmap = self.compositor.get("pending_written")
        if not isinstance(pmap, dict):
            return
        wmap = dict(self.compositor.get("written") or {})
        changed = False
        for k in keys:
            if k in pmap and pmap[k] is not None:
                val = pmap[k]
                iv: int | None = None
                if isinstance(val, list):
                    if live_values is not None and k in live_values:
                        lv = parse_valid_int(live_values[k])
                        if lv is not None and any(parse_valid_int(item) == lv for item in val):
                            iv = lv
                else:
                    iv = parse_valid_int(val)
                if iv is not None and wmap.get(k) != iv:
                    wmap[k] = iv
                    changed = True
        if changed:
            self.compositor["written"] = wmap
            self.dirty = True

    def commit_compositor_write(self, keys: Iterable[str]) -> None:
        if self.compositor is None:
            return
        pmap = self.compositor.get("pending_written")
        wmap = dict(self.compositor.get("written") or {})
        w_changed = False
        if isinstance(pmap, dict):
            for k in keys:
                if k in pmap:
                    iv = int(pmap.pop(k))
                    if wmap.get(k) != iv:
                        wmap[k] = iv
                        w_changed = True
                    self.dirty = True
            if not pmap:
                self.compositor.pop("pending_written", None)
                self.dirty = True
        if w_changed:
            self.compositor["written"] = wmap
            self.dirty = True

    def abort_compositor_write(self, keys: Iterable[str], rollback: dict | None = None) -> None:
        if self.compositor is None:
            return
        if rollback is not None and not rollback.get("exists"):
            return
        prev_pending: dict[str, int | None] = (rollback.get("prev_pending") or {}) if rollback is not None else {}
        pmap = dict(self.compositor.get("pending_written") or {})
        changed = False
        for k in keys:
            old_val = prev_pending.get(k)
            if old_val is None:
                if k in pmap:
                    del pmap[k]
                    changed = True
            elif pmap.get(k) != old_val:
                pmap[k] = old_val
                changed = True
        if changed:
            if pmap:
                self.compositor["pending_written"] = pmap
            else:
                self.compositor.pop("pending_written", None)
            self.dirty = True

    def forget_compositor(self) -> None:
        if self.compositor is not None:
            self.compositor = None
            self.dirty = True

    def take_recent_forks(self, pid: int) -> ReleasedForks | None:
        late = self.recent_forks.pop(pid, None)
        if late is not None and late.persistent:
            self.dirty = True
        return late

    def handoff_recent_forks(self, released_pids: set[int] | None = None) -> None:
        for pid, late in self.recent_forks.items():
            if late.targets and (released_pids is None or pid in released_pids):
                late.handoff = True
                self.dirty = True

    def is_empty(self) -> bool:
        return (
            not self.threads
            and not self.cgroups
            and self.compositor is None
            and not self.pending_inherited
            and not self.inheritance_sources
            and not any(late.persistent for late in self.recent_forks.values())
        )

    def flush(self, force: bool = False) -> bool:
        if not self.dirty and not force:
            return False
        payload: dict = {
            "version": STATE_VERSION,
            "threads": self.threads,
            "cgroups": self.cgroups,
            "compositor": self.compositor,
        }
        if self.pending_inherited:
            payload["pending_inherited"] = self.pending_inherited
        if self.inheritance_sources:
            payload["inheritance_sources"] = self.inheritance_sources
        releases = {str(pid): late.record() for pid, late in self.recent_forks.items() if late.persistent}
        if releases:
            payload["recent_forks"] = releases
        _atomic_write_json(self.path, payload)
        self.dirty = False
        return True

    def clear_file(self) -> None:
        self.threads.clear()
        self.cgroups.clear()
        self.compositor = None
        self.pending_inherited.clear()
        self.inheritance_sources.clear()
        for late in self.recent_forks.values():
            late.pinned.clear()
            late.handoff = False
        self.dirty = False
        try:
            os.unlink(self.path)
        except FileNotFoundError:
            pass


def _is_within_cgroup_root(path: str, cgroup_root: str) -> bool:
    root_real = os.path.realpath(cgroup_root)
    target_real = os.path.realpath(path)
    return target_real == root_real or target_real.startswith(root_real + os.sep)


def _write_cgroup_nofollow(path: str, value: str, *, dir_fd: int) -> None:
    flags = os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, dir_fd=dir_fd)
    try:
        os.write(fd, value.encode("utf-8"))
    finally:
        os.close(fd)


@dataclass
class RecoverResult:
    restored_threads: int = 0
    skipped_reused_threads: int = 0
    gone_threads: int = 0
    retained_threads: int = 0
    restored_cgroups: int = 0
    gone_cgroups: int = 0
    retained_cgroups: int = 0
    compositor_restored: bool = False
    compositor_retained: bool = False
    load_failed: bool = False
    flush_failed: bool = False
    errors: list[str] = field(default_factory=list)
    retained_store: StateStore | None = None

    @property
    def clean(self) -> bool:
        return (
            not self.load_failed
            and not self.flush_failed
            and self.retained_threads == 0
            and self.retained_cgroups == 0
            and not self.compositor_retained
        )


def _restore_single_thread(
    tid: int,
    entry: dict,
    syscalls: SyscallOps,
    proc_root: str,
    *,
    allow_legacy_rt: bool = False,
    release: SchedulerRelease | None = None,
) -> str:
    """Restore one saved thread. Returns 'restored', 'gone', 'reused', or 'error:<msg>'."""
    saved_start = entry.get("starttime")
    st_status, cur_start = inspect_proc_starttime(tid, proc_root=proc_root)
    if st_status == PROC_STATUS_GONE:
        return "gone"
    if st_status != PROC_STATUS_OK or cur_start is None:
        return f"error:stat({tid}): indeterminate proc inspection failure"
    if saved_start is None:
        return f"error:record({tid}): missing saved starttime"
    saved_start_int = parse_valid_int(saved_start, min_val=0)
    if saved_start_int is None:
        return f"error:record({tid}): invalid saved starttime"
    if cur_start != saved_start_int:
        return "reused"

    rec_uid = parse_valid_uid(entry.get("uid"))
    if rec_uid is not None:
        uid_status, uids = inspect_proc_uids(tid, proc_root=proc_root)
        if uid_status == PROC_STATUS_GONE:
            recheck_st, _ = inspect_proc_starttime(tid, proc_root=proc_root)
            if recheck_st == PROC_STATUS_GONE:
                return "gone"
            return f"error:uid({tid}): indeterminate uid inspection failure"
        if uid_status != PROC_STATUS_OK or uids is None:
            return f"error:uid({tid}): indeterminate uid inspection failure"
        if uids[0] == 0 or uids[1] == 0 or uids[0] != rec_uid or uids[1] != rec_uid:
            return "reused"

    owned = thread_owned_attrs(entry)
    if not owned:
        return "restored"

    remaining_owned = set(owned)
    errors: list[str] = []

    has_uclamp_owned = bool(owned & UCLAMP_OWNED_ATTRS)
    want_sched_block = (
        OWNED_SCHED in owned
        or OWNED_RESET_ON_FORK in owned
        or (has_uclamp_owned and syscalls.uclamp_supported)
    )
    if want_sched_block:
        try:
            cur_attr = syscalls.sched_getattr(tid)
        except OSError as exc:
            if exc.errno == errno.ESRCH:
                return "gone"
            errors.append(f"sched_getattr({tid}): {exc}")
        else:
            status, released, pruned, _relinq, err = execute_selective_sched_restore(
                tid,
                entry,
                cur_attr,
                owned,
                syscalls,
                proc_root=proc_root,
                release=release,
                include_uclamp=syscalls.uclamp_supported,
                allow_legacy_rt=allow_legacy_rt,
            )
            if status == "gone":
                return "gone"
            if status == "ok":
                remaining_owned -= released
                _prune_written_keys(entry, pruned)
            elif status == "partial":
                # Scheduler/reset restored independently; retain ONLY unresolved clamp ownership (R6-01, R7-03)!
                remaining_owned -= released
                _prune_written_keys(entry, pruned)
                if err:
                    errors.append(err)
            else:
                if err:
                    errors.append(err)
    if has_uclamp_owned and not syscalls.uclamp_supported:
        remaining_owned -= UCLAMP_OWNED_ATTRS
        _prune_written_keys(entry, ("uclamp_min", "uclamp_max"))
        if OWNED_SCHED not in remaining_owned and OWNED_RESET_ON_FORK not in remaining_owned:
            _prune_written_keys(entry, ("flags",))

    if OWNED_IOPRIO in owned:
        raw_ioprio = entry.get("ioprio")
        orig_ioprio = parse_valid_ioprio(raw_ioprio)
        exp_ioprios, exp_io_invalid = inspect_expected_written_values(entry, "ioprio")
        if raw_ioprio is None:
            errors.append(f"ioprio({tid}): missing original baseline")
        elif orig_ioprio is None:
            errors.append(f"ioprio({tid}): invalid original baseline")
        elif exp_io_invalid:
            errors.append(f"ioprio({tid}): invalid written baseline metadata")
        else:
            skip_ioprio = False
            if exp_ioprios:
                try:
                    raw_cur_ioprio = syscalls.ioprio_get(tid, who=IOPRIO_WHO_PROCESS)
                except OSError as exc:
                    if exc.errno == errno.ESRCH:
                        return "gone"
                    errors.append(f"ioprio_get({tid}): {exc}")
                    skip_ioprio = True
                else:
                    cur_ioprio = parse_valid_ioprio(raw_cur_ioprio)
                    if cur_ioprio is None:
                        errors.append(f"ioprio_get({tid}): invalid live ioprio encoding {raw_cur_ioprio!r}")
                        skip_ioprio = True
                    elif cur_ioprio not in exp_ioprios:
                        # App independently changed its I/O priority: preserve it!
                        remaining_owned.discard(OWNED_IOPRIO)
                        _prune_written_keys(entry, ("ioprio",))
                        skip_ioprio = True
            if not skip_ioprio:
                try:
                    syscalls.ioprio_set(tid, orig_ioprio, who=IOPRIO_WHO_PROCESS)
                except OSError as exc:
                    if exc.errno == errno.ESRCH:
                        return "gone"
                    errors.append(f"ioprio_set({tid}): {exc}")
                else:
                    if release is not None:
                        release.record_io(tid, entry, exp_ioprios)
                    remaining_owned.discard(OWNED_IOPRIO)
                    _prune_written_keys(entry, ("ioprio",))

    if OWNED_TIMERSLACK in owned:
        raw_slack = entry.get("timerslack_ns")
        orig_slack = parse_valid_int(raw_slack, min_val=0)
        exp_slacks, exp_slack_invalid = inspect_expected_written_values(entry, "timerslack_ns")
        if raw_slack is None:
            errors.append(f"timerslack_ns({tid}): missing original baseline")
        elif orig_slack is None:
            errors.append(f"timerslack_ns({tid}): invalid original baseline")
        elif exp_slack_invalid:
            errors.append(f"timerslack_ns({tid}): invalid written baseline metadata")
        else:
            skip_slack = False
            if exp_slacks:
                ts_status, cur_slack = inspect_proc_timerslack_ns(tid, proc_root=proc_root)
                if ts_status == PROC_STATUS_GONE:
                    recheck_status, recheck_start = inspect_proc_starttime(tid, proc_root=proc_root)
                    if recheck_status == PROC_STATUS_GONE:
                        return "gone"
                    if recheck_status == PROC_STATUS_OK and recheck_start != saved_start_int:
                        return "reused"
                    errors.append(f"timerslack_ns({tid}): unreadable while task still present")
                    skip_slack = True
                elif ts_status != PROC_STATUS_OK or cur_slack is None:
                    errors.append(f"timerslack_ns({tid}): indeterminate inspection failure")
                    skip_slack = True
                elif cur_slack not in exp_slacks:
                    # Thread's timer slack was modified away from daemon's written/pending value; preserve it.
                    remaining_owned.discard(OWNED_TIMERSLACK)
                    _prune_written_keys(entry, ("timerslack_ns",))
                    skip_slack = True
            if not skip_slack:
                if write_proc_timerslack_ns(tid, orig_slack, proc_root=proc_root):
                    remaining_owned.discard(OWNED_TIMERSLACK)
                    _prune_written_keys(entry, ("timerslack_ns",))
                else:
                    recheck_status, recheck_start = inspect_proc_starttime(tid, proc_root=proc_root)
                    if recheck_status == PROC_STATUS_GONE:
                        return "gone"
                    if recheck_status == PROC_STATUS_OK and recheck_start != saved_start_int:
                        return "reused"
                    errors.append(f"timerslack_ns({tid}): write failed")

    if errors:
        if "owned" in entry or remaining_owned != owned:
            entry["owned"] = sorted(remaining_owned)
        return "error:" + "; ".join(errors)

    return "restored"


def _restore_pending_inherited_entry(
    tid: int,
    prec: dict,
    syscalls: SyscallOps,
    proc_root: str,
) -> str:
    """Reconcile one persisted pending_inherited record independently per attribute (R5-05, R5-16, R5-17)."""
    saved_start = parse_valid_int(prec.get("starttime"), min_val=0)
    st_status, cur_start = inspect_proc_starttime(tid, proc_root=proc_root)
    if st_status == PROC_STATUS_GONE:
        return "gone"
    if st_status != PROC_STATUS_OK or cur_start is None:
        return f"error:pending_inherited({tid}): indeterminate starttime inspection"
    if saved_start is None:
        return f"error:pending_inherited({tid}): invalid saved starttime"
    if cur_start != saved_start:
        return "reused"

    rec_uid = parse_valid_uid(prec.get("uid"))
    if rec_uid is not None:
        uid_status, uids = inspect_proc_uids(tid, proc_root=proc_root)
        if uid_status == PROC_STATUS_GONE:
            recheck_st, _ = inspect_proc_starttime(tid, proc_root=proc_root)
            if recheck_st == PROC_STATUS_GONE:
                return "gone"
            return f"error:pending_inherited({tid}): indeterminate uid inspection"
        if uid_status != PROC_STATUS_OK or uids is None:
            return f"error:pending_inherited({tid}): indeterminate uid inspection"
        if uids[0] == 0 or uids[1] == 0 or uids[0] != rec_uid or uids[1] != rec_uid:
            return "reused"

    baseline = prec.get("baseline")
    wmap = prec.get("written")
    sched_rules = prec.get("sched_rules")
    ioprio_rules = prec.get("ioprio_rules")
    timerslack_rules = prec.get("timerslack_rules")
    if (
        not isinstance(baseline, dict)
        or not isinstance(wmap, dict)
        or (not wmap and not sched_rules and not ioprio_rules and not timerslack_rules)
    ):
        return f"error:pending_inherited({tid}): malformed payload"

    remaining_written: dict = dict(wmap)
    # R6-10: reset-on-fork uclamp_max is never inherited across fork; drop any legacy key.
    remaining_written.pop("uclamp_max", None)
    remaining_rules: list[dict] | None = (
        [dict(r) for r in sched_rules] if isinstance(sched_rules, list) and sched_rules else None
    )
    remaining_io_rules: list[dict] | None = (
        [dict(r) for r in ioprio_rules] if isinstance(ioprio_rules, list) and ioprio_rules else None
    )
    remaining_sl_rules: list[dict] | None = (
        [dict(r) for r in timerslack_rules] if isinstance(timerslack_rules, list) and timerslack_rules else None
    )
    errors: list[str] = []

    want_sched_rules = bool(remaining_rules)
    want_sched_legacy = (not want_sched_rules) and ("policy" in remaining_written) and ("nice" in remaining_written)
    if want_sched_rules or want_sched_legacy:
        try:
            cur_attr = syscalls.sched_getattr(tid)
        except OSError as exc:
            if exc.errno == errno.ESRCH:
                return "gone"
            errors.append(f"pending_inherited:sched_getattr({tid}): {exc}")
        else:
            if want_sched_rules and remaining_rules is not None:
                if cur_attr.sched_policy in PROTECTED_POLICIES:
                    remaining_rules = None
                    remaining_written.pop("policy", None)
                    remaining_written.pop("nice", None)
                else:
                    matched_bases = {
                        (r["policy"], r["nice"], r["priority"], r["flags"])
                        for r in remaining_rules
                        if r["written_policy"] == int(cur_attr.sched_policy)
                        and r["written_nice"] == int(cur_attr.sched_nice)
                    }
                    if len(matched_bases) == 1:
                        op, on, opr, ofl = next(iter(matched_bases))
                        synth = {
                            "policy": op,
                            "nice": on,
                            "priority": opr,
                            "flags": ofl,
                            "owned": [OWNED_SCHED],
                            "written": {"policy": int(cur_attr.sched_policy), "nice": int(cur_attr.sched_nice)},
                        }
                        synth.update(starttime=saved_start, uid=rec_uid, pid=prec.get("pid"),
                                     pid_starttime=prec.get("pid_starttime"))
                        status, _rel, _pr, _rq, err = execute_selective_sched_restore(
                            tid, synth, cur_attr, {OWNED_SCHED}, syscalls, proc_root=proc_root,
                            include_uclamp=False,
                        )
                        if status == "gone":
                            return "gone"
                        if status == "ok":
                            remaining_rules = None
                            remaining_written.pop("policy", None)
                            remaining_written.pop("nice", None)
                        else:
                            errors.append(err or f"pending_inherited:sched({tid}): restore failed")
                    else:
                        # No match or ambiguous multi-baseline match: preserve thread's own policy/nice (R6-09).
                        remaining_rules = None
                        remaining_written.pop("policy", None)
                        remaining_written.pop("nice", None)
            elif want_sched_legacy:
                exp_pol, pol_bad = inspect_expected_written_values({"written": remaining_written}, "policy")
                exp_nic, nic_bad = inspect_expected_written_values({"written": remaining_written}, "nice")
                if pol_bad or nic_bad:
                    errors.append(f"pending_inherited:sched({tid}): invalid written metadata")
                else:
                    sched_match = (
                        cur_attr.sched_policy not in PROTECTED_POLICIES
                        and int(cur_attr.sched_policy) in exp_pol
                        and int(cur_attr.sched_nice) in exp_nic
                    )
                    if not sched_match:
                        remaining_written.pop("policy", None)
                        remaining_written.pop("nice", None)
                    else:
                        synth = dict(baseline)
                        synth["owned"] = [OWNED_SCHED]
                        synth["written"] = {
                            "policy": int(cur_attr.sched_policy),
                            "nice": int(cur_attr.sched_nice),
                        }
                        synth.update(starttime=saved_start, uid=rec_uid, pid=prec.get("pid"),
                                     pid_starttime=prec.get("pid_starttime"))
                        status, _rel, _pr, _rq, err = execute_selective_sched_restore(
                            tid, synth, cur_attr, {OWNED_SCHED}, syscalls, proc_root=proc_root,
                            include_uclamp=False,
                        )
                        if status == "gone":
                            return "gone"
                        if status == "ok":
                            remaining_written.pop("policy", None)
                            remaining_written.pop("nice", None)
                        else:
                            errors.append(err or f"pending_inherited:sched({tid}): restore failed")

    want_io_rules = bool(remaining_io_rules)
    if want_io_rules and remaining_io_rules is not None:
        try:
            raw_cur_io = syscalls.ioprio_get(tid, who=IOPRIO_WHO_PROCESS)
        except OSError as exc:
            if exc.errno == errno.ESRCH:
                return "gone"
            errors.append(f"pending_inherited:ioprio_get({tid}): {exc}")
        else:
            cur_io = parse_valid_ioprio(raw_cur_io)
            if cur_io is None:
                errors.append(f"pending_inherited:ioprio_get({tid}): invalid live encoding {raw_cur_io!r}")
            else:
                matched_ios = {
                    r["ioprio"] for r in remaining_io_rules if r["written_ioprio"] == cur_io
                }
                if len(matched_ios) == 1:
                    orig_io = next(iter(matched_ios))
                    try:
                        syscalls.ioprio_set(tid, orig_io, who=IOPRIO_WHO_PROCESS)
                    except OSError as exc:
                        if exc.errno == errno.ESRCH:
                            return "gone"
                        errors.append(f"pending_inherited:ioprio_set({tid}): {exc}")
                    else:
                        remaining_io_rules = None
                        remaining_written.pop("ioprio", None)
                else:
                    # No match or ambiguous multi-baseline match: preserve thread's own ioprio (R7-06).
                    remaining_io_rules = None
                    remaining_written.pop("ioprio", None)
    elif "ioprio" in remaining_written:
        exp_io, io_bad = inspect_expected_written_values({"written": remaining_written}, "ioprio")
        orig_io = parse_valid_ioprio(baseline.get("ioprio"))
        if io_bad or orig_io is None or not exp_io:
            errors.append(f"pending_inherited:ioprio({tid}): invalid baseline or written metadata")
        else:
            try:
                raw_cur_io = syscalls.ioprio_get(tid, who=IOPRIO_WHO_PROCESS)
            except OSError as exc:
                if exc.errno == errno.ESRCH:
                    return "gone"
                errors.append(f"pending_inherited:ioprio_get({tid}): {exc}")
            else:
                cur_io = parse_valid_ioprio(raw_cur_io)
                if cur_io is None:
                    errors.append(f"pending_inherited:ioprio_get({tid}): invalid live encoding {raw_cur_io!r}")
                elif cur_io not in exp_io:
                    remaining_written.pop("ioprio", None)
                else:
                    try:
                        syscalls.ioprio_set(tid, orig_io, who=IOPRIO_WHO_PROCESS)
                    except OSError as exc:
                        if exc.errno == errno.ESRCH:
                            return "gone"
                        errors.append(f"pending_inherited:ioprio_set({tid}): {exc}")
                    else:
                        remaining_written.pop("ioprio", None)

    want_sl_rules = bool(remaining_sl_rules)
    if want_sl_rules and remaining_sl_rules is not None:
        ts_status, cur_sl = inspect_proc_timerslack_ns(tid, proc_root=proc_root)
        if ts_status == PROC_STATUS_GONE:
            recheck_st, recheck_start = inspect_proc_starttime(tid, proc_root=proc_root)
            if recheck_st == PROC_STATUS_GONE:
                return "gone"
            if recheck_st == PROC_STATUS_OK and recheck_start != saved_start:
                return "reused"
            errors.append(f"pending_inherited:timerslack_ns({tid}): unreadable while task present")
        elif ts_status != PROC_STATUS_OK or cur_sl is None:
            errors.append(f"pending_inherited:timerslack_ns({tid}): indeterminate inspection failure")
        else:
            matched_sls = {
                r["timerslack_ns"] for r in remaining_sl_rules if r["written_timerslack_ns"] == cur_sl
            }
            if len(matched_sls) == 1:
                orig_sl = next(iter(matched_sls))
                if write_proc_timerslack_ns(tid, orig_sl, proc_root=proc_root):
                    remaining_sl_rules = None
                    remaining_written.pop("timerslack_ns", None)
                else:
                    recheck_st, recheck_start = inspect_proc_starttime(tid, proc_root=proc_root)
                    if recheck_st == PROC_STATUS_GONE:
                        return "gone"
                    if recheck_st == PROC_STATUS_OK and recheck_start != saved_start:
                        return "reused"
                    errors.append(f"pending_inherited:timerslack_ns({tid}): write failed")
            else:
                remaining_sl_rules = None
                remaining_written.pop("timerslack_ns", None)
    elif "timerslack_ns" in remaining_written:
        exp_sl, sl_bad = inspect_expected_written_values({"written": remaining_written}, "timerslack_ns")
        orig_sl = parse_valid_int(baseline.get("timerslack_ns"), min_val=0)
        if sl_bad or orig_sl is None or not exp_sl:
            errors.append(f"pending_inherited:timerslack_ns({tid}): invalid baseline or written metadata")
        else:
            ts_status, cur_sl = inspect_proc_timerslack_ns(tid, proc_root=proc_root)
            if ts_status == PROC_STATUS_GONE:
                recheck_st, recheck_start = inspect_proc_starttime(tid, proc_root=proc_root)
                if recheck_st == PROC_STATUS_GONE:
                    return "gone"
                if recheck_st == PROC_STATUS_OK and recheck_start != saved_start:
                    return "reused"
                errors.append(f"pending_inherited:timerslack_ns({tid}): unreadable while task present")
            elif ts_status != PROC_STATUS_OK or cur_sl is None:
                errors.append(f"pending_inherited:timerslack_ns({tid}): indeterminate inspection failure")
            elif cur_sl not in exp_sl:
                remaining_written.pop("timerslack_ns", None)
            elif write_proc_timerslack_ns(tid, orig_sl, proc_root=proc_root):
                remaining_written.pop("timerslack_ns", None)
            else:
                recheck_st, recheck_start = inspect_proc_starttime(tid, proc_root=proc_root)
                if recheck_st == PROC_STATUS_GONE:
                    return "gone"
                if recheck_st == PROC_STATUS_OK and recheck_start != saved_start:
                    return "reused"
                errors.append(f"pending_inherited:timerslack_ns({tid}): write failed")

    prec["written"] = remaining_written
    if remaining_rules:
        prec["sched_rules"] = remaining_rules
    else:
        prec.pop("sched_rules", None)
    if remaining_io_rules:
        prec["ioprio_rules"] = remaining_io_rules
    else:
        prec.pop("ioprio_rules", None)
    if remaining_sl_rules:
        prec["timerslack_rules"] = remaining_sl_rules
    else:
        prec.pop("timerslack_rules", None)
    if errors or remaining_written or remaining_rules or remaining_io_rules or remaining_sl_rules:
        return "error:" + "; ".join(errors or [f"pending_inherited({tid}): unresolved attributes remain"])
    return "restored"


def _list_tids_for_pid_checked(pid: int, proc_root: str = "/proc") -> tuple[list[int], bool]:
    """List TIDs under /proc/<pid>/task, returning (tids, complete).

    Returns ([], True) ONLY when the process generation is confirmed gone (PROC_STATUS_GONE).
    Missing/empty task directories with a live or indeterminate leader return ([pid], False).
    """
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


def fair_thread_generations(pid: int, proc_root: str) -> set[tuple[int, int]]:
    """Snapshot the thread group when releasing scheduler ownership."""
    tids, complete = _list_tids_for_pid_checked(pid, proc_root)
    if not complete:
        raise OSError(errno.EAGAIN, "incomplete task list for scheduler transition")
    generations = set()
    for tid in tids:
        status, start = inspect_proc_starttime(tid, proc_root)
        if status == PROC_STATUS_GONE:
            continue
        if status != PROC_STATUS_OK or start is None:
            raise OSError(errno.EAGAIN, "unknown task generation during scheduler transition")
        generations.add((tid, start))
    return generations


def _matching_fork_rule(item: dict, sched: tuple[int, int]) -> dict | None:
    """Narrow a scheduler rule to the pair actually observed on a worker."""
    rule = item["rule"]
    if sched[0] != rule["written_policy"]:
        return None
    if "higher_nice" in item:
        return dict(rule, written_nice=sched[1], nice=sched[1]) if sched[1] in item["higher_nice"] else None
    return rule if sched[1] == rule["written_nice"] else None


def _matches_io_only_source(item: dict, current: SchedAttr) -> bool:
    """Check inheritance when the I/O rule needs no scheduler restoration."""
    # Linux clears RESET_ON_FORK in the child. Zero marks an unknown
    # default slice when the parent's own slice was reset at fork.
    return (
        current.sched_policy == item["sched"][0]
        and not current.sched_flags & SCHED_FLAG_RESET_ON_FORK
        and any(current.sched_nice == nice and (not runtime or current.sched_runtime == runtime)
                for _, _, nice, runtime in item["io_only_sources"])
    )


@dataclass
class ReleasedForks:
    """One check on the next application pass for a fork racing the last task listing.

    Linux can publish a task after the parent has regained both scheduler
    and I/O priority. sched_fork precedes assignment of start_boottime,
    so observed workers can have a start tick later than the release.
    """
    pid_starttime: int
    uid: int
    targets: list[tuple[dict, set[tuple[int, int]]]]
    observed: dict[tuple[int, int], tuple[int, int]] = field(default_factory=dict)
    pinned: dict[tuple[int, int], dict] = field(default_factory=dict)
    handoff: bool = False

    @property
    def persistent(self) -> bool:
        return bool(self.pinned or self.handoff)

    def record(self) -> dict:
        record = {"pid_starttime": self.pid_starttime, "uid": self.uid,
                  "workers": [{"tid": tid, "starttime": start, "rule": rule}
                              for (tid, start), rule in sorted(self.pinned.items())]}
        if self.handoff:
            # Workers already seen in the closing scans have an exact
            # match above or an independent choice. Never reclassify them.
            record["targets"] = [
                dict(item, excluded=[list(gen) for gen in sorted(excluded | self.observed.keys())])
                for item, excluded in self.targets
            ]
        return record

    @classmethod
    def parse_records(cls, records: dict) -> dict[int, ReleasedForks] | None:
        if not isinstance(records, dict):
            return None
        result = {}
        for key, rec in records.items():
            pid = parse_canonical_pos_int_str(key)
            if pid is None or not isinstance(rec, dict):
                return None
            leader = parse_valid_int(rec.get("pid_starttime"), min_val=0)
            uid = parse_valid_uid(rec.get("uid"))
            workers = rec.get("workers")
            if leader is None or uid is None or not isinstance(workers, list):
                return None
            late = cls(leader, uid, [])
            if "targets" in rec:
                if not _valid_inheritance_sources({key: rec}):
                    return None
                for item in rec["targets"]:
                    if item["kind"] not in ("sched_rules", "ioprio_rules"):
                        return None
                    if item["kind"] == "sched_rules" and (
                        "released_workers" not in item or "split_workers" in item
                        or item["rule"]["written_policy"] != SCHED_BATCH
                        or item["rule"]["policy"] not in (SCHED_NORMAL, SCHED_BATCH)
                    ):
                        return None
                    late.targets.append((item, {tuple(pair) for pair in item["excluded"]}))
                late.handoff = True
            if not workers and not late.handoff:
                return None
            for worker in workers:
                if not isinstance(worker, dict):
                    return None
                tid = parse_valid_id(worker.get("tid"))
                start = parse_valid_int(worker.get("starttime"), min_val=0)
                rules = _validate_sched_rules_list([worker.get("rule")])
                if tid is None or tid == pid or start is None or (tid, start) in late.pinned or not rules:
                    return None
                rule = rules[0]
                if (rule["written_policy"] != SCHED_BATCH or rule["policy"] not in (SCHED_NORMAL, SCHED_BATCH)
                        or not -20 <= rule["nice"] <= 19 or rule["written_nice"] != max(10, rule["nice"])
                        or rule["priority"] != 0):
                    return None
                late.pinned[(tid, start)] = rule
            result[pid] = late
        return result

    def observe(self, generation: tuple[int, int], current: SchedAttr) -> None:
        self.observed[generation] = (current.sched_policy, current.sched_nice)
        rules = self.matching_rules(generation, current).get("sched_rules", [])
        if len(rules) == 1:
            self.pinned[generation] = rules[0]

    def matching_rules(self, generation: tuple[int, int], current: SchedAttr) -> dict:
        sched = (current.sched_policy, current.sched_nice)
        if generation in self.pinned:
            rule = self.pinned[generation]
            if (sched[0] == rule["written_policy"] == SCHED_BATCH
                    and rule["policy"] == SCHED_NORMAL
                    and rule["written_nice"] == rule["nice"]
                    and rule["nice"] < sched[1] <= 19):
                # This worker inherited only our policy. Its own later
                # setpriority does not undo that policy change.
                return {"sched_rules": [dict(rule, written_nice=sched[1], nice=sched[1])]}
            return {"sched_rules": [rule]} if sched == (rule["written_policy"], rule["written_nice"]) else {}
        if any(tid == generation[0] for tid, _ in self.pinned):
            # This worker's numeric TID has already been reused. Do not
            # replace a precise observation with a broader handoff rule.
            return {}
        if self.observed.get(generation, sched) != sched:
            return {}
        rules = {}
        matched = False
        for item, excluded in self.targets:
            if generation in excluded:
                continue
            rule = item["rule"]
            if item["kind"] == "sched_rules":
                # sched_fork precedes assignment of start_boottime. For
                # an unseen sibling the original enforcer also recovered
                # a matching pair, regardless of its procfs start tick.
                original = _matching_fork_rule(item, sched)
                if original is not None:
                    if original not in rules.setdefault("sched_rules", []):
                        rules["sched_rules"].append(original)
                    matched = True
            elif generation not in self.observed and (item.get("sched") is None or item["sched"] == list(sched)):
                # Only a worker absent from the closing scan can still
                # have unexamined I/O copied on either side of the write.
                if "io_only_sources" in item:
                    if not _matches_io_only_source(item, current):
                        continue
                    matched = True
                rules.setdefault(item["kind"], []).append(rule)
        return rules if matched else {}


@dataclass
class SchedulerRelease:
    """Close scheduler rules before releasing independent I/O and timer controls."""
    store: StateStore
    proc_root: str
    persist: bool = True
    released_pids: set[int] | None = None

    def record_io(self, tid: int, entry: dict, written: set[int]) -> None:
        """Record I/O releases that do not require a scheduler write."""
        if self.released_pids is None:
            return
        pid = entry.get("pid")
        source = self.store.inheritance_sources.get(str(pid))
        if not source or source["pid_starttime"] != entry.get("pid_starttime"):
            return
        for item in source["targets"]:
            if ("io_only_sources" in item and item["rule"]["written_ioprio"] in written
                    and item["rule"]["ioprio"] == entry.get("ioprio")
                    and any((tid, entry.get("starttime")) == (t, s) for t, s, _, _ in item["io_only_sources"])):
                self.released_pids.add(pid)
                return

    def record(self, tid: int, entry: dict, previous: SchedAttr, syscalls: SyscallOps) -> None:
        pid = entry.get("pid")
        source = self.store.inheritance_sources.get(str(pid))
        if not source or source["pid_starttime"] != entry.get("pid_starttime"):
            return
        live = None
        observed = {}
        for item in source["targets"]:
            if item["kind"] != "sched_rules" or "released_workers" in item:
                continue
            rule = item["rule"]
            if (rule["written_policy"] != previous.sched_policy or
                    (rule["written_nice"] != previous.sched_nice
                     and rule["written_nice"] not in expected_written_values(entry, "nice"))):
                continue
            # Only the first original source closes this rule. Another
            # sibling may already be spawning independently configured
            # workers by the time we restore a second source.
            if [tid, entry.get("starttime")] not in item["excluded"]:
                continue
            if live is None:
                live = fair_thread_generations(pid, self.proc_root)
            excluded = {tuple(pair) for pair in item["excluded"]}
            workers = []
            for gen in sorted(live - excluded):
                if gen not in observed:
                    try:
                        attr = syscalls.sched_getattr(gen[0])
                    except OSError as exc:
                        if exc.errno == errno.ESRCH:
                            continue
                        raise
                    observed[gen] = (attr.sched_policy, attr.sched_nice)
                # A worker already observed with a restored scheduler can
                # independently choose the former pair during I/O release.
                if _matching_fork_rule(item, observed[gen]) is not None:
                    workers.append(list(gen))
                else:
                    excluded.add(gen)
            item["excluded"] = [list(gen) for gen in sorted(excluded)]
            item["released_workers"] = workers
        if live is not None:
            if self.released_pids is not None:
                self.released_pids.add(pid)
            # Store the first observation across *all* sources. Otherwise
            # a worker observed with the restored scheduler can select
            # another source's target, even one that has already closed.
            for item in source["targets"]:
                if item["kind"] != "sched_rules":
                    continue
                excluded = {tuple(pair) for pair in item["excluded"]}
                excluded.update(gen for gen, sched in observed.items() if _matching_fork_rule(item, sched) is None)
                item["excluded"] = [list(gen) for gen in sorted(excluded)]
            self.store.dirty = True
            if self.persist:
                self.store.flush()


def prepare_attribute_restore(pid: int, store: StateStore, proc_root: str) -> bool:
    """Enable I/O and timer rules for workers born during release."""
    source = store.inheritance_sources.get(str(pid))
    if not source or not any(item.get("restore_only") for item in source["targets"]):
        return False
    status, generation = inspect_proc_starttime(pid, proc_root)
    if status == PROC_STATUS_ERROR:
        raise OSError(errno.EAGAIN, "cannot verify leader before scheduler restoration")
    if status == PROC_STATUS_GONE or generation != source["pid_starttime"]:
        return False
    before = fair_thread_generations(pid, proc_root)
    for item in source["targets"]:
        if item["kind"] != "sched_rules" and item.pop("restore_only", False):
            excluded = before | {tuple(pair) for pair in item["excluded"]}
            item["excluded"] = [list(gen) for gen in sorted(excluded)]
    store.dirty = True
    return True


def restore_new_siblings(
    pid: int, source: dict, seen: set[tuple[int, int]], syscalls: SyscallOps,
    proc_root: str, restore: Callable[[int, int, dict], bool],
    *, recent_forks: dict[int, ReleasedForks] | None = None,
) -> bool:
    """Drain new generations after known sources have left Tier 3.

    A newly found worker can itself fork while being restored. Require a
    complete, stable pass, retaining the source on churn or inspection error.
    """
    uid = parse_valid_uid(source["uid"])
    targets = [(item, {tuple(pair) for pair in item["excluded"]})
               for item in source["targets"] if not item.get("restore_only")]
    late = None
    checked_io = set()
    if recent_forks is not None:
        closed = [(item, excluded | {tuple(pair) for pair in item["released_workers"]})
                  for item, excluded in targets if "released_workers" in item
                  and "split_workers" not in item]
        io_rules = [(item, excluded) for item, excluded in targets if item["kind"] == "ioprio_rules"
                    and (closed or "io_only_sources" in item)]
        if closed or io_rules:
            closed.extend(io_rules)
            late = ReleasedForks(source["pid_starttime"], uid, closed)
    # Confirm the first quiet scan once, including when publication
    # raced its listdir. Keep the pass count bounded under fork churn.
    quiet = False
    for attempt in range(4):
        status, generation = inspect_proc_starttime(pid, proc_root)
        if status == PROC_STATUS_ERROR:
            return False
        if status == PROC_STATUS_GONE or generation != source["pid_starttime"]:
            return True
        tids, complete = _list_tids_for_pid_checked(pid, proc_root)
        if not complete:
            return False
        found = False
        for tid in tids:
            status, start = inspect_proc_starttime(tid, proc_root)
            if late is not None and status == PROC_STATUS_OK:
                checked_io.add((tid, start))
            if status == PROC_STATUS_GONE or (tid, start) in seen:
                continue
            if status != PROC_STATUS_OK or start is None:
                return False
            seen.add((tid, start))
            eligible = [item for item, excluded in targets if (tid, start) not in excluded
                        and ("released_workers" not in item or [tid, start] in item["released_workers"])]
            deferred = late is not None and any(
                item["kind"] == "sched_rules" and (tid, start) not in excluded
                for item, excluded in late.targets
            )
            if not eligible and not deferred:
                continue
            status, uids = inspect_proc_uids(tid, proc_root)
            if status != PROC_STATUS_OK:
                return False
            if uids != (uid, uid):
                continue
            sched = None
            if deferred or any(item.get("sched") is not None for item in eligible):
                try:
                    current = syscalls.sched_getattr(tid)
                except OSError as exc:
                    if exc.errno == errno.ESRCH:
                        continue
                    return False
                sched = [int(current.sched_policy), int(current.sched_nice)]
                if deferred:
                    late.observe((tid, start), current)
            rules: dict[str, list] = {}
            for item in eligible:
                # An older journal can name specific workers observed
                # during a dual-field transition. Never broaden that list.
                if "split_workers" in item and [tid, start] not in (item["split_workers"] or []):
                    continue
                if item.get("sched") is None or item["sched"] == sched:
                    if "io_only_sources" in item and not _matches_io_only_source(item, current):
                        continue
                    if "higher_nice" in item:
                        rules.setdefault("sched_rules", []).extend(
                            dict(item["rule"], written_nice=n, nice=n) for n in item["higher_nice"]
                        )
                    else:
                        rules.setdefault(item["kind"], []).append(item["rule"])
            if rules:
                if inspect_proc_starttime(pid, proc_root) != (PROC_STATUS_OK, generation):
                    return False
                if not restore(tid, start, rules):
                    return False
                found = True
        if not found:
            if recent_forks is not None and not quiet and attempt < 3:
                quiet = True
                continue
            if late is not None:
                # I/O was reconciled for these generations here or in
                # the initial restore. A later IDLE request is theirs.
                for item, excluded in late.targets:
                    if "io_only_sources" in item:
                        excluded.update(checked_io)
                recent_forks[pid] = late
            return True
        quiet = False
    return False


def recover_state(
    state_path: str = DEFAULT_STATE_PATH,
    syscalls: SyscallOps | None = None,
    proc_root: str = "/proc",
    cgroup_root: str = DEFAULT_CGROUP_ROOT,
    *, for_daemon: bool = False,
) -> RecoverResult:
    """Restore all recorded thread, compositor, pending_inherited, and cgroup baselines safely.

    Verifies strict /proc/<tid>/stat starttime match before touching any thread.
    Retains entries in state_path on transient failure so a later --recover retries.
    Leaves unreadable/corrupted state files untouched and reports clean=False.
    """
    result = RecoverResult()
    store = StateStore(state_path)
    load_status = store.load_status()
    if load_status == STATE_MISSING:
        return result
    if load_status != STATE_LOADED:
        result.load_failed = True
        result.errors.append(store.load_error or f"state load failed ({state_path})")
        return result

    if syscalls is None:
        from .syscalls import LinuxSyscallOps

        syscalls = LinuxSyscallOps()

    # Preserve the same pre-restore boundary if --recover itself is interrupted.
    blocked_pids = set()
    for key in store.inheritance_sources:
        try:
            prepare_attribute_restore(int(key), store, proc_root)
        except OSError as exc:
            result.errors.append(f"prepare scheduler recovery for {key}: {exc}")
            blocked_pids.add(int(key))
    if store.dirty:
        try:
            store.flush()
        except OSError as exc:
            result.errors.append(f"prepare scheduler recovery: {exc}")
            result.flush_failed = True
            return result

    release = SchedulerRelease(store, proc_root, released_pids=set())
    retained_threads: dict[str, dict] = {}
    recorded = {
        (entry.get("tid"), parse_valid_int(entry.get("starttime"), min_val=0))
        for section in (store.threads, store.pending_inherited)
        for entry in section.values()
    }
    for key, entry in list(store.threads.items()):
        raw_tid = entry.get("tid", key)
        if isinstance(raw_tid, str):
            tid = parse_canonical_pos_int_str(raw_tid)
        else:
            tid = parse_valid_int(raw_tid, min_val=1)
        if tid is None or tid <= 0:
            result.retained_threads += 1
            result.errors.append(f"error:record({key}): invalid tid")
            retained_threads[key] = entry
            continue
        if entry.get("pid") in blocked_pids:
            result.retained_threads += 1
            retained_threads[key] = entry
            continue
        status = _restore_single_thread(tid, entry, syscalls, proc_root, release=release)
        if status == "restored":
            result.restored_threads += 1
        elif status == "gone":
            result.gone_threads += 1
        elif status == "reused":
            result.skipped_reused_threads += 1
        else:
            result.retained_threads += 1
            result.errors.append(status)
            retained_threads[key] = entry

    retained_pending_inh: dict[str, dict] = {}
    for key, prec in list(store.pending_inherited.items()):
        raw_tid = prec.get("tid", key)
        if isinstance(raw_tid, str):
            tid = parse_canonical_pos_int_str(raw_tid)
        else:
            tid = parse_valid_int(raw_tid, min_val=1)
        if tid is None or tid <= 0:
            result.retained_threads += 1
            result.errors.append(f"error:pending_inherited({key}): invalid tid")
            retained_pending_inh[key] = prec
            continue
        if prec.get("pid") in blocked_pids:
            result.retained_threads += 1
            retained_pending_inh[key] = prec
            continue
        status = _restore_pending_inherited_entry(tid, prec, syscalls, proc_root)
        if status == "restored":
            result.restored_threads += 1
        elif status == "gone":
            result.gone_threads += 1
        elif status == "reused":
            result.skipped_reused_threads += 1
        else:
            result.retained_threads += 1
            result.errors.append(status)
            retained_pending_inh[key] = prec

    # Only consume a source once all its known threads and any workers
    # spawned while restoring them have been reconciled.
    store.threads = retained_threads
    store.pending_inherited = retained_pending_inh
    blocked = {entry.get("pid") for section in (retained_threads, retained_pending_inh)
               for entry in section.values()}
    for key, source in list(store.inheritance_sources.items()):
        pid = int(key)
        if pid in blocked or pid in blocked_pids:
            continue

        def restore_worker(tid: int, start: int, rules: dict) -> bool:
            store.record_pending_inherited(
                tid, pid, start, {}, {}, pid_starttime=source["pid_starttime"], uid=source["uid"], **rules
            )
            try:
                store.flush()
            except OSError as exc:
                result.errors.append(f"pending sibling flush: {exc}")
                result.flush_failed = True
                return False
            status = _restore_pending_inherited_entry(
                tid, store.pending_inherited[str(tid)], syscalls, proc_root,
            )
            if status not in ("restored", "gone", "reused"):
                result.errors.append(status)
                return False
            store.forget_pending_inherited(tid)
            result.restored_threads += int(status == "restored")
            return True

        if restore_new_siblings(pid, source, recorded, syscalls, proc_root, restore_worker,
                                recent_forks=store.recent_forks):
            del store.inheritance_sources[key]
        else:
            result.retained_threads += 1
            result.errors.append(f"pending sibling inspection for {pid}")

    retained_compositor: dict | None = None
    if store.compositor is not None:
        comp = store.compositor
        tid = parse_valid_id(comp.get("tid"))
        if tid is None:
            result.compositor_retained = True
            result.errors.append("compositor:error: invalid saved tid")
            retained_compositor = comp
        else:
            status = _restore_single_thread(tid, comp, syscalls, proc_root, allow_legacy_rt=True)
            if status == "restored":
                result.compositor_restored = True
            elif status in ("gone", "reused"):
                pass
            else:
                result.compositor_retained = True
                result.errors.append(f"compositor:{status}")
                retained_compositor = comp

    retained_cgroups: dict[str, dict[str, str | dict]] = {}
    for cg_dir, attrs in list(store.cgroups.items()):
        if not isinstance(cg_dir, str) or not cg_dir or "\x00" in cg_dir:
            result.retained_cgroups += len(attrs) if isinstance(attrs, dict) else 1
            result.errors.append(f"cgroup:{cg_dir!r}: invalid cgroup path")
            retained_cgroups[cg_dir] = dict(attrs) if isinstance(attrs, dict) else {}
            continue
        try:
            st_cg = os.lstat(cg_dir)
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENODEV, errno.ENOTDIR):
                result.gone_cgroups += 1
                continue
            result.retained_cgroups += len(attrs)
            result.errors.append(f"cgroup:{cg_dir}: indeterminate stat failure: {exc}")
            retained_cgroups[cg_dir] = dict(attrs)
            continue
        import stat as _stat
        if not _stat.S_ISDIR(st_cg.st_mode):
            result.gone_cgroups += 1
            continue
        if not _is_within_cgroup_root(cg_dir, cgroup_root):
            result.errors.append(f"cgroup outside root skipped: {cg_dir}")
            continue
        kept_attrs: dict[str, str | dict] = {}
        for attr_name, raw_entry in attrs.items():
            # Reject path traversal and embedded NULs in attribute names.
            if not isinstance(attr_name, str) or not attr_name or "\x00" in attr_name or "/" in attr_name or attr_name in (".", ".."):
                continue
            try:
                if store.restore_cgroup_attr(cg_dir, attr_name):
                    result.restored_cgroups += 1
                else:
                    result.gone_cgroups += 1
            except OSError as exc:
                result.retained_cgroups += 1
                result.errors.append(f"cgroup:{os.path.join(cg_dir, attr_name)}: {exc}")
                kept_attrs[attr_name] = raw_entry
        if kept_attrs:
            retained_cgroups[cg_dir] = kept_attrs

    store.threads = retained_threads
    store.pending_inherited = retained_pending_inh
    store.cgroups = retained_cgroups
    store.compositor = retained_compositor
    result.retained_store = store

    if not for_daemon:
        # ExecStopPost has no next enforcement pass of its own. A retry
        # that only completed an unrelated I/O or timer write must not
        # open another inheritance window.
        store.handoff_recent_forks(release.released_pids)
    if store.is_empty():
        try:
            store.clear_file()
        except OSError as exc:
            result.flush_failed = True
            result.errors.append(f"state clear failed: {exc}")
    else:
        store.dirty = True
        try:
            store.flush(force=True)
        except OSError as exc:
            result.flush_failed = True
            result.errors.append(f"state flush failed: {exc}")

    return result
