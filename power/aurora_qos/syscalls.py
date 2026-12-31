# SPDX-License-Identifier: MIT
"""Zero-fork Linux scheduler and I/O priority syscall wrappers via ctypes.

Provides sched_setattr, sched_getattr, ioprio_set, and ioprio_get for aarch64
and x86_64 with graceful EOPNOTSUPP fallback when kernel uclamp is unavailable.
Intentionally omits CPU affinity and RLIMIT_RTTIME manipulation.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
import ctypes
import ctypes.util
import errno
import os
import platform

# Linux scheduling policies (<linux/sched.h>)
SCHED_NORMAL = 0
SCHED_OTHER = 0
SCHED_FIFO = 1
SCHED_RR = 2
SCHED_BATCH = 3
SCHED_IDLE = 5
SCHED_DEADLINE = 6
SCHED_EXT = 7

RT_POLICIES = frozenset({SCHED_FIFO, SCHED_RR, SCHED_DEADLINE})
PROTECTED_POLICIES = frozenset({SCHED_FIFO, SCHED_RR, SCHED_DEADLINE, SCHED_IDLE, SCHED_EXT})

# sched_attr.sched_flags (<linux/sched/types.h>)
SCHED_FLAG_RESET_ON_FORK = 0x01
SCHED_FLAG_RECLAIM = 0x02
SCHED_FLAG_DL_OVERRUN = 0x04
SCHED_FLAG_KEEP_POLICY = 0x08
SCHED_FLAG_KEEP_PARAMS = 0x10
SCHED_FLAG_UTIL_CLAMP_MIN = 0x20
SCHED_FLAG_UTIL_CLAMP_MAX = 0x40
SCHED_FLAG_KEEP_ALL = SCHED_FLAG_KEEP_POLICY | SCHED_FLAG_KEEP_PARAMS
SCHED_FLAG_UTIL_CLAMP = SCHED_FLAG_UTIL_CLAMP_MIN | SCHED_FLAG_UTIL_CLAMP_MAX

UCLAMP_RESET = 0xFFFFFFFF
UCLAMP_MIN_DEFAULT = 0
UCLAMP_MAX_DEFAULT = 1024

# I/O priority (<linux/ioprio.h>)
IOPRIO_WHO_PROCESS = 1
IOPRIO_WHO_PGRP = 2
IOPRIO_WHO_USER = 3

IOPRIO_CLASS_NONE = 0
IOPRIO_CLASS_RT = 1
IOPRIO_CLASS_BE = 2
IOPRIO_CLASS_IDLE = 3
IOPRIO_CLASS_INVALID = 7

IOPRIO_CLASS_SHIFT = 13
IOPRIO_PRIO_MASK = (1 << IOPRIO_CLASS_SHIFT) - 1
IOPRIO_LEVEL_MASK = 0x7
IOPRIO_HINT_SHIFT = 3
IOPRIO_HINT_MASK = 0x3FF
IOPRIO_MAX_VALUE = 0xFFFF
IOPRIO_VALID_CLASSES = frozenset({
    IOPRIO_CLASS_NONE,
    IOPRIO_CLASS_RT,
    IOPRIO_CLASS_BE,
    IOPRIO_CLASS_IDLE,
})


def ioprio_prio_value(cls: int, data: int = 0) -> int:
    return (int(cls) << IOPRIO_CLASS_SHIFT) | (int(data) & IOPRIO_PRIO_MASK)


def ioprio_prio_class(mask: int) -> int:
    return (int(mask) >> IOPRIO_CLASS_SHIFT) & 0x7


def ioprio_prio_data(mask: int) -> int:
    return int(mask) & IOPRIO_PRIO_MASK


def parse_valid_ioprio(val) -> int | None:
    """Validate a 16-bit Linux ioprio value matching linux/block/ioprio.c:ioprio_check_cap().

    Enforces:
    - Non-bool int fitting in unsigned 16-bit kernel representation (0..0xFFFF).
    - Supported class in {NONE (0), RT (1), BE (2), IDLE (3)} (rejecting classes 4..7).
    - IOPRIO_CLASS_NONE requires level (bits 2..0) == 0.
    - Preserves supported 10-bit hint bits (bits 12..3).
    """
    if isinstance(val, bool) or not isinstance(val, int):
        return None
    if val < 0 or val > IOPRIO_MAX_VALUE:
        return None
    cls = ioprio_prio_class(val)
    if cls not in IOPRIO_VALID_CLASSES:
        return None
    level = val & IOPRIO_LEVEL_MASK
    if cls == IOPRIO_CLASS_NONE and level != 0:
        return None
    return val


def is_valid_ioprio(val) -> bool:
    return parse_valid_ioprio(val) is not None


class SchedAttr(ctypes.Structure):
    """Exact 56-byte Linux struct sched_attr (ABI stable on aarch64 and x86_64)."""

    _fields_ = [
        ("size", ctypes.c_uint32),
        ("sched_policy", ctypes.c_uint32),
        ("sched_flags", ctypes.c_uint64),
        ("sched_nice", ctypes.c_int32),
        ("sched_priority", ctypes.c_uint32),
        ("sched_runtime", ctypes.c_uint64),
        ("sched_deadline", ctypes.c_uint64),
        ("sched_period", ctypes.c_uint64),
        ("sched_util_min", ctypes.c_uint32),
        ("sched_util_max", ctypes.c_uint32),
    ]

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        if self.size == 0:
            self.size = ctypes.sizeof(SchedAttr)

    def clone(self) -> SchedAttr:
        copy = SchedAttr()
        ctypes.memmove(ctypes.byref(copy), ctypes.byref(self), ctypes.sizeof(SchedAttr))
        if getattr(self, "_clamp_only", False):
            copy._clamp_only = True
        return copy


SCHED_ATTR_SIZE = ctypes.sizeof(SchedAttr)
assert SCHED_ATTR_SIZE == 56, f"SchedAttr must be 56 bytes, got {SCHED_ATTR_SIZE}"


# Architecture syscall numbers (<asm/unistd.h>)
_SYSCALL_NUMBERS: dict[str, dict[str, int]] = {
    "aarch64": {
        "ioprio_set": 30,
        "ioprio_get": 31,
        "sched_setattr": 274,
        "sched_getattr": 275,
    },
    "x86_64": {
        "ioprio_set": 251,
        "ioprio_get": 252,
        "sched_setattr": 314,
        "sched_getattr": 315,
    },
}


def syscall_numbers_for_arch(machine: str | None = None) -> dict[str, int]:
    arch = (machine or platform.machine()).lower()
    if arch == "arm64":
        arch = "aarch64"
    elif arch == "amd64":
        arch = "x86_64"
    if arch not in _SYSCALL_NUMBERS:
        raise NotImplementedError(f"unsupported architecture for aurora-qos syscalls: {arch!r}")
    return dict(_SYSCALL_NUMBERS[arch])


class SyscallOps(ABC):
    """Injectable interface for scheduler and I/O priority syscalls."""

    uclamp_supported: bool = True
    split_fair_updates: bool = False

    def fair_slice_runtime(self, tid: int, current: SchedAttr, proc_root: str) -> int | None:
        """Return the fair sched_setattr input, or None when ownership is unknown."""
        return None

    def set_fair_policy(self, tid: int, policy: int, reset: bool) -> None:
        raise NotImplementedError

    def get_static_nice(self, tid: int) -> int:
        """Return the retained fair nice, even while the task is real-time."""
        raise NotImplementedError

    def set_fair_nice(self, tid: int, nice: int) -> None:
        raise NotImplementedError

    @abstractmethod
    def sched_getattr(self, tid: int) -> SchedAttr:
        """Read struct sched_attr for thread tid."""

    @abstractmethod
    def sched_setattr(self, tid: int, attr: SchedAttr) -> None:
        """Apply struct sched_attr to thread tid (with EOPNOTSUPP uclamp fallback)."""

    @abstractmethod
    def ioprio_get(self, tid: int, who: int = IOPRIO_WHO_PROCESS) -> int:
        """Read I/O priority mask for thread/process tid."""

    @abstractmethod
    def ioprio_set(self, tid: int, ioprio: int, who: int = IOPRIO_WHO_PROCESS) -> None:
        """Set I/O priority mask for thread/process tid."""


class LinuxSyscallOps(SyscallOps):
    """Direct libc.syscall implementation for Linux aarch64 and x86_64."""

    split_fair_updates = True

    def fair_slice_runtime(self, tid: int, current: SchedAttr, proc_root: str) -> int | None:
        # sched_getattr returns the effective slice for both a default
        # and an explicit slice of the same length. Use the kernel's
        # per-thread ownership bit and check both fields from one read.
        try:
            with open(os.path.join(proc_root, str(tid), "sched"), "rb") as stream:
                fields = {}
                for line in stream:
                    name, _, value = line.partition(b":")
                    key = name.strip()
                    if key in (b"se.slice", b"se.custom_slice"):
                        if key in fields:
                            return None
                        fields[key] = value.strip()
        except OSError:
            return None
        if fields.get(b"se.slice") != str(current.sched_runtime).encode("ascii"):
            return None
        custom = fields.get(b"se.custom_slice")
        if custom == b"0":
            return 0
        if custom == b"1" and current.sched_runtime:
            return current.sched_runtime
        return None

    def set_fair_policy(self, tid: int, policy: int, reset: bool) -> None:
        # _sched_setscheduler copies se.slice only when se.custom_slice
        # is set. sched_getattr cannot expose that distinction to us.
        if policy not in (SCHED_NORMAL, SCHED_BATCH):
            raise OSError(errno.EINVAL, "expected a fair scheduler policy")
        os.sched_setscheduler(tid, policy | (os.SCHED_RESET_ON_FORK if reset else 0), os.sched_param(0))

    def get_static_nice(self, tid: int) -> int:
        return os.getpriority(os.PRIO_PROCESS, tid)

    def set_fair_nice(self, tid: int, nice: int) -> None:
        os.setpriority(os.PRIO_PROCESS, tid, nice)

    def __init__(self, machine: str | None = None, libc=None):
        self._nr = syscall_numbers_for_arch(machine)
        if libc is None:
            libc_name = ctypes.util.find_library("c") or "libc.so.6"
            libc = ctypes.CDLL(libc_name, use_errno=True)
        self._libc = libc
        self._syscall = libc.syscall
        if hasattr(self._syscall, "restype"):
            self._syscall.restype = ctypes.c_long
        self.uclamp_supported = True

    def _raw_sched_setattr(self, tid: int, attr: SchedAttr) -> int:
        attr.size = SCHED_ATTR_SIZE
        ctypes.set_errno(0)
        rc = self._syscall(
            ctypes.c_long(self._nr["sched_setattr"]),
            ctypes.c_int(tid),
            ctypes.byref(attr),
            ctypes.c_uint(0),
        )
        return int(rc)

    def sched_getattr(self, tid: int) -> SchedAttr:
        attr = SchedAttr()
        attr.size = SCHED_ATTR_SIZE
        ctypes.set_errno(0)
        rc = self._syscall(
            ctypes.c_long(self._nr["sched_getattr"]),
            ctypes.c_int(tid),
            ctypes.byref(attr),
            ctypes.c_uint(SCHED_ATTR_SIZE),
            ctypes.c_uint(0),
        )
        if rc != 0:
            err = ctypes.get_errno() or errno.EINVAL
            raise OSError(err, os.strerror(err))
        return attr

    def _is_clamp_only_fallback(self, tid: int, orig_attr: SchedAttr, stripped: SchedAttr) -> bool:
        """True when stripping SCHED_FLAG_UTIL_CLAMP leaves no intended policy/nice/priority mutation (R7-17)."""
        if (stripped.sched_flags & SCHED_FLAG_KEEP_ALL) == SCHED_FLAG_KEEP_ALL:
            return True
        if getattr(orig_attr, "_clamp_only", False):
            return True
        if stripped.sched_flags & SCHED_FLAG_RESET_ON_FORK:
            if stripped.sched_flags & SCHED_FLAG_KEEP_PARAMS:
                return True
            try:
                live = self.sched_getattr(tid)
            except (OSError, TypeError):
                return False
            if (
                int(live.sched_policy) == int(stripped.sched_policy)
                and int(live.sched_nice) == int(stripped.sched_nice)
                and int(live.sched_priority) == int(stripped.sched_priority)
                and (int(live.sched_flags) & ~SCHED_FLAG_RESET_ON_FORK)
                == (int(stripped.sched_flags) & ~SCHED_FLAG_RESET_ON_FORK)
            ):
                return True
        return False

    def sched_setattr(self, tid: int, attr: SchedAttr) -> None:
        working = attr.clone()
        working.size = SCHED_ATTR_SIZE

        if not self.uclamp_supported and (working.sched_flags & SCHED_FLAG_UTIL_CLAMP):
            working.sched_flags &= ~SCHED_FLAG_UTIL_CLAMP
            working.sched_util_min = 0
            working.sched_util_max = 0
            if (working.sched_flags & SCHED_FLAG_KEEP_ALL) == SCHED_FLAG_KEEP_ALL:
                if working.sched_flags & SCHED_FLAG_RESET_ON_FORK:
                    raise OSError(errno.EOPNOTSUPP, os.strerror(errno.EOPNOTSUPP))
                return
            if self._is_clamp_only_fallback(tid, attr, working):
                raise OSError(errno.EOPNOTSUPP, os.strerror(errno.EOPNOTSUPP))

        rc = self._raw_sched_setattr(tid, working)
        if rc == 0:
            return

        err = ctypes.get_errno() or errno.EINVAL
        if err == errno.EOPNOTSUPP and (working.sched_flags & SCHED_FLAG_UTIL_CLAMP):
            # Kernel lacks CONFIG_UCLAMP_TASK: disable uclamp globally and retry policy/nice ONLY if
            # a real policy/nice/priority mutation remains (never apply bare RESET_ON_FORK — R7-17).
            self.uclamp_supported = False
            fallback = working.clone()
            fallback.sched_flags &= ~SCHED_FLAG_UTIL_CLAMP
            fallback.sched_util_min = 0
            fallback.sched_util_max = 0
            if (fallback.sched_flags & SCHED_FLAG_KEEP_ALL) == SCHED_FLAG_KEEP_ALL:
                if fallback.sched_flags & SCHED_FLAG_RESET_ON_FORK:
                    raise OSError(errno.EOPNOTSUPP, os.strerror(errno.EOPNOTSUPP))
                return
            if self._is_clamp_only_fallback(tid, attr, fallback):
                raise OSError(errno.EOPNOTSUPP, os.strerror(errno.EOPNOTSUPP))
            rc2 = self._raw_sched_setattr(tid, fallback)
            if rc2 == 0:
                return
            err = ctypes.get_errno() or errno.EINVAL

        raise OSError(err, os.strerror(err))

    def ioprio_get(self, tid: int, who: int = IOPRIO_WHO_PROCESS) -> int:
        ctypes.set_errno(0)
        rc = self._syscall(
            ctypes.c_long(self._nr["ioprio_get"]),
            ctypes.c_int(who),
            ctypes.c_int(tid),
        )
        if rc < 0:
            err = ctypes.get_errno() or errno.EINVAL
            raise OSError(err, os.strerror(err))
        return int(rc)

    def ioprio_set(self, tid: int, ioprio: int, who: int = IOPRIO_WHO_PROCESS) -> None:
        valid_ioprio = parse_valid_ioprio(ioprio)
        if valid_ioprio is None:
            raise OSError(errno.EINVAL, f"invalid Linux ioprio encoding: {ioprio!r}")
        ctypes.set_errno(0)
        rc = self._syscall(
            ctypes.c_long(self._nr["ioprio_set"]),
            ctypes.c_int(who),
            ctypes.c_int(tid),
            ctypes.c_int(valid_ioprio),
        )
        if rc < 0:
            err = ctypes.get_errno() or errno.EINVAL
            raise OSError(err, os.strerror(err))
