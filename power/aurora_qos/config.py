# SPDX-License-Identifier: MIT
"""Configuration loader for /etc/aurora/qos.conf."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import sys

DEFAULT_CONFIG_PATH = "/etc/aurora/qos.conf"

VALID_COMPOSITOR_RT = frozenset({"auto", "off"})
VALID_TIER3_ECORE_CAP = frozenset({"auto", "off"})
VALID_TIER3_TIMERSLACK = frozenset({"auto", "on", "off"})
VALID_TIER3_THREAD_DEMOTION = frozenset({"on", "off"})
VALID_BG_SLICE_ECORE_CAP = frozenset({"auto", "on", "off"})
VALID_ADAPTERS = frozenset({"auto", "hyprland", "sway", "niri", "kwin", "gnome", "fallback"})
TRUE_VALUES = frozenset({"on", "yes", "1", "true"})
FALSE_VALUES = frozenset({"off", "no", "0", "false"})


@dataclass(frozen=True)
class QosConfig:
    compositor_rt: str = "auto"
    memory_low: bool = True
    tier3_ecore_cap: str = "auto"
    tier3_timerslack: str = "off"
    tier3_thread_demotion: str = "off"
    background_slice_ecore_cap: str | bool = "auto"
    terminal_ac_exempt: bool = True
    adapter: str = "auto"


def _parse_bool(key: str, raw: str, default: bool, warn) -> bool:
    val = raw.strip().lower()
    if val in TRUE_VALUES:
        return True
    if val in FALSE_VALUES:
        return False
    warn(f"qos.conf: invalid value for {key}: {raw!r}; using default")
    return default


def _parse_choice(key: str, raw: str, valid: frozenset[str], default: str, warn) -> str:
    val = raw.strip().lower()
    if val in valid:
        return val
    warn(f"qos.conf: invalid value for {key}: {raw!r}; using default {default!r}")
    return default


def _parse_bg_slice_cap(key: str, raw: str, default: str | bool, warn) -> str:
    val = raw.strip().lower()
    if val == "auto":
        return "auto"
    if val in TRUE_VALUES:
        return "on"
    if val in FALSE_VALUES:
        return "off"
    fallback = default if isinstance(default, str) else ("on" if default else "off")
    warn(f"qos.conf: invalid value for {key}: {raw!r}; using default {fallback!r}")
    return fallback


def load_config(path: str | Path = DEFAULT_CONFIG_PATH, warn=None) -> QosConfig:
    """Parse key=value settings from qos.conf, keeping safe defaults on missing/invalid entries."""
    if warn is None:
        def warn(msg: str) -> None:
            print(msg, file=sys.stderr, flush=True)

    raw_map: dict[str, str] = {}
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.split("#", 1)[0].strip()
                if not line or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                raw_map[k.strip().lower()] = v.strip()
    except OSError:
        return QosConfig()

    defaults = QosConfig()
    compositor_rt = defaults.compositor_rt
    memory_low = defaults.memory_low
    tier3_ecore_cap = defaults.tier3_ecore_cap
    tier3_timerslack = defaults.tier3_timerslack
    tier3_thread_demotion = defaults.tier3_thread_demotion
    background_slice_ecore_cap = defaults.background_slice_ecore_cap
    terminal_ac_exempt = defaults.terminal_ac_exempt
    adapter = defaults.adapter

    for key, val in raw_map.items():
        if key == "compositor_rt":
            compositor_rt = _parse_choice(key, val, VALID_COMPOSITOR_RT, defaults.compositor_rt, warn)
        elif key == "memory_low":
            memory_low = _parse_bool(key, val, defaults.memory_low, warn)
        elif key == "tier3_ecore_cap":
            tier3_ecore_cap = _parse_choice(key, val, VALID_TIER3_ECORE_CAP, defaults.tier3_ecore_cap, warn)
        elif key == "tier3_timerslack":
            tier3_timerslack = _parse_choice(key, val, VALID_TIER3_TIMERSLACK, defaults.tier3_timerslack, warn)
        elif key == "tier3_thread_demotion":
            tier3_thread_demotion = _parse_choice(
                key, val, VALID_TIER3_THREAD_DEMOTION, defaults.tier3_thread_demotion, warn
            )
        elif key == "background_slice_ecore_cap":
            background_slice_ecore_cap = _parse_bg_slice_cap(key, val, defaults.background_slice_ecore_cap, warn)
        elif key == "terminal_ac_exempt":
            terminal_ac_exempt = _parse_bool(key, val, defaults.terminal_ac_exempt, warn)
        elif key == "adapter":
            adapter = _parse_choice(key, val, VALID_ADAPTERS, defaults.adapter, warn)
        else:
            warn(f"qos.conf: unknown setting {key!r}; ignoring")

    return QosConfig(
        compositor_rt=compositor_rt,
        memory_low=memory_low,
        tier3_ecore_cap=tier3_ecore_cap,
        tier3_timerslack=tier3_timerslack,
        tier3_thread_demotion=tier3_thread_demotion,
        background_slice_ecore_cap=background_slice_ecore_cap,
        terminal_ac_exempt=terminal_ac_exempt,
        adapter=adapter,
    )
