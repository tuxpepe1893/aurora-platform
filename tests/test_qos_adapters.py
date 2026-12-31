import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "power") not in sys.path:
    sys.path.insert(0, str(ROOT / "power"))

from aurora_qos.adapters.fallback import CgroupFallbackAdapter
from aurora_qos.adapters.gnome import GnomeAdapter, parse_gnome_windows
from aurora_qos.adapters.hyprland import HyprlandAdapter
from aurora_qos.adapters.kwin import (
    DBUS_HDR_DESTINATION,
    DBUS_HDR_ERROR_NAME,
    DBUS_HDR_INTERFACE,
    DBUS_HDR_MEMBER,
    DBUS_HDR_PATH,
    DBUS_HDR_REPLY_SERIAL,
    DBUS_HDR_SENDER,
    DBUS_HDR_SIGNATURE,
    DBUS_MSG_ERROR,
    DBUS_MSG_METHOD_CALL,
    DBUS_MSG_METHOD_RETURN,
    DBUS_MSG_SIGNAL,
    DbusKWinObserver,
    KWinAdapter,
    KWIN_BUS_NAME,
    KWIN_OBSERVER_BUS_NAME,
    KWIN_OBSERVER_IFACE,
    KWIN_OBSERVER_PATH,
    _marshal_string,
    pack_dbus_message,
    parse_kwin_payload,
    read_dbus_message,
    verify_kwin_script_path,
)
from aurora_qos.adapters.niri import NiriAdapter
from aurora_qos.adapters.sway import (
    IPC_EVENT_MASK,
    IPC_GET_TREE,
    IPC_SUBSCRIBE,
    SwayAdapter,
    _walk_sway_tree,
    pack_i3_ipc,
    recv_i3_ipc,
)
from aurora_qos.enforcer import TIER_FOCUSED, TIER_HIDDEN, TIER_NEUTRAL, classify_apps
from aurora_qos.pipewire import (
    IncrementalJsonStreamParser,
    PipeWireMonitor,
    PipeWireState,
    StreamParseError,
    _load_prctl,
    drop_privileges_and_bind_parent,
    make_drop_privs_preexec,
)


def _write_fake_proc_uids(proc_root: Path, pid_to_uid: dict[int, int]) -> None:
    for pid, uid in pid_to_uid.items():
        pdir = proc_root / str(pid)
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / "status").write_text(f"Name:\tapp\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n", encoding="utf-8")


class HyprlandAdapterTests(unittest.TestCase):
    def test_hyprland_mock_sockets_visibility_and_events(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
            sock_dir = Path(tmp)
            cmd_path = sock_dir / ".socket.sock"
            evt_path = sock_dir / ".socket2.sock"

            clients_payload = [
                {
                    "address": "0x1",
                    "pid": 1001,
                    "class": "firefox",
                    "workspace": {"id": 1, "name": "1"},
                    "mapped": True,
                    "hidden": False,
                    "pinned": False,
                    "title": "Browser",
                },
                {
                    "address": "0x2",
                    "pid": 1002,
                    "class": "kitty",
                    "workspace": {"id": 2, "name": "2"},
                    "mapped": True,
                    "hidden": False,
                    "pinned": False,
                    "title": "Hidden Terminal",
                },
                {
                    "address": "0x3",
                    "pid": 1003,
                    "class": "mpv",
                    "workspace": {"id": 2, "name": "2"},
                    "mapped": True,
                    "hidden": False,
                    "pinned": True,
                    "title": "PiP",
                },
            ]
            active_payload = {"address": "0x1", "pid": 1001}
            monitors_payload = [{"id": 0, "activeWorkspace": {"id": 1, "name": "1"}, "specialWorkspace": {"id": 0}}]

            cmd_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            cmd_srv.bind(str(cmd_path))
            cmd_srv.listen(8)
            evt_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            evt_srv.bind(str(evt_path))
            evt_srv.listen(4)

            stop = threading.Event()
            evt_clients = []

            def serve_cmd():
                cmd_srv.settimeout(0.1)
                while not stop.is_set():
                    try:
                        conn, _ = cmd_srv.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    with conn:
                        conn.settimeout(0.5)
                        try:
                            req = conn.recv(256).decode("utf-8")
                        except OSError:
                            continue
                        if req == "j/clients":
                            conn.sendall(json.dumps(clients_payload).encode("utf-8"))
                        elif req == "j/activewindow":
                            conn.sendall(json.dumps(active_payload).encode("utf-8"))
                        elif req == "j/monitors":
                            conn.sendall(json.dumps(monitors_payload).encode("utf-8"))

            def serve_evt():
                evt_srv.settimeout(0.1)
                while not stop.is_set():
                    try:
                        conn, _ = evt_srv.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    evt_clients.append(conn)

            t1 = threading.Thread(target=serve_cmd, daemon=True)
            t2 = threading.Thread(target=serve_evt, daemon=True)
            t1.start()
            t2.start()

            try:
                fake_proc = sock_dir / "proc"
                uid = os.getuid()
                _write_fake_proc_uids(fake_proc, {1001: uid, 1002: uid, 1003: uid, 1004: 0})
                clients_payload.append({
                    "address": "0x4",
                    "pid": 1004,  # spoofed root PID -> must be rejected!
                    "class": "sshd",
                    "workspace": {"id": 2, "name": "2"},
                    "mapped": True,
                    "hidden": False,
                    "pinned": False,
                    "title": "Spoofed Root",
                })
                adapter = HyprlandAdapter(expected_uid=uid, socket_dir=str(sock_dir), proc_root=str(fake_proc))
                self.assertTrue(adapter.connect())
                self.assertEqual(adapter.compositor_pid, os.getpid())

                snap = adapter.snapshot()
                self.assertIsNotNone(snap)
                self.assertTrue(snap.has_visibility)
                self.assertEqual(snap.focused_pid, 1001)
                by_pid = {w.pid: w for w in snap.windows}
                self.assertNotIn(1004, by_pid)
                self.assertTrue(by_pid[1001].focused and by_pid[1001].visible)
                self.assertFalse(by_pid[1002].visible)
                self.assertTrue(by_pid[1003].pinned and by_pid[1003].visible)

                # Send focus change event over .socket2.sock.
                evt_clients[0].sendall(b"activewindowv2>>0x2\n")
                self.assertTrue(adapter.poll_events(timeout=0.5))
                adapter.close()
            finally:
                stop.set()
                for c in evt_clients:
                    c.close()
                cmd_srv.close()
                evt_srv.close()
                t1.join(timeout=1.0)
                t2.join(timeout=1.0)

    def test_hyprland_rejects_symlink_socket(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
            sock_dir = Path(tmp)
            real = sock_dir / "real.sock"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(real))
            srv.listen(1)
            try:
                os.symlink(str(real), str(sock_dir / ".socket.sock"))
                os.symlink(str(real), str(sock_dir / ".socket2.sock"))
                adapter = HyprlandAdapter(expected_uid=os.getuid(), socket_dir=str(sock_dir))
                self.assertFalse(adapter.connect())
            finally:
                srv.close()

    def test_hyprland_closes_evt_sock_if_second_socket_connect_fails(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
            sock_dir = Path(tmp)
            evt_path = sock_dir / ".socket2.sock"
            evt_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            evt_srv.bind(str(evt_path))
            evt_srv.listen(2)
            created_socks: list[socket.socket] = []

            from aurora_qos.adapters import hyprland as hypr_mod

            real_connect = hypr_mod.connect_verified_unix_socket

            def spy_connect(path, *args, **kwargs):
                s, pid = real_connect(path, *args, **kwargs)
                created_socks.append(s)
                return s, pid

            try:
                # Only .socket2.sock exists; .socket.sock is missing so 2nd connect fails!
                adapter = HyprlandAdapter(expected_uid=os.getuid(), socket_dir=str(sock_dir))
                with mock.patch.object(hypr_mod, "connect_verified_unix_socket", side_effect=spy_connect):
                    self.assertFalse(adapter.connect())
                self.assertEqual(len(created_socks), 1)
                self.assertEqual(created_socks[0].fileno(), -1)
            finally:
                evt_srv.close()


class SwayAdapterTests(unittest.TestCase):
    def test_sway_binary_i3_ipc(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
            sock_path = Path(tmp) / "sway-ipc.sock"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock_path))
            srv.listen(8)
            stop = threading.Event()
            event_conns = []

            tree_payload = {
                "type": "root",
                "nodes": [
                    {
                        "type": "output",
                        "nodes": [
                            {
                                "type": "workspace",
                                "name": "1",
                                "visible": True,
                                "focused": True,
                                "nodes": [
                                    {"id": 10, "type": "con", "pid": 2001, "app_id": "foot", "focused": True, "visible": True},
                                    {"id": 11, "type": "con", "pid": 2002, "window_properties": {"class": "XTerm"}, "focused": False, "visible": True},
                                ],
                                "floating_nodes": [],
                            },
                            {
                                "type": "workspace",
                                "name": "2",
                                "visible": False,
                                "focused": False,
                                "nodes": [
                                    {"id": 12, "type": "con", "pid": 2003, "app_id": "org.mozilla.firefox", "focused": False, "visible": False},
                                ],
                                "floating_nodes": [
                                    {"id": 13, "type": "floating_con", "pid": 2004, "app_id": "mpv", "focused": False, "sticky": True},
                                ],
                            },
                        ],
                    }
                ],
            }

            def serve():
                srv.settimeout(0.1)
                while not stop.is_set():
                    try:
                        conn, _ = srv.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    try:
                        msg_type, _payload = recv_i3_ipc(conn)
                    except Exception:
                        conn.close()
                        continue
                    if msg_type == IPC_SUBSCRIBE:
                        conn.sendall(pack_i3_ipc(IPC_SUBSCRIBE, b'{"success": true}'))
                        event_conns.append(conn)
                    elif msg_type == IPC_GET_TREE:
                        conn.sendall(pack_i3_ipc(IPC_GET_TREE, json.dumps(tree_payload).encode("utf-8")))
                        conn.close()
                    else:
                        conn.close()

            th = threading.Thread(target=serve, daemon=True)
            th.start()
            try:
                fake_proc = Path(tmp) / "proc"
                uid = os.getuid()
                _write_fake_proc_uids(fake_proc, {2001: uid, 2002: uid, 2003: uid, 2004: uid})
                adapter = SwayAdapter(expected_uid=uid, socket_path=str(sock_path), proc_root=str(fake_proc))
                self.assertTrue(adapter.connect())
                snap = adapter.snapshot()
                self.assertIsNotNone(snap)
                self.assertTrue(snap.has_visibility)
                self.assertEqual(snap.focused_pid, 2001)
                by_pid = {w.pid: w for w in snap.windows}
                self.assertTrue(by_pid[2001].focused and by_pid[2001].visible)
                self.assertEqual(by_pid[2002].app_id, "xterm")
                self.assertTrue(by_pid[2002].visible and not by_pid[2002].focused)
                self.assertFalse(by_pid[2003].visible)
                self.assertTrue(by_pid[2004].pinned and by_pid[2004].visible)

                # Push binary i3-ipc window event.
                event_conns[0].sendall(pack_i3_ipc(IPC_EVENT_MASK | 3, b'{"change":"focus"}'))
                self.assertTrue(adapter.poll_events(timeout=0.5))
                adapter.close()
            finally:
                stop.set()
                for c in event_conns:
                    c.close()
                srv.close()
                th.join(timeout=1.0)

    def test_sway_deeply_nested_tree_does_not_hit_recursion_error(self):
        node: dict = {"type": "con", "pid": 2099, "app_id": "deep", "focused": False, "visible": True}
        for _ in range(150):
            node = {"type": "con", "nodes": [node]}
        out = []
        _walk_sway_tree(node, workspace_name="1", workspace_visible=True, out=out)
        self.assertEqual(out, [])


class NiriAdapterTests(unittest.TestCase):
    def test_niri_ndjson_protocol(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
            sock_path = Path(tmp) / "niri.sock"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock_path))
            srv.listen(8)
            stop = threading.Event()
            stream_conns = []

            def serve():
                srv.settimeout(0.1)
                while not stop.is_set():
                    try:
                        conn, _ = srv.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    line = conn.recv(4096).decode("utf-8").strip()
                    if line == '"EventStream"':
                        conn.sendall(b'{"Ok":"Handled"}\n')
                        stream_conns.append(conn)
                    elif line == '"Windows"':
                        resp = {
                            "Ok": {
                                "Windows": [
                                    {"id": 1, "pid": 3001, "app_id": "Alacritty", "workspace_id": 10, "is_focused": True},
                                    {"id": 2, "pid": 3002, "app_id": "chromium", "workspace_id": 20, "is_focused": False},
                                ]
                            }
                        }
                        conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                        conn.close()
                    elif line == '"Workspaces"':
                        resp = {
                            "Ok": {
                                "Workspaces": [
                                    {"id": 10, "is_active": True, "is_focused": True},
                                    {"id": 20, "is_active": False, "is_focused": False},
                                ]
                            }
                        }
                        conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                        conn.close()
                    else:
                        conn.close()

            th = threading.Thread(target=serve, daemon=True)
            th.start()
            try:
                fake_proc = Path(tmp) / "proc"
                uid = os.getuid()
                _write_fake_proc_uids(fake_proc, {3001: uid, 3002: uid})
                adapter = NiriAdapter(expected_uid=uid, socket_path=str(sock_path), proc_root=str(fake_proc))
                self.assertTrue(adapter.connect())
                snap = adapter.snapshot()
                self.assertIsNotNone(snap)
                self.assertTrue(snap.has_visibility)
                by_pid = {w.pid: w for w in snap.windows}
                self.assertTrue(by_pid[3001].focused and by_pid[3001].visible)
                self.assertEqual(by_pid[3001].app_id, "alacritty")
                self.assertFalse(by_pid[3002].visible)

                stream_conns[0].sendall(b'{"WindowFocusChanged":{"id":2}}\n')
                self.assertTrue(adapter.poll_events(timeout=0.5))
                adapter.close()
            finally:
                stop.set()
                for c in stream_conns:
                    c.close()
                srv.close()
                th.join(timeout=1.0)

    def test_codex_r6_20_hyprland_and_niri_incomplete_visibility_never_demote(self):
        """R6-20: Missing/empty Hyprland monitors or Niri workspaces sets has_visibility=False and never demotes."""
        from aurora_qos.enforcer import TIER_HIDDEN, TIER_NEUTRAL, classify_apps

        with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
            fake_proc = Path(tmp) / "proc"
            uid = os.getuid()
            _write_fake_proc_uids(fake_proc, {4101: uid, 4102: uid})

            # 1. Hyprland with valid clients + missing/empty monitors response -> has_visibility=False!
            hypr = HyprlandAdapter(expected_uid=uid, proc_root=str(fake_proc))
            hypr._evt_sock = object()  # satisfy connected check
            hypr.compositor_pid = 500
            hypr_clients = [
                {"address": "0x1", "pid": 4101, "class": "Alacritty", "workspace": {"id": 1, "name": "1"}, "mapped": True, "hidden": False},
                {"address": "0x2", "pid": 4102, "class": "Firefox", "workspace": {"id": 1, "name": "1"}, "mapped": True, "hidden": False},
            ]
            for bad_monitors in (None, [], [{"activeWorkspace": {}}]):
                with mock.patch.object(
                    hypr,
                    "_query_json",
                    side_effect=[hypr_clients, {"address": "0x1"}, bad_monitors],
                ):
                    snap = hypr.snapshot()
                self.assertIsNotNone(snap)
                self.assertFalse(snap.has_visibility)
                cls = classify_apps(snap)
                self.assertEqual(cls.pid_tiers[4102], TIER_NEUTRAL)
                self.assertNotEqual(cls.pid_tiers[4102], TIER_HIDDEN)

            # 2. Niri with valid windows + missing/empty workspaces response -> has_visibility=False!
            niri = NiriAdapter(expected_uid=uid, proc_root=str(fake_proc))
            niri._evt_sock = object()
            niri.compositor_pid = 501
            niri_windows = [
                {"id": 1, "pid": 4101, "app_id": "Alacritty", "workspace_id": 10, "is_focused": True},
                {"id": 2, "pid": 4102, "app_id": "Firefox", "workspace_id": 10, "is_focused": False},
            ]
            for bad_ws in (None, [], [{"id": 10, "is_active": False, "is_focused": False}]):
                with mock.patch.object(
                    niri,
                    "_query",
                    side_effect=[niri_windows, bad_ws],
                ):
                    snap = niri.snapshot()
                self.assertIsNotNone(snap)
                self.assertFalse(snap.has_visibility)
                cls = classify_apps(snap)
                self.assertEqual(cls.pid_tiers[4102], TIER_NEUTRAL)
                self.assertNotEqual(cls.pid_tiers[4102], TIER_HIDDEN)

    def test_codex_r7_21_mixed_validity_workspaces_and_malformed_window_membership_never_demote(self):
        """R7-21: Mixed-validity Hyprland monitors / Niri workspaces & malformed window workspaces never demote."""
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            fake_proc = Path(tmp) / "proc"
            uid = os.getuid()
            for pid in (4201, 4202, 4203):
                pdir = fake_proc / str(pid)
                pdir.mkdir(parents=True)
                (pdir / "status").write_text(f"Name:\tapp\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n", encoding="utf-8")

            # 1. Hyprland: Monitor 1 valid (ws 1), Monitor 2 has empty activeWorkspace -> has_visibility=False!
            hypr = HyprlandAdapter(expected_uid=uid, proc_root=str(fake_proc))
            hypr._evt_sock = object()
            hypr.compositor_pid = 500
            hypr_clients = [
                {"address": "0x1", "pid": 4201, "class": "Alacritty", "workspace": {"id": 1, "name": "1"}, "mapped": True, "hidden": False},
                {"address": "0x2", "pid": 4202, "class": "Firefox", "workspace": {"id": 2, "name": "2"}, "mapped": True, "hidden": False},
            ]
            mixed_monitors = [
                {"id": 0, "activeWorkspace": {"id": 1, "name": "1"}},
                {"id": 1, "activeWorkspace": {}},
            ]
            with mock.patch.object(hypr, "_query_json", side_effect=[hypr_clients, {"address": "0x1"}, mixed_monitors]):
                snap = hypr.snapshot()
            self.assertIsNotNone(snap)
            self.assertFalse(snap.has_visibility)
            cls = classify_apps(snap)
            self.assertEqual(cls.pid_tiers[4202], TIER_NEUTRAL)
            self.assertNotEqual(cls.pid_tiers[4202], TIER_HIDDEN)

            # 2. Hyprland: Valid monitors, but window 4203 has missing/malformed workspace -> stays visible (not Tier 3)!
            valid_monitors = [{"id": 0, "activeWorkspace": {"id": 1, "name": "1"}, "specialWorkspace": {"id": 0}}]
            clients_bad_ws = [
                {"address": "0x1", "pid": 4201, "class": "Alacritty", "workspace": {"id": 1, "name": "1"}, "mapped": True, "hidden": False},
                {"address": "0x2", "pid": 4202, "class": "Firefox", "workspace": {"id": 2, "name": "2"}, "mapped": True, "hidden": False},
                {"address": "0x3", "pid": 4203, "class": "Code", "workspace": {}, "mapped": True, "hidden": False},
            ]
            with mock.patch.object(hypr, "_query_json", side_effect=[clients_bad_ws, {"address": "0x1"}, valid_monitors]):
                snap2 = hypr.snapshot()
            self.assertIsNotNone(snap2)
            self.assertTrue(snap2.has_visibility)
            cls2 = classify_apps(snap2)
            self.assertEqual(cls2.pid_tiers[4202], TIER_HIDDEN)
            self.assertEqual(cls2.pid_tiers[4203], TIER_NEUTRAL)

            # 3. Niri: Workspace 1 active, Workspace 2 missing is_active boolean -> has_visibility=False!
            niri = NiriAdapter(expected_uid=uid, proc_root=str(fake_proc))
            niri._evt_sock = object()
            niri.compositor_pid = 501
            niri_windows = [
                {"id": 1, "pid": 4201, "app_id": "Alacritty", "workspace_id": 1, "is_focused": True},
                {"id": 2, "pid": 4202, "app_id": "Firefox", "workspace_id": 2, "is_focused": False},
            ]
            mixed_ws = [
                {"id": 1, "is_active": True, "is_focused": True},
                {"id": 2},
            ]
            with mock.patch.object(niri, "_query", side_effect=[niri_windows, mixed_ws]):
                nsnap = niri.snapshot()
            self.assertIsNotNone(nsnap)
            self.assertFalse(nsnap.has_visibility)
            ncls = classify_apps(nsnap)
            self.assertEqual(ncls.pid_tiers[4202], TIER_NEUTRAL)
            self.assertNotEqual(ncls.pid_tiers[4202], TIER_HIDDEN)

            # 4. Niri: Valid workspaces, but window 4203 has missing/unknown workspace_id -> stays visible!
            valid_ws = [
                {"id": 1, "is_active": True, "is_focused": True},
                {"id": 2, "is_active": False, "is_focused": False},
            ]
            niri_windows_bad = [
                {"id": 1, "pid": 4201, "app_id": "Alacritty", "workspace_id": 1, "is_focused": True},
                {"id": 2, "pid": 4202, "app_id": "Firefox", "workspace_id": 2, "is_focused": False},
                {"id": 3, "pid": 4203, "app_id": "Code", "workspace_id": None, "is_focused": False},
            ]
            with mock.patch.object(niri, "_query", side_effect=[niri_windows_bad, valid_ws]):
                nsnap2 = niri.snapshot()
            self.assertIsNotNone(nsnap2)
            self.assertTrue(nsnap2.has_visibility)
            ncls2 = classify_apps(nsnap2)
            self.assertEqual(ncls2.pid_tiers[4202], TIER_HIDDEN)
            self.assertEqual(ncls2.pid_tiers[4203], TIER_NEUTRAL)


class KWinGnomeFallbackTests(unittest.TestCase):
    def test_kwin_payload_parsing_and_script_verification(self):
        payload = json.dumps({
            "windows": [
                {"id": "w1", "pid": 4001, "app_id": "konsole", "focused": True, "visible": True, "pinned": False},
                {"id": "w2", "pid": 4002, "app_id": "firefox", "focused": False, "visible": False, "pinned": False},
            ]
        })
        snap = parse_kwin_payload(payload, compositor_pid=500)
        self.assertIsNotNone(snap)
        self.assertEqual(snap.adapter, "kwin")
        self.assertTrue(snap.has_visibility)
        self.assertEqual(snap.focused_pid, 4001)
        by_pid = {w.pid: w for w in snap.windows}
        self.assertTrue(by_pid[4001].focused)
        self.assertFalse(by_pid[4002].visible)

        with tempfile.TemporaryDirectory() as tmp:
            js = Path(tmp) / "observer.js"
            js.write_text("// ok\n", encoding="utf-8")
            os.chmod(js, 0o644)
            self.assertTrue(verify_kwin_script_path(str(js), require_root=False))
            os.chmod(js, 0o664)
            self.assertFalse(verify_kwin_script_path(str(js), require_root=False))

            # Symlink to untrusted location is rejected; symlink to trusted NixOS store prefix is accepted!
            nix_dir = Path(tmp) / "nix_store"
            nix_dir.mkdir()
            nix_js = nix_dir / "kwin-observer.js"
            nix_js.write_text("// nix\n", encoding="utf-8")
            os.chmod(nix_js, 0o444)
            link_path = Path(tmp) / "link.js"
            os.symlink(str(nix_js), link_path)
            # Default prefix is /nix/store/ -> rejected for temp path.
            self.assertFalse(verify_kwin_script_path(str(link_path), require_root=False))
            # Trusted prefix matching resolved path -> accepted!
            self.assertTrue(
                verify_kwin_script_path(
                    str(link_path),
                    require_root=False,
                    trusted_symlink_prefixes=(str(nix_dir.resolve()) + os.sep,),
                )
            )
            # Writable target behind trusted symlink -> rejected!
            os.chmod(nix_js, 0o664)
            self.assertFalse(
                verify_kwin_script_path(
                    str(link_path),
                    require_root=False,
                    trusted_symlink_prefixes=(str(nix_dir.resolve()) + os.sep,),
                )
            )

        js_src = (ROOT / "power" / "kwin" / "aurora-qos-observer.js").read_text(encoding="utf-8")
        self.assertIn("minimizedChanged", js_src)
        self.assertIn("desktopsChanged", js_src)

        # Deeply nested JSON returns None cleanly instead of RecursionError.
        self.assertIsNone(parse_kwin_payload("[" * 2000 + "]" * 2000))

    def test_kwin_pure_stdlib_dbus_observer_owns_name_and_validates_kwin_sender(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
            bus_path = Path(tmp) / "bus"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(bus_path))
            srv.listen(2)

            kwin_owner = ":1.12"
            spoof_sender = ":1.99"
            replies_seen: list[dict] = []
            valid_payload = json.dumps({
                "windows": [
                    {"id": "w1", "pid": 4100, "app_id": "konsole", "focused": True, "visible": True},
                ]
            })
            spoof_payload = json.dumps({
                "windows": [
                    {"id": "w9", "pid": 9999, "app_id": "evil", "focused": True, "visible": True},
                ]
            })

            def mock_broker():
                conn, _ = srv.accept()
                with conn:
                    conn.settimeout(2.0)
                    # SASL EXTERNAL handshake (read byte-by-byte so pipelined D-Bus messages stay intact)
                    def read_line():
                        b = bytearray()
                        while not b.endswith(b"\r\n"):
                            ch = conn.recv(1)
                            assert ch
                            b.extend(ch)
                        return bytes(b)

                    auth = read_line()
                    assert auth.startswith(b"\x00AUTH EXTERNAL ")
                    conn.sendall(b"OK 0123456789abcdef0123456789abcdef\r\n")
                    begin = read_line()
                    assert begin == b"BEGIN\r\n"

                    # Handle Hello, RequestName, AddMatch, GetNameOwner
                    for _ in range(4):
                        msg = read_dbus_message(conn)
                        member = msg["headers"].get(DBUS_HDR_MEMBER)
                        serial = msg["serial"]
                        body = bytearray()
                        if member == "Hello":
                            _marshal_string(body, ":1.50")
                            sig = "s"
                        elif member == "RequestName":
                            body.extend(struct.pack("<I", 1))
                            sig = "u"
                        elif member == "AddMatch":
                            sig = ""
                        elif member == "GetNameOwner":
                            _marshal_string(body, kwin_owner)
                            sig = "s"
                        else:
                            raise AssertionError(f"unexpected call {member}")
                        fields = [(DBUS_HDR_REPLY_SERIAL, "u", serial), (DBUS_HDR_DESTINATION, "s", ":1.50")]
                        if sig:
                            fields.append((DBUS_HDR_SIGNATURE, "g", sig))
                        conn.sendall(pack_dbus_message(DBUS_MSG_METHOD_RETURN, serial + 100, fields, body=bytes(body)))

                    # 1. Deliver spoofed Snapshot call from :1.99 -> must get AccessDenied ERROR!
                    b_spoof = bytearray()
                    _marshal_string(b_spoof, spoof_payload)
                    conn.sendall(
                        pack_dbus_message(
                            DBUS_MSG_METHOD_CALL,
                            501,
                            [
                                (DBUS_HDR_PATH, "o", KWIN_OBSERVER_PATH),
                                (DBUS_HDR_INTERFACE, "s", KWIN_OBSERVER_IFACE),
                                (DBUS_HDR_MEMBER, "s", "Snapshot"),
                                (DBUS_HDR_DESTINATION, "s", ":1.50"),
                                (DBUS_HDR_SENDER, "s", spoof_sender),
                                (DBUS_HDR_SIGNATURE, "g", "s"),
                            ],
                            body=bytes(b_spoof),
                        )
                    )
                    replies_seen.append(read_dbus_message(conn))

                    # 2. Deliver authentic Snapshot call from org.kde.KWin (:1.12) -> must get METHOD_RETURN!
                    b_valid = bytearray()
                    _marshal_string(b_valid, valid_payload)
                    conn.sendall(
                        pack_dbus_message(
                            DBUS_MSG_METHOD_CALL,
                            502,
                            [
                                (DBUS_HDR_PATH, "o", KWIN_OBSERVER_PATH),
                                (DBUS_HDR_INTERFACE, "s", KWIN_OBSERVER_IFACE),
                                (DBUS_HDR_MEMBER, "s", "Snapshot"),
                                (DBUS_HDR_DESTINATION, "s", ":1.50"),
                                (DBUS_HDR_SENDER, "s", kwin_owner),
                                (DBUS_HDR_SIGNATURE, "g", "s"),
                            ],
                            body=bytes(b_valid),
                        )
                    )
                    replies_seen.append(read_dbus_message(conn))

            th = threading.Thread(target=mock_broker, daemon=True)
            th.start()
            try:
                obs = DbusKWinObserver(str(bus_path), uid=os.getuid(), timeout=2.0)
                self.assertTrue(obs.connect())
                self.assertEqual(obs.unique_name, ":1.50")
                self.assertEqual(obs.kwin_owner, kwin_owner)

                # First message is spoofed -> ignored (returns None).
                self.assertIsNone(obs.recv_once())
                # Second message is from real org.kde.KWin -> accepted!
                got = obs.recv_once()
                self.assertEqual(got, valid_payload)
                obs.close()
            finally:
                th.join(timeout=2.0)
                srv.close()

            self.assertEqual(len(replies_seen), 2)
            self.assertEqual(replies_seen[0]["type"], DBUS_MSG_ERROR)
            self.assertEqual(replies_seen[0]["headers"].get(DBUS_HDR_ERROR_NAME), "org.freedesktop.DBus.Error.AccessDenied")
            self.assertEqual(replies_seen[1]["type"], DBUS_MSG_METHOD_RETURN)
            self.assertEqual(replies_seen[1]["headers"].get(DBUS_HDR_REPLY_SERIAL), 502)

    def test_kwin_observer_rejects_spoofed_name_owner_changed_and_handles_name_lost(self):
        obs = DbusKWinObserver("/tmp/unused-bus")
        obs.kwin_owner = ":1.12"

        # 1. Spoofed unicast NameOwnerChanged from a non-bus peer (:1.99) MUST be ignored!
        spoof_noc_body = bytearray()
        _marshal_string(spoof_noc_body, KWIN_BUS_NAME)
        _marshal_string(spoof_noc_body, ":1.12")
        _marshal_string(spoof_noc_body, ":1.99")
        obs.handle_message({
            "type": DBUS_MSG_SIGNAL,
            "flags": 0,
            "serial": 1,
            "endian": "<",
            "headers": {
                DBUS_HDR_SENDER: ":1.99",
                DBUS_HDR_INTERFACE: "org.freedesktop.DBus",
                DBUS_HDR_MEMBER: "NameOwnerChanged",
            },
            "body": bytes(spoof_noc_body),
        })
        self.assertEqual(obs.kwin_owner, ":1.12")

        # Subsequent Snapshot from :1.99 is STILL rejected!
        snap_body = bytearray()
        _marshal_string(snap_body, '{"windows":[]}')
        self.assertIsNone(
            obs.handle_message({
                "type": DBUS_MSG_METHOD_CALL,
                "flags": 0x01,  # NO_REPLY_EXPECTED
                "serial": 2,
                "endian": "<",
                "headers": {
                    DBUS_HDR_SENDER: ":1.99",
                    DBUS_HDR_PATH: KWIN_OBSERVER_PATH,
                    DBUS_HDR_INTERFACE: KWIN_OBSERVER_IFACE,
                    DBUS_HDR_MEMBER: "Snapshot",
                    DBUS_HDR_SIGNATURE: "s",
                },
                "body": bytes(snap_body),
            })
        )

        # 2. Authentic NameOwnerChanged from org.freedesktop.DBus updates kwin_owner.
        real_noc_body = bytearray()
        _marshal_string(real_noc_body, KWIN_BUS_NAME)
        _marshal_string(real_noc_body, ":1.12")
        _marshal_string(real_noc_body, ":1.44")
        obs.handle_message({
            "type": DBUS_MSG_SIGNAL,
            "flags": 0,
            "serial": 3,
            "endian": "<",
            "headers": {
                DBUS_HDR_SENDER: "org.freedesktop.DBus",
                DBUS_HDR_INTERFACE: "org.freedesktop.DBus",
                DBUS_HDR_MEMBER: "NameOwnerChanged",
            },
            "body": bytes(real_noc_body),
        })
        self.assertEqual(obs.kwin_owner, ":1.44")

        # 3. Spoofed NameLost from non-bus peer is ignored.
        nl_body = bytearray()
        _marshal_string(nl_body, KWIN_OBSERVER_BUS_NAME)
        obs.handle_message({
            "type": DBUS_MSG_SIGNAL,
            "flags": 0,
            "serial": 4,
            "endian": "<",
            "headers": {
                DBUS_HDR_SENDER: ":1.99",
                DBUS_HDR_INTERFACE: "org.freedesktop.DBus",
                DBUS_HDR_MEMBER: "NameLost",
            },
            "body": bytes(nl_body),
        })
        self.assertFalse(obs.name_lost)

        # 4. Authentic NameLost from org.freedesktop.DBus closes observer and raises ConnectionError.
        with self.assertRaises(ConnectionError):
            obs.handle_message({
                "type": DBUS_MSG_SIGNAL,
                "flags": 0,
                "serial": 5,
                "endian": "<",
                "headers": {
                    DBUS_HDR_SENDER: "org.freedesktop.DBus",
                    DBUS_HDR_INTERFACE: "org.freedesktop.DBus",
                    DBUS_HDR_MEMBER: "NameLost",
                },
                "body": bytes(nl_body),
            })
        self.assertTrue(obs.name_lost)

    def test_kwin_cold_start_grace_prevents_reconnect_loop_when_snapshot_delayed(self):
        from aurora_qos.config import QosConfig
        from aurora_qos.daemon import QosDaemon, UserSession
        from aurora_qos.power import PowerMonitor, PowerState

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            js = base / "observer.js"
            js.write_text("// ok\n", encoding="utf-8")
            os.chmod(js, 0o644)
            fake_proc = base / "proc"
            uid = os.getuid()
            _write_fake_proc_uids(fake_proc, {4200: uid})

            now = [100.0]
            r_fd, w_fd = os.pipe()
            os.write(w_fd, b'{"ready": true, "kwin_owner": ":1.12"}\n')
            load_calls = [0]

            def fake_run(cmd, **_kwargs):
                if "loadScript" in cmd:
                    load_calls[0] += 1
                    return subprocess.CompletedProcess(cmd, 0, stdout="i 7\n", stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            class FakeProc:
                def __init__(self, rfd):
                    self.stdout = os.fdopen(rfd, "rb", buffering=0)
                    self._dead = False

                def poll(self):
                    return 0 if self._dead else None

                def terminate(self):
                    self._dead = True

                def wait(self, timeout=None):
                    return 0

            adapter = KWinAdapter(
                uid,
                os.getgid(),
                str(base),
                script_path=str(js),
                require_root_script=False,
                proc_root=str(fake_proc),
                startup_grace=3.0,
                clock=lambda: now[0],
                run_fn=fake_run,
                popen_fn=lambda *a, **kw: FakeProc(r_fd),
            )
            self.assertTrue(adapter.connect())
            self.assertEqual(load_calls[0], 1)
            self.assertTrue(adapter.is_waiting_for_initial_snapshot())

            selected = [0]

            def fake_select(_cfg, _sess):
                selected[0] += 1
                return adapter

            session = UserSession(uid=uid, gid=os.getgid(), runtime_dir=str(base), app_slice_dir=None, background_slice_dir=None)
            daemon = QosDaemon(
                QosConfig(compositor_rt="off"),
                state_path=str(base / "state.json"),
                status_path=str(base / "status.json"),
                cpu_root=str(base / "no-cpu"),
                proc_root=str(fake_proc),
                cgroup_root=str(base / "cg"),
                power_monitor=PowerMonitor(profile_reader=lambda: "balanced", ac_reader=lambda: True),
                session_discoverer=lambda: session,
                adapter_selector=fake_select,
                persist_state=False,
                clock=lambda: now[0],
            )
            try:
                # 0.5 s after connect (> old 0.2 s wait, < 3.0 s grace): MUST stay connected without closing/reloading!
                now[0] = 100.5
                self.assertFalse(daemon.step())
                self.assertIs(daemon.adapter, adapter)
                self.assertEqual(selected[0], 1)
                self.assertEqual(load_calls[0], 1)

                # Delayed initial snapshot arrives at +0.8 s -> processed cleanly on next step!
                snap_payload = json.dumps({
                    "windows": [{"id": "w1", "pid": 4200, "app_id": "konsole", "focused": True, "visible": True}]
                })
                os.write(w_fd, (json.dumps({"snapshot": snap_payload}) + "\n").encode("utf-8"))
                now[0] = 100.8
                self.assertTrue(daemon.step())
                self.assertFalse(adapter.is_waiting_for_initial_snapshot())
                self.assertEqual(selected[0], 1)
            finally:
                try:
                    os.close(w_fd)
                except OSError:
                    pass
                daemon.shutdown()

    def test_kwin_graceful_fallback_when_scripting_unavailable(self):
        with tempfile.TemporaryDirectory() as tmp:
            js = Path(tmp) / "observer.js"
            js.write_text("// ok\n", encoding="utf-8")
            os.chmod(js, 0o644)

            def fake_run(cmd, **_kwargs):
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="ServiceUnknown")

            class FakeProc:
                def __init__(self):
                    self.r, self.w = os.pipe()
                    os.write(self.w, b'{"ready": true, "kwin_owner": ":1.12"}\n')
                    self.stdout = os.fdopen(self.r, "rb", buffering=0)

                def poll(self):
                    return None

                def terminate(self):
                    os.close(self.w)

                def wait(self, timeout=None):
                    return 0

            adapter = KWinAdapter(
                os.getuid(),
                os.getgid(),
                tmp,
                script_path=str(js),
                require_root_script=False,
                run_fn=fake_run,
                popen_fn=lambda *a, **kw: FakeProc(),
            )
            self.assertFalse(adapter.connect())

    def test_codex_22_kwin_addmatch_error_readiness_freshness_and_owner_verification(self):
        """#22: Verify AddMatch reply, require observer readiness, invalidate stale snapshots & lost owner/script."""
        from aurora_qos.config import QosConfig
        from aurora_qos.daemon import QosDaemon, UserSession
        from aurora_qos.power import PowerMonitor

        # 1. DbusKWinObserver.connect() MUST fail and close if AddMatch replies with DBUS_MSG_ERROR!
        with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
            bus_path = Path(tmp) / "bus"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(bus_path))
            srv.listen(2)

            def broker_addmatch_fail():
                conn, _ = srv.accept()
                with conn:
                    conn.settimeout(2.0)

                    def read_line():
                        b = bytearray()
                        while not b.endswith(b"\r\n"):
                            ch = conn.recv(1)
                            assert ch
                            b.extend(ch)
                        return bytes(b)

                    assert read_line().startswith(b"\x00AUTH EXTERNAL ")
                    conn.sendall(b"OK 0123456789abcdef0123456789abcdef\r\n")
                    assert read_line() == b"BEGIN\r\n"

                    for _ in range(3):
                        msg = read_dbus_message(conn)
                        member = msg["headers"].get(DBUS_HDR_MEMBER)
                        serial = msg["serial"]
                        body = bytearray()
                        if member == "Hello":
                            _marshal_string(body, ":1.50")
                            fields = [(DBUS_HDR_REPLY_SERIAL, "u", serial), (DBUS_HDR_SIGNATURE, "g", "s")]
                            conn.sendall(pack_dbus_message(DBUS_MSG_METHOD_RETURN, serial + 10, fields, body=bytes(body)))
                        elif member == "RequestName":
                            body.extend(struct.pack("<I", 1))
                            fields = [(DBUS_HDR_REPLY_SERIAL, "u", serial), (DBUS_HDR_SIGNATURE, "g", "u")]
                            conn.sendall(pack_dbus_message(DBUS_MSG_METHOD_RETURN, serial + 10, fields, body=bytes(body)))
                        elif member == "AddMatch":
                            fields = [
                                (DBUS_HDR_ERROR_NAME, "s", "org.freedesktop.DBus.Error.MatchRuleInvalid"),
                                (DBUS_HDR_REPLY_SERIAL, "u", serial),
                            ]
                            conn.sendall(pack_dbus_message(DBUS_MSG_ERROR, serial + 10, fields))

            th = threading.Thread(target=broker_addmatch_fail, daemon=True)
            th.start()
            try:
                obs = DbusKWinObserver(str(bus_path), uid=os.getuid(), timeout=2.0)
                self.assertFalse(obs.connect())
                self.assertIsNone(obs.fileno())
            finally:
                th.join(timeout=2.0)
                srv.close()

        # 2. KWinAdapter.connect() MUST fail if helper stays alive without sending readiness handshake!
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            js = base / "observer.js"
            js.write_text("// ok\n", encoding="utf-8")
            os.chmod(js, 0o644)

            class HungHelperProc:
                def __init__(self):
                    self.r, self.w = os.pipe()
                    self.stdout = os.fdopen(self.r, "rb", buffering=0)
                    self._dead = False

                def poll(self):
                    return 0 if self._dead else None

                def terminate(self):
                    self._dead = True
                    try:
                        os.close(self.w)
                    except OSError:
                        pass

                def wait(self, timeout=None):
                    return 0

            adapter_hung = KWinAdapter(
                os.getuid(),
                os.getgid(),
                str(base),
                script_path=str(js),
                require_root_script=False,
                run_fn=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, stdout="i 1\n", stderr=""),
                popen_fn=lambda *a, **kw: HungHelperProc(),
            )
            with mock.patch.object(adapter_hung, "_wait_observer_ready", return_value=False):
                self.assertFalse(adapter_hung.connect())

        # 3. Stale snapshot timeout + independent owner/script liveness check invalidate _latest and trigger restore!
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            js = base / "observer.js"
            js.write_text("// ok\n", encoding="utf-8")
            os.chmod(js, 0o644)
            fake_proc = base / "proc"
            uid = os.getuid()
            _write_fake_proc_uids(fake_proc, {4301: uid})

            now = [100.0]
            r_fd, w_fd = os.pipe()
            os.write(w_fd, b'{"ready": true, "kwin_owner": ":1.12"}\n')
            owner_reply = ['s ":1.12"\n']
            loaded_reply = ["b true\n"]

            def fake_run(cmd, **_kwargs):
                if "loadScript" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout="i 9\n", stderr="")
                if "GetNameOwner" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout=owner_reply[0], stderr="")
                if "isScriptLoaded" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout=loaded_reply[0], stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            class LiveProc:
                def __init__(self, rfd):
                    self.stdout = os.fdopen(rfd, "rb", buffering=0)
                    self._dead = False

                def poll(self):
                    return 0 if self._dead else None

                def terminate(self):
                    self._dead = True

                def wait(self, timeout=None):
                    return 0

            adapter = KWinAdapter(
                uid,
                os.getgid(),
                str(base),
                script_path=str(js),
                require_root_script=False,
                proc_root=str(fake_proc),
                startup_grace=3.0,
                snapshot_max_age=20.0,
                owner_check_interval=10.0,
                clock=lambda: now[0],
                run_fn=fake_run,
                popen_fn=lambda *a, **kw: LiveProc(r_fd),
            )
            try:
                self.assertTrue(adapter.connect())
                snap_json = json.dumps({
                    "windows": [{"id": "w1", "pid": 4301, "app_id": "firefox", "focused": False, "visible": False}]
                })
                os.write(w_fd, (json.dumps({"snapshot": snap_json}) + "\n").encode("utf-8"))
                now[0] = 101.0
                self.assertIsNotNone(adapter.snapshot())

                # Heartbeat arrives at t=111.0 (and owner/script still valid at t=111.0) -> remains fresh!
                os.write(w_fd, (json.dumps({"snapshot": snap_json}) + "\n").encode("utf-8"))
                now[0] = 111.0
                self.assertIsNotNone(adapter.snapshot())

                # No heartbeat/event arrives for >= snapshot_max_age (20s) while helper stays alive -> stale invalidated!
                now[0] = 132.0
                self.assertIsNone(adapter.snapshot())
                self.assertIsNone(adapter.fileno())
            finally:
                try:
                    os.close(w_fd)
                except OSError:
                    pass
                adapter.close()

            # 4. Silently unloaded JS script detected by independent isScriptLoaded check even before max_age!
            r_fd2, w_fd2 = os.pipe()
            os.write(w_fd2, b'{"ready": true, "kwin_owner": ":1.12"}\n')
            now[0] = 200.0
            adapter2 = KWinAdapter(
                uid,
                os.getgid(),
                str(base),
                script_path=str(js),
                require_root_script=False,
                proc_root=str(fake_proc),
                startup_grace=3.0,
                snapshot_max_age=30.0,
                owner_check_interval=10.0,
                clock=lambda: now[0],
                run_fn=fake_run,
                popen_fn=lambda *a, **kw: LiveProc(r_fd2),
            )
            try:
                self.assertTrue(adapter2.connect())
                os.write(w_fd2, (json.dumps({"snapshot": snap_json}) + "\n").encode("utf-8"))
                now[0] = 201.0
                self.assertIsNotNone(adapter2.snapshot())
                loaded_reply[0] = "b false\n"
                now[0] = 212.0  # > owner_check_interval (10s), < snapshot_max_age (30s)
                self.assertIsNone(adapter2.snapshot())
            finally:
                try:
                    os.close(w_fd2)
                except OSError:
                    pass
                adapter2.close()

    def test_codex_23_kwin_init_snapshot_timeout_backoff_uses_fallback_and_enforces_bg_slice(self):
        """#23: Snapshot timeout enters backoff, uses fallback adapter, and background.slice stays enforced."""
        from aurora_qos.config import QosConfig
        from aurora_qos.daemon import QosDaemon, UserSession
        from aurora_qos.power import PowerMonitor
        from aurora_qos.topology import CpuCluster, CpuTopology, compute_ecore_uclamp_max

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            js = base / "observer.js"
            js.write_text("// ok\n", encoding="utf-8")
            os.chmod(js, 0o644)
            fake_proc = base / "proc"
            fake_cg = base / "cg"
            uid = os.getuid()
            gid = os.getgid()

            bg_rel = f"/user.slice/user-{uid}.slice/user@{uid}.service/background.slice"
            bg_dir = fake_cg / bg_rel.lstrip("/")
            bg_dir.mkdir(parents=True)
            (bg_dir / "cpu.uclamp.max").write_text("max\n", encoding="utf-8")
            (bg_dir / "cgroup.procs").write_text("5501\n", encoding="utf-8")
            (bg_dir / "cgroup.threads").write_text("5501\n", encoding="utf-8")
            _write_fake_proc_uids(fake_proc, {5501: uid})
            (fake_proc / "5501" / "comm").write_text("baloo_file\n", encoding="utf-8")
            (fake_proc / "5501" / "cmdline").write_bytes(b"baloo_file\x00")
            (fake_proc / "5501" / "cgroup").write_text(f"0::{bg_rel}\n", encoding="utf-8")

            app_slice = fake_cg / f"user.slice/user-{uid}.slice/user@{uid}.service/app.slice"
            app_slice.mkdir(parents=True)

            now = [100.0]
            kwin_load_calls = [0]
            open_w_fds: list[int] = []

            def fake_run(cmd, **_kwargs):
                if "loadScript" in cmd:
                    kwin_load_calls[0] += 1
                    return subprocess.CompletedProcess(cmd, 0, stdout="i 5\n", stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            class SilentHelperProc:
                def __init__(self):
                    rfd, wfd = os.pipe()
                    open_w_fds.append(wfd)
                    os.write(wfd, b'{"ready": true, "kwin_owner": ":1.12"}\n')
                    self.stdout = os.fdopen(rfd, "rb", buffering=0)
                    self._dead = False

                def poll(self):
                    return 0 if self._dead else None

                def terminate(self):
                    self._dead = True

                def wait(self, timeout=None):
                    return 0

            def build_kwin(_cfg, _sess):
                a = KWinAdapter(
                    uid,
                    gid,
                    str(base),
                    script_path=str(js),
                    require_root_script=False,
                    proc_root=str(fake_proc),
                    startup_grace=3.0,
                    clock=lambda: now[0],
                    run_fn=fake_run,
                    popen_fn=lambda *a, **kw: SilentHelperProc(),
                )
                self.assertTrue(a.connect())
                return a

            session = UserSession(
                uid=uid,
                gid=gid,
                runtime_dir=str(base),
                app_slice_dir=str(app_slice),
                background_slice_dir=str(bg_dir),
            )
            ecap = 520
            topo = CpuTopology(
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
            from aurora_qos.syscalls import SCHED_NORMAL, SchedAttr, SyscallOps

            class _SimpleSyscalls(SyscallOps):
                uclamp_supported = True

                def sched_getattr(self, tid: int) -> SchedAttr:
                    a = SchedAttr()
                    a.sched_policy = SCHED_NORMAL
                    return a

                def sched_setattr(self, tid: int, attr: SchedAttr) -> None:
                    pass

                def ioprio_get(self, tid: int, who: int = 1) -> int:
                    return 0

                def ioprio_set(self, tid: int, ioprio: int, who: int = 1) -> None:
                    pass

            daemon = QosDaemon(
                QosConfig(compositor_rt="off", adapter="kwin", background_slice_ecore_cap="auto"),
                state_path=str(base / "state.json"),
                status_path=str(base / "status.json"),
                cpu_root=str(base / "no-cpu"),
                proc_root=str(fake_proc),
                cgroup_root=str(fake_cg),
                syscalls=_SimpleSyscalls(),
                power_monitor=PowerMonitor(profile_reader=lambda: "balanced", ac_reader=lambda: False),
                session_discoverer=lambda: session,
                adapter_selector=build_kwin,
                persist_state=False,
                adapter_init_backoff_seconds=30.0,
                clock=lambda: now[0],
            )
            daemon.topology = topo
            daemon.enforcer.topology = topo
            try:
                # 1. During KWin cold-start grace (no snapshot yet): background.slice MUST ALREADY be capped!
                self.assertFalse(daemon.step())
                self.assertEqual(daemon.adapter.name, "kwin")
                self.assertEqual(kwin_load_calls[0], 1)
                self.assertNotEqual((bg_dir / "cpu.uclamp.max").read_text().strip(), "max")

                # 2. Startup grace expires (t=104.0) with no snapshot -> backoff activates, switches to fallback!
                now[0] = 104.0
                self.assertFalse(daemon.step())
                self.assertEqual(daemon.adapter.name, "fallback")
                self.assertNotEqual((bg_dir / "cpu.uclamp.max").read_text().strip(), "max")

                # 3. During backoff (t=110.0, t=120.0 > rediscover 5s): fallback runs and KWin is NOT reloaded!
                now[0] = 110.0
                self.assertTrue(daemon.step())
                self.assertEqual(daemon.adapter.name, "fallback")
                self.assertEqual(kwin_load_calls[0], 1)

                now[0] = 120.0
                self.assertTrue(daemon.step())
                self.assertEqual(daemon.adapter.name, "fallback")
                self.assertEqual(kwin_load_calls[0], 1)

                # 4. After backoff expires (t=140.0 > 104.0 + 30.0): KWin IS retried!
                now[0] = 140.0
                self.assertFalse(daemon.step())
                self.assertEqual(daemon.adapter.name, "kwin")
                self.assertEqual(kwin_load_calls[0], 2)
            finally:
                daemon.shutdown()
                for fd in open_w_fds:
                    try:
                        os.close(fd)
                    except OSError:
                        pass

    def test_codex_24_kwin_js_observer_preserves_active_pid_for_special_and_popup_windows(self):
        """#24: Active special/popup window must NOT hide/demote its PID; unrelated desktop-shell excluded."""
        import shutil

        node_bin = shutil.which("node")
        if node_bin is None:
            self.skipTest("node not installed")

        js_path = ROOT / "power" / "kwin" / "aurora-qos-observer.js"
        harness = r"""
const fs = require("fs");
const src = fs.readFileSync(process.argv[1], "utf8");
const desktop1 = { id: "d1", name: "Desktop 1" };
const payloads = [];
let timerCallback = null;

global.QTimer = function () {
    this.interval = 0;
    this.singleShot = false;
    this.started = false;
    this.timeout = { connect: (fn) => { timerCallback = fn; } };
    this.start = () => { this.started = true; };
};

global.callDBus = (_bus, _path, _iface, _member, jsonStr) => {
    payloads.push(JSON.parse(jsonStr));
};

const makeSignal = () => {
    const fns = [];
    return {
        connect: (fn) => fns.push(fn),
        emit: (...a) => fns.forEach((fn) => fn(...a)),
    };
};

// Scenario 1 (exact Codex #24 repro): active specialWindow + minimized normal window sharing PID 421.
const winSpecial421 = {
    internalId: "special-421", pid: 421, resourceClass: "myapp",
    specialWindow: true, minimized: false, onAllDesktops: false, desktops: [desktop1]
};
const winMin421 = {
    internalId: "normal-421", pid: 421, resourceClass: "myapp",
    specialWindow: false, minimized: true, onAllDesktops: false, desktops: [desktop1]
};
const winHidden999 = {
    internalId: "normal-999", pid: 999, resourceClass: "other",
    specialWindow: false, minimized: true, onAllDesktops: false, desktops: [desktop1]
};
const winDock555 = {
    internalId: "dock-555", pid: 555, resourceClass: "plasmashell",
    dock: true, minimized: false, onAllDesktops: true, desktops: []
};

let currentList = [winSpecial421, winMin421, winHidden999, winDock555];
const windowActivated = makeSignal();
global.workspace = {
    activeWindow: winSpecial421,
    currentDesktop: desktop1,
    windowList: () => currentList,
    windowActivated,
    windowAdded: makeSignal(),
    windowRemoved: makeSignal(),
    currentDesktopChanged: makeSignal(),
};

eval(src);

// Scenario 2: active popupWindow (PID 422) with NO retained normal window.
const winPopup422 = {
    internalId: "popup-422", pid: 422, resourceClass: "launcher",
    popupWindow: true, minimized: false, onAllDesktops: false, desktops: [desktop1]
};
currentList = [winPopup422, winHidden999, winDock555];
global.workspace.activeWindow = winPopup422;
windowActivated.emit();

// Scenario 3: active desktop-shell dock (PID 555) with NO normal window -> excluded!
currentList = [winDock555, winHidden999];
global.workspace.activeWindow = winDock555;
windowActivated.emit();

// Scenario 4: QTimer heartbeat triggers fresh snapshot!
if (timerCallback) {
    timerCallback();
}

process.stdout.write(JSON.stringify(payloads));
"""
        proc = subprocess.run(
            [node_bin, "-e", harness, str(js_path)],
            capture_output=True,
            text=True,
            check=True,
        )
        payloads = json.loads(proc.stdout)
        self.assertEqual(len(payloads), 4)

        # Scenario 1: PID 421 MUST be focused & visible (NOT demoted!), dock 555 excluded.
        p1 = payloads[0]
        self.assertTrue(p1.get("heartbeat"))
        self.assertEqual(p1.get("focused_pid"), 421)
        by_pid1 = {w["pid"]: w for w in p1["windows"]}
        self.assertNotIn(555, by_pid1)
        self.assertTrue(by_pid1[421]["focused"])
        self.assertTrue(by_pid1[421]["visible"])
        self.assertFalse(by_pid1[999]["visible"])

        snap1 = parse_kwin_payload(p1, compositor_pid=500)
        self.assertIsNotNone(snap1)
        cls1 = classify_apps(snap1, tier0_check=lambda _p: False)
        self.assertEqual(cls1.pid_tiers[421], TIER_FOCUSED)
        self.assertEqual(cls1.pid_tiers[999], TIER_HIDDEN)

        # Scenario 2: popup-only PID 422 preserved via focused_pid!
        p2 = payloads[1]
        self.assertEqual(p2.get("focused_pid"), 422)
        snap2 = parse_kwin_payload(p2, compositor_pid=500)
        self.assertIsNotNone(snap2)
        self.assertEqual(snap2.focused_pid, 422)
        cls2 = classify_apps(snap2, tier0_check=lambda _p: False)
        self.assertEqual(cls2.pid_tiers[422], TIER_FOCUSED)

        # Scenario 3: pure desktop-shell dock (PID 555) stays excluded from windows and focused_pid!
        p3 = payloads[2]
        self.assertNotIn("focused_pid", p3)
        self.assertNotIn(555, {w["pid"] for w in p3["windows"]})

    def test_codex_r2_16_backoff_never_overflows_and_connect_failures_enter_backoff(self):
        """R2-16: Failure #1025+ never raises OverflowError; connect()==False enters backoff until first valid snapshot."""
        from aurora_qos.config import QosConfig
        from aurora_qos.daemon import ADAPTER_INIT_BACKOFF_MAX_SECONDS, QosDaemon, UserSession
        from aurora_qos.power import PowerMonitor

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            app_slice = base / "cg" / "user.slice/user-1000.slice/user@1000.service/app.slice"
            app_slice.mkdir(parents=True)
            now = [100.0]

            session = UserSession(
                uid=os.getuid(),
                gid=os.getgid(),
                runtime_dir=str(base),
                app_slice_dir=str(app_slice),
                background_slice_dir=None,
            )
            daemon = QosDaemon(
                QosConfig(compositor_rt="off", adapter="kwin"),
                state_path=str(base / "state.json"),
                status_path=str(base / "status.json"),
                cpu_root=str(base / "no-cpu"),
                proc_root=str(base / "proc"),
                cgroup_root=str(base / "cg"),
                power_monitor=PowerMonitor(profile_reader=lambda: "balanced", ac_reader=lambda: True),
                session_discoverer=lambda: session,
                persist_state=False,
                adapter_init_backoff_seconds=30.0,
                clock=lambda: now[0],
            )
            try:
                # 1. Saturating backoff: 1,500 consecutive failures (> 1,025!) MUST NOT raise OverflowError!
                for _ in range(1500):
                    daemon._record_adapter_init_failure("kwin", now[0])
                self.assertEqual(daemon._adapter_backoff_delay["kwin"], ADAPTER_INIT_BACKOFF_MAX_SECONDS)
                self.assertAlmostEqual(
                    daemon._adapter_backoff_until["kwin"],
                    now[0] + ADAPTER_INIT_BACKOFF_MAX_SECONDS,
                )

                # Reset backoff cleanly and verify connect() == False inside select_adapter enters backoff!
                daemon._reset_adapter_backoff("kwin")
                connect_attempts = [0]

                class _FailingKWinAdapter:
                    name = "kwin"
                    has_visibility = True

                    def __init__(self, *_a, **_kw):
                        pass

                    def connect(self) -> bool:
                        connect_attempts[0] += 1
                        return False

                    def close(self) -> None:
                        pass

                with mock.patch("aurora_qos.daemon.KWinAdapter", _FailingKWinAdapter):
                    # First step: KWin connect() returns False -> enters backoff, switches to fallback!
                    self.assertTrue(daemon.step())
                    self.assertEqual(connect_attempts[0], 1)
                    self.assertEqual(daemon.adapter.name, "fallback")
                    self.assertIn("kwin", daemon._adapter_backoff_until)
                    self.assertEqual(daemon._adapter_init_failures["kwin"], 1)

                    # 10s later (> 5s rediscover, < 30s backoff): KWin MUST NOT be retried yet!
                    now[0] = 110.0
                    self.assertTrue(daemon.step())
                    self.assertEqual(connect_attempts[0], 1)
                    self.assertEqual(daemon.adapter.name, "fallback")

                    # 35s later (> 30s backoff): KWin IS retried, fails again -> backoff doubles to 60s!
                    now[0] = 135.0
                    self.assertTrue(daemon.step())
                    self.assertEqual(connect_attempts[0], 2)
                    self.assertEqual(daemon._adapter_init_failures["kwin"], 2)
                    self.assertEqual(daemon._adapter_backoff_delay["kwin"], 60.0)
            finally:
                daemon.shutdown()

    def test_gnome_observer_then_introspect_is_hidden_poll_interval_and_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_proc = Path(tmp) / "proc"
            uid = os.getuid()
            _write_fake_proc_uids(fake_proc, {5001: uid, 5002: uid, 5003: 0})

            # 1. Observer unavailable, Introspect succeeds (uses GNOME Shell's "is-hidden" key).
            calls = []
            now = [100.0]
            introspect_reply = json.dumps({
                "type": "a{ta{sv}}",
                "data": [
                    {
                        "100": {
                            "pid": {"type": "u", "data": 5001},
                            "wm-class": {"type": "s", "data": "org.gnome.Ptyxis"},
                            "has-focus": {"type": "b", "data": True},
                            "is-hidden": {"type": "b", "data": False},
                        },
                        "101": {
                            "pid": {"type": "u", "data": 5002},
                            "wm-class": {"type": "s", "data": "firefox"},
                            "has-focus": {"type": "b", "data": False},
                            "is-hidden": {"type": "b", "data": True},
                        },
                        "102": {
                            "pid": {"type": "u", "data": 5003},  # spoofed root PID -> rejected!
                            "wm-class": {"type": "s", "data": "sshd"},
                            "has-focus": {"type": "b", "data": False},
                            "is-hidden": {"type": "b", "data": True},
                        },
                    }
                ],
            })

            def run_introspect(cmd, **_kwargs):
                calls.append(cmd)
                if "org.aurorasilicon.QosObserver1" in cmd:
                    return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="ServiceUnknown")
                return subprocess.CompletedProcess(cmd, 0, stdout=introspect_reply, stderr="")

            r_fd, w_fd = os.pipe()

            class FakeMonitor:
                def __init__(self, rfd):
                    self.stdout = os.fdopen(rfd, "rb", buffering=0)
                    self._dead = False

                def poll(self):
                    return 0 if self._dead else None

                def terminate(self):
                    self._dead = True

                def wait(self, timeout=None):
                    return 0

            adapter = GnomeAdapter(
                uid,
                os.getgid(),
                "/tmp",
                proc_root=str(fake_proc),
                poll_interval=2.0,
                clock=lambda: now[0],
                run_fn=run_introspect,
                popen_fn=lambda *a, **kw: FakeMonitor(r_fd),
            )
            self.assertTrue(adapter.connect())
            self.assertEqual(len(calls), 2)

            # Within 2.0 s idle interval without WindowsChanged signal -> cached snapshot, zero extra busctl forks!
            now[0] = 100.5
            snap = adapter.snapshot()
            self.assertEqual(len(calls), 2)
            self.assertIsNotNone(snap)
            self.assertTrue(snap.has_visibility)
            by_pid = {w.pid: w for w in snap.windows}
            self.assertNotIn(5003, by_pid)
            self.assertTrue(by_pid[5001].focused and by_pid[5001].visible)
            self.assertFalse(by_pid[5002].visible)

            # WindowsChanged signal triggers immediate refresh even within < 2.0 s!
            os.write(w_fd, b'{"member":"WindowsChanged"}\n')
            now[0] = 100.8
            adapter.snapshot()
            self.assertEqual(len(calls), 3)

            # Advancing >= 2.0 s also triggers refresh.
            now[0] = 103.0
            adapter.snapshot()
            self.assertEqual(len(calls), 4)
            os.close(w_fd)
            adapter.close()

            # Legacy "hidden" fallback still works too.
            legacy = parse_gnome_windows({"1": {"pid": 5002, "hidden": True}}, expected_uid=uid, proc_root=str(fake_proc))
            self.assertIsNotNone(legacy)
            self.assertFalse(legacy.windows[0].visible)

            # 2. Both return AccessDenied -> silent graceful fallback (connect() == False).
            def run_denied(cmd, **_kwargs):
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="AccessDenied")

            denied_adapter = GnomeAdapter(uid, os.getgid(), "/tmp", proc_root=str(fake_proc), run_fn=run_denied, popen_fn=None)
            self.assertFalse(denied_adapter.connect())

    def test_gnome_poll_events_caps_bytes_and_iterations(self):
        uid = os.getuid()
        r_fd, w_fd = os.pipe()

        class FakeMonitor:
            def __init__(self, rfd):
                self.stdout = os.fdopen(rfd, "rb", buffering=0)
                self._dead = False

            def poll(self):
                return 0 if self._dead else None

            def terminate(self):
                self._dead = True

            def wait(self, timeout=None):
                return 0

        try:
            adapter = GnomeAdapter(
                uid,
                os.getgid(),
                "/tmp",
                max_poll_bytes=256,
                max_poll_iters=3,
                run_fn=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, stdout='{"windows":[]}', stderr=""),
                popen_fn=lambda *a, **kw: FakeMonitor(r_fd),
            )
            self.assertTrue(adapter.connect())
            read_calls = [0]

            def endless_read(_fd, size):
                read_calls[0] += 1
                return b"x" * min(size, 64)

            with mock.patch("aurora_qos.adapters.gnome.os.read", side_effect=endless_read):
                self.assertTrue(adapter.poll_events(timeout=0.0))
            self.assertEqual(read_calls[0], 3)
            adapter.close()
        finally:
            try:
                os.close(w_fd)
            except OSError:
                pass

    def test_cgroup_fallback_has_visibility_false_and_never_demotes(self):
        with tempfile.TemporaryDirectory() as tmp:
            app_slice = Path(tmp) / "app.slice"
            scope_busy = app_slice / "app-browser.scope"
            scope_idle = app_slice / "app-editor.scope"
            scope_busy.mkdir(parents=True)
            scope_idle.mkdir(parents=True)
            (scope_busy / "cpu.stat").write_text("usage_usec 100000\n", encoding="utf-8")
            (scope_idle / "cpu.stat").write_text("usage_usec 100000\n", encoding="utf-8")

            adapter = CgroupFallbackAdapter(
                app_slice_dir=str(app_slice),
                burst_usec_threshold=50_000,
                input_active_fn=lambda: True,
                gpu_active_fn=lambda cg: cg == str(scope_busy),
            )
            self.assertFalse(adapter.has_visibility)
            self.assertTrue(adapter.connect())

            # First snapshot establishes baseline.
            snap1 = adapter.snapshot()
            self.assertFalse(snap1.has_visibility)
            self.assertEqual(snap1.active_cgroups, ())

            # Busy scope burns 120 ms CPU, idle scope burns 0.
            (scope_busy / "cpu.stat").write_text("usage_usec 220000\n", encoding="utf-8")
            snap2 = adapter.snapshot()
            self.assertFalse(snap2.has_visibility)
            self.assertEqual(snap2.active_cgroups, (str(scope_busy),))

            # Classify with fallback snapshot: busy scope is Tier 1, NEVER any Tier 3.
            cls = classify_apps(
                snap2,
                pid_to_cgroup={6001: str(scope_busy), 6002: str(scope_idle)},
                cgroup_to_pids={str(scope_busy): [6001], str(scope_idle): [6002]},
                tier0_check=lambda _p: False,
            )
            self.assertEqual(cls.pid_tiers[6001], TIER_FOCUSED)
            self.assertNotIn(TIER_HIDDEN, cls.pid_tiers.values())
            self.assertNotIn(TIER_HIDDEN, cls.cgroup_tiers.values())


class PipeWireTests(unittest.TestCase):
    def test_incremental_json_parser_utf8_and_guards(self):
        parser = IncrementalJsonStreamParser(max_bytes=128)
        msg = json.dumps([{"id": 1, "name": "café"}], ensure_ascii=False).encode("utf-8")
        # Split right in the middle of a multi-byte UTF-8 sequence.
        idx = msg.index("é".encode("utf-8")) + 1
        self.assertEqual(parser.feed(msg[:idx]), [])
        docs = parser.feed(msg[idx:] + b"\n" + msg)
        self.assertEqual(len(docs), 2)
        self.assertEqual(docs[0][0]["name"], "café")

        # Garbage leading token raises StreamParseError.
        with self.assertRaises(StreamParseError):
            parser.feed(b"NOT_JSON")
        parser.reset()

        # Exceeding max_bytes raises StreamParseError.
        with self.assertRaises(StreamParseError):
            parser.feed(b'["' + b"a" * 200)
        parser.reset()

        # Deeply nested JSON raises StreamParseError instead of RecursionError.
        big_parser = IncrementalJsonStreamParser(max_bytes=65536)
        with self.assertRaises(StreamParseError):
            big_parser.feed(b"[" * 500 + b"]" * 500)

    def test_pipewire_sec_pid_flatpak_resolution_and_removal(self):
        st = PipeWireState()
        st.apply_dump([
            {
                "id": 10,
                "type": "PipeWire:Interface:Client",
                "info": {
                    "props": {
                        "application.process.id": 2,  # sandbox PID inside Flatpak
                        "pipewire.sec.pid": 8888,     # real host PID
                    }
                },
            },
            {
                "id": 20,
                "type": "PipeWire:Interface:Node",
                "info": {
                    "state": "running",
                    "props": {
                        "media.class": "Stream/Output/Audio",
                        "client.id": 10,
                        "application.process.id": 2,
                    },
                },
            },
            {
                "id": 21,
                "type": "PipeWire:Interface:Node",
                "info": {
                    "state": "suspended",
                    "props": {
                        "media.class": "Stream/Output/Audio",
                        "application.process.id": 9999,
                    },
                },
            },
        ])
        self.assertEqual(st.active_audio_pids(), {8888})

        # Object removal clears active PID.
        st.apply_dump([{"id": 20, "info": None}])
        self.assertEqual(st.active_audio_pids(), set())

    def test_privilege_drop_order(self):
        order = []
        orig_geteuid = os.geteuid
        try:
            os.geteuid = lambda: 0
            drop_privileges_and_bind_parent(
                1000,
                1000,
                parent_pid=1234,
                setgroups_fn=lambda g: order.append(("setgroups", g)),
                setresgid_fn=lambda r, e, s: order.append(("setresgid", r, e, s)),
                setresuid_fn=lambda r, e, s: order.append(("setresuid", r, e, s)),
                prctl_fn=lambda opt, arg, *_: (order.append(("prctl", opt, arg)), 0)[1],
                getppid_fn=lambda: (order.append(("getppid",)), 1234)[1],
                exit_fn=lambda code: order.append(("exit", code)),
            )
        finally:
            os.geteuid = orig_geteuid
        self.assertEqual(
            [item[0] for item in order],
            ["setgroups", "setresgid", "setresuid", "prctl", "getppid"],
        )

    def test_pipewire_eof_grace_period_and_uid_filtering(self):
        now = [100.0]
        r_fd, w_fd = os.pipe()

        class FakeProc:
            def __init__(self, rfd):
                self.stdout = os.fdopen(rfd, "rb", buffering=0)
                self._dead = False

            def poll(self):
                return 0 if self._dead else None

            def terminate(self):
                self._dead = True

            def wait(self, timeout=None):
                return 0

        with tempfile.TemporaryDirectory() as tmp:
            fake_proc = Path(tmp) / "proc"
            uid = os.getuid()
            _write_fake_proc_uids(fake_proc, {7777: uid, 7778: 0, 7779: uid + 1})

            mon = PipeWireMonitor(
                uid,
                os.getgid(),
                "/tmp",
                proc_root=str(fake_proc),
                eof_grace_seconds=5.0,
                clock=lambda: now[0],
                popen_fn=lambda *a, **kw: FakeProc(r_fd),
            )
            self.assertTrue(mon.start(now=now[0]))
            dump = json.dumps([
                {
                    "id": 50,
                    "type": "PipeWire:Interface:Node",
                    "info": {
                        "state": "running",
                        "props": {"media.class": "Stream/Output/Audio", "pipewire.sec.pid": 7777},
                    },
                },
                {
                    "id": 51,
                    "type": "PipeWire:Interface:Node",
                    "info": {
                        "state": "running",
                        "props": {"media.class": "Stream/Output/Audio", "pipewire.sec.pid": 7778},
                    },
                },
                {
                    "id": 52,
                    "type": "PipeWire:Interface:Node",
                    "info": {
                        "state": "running",
                        "props": {"media.class": "Stream/Output/Audio", "pipewire.sec.pid": 7779},
                    },
                },
            ]).encode("utf-8")
            os.write(w_fd, dump + b"\n")
            self.assertTrue(mon.poll_read(now=now[0]))
            # Only session-owned PID 7777 is accepted; root (7778) and other UID (7779) are rejected!
            self.assertEqual(mon.active_pids(now=now[0]), frozenset({7777}))

            # Close writer -> EOF triggers 5 s grace.
            os.close(w_fd)
            mon.poll_read(now=101.0)
            # Still preserved at +3 s (within 5 s grace).
            self.assertEqual(mon.active_pids(now=104.0), frozenset({7777}))
            # Cleared after > 5 s grace.
            self.assertEqual(mon.active_pids(now=106.5), frozenset())
            mon.close()

    def test_pipewire_poll_read_caps_and_bounded_state_tables(self):
        # 1. PipeWireState strictly bounds clients and nodes tables.
        st = PipeWireState(max_entries=16)
        st.apply_dump([
            {"id": i, "type": "PipeWire:Interface:Client", "info": {"props": {"pipewire.sec.pid": 1000 + i}}}
            for i in range(1, 51)
        ])
        st.apply_dump([
            {
                "id": 100 + i,
                "type": "PipeWire:Interface:Node",
                "info": {
                    "state": "running",
                    "props": {"media.class": "Stream/Output/Audio", "client.id": i},
                },
            }
            for i in range(1, 51)
        ])
        self.assertLessEqual(len(st.clients), 16)
        self.assertLessEqual(len(st.nodes), 16)
        # Most recent client/node (50 -> pid 1050) is retained and active!
        self.assertIn(1050, st.active_audio_pids())

        # 2. PipeWireMonitor.poll_read() caps iterations/bytes even under an endless JSON stream!
        r_fd, w_fd = os.pipe()

        class FakeProc:
            def __init__(self, rfd):
                self.stdout = os.fdopen(rfd, "rb", buffering=0)
                self._dead = False

            def poll(self):
                return 0 if self._dead else None

            def terminate(self):
                self._dead = True

            def wait(self, timeout=None):
                return 0

        try:
            mon = PipeWireMonitor(
                os.getuid(),
                os.getgid(),
                "/tmp",
                max_poll_bytes=512,
                max_poll_iters=4,
                popen_fn=lambda *a, **kw: FakeProc(r_fd),
            )
            self.assertTrue(mon.start(now=1.0))
            reads = [0]

            def endless_json_read(_fd, size):
                reads[0] += 1
                return b"[]\n" * min(10, max(1, size // 3))

            with mock.patch("aurora_qos.pipewire.os.read", side_effect=endless_json_read):
                mon.poll_read(now=1.0)
            self.assertLessEqual(reads[0], 4)
            mon.close()
        finally:
            try:
                os.close(w_fd)
            except OSError:
                pass

    def test_prctl_cached_before_fork_no_find_library_and_rejects_uid_zero(self):
        src = (ROOT / "power" / "aurora_qos" / "pipewire.py").read_text(encoding="utf-8")
        self.assertNotIn("find_library", src)

        fn1 = _load_prctl()
        fn2 = _load_prctl()
        self.assertIs(fn1, fn2)

        # make_drop_privs_preexec pre-loads prctl in parent; ctypes.CDLL is never called in child!
        preexec = make_drop_privs_preexec(1000, 1000, parent_pid=os.getppid())
        with mock.patch("aurora_qos.pipewire.ctypes.CDLL", side_effect=AssertionError("CDLL after fork!")):
            # Calling preexec as non-root exercises prctl_fn directly without dropping UID.
            if os.geteuid() != 0:
                preexec()

        # Dropping from root to uid <= 0 MUST raise ValueError in both helpers!
        with mock.patch("aurora_qos.pipewire.os.geteuid", return_value=0):
            with self.assertRaises(ValueError):
                make_drop_privs_preexec(0, 0)
            with self.assertRaises(ValueError):
                drop_privileges_and_bind_parent(0, 0, parent_pid=1234, prctl_fn=lambda *_: 0)
            with self.assertRaises(ValueError):
                drop_privileges_and_bind_parent(-1, 1000, parent_pid=1234, prctl_fn=lambda *_: 0)

    def test_niri_connect_preserves_trailing_events_after_ack(self):
        import time
        from aurora_qos.adapters.niri import NiriAdapter

        with tempfile.TemporaryDirectory() as td:
            sock_path = os.path.join(td, "niri.sock")
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(sock_path)
            srv.listen(4)

            def serve_once():
                conn, _ = srv.accept()
                try:
                    _ = conn.recv(4096)
                    # Send EventStream ACK and an immediate first event in one write().
                    conn.sendall(
                        b'{"Ok":"Handled"}\n{"WindowFocusChanged":{"id":42}}\n'
                    )
                    time.sleep(0.2)
                finally:
                    conn.close()

            t = threading.Thread(target=serve_once, daemon=True)
            t.start()
            adapter = NiriAdapter(socket_path=sock_path, expected_uid=os.getuid(), timeout=1.0)
            try:
                self.assertTrue(adapter.connect())
                self.assertIn(b"WindowFocusChanged", bytes(adapter._evt_buf))
                self.assertTrue(adapter.poll_events(timeout=0.0))
            finally:
                adapter.close()
                t.join(timeout=2.0)
                srv.close()


if __name__ == "__main__":
    unittest.main()
