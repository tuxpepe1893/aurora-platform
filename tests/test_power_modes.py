import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import types
import errno
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
loader = importlib.machinery.SourceFileLoader('power_modes', str(ROOT / 'power/aurora-power-modes'))
spec = importlib.util.spec_from_loader('power_modes', loader)
pm = importlib.util.module_from_spec(spec)
loader.exec_module(pm)


class Legs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.rt = self.base / 'rt'
        self.rt.write_text('1024\n')
        self.aspm = self.base / 'aspm'
        self.aspm.write_text('[default] performance powersave powersupersave\n')
        self.eas = self.base / 'eas'
        self.eas.write_text('0\n')
        self.no_platform = {
            '_platform_root': str(self.base / 'no-platform'),
            'wifi_ps': 'off', 'gpu_idle': 'off', 'cpuidle_gov': 'off',
            'dirty_writeback': 'off', 'nmi_watchdog': 'off',
        }
        self.legs = {
            'rt_floor': (str(self.rt), {'power-saver': '0', 'balanced.battery': '256'}),
            'aspm': (str(self.aspm), {'power-saver': 'powersupersave', 'balanced.battery': 'powersupersave'}),
            'eas': (str(self.eas), {'power-saver': '1', 'balanced.battery': '1'}),
        }

    def tearDown(self):
        self.tmp.cleanup()

    def test_choice_list_baseline(self):
        self.assertEqual(pm.current_value(str(self.aspm)), 'default')

    def test_power_saver_then_back(self):
        legs = pm.legs_from_config(self.no_platform, self.legs)
        for leg in legs:
            self.assertTrue(leg.start())
        for leg in legs:
            leg.apply('power-saver')
        self.assertEqual(self.rt.read_text(), '0')
        self.assertEqual(self.aspm.read_text(), 'powersupersave')
        self.assertEqual(self.eas.read_text(), '1')
        for leg in legs:
            leg.apply('balanced')
        self.assertEqual(self.rt.read_text(), '1024')
        self.assertEqual(self.aspm.read_text(), 'default')
        self.assertEqual(self.eas.read_text(), '0')

    def test_balanced_battery_and_adapter(self):
        legs = pm.legs_from_config(self.no_platform, self.legs)
        self.assertTrue(any(leg.uses_source for leg in legs))
        for leg in legs:
            self.assertTrue(leg.start())
        # Balanced on AC: all legs stay at boot baseline.
        self.assertEqual(pm.apply_legs(legs, 'balanced', False, 'adapter'), [])
        self.assertEqual(self.rt.read_text(), '1024\n')
        self.assertEqual(self.aspm.read_text(), '[default] performance powersave powersupersave\n')
        self.assertEqual(self.eas.read_text(), '0\n')
        # Unplug to battery in balanced: RT floor 256, ASPM powersupersave, EAS on.
        self.assertEqual(pm.apply_legs(legs, 'balanced', False, 'battery'), ['rt_floor', 'aspm', 'eas'])
        self.assertEqual(self.rt.read_text(), '256')
        self.assertEqual(self.aspm.read_text(), 'powersupersave')
        self.assertEqual(self.eas.read_text(), '1')
        # Plug back in: all legs restore to boot baseline.
        self.assertEqual(pm.apply_legs(legs, 'balanced', False, 'adapter'), ['rt_floor', 'aspm', 'eas'])
        self.assertEqual(self.rt.read_text(), '1024')
        self.assertEqual(self.aspm.read_text(), 'default')
        self.assertEqual(self.eas.read_text(), '0')
        # Desktop (no battery, source=None) in balanced: no writes needed.
        self.assertEqual(pm.apply_legs(legs, 'balanced', False, None), [])

    def test_rt_floor_never_raises_lower_baseline(self):
        self.rt.write_text('0\n')
        legs = pm.legs_from_config(self.no_platform, self.legs)
        for leg in legs:
            self.assertTrue(leg.start())
        self.assertEqual(pm.apply_legs(legs, 'balanced', False, 'battery'), ['aspm', 'eas'])
        self.assertEqual(self.rt.read_text(), '0\n')
        # Explicit admin override in power-modes.conf is still honored.
        conf = dict(self.no_platform, aspm='off', eas='off', **{'rt_floor.performance': '512'})
        legs = pm.legs_from_config(conf, self.legs)
        legs[0].start()
        self.assertTrue(legs[0].apply('performance', 'adapter'))
        self.assertEqual(self.rt.read_text(), '512')

    def test_untouched_outside_power_saver(self):
        legs = pm.legs_from_config(self.no_platform, self.legs)
        for leg in legs:
            leg.start()
            self.assertFalse(leg.apply('performance'))  # baseline already in place: no write needed
        self.assertEqual(self.rt.read_text(), '1024\n')
        self.assertEqual(self.eas.read_text(), '0\n')

    def test_end_restores(self):
        legs = pm.legs_from_config(self.no_platform, self.legs)
        for leg in legs:
            leg.start()
            leg.apply('power-saver')
            leg.end()
        self.assertEqual(self.rt.read_text(), '1024')
        self.assertEqual(self.eas.read_text(), '0')

    def test_restart_after_crash_keeps_the_boot_baseline(self):
        saved = self.base / 'run' / 'baselines.json'
        legs = pm.legs_from_config(self.no_platform, self.legs)
        first = pm.load_baselines(str(saved))
        self.assertEqual(first, {})
        for leg in legs:
            leg.start(first.get(leg.path))
        pm.save_baselines(legs, str(saved), saved=first)
        for leg in legs:
            leg.apply('power-saver')
        # Simulate a restart while eas reads empty (e.g. non-schedutil governor):
        # its saved boot baseline must survive into baselines.json.
        self.eas.write_text('')
        legs = pm.legs_from_config(self.no_platform, self.legs)
        found = pm.load_baselines(str(saved))
        started = [leg for leg in legs if leg.start(found.get(leg.path))]
        self.assertEqual([leg.name for leg in started], ['rt_floor', 'aspm'])
        pm.save_baselines(started, str(saved), saved=found)
        # Next restart sees eas back (still holding power-saver's '1') and keeps baseline '0'.
        self.eas.write_text('1\n')
        legs = pm.legs_from_config(self.no_platform, self.legs)
        found = pm.load_baselines(str(saved))
        for leg in legs:
            self.assertTrue(leg.start(found.get(leg.path)))
        self.assertEqual({leg.name: leg.baseline for leg in legs},
                         {'rt_floor': '1024', 'aspm': 'default', 'eas': '0'})
        for leg in legs:
            leg.apply('balanced')
        self.assertEqual(self.rt.read_text(), '1024')
        self.assertEqual(self.aspm.read_text(), 'default')
        self.assertEqual(self.eas.read_text(), '0')

    def test_without_saved_baselines_the_files_are_read(self):
        self.assertEqual(pm.load_baselines(str(self.base / 'missing.json')), {})
        bad = self.base / 'bad.json'
        bad.write_text('[1, 2]')
        self.assertEqual(pm.load_baselines(str(bad)), {})
        saved = self.base / 'baselines.json'
        legs = pm.legs_from_config(self.no_platform, self.legs)
        for leg in legs:
            leg.start()
        pm.save_baselines(legs, str(saved))
        pm.drop_baselines(str(saved))
        self.assertFalse(saved.exists())

    def test_clean_stop_preserves_unrestored_baselines(self):
        saved = self.base / 'run' / 'baselines.json'
        legs = pm.legs_from_config(self.no_platform, self.legs)
        for leg in legs:
            leg.start()
        pm.save_baselines(legs, str(saved))
        for leg in legs:
            leg.apply('power-saver')
        # Simulate crash, then restart while eas transiently reads empty.
        self.eas.write_text('')
        found = pm.load_baselines(str(saved))
        started = [leg for leg in pm.legs_from_config(self.no_platform, self.legs)
                   if leg.start(found.get(leg.path))]
        unrestored = {k: v for k, v in found.items() if k not in {leg.path for leg in started}}
        pm.save_baselines(started, str(saved), saved=found)
        # Clean stop restores active legs and keeps only the unrestored eas baseline.
        for leg in started:
            leg.end()
        pm.drop_baselines(str(saved), keep=unrestored)
        self.assertEqual(self.rt.read_text(), '1024')
        self.assertEqual(self.aspm.read_text(), 'default')
        self.assertEqual(pm.load_baselines(str(saved)), {str(self.eas): '0'})
        # Next start after eas comes back (still holding '1') keeps boot baseline '0'.
        self.eas.write_text('1\n')
        found = pm.load_baselines(str(saved))
        legs = [leg for leg in pm.legs_from_config(self.no_platform, self.legs)
                if leg.start(found.get(leg.path))]
        self.assertEqual({leg.name: leg.baseline for leg in legs},
                         {'rt_floor': '1024', 'aspm': 'default', 'eas': '0'})
        for leg in legs:
            leg.apply('balanced')
        self.assertEqual(self.eas.read_text(), '0')
        # Final clean stop with all legs active removes the file.
        for leg in legs:
            leg.end()
        unrestored = {k: v for k, v in found.items() if k not in {leg.path for leg in legs}}
        pm.drop_baselines(str(saved), keep=unrestored)
        self.assertFalse(saved.exists())

    def test_config_override_and_off(self):
        conf = dict(self.no_platform, aspm='off', eas='off', **{'rt_floor.balanced': '0'})
        legs = pm.legs_from_config(conf, self.legs)
        self.assertEqual([leg.name for leg in legs], ['rt_floor'])
        self.assertFalse(legs[0].uses_source)
        legs[0].start()
        # Unscoped rt_floor.balanced overrides the built-in balanced.battery default.
        legs[0].apply('balanced', 'battery')
        self.assertEqual(self.rt.read_text(), '0')

    def test_config_source_override(self):
        conf = dict(self.no_platform, aspm='off', eas='off', **{'rt_floor.balanced.battery': '0'})
        legs = pm.legs_from_config(conf, self.legs)
        legs[0].start()
        legs[0].apply('balanced', 'battery')
        self.assertEqual(self.rt.read_text(), '0')
        legs[0].apply('balanced', 'adapter')
        self.assertEqual(self.rt.read_text(), '1024')

    def test_missing_or_empty_path_skipped(self):
        empty = self.base / 'empty'
        empty.write_text('')
        legs = pm.legs_from_config(
            self.no_platform,
            {
                'missing': (str(self.base / 'nope'), {'power-saver': '1'}),
                'empty': (str(empty), {'power-saver': '1'}),
            },
        )
        self.assertFalse(legs[0].start())
        self.assertFalse(legs[1].start())


class Platform(unittest.TestCase):
    def test_follows_profile(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            d = root / 'platform-profile-0'
            d.mkdir()
            (d / 'name').write_text('apple-smc\n')
            (d / 'choices').write_text('low-power balanced performance\n')
            (d / 'profile').write_text('balanced\n')
            legs = pm.legs_from_config({
                'rt_floor': 'off', 'aspm': 'off', 'eas': 'off', 'wifi_ps': 'off',
                'dirty_writeback': 'off', 'nmi_watchdog': 'off', 'gpu_idle': 'off', 'cpuidle_gov': 'off',
                '_platform_root': str(root),
            })
            self.assertEqual([leg.name for leg in legs], ['platform:apple-smc'])
            leg = legs[0]
            leg.start()
            self.assertTrue(leg.apply('performance'))
            self.assertEqual((d / 'profile').read_text(), 'performance')
            leg.apply('power-saver')
            self.assertEqual((d / 'profile').read_text(), 'low-power')
            leg.end()
            self.assertEqual((d / 'profile').read_text(), 'balanced')

    def test_missing_choice_keeps_baseline(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / 'p0'
            d.mkdir()
            (d / 'name').write_text('x\n')
            (d / 'choices').write_text('balanced performance\n')
            (d / 'profile').write_text('performance\n')
            leg = pm.platform_legs(t)[0]
            leg.start()
            self.assertFalse(leg.apply('power-saver'))
            self.assertTrue(leg.apply('balanced'))

    def test_shipped_config_keeps_the_defaults(self):
        self.assertEqual(pm.load_config(str(ROOT / 'power/power-modes.conf')), {})

    def test_off(self):
        self.assertEqual(pm.legs_from_config({
            'rt_floor': 'off', 'aspm': 'off', 'eas': 'off', 'platform': 'off',
            'wifi_ps': 'off', 'dirty_writeback': 'off', 'nmi_watchdog': 'off',
            'gpu_idle': 'off', 'cpuidle_gov': 'off',
        }), [])

    def test_budget_handlers_are_left_to_aurora_power_budget(self):
        with tempfile.TemporaryDirectory() as t:
            for dev, name in (('platform-profile-0', 'apple-clpc'), ('platform-profile-1', 'apple-smc')):
                d = Path(t) / dev
                d.mkdir()
                (d / 'name').write_text(name + '\n')
                (d / 'choices').write_text('low-power balanced performance\n')
                (d / 'profile').write_text('low-power\n')
            legs = pm.legs_from_config({
                'rt_floor': 'off', 'aspm': 'off', 'eas': 'off', 'wifi_ps': 'off',
                'dirty_writeback': 'off', 'nmi_watchdog': 'off', 'gpu_idle': 'off', 'cpuidle_gov': 'off',
                '_platform_root': t,
            })
            self.assertEqual([leg.name for leg in legs], ['platform:apple-smc'])

    def test_profile_daemon_that_drives_the_class_owns_it(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / 'platform-profile-0'
            d.mkdir()
            (d / 'name').write_text('apple-smc\n')
            (d / 'choices').write_text('low-power balanced performance\n')
            (d / 'profile').write_text('balanced\n')
            rt = Path(t) / 'rt'
            rt.write_text('1024\n')
            legs = pm.legs_from_config({'aspm': 'off', 'wifi_ps': 'off', 'gpu_idle': 'off', 'cpuidle_gov': 'off', '_platform_root': t},
                                       legs={'rt_floor': (str(rt), {'power-saver': '0'})})
            for leg in legs:
                leg.start()
            # tuned-ppd: this daemon writes the handler.
            self.assertEqual(pm.apply_legs(legs, 'power-saver', False), ['rt_floor', 'platform:apple-smc'])
            self.assertEqual((d / 'profile').read_text(), 'low-power')
            # power-profiles-daemon took over and wrote the class itself.
            (d / 'profile').write_text('low-power\n')
            self.assertEqual(pm.apply_legs(legs, 'power-saver', True), [])
            for leg in legs:
                leg.end()
            # Its choice stays at stop; the other legs go back.
            self.assertEqual((d / 'profile').read_text(), 'low-power\n')
            self.assertEqual(rt.read_text(), '1024')

    def test_profiles_property(self):
        tuned = ('{"type":"aa{sv}","data":[{"Profile":{"type":"s","data":"power-saver"},'
                 '"Driver":{"type":"s","data":"tuned"}}]}')
        ppd = ('{"type":"aa{sv}","data":[{"Profile":{"type":"s","data":"power-saver"},'
               '"Driver":{"type":"s","data":"multiple"},"PlatformDriver":{"type":"s","data":"platform_profile"},'
               '"CpuDriver":{"type":"s","data":"intel_pstate"}}]}')
        ppd_old = ('{"type":"aa{sv}","data":[{"Profile":{"type":"s","data":"balanced"},'
                   '"Driver":{"type":"s","data":"platform_profile"}}]}')
        placeholder = ('{"type":"aa{sv}","data":[{"Profile":{"type":"s","data":"balanced"},'
                       '"Driver":{"type":"s","data":"placeholder"}}]}')
        self.assertFalse(pm.profiles_drive_class(tuned))
        self.assertTrue(pm.profiles_drive_class(ppd))
        self.assertTrue(pm.profiles_drive_class(ppd_old))
        self.assertFalse(pm.profiles_drive_class(placeholder))
        for bad in ('', 'not json', '{"data": 3}', '{"data": [1, {"Driver": "x"}]}'):
            self.assertFalse(pm.profiles_drive_class(bad))


class Source(unittest.TestCase):
    def supply(self, root, name, kind, **attrs):
        d = root / name
        d.mkdir()
        (d / 'type').write_text(kind + '\n')
        for k, v in attrs.items():
            (d / k).write_text(v + '\n')

    def test_sources(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            self.assertIsNone(pm.power_source(str(root)))
            self.supply(root, 'hid-mouse', 'Battery', scope='Device')
            self.assertIsNone(pm.power_source(str(root)))
            self.supply(root, 'macsmc-battery', 'Battery')
            self.supply(root, 'macsmc-ac', 'Mains', online='0')
            self.assertEqual(pm.power_source(str(root)), 'battery')
            (root / 'macsmc-ac' / 'online').write_text('1\n')
            self.assertEqual(pm.power_source(str(root)), 'adapter')


class SourceEvents(unittest.TestCase):
    AC = (b'change@/devices/platform/soc/23e400000.smc/macsmc-power/power_supply/macsmc-ac\0'
          b'ACTION=change\0DEVPATH=/devices/platform/soc/23e400000.smc/macsmc-power/power_supply/macsmc-ac\0'
          b'SUBSYSTEM=power_supply\0POWER_SUPPLY_NAME=macsmc-ac\0POWER_SUPPLY_TYPE=Mains\0'
          b'POWER_SUPPLY_ONLINE=0\0SEQNUM=4242\0')
    USB = (b'add@/devices/platform/usb-drd1/xhci-hcd.1.auto/usb3/3-1\0ACTION=add\0'
           b'DEVPATH=/devices/platform/usb-drd1/xhci-hcd.1.auto/usb3/3-1\0SUBSYSTEM=usb\0SEQNUM=4243\0')

    def test_only_power_supply_events_count(self):
        self.assertTrue(pm.is_power_supply_event(self.AC))
        self.assertFalse(pm.is_power_supply_event(self.USB))
        self.assertFalse(pm.is_power_supply_event(b'change@/x\0SUBSYSTEM=power_supply_x\0'))

    def test_drain_reads_every_queued_event(self):
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        with a, b:
            b.setblocking(False)
            self.assertFalse(pm.drain_power_supply_events(b))
            a.send(self.USB)
            self.assertFalse(pm.drain_power_supply_events(b))
            a.send(self.USB)
            a.send(self.AC)
            a.send(self.USB)
            self.assertTrue(pm.drain_power_supply_events(b))
            self.assertFalse(pm.drain_power_supply_events(b))

    def test_the_kernel_uevent_socket_opens_unprivileged(self):
        sock = pm.uevents()
        self.assertIsNotNone(sock)
        sock.close()


class Schedule(unittest.TestCase):
    def test_never(self):
        s = pm.Scheduler('never')
        self.assertIsNone(s.update('battery', 'balanced'))

    def test_battery_round_trip(self):
        s = pm.Scheduler('battery')
        self.assertIsNone(s.update('adapter', 'performance'))
        self.assertEqual(s.update('battery', 'performance'), 'power-saver')
        self.assertIsNone(s.update('battery', 'power-saver'))
        self.assertEqual(s.update('adapter', 'power-saver'), 'performance')

    def test_user_choice_wins(self):
        s = pm.Scheduler('battery')
        s.update('adapter', 'balanced')
        self.assertEqual(s.update('battery', 'balanced'), 'power-saver')
        self.assertIsNone(s.update('battery', 'balanced'))      # the user went back to balanced on battery
        self.assertIsNone(s.update('adapter', 'balanced'))      # nothing to restore

    def test_user_already_in_power_saver(self):
        s = pm.Scheduler('battery')
        s.update('adapter', 'power-saver')
        self.assertIsNone(s.update('battery', 'power-saver'))
        self.assertIsNone(s.update('adapter', 'power-saver'))   # we did not switch, so we do not switch back

    def test_waits_for_profile_daemon(self):
        s = pm.Scheduler('battery')
        self.assertIsNone(s.update('battery', None))
        self.assertEqual(s.update('battery', 'balanced'), 'power-saver')

    def test_always_and_adapter(self):
        self.assertEqual(pm.Scheduler('always').update(None, 'balanced'), 'power-saver')
        self.assertEqual(pm.Scheduler('adapter').update('adapter', 'balanced'), 'power-saver')
        self.assertIsNone(pm.Scheduler('adapter').update('battery', 'balanced'))


class SecondaryClusters(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.cpu_root = self.base / 'cpu'
        for c in range(6, 18):
            d = self.cpu_root / f'cpu{c}'
            d.mkdir(parents=True)
            (d / 'online').write_text('1\n')
        self.param = self.base / 'cluster_power_down'
        self.param.write_text('Y\n')
        self.debugfs = self.base / 'clusters'
        self.debugfs.write_text(
            'global_enabled: 1\n'
            'cluster 1: state=on ready=1 stopped=0 cpus=6-11 ps=0xf seq=0x100\n'
            'cluster 2: state=on ready=1 stopped=0 cpus=12-17 ps=0x2f seq=0x100\n'
        )
        self.base_conf = {
            'rt_floor': 'off', 'aspm': 'off', 'eas': 'off', 'platform': 'off', 'wifi_ps': 'off',
            'dirty_writeback': 'off', 'nmi_watchdog': 'off', 'gpu_idle': 'off', 'cpuidle_gov': 'off',
            '_cpu_root': str(self.cpu_root),
            '_cluster_param': str(self.param),
            '_clusters_debugfs': str(self.debugfs),
        }

    def tearDown(self):
        self.tmp.cleanup()

    def test_parse_cpulist_and_debugfs(self):
        self.assertEqual(pm.parse_cpulist('6-11'), [6, 7, 8, 9, 10, 11])
        self.assertEqual(pm.parse_cpulist('0, 2-4, 7'), [0, 2, 3, 4, 7])
        self.assertEqual(pm.parse_cpulist(''), [])
        with self.assertRaises(ValueError):
            pm.parse_cpulist('5-2')
        parsed = pm.parse_clusters_debugfs(str(self.debugfs))
        self.assertEqual(parsed[1]['cpus'], list(range(6, 12)))
        self.assertTrue(parsed[1]['ready'])
        self.assertFalse(parsed[1]['stopped'])

    def test_off_by_default(self):
        self.assertEqual(pm.legs_from_config(self.base_conf), [])

    def test_opt_in_round_trip_and_source_scoping(self):
        conf = dict(self.base_conf, **{'secondary_clusters.power-saver.battery': 'offline'})
        legs = pm.legs_from_config(conf)
        self.assertEqual([leg.name for leg in legs], ['cluster:1', 'cluster:2'])
        self.assertTrue(all(leg.uses_source for leg in legs))
        for leg in legs:
            self.assertTrue(leg.start())
        # On AC, stays online.
        self.assertEqual(pm.apply_legs(legs, 'power-saver', False, 'adapter'), [])
        # On battery in power-saver, offlines both clusters.
        self.assertEqual(pm.apply_legs(legs, 'power-saver', False, 'battery'), ['cluster:1', 'cluster:2'])
        for c in range(6, 18):
            self.assertEqual((self.cpu_root / f'cpu{c}' / 'online').read_text().strip(), '0')
        # Back to balanced restores all CPUs.
        self.assertEqual(pm.apply_legs(legs, 'balanced', False, 'battery'), ['cluster:1', 'cluster:2'])
        for c in range(6, 18):
            self.assertEqual((self.cpu_root / f'cpu{c}' / 'online').read_text().strip(), '1')

    def test_gates_on_param_and_debugfs_and_runtime_disable(self):
        conf = dict(self.base_conf, secondary_clusters='on')
        self.param.write_text('N\n')
        legs = pm.legs_from_config(conf)
        for leg in legs:
            self.assertTrue(leg.start())
        self.assertEqual(pm.apply_legs(legs, 'power-saver', False), [])
        # Enable param -> offline works.
        self.param.write_text('Y\n')
        self.assertEqual(pm.apply_legs(legs, 'power-saver', False), ['cluster:1', 'cluster:2'])
        # Disable param at runtime -> next apply restores online instead of staying parked.
        self.param.write_text('N\n')
        self.assertEqual(pm.apply_legs(legs, 'power-saver', False), ['cluster:1', 'cluster:2'])
        self.assertEqual((self.cpu_root / 'cpu6' / 'online').read_text().strip(), '1')
        # Missing debugfs (e.g. non-T6050 SoC) -> no cluster legs created even when param=Y.
        self.param.write_text('Y\n')
        self.debugfs.unlink()
        self.assertEqual(pm.legs_from_config(conf), [])

    def test_skips_not_ready_faulted_boot_cpu_and_all_offline(self):
        self.debugfs.write_text(
            'cluster 1: state=on ready=0 stopped=0 cpus=6-11\n'
            'cluster 2: state=faulted ready=1 stopped=0 cpus=12-17\n'
        )
        self.assertEqual(pm.legs_from_config(dict(self.base_conf, secondary_clusters='on')), [])
        # Cluster with missing online file (boot CPU) cannot start.
        self.debugfs.write_text('cluster 1: state=on ready=1 stopped=0 cpus=6-11\n')
        (self.cpu_root / 'cpu6' / 'online').unlink()
        legs = pm.legs_from_config(dict(self.base_conf, secondary_clusters='on'))
        self.assertFalse(legs[0].start())
        # Cluster already completely offline at boot is left untouched.
        (self.cpu_root / 'cpu6' / 'online').write_text('0\n')
        for c in range(7, 12):
            (self.cpu_root / f'cpu{c}' / 'online').write_text('0\n')
        self.assertFalse(legs[0].start())

    def test_partial_offline_failure_rolls_back(self):
        self.debugfs.write_text('cluster 1: state=on ready=1 stopped=0 cpus=6-8\n')
        leg = pm.legs_from_config(dict(self.base_conf, secondary_clusters='on'))[0]
        self.assertTrue(leg.start())
        # Fail when offlining cpu7.
        orig_write = leg._write_online
        def fail_cpu7(cpu, val):
            if cpu == 7 and val == '0':
                raise OSError('busy')
            return orig_write(cpu, val)
        leg._write_online = fail_cpu7
        self.assertFalse(leg.apply('power-saver'))
        self.assertEqual(leg.applied, 'online')
        self.assertEqual((self.cpu_root / 'cpu6' / 'online').read_text().strip(), '1')
        self.assertEqual((self.cpu_root / 'cpu7' / 'online').read_text().strip(), '1')

    def test_crash_restart_preserves_cpu_baselines_and_preoffline_cpu(self):
        self.debugfs.write_text('cluster 1: state=on ready=1 stopped=0 cpus=6-8\n')
        (self.cpu_root / 'cpu8' / 'online').write_text('0\n')
        saved = self.base / 'run' / 'baselines.json'
        conf = dict(self.base_conf, secondary_clusters='on')
        leg = pm.legs_from_config(conf)[0]
        self.assertTrue(leg.start())
        pm.save_baselines([leg], str(saved))
        self.assertTrue(leg.apply('power-saver'))
        # Simulate crash and restart while all three CPUs are 0.
        found = pm.load_baselines(str(saved))
        leg2 = pm.legs_from_config(conf)[0]
        self.assertTrue(leg2.start(found))
        self.assertEqual(leg2.baseline, 'online')
        self.assertEqual(leg2.applied, 'offline')
        leg2.end()
        self.assertEqual((self.cpu_root / 'cpu6' / 'online').read_text().strip(), '1')
        self.assertEqual((self.cpu_root / 'cpu7' / 'online').read_text().strip(), '1')
        self.assertEqual((self.cpu_root / 'cpu8' / 'online').read_text().strip(), '0')

    def test_resume_reconcile_bounces_one_cpu(self):
        self.debugfs.write_text('cluster 1: state=on ready=1 stopped=0 cpus=6-8\n')
        leg = pm.legs_from_config(dict(self.base_conf, secondary_clusters='on'))[0]
        self.assertTrue(leg.start())
        self.assertTrue(leg.apply('power-saver'))
        writes = []
        orig_write = leg._write_online
        def record(cpu, val):
            writes.append((cpu, val))
            return orig_write(cpu, val)
        leg._write_online = record
        # Already off after s2idle -> no bounce.
        self.debugfs.write_text('cluster 1: state=off ready=1 stopped=1 cpus=6-8\n')
        self.assertFalse(leg.reconcile_after_resume())
        self.assertEqual(writes, [])
        # Woken by deep S2R (state=on, stopped=0) -> bounce cpu6 1 -> 0.
        self.debugfs.write_text('cluster 1: state=on ready=1 stopped=0 cpus=6-8\n')
        self.assertTrue(leg.reconcile_after_resume())
        self.assertEqual(writes, [(6, '1'), (6, '0')])
        self.assertEqual(leg.applied, 'offline')
        # If the offline half of the bounce fails, restore whole cluster.
        def fail_off(cpu, val):
            writes.append((cpu, val))
            if cpu == 6 and val == '0':
                raise OSError('busy')
            return orig_write(cpu, val)
        leg._write_online = fail_off
        writes.clear()
        self.assertTrue(leg.reconcile_after_resume())
        self.assertEqual(leg.applied, 'online')
        for c in (6, 7, 8):
            self.assertEqual((self.cpu_root / f'cpu{c}' / 'online').read_text().strip(), '1')

    def test_sleep_event_state_and_prepare_for_sleep(self):
        self.assertIs(pm.sleep_event_state(
            b'{"type":"signal","interface":"org.freedesktop.login1.Manager",'
            b'"member":"PrepareForSleep","payload":{"type":"b","data":[false]}}\n'
        ), False)
        self.assertIs(pm.sleep_event_state(
            b'{"type":"signal","interface":"org.freedesktop.login1.Manager",'
            b'"member":"PrepareForSleep","payload":{"type":"b","data":[true]}}\n'
        ), True)
        self.assertIsNone(pm.sleep_event_state(b'not json'))
        self.debugfs.write_text('cluster 1: state=on ready=1 stopped=0 cpus=6-8\n')
        leg = pm.legs_from_config(dict(self.base_conf, secondary_clusters='on'))[0]
        self.assertTrue(leg.start())
        self.assertTrue(leg.apply('power-saver'))
        self.assertTrue(leg.prepare_for_sleep())
        self.assertEqual(leg.applied, 'online')
        for c in (6, 7, 8):
            self.assertEqual((self.cpu_root / f'cpu{c}' / 'online').read_text().strip(), '1')

    def test_partial_offline_at_start_and_rollback_failure_repaired(self):
        self.debugfs.write_text('cluster 1: state=on ready=1 stopped=0 cpus=6-8\n')
        (self.cpu_root / 'cpu6' / 'online').write_text('0\n')
        saved = {str(self.cpu_root / f'cpu{c}' / 'online'): '1' for c in (6, 7, 8)}
        leg = pm.legs_from_config(dict(self.base_conf, secondary_clusters='on'))[0]
        self.assertTrue(leg.start(saved))
        self.assertIsNone(leg.applied)
        self.assertTrue(leg.apply('balanced'))
        self.assertEqual(leg.applied, 'online')
        self.assertEqual((self.cpu_root / 'cpu6' / 'online').read_text().strip(), '1')
        # Rollback failure sets applied=None so next apply retries.
        orig_write = leg._write_online
        fail = {'on': True}
        def fail_offline_and_rollback(cpu, val):
            if fail['on'] and ((cpu == 7 and val == '0') or (cpu == 6 and val == '1')):
                raise OSError('busy')
            return orig_write(cpu, val)
        leg._write_online = fail_offline_and_rollback
        self.assertFalse(leg.apply('power-saver'))
        self.assertIsNone(leg.applied)
        fail['on'] = False
        self.assertTrue(leg.apply('balanced'))
        self.assertEqual((self.cpu_root / 'cpu6' / 'online').read_text().strip(), '1')

    def test_restore_orphaned_cpus_and_end_failed_baselines(self):
        (self.cpu_root / 'cpu6' / 'online').write_text('0\n')
        unrestored = {
            str(self.cpu_root / 'cpu6' / 'online'): '1',
            str(self.cpu_root / 'cpu99' / 'online'): '1',
            '/proc/sys/kernel/sched_energy_aware': '0',
        }
        rem = pm.restore_orphaned_cpus(unrestored, cpu_root=str(self.cpu_root))
        self.assertEqual((self.cpu_root / 'cpu6' / 'online').read_text().strip(), '1')
        self.assertNotIn(str(self.cpu_root / 'cpu6' / 'online'), rem)
        self.assertIn(str(self.cpu_root / 'cpu99' / 'online'), rem)
        self.assertIn('/proc/sys/kernel/sched_energy_aware', rem)
        # end() returns failed CPU baselines so stop() keeps them.
        self.debugfs.write_text('cluster 1: state=on ready=1 stopped=0 cpus=6-7\n')
        leg = pm.legs_from_config(dict(self.base_conf, secondary_clusters='on'))[0]
        self.assertTrue(leg.start())
        self.assertTrue(leg.apply('power-saver'))
        orig_write = leg._write_online
        def fail_cpu7_on(cpu, val):
            if cpu == 7 and val == '1':
                raise OSError('busy')
            return orig_write(cpu, val)
        leg._write_online = fail_cpu7_on
        failed = leg.end()
        self.assertEqual(failed, {str(self.cpu_root / 'cpu7' / 'online'): '1'})

    def test_faulted_cluster_stops_retrying(self):
        import errno
        self.debugfs.write_text('cluster 1: state=on ready=1 stopped=0 cpus=6-7\n')
        leg = pm.legs_from_config(dict(self.base_conf, secondary_clusters='on'))[0]
        self.assertTrue(leg.start())
        self.assertTrue(leg.apply('power-saver'))
        # Transition to faulted in debugfs: want() returns None and does not try to online.
        self.debugfs.write_text('cluster 1: state=faulted ready=1 stopped=0 cpus=6-7\n')
        self.assertIsNone(leg.want('power-saver'))
        self.assertFalse(leg.apply('balanced'))
        # EIO during online also marks faulted and stops retries.
        for c in (6, 7):
            (self.cpu_root / f'cpu{c}' / 'online').write_text('1\n')
        self.debugfs.write_text('cluster 1: state=on ready=1 stopped=0 cpus=6-7\n')
        leg2 = pm.legs_from_config(dict(self.base_conf, secondary_clusters='on'))[0]
        self.assertTrue(leg2.start())
        self.assertTrue(leg2.apply('power-saver'))
        calls = []
        def fail_eio(cpu, val):
            calls.append((cpu, val))
            raise OSError(errno.EIO, 'io error')
        leg2._write_online = fail_eio
        leg2.apply('balanced')
        n = len(calls)
        self.assertGreater(n, 0)
        leg2.apply('balanced')
        self.assertEqual(len(calls), n)


class WifiPowersave(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.net = self.base / 'net'
        self.net.mkdir()
        self.drivers = self.base / 'drivers'
        self.drivers.mkdir()
        self.states = {}
        self.managed = {}
        self.nm_auto = {}
        self.writes = []

    def tearDown(self):
        self.tmp.cleanup()

    def add_iface(self, name, driver, ps='off', managed=True, nm_auto=True):
        drv_dir = self.drivers / driver
        drv_dir.mkdir(exist_ok=True)
        dev_dir = self.net / name / 'device'
        dev_dir.mkdir(parents=True)
        (self.net / name / 'wireless').mkdir()
        (dev_dir / 'driver').symlink_to(drv_dir)
        self.states[name] = ps
        self.managed[name] = managed
        self.nm_auto[name] = nm_auto

    def make_leg(self, extra=None):
        conf = {
            'rt_floor': 'off', 'aspm': 'off', 'eas': 'off', 'platform': 'off',
            'dirty_writeback': 'off', 'nmi_watchdog': 'off', 'gpu_idle': 'off', 'cpuidle_gov': 'off',
            '_net_root': str(self.net),
            '_wifi_iw_available': True,
            '_wifi_is_managed': lambda iface: self.managed.get(iface, False),
            '_wifi_get_ps': lambda iface: self.states.get(iface),
            '_wifi_set_ps': self._set_ps,
            '_wifi_nm_allows': lambda iface: self.nm_auto.get(iface, True),
        }
        if extra:
            conf.update(extra)
        legs = pm.legs_from_config(conf)
        self.assertEqual([leg.name for leg in legs], ['wifi_ps'])
        return legs[0]

    def _set_ps(self, iface, state):
        self.writes.append((iface, state))
        self.states[iface] = state
        return True

    def test_profile_and_source_matrix(self):
        self.add_iface('wlan0', 'brcmfmac', ps='on')
        self.add_iface('wlan1', 'apple_centauri_t6050', ps='off')
        self.add_iface('wlan2', 'iwlwifi', ps='off')  # non-Apple driver ignored by default
        self.add_iface('awdl0', 'brcmfmac', ps='off')  # AWDL interface ignored
        leg = self.make_leg()
        self.assertTrue(leg.start())
        self.assertTrue(leg.uses_source)
        # Performance (AC or battery): off on managed Apple radios only.
        self.assertEqual(pm.apply_legs([leg], 'performance', False, 'adapter'), ['wifi_ps'])
        self.assertEqual(self.states['wlan0'], 'off')
        self.assertEqual(self.states['wlan1'], 'off')
        self.assertEqual(self.states['wlan2'], 'off')
        self.assertEqual(leg.applied, 'off')
        self.assertEqual(leg.interfaces, ['wlan0', 'wlan1'])
        # Balanced on AC: stays off.
        self.assertEqual(pm.apply_legs([leg], 'balanced', False, 'adapter'), [])
        # Balanced on battery: turns on.
        self.assertEqual(pm.apply_legs([leg], 'balanced', False, 'battery'), ['wifi_ps'])
        self.assertEqual(self.states['wlan0'], 'on')
        self.assertEqual(self.states['wlan1'], 'on')
        self.assertEqual(leg.applied, 'on')
        # Desktop (no battery, source=None) in balanced: off.
        self.assertEqual(pm.apply_legs([leg], 'balanced', False, None), ['wifi_ps'])
        self.assertEqual(self.states['wlan0'], 'off')
        # Power saver on AC or desktop: on.
        self.assertEqual(pm.apply_legs([leg], 'power-saver', False, 'adapter'), ['wifi_ps'])
        self.assertEqual(self.states['wlan0'], 'on')
        self.assertEqual(self.states['wlan1'], 'on')
        # Performance on battery: off.
        self.assertEqual(pm.apply_legs([leg], 'performance', False, 'battery'), ['wifi_ps'])
        self.assertEqual(self.states['wlan0'], 'off')
        self.assertEqual(self.states['wlan1'], 'off')
        # Clean stop restores each interface to its own boot baseline.
        self.assertEqual(leg.end(), {})
        self.assertEqual(self.states['wlan0'], 'on')
        self.assertEqual(self.states['wlan1'], 'off')

    def test_nm_override_is_respected(self):
        self.add_iface('wlan0', 'apple_centauri', ps='off', nm_auto=False)
        leg = self.make_leg()
        self.assertTrue(leg.start())
        self.assertEqual(pm.apply_legs([leg], 'power-saver', False, 'battery'), [])
        self.assertEqual(self.writes, [])
        self.assertEqual(leg.applied, 'override')

    def test_reconcile_after_nm_connect_and_late_hotplug(self):
        leg = self.make_leg()
        # Starts cleanly even before wlan0 probes (e.g. early boot or deep-sleep reprobe).
        self.assertTrue(leg.start())
        self.assertEqual(pm.apply_legs([leg], 'balanced', False, 'battery'), [])
        self.assertIsNone(leg.applied)
        self.assertEqual(leg.interfaces, [])
        # Interface appears later with NM default ps=off.
        self.add_iface('wlan0', 'apple_centauri_t6050', ps='off')
        self.assertEqual(pm.apply_legs([leg], 'balanced', False, 'battery', reconcile_wifi=True), ['wifi_ps'])
        self.assertEqual(self.states['wlan0'], 'on')
        self.assertEqual(leg.interfaces, ['wlan0'])
        self.assertTrue(leg.consume_baselines_dirty())
        self.assertEqual(leg.baselines(), {'wifi_ps:wlan0': 'off'})
        # NetworkManager reconnect flips ps back to off behind our back; reconcile fixes it.
        self.states['wlan0'] = 'off'
        self.assertEqual(pm.apply_legs([leg], 'balanced', False, 'battery', reconcile_wifi=True), ['wifi_ps'])
        self.assertEqual(self.states['wlan0'], 'on')

    def test_config_overrides_and_events(self):
        self.add_iface('wlan0', 'iwlwifi', ps='off')
        leg = self.make_leg({'wifi_ps.drivers': 'all', 'wifi_ps.balanced.adapter': 'on'})
        self.assertTrue(leg.start())
        self.assertEqual(pm.apply_legs([leg], 'balanced', False, 'adapter'), ['wifi_ps'])
        self.assertEqual(self.states['wlan0'], 'on')
        # Event parsers for NM activation and net uevents.
        self.assertTrue(pm.nm_device_activated(
            b'{"type":"signal","interface":"org.freedesktop.NetworkManager.Device",'
            b'"member":"StateChanged","payload":{"type":"uuu","data":[100,70,0]}}\n'
        ))
        self.assertFalse(pm.nm_device_activated(
            b'{"type":"signal","interface":"org.freedesktop.NetworkManager.Device",'
            b'"member":"StateChanged","payload":{"type":"uuu","data":[30,20,0]}}\n'
        ))
        self.assertTrue(pm.is_net_event(b'add@/devices/pci/net/wlan0\0ACTION=add\0SUBSYSTEM=net\0'))
        self.assertFalse(pm.is_net_event(b'remove@/devices/pci/net/wlan0\0ACTION=remove\0SUBSYSTEM=net\0'))

    def test_failed_write_retries_and_external_flip_reconciles(self):
        self.add_iface('wlan0', 'brcmfmac', ps='off')
        fail = {'on': True}
        saved_order = []

        def flakey_set(iface, state):
            saved_order.append(('set', iface, state))
            if fail['on']:
                return False
            return self._set_ps(iface, state)

        leg = self.make_leg({'_wifi_set_ps': flakey_set})
        leg._on_baseline = lambda: saved_order.append(('save', dict(leg.baselines())))
        self.assertTrue(leg.start())
        # Failed write clears _last_key and flags _needs_retry so next apply retries without reconcile.
        self.assertEqual(pm.apply_legs([leg], 'balanced', False, 'battery'), [])
        self.assertTrue(leg._needs_retry)
        self.assertIsNone(leg._last_key)
        fail['on'] = False
        self.assertEqual(pm.apply_legs([leg], 'balanced', False, 'battery'), ['wifi_ps'])
        self.assertFalse(leg._needs_retry)
        self.assertEqual(self.states['wlan0'], 'on')
        # External writer (e.g. NM dispatcher) flips state back to off; reconcile restores it.
        self.states['wlan0'] = 'off'
        self.assertEqual(pm.apply_legs([leg], 'balanced', False, 'battery', reconcile_wifi=True), ['wifi_ps'])
        self.assertEqual(self.states['wlan0'], 'on')
        # Hotplug baseline is saved BEFORE set_ps writes the new state.
        saved_order.clear()
        self.add_iface('wlan1', 'apple_centauri', ps='off')
        self.assertEqual(pm.apply_legs([leg], 'balanced', False, 'battery', reconcile_wifi=True), ['wifi_ps'])
        self.assertEqual(saved_order[0][0], 'save')
        self.assertEqual(saved_order[0][1]['wifi_ps:wlan1'], 'off')
        self.assertEqual(saved_order[1], ('set', 'wlan1', 'on'))

    def test_stop_preserves_unreadable_baselines_but_respects_overrides(self):
        for name in ('wlan0', 'wlan1', 'wlan2'):
            self.add_iface(name, 'brcmfmac')
        leg = self.make_leg()
        leg.start()
        leg.apply('power-saver')
        self.nm_auto.update(wlan0=None, wlan1=False)
        self.states['wlan2'] = None
        self.writes.clear()
        self.assertEqual(leg.end(), {'wifi_ps:wlan0': 'off', 'wifi_ps:wlan2': 'off'})
        self.assertEqual(self.writes, [])

    def test_transient_nm_lookup_error_fails_closed_and_retries(self):
        self.add_iface('wlan0', 'brcmfmac', ps='off', nm_auto=None)
        leg = self.make_leg()
        self.assertTrue(leg.start())
        # Transient nmcli timeout (None): do not overwrite, schedule retry.
        self.assertEqual(pm.apply_legs([leg], 'power-saver', False, 'adapter'), [])
        self.assertEqual(self.states['wlan0'], 'off')
        self.assertTrue(leg._needs_retry)
        self.assertIsNone(leg._last_key)
        # Once nmcli recovers and reports default (True), retry succeeds.
        self.nm_auto['wlan0'] = True
        self.assertEqual(pm.apply_legs([leg], 'power-saver', False, 'adapter', reconcile_wifi=True), ['wifi_ps'])
        self.assertEqual(self.states['wlan0'], 'on')
        self.assertFalse(leg._needs_retry)


class GpuIdle(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.drm = Path(self.tmp.name) / 'drm'
        dev = self.drm / 'card0' / 'device'
        dev.mkdir(parents=True)
        self.idle_file = dev / 'idle_off_delay_ms'
        self.idle_file.write_text('16\n')
        self.base_conf = {
            'rt_floor': 'off', 'aspm': 'off', 'eas': 'off', 'platform': 'off',
            'wifi_ps': 'off', 'dirty_writeback': 'off', 'nmi_watchdog': 'off',
            'cpuidle_gov': 'off', '_drm_root': str(self.drm),
        }

    def tearDown(self):
        self.tmp.cleanup()

    def test_battery_and_power_saver_pin_2ms_and_restore_on_ac(self):
        legs = pm.legs_from_config(self.base_conf)
        self.assertEqual([leg.name for leg in legs], ['gpu_idle'])
        leg = legs[0]
        self.assertTrue(leg.start())
        self.assertEqual(leg.baseline, '16')
        # AC balanced stays at boot baseline 16.
        self.assertEqual(pm.apply_legs([leg], 'balanced', False, 'adapter'), [])
        self.assertEqual(self.idle_file.read_text().strip(), '16')
        # Battery balanced pins 2 ms.
        self.assertEqual(pm.apply_legs([leg], 'balanced', False, 'battery'), ['gpu_idle'])
        self.assertEqual(self.idle_file.read_text().strip(), '2')
        # AC balanced restores 16 ms.
        self.assertEqual(pm.apply_legs([leg], 'balanced', False, 'adapter'), ['gpu_idle'])
        self.assertEqual(self.idle_file.read_text().strip(), '16')
        # Power saver pins 2 ms even on AC.
        self.assertEqual(pm.apply_legs([leg], 'power-saver', False, 'adapter'), ['gpu_idle'])
        self.assertEqual(self.idle_file.read_text().strip(), '2')
        # Daemon stop restores boot baseline 16.
        leg.end()
        self.assertEqual(self.idle_file.read_text().strip(), '16')

    def test_crash_recovery_preserves_saved_baseline_and_rejects_bad_config(self):
        saved = Path(self.tmp.name) / 'baselines.json'
        leg = pm.legs_from_config(self.base_conf)[0]
        self.assertTrue(leg.start())
        leg._on_baseline = lambda: pm.save_baselines([leg], str(saved))
        pm.save_baselines([leg], str(saved))
        leg.apply('power-saver', 'battery')
        self.assertEqual(self.idle_file.read_text().strip(), '2')
        # Simulated restart sees '2' in sysfs and owned saved baseline '16'.
        conf = dict(self.base_conf, **{'gpu_idle.performance': '9999', 'gpu_idle.balanced.adapter': '40'})
        leg2 = pm.legs_from_config(conf)[0]
        self.assertTrue(leg2.start(pm.load_baselines(str(saved))))
        self.assertEqual(leg2.baseline, '16')
        self.assertTrue(leg2.apply('balanced', 'adapter'))
        self.assertEqual(self.idle_file.read_text().strip(), '40')
        # Invalid 9999 was ignored, so performance restores baseline 16.
        self.assertTrue(leg2.apply('performance', 'adapter'))
        self.assertEqual(self.idle_file.read_text().strip(), '16')

    def _make_stateful_sysfs(self, dt_default=2, init_ms=2, init_override=False, legacy_no_auto=False):
        """Simulate Asahi idle_off_delay_ms + idle_off_delay_mode sysfs ABI."""
        state = {
            'dt_default': int(dt_default),
            'ms': int(init_ms),
            'override': bool(init_override),
            'writes': [],
            'fail_read_after_auto': False,
            'fail_write_errno': None,
            'legacy_no_auto': bool(legacy_no_auto),
        }
        ms_path = str(self.idle_file)
        mode_path = str(self.idle_file.parent / 'idle_off_delay_mode')
        # Ensure sibling mode file exists unless legacy_no_auto wants absent
        if not legacy_no_auto:
            Path(mode_path).write_text('manual\n' if init_override else 'auto\n')
        real_open = open

        class FakeFile:
            def __init__(self, path, mode):
                self.path = path
                self.mode = mode
                self.buf = []

            def __enter__(self):
                return self

            def __exit__(self, *_):
                if 'w' in self.mode:
                    val = ''.join(self.buf).strip()
                    if state['fail_write_errno'] is not None:
                        raise OSError(state['fail_write_errno'], 'injected write failure')
                    state['writes'].append(val)
                    if val == 'auto':
                        if state['legacy_no_auto']:
                            raise OSError(errno.EINVAL, 'Invalid argument')
                        state['ms'] = state['dt_default']
                        state['override'] = False
                        Path(ms_path).write_text(f"{state['ms']}\n")
                        Path(mode_path).write_text('auto\n')
                    else:
                        ms = int(val)
                        state['ms'] = ms
                        state['override'] = True
                        Path(ms_path).write_text(f"{state['ms']}\n")
                        if not state['legacy_no_auto']:
                            Path(mode_path).write_text('manual\n')
                return False

            def write(self, data):
                self.buf.append(data)
                return len(data)

            def read(self):
                if self.path == ms_path:
                    if state['fail_read_after_auto'] and state['writes'] and state['writes'][-1] == 'auto':
                        state['fail_read_after_auto'] = False
                        raise OSError(errno.EIO, 'transient reset readback error')
                    return f"{state['ms']}\n"
                if self.path == mode_path:
                    if state['legacy_no_auto']:
                        raise FileNotFoundError(errno.ENOENT, 'No such file', mode_path)
                    return 'manual\n' if state['override'] else 'auto\n'
                raise AssertionError(f'unexpected read {self.path}')

        def fake_open(path, mode='r', *args, **kwargs):
            if str(path) in (ms_path, mode_path):
                return FakeFile(str(path), mode)
            return real_open(path, mode, *args, **kwargs)

        return state, fake_open

    def test_crash_recovery_distinguishes_explicit_2_from_adaptive_2(self):
        state, fake_open = self._make_stateful_sysfs(dt_default=2, init_ms=2, init_override=False)
        saved = Path(self.tmp.name) / 'baselines.json'
        with mock.patch('builtins.open', side_effect=fake_open):
            leg = pm.legs_from_config(self.base_conf)[0]
            self.assertTrue(leg.start())
            leg._on_baseline = lambda: pm.save_baselines([leg], str(saved))
            pm.save_baselines([leg], str(saved))
            # Battery pins explicit 2 (sets bit 31) and persists ownership before writing.
            self.assertTrue(leg.apply('balanced', 'battery'))
            self.assertTrue(state['override'])
            self.assertEqual(state['writes'], ['2'])
            # Simulated crash + restart on AC: readback is still numeric '2', but
            # saved baseline was 'auto:2' with '#owned'='1' -> must restore 'auto'!
            leg2 = pm.legs_from_config(self.base_conf)[0]
            self.assertTrue(leg2.start(pm.load_baselines(str(saved))))
            leg2._on_baseline = lambda: pm.save_baselines([leg2], str(saved))
            self.assertTrue(leg2.apply('balanced', 'adapter'))
            self.assertFalse(state['override'])
            self.assertEqual(state['writes'], ['2', 'auto'])
            # Repeated AC apply performs zero redundant writes.
            self.assertFalse(leg2.apply('balanced', 'adapter'))
            self.assertEqual(state['writes'], ['2', 'auto'])

    def test_explicit_numeric_baseline_preserved_never_writes_auto(self):
        state, fake_open = self._make_stateful_sysfs(dt_default=2, init_ms=16, init_override=True)
        with mock.patch('builtins.open', side_effect=fake_open):
            leg = pm.legs_from_config(self.base_conf)[0]
            self.assertTrue(leg.start())
            self.assertTrue(leg.apply('balanced', 'battery'))
            self.assertEqual(state['ms'], 2)
            # Leaving battery restores explicit 16 ms without ever writing 'auto'.
            self.assertTrue(leg.apply('balanced', 'adapter'))
            self.assertEqual(state['ms'], 16)
            self.assertTrue(state['override'])
            self.assertEqual(state['writes'], ['2', '16'])
            self.assertFalse(leg.apply('balanced', 'adapter'))
            self.assertEqual(state['writes'], ['2', '16'])

    def test_transient_readback_error_does_not_repin_override_and_end_returns_failed(self):
        state, fake_open = self._make_stateful_sysfs(dt_default=2, init_ms=2, init_override=False)
        with mock.patch('builtins.open', side_effect=fake_open):
            leg = pm.legs_from_config(self.base_conf)[0]
            self.assertTrue(leg.start())
            self.assertTrue(leg.apply('power-saver', 'battery'))
            self.assertTrue(state['override'])
            # Transient read error immediately after 'auto' write must NOT fall back to writing '2'.
            state['fail_read_after_auto'] = True
            self.assertFalse(leg.apply('balanced', 'adapter'))
            self.assertEqual(state['writes'], ['2', 'auto'])
            self.assertFalse(state['override'])
            self.assertTrue(leg._needs_retry)
            # Next retry verifies clean restoration.
            self.assertTrue(leg.apply('balanced', 'adapter'))
            self.assertFalse(leg._needs_retry)
            # Re-pin, then inject write EIO on end() -> end() returns failed baseline map.
            self.assertTrue(leg.apply('power-saver', 'battery'))
            state['fail_write_errno'] = errno.EIO
            failed = leg.end()
            self.assertIn(str(self.idle_file), failed)
            self.assertEqual(failed[str(self.idle_file) + pm.GPU_IDLE_OWNED_SUFFIX], '1')

    def test_late_gpu_probe_and_same_path_reprobe(self):
        empty_drm = Path(self.tmp.name) / 'empty_drm'
        empty_drm.mkdir()
        conf = dict(self.base_conf, _drm_root=str(empty_drm))
        saved_events = []
        leg = pm.legs_from_config(conf)[0]
        # Must stay alive even when no GPU has probed yet.
        self.assertTrue(leg.start())
        leg._on_baseline = lambda: saved_events.append(dict(leg.baselines()))
        self.assertFalse(leg.apply('balanced', 'battery'))
        # Late GPU probe appears!
        dev = empty_drm / 'card0' / 'device'
        dev.mkdir(parents=True)
        idle_f = dev / 'idle_off_delay_ms'
        mode_f = dev / 'idle_off_delay_mode'
        idle_f.write_text('16\n')
        mode_f.write_text('manual\n')
        self.assertTrue(leg.apply('balanced', 'battery'))
        self.assertEqual(idle_f.read_text().strip(), '2')
        self.assertTrue(saved_events)
        # Same-path reprobe (new inode + reset to auto/16) is detected and re-applied.
        idle_f.unlink()
        idle_f.write_text('16\n')
        mode_f.write_text('auto\n')
        self.assertTrue(leg.apply('balanced', 'battery'))
        self.assertEqual(idle_f.read_text().strip(), '2')
        self.assertTrue(pm.is_drm_event(b'add@/devices/gpu/drm/card0\0ACTION=add\0SUBSYSTEM=drm\0'))
        self.assertFalse(pm.is_drm_event(b'add@/devices/net/wlan0\0ACTION=add\0SUBSYSTEM=net\0'))

    def test_failed_persistence_blocks_first_gpu_idle_mutation(self):
        state, fake_open = self._make_stateful_sysfs(dt_default=2, init_ms=2, init_override=False)
        with mock.patch('builtins.open', side_effect=fake_open):
            leg = pm.legs_from_config(self.base_conf)[0]
            self.assertTrue(leg.start())
            leg._on_baseline = lambda: False  # simulate ENOSPC baseline save failure
            self.assertFalse(leg.apply('balanced', 'battery'))
            self.assertEqual(state['writes'], [])
            self.assertFalse(state['override'])
            self.assertEqual(leg._owned, set())
            self.assertTrue(leg._needs_retry)
            # Once persistence recovers, write proceeds cleanly.
            leg._on_baseline = lambda: True
            self.assertTrue(leg.apply('balanced', 'battery'))
            self.assertEqual(state['writes'], ['2'])
            self.assertTrue(state['override'])

    def test_unowned_admin_change_preserved_and_invalid_auto_readback_no_numeric_fallback(self):
        state, fake_open = self._make_stateful_sysfs(dt_default=2, init_ms=2, init_override=False)
        with mock.patch('builtins.open', side_effect=fake_open):
            leg = pm.legs_from_config(self.base_conf)[0]
            self.assertTrue(leg.start())
            # Admin externally sets manual 42 while unowned on AC: must NOT write 'auto'.
            state['ms'] = 42
            state['override'] = True
            self.assertFalse(leg.apply('balanced', 'adapter'))
            self.assertEqual(state['writes'], [])
            self.assertEqual(leg._baselines[str(self.idle_file)], ('manual', '42'))

        # Invalid/empty readback after 'auto' must NOT write numeric baseline or clear ownership.
        state2, fake_open2 = self._make_stateful_sysfs(dt_default=2, init_ms=2, init_override=False)
        with mock.patch('builtins.open', side_effect=fake_open2):
            leg2 = pm.legs_from_config(self.base_conf)[0]
            self.assertTrue(leg2.start())
            self.assertTrue(leg2.apply('balanced', 'battery'))
            self.assertEqual(state2['writes'], ['2'])
            # Force invalid readback right after 'auto' succeeds.
            orig_cv = pm.current_value
            calls = [0]

            def bad_readback(p):
                calls[0] += 1
                if str(p) == str(self.idle_file) and state2['writes'] and state2['writes'][-1] == 'auto':
                    return ''
                return orig_cv(p)

            with mock.patch.object(pm, 'current_value', side_effect=bad_readback):
                self.assertFalse(leg2.apply('balanced', 'adapter'))
            self.assertEqual(state2['writes'], ['2', 'auto'])
            self.assertIn(str(self.idle_file), leg2._owned)
            self.assertTrue(leg2._needs_retry)

    def test_partial_gpu_discovery_failure_triggers_retry(self):
        # card0 is readable, card1 is temporarily unreadable -> must schedule retry.
        dev1 = self.drm / 'card1' / 'device'
        dev1.mkdir(parents=True)
        (dev1 / 'idle_off_delay_ms').write_text('not-a-number\n')
        leg = pm.legs_from_config(self.base_conf)[0]
        self.assertTrue(leg.start())
        self.assertTrue(leg._needs_retry)
        leg.apply('balanced', 'adapter')
        self.assertTrue(leg._needs_retry)
        (dev1 / 'idle_off_delay_ms').write_text('16\n')
        leg.apply('balanced', 'adapter')
        self.assertIn(str(dev1 / 'idle_off_delay_ms'), leg._baselines)
        self.assertFalse(leg._needs_retry)

    def test_aspm_deferred_until_delayed_brcmfmac_probe_completes(self):
        aspm_file = Path(self.tmp.name) / 'policy'
        aspm_file.write_text('[default] performance powersave powersupersave\n')
        pci_root = Path(self.tmp.name) / 'pci'
        wifi_dev = pci_root / '0000:01:00.0'
        bt_dev = pci_root / '0000:01:00.1'
        wifi_dev.mkdir(parents=True)
        bt_dev.mkdir(parents=True)
        (wifi_dev / 'vendor').write_text('0x14e4\n')
        (wifi_dev / 'class').write_text('0x028000\n')
        (bt_dev / 'vendor').write_text('0x14e4\n')
        (bt_dev / 'class').write_text('0x028000\n')
        # Neither Wi-Fi nor BT driver bound yet: battery & Power Saver must retain [default].
        leg = pm.AspmLeg(str(aspm_file), {'power-saver': 'powersupersave', 'balanced.battery': 'powersupersave'},
                         pci_root=str(pci_root))
        self.assertTrue(leg.start())
        self.assertFalse(leg.apply('balanced', 'battery'))
        self.assertTrue(leg._needs_retry)
        self.assertIn('[default]', aspm_file.read_text())
        self.assertFalse(leg.apply('power-saver', 'battery'))
        self.assertTrue(leg._needs_retry)
        self.assertIn('[default]', aspm_file.read_text())
        # Drivers bind, but brcmfmac has not created its netdev yet (reset/fw still running).
        drv_root = Path(self.tmp.name) / 'drivers'
        (drv_root / 'brcmfmac').mkdir(parents=True)
        (drv_root / 'hci_bcm4377').mkdir(parents=True)
        (wifi_dev / 'driver').symlink_to(drv_root / 'brcmfmac')
        (bt_dev / 'driver').symlink_to(drv_root / 'hci_bcm4377')
        self.assertFalse(leg.apply('balanced', 'battery'))
        self.assertTrue(leg._needs_retry)
        # brcmfmac finishes probe/reset and registers wlan0, BUT hci_bcm4377 has NOT
        # yet registered bluetooth/hci0 (Bluetooth FLR may still be running) -> still NOT ready!
        (wifi_dev / 'net' / 'wlan0').mkdir(parents=True)
        self.assertFalse(leg.apply('balanced', 'battery'))
        self.assertTrue(leg._needs_retry)
        self.assertIn('[default]', aspm_file.read_text())
        # Once hci_bcm4377 registers bluetooth/hci0, powersupersave engages cleanly.
        (bt_dev / 'bluetooth' / 'hci0').mkdir(parents=True)
        self.assertTrue(leg.apply('balanced', 'battery'))
        self.assertFalse(leg._needs_retry)
        self.assertEqual(aspm_file.read_text().strip(), 'powersupersave')
        self.assertTrue(pm.is_pci_event(b'bind@/devices/pci0000:00/0000:01:00.0\0ACTION=bind\0SUBSYSTEM=pci\0'))
        self.assertTrue(pm.is_bluetooth_event(b'add@/devices/pci0000:00/0000:01:00.1/bluetooth/hci0\0ACTION=add\0SUBSYSTEM=bluetooth\0'))
        # Indeterminate PCI root listing or attribute read fails closed (False).
        self.assertFalse(pm._pci_aspm_ready(str(Path(self.tmp.name) / 'nonexistent_pci_root')))
        (wifi_dev / 'vendor').unlink()
        self.assertFalse(pm._pci_aspm_ready(str(pci_root)))

    def test_gpu_admin_change_immediately_before_override_and_failed_reprobe_token(self):
        state, fake_open = self._make_stateful_sysfs(dt_default=2, init_ms=20, init_override=True)
        with mock.patch('builtins.open', side_effect=fake_open):
            leg = pm.legs_from_config(self.base_conf)[0]
            self.assertTrue(leg.start())
            # Admin changes unowned GPU from 20 -> 77 right before switching to battery.
            state['ms'] = 77
            state['override'] = True
            self.assertTrue(leg.apply('balanced', 'battery'))
            self.assertEqual(state['ms'], 2)
            # Returning to AC must restore admin's 77, NOT stale 20!
            self.assertTrue(leg.apply('balanced', 'adapter'))
            self.assertEqual(state['ms'], 77)
            self.assertEqual(state['writes'], ['2', '77'])

        # Failed read on replaced device token must NOT commit the new token.
        dev = self.drm / 'card0' / 'device'
        self.idle_file.write_text('20\n')
        mode_f = dev / 'idle_off_delay_mode'
        mode_f.write_text('manual\n')
        leg2 = pm.legs_from_config(self.base_conf)[0]
        self.assertTrue(leg2.start())
        old_token = leg2._dev_tokens[str(self.idle_file)]
        self.idle_file.unlink()
        self.idle_file.write_text('not-a-number\n')
        leg2.apply('balanced', 'adapter')
        self.assertEqual(leg2._dev_tokens[str(self.idle_file)], old_token)
        self.assertTrue(leg2._needs_retry)
        self.idle_file.write_text('55\n')
        leg2.apply('balanced', 'adapter')
        self.assertEqual(leg2._baselines[str(self.idle_file)], ('manual', '55'))

    def test_load_baselines_status_and_generic_leg_end_and_wifi_persistence_gate(self):
        missing = Path(self.tmp.name) / 'no_such_baselines.json'
        self.assertEqual(pm.load_baselines_status(str(missing)), ('missing', {}))
        corrupt = Path(self.tmp.name) / 'corrupt.json'
        corrupt.write_text('{not json')
        self.assertEqual(pm.load_baselines_status(str(corrupt)), ('error', {}))
        good = Path(self.tmp.name) / 'good.json'
        good.write_text('{"a": "1"}')
        self.assertEqual(pm.load_baselines_status(str(good)), ('loaded', {'a': '1'}))

        # Generic Leg.end() must return failed baseline map on restore OSError.
        p = Path(self.tmp.name) / 'aspm_policy'
        p.write_text('[default] powersupersave\n')
        leg = pm.Leg('aspm', str(p), {'power-saver': 'powersupersave'})
        self.assertTrue(leg.start())
        self.assertTrue(leg.apply('power-saver'))
        with mock.patch('builtins.open', side_effect=OSError(errno.EIO, 'bus error')):
            failed = leg.end()
        self.assertEqual(failed, {str(p): 'default'})

        # WifiPowersaveLeg must NOT write power_save if hotplug baseline persistence fails.
        net = Path(self.tmp.name) / 'net'
        drv = Path(self.tmp.name) / 'drv' / 'brcmfmac'
        drv.mkdir(parents=True)
        dev_dir = net / 'wlan0' / 'device'
        dev_dir.mkdir(parents=True)
        (net / 'wlan0' / 'wireless').mkdir()
        (dev_dir / 'driver').symlink_to(drv)
        writes = []
        wconf = {
            'rt_floor': 'off', 'aspm': 'off', 'eas': 'off', 'platform': 'off',
            'dirty_writeback': 'off', 'nmi_watchdog': 'off', 'gpu_idle': 'off', 'cpuidle_gov': 'off',
            '_net_root': str(net), '_wifi_iw_available': True,
            '_wifi_is_managed': lambda _if: True,
            '_wifi_get_ps': lambda _if: 'off',
            '_wifi_set_ps': lambda iface, val: writes.append((iface, val)) or True,
            '_wifi_nm_allows': lambda _if: True,
        }
        wleg = pm.legs_from_config(wconf)[0]
        wleg.start()
        wleg._baselines.clear()  # simulate late hotplug interface
        wleg._on_baseline = lambda: False
        self.assertFalse(wleg.apply('power-saver'))
        self.assertEqual(writes, [])
        self.assertTrue(wleg._needs_retry)
        wleg._on_baseline = lambda: True
        self.assertTrue(wleg.apply('power-saver'))
        self.assertEqual(writes, [('wlan0', 'on')])

    def test_service_unit_preserves_runtime_directory_across_stop(self):
        unit = (Path(__file__).resolve().parents[1] / 'power' / 'aurora-power-modes.service').read_text()
        self.assertIn('RuntimeDirectoryPreserve=yes', unit)


class CpuidleGov(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cpuidle = Path(self.tmp.name) / 'cpuidle'
        self.cpuidle.mkdir()
        self.cur = self.cpuidle / 'current_governor'
        self.avail = self.cpuidle / 'available_governors'
        self.cur.write_text('menu\n')
        self.avail.write_text('ladder menu teo\n')
        self.base_conf = {
            'rt_floor': 'off', 'aspm': 'off', 'eas': 'off', 'platform': 'off',
            'wifi_ps': 'off', 'dirty_writeback': 'off', 'nmi_watchdog': 'off',
            'gpu_idle': 'off', '_cpuidle_root': str(self.cpuidle),
        }

    def tearDown(self):
        self.tmp.cleanup()

    def test_selects_teo_on_battery_and_skips_when_unavailable(self):
        leg = pm.legs_from_config(self.base_conf)[0]
        self.assertTrue(leg.start())
        self.assertEqual(pm.apply_legs([leg], 'balanced', False, 'adapter'), [])
        self.assertEqual(pm.apply_legs([leg], 'balanced', False, 'battery'), ['cpuidle_gov'])
        self.assertEqual(self.cur.read_text().strip(), 'teo')
        leg.end()
        self.assertEqual(self.cur.read_text().strip(), 'menu')

        # Without teo in available_governors, leg disables cleanly.
        self.avail.write_text('ladder menu\n')
        leg2 = pm.legs_from_config(self.base_conf)[0]
        self.assertFalse(leg2.start())


class DirtyWritebackAndNmi(unittest.TestCase):
    def test_dirty_writeback_floor_at_baseline_and_nmi_watchdog(self):
        with tempfile.TemporaryDirectory() as t:
            wb = Path(t) / 'dirty_writeback_centisecs'
            wb.write_text('500\n')
            nmi = Path(t) / 'nmi_watchdog'
            nmi.write_text('1\n')
            legs_spec = {
                'dirty_writeback': (str(wb), {'power-saver': '3000', 'balanced.battery': '1500'}),
                'nmi_watchdog': (str(nmi), {'power-saver': '0', 'balanced.battery': '0'}),
            }
            conf = {'platform': 'off', 'wifi_ps': 'off', 'gpu_idle': 'off', 'cpuidle_gov': 'off'}
            legs = pm.legs_from_config(conf, legs_spec)
            for leg in legs:
                self.assertTrue(leg.start())
            self.assertEqual(pm.apply_legs(legs, 'balanced', False, 'battery'),
                             ['dirty_writeback', 'nmi_watchdog'])
            self.assertEqual(wb.read_text().strip(), '1500')
            self.assertEqual(nmi.read_text().strip(), '0')
            self.assertEqual(pm.apply_legs(legs, 'power-saver', False, 'battery'), ['dirty_writeback'])
            self.assertEqual(wb.read_text().strip(), '3000')
            self.assertEqual(pm.apply_legs(legs, 'balanced', False, 'adapter'),
                             ['dirty_writeback', 'nmi_watchdog'])
            self.assertEqual(wb.read_text().strip(), '500')
            self.assertEqual(nmi.read_text().strip(), '1')

            # Admin baseline higher than default (6000 > 1500/3000) is never shortened on battery.
            wb.write_text('6000\n')
            legs2 = pm.legs_from_config(conf, {'dirty_writeback': legs_spec['dirty_writeback']})
            self.assertTrue(legs2[0].start())
            self.assertEqual(pm.apply_legs(legs2, 'balanced', False, 'battery'), [])
            self.assertEqual(pm.apply_legs(legs2, 'power-saver', False, 'battery'), [])
            self.assertEqual(wb.read_text().strip(), '6000')
            # Explicit admin config override still wins.
            conf_override = dict(conf, **{'dirty_writeback.balanced.battery': '2000'})
            legs3 = pm.legs_from_config(conf_override, {'dirty_writeback': legs_spec['dirty_writeback']})
            self.assertTrue(legs3[0].start())
            self.assertEqual(pm.apply_legs(legs3, 'balanced', False, 'battery'), ['dirty_writeback'])
            self.assertEqual(wb.read_text().strip(), '2000')


            # Production default policy sets 1500 for both power-saver and balanced.battery,
            # and preserves 0 (disabled periodic writeback) unless overridden in config.
            prod_spec = {'dirty_writeback': (str(wb), pm.LEGS['dirty_writeback'][1])}
            self.assertEqual(pm.LEGS['dirty_writeback'][1],
                             {'power-saver': '1500', 'balanced.battery': '1500'})
            wb.write_text('0\n')
            legs_zero = pm.legs_from_config(conf, prod_spec)
            self.assertTrue(legs_zero[0].start())
            self.assertEqual(pm.apply_legs(legs_zero, 'balanced', False, 'battery'), [])
            self.assertEqual(pm.apply_legs(legs_zero, 'power-saver', False, 'battery'), [])
            self.assertEqual(wb.read_text().strip(), '0')
            # Explicit admin config override still overrides baseline 0.
            legs_zero_ov = pm.legs_from_config(
                dict(conf, **{'dirty_writeback.balanced.battery': '2000'}), prod_spec)
            self.assertTrue(legs_zero_ov[0].start())
            self.assertEqual(pm.apply_legs(legs_zero_ov, 'balanced', False, 'battery'),
                             ['dirty_writeback'])
            self.assertEqual(wb.read_text().strip(), '2000')
            # Standard 500 -> 1500 on battery and power-saver, 3000 stays 3000.
            wb.write_text('500\n')
            legs_prod = pm.legs_from_config(conf, prod_spec)
            self.assertTrue(legs_prod[0].start())
            self.assertEqual(pm.apply_legs(legs_prod, 'power-saver', False, 'battery'),
                             ['dirty_writeback'])
            self.assertEqual(wb.read_text().strip(), '1500')
            wb.write_text('3000\n')
            legs_hi = pm.legs_from_config(conf, prod_spec)
            self.assertTrue(legs_hi[0].start())
            self.assertEqual(pm.apply_legs(legs_hi, 'power-saver', False, 'battery'), [])
            self.assertEqual(wb.read_text().strip(), '3000')


class Round4Regressions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_r4_07_load_baselines_atomic_validation_utf8_recursion_and_no_delete_on_stop(self):
        # Non-string values and empty keys must be rejected atomically (never stripped).
        for name, payload in (
            ('mixed_int.json', '{"/valid": "1", "/bad": 2}'),
            ('null_val.json', '{"/valid": "1", "/bad": null}'),
            ('bool_val.json', '{"/valid": true}'),
            ('list_val.json', '{"/valid": ["1"]}'),
            ('empty_key.json', '{"": "1", "/valid": "1"}'),
            ('deep_nest.json', '{"a":' * 2000 + '1' + '}' * 2000),
        ):
            p = self.base / name
            p.write_text(payload)
            self.assertEqual(pm.load_baselines_status(str(p)), ('error', {}), name)

        # Invalid UTF-8 bytes must return ('error', {}), never raise UnicodeDecodeError.
        bad_utf8 = self.base / 'bad_utf8.json'
        raw_bad = b'\xff\xfe\x80not-utf8'
        bad_utf8.write_bytes(raw_bad)
        self.assertEqual(pm.load_baselines_status(str(bad_utf8)), ('error', {}))

        # RecursionError during JSON parsing must return ('error', {}), never propagate.
        with mock.patch.object(pm.json, 'load', side_effect=RecursionError('maximum recursion depth exceeded')):
            self.assertEqual(pm.load_baselines_status(str(self.base / 'mixed_int.json')), ('error', {}))

        # Shutdown while baseline loading is blocked must NEVER delete or overwrite the file.
        for bad_file, expected_bytes in (
            (bad_utf8, raw_bad),
            (self.base / 'mixed_int.json', b'{"/valid": "1", "/bad": 2}'),
        ):
            signals = {}
            status_path = self.base / 'status.json'
            r, w = os.pipe()
            mon = types.SimpleNamespace(stdout=os.fdopen(r, 'rb', buffering=0), wait=lambda **_: None)
            self.addCleanup(mon.stdout.close)
            self.addCleanup(lambda fd=w: os.close(fd))

            def fake_select(watched, _w, _x, _timeout):
                signals[signal.SIGTERM](signal.SIGTERM, None)
                return [], [], []

            with mock.patch.object(pm, 'BASELINES', str(bad_file)), \
                 mock.patch.object(pm, 'STATUS', str(status_path)), \
                 mock.patch.object(pm, 'load_config', lambda: {'rt_floor': 'off', 'aspm': 'off', 'eas': 'off',
                                                                'platform': 'off', 'wifi_ps': 'off', 'gpu_idle': 'off',
                                                                'cpuidle_gov': 'off', 'dirty_writeback': 'off',
                                                                'nmi_watchdog': 'off'}), \
                 mock.patch.object(pm, 'monitor', lambda **_: mon), \
                 mock.patch.object(pm, 'uevents', lambda: None), \
                 mock.patch.object(pm, 'power_source', lambda: 'adapter'), \
                 mock.patch.object(pm, 'active_profile', lambda: 'balanced'), \
                 mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
                 mock.patch.object(pm, 'log', lambda *_: None), \
                 mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
                 mock.patch.object(pm.select, 'select', fake_select):
                pm.main()
            self.assertTrue(bad_file.exists())
            self.assertEqual(bad_file.read_bytes(), expected_bytes)

    def test_r4_16_delayed_baseline_recovery_wires_monitor_uevents_inhibitor_and_reconcile(self):
        # Set up cluster, wifi, and gpu legs with low_power_mode=never so initial
        # blocked startup has no uevents and no sleep/network monitor subscriptions.
        cpu_root = self.base / 'cpu'
        for c in (6, 7):
            d = cpu_root / f'cpu{c}'
            d.mkdir(parents=True)
            (d / 'online').write_text('1\n')
        param = self.base / 'cluster_power_down'
        param.write_text('Y\n')
        debugfs = self.base / 'clusters'
        debugfs.write_text('cluster 1: state=on ready=1 stopped=0 cpus=6-7\n')

        net_root = self.base / 'net'
        drv = self.base / 'drv' / 'brcmfmac'
        drv.mkdir(parents=True)
        wdev = net_root / 'wlan0' / 'device'
        wdev.mkdir(parents=True)
        (net_root / 'wlan0' / 'wireless').mkdir()
        (wdev / 'driver').symlink_to(drv)
        wifi_state = {'wlan0': 'off'}

        drm_root = self.base / 'drm'
        gdev = drm_root / 'card0' / 'device'
        gdev.mkdir(parents=True)
        gpu_idle_f = gdev / 'idle_off_delay_ms'
        gpu_mode_f = gdev / 'idle_off_delay_mode'
        gpu_idle_f.write_text('16\n')
        gpu_mode_f.write_text('manual\n')

        baselines_path = self.base / 'run' / 'baselines.json'
        baselines_path.parent.mkdir(parents=True)
        baselines_path.write_text('{"corrupt": 123}')
        status_path = self.base / 'run' / 'status.json'

        conf = {
            'rt_floor': 'off', 'aspm': 'off', 'eas': 'off', 'platform': 'off',
            'cpuidle_gov': 'off', 'dirty_writeback': 'off', 'nmi_watchdog': 'off',
            'secondary_clusters': 'on',
            '_cpu_root': str(cpu_root),
            '_cluster_param': str(param),
            '_clusters_debugfs': str(debugfs),
            '_net_root': str(net_root),
            '_wifi_iw_available': True,
            '_wifi_is_managed': lambda _if: True,
            '_wifi_get_ps': lambda iface: wifi_state[iface],
            '_wifi_set_ps': lambda iface, val: wifi_state.__setitem__(iface, val) or True,
            '_wifi_nm_allows': lambda _if: True,
            '_drm_root': str(drm_root),
        }

        monitor_calls = []
        created_mons = []
        uevent_calls = [0]
        inhibitor_events = []
        signals = {}

        def fake_monitor(watch_sleep=False, watch_network=False):
            monitor_calls.append((watch_sleep, watch_network))
            r, w = os.pipe()
            if watch_sleep:
                os.write(w, pm.MONITOR_READY_LINE)
            m = types.SimpleNamespace(
                stdout=os.fdopen(r, 'rb', buffering=0),
                terminated=False,
                terminate=lambda: None,
                wait=lambda **_: None,
            )
            def _term(obj=m):
                obj.terminated = True
            m.terminate = _term
            created_mons.append((m, w))
            return m

        def fake_uevents():
            uevent_calls[0] += 1
            a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
            a.close()
            b.setblocking(False)
            return b

        class FakeInhibitor:
            def __init__(self):
                self.active = False

            def acquire(self):
                # Must ONLY acquire after monitor is reconfigured with watch_sleep=True!
                assert monitor_calls and monitor_calls[-1][0] is True
                inhibitor_events.append('acquire')
                self.active = True
                return True

            def release(self):
                inhibitor_events.append('release')
                self.active = False

        select_iter = [0]
        snapshot_before_recovery = {}
        snapshot_after_recovery = {}

        def fake_select(watched, _w, _x, timeout):
            select_iter[0] += 1
            if select_iter[0] == 1:
                # Still blocked on corrupt baselines: bare monitor, no uevents, no mutations.
                snapshot_before_recovery['monitors'] = list(monitor_calls)
                snapshot_before_recovery['uevents'] = uevent_calls[0]
                snapshot_before_recovery['cpu6'] = (cpu_root / 'cpu6' / 'online').read_text().strip()
                snapshot_before_recovery['wifi'] = wifi_state['wlan0']
                snapshot_before_recovery['gpu'] = gpu_idle_f.read_text().strip()
                snapshot_before_recovery['inhibitor'] = list(inhibitor_events)
                # Repair baselines by removing corrupt file so delayed recovery triggers.
                baselines_path.unlink()
                return [], [], []
            # After delayed recovery has run and applied all legs:
            snapshot_after_recovery['monitors'] = list(monitor_calls)
            snapshot_after_recovery['first_mon_closed'] = created_mons[0][0].terminated
            snapshot_after_recovery['uevents'] = uevent_calls[0]
            snapshot_after_recovery['cpu6'] = (cpu_root / 'cpu6' / 'online').read_text().strip()
            snapshot_after_recovery['cpu7'] = (cpu_root / 'cpu7' / 'online').read_text().strip()
            snapshot_after_recovery['wifi'] = wifi_state['wlan0']
            snapshot_after_recovery['gpu'] = gpu_idle_f.read_text().strip()
            snapshot_after_recovery['inhibitor'] = list(inhibitor_events)
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        try:
            with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
                 mock.patch.object(pm, 'STATUS', str(status_path)), \
                 mock.patch.object(pm, 'load_config', lambda: dict(conf)), \
                 mock.patch.object(pm, 'monitor', fake_monitor), \
                 mock.patch.object(pm, 'uevents', fake_uevents), \
                 mock.patch.object(pm, 'SleepInhibitor', FakeInhibitor), \
                 mock.patch.object(pm, 'preparing_for_sleep', lambda: False), \
                 mock.patch.object(pm, 'power_source', lambda: 'battery'), \
                 mock.patch.object(pm, 'active_profile', lambda: 'power-saver'), \
                 mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
                 mock.patch.object(pm, 'log', lambda *_: None), \
                 mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
                 mock.patch.object(pm.select, 'select', fake_select):
                pm.main()
        finally:
            for m, w in created_mons:
                try:
                    m.stdout.close()
                except OSError:
                    pass
                try:
                    os.close(w)
                except OSError:
                    pass

        # Before recovery: no sleep/network subscriptions, no uevents, no mutations.
        self.assertEqual(snapshot_before_recovery['monitors'], [(False, False)])
        self.assertEqual(snapshot_before_recovery['uevents'], 0)
        self.assertEqual(snapshot_before_recovery['cpu6'], '1')
        self.assertEqual(snapshot_before_recovery['wifi'], 'off')
        self.assertEqual(snapshot_before_recovery['gpu'], '16')
        self.assertEqual(snapshot_before_recovery['inhibitor'], [])

        # After delayed recovery: monitor reconfigured with sleep+network, uevents opened,
        # inhibitor acquired, all legs applied cleanly!
        self.assertEqual(snapshot_after_recovery['monitors'], [(False, False), (True, True)])
        self.assertTrue(snapshot_after_recovery['first_mon_closed'])
        self.assertEqual(snapshot_after_recovery['uevents'], 1)
        self.assertEqual(snapshot_after_recovery['cpu6'], '0')
        self.assertEqual(snapshot_after_recovery['cpu7'], '0')
        self.assertEqual(snapshot_after_recovery['wifi'], 'on')
        self.assertEqual(snapshot_after_recovery['gpu'], '2')
        self.assertIn('acquire', snapshot_after_recovery['inhibitor'])

        # Clean shutdown restored everything and released the inhibitor.
        self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '1')
        self.assertEqual((cpu_root / 'cpu7' / 'online').read_text().strip(), '1')
        self.assertEqual(wifi_state['wlan0'], 'off')
        self.assertEqual(gpu_idle_f.read_text().strip(), '16')
        self.assertEqual(inhibitor_events[-1], 'release')

    def test_r4_16_cluster_never_offlines_without_sleep_monitor(self):
        cpu_root = self.base / 'cpu'
        for c in (6, 7):
            d = cpu_root / f'cpu{c}'
            d.mkdir(parents=True)
            (d / 'online').write_text('1\n')
        param = self.base / 'cluster_power_down'
        param.write_text('Y\n')
        debugfs = self.base / 'clusters'
        debugfs.write_text('cluster 1: state=on ready=1 stopped=0 cpus=6-7\n')
        baselines_path = self.base / 'run' / 'baselines.json'
        status_path = self.base / 'run' / 'status.json'
        conf = {
            'rt_floor': 'off', 'aspm': 'off', 'eas': 'off', 'platform': 'off',
            'wifi_ps': 'off', 'gpu_idle': 'off', 'cpuidle_gov': 'off',
            'dirty_writeback': 'off', 'nmi_watchdog': 'off',
            'secondary_clusters': 'on',
            '_cpu_root': str(cpu_root), '_cluster_param': str(param),
            '_clusters_debugfs': str(debugfs),
        }
        signals = {}
        acquired = [0]

        class FakeInhibitor:
            active = False
            def acquire(self):
                acquired[0] += 1
                return True
            def release(self):
                pass

        def fake_select(*_):
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', lambda: dict(conf)), \
             mock.patch.object(pm, 'monitor', lambda **_: None), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'SleepInhibitor', FakeInhibitor), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select):
            pm.main()
        self.assertEqual(acquired[0], 0)
        self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '1')
        self.assertEqual((cpu_root / 'cpu7' / 'online').read_text().strip(), '1')

    def test_r4_17_wifi_discovery_failure_retains_outstanding_baselines_on_end(self):
        net_root = self.base / 'net'
        drv = self.base / 'drv' / 'brcmfmac'
        drv.mkdir(parents=True)
        for iface in ('wlan0', 'wlan1'):
            dev = net_root / iface / 'device'
            dev.mkdir(parents=True)
            (net_root / iface / 'wireless').mkdir()
            (dev / 'driver').symlink_to(drv)
        states = {'wlan0': 'off', 'wlan1': 'off'}
        managed = {'wlan0': True, 'wlan1': True}

        def make_started_leg():
            leg = pm.WifiPowersaveLeg(
                pm.WIFI_PS_DEFAULT_VALUES,
                net_root=str(net_root),
                iw_available=True,
                is_managed=lambda i: managed[i],
                get_ps=lambda i: states[i],
                set_ps=lambda i, v: states.__setitem__(i, v) or True,
                nm_allows=lambda _i: True,
            )
            self.assertTrue(leg.start())
            self.assertTrue(leg.apply('power-saver', 'battery'))
            return leg

        # Case 1: directory enumeration failure (os.listdir raises OSError) during end().
        leg = make_started_leg()
        with mock.patch.object(pm.os, 'listdir', side_effect=OSError(errno.EIO, 'sysfs io error')):
            failed = leg.end()
        self.assertEqual(failed, {'wifi_ps:wlan0': 'off', 'wifi_ps:wlan1': 'off'})
        self.assertEqual(states, {'wlan0': 'on', 'wlan1': 'on'})

        # Case 2: driver symlink readlink failure on wlan1 retains wlan1 while restoring wlan0.
        states.update(wlan0='off', wlan1='off')
        leg = make_started_leg()
        real_readlink = os.readlink
        def fail_wlan1_readlink(p):
            if 'wlan1' in str(p):
                raise OSError(errno.EIO, 'readlink error')
            return real_readlink(p)
        with mock.patch.object(pm.os, 'readlink', side_effect=fail_wlan1_readlink):
            failed = leg.end()
        self.assertEqual(failed, {'wifi_ps:wlan1': 'off'})
        self.assertEqual(states['wlan0'], 'off')
        self.assertEqual(states['wlan1'], 'on')

        # Case 3: transient iw info error (is_managed returns None) retains baseline.
        states.update(wlan0='off', wlan1='off')
        leg = make_started_leg()
        managed['wlan1'] = None
        failed = leg.end()
        self.assertEqual(failed, {'wifi_ps:wlan1': 'off'})
        self.assertEqual(states['wlan0'], 'off')
        managed['wlan1'] = True

        # Case 4: real wifi_iface_is_managed returns None on TimeoutExpired / non-ENODEV error.
        with mock.patch.object(pm.subprocess, 'run', side_effect=subprocess.TimeoutExpired(['iw'], 2)):
            self.assertIsNone(pm.wifi_iface_is_managed('wlan0'))
        with mock.patch.object(pm.subprocess, 'run',
                               return_value=types.SimpleNamespace(returncode=1, stdout='', stderr='command failed: Device or resource busy (-16)')):
            self.assertIsNone(pm.wifi_iface_is_managed('wlan0'))
        with mock.patch.object(pm.subprocess, 'run',
                               return_value=types.SimpleNamespace(returncode=237, stdout='', stderr='command failed: No such device (-19)')):
            self.assertIs(pm.wifi_iface_is_managed('wlan0'), False)

        # Case 5: confirmed disappearance (interface removed, complete==True) drops baseline cleanly.
        states.update(wlan0='off', wlan1='off')
        leg = make_started_leg()
        import shutil
        shutil.rmtree(net_root / 'wlan1')
        failed = leg.end()
        self.assertEqual(failed, {})
        self.assertEqual(states['wlan0'], 'off')

    def test_r4_18_deferred_signal_during_write_completes_bookkeeping_and_restores(self):
        rt = self.base / 'rt_floor'
        rt.write_text('1024\n')
        baselines_path = self.base / 'run' / 'baselines.json'
        status_path = self.base / 'run' / 'status.json'
        signals = {}
        signal_fired = [False]
        r, w = os.pipe()
        mon = types.SimpleNamespace(stdout=os.fdopen(r, 'rb', buffering=0), wait=lambda **_: None)
        self.addCleanup(mon.stdout.close)
        self.addCleanup(lambda: os.close(w))

        real_open = open

        class SignalInjectingWriter:
            def __init__(self, f):
                self._f = f

            def __enter__(self):
                return self

            def write(self, data):
                res = self._f.write(data)
                self._f.flush()
                if not signal_fired[0] and data == '0':
                    signal_fired[0] = True
                    # Simulate SIGTERM arriving immediately after the sysfs write
                    # succeeds, before Leg.apply returns to the event loop!
                    signals[signal.SIGTERM](signal.SIGTERM, None)
                return res

            def __exit__(self, *exc):
                return self._f.__exit__(*exc)

        def wrapped_open(path, mode='r', *args, **kwargs):
            f = real_open(path, mode, *args, **kwargs)
            if str(path) == str(rt) and 'w' in mode:
                return SignalInjectingWriter(f)
            return f

        fake_leg = pm.Leg('rt_floor', str(rt), {'power-saver': '0'})

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _conf: [fake_leg]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch('builtins.open', side_effect=wrapped_open):
            pm.main()

        self.assertTrue(signal_fired[0])
        # Shutdown ran at the safe loop boundary after apply() completed,
        # saw applied=='0', restored '1024', and dropped baselines.json cleanly!
        self.assertEqual(rt.read_text().strip(), '1024')
        self.assertFalse(baselines_path.exists())

    def test_r4_18_self_pipe_wakes_real_select_on_signal(self):
        rt = self.base / 'rt_floor'
        rt.write_text('1024\n')
        baselines_path = self.base / 'run' / 'baselines.json'
        status_path = self.base / 'run' / 'status.json'
        signals = {}
        r, w = os.pipe()
        mon = types.SimpleNamespace(stdout=os.fdopen(r, 'rb', buffering=0), wait=lambda **_: None)
        self.addCleanup(mon.stdout.close)
        self.addCleanup(lambda: os.close(w))
        fake_leg = pm.Leg('rt_floor', str(rt), {'power-saver': '0'})
        real_select = pm.select.select

        def select_with_signal(watched, _w, _x, timeout):
            # Trigger signal right before entering real select(): self-pipe byte
            # must wake real select() immediately even when timeout is None!
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return real_select(watched, _w, _x, 1.0)

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _conf: [fake_leg]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', select_with_signal):
            pm.main()
        self.assertEqual(rt.read_text().strip(), '1024')
        self.assertFalse(baselines_path.exists())

    def test_r4_21_gpu_restart_unowned_baseline_and_invalid_mode_deferral(self):
        drm = self.base / 'drm'
        dev = drm / 'card0' / 'device'
        dev.mkdir(parents=True)
        idle_f = dev / 'idle_off_delay_ms'
        mode_f = dev / 'idle_off_delay_mode'
        # Saved modern UNOWNED entry 'manual:20' while live sysfs changed to 'manual:77'.
        idle_f.write_text('77\n')
        mode_f.write_text('manual\n')
        saved_unowned = {str(idle_f): 'manual:20'}
        leg = pm.GpuIdleLeg(pm.GPU_IDLE_DEFAULT_VALUES, drm_root=str(drm))
        self.assertTrue(leg.start(saved_unowned))
        self.assertEqual(leg._baselines[str(idle_f)], ('manual', '77'))
        self.assertEqual(leg._last_seen[str(idle_f)], ('manual', '77'))
        self.assertEqual(leg._owned, set())
        # Acquiring override then restoring must return to live 77, NEVER obsolete 20!
        self.assertTrue(leg.apply('balanced', 'battery'))
        self.assertEqual(idle_f.read_text().strip(), '2')
        self.assertTrue(leg.apply('balanced', 'adapter'))
        self.assertEqual(idle_f.read_text().strip(), '77')

        # Explicitly owned modern entry 'manual:20' + '#owned':'1' retains 20 and restores it.
        idle_f.write_text('2\n')
        mode_f.write_text('manual\n')
        saved_owned = {str(idle_f): 'manual:20', str(idle_f) + pm.GPU_IDLE_OWNED_SUFFIX: '1'}
        leg_owned = pm.GpuIdleLeg(pm.GPU_IDLE_DEFAULT_VALUES, drm_root=str(drm))
        self.assertTrue(leg_owned.start(saved_owned))
        self.assertEqual(leg_owned._baselines[str(idle_f)], ('manual', '20'))
        self.assertIn(str(idle_f), leg_owned._owned)
        self.assertTrue(leg_owned.apply('balanced', 'adapter'))
        self.assertEqual(idle_f.read_text().strip(), '20')

        # Legacy bare numeric migration: live '2' (daemon target) retains '16' as owned;
        # live '77' (non-target admin setting) adopts live '77'.
        idle_f.write_text('2\n')
        leg_legacy = pm.GpuIdleLeg(pm.GPU_IDLE_DEFAULT_VALUES, drm_root=str(drm))
        self.assertTrue(leg_legacy.start({str(idle_f): '16'}))
        self.assertEqual(leg_legacy._baselines[str(idle_f)], ('manual', '16'))
        self.assertIn(str(idle_f), leg_legacy._owned)
        idle_f.write_text('77\n')
        leg_legacy2 = pm.GpuIdleLeg(pm.GPU_IDLE_DEFAULT_VALUES, drm_root=str(drm))
        self.assertTrue(leg_legacy2.start({str(idle_f): '20'}))
        self.assertEqual(leg_legacy2._baselines[str(idle_f)], ('manual', '77'))
        self.assertEqual(leg_legacy2._owned, set())

        # Invalid mode string ('bogus' or '') MUST be distinguished from missing mode file
        # and defer acquisition without writing to sysfs!
        for bad_mode in ('bogus\n', '\n'):
            idle_f.write_text('16\n')
            mode_f.write_text(bad_mode)
            leg_bad = pm.GpuIdleLeg(pm.GPU_IDLE_DEFAULT_VALUES, drm_root=str(drm))
            self.assertTrue(leg_bad.start())
            self.assertTrue(leg_bad._needs_retry)
            self.assertEqual(leg_bad._baselines, {})
            self.assertFalse(leg_bad.apply('power-saver', 'battery'))
            self.assertTrue(leg_bad._needs_retry)
            self.assertEqual(idle_f.read_text().strip(), '16')

        # Unreadable mode file (OSError EIO) also defers acquisition.
        mode_f.write_text('auto\n')
        real_cv = pm.current_value
        def fail_mode_read(p):
            if str(p) == str(mode_f):
                raise OSError(errno.EIO, 'mode read failed')
            return real_cv(p)
        leg_err = pm.GpuIdleLeg(pm.GPU_IDLE_DEFAULT_VALUES, drm_root=str(drm))
        with mock.patch.object(pm, 'current_value', side_effect=fail_mode_read):
            self.assertTrue(leg_err.start())
            self.assertTrue(leg_err._needs_retry)
            self.assertFalse(leg_err.apply('power-saver', 'battery'))
            self.assertEqual(idle_f.read_text().strip(), '16')

        # Missing mode file (ENOENT, legacy kernel) is explicitly 'absent' and works as 'manual'.
        mode_f.unlink()
        self.assertEqual(pm._read_gpu_idle_mode_status(str(idle_f)), ('absent', None))
        leg_absent = pm.GpuIdleLeg(pm.GPU_IDLE_DEFAULT_VALUES, drm_root=str(drm))
        self.assertTrue(leg_absent.start())
        self.assertFalse(leg_absent._needs_retry)
        self.assertEqual(leg_absent._baselines[str(idle_f)], ('manual', '16'))

    def test_r4_22_pci_aspm_ready_fails_closed_on_readlink_and_malformed_attrs(self):
        pci_root = self.base / 'pci'
        drv_root = self.base / 'drivers'
        (drv_root / 'brcmfmac').mkdir(parents=True)
        (drv_root / 'hci_bcm4377').mkdir(parents=True)
        (drv_root / 'other_drv').mkdir(parents=True)

        # Unrelated valid PCI device (Apple NVMe) is ignored cleanly.
        nvme = pci_root / '0000:00:01.0'
        nvme.mkdir(parents=True)
        (nvme / 'vendor').write_text('0x106b\n')
        (nvme / 'class').write_text('0x010802\n')

        wifi = pci_root / '0000:01:00.0'
        bt = pci_root / '0000:01:00.1'
        wifi.mkdir(parents=True)
        bt.mkdir(parents=True)
        (wifi / 'vendor').write_text('0x14e4\n')
        (wifi / 'class').write_text('0x028000\n')
        (wifi / 'driver').symlink_to(drv_root / 'brcmfmac')
        (wifi / 'net' / 'wlan0').mkdir(parents=True)

        (bt / 'vendor').write_text('0x14e4\n')
        (bt / 'class').write_text('0x028000\n')
        (bt / 'driver').symlink_to(drv_root / 'hci_bcm4377')

        # Without bluetooth/hci*, readiness is False.
        self.assertFalse(pm._pci_aspm_ready(str(pci_root)))

        # Injecting readlink() OSError MUST keep returning False (never fail open via 'driver'!).
        with mock.patch.object(pm.os, 'readlink', side_effect=OSError(errno.EIO, 'readlink failed')):
            self.assertFalse(pm._pci_aspm_ready(str(pci_root)))

        # Once bluetooth/hci0 is registered, normal check succeeds.
        (bt / 'bluetooth' / 'hci0').mkdir(parents=True)
        self.assertTrue(pm._pci_aspm_ready(str(pci_root)))

        # Even when hci0 exists, readlink() error fails closed!
        with mock.patch.object(pm.os, 'readlink', side_effect=OSError(errno.EACCES, 'denied')):
            self.assertFalse(pm._pci_aspm_ready(str(pci_root)))

        # Dangling driver symlink fails closed.
        (bt / 'driver').unlink()
        (bt / 'driver').symlink_to(drv_root / 'nonexistent_driver')
        self.assertFalse(pm._pci_aspm_ready(str(pci_root)))

        # Unrecognized driver on candidate Broadcom function without net/bt registration fails closed.
        (bt / 'driver').unlink()
        (bt / 'driver').symlink_to(drv_root / 'other_drv')
        (bt / 'bluetooth' / 'hci0').rmdir()
        self.assertFalse(pm._pci_aspm_ready(str(pci_root)))
        (bt / 'bluetooth' / 'hci0').mkdir()
        (bt / 'driver').unlink()
        (bt / 'driver').symlink_to(drv_root / 'hci_bcm4377')
        self.assertTrue(pm._pci_aspm_ready(str(pci_root)))

        # Malformed or empty PCI class/vendor strings fail closed!
        for bad_class in ('', '0x0280', '0xzzzzzz', 'invalid'):
            (bt / 'class').write_text(bad_class + '\n')
            self.assertFalse(pm._pci_aspm_ready(str(pci_root)), bad_class)
        (bt / 'class').write_text('0x028000\n')
        for bad_vendor in ('', '0x14e', '14e4', '0xzzzz'):
            (bt / 'vendor').write_text(bad_vendor + '\n')
            self.assertFalse(pm._pci_aspm_ready(str(pci_root)), bad_vendor)
        (bt / 'vendor').write_text('0x14e4\n')
        self.assertTrue(pm._pci_aspm_ready(str(pci_root)))


class Round5Regressions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _make_cluster_fixture(self):
        cpu_root = self.base / 'cpu'
        for c in (6, 7):
            d = cpu_root / f'cpu{c}'
            d.mkdir(parents=True, exist_ok=True)
            (d / 'online').write_text('1\n')
        param = self.base / 'cluster_power_down'
        param.write_text('Y\n')
        debugfs = self.base / 'clusters'
        debugfs.write_text('cluster 1: state=on ready=1 stopped=0 cpus=6-7\n')
        return cpu_root, param, debugfs

    def test_r5_11_cluster_requires_active_inhibitor_and_restores_on_loss(self):
        cpu_root, param, debugfs = self._make_cluster_fixture()
        baselines_path = self.base / 'run' / 'baselines.json'
        status_path = self.base / 'run' / 'status.json'
        conf = {
            'rt_floor': 'off', 'aspm': 'off', 'eas': 'off', 'platform': 'off',
            'wifi_ps': 'off', 'gpu_idle': 'off', 'cpuidle_gov': 'off',
            'dirty_writeback': 'off', 'nmi_watchdog': 'off',
            'secondary_clusters': 'on',
            '_cpu_root': str(cpu_root), '_cluster_param': str(param),
            '_clusters_debugfs': str(debugfs),
        }
        r, w = os.pipe()
        os.write(w, pm.MONITOR_READY_LINE)
        mon = types.SimpleNamespace(stdout=os.fdopen(r, 'rb', buffering=0), terminate=lambda: None, poll=lambda: None)
        self.addCleanup(mon.stdout.close)
        self.addCleanup(lambda: os.close(w))

        inhibitor_state = {'allow': False, 'active': False, 'acquires': 0, 'releases': 0}

        class ToggleInhibitor:
            @property
            def active(self):
                return inhibitor_state['active']

            def acquire(self):
                inhibitor_state['acquires'] += 1
                if inhibitor_state['allow']:
                    inhibitor_state['active'] = True
                    return True
                inhibitor_state['active'] = False
                return False

            def release(self):
                inhibitor_state['releases'] += 1
                inhibitor_state['active'] = False

        signals = {}
        now = [100.0]
        phase = [0]
        obs = {}

        def fake_select(watched, _w, _x, timeout):
            phase[0] += 1
            if phase[0] == 1:
                # Inhibitor failed: CPUs MUST remain online and a bounded retry timeout MUST be armed.
                obs['p1_cpu6'] = (cpu_root / 'cpu6' / 'online').read_text().strip()
                obs['p1_cpu7'] = (cpu_root / 'cpu7' / 'online').read_text().strip()
                obs['p1_timeout'] = timeout
                # Now inhibitor recovers on retry -> CPUs should offline cleanly.
                inhibitor_state['allow'] = True
                now[0] += (timeout or 2.0)
                return [], [], []
            if phase[0] == 2:
                obs['p2_cpu6'] = (cpu_root / 'cpu6' / 'online').read_text().strip()
                obs['p2_cpu7'] = (cpu_root / 'cpu7' / 'online').read_text().strip()
                # Because mock inhibitor has no watch FD, bounded health-check timeout MUST be armed!
                obs['p2_timeout'] = timeout
                # Simulate inhibitor dying at runtime while clusters are offlined!
                inhibitor_state['allow'] = False
                inhibitor_state['active'] = False
                now[0] += (timeout or 2.0)
                return [], [], []
            if phase[0] == 3:
                # Loss of sleep inhibitor while offline MUST immediately restore CPUs online!
                obs['p3_cpu6'] = (cpu_root / 'cpu6' / 'online').read_text().strip()
                obs['p3_cpu7'] = (cpu_root / 'cpu7' / 'online').read_text().strip()
                obs['p3_timeout'] = timeout
                signals[signal.SIGTERM](signal.SIGTERM, None)
                return [], [], []
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', lambda: dict(conf)), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'SleepInhibitor', ToggleInhibitor), \
             mock.patch.object(pm, 'preparing_for_sleep', lambda: False), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select):
            pm.main()

        self.assertEqual((obs['p1_cpu6'], obs['p1_cpu7']), ('1', '1'))
        self.assertIsNotNone(obs['p1_timeout'])
        self.assertLessEqual(obs['p1_timeout'], 2.5)
        self.assertEqual((obs['p2_cpu6'], obs['p2_cpu7']), ('0', '0'))
        self.assertIsNotNone(obs['p2_timeout'])
        self.assertEqual((obs['p3_cpu6'], obs['p3_cpu7']), ('1', '1'))
        self.assertIsNotNone(obs['p3_timeout'])

    def test_r5_12_prepare_for_sleep_restores_cpus_and_releases_inhibitor_immediately(self):
        cpu_root, param, debugfs = self._make_cluster_fixture()
        rt = self.base / 'rt_floor'
        rt.write_text('1024\n')
        baselines_path = self.base / 'run' / 'baselines.json'
        status_path = self.base / 'run' / 'status.json'
        r, w = os.pipe()
        os.write(w, pm.MONITOR_READY_LINE)
        mon = types.SimpleNamespace(stdout=os.fdopen(r, 'rb', buffering=0), terminate=lambda: None, poll=lambda: None)
        self.addCleanup(mon.stdout.close)
        self.addCleanup(lambda: os.close(w))

        order = []
        recording = [False]

        class RecordingClusterLeg(pm.ClusterLeg):
            def prepare_for_sleep(self):
                if recording[0]:
                    order.append('cpu_restore')
                return super().prepare_for_sleep()

        class RecordingLeg(pm.Leg):
            def apply(self, profile, source=None):
                if recording[0]:
                    order.append('non_cluster_apply')
                return super().apply(profile, source)

        class RecordingInhibitor:
            def __init__(self):
                self.active = False

            def acquire(self):
                self.active = True
                return True

            def release(self):
                if recording[0]:
                    order.append('inhibitor_release')
                self.active = False

        def tracked_active_profile():
            if recording[0]:
                order.append('active_profile')
            return 'power-saver'

        def tracked_driven():
            if recording[0]:
                order.append('daemon_drives_class')
            return False

        cluster_leg = RecordingClusterLeg(
            1, [6, 7], {'power-saver': 'offline'},
            cpu_root=str(cpu_root), param_path=str(param), debugfs_path=str(debugfs),
        )
        rt_leg = RecordingLeg('rt_floor', str(rt), {'power-saver': '0'})

        sleep_true = (
            b'{"type":"signal","interface":"org.freedesktop.login1.Manager",'
            b'"member":"PrepareForSleep","payload":{"type":"b","data":[true]}}\n'
        )
        sleep_false = (
            b'{"type":"signal","interface":"org.freedesktop.login1.Manager",'
            b'"member":"PrepareForSleep","payload":{"type":"b","data":[false]}}\n'
        )
        signals = {}
        step_i = [0]
        between_sleep_order = []

        def fake_select(watched, _w, _x, timeout):
            step_i[0] += 1
            if step_i[0] == 1:
                # Clusters are now offlined; start recording and send PrepareForSleep(true).
                self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '0')
                recording[0] = True
                os.write(w, sleep_true)
                return [mon.stdout], [], []
            if step_i[0] == 2:
                # Immediately after PrepareForSleep(true) and before resume:
                # CPUs MUST already be online, inhibitor released, and ZERO D-Bus/non-cluster calls!
                between_sleep_order.extend(order)
                self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '1')
                self.assertEqual((cpu_root / 'cpu7' / 'online').read_text().strip(), '1')
                os.write(w, sleep_false)
                return [mon.stdout], [], []
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [rt_leg, cluster_leg]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'SleepInhibitor', RecordingInhibitor), \
             mock.patch.object(pm, 'preparing_for_sleep', lambda: False), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', tracked_active_profile), \
             mock.patch.object(pm, 'daemon_drives_class', tracked_driven), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select):
            pm.main()

        # First two events MUST be cpu_restore then inhibitor_release, with zero
        # active_profile, daemon_drives_class, or non_cluster_apply before resume!
        self.assertGreaterEqual(len(between_sleep_order), 2)
        self.assertEqual(between_sleep_order[:2], ['cpu_restore', 'inhibitor_release'])
        self.assertNotIn('active_profile', between_sleep_order)
        self.assertNotIn('daemon_drives_class', between_sleep_order)
        self.assertNotIn('non_cluster_apply', between_sleep_order)
        # After PrepareForSleep(false), normal profile refresh resumed.
        self.assertIn('active_profile', order)

    def test_r5_18_unknown_profile_arms_bounded_retry_with_live_subscriptions(self):
        rt = self.base / 'rt_floor'
        rt.write_text('1024\n')
        baselines_path = self.base / 'run' / 'baselines.json'
        status_path = self.base / 'run' / 'status.json'
        r, w = os.pipe()
        mon = types.SimpleNamespace(stdout=os.fdopen(r, 'rb', buffering=0), terminate=lambda: None, poll=lambda: None)
        self.addCleanup(mon.stdout.close)
        self.addCleanup(lambda: os.close(w))
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        a.close()
        b.setblocking(False)
        self.addCleanup(b.close)

        profiles = [None, None, 'power-saver']
        now = [100.0]
        timeouts = []
        signals = {}
        fake_leg = pm.Leg('rt_floor', str(rt), {'power-saver': '0', 'balanced.battery': '256'})

        def next_prof():
            return profiles.pop(0) if profiles else 'power-saver'

        def fake_select(watched, _w, _x, timeout):
            timeouts.append(timeout)
            if len(timeouts) <= 2:
                # While profile is None, timeout MUST be finite (never None!), even with live mon+events!
                self.assertIsNotNone(timeout)
                now[0] += timeout
                return [], [], []
            # Once 'power-saver' is discovered and applied, leg wrote '0' and idle timeout becomes None.
            self.assertEqual(rt.read_text().strip(), '0')
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [fake_leg]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: b), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', next_prof), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select):
            pm.main()

        self.assertIsNotNone(timeouts[0])
        self.assertLessEqual(timeouts[0], 2.0 + 1e-6)
        self.assertIsNotNone(timeouts[1])
        self.assertIsNone(timeouts[2])

    def test_r5_19_wifi_mode_change_retains_baseline_vs_confirmed_disappearance(self):
        net_root = self.base / 'net'
        drv = self.base / 'drv' / 'brcmfmac'
        drv.mkdir(parents=True)
        for iface in ('wlan0', 'wlan1'):
            dev = net_root / iface / 'device'
            dev.mkdir(parents=True)
            (net_root / iface / 'wireless').mkdir()
            (dev / 'driver').symlink_to(drv)
        states = {'wlan0': 'off', 'wlan1': 'off'}
        managed = {'wlan0': True, 'wlan1': True}
        writes = []

        def set_ps(iface, val):
            writes.append((iface, val))
            states[iface] = val
            return True

        leg = pm.WifiPowersaveLeg(
            pm.WIFI_PS_DEFAULT_VALUES,
            net_root=str(net_root),
            iw_available=True,
            is_managed=lambda i: managed[i],
            get_ps=lambda i: states[i],
            set_ps=set_ps,
            nm_allows=lambda _i: True,
        )
        self.assertTrue(leg.start())
        self.assertTrue(leg.apply('power-saver', 'battery'))
        self.assertEqual(states, {'wlan0': 'on', 'wlan1': 'on'})
        writes.clear()

        # wlan0 changes operating mode (e.g. station -> AP/monitor) while still present in net_root!
        managed['wlan0'] = False
        failed = leg.end()
        # wlan1 was restored; wlan0 is still present (not disappeared) -> baseline MUST be retained!
        self.assertEqual(states['wlan1'], 'off')
        self.assertEqual(states['wlan0'], 'on')
        self.assertEqual(writes, [('wlan1', 'off')])
        self.assertEqual(failed, {'wifi_ps:wlan0': 'off'})

        # Confirmed disappearance: physically remove wlan0 from net_root -> now end() drops baseline.
        import shutil
        shutil.rmtree(net_root / 'wlan0')
        leg2 = pm.WifiPowersaveLeg(
            pm.WIFI_PS_DEFAULT_VALUES,
            net_root=str(net_root),
            iw_available=True,
            is_managed=lambda i: managed[i],
            get_ps=lambda i: states[i],
            set_ps=set_ps,
            nm_allows=lambda _i: True,
        )
        self.assertTrue(leg2.start(saved={'wifi_ps:wlan0': 'off'}))
        self.assertEqual(leg2.end(), {})

    def test_r5_20_nonblocking_monitor_partial_line_does_not_block_sigterm_shutdown(self):
        rt = self.base / 'rt_floor'
        rt.write_text('1024\n')
        baselines_path = self.base / 'run' / 'baselines.json'
        status_path = self.base / 'run' / 'status.json'

        r, w = os.pipe()
        raw_stdout = os.fdopen(r, 'rb', buffering=0)
        self.addCleanup(raw_stdout.close)
        self.addCleanup(lambda: os.close(w))

        class StrictStdout:
            def fileno(self):
                return raw_stdout.fileno()
            def close(self):
                raw_stdout.close()
            def readline(self, *a, **k):
                raise AssertionError('blocking readline() is forbidden in power-modes event loop')

        class StrictMonitor:
            def __init__(self):
                self.stdout = StrictStdout()
                self.terminated = False
                self._polls = 0
            def terminate(self):
                self.terminated = True
            def kill(self):
                self.terminated = True
            def poll(self):
                self._polls += 1
                return 0 if self.terminated else None
            def wait(self, *a, **k):
                raise AssertionError('blocking wait() is forbidden in power-modes event loop')

        mon = StrictMonitor()
        # Write an incomplete JSON line (no '\n') while keeping write end open!
        os.write(w, b'{"type":"signal","partial":')
        signals = {}
        fake_leg = pm.Leg('rt_floor', str(rt), {'power-saver': '0'})
        real_select = pm.select.select
        select_calls = [0]

        def select_with_partial_then_sigterm(watched, _w, _x, timeout):
            select_calls[0] += 1
            if select_calls[0] == 1:
                # Real select returns mon.stdout immediately because of partial bytes!
                return real_select(watched, _w, _x, 1.0)
            # On second select (while partial line is STILL buffered and pipe open!),
            # deliver SIGTERM: self-pipe MUST wake real select() immediately!
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return real_select(watched, _w, _x, 1.0)

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [fake_leg]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', select_with_partial_then_sigterm):
            pm.main()

        self.assertGreaterEqual(select_calls[0], 2)
        self.assertTrue(mon.terminated)
        self.assertEqual(rt.read_text().strip(), '1024')
        self.assertFalse(baselines_path.exists())

        # monitor() failing os.set_blocking() returns None without calling wait().
        r2, w2 = os.pipe()
        s2 = os.fdopen(r2, 'rb', buffering=0)
        self.addCleanup(s2.close)
        self.addCleanup(lambda: os.close(w2))
        bad_proc = types.SimpleNamespace(
            stdout=s2, killed=False,
            kill=lambda: setattr(bad_proc, 'killed', True),
            poll=lambda: -9,
            wait=lambda *a, **k: (_ for _ in ()).throw(AssertionError('wait forbidden')),
        )
        with mock.patch.object(pm.subprocess, 'Popen', return_value=bad_proc), \
             mock.patch.object(pm.os, 'set_blocking', side_effect=OSError(errno.EINVAL, 'bad')):
            self.assertIsNone(pm.monitor())
            self.assertTrue(bad_proc.killed)

    def test_r5_23_failed_gpu_restore_persistence_retains_dirty_and_retries_until_saved(self):
        drm = self.base / 'drm'
        dev = drm / 'card0' / 'device'
        dev.mkdir(parents=True)
        idle_f = dev / 'idle_off_delay_ms'
        mode_f = dev / 'idle_off_delay_mode'
        idle_f.write_text('20\n')
        mode_f.write_text('manual\n')
        baselines_path = self.base / 'run' / 'baselines.json'
        status_path = self.base / 'run' / 'status.json'
        r, w = os.pipe()
        mon = types.SimpleNamespace(stdout=os.fdopen(r, 'rb', buffering=0), terminate=lambda: None, poll=lambda: None)
        self.addCleanup(mon.stdout.close)
        self.addCleanup(lambda: os.close(w))
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        a.close()
        b.setblocking(False)
        self.addCleanup(b.close)

        gpu_leg = pm.GpuIdleLeg(pm.GPU_IDLE_DEFAULT_VALUES, drm_root=str(drm))
        real_save = pm.save_baselines
        fail_saves = {'remaining': 0, 'calls': 0}

        def flakey_save(legs, path=None, saved=None):
            fail_saves['calls'] += 1
            if fail_saves['remaining'] > 0:
                fail_saves['remaining'] -= 1
                return False
            return real_save(legs, path=path, saved=saved)

        cur_profile = ['balanced']
        now = [100.0]
        signals = {}
        phase = [0]
        retry_timeouts = []
        disk_snapshot = {}

        def fake_select(watched, _w, _x, timeout):
            phase[0] += 1
            if phase[0] == 1:
                # Battery balanced pinned 2 ms and persisted #owned=1 to disk.
                self.assertEqual(idle_f.read_text().strip(), '2')
                disk = json.loads(baselines_path.read_text())
                self.assertEqual(disk.get(str(idle_f) + pm.GPU_IDLE_OWNED_SUFFIX), '1')
                # Switch to performance while injecting TWO consecutive persistence failures
                # (failing both _restore_path._persist_baselines AND post-apply retry!).
                cur_profile[0] = 'performance'
                fail_saves['remaining'] = 2
                os.write(w, b'{}\n')
                return [mon.stdout], [], []
            if phase[0] == 2:
                # GPU was restored to 20, but disk STILL has stale #owned=1:
                # dirty flag MUST remain set and timeout MUST be finite (bounded retry, NOT None!).
                self.assertEqual(idle_f.read_text().strip(), '20')
                self.assertTrue(gpu_leg.has_baselines_dirty())
                self.assertIsNotNone(timeout)
                self.assertLessEqual(timeout, 2.0 + 1e-6)
                retry_timeouts.append(timeout)
                now[0] += timeout
                return [], [], []
            if phase[0] == 3:
                # Persistence retry succeeded! Disk must no longer have #owned=1 and dirty is False!
                self.assertFalse(gpu_leg.has_baselines_dirty())
                disk = json.loads(baselines_path.read_text())
                self.assertEqual(disk.get(str(idle_f)), 'manual:20')
                self.assertNotIn(str(idle_f) + pm.GPU_IDLE_OWNED_SUFFIX, disk)
                # Snapshot disk before clean exit (simulating a sudden SIGKILL right after save).
                disk_snapshot.update(disk)
                signals[signal.SIGTERM](signal.SIGTERM, None)
                return [], [], []
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [gpu_leg]), \
             mock.patch.object(pm, 'save_baselines', side_effect=flakey_save), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: b), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: cur_profile[0]), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select):
            pm.main()

        self.assertEqual(len(retry_timeouts), 1)
        # Admin writes 77 ms while stopped; restarted leg reads saved disk (unowned manual:20)
        # and adopts live 77 ms instead of reverting to obsolete 20 ms!
        idle_f.write_text('77\n')
        mode_f.write_text('manual\n')
        leg2 = pm.GpuIdleLeg(pm.GPU_IDLE_DEFAULT_VALUES, drm_root=str(drm))
        self.assertTrue(leg2.start(disk_snapshot))
        self.assertEqual(leg2._baselines[str(idle_f)], ('manual', '77'))
        self.assertEqual(leg2._owned, set())
        self.assertFalse(leg2.apply('balanced', 'adapter'))
        self.assertEqual(idle_f.read_text().strip(), '77')


class Round6Regressions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _make_cluster_fixture(self):
        cpu_root = self.base / 'cpu'
        for c in (6, 7):
            d = cpu_root / f'cpu{c}'
            d.mkdir(parents=True, exist_ok=True)
            (d / 'online').write_text('1\n')
        param = self.base / 'cluster_power_down'
        param.write_text('Y\n')
        debugfs = self.base / 'clusters'
        debugfs.write_text('cluster 1: state=on ready=1 stopped=0 cpus=6-7\n')
        return cpu_root, param, debugfs

    def _make_live_mon(self, ready=True):
        r, w = os.pipe()
        if ready:
            os.write(w, pm.MONITOR_READY_LINE)
        state = {'rc': None}
        m = types.SimpleNamespace(
            stdout=os.fdopen(r, 'rb', buffering=0),
            terminated=False,
            poll=lambda: state['rc'],
            terminate=lambda: (state.__setitem__('rc', -15), setattr(m, 'terminated', True)),
            kill=lambda: (state.__setitem__('rc', -9), setattr(m, 'terminated', True)),
            wait=lambda *a, **k: (_ for _ in ()).throw(AssertionError('blocking wait forbidden')),
        )
        self.addCleanup(lambda: (not m.stdout.closed) and m.stdout.close())
        w_open = [True]
        def close_w():
            if w_open[0]:
                w_open[0] = False
                os.close(w)
        self.addCleanup(close_w)
        return m, w, close_w, state

    def test_r6_01_exited_monitor_readiness_flip_and_mid_apply_protection_loss(self):
        cpu_root, param, debugfs = self._make_cluster_fixture()
        baselines_path = self.base / 'run' / 'baselines.json'
        status_path = self.base / 'run' / 'status.json'
        conf = {
            'rt_floor': 'off', 'aspm': 'off', 'eas': 'off', 'platform': 'off',
            'wifi_ps': 'off', 'gpu_idle': 'off', 'cpuidle_gov': 'off',
            'dirty_writeback': 'off', 'nmi_watchdog': 'off',
            'secondary_clusters': 'on',
            '_cpu_root': str(cpu_root), '_cluster_param': str(param),
            '_clusters_debugfs': str(debugfs),
        }

        # Case A: Monitor has already exited (poll() == 0) -> MUST NOT offline CPUs!
        r_dead, w_dead = os.pipe()
        dead_mon = types.SimpleNamespace(
            stdout=os.fdopen(r_dead, 'rb', buffering=0),
            poll=lambda: 0,
            terminate=lambda: None,
            kill=lambda: None,
        )
        self.addCleanup(lambda: (not dead_mon.stdout.closed) and dead_mon.stdout.close())
        self.addCleanup(lambda: os.close(w_dead))
        signals = {}
        class AlwaysOkInhibitor:
            active = True
            def acquire(self): return True
            def release(self): pass

        def stop_immediately(*_):
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', lambda: dict(conf)), \
             mock.patch.object(pm, 'monitor', lambda **_: dead_mon), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'SleepInhibitor', AlwaysOkInhibitor), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', stop_immediately):
            pm.main()
        self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '1')
        self.assertEqual((cpu_root / 'cpu7' / 'online').read_text().strip(), '1')

        # Case B: Kernel readiness flips between eligibility check and apply() while unprotected:
        # can_offline guard inside ClusterLeg.apply() MUST block offline!
        cleg = pm.ClusterLeg(1, [6, 7], {'power-saver': 'offline'},
                             cpu_root=str(cpu_root), param_path=str(param), debugfs_path=str(debugfs))
        self.assertTrue(cleg.start())
        self.assertFalse(cleg.apply('power-saver', can_offline=lambda: False))
        self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '1')
        self.assertEqual((cpu_root / 'cpu7' / 'online').read_text().strip(), '1')

        # Case C: Protection disappears mid-offline (between cpu6 and cpu7):
        # ClusterLeg.apply() MUST roll back cpu6 to '1'!
        guard_calls = [0]
        def drop_after_cpu6():
            guard_calls[0] += 1
            return guard_calls[0] <= 2  # True before loop + before cpu6; False before cpu7!
        self.assertFalse(cleg.apply('power-saver', can_offline=drop_after_cpu6))
        self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '1')
        self.assertEqual((cpu_root / 'cpu7' / 'online').read_text().strip(), '1')
        self.assertEqual(cleg.applied, 'online')

        # Case D: reconcile_after_resume() respects can_offline guard and restores if lost mid-bounce!
        self.assertTrue(cleg.apply('power-saver', can_offline=lambda: True))
        self.assertFalse(cleg.reconcile_after_resume(can_offline=lambda: False))
        bounce_calls = [0]
        def drop_mid_bounce():
            bounce_calls[0] += 1
            return bounce_calls[0] == 1  # True at entry, False after writing '1' before writing '0'!
        self.assertTrue(cleg.reconcile_after_resume(can_offline=drop_mid_bounce))
        self.assertEqual(cleg.applied, 'online')
        self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '1')
        self.assertEqual((cpu_root / 'cpu7' / 'online').read_text().strip(), '1')

        # Case E: Inhibitor dies DURING an earlier leg's apply() inside main():
        # ClusterLeg MUST refuse to offline and arm a bounded retry!
        rt = self.base / 'rt_floor_r601'
        rt.write_text('1024\n')
        mon_e, _we, _cwe, _mse = self._make_live_mon()
        inh_e_alive = [False]
        class DieDuringEarlierLegInh:
            @property
            def active(self): return inh_e_alive[0]
            def acquire(self):
                inh_e_alive[0] = True
                return True
            def release(self):
                inh_e_alive[0] = False
        class SabotageLeg(pm.Leg):
            def apply(self, profile, source=None):
                inh_e_alive[0] = False
                return super().apply(profile, source)
        cleg_e = pm.ClusterLeg(1, [6, 7], {'power-saver': 'offline'},
                               cpu_root=str(cpu_root), param_path=str(param), debugfs_path=str(debugfs))
        sab_leg = SabotageLeg('rt_floor', str(rt), {'power-saver': '0'})
        signals_e = {}
        obs_e = {}
        def select_e(watched, _w, _x, timeout):
            obs_e['cpu6'] = (cpu_root / 'cpu6' / 'online').read_text().strip()
            obs_e['cpu7'] = (cpu_root / 'cpu7' / 'online').read_text().strip()
            obs_e['timeout'] = timeout
            signals_e[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []
        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [sab_leg, cleg_e]), \
             mock.patch.object(pm, 'preparing_for_sleep', lambda: False), \
             mock.patch.object(pm, 'monitor', lambda **_: mon_e), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'SleepInhibitor', DieDuringEarlierLegInh), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.signal, 'signal', signals_e.__setitem__), \
             mock.patch.object(pm.select, 'select', select_e):
            pm.main()
        self.assertEqual((obs_e['cpu6'], obs_e['cpu7']), ('1', '1'))
        self.assertIsNotNone(obs_e['timeout'])

        # Case F: Kernel readiness flips N -> Y between eligibility and ClusterLeg.apply()
        # while no inhibitor was acquired -> ClusterLeg MUST refuse to offline and arm retry!
        param.write_text('N\n')
        mon_f, _wf, _cwf, _msf = self._make_live_mon()
        class FlipReadinessLeg(pm.Leg):
            def apply(self, profile, source=None):
                param.write_text('Y\n')
                return super().apply(profile, source)
        rt.write_text('1024\n')
        cleg_f = pm.ClusterLeg(1, [6, 7], {'power-saver': 'offline'},
                               cpu_root=str(cpu_root), param_path=str(param), debugfs_path=str(debugfs))
        flip_leg = FlipReadinessLeg('rt_floor', str(rt), {'power-saver': '0'})
        signals_f = {}
        obs_f = {}
        def select_f(watched, _w, _x, timeout):
            obs_f['cpu6'] = (cpu_root / 'cpu6' / 'online').read_text().strip()
            obs_f['cpu7'] = (cpu_root / 'cpu7' / 'online').read_text().strip()
            obs_f['timeout'] = timeout
            signals_f[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []
        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [flip_leg, cleg_f]), \
             mock.patch.object(pm, 'preparing_for_sleep', lambda: False), \
             mock.patch.object(pm, 'monitor', lambda **_: mon_f), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'SleepInhibitor', DieDuringEarlierLegInh), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.signal, 'signal', signals_f.__setitem__), \
             mock.patch.object(pm.select, 'select', select_f):
            pm.main()
        self.assertEqual((obs_f['cpu6'], obs_f['cpu7']), ('1', '1'))
        self.assertIsNotNone(obs_f['timeout'])

    def test_r6_02_inhibitor_death_wakes_idle_select_and_restores_cpus(self):
        cpu_root, param, debugfs = self._make_cluster_fixture()
        baselines_path = self.base / 'run' / 'baselines.json'
        status_path = self.base / 'run' / 'status.json'
        mon, _w_mon, _close_mon, _mon_state = self._make_live_mon()
        cleg = pm.ClusterLeg(1, [6, 7], {'power-saver': 'offline'},
                             cpu_root=str(cpu_root), param_path=str(param), debugfs_path=str(debugfs))

        # Simulated real SleepInhibitor backed by a real pipe stdout (exposing watch_fds()).
        r_inh, w_inh = os.pipe()
        inh_stdout = os.fdopen(r_inh, 'rb', buffering=0)
        os.set_blocking(inh_stdout.fileno(), False)
        self.addCleanup(lambda: (not inh_stdout.closed) and inh_stdout.close())
        w_inh_open = [True]
        def close_inh_w():
            if w_inh_open[0]:
                w_inh_open[0] = False
                os.close(w_inh)
        self.addCleanup(close_inh_w)

        inh_alive = [True]
        inh_released = [0]

        class PipeBackedInhibitor:
            @property
            def active(self):
                return inh_alive[0]

            def watch_fds(self):
                return [inh_stdout] if (inh_alive[0] and not inh_stdout.closed) else []

            def acquire(self):
                return inh_alive[0]

            def release(self):
                inh_released[0] += 1
                inh_alive[0] = False

        signals = {}
        real_select = pm.select.select
        select_calls = [0]
        saw_inh_fd_watched = [False]
        cpus_after_death = {}

        def select_with_real_pipe_wakeup(watched, _w, _x, timeout):
            select_calls[0] += 1
            if select_calls[0] == 1:
                # CPUs are offlined; inhibitor FD MUST be in watched even with idle D-Bus!
                self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '0')
                saw_inh_fd_watched[0] = (inh_stdout in watched)
                # Kill inhibitor while D-Bus is completely idle: closing its stdout pipe
                # MUST wake real select() immediately!
                inh_alive[0] = False
                close_inh_w()
                return real_select(watched, _w, _x, 1.0)
            # Immediately after wakeup, CPUs MUST already be restored to '1' and retry armed!
            cpus_after_death['cpu6'] = (cpu_root / 'cpu6' / 'online').read_text().strip()
            cpus_after_death['cpu7'] = (cpu_root / 'cpu7' / 'online').read_text().strip()
            cpus_after_death['timeout'] = timeout
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return real_select(watched, _w, _x, 1.0)

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [cleg]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'SleepInhibitor', PipeBackedInhibitor), \
             mock.patch.object(pm, 'preparing_for_sleep', lambda: False), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', select_with_real_pipe_wakeup):
            pm.main()

        self.assertTrue(saw_inh_fd_watched[0])
        self.assertEqual(cpus_after_death['cpu6'], '1')
        self.assertEqual(cpus_after_death['cpu7'], '1')
        self.assertIsNotNone(cpus_after_death['timeout'])

        # Also verify real SleepInhibitor + real subprocess + real os.pidfd_open():
        # killing the real child wakes real select() via pidfd, and release() closes pidfd cleanly.
        reaper = pm.ChildReaper()
        real_popen = subprocess.Popen
        def spawn_dummy_inhibitor(_cmd, **kwargs):
            return real_popen(
                [pm.sys.executable, '-c', 'import sys; sys.stdout.write("ready\\n"); sys.stdout.flush(); sys.stdin.read()'],
                **kwargs,
            )
        inh = pm.SleepInhibitor(reaper=reaper)
        with mock.patch.object(pm.subprocess, 'Popen', side_effect=spawn_dummy_inhibitor):
            self.assertTrue(inh.acquire())
        try:
            self.assertTrue(inh.active)
            watch = inh.watch_fds()
            self.assertTrue(watch)
            if hasattr(os, 'pidfd_open') and inh._pidfd is not None:
                self.assertIn(inh._pidfd, watch)
            pidfd_val = inh._pidfd
            # Keep the test child alive until it can be reaped. Production
            # release is nonblocking, and stdout can close before process exit.
            self.addCleanup(inh._proc.wait, timeout=2.0)
            inh._proc.kill()
            r_ready, _, _ = pm.select.select(watch, [], [], 2.0)
            self.assertTrue(r_ready)
        finally:
            inh.release()
            reaper.close()
        self.assertIsNone(inh._pidfd)
        if pidfd_val is not None:
            with self.assertRaises(OSError):
                os.fstat(pidfd_val)

    def test_r6_03_emergency_cpu_restoration_runs_despite_persistence_failure(self):
        cpu_root, param, debugfs = self._make_cluster_fixture()
        # Crash restart scenario: CPUs are ALREADY offline on disk, saved baselines exist,
        # save_baselines() fails (baselines_persisted=False), and monitor is unavailable!
        (cpu_root / 'cpu6' / 'online').write_text('0\n')
        (cpu_root / 'cpu7' / 'online').write_text('0\n')
        baselines_path = self.base / 'run' / 'baselines.json'
        baselines_path.parent.mkdir(parents=True)
        baselines_path.write_text(json.dumps({
            str(cpu_root / 'cpu6' / 'online'): '1',
            str(cpu_root / 'cpu7' / 'online'): '1',
        }))
        status_path = self.base / 'run' / 'status.json'
        rt = self.base / 'rt_floor'
        rt.write_text('1024\n')

        cleg = pm.ClusterLeg(1, [6, 7], {'power-saver': 'offline'},
                             cpu_root=str(cpu_root), param_path=str(param), debugfs_path=str(debugfs))
        rt_leg = pm.Leg('rt_floor', str(rt), {'power-saver': '0'})
        signals = {}
        obs = {}

        def fake_select(*_):
            # Before any stop, CPUs MUST already be emergency-restored to '1',
            # while new mutations (rt_floor) remain blocked by baselines_persisted=False!
            obs['cpu6'] = (cpu_root / 'cpu6' / 'online').read_text().strip()
            obs['cpu7'] = (cpu_root / 'cpu7' / 'online').read_text().strip()
            obs['rt'] = rt.read_text().strip()
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [rt_leg, cleg]), \
             mock.patch.object(pm, 'save_baselines', lambda *a, **k: False), \
             mock.patch.object(pm, 'monitor', lambda **_: None), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select):
            pm.main()

        self.assertEqual(obs['cpu6'], '1')
        self.assertEqual(obs['cpu7'], '1')
        self.assertEqual(obs['rt'], '1024')

    def test_r6_04_queued_sleep_signal_and_mid_async_discovery_sleep(self):
        cpu_root, param, debugfs = self._make_cluster_fixture()
        baselines_path = self.base / 'run' / 'baselines.json'
        status_path = self.base / 'run' / 'status.json'
        mon, w_mon, _close_mon, _mon_state = self._make_live_mon()
        cleg = pm.ClusterLeg(1, [6, 7], {'power-saver': 'offline'},
                             cpu_root=str(cpu_root), param_path=str(param), debugfs_path=str(debugfs))

        # Case A: PropertiesChanged queued immediately ahead of PrepareForSleep(true) in same pipe!
        # Batch drain MUST prioritize PrepareForSleep(true) without calling active_profile()!
        props_line = b'{"type":"signal","interface":"org.freedesktop.DBus.Properties","member":"PropertiesChanged"}\n'
        sleep_true = (
            b'{"type":"signal","interface":"org.freedesktop.login1.Manager",'
            b'"member":"PrepareForSleep","payload":{"type":"b","data":[true]}}\n'
        )
        events_order = []
        recording = [False]
        signals = {}

        class TrackingInhibitor:
            active = False
            def acquire(self):
                self.active = True
                return True
            def release(self):
                if recording[0]:
                    events_order.append('inhibitor_release')
                self.active = False

        def tracked_profile():
            if recording[0]:
                events_order.append('active_profile')
            return 'power-saver'

        def tracked_driven():
            if recording[0]:
                events_order.append('daemon_drives_class')
            return False

        step = [0]
        def fake_select(watched, _w, _x, timeout):
            step[0] += 1
            if step[0] == 1:
                self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '0')
                recording[0] = True
                # Queue BOTH signals together!
                os.write(w_mon, props_line + sleep_true)
                return [mon.stdout], [], []
            # Immediately after batch drain: CPUs restored, inhibitor released, ZERO D-Bus calls!
            self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '1')
            self.assertEqual((cpu_root / 'cpu7' / 'online').read_text().strip(), '1')
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [cleg]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'SleepInhibitor', TrackingInhibitor), \
             mock.patch.object(pm, 'preparing_for_sleep', lambda: False), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', tracked_profile), \
             mock.patch.object(pm, 'daemon_drives_class', tracked_driven), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select):
            pm.main()

        self.assertNotIn('active_profile', events_order)
        self.assertNotIn('daemon_drives_class', events_order)
        self.assertIn('inhibitor_release', events_order)

        # Case B: Production async discovery (unmocked active_profile/daemon_drives_class):
        # PrepareForSleep(true) arrives WHILE async busctl Popen is HUNG -> CPUs restored
        # immediately and hung discovery killed non-blockingly with zero subprocess.run() calls!
        for c in (6, 7):
            (cpu_root / f'cpu{c}' / 'online').write_text('1\n')
        cleg2 = pm.ClusterLeg(1, [6, 7], {'power-saver': 'offline'},
                              cpu_root=str(cpu_root), param_path=str(param), debugfs_path=str(debugfs))
        mon2, w_mon2, _close_mon2, _ms2 = self._make_live_mon()
        r_awake, w_awake = os.pipe()
        os.write(w_awake, b'b false\n')
        os.close(w_awake)
        p_awake = types.SimpleNamespace(stdout=os.fdopen(r_awake, 'rb', buffering=0), poll=lambda: 0, kill=lambda: None)
        r_ok, w_ok = os.pipe()
        os.write(w_ok, b's "power-saver"\n')
        os.close(w_ok)
        p_ok = types.SimpleNamespace(stdout=os.fdopen(r_ok, 'rb', buffering=0), poll=lambda: 0, kill=lambda: None)
        r_hung, w_hung = os.pipe()
        p_hung_killed = [False]
        p_hung = types.SimpleNamespace(
            stdout=os.fdopen(r_hung, 'rb', buffering=0),
            poll=lambda: -9 if p_hung_killed[0] else None,
            kill=lambda: p_hung_killed.__setitem__(0, True),
            wait=lambda *a, **k: (_ for _ in ()).throw(AssertionError('blocking wait forbidden')),
        )
        self.addCleanup(lambda: (not p_awake.stdout.closed) and p_awake.stdout.close())
        self.addCleanup(lambda: (not p_ok.stdout.closed) and p_ok.stdout.close())
        self.addCleanup(lambda: (not p_hung.stdout.closed) and p_hung.stdout.close())
        self.addCleanup(lambda: os.close(w_hung))

        popen_seq = [p_awake, p_ok, p_hung]
        signals2 = {}
        phase2 = [0]

        def select_mid_discovery(watched, _w, _x, timeout):
            phase2[0] += 1
            if phase2[0] == 1:
                # Deliver initial async PreparingForSleep=false + 'power-saver' discovery.
                return [p_awake.stdout, p_ok.stdout], [], []
            if phase2[0] == 2:
                # CPUs offlined! Trigger a hung async discovery via PropertiesChanged.
                self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '0')
                os.write(w_mon2, props_line)
                return [mon2.stdout], [], []
            if phase2[0] == 3:
                # Hung discovery is now in flight; deliver PrepareForSleep(true) immediately!
                self.assertIn(p_hung.stdout, watched)
                os.write(w_mon2, sleep_true)
                return [mon2.stdout], [], []
            # Immediately restored + hung discovery canceled without waiting 5-20s!
            self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '1')
            self.assertTrue(p_hung_killed[0])
            signals2[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [cleg2]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon2), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'SleepInhibitor', TrackingInhibitor), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.subprocess, 'Popen', side_effect=popen_seq), \
             mock.patch.object(pm.subprocess, 'run', side_effect=AssertionError('sync subprocess.run forbidden')), \
             mock.patch.object(pm.signal, 'signal', signals2.__setitem__), \
             mock.patch.object(pm.select, 'select', select_mid_discovery):
            pm.main()
        self.assertTrue(p_hung_killed[0])

    def test_r6_05_monitor_eof_preserves_sleeping_until_confirmed_awake(self):
        cpu_root, param, debugfs = self._make_cluster_fixture()
        baselines_path = self.base / 'run' / 'baselines.json'
        status_path = self.base / 'run' / 'status.json'
        mon1, w1, close_w1, _ms1 = self._make_live_mon()
        mon2, w2, _close_w2, _ms2 = self._make_live_mon()
        cleg = pm.ClusterLeg(1, [6, 7], {'power-saver': 'offline'},
                             cpu_root=str(cpu_root), param_path=str(param), debugfs_path=str(debugfs))
        sleep_true = (
            b'{"type":"signal","interface":"org.freedesktop.login1.Manager",'
            b'"member":"PrepareForSleep","payload":{"type":"b","data":[true]}}\n'
        )
        mons = [mon1, mon2]
        sleep_queries = [False, None, True, False]  # initial awake -> indeterminate -> still True -> finally confirmed False!
        now = [100.0]
        signals = {}
        phase = [0]
        obs = {}

        class SimpleInh:
            active = False
            def acquire(self):
                self.active = True
                return True
            def release(self):
                self.active = False

        def fake_select(watched, _w, _x, timeout):
            phase[0] += 1
            if phase[0] == 1:
                self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '0')
                os.write(w1, sleep_true)
                return [mon1.stdout], [], []
            if phase[0] == 2:
                # Sleeping: CPUs online. Now simulate monitor EOF during suspend!
                self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '1')
                close_w1()
                return [mon1.stdout], [], []
            if phase[0] == 3:
                # Advance past 1.0s monitor reconnect backoff -> mon2 connects, query returns None!
                now[0] += (timeout or 1.0)
                return [], [], []
            if phase[0] == 4:
                # Indeterminate PreparingForSleep(None) MUST keep sleeping=True (CPUs stay '1')!
                obs['after_none_cpu6'] = (cpu_root / 'cpu6' / 'online').read_text().strip()
                now[0] += (timeout or 2.0)
                return [], [], []
            if phase[0] == 5:
                # PreparingForSleep(True) MUST keep sleeping=True (CPUs stay '1')!
                obs['after_true_cpu6'] = (cpu_root / 'cpu6' / 'online').read_text().strip()
                now[0] += (timeout or 2.0)
                return [], [], []
            # PreparingForSleep(False) confirmed awake -> CPUs may safely offline again!
            obs['after_false_cpu6'] = (cpu_root / 'cpu6' / 'online').read_text().strip()
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [cleg]), \
             mock.patch.object(pm, 'monitor', side_effect=mons), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'SleepInhibitor', SimpleInh), \
             mock.patch.object(pm, 'preparing_for_sleep', side_effect=sleep_queries), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select):
            pm.main()

        self.assertEqual(obs['after_none_cpu6'], '1')
        self.assertEqual(obs['after_true_cpu6'], '1')
        self.assertEqual(obs['after_false_cpu6'], '0')
        # Parser sanity checks:
        self.assertIs(pm._parse_preparing_for_sleep_output('b false\n'), False)
        self.assertIs(pm._parse_preparing_for_sleep_output('b true\n'), True)
        self.assertIsNone(pm._parse_preparing_for_sleep_output('b false'))
        self.assertIsNone(pm._parse_preparing_for_sleep_output('garbage\n'))

    def test_r6_06_exceptional_exit_restores_cpus_before_inhibitor_and_isolates_errors(self):
        cpu_root, param, debugfs = self._make_cluster_fixture()
        rt = self.base / 'rt_floor'
        rt.write_text('1024\n')
        bad_f = self.base / 'bad_leg'
        bad_f.write_text('orig\n')
        baselines_path = self.base / 'run' / 'baselines.json'
        status_path = self.base / 'run' / 'status.json'
        mon, _w, _close_w, _ms = self._make_live_mon()

        order = []

        class OrderClusterLeg(pm.ClusterLeg):
            def end(self):
                order.append('cluster_end')
                return super().end()

        class ExplodingEndLeg(pm.Leg):
            def end(self):
                order.append('exploding_end')
                raise RuntimeError('leg end boom')

        class OrderInhibitor:
            active = False
            def acquire(self):
                self.active = True
                return True
            def release(self):
                order.append('inhibitor_release')
                self.active = False

        cleg = OrderClusterLeg(1, [6, 7], {'power-saver': 'offline'},
                               cpu_root=str(cpu_root), param_path=str(param), debugfs_path=str(debugfs))
        exploding_leg = ExplodingEndLeg('bad', str(bad_f), {'power-saver': 'changed'})
        rt_leg = pm.Leg('rt_floor', str(rt), {'power-saver': '0'})

        def crash_in_select(*_):
            self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '0')
            self.assertEqual(rt.read_text().strip(), '0')
            raise OSError(errno.EIO, 'event loop boom')

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [exploding_leg, rt_leg, cleg]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'SleepInhibitor', OrderInhibitor), \
             mock.patch.object(pm, 'preparing_for_sleep', lambda: False), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.select, 'select', crash_in_select):
            with self.assertRaisesRegex(OSError, 'event loop boom'):
                pm.main()

        # Original exception propagated, CPUs restored BEFORE inhibitor release,
        # rt_floor still restored despite exploding_leg raising, and exploding_leg
        # baseline preserved on disk!
        self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '1')
        self.assertEqual((cpu_root / 'cpu7' / 'online').read_text().strip(), '1')
        self.assertEqual(rt.read_text().strip(), '1024')
        self.assertLess(order.index('cluster_end'), order.index('inhibitor_release'))
        self.assertEqual(pm.load_baselines(str(baselines_path)), {str(bad_f): 'orig'})

    def test_r6_07_uevent_socket_excluded_while_sleeping_no_busy_loop(self):
        rt = self.base / 'rt_floor'
        rt.write_text('1024\n')
        baselines_path = self.base / 'run' / 'baselines.json'
        status_path = self.base / 'run' / 'status.json'
        mon, w_mon, _close_mon, _ms = self._make_live_mon()
        # Use a real readable pipe to stand in for a uevent fd with unread data queued!
        ev_r, ev_w = os.pipe()
        os.set_blocking(ev_r, False)
        ev_file = os.fdopen(ev_r, 'rb', buffering=0)
        self.addCleanup(ev_file.close)
        self.addCleanup(lambda: os.close(ev_w))
        os.write(ev_w, b'queued-uevent-data')
        sleep_true = (
            b'{"type":"signal","interface":"org.freedesktop.login1.Manager",'
            b'"member":"PrepareForSleep","payload":{"type":"b","data":[true]}}\n'
        )
        rt_leg = pm.Leg('rt_floor', str(rt), {'balanced.battery': '256'})
        signals = {}
        real_select = pm.select.select
        phase = [0]
        watched_while_sleeping = []

        def check_select(watched, _w, _x, timeout):
            phase[0] += 1
            if phase[0] == 1:
                os.write(w_mon, sleep_true)
                return [mon.stdout], [], []
            if phase[0] == 2:
                # While sleeping, ev_file MUST NOT be in watched, so real select() does NOT spin!
                watched_while_sleeping.extend(watched)
                r_out, _, _ = real_select(watched, _w, _x, 0.02)
                self.assertEqual(r_out, [])
                signals[signal.SIGTERM](signal.SIGTERM, None)
                return [], [], []
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [rt_leg]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: ev_file), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'balanced'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', check_select):
            pm.main()

        self.assertNotIn(ev_file, watched_while_sleeping)

    def test_r6_08_continuous_uevents_and_competing_deadlines_respect_profile_retry(self):
        rt = self.base / 'rt_floor'
        rt.write_text('1024\n')
        baselines_path = self.base / 'run' / 'baselines.json'
        status_path = self.base / 'run' / 'status.json'
        mon, _w_mon, _close_mon, _ms = self._make_live_mon()
        ev_sock = types.SimpleNamespace(close=lambda: None)
        rt_leg = pm.Leg('rt_floor', str(rt), {'power-saver': '0', 'balanced.battery': '256'})

        now = [100.0]
        profile_call_times = []
        signals = {}
        persist_fail_until = [110.0]
        real_save = pm.save_baselines

        def flakey_save(legs, path=None, saved=None):
            if now[0] < persist_fail_until[0]:
                return False
            return real_save(legs, path=path, saved=saved)

        def timed_active_profile():
            profile_call_times.append(now[0])
            # Become available after 6.0 s (t >= 106.0) -> must discover at t=106.0
            # (2.0s first retry at 102.0 fails, 4.0s second retry at 106.0 succeeds!),
            # NEVER starved by continuous uevents AND NEVER prematurely fired at 104.0
            # by the competing 2.0s persistence retry!
            return 'power-saver' if now[0] >= 106.0 else None

        ticks = [0]
        def continuous_uevent_select(watched, _w, _x, timeout):
            ticks[0] += 1
            if now[0] >= 111.0:
                signals[signal.SIGTERM](signal.SIGTERM, None)
                return [], [], []
            # Continuously ready uevent every 0.5 s!
            now[0] += 0.5
            return [ev_sock], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [rt_leg]), \
             mock.patch.object(pm, 'save_baselines', side_effect=flakey_save), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: ev_sock), \
             mock.patch.object(pm, 'drain_uevents_all', lambda _s: (False, False, False)), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', timed_active_profile), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', continuous_uevent_select):
            pm.main()

        # Startup at 100.0 -> first retry at 102.0 (+2s) -> second retry at 106.0 (+4s, NOT 104.0!) -> done!
        self.assertEqual(profile_call_times, [100.0, 102.0, 106.0])

    def test_r6_09_transient_cpu_online_ebusy_retried_with_healthy_protection(self):
        cpu_root, param, debugfs = self._make_cluster_fixture()
        baselines_path = self.base / 'run' / 'baselines.json'
        status_path = self.base / 'run' / 'status.json'
        mon, w_mon, _close_mon, _ms = self._make_live_mon()

        cleg = pm.ClusterLeg(1, [6, 7], {'power-saver': 'offline'},
                             cpu_root=str(cpu_root), param_path=str(param), debugfs_path=str(debugfs))
        orig_write = cleg._write_online
        fail_online_once = {'armed': False}

        def flakey_write(cpu, val):
            if fail_online_once['armed'] and cpu == 6 and val == '1':
                fail_online_once['armed'] = False
                raise OSError(errno.EBUSY, 'transient busy')
            return orig_write(cpu, val)

        cleg._write_online = flakey_write

        class HealthyInh:
            active = False
            def acquire(self):
                self.active = True
                return True
            def release(self):
                self.active = False

        cur_prof = ['power-saver']
        now = [100.0]
        signals = {}
        phase = [0]
        obs = {}

        def fake_select(watched, _w, _x, timeout):
            phase[0] += 1
            if phase[0] == 1:
                self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '0')
                # Switch to performance while cpu6 online hits transient EBUSY!
                cur_prof[0] = 'performance'
                fail_online_once['armed'] = True
                os.write(w_mon, b'{}\n')
                return [mon.stdout], [], []
            if phase[0] == 2:
                # cpu6 still offline (applied=None) AND sleep protection is still healthy:
                # bounded cluster_retry_at timeout MUST still be armed (NOT None!)!
                obs['cpu6_after_ebusy'] = (cpu_root / 'cpu6' / 'online').read_text().strip()
                obs['timeout_after_ebusy'] = timeout
                self.assertIsNotNone(timeout)
                now[0] += timeout
                return [], [], []
            obs['cpu6_after_retry'] = (cpu_root / 'cpu6' / 'online').read_text().strip()
            obs['timeout_after_retry'] = timeout
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [cleg]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'SleepInhibitor', HealthyInh), \
             mock.patch.object(pm, 'preparing_for_sleep', lambda: False), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: cur_prof[0]), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select):
            pm.main()

        self.assertEqual(obs['cpu6_after_ebusy'], '0')
        self.assertLessEqual(obs['timeout_after_ebusy'], 2.0 + 1e-6)
        self.assertEqual(obs['cpu6_after_retry'], '1')
        self.assertIsNone(obs['timeout_after_retry'])

    def test_r6_10_inhibitor_never_calls_wait_and_monitor_loss_restores_cpus_first(self):
        # 1. SleepInhibitor.release() and acquire() failure transfer process to ChildReaper
        #    with ZERO synchronous wait() calls!
        reaper = pm.ChildReaper()

        class NoWaitHelper:
            def __init__(self, out_bytes, exit_on_poll=3):
                r, w = os.pipe()
                if out_bytes:
                    os.write(w, out_bytes)
                self._w = w
                self.stdout = os.fdopen(r, 'rb', buffering=0)
                sr, sw = os.pipe()
                self._sr = sr
                self.stdin = os.fdopen(sw, 'wb', buffering=0)
                self.pid = -1  # skip real pidfd_open on fake handle
                self._polls = 0
                self._exit_on_poll = exit_on_poll
                self.killed = False
                self._rc = None

            def poll(self):
                self._polls += 1
                if self._rc is not None:
                    return self._rc
                if self.stdin.closed and self._polls >= self._exit_on_poll:
                    self._rc = 0
                elif self.killed and self._polls >= self._exit_on_poll:
                    self._rc = -9
                return self._rc

            def kill(self):
                self.killed = True

            def wait(self, *a, **k):
                raise AssertionError('blocking wait() is forbidden in SleepInhibitor')

            def cleanup(self):
                for s in (self.stdout, self.stdin):
                    try:
                        s.close()
                    except OSError:
                        pass
                for fd in (self._w, self._sr):
                    try:
                        os.close(fd)
                    except OSError:
                        pass

        h_ok = NoWaitHelper(b'ready\n', exit_on_poll=5)
        self.addCleanup(h_ok.cleanup)
        inh = pm.SleepInhibitor(reaper=reaper)
        with mock.patch.object(pm.subprocess, 'Popen', return_value=h_ok):
            self.assertTrue(inh.acquire(now=100.0))
        inh.release(now=100.1)
        self.assertTrue(h_ok.stdin.closed)
        self.assertIsNotNone(reaper.next_deadline())
        for t in (100.15, 100.20, 100.25):
            reaper.reap(t)
        self.assertIsNone(reaper.next_deadline())

        # Acquire failure (bad readiness output) also never calls wait().
        h_bad = NoWaitHelper(b'nope\n', exit_on_poll=2)
        self.addCleanup(h_bad.cleanup)
        with mock.patch.object(pm.subprocess, 'Popen', return_value=h_bad), \
             mock.patch.object(pm, 'log', lambda *_: None):
            self.assertFalse(inh.acquire(now=200.0))
        self.assertTrue(h_bad.killed)

        # 2. On monitor loss while clusters are offline, CPUs are restored BEFORE inhibitor.release()!
        cpu_root, param, debugfs = self._make_cluster_fixture()
        baselines_path = self.base / 'run' / 'baselines.json'
        status_path = self.base / 'run' / 'status.json'
        mon, _w_mon, close_w_mon, _ms = self._make_live_mon()
        order = []

        class TrackCluster(pm.ClusterLeg):
            def prepare_for_sleep(self):
                res = super().prepare_for_sleep()
                if res:
                    order.append('cpu_restore')
                return res

        class TrackInh:
            active = False
            def acquire(self):
                self.active = True
                return True
            def release(self):
                if self.active:
                    order.append('inhibitor_release')
                self.active = False

        cleg = TrackCluster(1, [6, 7], {'power-saver': 'offline'},
                            cpu_root=str(cpu_root), param_path=str(param), debugfs_path=str(debugfs))
        signals = {}
        phase = [0]

        def fake_select(watched, _w, _x, timeout):
            phase[0] += 1
            if phase[0] == 1:
                self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '0')
                close_w_mon()
                return [mon.stdout], [], []
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [cleg]), \
             mock.patch.object(pm, 'monitor', side_effect=[mon, None, None]), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'SleepInhibitor', TrackInh), \
             mock.patch.object(pm, 'preparing_for_sleep', lambda: False), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select):
            pm.main()

        self.assertEqual(order[:2], ['cpu_restore', 'inhibitor_release'])


class Round7Regressions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _make_cluster_fixture(self):
        cpu_root = self.base / 'cpu'
        for c in (6, 7):
            d = cpu_root / f'cpu{c}'
            d.mkdir(parents=True, exist_ok=True)
            (d / 'online').write_text('1\n')
        param = self.base / 'cluster_power_down'
        param.write_text('Y\n')
        debugfs = self.base / 'clusters'
        debugfs.write_text('cluster 1: state=on ready=1 stopped=0 cpus=6-7\n')
        return cpu_root, param, debugfs

    def _make_live_mon(self, ready=True):
        r, w = os.pipe()
        if ready:
            os.write(w, pm.MONITOR_READY_LINE)
        state = {'rc': None}
        m = types.SimpleNamespace(
            stdout=os.fdopen(r, 'rb', buffering=0),
            terminated=False,
            poll=lambda: state['rc'],
            terminate=lambda: (state.__setitem__('rc', -15), setattr(m, 'terminated', True)),
            kill=lambda: (state.__setitem__('rc', -9), setattr(m, 'terminated', True)),
            wait=lambda *a, **k: (_ for _ in ()).throw(AssertionError('blocking wait forbidden')),
        )
        self.addCleanup(lambda: (not m.stdout.closed) and m.stdout.close())
        w_open = [True]
        def close_w():
            if w_open[0]:
                w_open[0] = False
                os.close(w)
        self.addCleanup(close_w)
        return m, w, close_w, state

    def _make_pipe_proc(self, payload=None, rc=0, hold_open=False):
        r, w = os.pipe()
        state = {'rc': None if hold_open else rc, 'killed': False}
        if payload is not None:
            os.write(w, payload)
        w_open = [True]
        def close_w():
            if w_open[0]:
                w_open[0] = False
                os.close(w)
        if not hold_open:
            close_w()
        else:
            self.addCleanup(close_w)
        p = types.SimpleNamespace(
            stdout=os.fdopen(r, 'rb', buffering=0),
            poll=lambda: state['rc'],
            kill=lambda: (state.__setitem__('killed', True), state.__setitem__('rc', -9)),
            wait=lambda *a, **k: (_ for _ in ()).throw(AssertionError('blocking wait forbidden')),
        )
        self.addCleanup(lambda: (not p.stdout.closed) and p.stdout.close())
        return p, w, close_w, state

    def test_r7_01_stale_sleep_query_rejected_across_monitor_generations_and_awake_reconnect(self):
        cpu_root, param, debugfs = self._make_cluster_fixture()
        baselines_path = self.base / 'run' / 'baselines.json'
        status_path = self.base / 'run' / 'status.json'
        mon_a, w_a, close_a, _ = self._make_live_mon()
        mon_b, w_b, close_b, _ = self._make_live_mon()
        mon_c, w_c, _close_c, _ = self._make_live_mon()
        cleg = pm.ClusterLeg(1, [6, 7], {'power-saver': 'offline'},
                             cpu_root=str(cpu_root), param_path=str(param), debugfs_path=str(debugfs))
        sleep_true = (
            b'{"type":"signal","interface":"org.freedesktop.login1.Manager",'
            b'"member":"PrepareForSleep","payload":{"type":"b","data":[true]}}\n'
        )

        # Async Popen sequence:
        # 1. initial PreparingForSleep=false for mon_a
        # 2. initial ActiveProfile=power-saver
        # 3. Q1 for mon_b (held open while mon_b disconnects -> MUST be killed on detach!)
        # 4. Q2 for mon_c (initially held open -> then returns b false\n!)
        # 5. ActiveProfile=power-saver after resume on mon_c
        p_init_sq, _, _, _ = self._make_pipe_proc(b'b false\n')
        p_init_prof, _, _, _ = self._make_pipe_proc(b's "power-saver"\n')
        p_q1, w_q1, close_q1, st_q1 = self._make_pipe_proc(hold_open=True)
        p_q2, w_q2, close_q2, st_q2 = self._make_pipe_proc(hold_open=True)
        p_res_prof, _, _, _ = self._make_pipe_proc(b's "power-saver"\n')

        class SimpleInh:
            active = False
            def acquire(self):
                self.active = True
                return True
            def release(self):
                self.active = False

        now = [100.0]
        signals = {}
        phase = [0]
        obs = {}

        def fake_select(watched, _w, _x, timeout):
            phase[0] += 1
            if phase[0] == 1:
                return [p_init_sq.stdout, p_init_prof.stdout], [], []
            if phase[0] == 2:
                # Offlined on mon_a -> send PrepareForSleep(true)
                self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '0')
                os.write(w_a, sleep_true)
                return [mon_a.stdout], [], []
            if phase[0] == 3:
                # Disconnect mon_a during sleep
                close_a()
                return [mon_a.stdout], [], []
            if phase[0] == 4:
                # Reconnect mon_b (1.0s)
                now[0] += (timeout or 1.0)
                return [], [], []
            if phase[0] == 5:
                # Q1 is now in flight on mon_b; disconnect mon_b BEFORE Q1 finishes!
                self.assertIn(p_q1.stdout, watched)
                close_b()
                return [mon_b.stdout], [], []
            if phase[0] == 6:
                # Q1 MUST already be killed & its stdout closed on mon_b detach!
                obs['q1_killed'] = st_q1['killed']
                obs['q1_closed'] = p_q1.stdout.closed
                close_q1()
                now[0] += (timeout or 1.0)  # reconnect mon_c
                return [], [], []
            if phase[0] == 7:
                # On mon_c, fresh Q2 MUST be watched (NOT stale Q1!), and CPUs MUST still be '1'!
                obs['q2_watched'] = p_q2.stdout in watched
                obs['cpu6_before_q2'] = (cpu_root / 'cpu6' / 'online').read_text().strip()
                os.write(w_q2, b'b false\n')
                close_q2()
                st_q2['rc'] = 0
                return [p_q2.stdout], [], []
            if phase[0] == 8:
                # Fresh profile refresh for mon_c after Q2 confirmed awake:
                return [p_res_prof.stdout], [], []
            obs['cpu6_after_q2'] = (cpu_root / 'cpu6' / 'online').read_text().strip()
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [cleg]), \
             mock.patch.object(pm, 'monitor', side_effect=[mon_a, mon_b, mon_c]), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'SleepInhibitor', SimpleInh), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.subprocess, 'Popen', side_effect=[p_init_sq, p_init_prof, p_q1, p_q2, p_res_prof]), \
             mock.patch.object(pm.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select):
            pm.main()

        self.assertTrue(obs['q1_killed'])
        self.assertTrue(obs['q1_closed'])
        self.assertTrue(obs['q2_watched'])
        self.assertEqual(obs['cpu6_before_q2'], '1')
        self.assertEqual(obs['cpu6_after_q2'], '0')

        # Awake disconnect -> reconnect MUST NOT offline until fresh PreparingForSleep=false!
        for c in (6, 7):
            (cpu_root / f'cpu{c}' / 'online').write_text('1\n')
        mon1, _, close1, _ = self._make_live_mon()
        mon2, _, _, _ = self._make_live_mon()
        cleg2 = pm.ClusterLeg(1, [6, 7], {'power-saver': 'offline'},
                              cpu_root=str(cpu_root), param_path=str(param), debugfs_path=str(debugfs))
        sq_answers = [False, None, False]  # startup ok -> awake reconnect indeterminate -> then confirmed!
        now2 = [200.0]
        signals2 = {}
        step2 = [0]
        obs2 = {}

        def select_awake_reconnect(watched, _w, _x, timeout):
            step2[0] += 1
            if step2[0] == 1:
                self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '0')
                close1()  # awake disconnect!
                return [mon1.stdout], [], []
            if step2[0] == 2:
                # Reconnect mon2 -> first PreparingForSleep returns None -> CPUs MUST stay '1'!
                now2[0] += (timeout or 1.0)
                return [], [], []
            if step2[0] == 3:
                obs2['cpu6_unconfirmed'] = (cpu_root / 'cpu6' / 'online').read_text().strip()
                now2[0] += (timeout or 2.0)
                return [], [], []
            obs2['cpu6_confirmed'] = (cpu_root / 'cpu6' / 'online').read_text().strip()
            signals2[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [cleg2]), \
             mock.patch.object(pm, 'monitor', side_effect=[mon1, mon2]), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'SleepInhibitor', SimpleInh), \
             mock.patch.object(pm, 'preparing_for_sleep', side_effect=sq_answers), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.time, 'monotonic', lambda: now2[0]), \
             mock.patch.object(pm.signal, 'signal', signals2.__setitem__), \
             mock.patch.object(pm.select, 'select', select_awake_reconnect):
            pm.main()

        self.assertEqual(obs2['cpu6_unconfirmed'], '1')
        self.assertEqual(obs2['cpu6_confirmed'], '0')

    def test_r7_02_guarded_offline_write_read_write_gap_and_online_only_emergency_restore(self):
        cpu_root, param, debugfs = self._make_cluster_fixture()
        cleg = pm.ClusterLeg(1, [6, 7], {'power-saver': 'offline'},
                             cpu_root=str(cpu_root), param_path=str(param), debugfs_path=str(debugfs))
        self.assertTrue(cleg.start())

        # Case A: Protection drops DURING _read_online(7) -> NO offline write to cpu7!
        prot = [True]
        writes = []
        orig_read = cleg._read_online
        orig_write = cleg._write_online
        def read_drops_prot(cpu):
            val = orig_read(cpu)
            if cpu == 7:
                prot[0] = False
            return val
        def record_write(cpu, val):
            writes.append((cpu, val))
            return orig_write(cpu, val)
        cleg._read_online = read_drops_prot
        cleg._write_online = record_write
        self.assertFalse(cleg.apply('power-saver', can_offline=lambda: prot[0]))
        self.assertNotIn((7, '0'), writes)
        self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '1')
        self.assertEqual((cpu_root / 'cpu7' / 'online').read_text().strip(), '1')

        # Case B: Kernel readiness drops DURING the last CPU write (cpu7 -> '0') ->
        # post-write guard MUST immediately restore both CPUs online!
        cleg._read_online = orig_read
        def write_drops_readiness(cpu, val):
            res = orig_write(cpu, val)
            if cpu == 7 and val == '0':
                param.write_text('N\n')
            return res
        cleg._write_online = write_drops_readiness
        self.assertFalse(cleg.apply('power-saver', can_offline=lambda: True))
        self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '1')
        self.assertEqual((cpu_root / 'cpu7' / 'online').read_text().strip(), '1')
        self.assertEqual(cleg.applied, 'online')

        # Case C: reconcile_after_resume() drops readiness during bounce offline write ->
        # post-write guard restores all CPUs online!
        param.write_text('Y\n')
        cleg._write_online = orig_write
        self.assertTrue(cleg.apply('power-saver', can_offline=lambda: True))
        def bounce_drops_readiness(cpu, val):
            res = orig_write(cpu, val)
            if cpu == 6 and val == '0':
                param.write_text('N\n')
            return res
        cleg._write_online = bounce_drops_readiness
        self.assertTrue(cleg.reconcile_after_resume(can_offline=lambda: True))
        self.assertEqual(cleg.applied, 'online')
        self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '1')
        self.assertEqual((cpu_root / 'cpu7' / 'online').read_text().strip(), '1')

        # Case D: Emergency/suspend restore (prepare_for_sleep) NEVER writes saved '0'
        # baselines (online-only restoration)!
        param.write_text('Y\n')
        (cpu_root / 'cpu8').mkdir(parents=True, exist_ok=True)
        (cpu_root / 'cpu8' / 'online').write_text('0\n')
        debugfs.write_text('cluster 1: state=on ready=1 stopped=0 cpus=6-8\n')
        cleg3 = pm.ClusterLeg(1, [6, 7, 8], {'power-saver': 'offline'},
                              cpu_root=str(cpu_root), param_path=str(param), debugfs_path=str(debugfs))
        self.assertTrue(cleg3.start())
        self.assertTrue(cleg3.apply('power-saver', can_offline=lambda: True))
        # Suppose cpu8 externally came up to '1' before suspend:
        (cpu_root / 'cpu8' / 'online').write_text('1\n')
        cleg3.prepare_for_sleep()
        self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '1')
        self.assertEqual((cpu_root / 'cpu7' / 'online').read_text().strip(), '1')
        self.assertEqual((cpu_root / 'cpu8' / 'online').read_text().strip(), '1')

    def test_r7_03_transient_online_ebusy_retains_live_inhibitor_until_restored_or_deadline(self):
        cpu_root, param, debugfs = self._make_cluster_fixture()
        baselines_path = self.base / 'run' / 'baselines.json'
        status_path = self.base / 'run' / 'status.json'
        mon, w_mon, _close_mon, _ = self._make_live_mon()

        order = []
        fail_cpu6 = {'remaining': 0}
        cleg = pm.ClusterLeg(1, [6, 7], {'power-saver': 'offline'},
                             cpu_root=str(cpu_root), param_path=str(param), debugfs_path=str(debugfs))
        orig_write = cleg._write_online
        def tracked_write(cpu, val):
            if val == '1' and cpu == 6 and fail_cpu6['remaining'] > 0:
                fail_cpu6['remaining'] -= 1
                order.append(('cpu6_ebusy', (cpu_root / 'cpu6' / 'online').read_text().strip()))
                raise OSError(errno.EBUSY, 'transient online busy')
            res = orig_write(cpu, val)
            if val == '1':
                order.append((f'cpu{cpu}_ok', '1'))
            return res
        cleg._write_online = tracked_write

        class TrackInh:
            active = False
            def acquire(self):
                self.active = True
                return True
            def release(self):
                if self.active:
                    order.append(('inhibitor_release',
                                  (cpu_root / 'cpu6' / 'online').read_text().strip(),
                                  (cpu_root / 'cpu7' / 'online').read_text().strip()))
                self.active = False

        sleep_true = (
            b'{"type":"signal","interface":"org.freedesktop.login1.Manager",'
            b'"member":"PrepareForSleep","payload":{"type":"b","data":[true]}}\n'
        )
        now = [100.0]
        signals = {}
        phase = [0]
        obs = {}

        def fake_select(watched, _w, _x, timeout):
            phase[0] += 1
            if phase[0] == 1:
                self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '0')
                fail_cpu6['remaining'] = 1
                os.write(w_mon, sleep_true)
                return [mon.stdout], [], []
            if phase[0] == 2:
                # cpu6 failed with EBUSY -> inhibitor MUST STILL BE HELD (not released yet!)
                # and prompt retry deadline (<= 0.2s) MUST be armed!
                obs['p2_order'] = list(order)
                obs['p2_timeout'] = timeout
                self.assertIsNotNone(timeout)
                self.assertLessEqual(timeout, pm.SUSPEND_RESTORE_RETRY + 1e-6)
                now[0] += timeout
                return [], [], []
            # After prompt retry succeeded -> cpu6 is '1' AND inhibitor was released AFTER!
            obs['p3_order'] = list(order)
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [cleg]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'SleepInhibitor', TrackInh), \
             mock.patch.object(pm, 'preparing_for_sleep', lambda: False), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select):
            pm.main()

        # Inhibitor was NOT released at phase 2 while cpu6 was still '0'!
        self.assertFalse(any(ev[0] == 'inhibitor_release' for ev in obs['p2_order']))
        # At phase 3, inhibitor was released ONLY AFTER cpu6 came online ('1', '1')!
        rel_events = [ev for ev in obs['p3_order'] if ev[0] == 'inhibitor_release']
        self.assertEqual(rel_events, [('inhibitor_release', '1', '1')])
        self.assertLess(
            [ev[0] for ev in obs['p3_order']].index('cpu6_ok'),
            [ev[0] for ev in obs['p3_order']].index('inhibitor_release'),
        )

    def test_r7_04_stdout_only_inhibitor_still_arms_health_deadline_and_restores_first(self):
        cpu_root, param, debugfs = self._make_cluster_fixture()
        baselines_path = self.base / 'run' / 'baselines.json'
        status_path = self.base / 'run' / 'status.json'
        mon, _w_mon, _close_mon, _ = self._make_live_mon()
        cleg = pm.ClusterLeg(1, [6, 7], {'power-saver': 'offline'},
                             cpu_root=str(cpu_root), param_path=str(param), debugfs_path=str(debugfs))

        # Real stdout pipe whose write end stays open (simulating inherited FD),
        # while has_pidfd is False (pidfd_open failed/unavailable)!
        r_inh, w_inh = os.pipe()
        inh_stdout = os.fdopen(r_inh, 'rb', buffering=0)
        os.set_blocking(inh_stdout.fileno(), False)
        self.addCleanup(inh_stdout.close)
        self.addCleanup(lambda: os.close(w_inh))

        inh_state = {'active': False, 'acquires': 0, 'events': []}

        class StdoutOnlyNoPidfdInhibitor:
            @property
            def active(self):
                return inh_state['active']

            @property
            def has_pidfd(self):
                return False

            def watch_fds(self):
                return [inh_stdout]

            def acquire(self):
                inh_state['acquires'] += 1
                inh_state['events'].append('acquire')
                inh_state['active'] = True
                return True

            def release(self):
                inh_state['events'].append('release')
                inh_state['active'] = False

        now = [100.0]
        signals = {}
        phase = [0]
        obs = {}

        def fake_select(watched, _w, _x, timeout):
            phase[0] += 1
            if phase[0] == 1:
                # CPUs offlined; even though inh_stdout IS in watched, has_pidfd is False
                # so inhibitor_check_at MUST arm a finite timeout (<= 2.0s, NEVER None)!
                self.assertIn(inh_stdout, watched)
                self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '0')
                obs['p1_timeout'] = timeout
                self.assertIsNotNone(timeout)
                self.assertLessEqual(timeout, pm.INHIBITOR_HEALTH_CHECK_PERIOD + 1e-6)
                # Helper dies while pipe write end stays open (no EOF on stdout!).
                inh_state['active'] = False
                now[0] += timeout
                return [], [], []
            # Immediately after health-check expiry: CPUs MUST be restored to '1' FIRST
            # (NOT re-acquired immediately at the same timestamp)!
            obs['p2_cpu6'] = (cpu_root / 'cpu6' / 'online').read_text().strip()
            obs['p2_cpu7'] = (cpu_root / 'cpu7' / 'online').read_text().strip()
            obs['p2_acquires'] = inh_state['acquires']
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [cleg]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'SleepInhibitor', StdoutOnlyNoPidfdInhibitor), \
             mock.patch.object(pm, 'preparing_for_sleep', lambda: False), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select):
            pm.main()

        self.assertEqual((obs['p2_cpu6'], obs['p2_cpu7']), ('1', '1'))
        self.assertEqual(obs['p2_acquires'], 1)

    def test_r7_05_async_set_profile_and_async_wifi_cancelled_immediately_on_sleep(self):
        # 1. Production AsyncProfileSetter hung during low_power_mode=battery switch:
        #    PrepareForSleep(true) immediately cancels setter and restores CPUs with 0 subprocess.run()!
        cpu_root, param, debugfs = self._make_cluster_fixture()
        baselines_path = self.base / 'run' / 'baselines.json'
        status_path = self.base / 'run' / 'status.json'
        mon, w_mon, _close_mon, _ = self._make_live_mon()
        cleg = pm.ClusterLeg(1, [6, 7], {'power-saver': 'offline', 'balanced': 'offline'},
                             cpu_root=str(cpu_root), param_path=str(param), debugfs_path=str(debugfs))
        p_sq, _, _, _ = self._make_pipe_proc(b'b false\n')
        p_prof, _, _, _ = self._make_pipe_proc(b's "balanced"\n')
        p_set_hung, _, _, st_set = self._make_pipe_proc(hold_open=True)
        sleep_true = (
            b'{"type":"signal","interface":"org.freedesktop.login1.Manager",'
            b'"member":"PrepareForSleep","payload":{"type":"b","data":[true]}}\n'
        )
        class SimpleInh:
            active = False
            def acquire(self):
                self.active = True
                return True
            def release(self):
                self.active = False

        signals = {}
        phase = [0]

        def fake_select(watched, _w, _x, timeout):
            phase[0] += 1
            if phase[0] == 1:
                return [p_sq.stdout, p_prof.stdout], [], []
            if phase[0] == 2:
                # CPUs offlined & hung set-property Popen is now watched in select()!
                self.assertIn(p_set_hung.stdout, watched)
                self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '0')
                os.write(w_mon, sleep_true)
                return [mon.stdout], [], []
            # Immediately canceled hung setter AND restored CPUs!
            self.assertTrue(st_set['killed'])
            self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '1')
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', lambda: {'low_power_mode': 'battery'}), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [cleg]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'SleepInhibitor', SimpleInh), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.subprocess, 'Popen', side_effect=[p_sq, p_prof, p_set_hung]), \
             mock.patch.object(pm.subprocess, 'run', side_effect=AssertionError('sync subprocess.run forbidden')), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select):
            pm.main()
        self.assertTrue(st_set['killed'])

        # 2. Production AsyncWifiApply: non-blocking iw/nmcli sequence + instant cancel on sleep!
        net_root = self.base / 'net_r705'
        drv = self.base / 'drv_r705' / 'brcmfmac'
        drv.mkdir(parents=True)
        (net_root / 'wlan0' / 'device').mkdir(parents=True)
        (net_root / 'wlan0' / 'wireless').mkdir()
        (net_root / 'wlan0' / 'device' / 'driver').symlink_to(drv)
        wleg = pm.WifiPowersaveLeg(pm.WIFI_PS_DEFAULT_VALUES, net_root=str(net_root), iw_available=True)
        self.assertTrue(wleg.uses_default_subprocesses())
        self.assertTrue(wleg.start(defer_probe=True))
        reaper = pm.ChildReaper()
        wa = pm.AsyncWifiApply(reaper=reaper)
        p_info, _, _, _ = self._make_pipe_proc(b'Interface wlan0\n\ttype managed\n')
        p_nm_uuid, _, _, _ = self._make_pipe_proc(b'1111-2222\n')
        p_nm_ps, _, _, _ = self._make_pipe_proc(b'0 (default)\n')
        p_get, _, _, _ = self._make_pipe_proc(b'Power save: off\n')
        p_set, _, _, _ = self._make_pipe_proc(b'')
        cmds = []
        procs = [p_info, p_nm_uuid, p_nm_ps, p_get, p_set]
        def popen_wifi(args, **kwargs):
            cmds.append(list(args))
            return procs.pop(0)
        with mock.patch.object(pm.subprocess, 'Popen', side_effect=popen_wifi):
            self.assertTrue(wa.start_apply(wleg, 'power-saver', 'battery', 100.0))
            done = False
            for _ in range(10):
                fds = wa.fds()
                done, changed, name = wa.poll(100.1, fds)
                if done:
                    break
        self.assertTrue(done)
        self.assertTrue(changed)
        self.assertEqual(wleg.applied, 'on')
        self.assertEqual(cmds[-1], ['iw', 'dev', 'wlan0', 'set', 'power_save', 'on'])

        # Cancel hung iw command immediately on suspend:
        p_iw_hung, _, _, st_iw = self._make_pipe_proc(hold_open=True)
        with mock.patch.object(pm.subprocess, 'Popen', return_value=p_iw_hung):
            self.assertTrue(wa.start_apply(wleg, 'performance', 'adapter', 200.0, reconcile=True))
            self.assertTrue(wa.active)
            wa.cancel(200.1)
        self.assertTrue(st_iw['killed'])
        self.assertFalse(wa.active)

    def test_r7_06_mid_apply_persistence_failure_blocks_subsequent_cluster_offline(self):
        cpu_root, param, debugfs = self._make_cluster_fixture()
        drm = self.base / 'drm_r706'
        dev = drm / 'card0' / 'device'
        dev.mkdir(parents=True)
        idle_f = dev / 'idle_off_delay_ms'
        mode_f = dev / 'idle_off_delay_mode'
        idle_f.write_text('16\n')
        mode_f.write_text('manual\n')
        baselines_path = self.base / 'run' / 'baselines.json'
        status_path = self.base / 'run' / 'status.json'
        mon, _w_mon, _close_mon, _ = self._make_live_mon()

        gleg = pm.GpuIdleLeg(pm.GPU_IDLE_DEFAULT_VALUES, drm_root=str(drm))
        cleg = pm.ClusterLeg(1, [6, 7], {'power-saver': 'offline'},
                             cpu_root=str(cpu_root), param_path=str(param), debugfs_path=str(debugfs))
        real_save = pm.save_baselines
        save_calls = [0]

        def fail_second_save(legs, path=None, saved=None):
            save_calls[0] += 1
            if save_calls[0] == 1:
                return real_save(legs, path=path, saved=saved)  # initial baseline save succeeds!
            return False  # GpuIdleLeg ownership persistence fails mid-apply_legs()!

        class SimpleInh:
            active = False
            def acquire(self):
                self.active = True
                return True
            def release(self):
                self.active = False

        signals = {}
        obs = {}

        def fake_select(*_):
            obs['cpu6'] = (cpu_root / 'cpu6' / 'online').read_text().strip()
            obs['cpu7'] = (cpu_root / 'cpu7' / 'online').read_text().strip()
            obs['gpu'] = idle_f.read_text().strip()
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [gleg, cleg]), \
             mock.patch.object(pm, 'save_baselines', side_effect=fail_second_save), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'SleepInhibitor', SimpleInh), \
             mock.patch.object(pm, 'preparing_for_sleep', lambda: False), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select):
            pm.main()

        # GpuIdleLeg's mid-apply persistence failure MUST block ClusterLeg from offlining CPUs!
        self.assertEqual(obs['gpu'], '16')
        self.assertEqual((obs['cpu6'], obs['cpu7']), ('1', '1'))

    def test_r7_07_incomplete_offline_rollback_retried_even_when_profile_wants_offline(self):
        cpu_root, param, debugfs = self._make_cluster_fixture()
        baselines_path = self.base / 'run' / 'baselines.json'
        status_path = self.base / 'run' / 'status.json'
        mon, _w_mon, _close_mon, _ = self._make_live_mon()
        cleg = pm.ClusterLeg(1, [6, 7], {'power-saver': 'offline'},
                             cpu_root=str(cpu_root), param_path=str(param), debugfs_path=str(debugfs))
        orig_write = cleg._write_online
        faults = {'cpu7_off': 1, 'cpu6_rb': 1}
        def flakey_write(cpu, val):
            if cpu == 7 and val == '0' and faults['cpu7_off'] > 0:
                faults['cpu7_off'] -= 1
                raise OSError(errno.EBUSY, 'cpu7 offline refused')
            if cpu == 6 and val == '1' and faults['cpu6_rb'] > 0:
                faults['cpu6_rb'] -= 1
                raise OSError(errno.EBUSY, 'cpu6 rollback refused')
            return orig_write(cpu, val)
        cleg._write_online = flakey_write

        class SimpleInh:
            active = False
            def acquire(self):
                self.active = True
                return True
            def release(self):
                self.active = False

        now = [100.0]
        signals = {}
        phase = [0]
        obs = {}

        def fake_select(watched, _w, _x, timeout):
            phase[0] += 1
            if phase[0] == 1:
                # cpu6 is '0', cpu7 is '1', _rollback_pending is True -> timeout MUST be finite!
                obs['p1_cpus'] = ((cpu_root / 'cpu6' / 'online').read_text().strip(),
                                  (cpu_root / 'cpu7' / 'online').read_text().strip())
                obs['p1_rb'] = cleg._rollback_pending
                obs['p1_timeout'] = timeout
                self.assertIsNotNone(timeout)
                now[0] += timeout
                return [], [], []
            # Retry completed full baseline online restoration BEFORE attempting another offline!
            obs['p2_cpus'] = ((cpu_root / 'cpu6' / 'online').read_text().strip(),
                              (cpu_root / 'cpu7' / 'online').read_text().strip())
            obs['p2_rb'] = cleg._rollback_pending
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [cleg]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'SleepInhibitor', SimpleInh), \
             mock.patch.object(pm, 'preparing_for_sleep', lambda: False), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select):
            pm.main()

        self.assertEqual(obs['p1_cpus'], ('0', '1'))
        self.assertTrue(obs['p1_rb'])
        self.assertEqual(obs['p2_cpus'], ('1', '1'))
        self.assertFalse(obs['p2_rb'])

    def test_r7_08_orphaned_cpu_transient_ebusy_retried_on_deadline_and_shutdown(self):
        cpu_root, _, _ = self._make_cluster_fixture()
        cpu6_f = cpu_root / 'cpu6' / 'online'
        cpu6_f.write_text('0\n')
        baselines_path = self.base / 'run' / 'baselines.json'
        baselines_path.parent.mkdir(parents=True)
        baselines_path.write_text(json.dumps({str(cpu6_f): '1'}))
        status_path = self.base / 'run' / 'status.json'
        mon, _w_mon, _close_mon, _ = self._make_live_mon()

        real_open = open
        write_attempts = [0]
        fail_until = [1]

        def flakey_open(path, mode='r', *args, **kwargs):
            if str(path) == str(cpu6_f) and 'w' in mode:
                write_attempts[0] += 1
                if write_attempts[0] <= fail_until[0]:
                    raise OSError(errno.EBUSY, 'transient orphan busy')
            return real_open(path, mode, *args, **kwargs)

        now = [100.0]
        signals = {}
        phase = [0]
        obs = {}

        def fake_select(watched, _w, _x, timeout):
            phase[0] += 1
            if phase[0] == 1:
                # Startup attempt failed with EBUSY -> orphan_cpu_retry_at MUST arm finite timeout!
                obs['p1_cpu6'] = cpu6_f.read_text().strip()
                obs['p1_timeout'] = timeout
                self.assertIsNotNone(timeout)
                self.assertLessEqual(timeout, 2.0 + 1e-6)
                now[0] += timeout
                return [], [], []
            obs['p2_cpu6'] = cpu6_f.read_text().strip()
            obs['p2_timeout'] = timeout
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', lambda: {'secondary_clusters': 'off', '_cpu_root': str(cpu_root)}), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: []), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'balanced'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select), \
             mock.patch('builtins.open', side_effect=flakey_open):
            pm.main()

        self.assertEqual(obs['p1_cpu6'], '0')
        self.assertEqual(obs['p2_cpu6'], '1')
        self.assertEqual(write_attempts[0], 2)
        self.assertFalse(baselines_path.exists())

    def test_r7_09_cluster_retry_deadlines_gate_reacquisition_and_failed_online_writes(self):
        cpu_root, param, debugfs = self._make_cluster_fixture()
        baselines_path = self.base / 'run' / 'baselines.json'
        status_path = self.base / 'run' / 'status.json'
        mon, _w_mon, _close_mon, _ = self._make_live_mon()
        cleg = pm.ClusterLeg(1, [6, 7], {'power-saver': 'offline'},
                             cpu_root=str(cpu_root), param_path=str(param), debugfs_path=str(debugfs))
        r_inh, w_inh = os.pipe()
        inh_out = os.fdopen(r_inh, 'rb', buffering=0)
        os.set_blocking(inh_out.fileno(), False)
        self.addCleanup(inh_out.close)
        w_inh_open = [True]
        def close_inh():
            if w_inh_open[0]:
                w_inh_open[0] = False
                os.close(w_inh)
        self.addCleanup(close_inh)

        inh_state = {'active': False, 'acquires': 0}
        class ReacquirableInh:
            @property
            def active(self): return inh_state['active']
            def watch_fds(self): return [inh_out] if inh_state['active'] else []
            def acquire(self):
                inh_state['acquires'] += 1
                inh_state['active'] = True
                return True
            def release(self):
                inh_state['active'] = False

        ev_sock = types.SimpleNamespace(close=lambda: None)
        now = [100.0]
        signals = {}
        phase = [0]
        obs = {}

        def fake_select(watched, _w, _x, timeout):
            phase[0] += 1
            if phase[0] == 1:
                # Offlined at t=100; kill inhibitor!
                self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '0')
                inh_state['active'] = False
                close_inh()
                return [inh_out], [], []
            if phase[0] == 2:
                # Even though ReacquirableInh.acquire() WOULD succeed immediately,
                # acquisition backoff MUST keep CPUs online at t=100.0!
                obs['p2_cpu6'] = (cpu_root / 'cpu6' / 'online').read_text().strip()
                obs['p2_acquires'] = inh_state['acquires']
                # Deliver unrelated uevent at t=100.5 (BEFORE 102.0 deadline):
                now[0] = 100.5
                return [ev_sock], [], []
            if phase[0] == 3:
                # Still gated at t=100.5!
                obs['p3_cpu6'] = (cpu_root / 'cpu6' / 'online').read_text().strip()
                obs['p3_acquires'] = inh_state['acquires']
                now[0] = 102.0  # reach cluster_acquire_retry_at deadline!
                return [], [], []
            # Now deadline expired -> allowed to reacquire and offline!
            obs['p4_cpu6'] = (cpu_root / 'cpu6' / 'online').read_text().strip()
            obs['p4_acquires'] = inh_state['acquires']
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [cleg]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: ev_sock), \
             mock.patch.object(pm, 'drain_uevents_all', lambda _s: (False, False, False)), \
             mock.patch.object(pm, 'SleepInhibitor', ReacquirableInh), \
             mock.patch.object(pm, 'preparing_for_sleep', lambda: False), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select):
            pm.main()

        self.assertEqual(obs['p2_cpu6'], '1')
        self.assertEqual(obs['p2_acquires'], 1)
        self.assertEqual(obs['p3_cpu6'], '1')
        self.assertEqual(obs['p3_acquires'], 1)
        self.assertEqual(obs['p4_cpu6'], '0')
        self.assertEqual(obs['p4_acquires'], 2)

    def test_r7_10_monitor_disconnect_and_resume_invalidate_stale_profile(self):
        cpu_root, param, debugfs = self._make_cluster_fixture()
        baselines_path = self.base / 'run' / 'baselines.json'
        status_path = self.base / 'run' / 'status.json'
        mon1, _, close1, _ = self._make_live_mon()
        mon2, _, _, _ = self._make_live_mon()
        cleg = pm.ClusterLeg(1, [6, 7], {'power-saver': 'offline'},
                             cpu_root=str(cpu_root), param_path=str(param), debugfs_path=str(debugfs))
        cur_prof = ['power-saver']
        profile_calls = [0]
        def tracked_profile():
            profile_calls[0] += 1
            return cur_prof[0]

        class SimpleInh:
            active = False
            def acquire(self):
                self.active = True
                return True
            def release(self):
                self.active = False

        now = [100.0]
        signals = {}
        phase = [0]
        obs = {}

        def fake_select(watched, _w, _x, timeout):
            phase[0] += 1
            if phase[0] == 1:
                self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '0')
                # Awake monitor disconnect while user switches to 'performance'!
                cur_prof[0] = 'performance'
                close1()
                return [mon1.stdout], [], []
            if phase[0] == 2:
                obs['during_disconnect_cpu6'] = (cpu_root / 'cpu6' / 'online').read_text().strip()
                now[0] += (timeout or 1.0)  # reconnect mon2
                return [], [], []
            obs['after_reconnect_cpu6'] = (cpu_root / 'cpu6' / 'online').read_text().strip()
            obs['profile_calls'] = profile_calls[0]
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [cleg]), \
             mock.patch.object(pm, 'monitor', side_effect=[mon1, mon2]), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'SleepInhibitor', SimpleInh), \
             mock.patch.object(pm, 'preparing_for_sleep', lambda: False), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', tracked_profile), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select):
            pm.main()

        self.assertEqual(obs['during_disconnect_cpu6'], '1')
        self.assertEqual(obs['after_reconnect_cpu6'], '1')
        self.assertGreaterEqual(obs['profile_calls'], 2)

    def test_r7_11_async_scheduler_transition_preserves_previous_across_stale_signal(self):
        baselines_path = self.base / 'run' / 'baselines.json'
        status_path = self.base / 'run' / 'status.json'
        mon, w_mon, _close_mon, _ = self._make_live_mon()
        ev_sock = types.SimpleNamespace(close=lambda: None)
        cur_src = ['battery']
        set_targets = []

        # Async Popen sequence:
        # 1. initial ActiveProfile = 'balanced'
        # 2. set-property ActiveProfile -> 'power-saver' (succeeds)
        # 3. post-setter ActiveProfile = 'power-saver' (initially pending when PropertiesChanged fires!)
        # 4. requeued ActiveProfile = 'power-saver'
        # 5. set-property ActiveProfile -> 'balanced' on AC return!
        p_init, _, _, _ = self._make_pipe_proc(b's "balanced"\n')
        p_set1, _, _, _ = self._make_pipe_proc(b'')
        p_conf, w_conf, close_conf, st_conf = self._make_pipe_proc(hold_open=True)
        p_conf2, _, _, _ = self._make_pipe_proc(b's "power-saver"\n')
        p_set2, _, _, _ = self._make_pipe_proc(b'')
        p_post_ac, _, _, _ = self._make_pipe_proc(b's "balanced"\n')
        popen_seq = [p_init, p_set1, p_conf, p_conf2, p_set2, p_post_ac]

        def tracked_popen(args, **kwargs):
            if 'set-property' in args:
                set_targets.append(args[-1])
            return popen_seq.pop(0)

        signals = {}
        phase = [0]
        power_evt = [False]

        def fake_select(watched, _w, _x, timeout):
            phase[0] += 1
            if phase[0] == 1:
                return [p_init.stdout], [], []
            if phase[0] == 2:
                # Async setter to power-saver completes -> launches p_conf!
                return [p_set1.stdout], [], []
            if phase[0] == 3:
                # PropertiesChanged arrives BEFORE p_conf returns (stale profile is still 'balanced')!
                os.write(w_mon, b'{"type":"signal","member":"PropertiesChanged"}\n')
                return [mon.stdout], [], []
            if phase[0] == 4:
                # Now p_conf completes with 'power-saver' confirming the transition!
                os.write(w_conf, b's "power-saver"\n')
                close_conf()
                st_conf['rc'] = 0
                return [p_conf.stdout], [], []
            if phase[0] == 5:
                return [p_conf2.stdout], [], []
            if phase[0] == 6:
                # Return to AC adapter: scheduler MUST restore 'balanced' (previous was NOT clobbered)!
                cur_src[0] = 'adapter'
                power_evt[0] = True
                return [ev_sock], [], []
            if phase[0] == 7:
                return [p_set2.stdout], [], []
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        def fake_drain(_s):
            p = power_evt[0]
            power_evt[0] = False
            return (p, False, False)

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', lambda: {'low_power_mode': 'battery'}), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: []), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: ev_sock), \
             mock.patch.object(pm, 'drain_uevents_all', fake_drain), \
             mock.patch.object(pm, 'power_source', lambda: cur_src[0]), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.subprocess, 'Popen', side_effect=tracked_popen), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select):
            pm.main()

        self.assertEqual(set_targets, ['power-saver', 'balanced'])

    def test_r7_12_indeterminate_class_discovery_defers_platform_writes_and_retries(self):
        plat_root = self.base / 'plat'
        d = plat_root / 'platform-profile-0'
        d.mkdir(parents=True)
        (d / 'name').write_text('acpi-ec\n')
        (d / 'choices').write_text('low-power balanced performance\n')
        prof_f = d / 'profile'
        prof_f.write_text('balanced\n')
        baselines_path = self.base / 'run' / 'baselines.json'
        status_path = self.base / 'run' / 'status.json'
        mon, _w_mon, _close_mon, _ = self._make_live_mon()
        pleg = pm.platform_legs(str(plat_root))[0]

        # ActiveProfile fails on PPD[0], succeeds on PPD[1] ('power-saver');
        # initial Profiles fails on PPD[1] (and per R8-14 does NOT fall back to PPD[0]!)
        # -> driven is None (defer write + retry!);
        # on retry, PPD[1] is queried again and returns Driver=platform_profile (driven=True)!
        ppd_json = json.dumps({'type': 'aa{sv}', 'data': [{'Driver': {'type': 's', 'data': 'platform_profile'}}]}).encode() + b'\n'
        p_ap0, _, _, _ = self._make_pipe_proc(b'', rc=1)
        p_ap1, _, _, _ = self._make_pipe_proc(b's "power-saver"\n', rc=0)
        p_cls_fail1, _, _, _ = self._make_pipe_proc(b'', rc=1)
        p_cls_ok1, _, _, _ = self._make_pipe_proc(ppd_json, rc=0)

        queried = []
        procs = [p_ap0, p_ap1, p_cls_fail1, p_cls_ok1]
        def popen_track(args, **kwargs):
            queried.append((args[-4], args[-1]))
            return procs.pop(0)

        now = [100.0]
        signals = {}
        phase = [0]
        obs = {}

        def fake_select(watched, _w, _x, timeout):
            phase[0] += 1
            if phase[0] <= 3:
                return [w for w in watched if w in (p_ap0.stdout, p_ap1.stdout, p_cls_fail1.stdout)], [], []
            if phase[0] == 4:
                # PPD[1] Profiles failed: platform handler MUST STILL be 'balanced' (deferred!),
                # AND class_retry_at MUST arm a finite timeout!
                obs['after_indeterminate_plat'] = prof_f.read_text().strip()
                obs['class_retry_timeout'] = timeout
                self.assertIsNotNone(timeout)
                self.assertLessEqual(timeout, 2.0 + 1e-6)
                now[0] += timeout
                return [], [], []
            if phase[0] == 5:
                return [p_cls_ok1.stdout], [], []
            obs['after_confirm_plat'] = prof_f.read_text().strip()
            obs['after_confirm_applied'] = pleg.applied
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [pleg]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.subprocess, 'Popen', side_effect=popen_track), \
             mock.patch.object(pm.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select):
            pm.main()

        self.assertEqual(obs['after_indeterminate_plat'], 'balanced')
        self.assertEqual(obs['after_confirm_plat'], 'balanced')
        self.assertIsNone(obs['after_confirm_applied'])  # let_go() called once driven=True confirmed!
        # ONLY PPD[1] (which supplied ActiveProfile) was queried for Profiles!
        self.assertEqual(queried[2], (pm.PPD[1][0], 'Profiles'))
        self.assertEqual(queried[3], (pm.PPD[1][0], 'Profiles'))

    def test_r7_13_bounded_uevent_drain_prevents_starvation(self):
        recv_count = [0]

        class InfiniteUeventSock:
            def recv(self, _bufsize):
                recv_count[0] += 1
                if recv_count[0] == 3:
                    return b'change@/devices/power\0SUBSYSTEM=power_supply\0'
                return b'change@/devices/other\0SUBSYSTEM=misc\0'

        power, net, drm = pm.drain_uevents_all(InfiniteUeventSock())
        self.assertTrue(power)
        self.assertFalse(net)
        self.assertFalse(drm)
        self.assertEqual(recv_count[0], pm.MAX_UEVENTS_PER_TICK)


class Round8Regressions(unittest.TestCase):
    """Targeted regression tests for Codex Round 8a findings R8-01..R8-15."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _make_cluster_fixture(self, name='cluster'):
        cpu_root = self.base / f'{name}_cpu'
        for c in (6, 7):
            d = cpu_root / f'cpu{c}'
            d.mkdir(parents=True, exist_ok=True)
            (d / 'online').write_text('1\n')
        param = self.base / f'{name}_param'
        param.write_text('Y\n')
        debugfs = self.base / f'{name}_clusters'
        debugfs.write_text('cluster 1: state=on ready=1 stopped=0 cpus=6-7\n')
        return cpu_root, param, debugfs

    def _make_live_mon(self, ready=True):
        r, w = os.pipe()
        if ready:
            os.write(w, pm.MONITOR_READY_LINE)
        state = {'rc': None}
        m = types.SimpleNamespace(
            stdout=os.fdopen(r, 'rb', buffering=0),
            terminated=False,
            poll=lambda: state['rc'],
            terminate=lambda: (state.__setitem__('rc', -15), setattr(m, 'terminated', True)),
            kill=lambda: (state.__setitem__('rc', -9), setattr(m, 'terminated', True)),
            wait=lambda *a, **k: (_ for _ in ()).throw(AssertionError('blocking wait forbidden')),
        )
        self.addCleanup(lambda: (not m.stdout.closed) and m.stdout.close())
        w_open = [True]
        def close_w():
            if w_open[0]:
                w_open[0] = False
                os.close(w)
        self.addCleanup(close_w)
        return m, w, close_w, state

    def _make_pipe_proc(self, payload=None, rc=0, hold_open=False):
        r, w = os.pipe()
        state = {'rc': None if hold_open else rc, 'killed': False}
        if payload is not None:
            os.write(w, payload)
        w_open = [True]
        def close_w():
            if w_open[0]:
                w_open[0] = False
                os.close(w)
        if not hold_open:
            close_w()
        else:
            self.addCleanup(close_w)
        p = types.SimpleNamespace(
            stdout=os.fdopen(r, 'rb', buffering=0),
            poll=lambda: state['rc'],
            kill=lambda: (state.__setitem__('killed', True), state.__setitem__('rc', -9)),
            wait=lambda *a, **k: (_ for _ in ()).throw(AssertionError('blocking wait forbidden')),
        )
        self.addCleanup(lambda: (not p.stdout.closed) and p.stdout.close())
        return p, w, close_w, state

    def test_r8_01_monitor_subscription_readiness_gates_sleep_query_and_offlining(self):
        # 1. Direct verification of busctl --json=short NameHasOwner readiness parser.
        tok = 'org.aurora.powermodes.probe.p42.g1'
        good_line = json.dumps({
            'type': 'method_call', 'interface': 'org.freedesktop.DBus',
            'member': 'NameHasOwner', 'payload': {'type': 's', 'data': [tok]},
        }).encode() + b'\n'
        wrong_line = json.dumps({
            'type': 'method_call', 'interface': 'org.freedesktop.DBus',
            'member': 'NameHasOwner', 'payload': {'type': 's', 'data': ['org.other.token']},
        }).encode() + b'\n'
        self.assertTrue(pm.monitor_ready_event(good_line, tok))
        self.assertFalse(pm.monitor_ready_event(wrong_line, tok))
        self.assertTrue(pm.monitor_ready_event(pm.MONITOR_READY_LINE, tok))

        # 2. Unready monitor MUST NOT launch PreparingForSleep or offline CPUs
        #    until acknowledged readiness arrives; unresponsive monitor recycles
        #    at MONITOR_READY_TIMEOUT (5.0s) and replacement succeeds!
        cpu_root, param, debugfs = self._make_cluster_fixture('r801')
        baselines_path = self.base / 'run1' / 'baselines.json'
        status_path = self.base / 'run1' / 'status.json'
        mon_unready, _w1, _c1, st1 = self._make_live_mon(ready=False)
        mon_delayed, w2, _c2, _st2 = self._make_live_mon(ready=False)
        cleg = pm.ClusterLeg(1, [6, 7], {'power-saver': 'offline'},
                             cpu_root=str(cpu_root), param_path=str(param), debugfs_path=str(debugfs))
        p_sq, w_sq, close_sq, st_sq = self._make_pipe_proc(hold_open=True)
        p_prof, w_prof, close_prof, st_prof = self._make_pipe_proc(hold_open=True)
        spawned_cmds = []
        sq_list = [p_sq]
        prof_list = [p_prof]

        def popen_track(args, **kwargs):
            spawned_cmds.append(list(args))
            if args[-1] == 'PreparingForSleep':
                return sq_list.pop(0)
            return prof_list.pop(0)

        class SimpleInh:
            active = False
            def acquire(self):
                self.active = True
                return True
            def release(self):
                self.active = False

        now = [100.0]
        signals = {}
        phase = [0]
        obs = {}

        def fake_select(watched, _w, _x, timeout):
            phase[0] += 1
            if phase[0] == 1:
                # mon_unready has NOT sent readiness: ZERO PreparingForSleep/ActiveProfile
                # spawned, CPUs MUST remain '1', and timeout <= MONITOR_READY_TIMEOUT!
                obs['p1_cmds'] = list(spawned_cmds)
                obs['p1_cpu6'] = (cpu_root / 'cpu6' / 'online').read_text().strip()
                obs['p1_timeout'] = timeout
                self.assertIsNotNone(timeout)
                self.assertLessEqual(timeout, pm.MONITOR_READY_TIMEOUT + 1e-6)
                now[0] += timeout  # trigger MONITOR_READY_TIMEOUT recycle!
                return [], [], []
            if phase[0] == 2:
                # mon_unready recycled; advance 1.0s to attach mon_delayed.
                obs['p2_mon1_terminated'] = mon_unready.terminated
                now[0] += (timeout or 1.0)
                return [], [], []
            if phase[0] == 3:
                # mon_delayed attached but still unready -> still ZERO queries!
                obs['p3_cmds'] = list(spawned_cmds)
                obs['p3_cpu6'] = (cpu_root / 'cpu6' / 'online').read_text().strip()
                # Now deliver broker-acknowledged readiness on mon_delayed!
                os.write(w2, pm.MONITOR_READY_LINE)
                return [mon_delayed.stdout], [], []
            if phase[0] == 4:
                # Now BOTH PreparingForSleep and ActiveProfile are launched!
                obs['p4_watched_sq'] = p_sq.stdout in watched
                obs['p4_watched_prof'] = p_prof.stdout in watched
                os.write(w_sq, b'b false\n')
                close_sq()
                st_sq['rc'] = 0
                os.write(w_prof, b's "power-saver"\n')
                close_prof()
                st_prof['rc'] = 0
                return [p_sq.stdout, p_prof.stdout], [], []
            obs['p5_cpu6'] = (cpu_root / 'cpu6' / 'online').read_text().strip()
            obs['p5_cpu7'] = (cpu_root / 'cpu7' / 'online').read_text().strip()
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [cleg]), \
             mock.patch.object(pm, 'monitor', side_effect=[mon_unready, mon_delayed]), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'SleepInhibitor', SimpleInh), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.subprocess, 'Popen', side_effect=popen_track), \
             mock.patch.object(pm.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select):
            pm.main()

        self.assertEqual(obs['p1_cmds'], [])
        self.assertEqual(obs['p1_cpu6'], '1')
        self.assertTrue(obs['p2_mon1_terminated'])
        self.assertEqual(obs['p3_cmds'], [])
        self.assertEqual(obs['p3_cpu6'], '1')
        self.assertTrue(obs['p4_watched_sq'])
        self.assertTrue(obs['p4_watched_prof'])
        self.assertEqual((obs['p5_cpu6'], obs['p5_cpu7']), ('0', '0'))

    def test_r8_02_async_inhibitor_acquire_and_queued_multibatch_sleep_signal_preempt_offline(self):
        # Subcase A: Real SleepInhibitor uses async start_acquire()/poll_acquire()
        # watched in main select(). PrepareForSleep(true) arriving while acquiring
        # cancels acquisition immediately with ZERO offline writes!
        cpu_root, param, debugfs = self._make_cluster_fixture('r802a')
        baselines_path = self.base / 'runa' / 'baselines.json'
        status_path = self.base / 'runa' / 'status.json'
        mon, w_mon, _cm, _ = self._make_live_mon()
        cleg = pm.ClusterLeg(1, [6, 7], {'power-saver': 'offline'},
                             cpu_root=str(cpu_root), param_path=str(param), debugfs_path=str(debugfs))
        r_out, w_out = os.pipe()
        sr, sw = os.pipe()
        self.addCleanup(lambda: os.close(w_out))
        self.addCleanup(lambda: os.close(sr))
        inh_st = {'rc': None, 'killed': False}
        inh_proc = types.SimpleNamespace(
            pid=-1,
            stdout=os.fdopen(r_out, 'rb', buffering=0),
            stdin=os.fdopen(sw, 'wb', buffering=0),
            poll=lambda: inh_st['rc'],
            kill=lambda: (inh_st.__setitem__('killed', True), inh_st.__setitem__('rc', -9)),
            wait=lambda *a, **k: (_ for _ in ()).throw(AssertionError('blocking wait forbidden')),
        )
        self.addCleanup(lambda: (not inh_proc.stdout.closed) and inh_proc.stdout.close())
        self.addCleanup(lambda: (not inh_proc.stdin.closed) and inh_proc.stdin.close())

        sleep_true = (
            b'{"type":"signal","interface":"org.freedesktop.login1.Manager",'
            b'"member":"PrepareForSleep","payload":{"type":"b","data":[true]}}\n'
        )
        cpu_writes = []
        orig_w = cleg._write_online
        def rec_w(cpu, val):
            cpu_writes.append((cpu, val))
            return orig_w(cpu, val)
        cleg._write_online = rec_w

        now = [100.0]
        signals = {}
        phase = [0]
        obs = {}

        def fake_select_a(watched, _w, _x, timeout):
            phase[0] += 1
            if phase[0] == 1:
                # Inhibitor acquisition is pending in MAIN select() (zero private select)!
                obs['inh_watched'] = inh_proc.stdout in watched
                obs['mon_watched'] = mon.stdout in watched
                obs['cpu6_during_acq'] = (cpu_root / 'cpu6' / 'online').read_text().strip()
                # Deliver PrepareForSleep(true) BEFORE inhibitor becomes ready!
                os.write(w_mon, sleep_true)
                return [mon.stdout], [], []
            obs['inh_killed'] = inh_st['killed']
            obs['cpu6_after_sleep'] = (cpu_root / 'cpu6' / 'online').read_text().strip()
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [cleg]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'preparing_for_sleep', lambda: False), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.subprocess, 'Popen', return_value=inh_proc), \
             mock.patch.object(pm.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select_a):
            pm.main()

        self.assertTrue(obs['inh_watched'])
        self.assertTrue(obs['mon_watched'])
        self.assertEqual(obs['cpu6_during_acq'], '1')
        self.assertTrue(obs['inh_killed'])
        self.assertEqual(obs['cpu6_after_sleep'], '1')
        self.assertEqual(cpu_writes, [])

        # Subcase B: PrepareForSleep(true) queued behind 2+ full batches (200 lines)
        # of ordinary PropertiesChanged signals RIGHT as inhibitor becomes active!
        cpu_root2, param2, debugfs2 = self._make_cluster_fixture('r802b')
        baselines_path2 = self.base / 'runb' / 'baselines.json'
        status_path2 = self.base / 'runb' / 'status.json'
        mon2, w_mon2, _cm2, _ = self._make_live_mon()
        cleg2 = pm.ClusterLeg(1, [6, 7], {'power-saver': 'offline'},
                              cpu_root=str(cpu_root2), param_path=str(param2), debugfs_path=str(debugfs2))
        writes2 = []
        orig_w2 = cleg2._write_online
        def rec_w2(cpu, val):
            writes2.append((cpu, val))
            return orig_w2(cpu, val)
        cleg2._write_online = rec_w2

        props_line = b'{"type":"signal","interface":"org.freedesktop.DBus.Properties","member":"PropertiesChanged"}\n'
        prof_calls = [0]
        recording = [False]
        def tracked_prof():
            if recording[0]:
                prof_calls[0] += 1
            return 'power-saver'

        class QueueSleepDuringAcquireInh:
            active = False
            released = False
            def acquire(self):
                self.active = True
                recording[0] = True
                # Queue 200 ordinary messages (> 3 batches of 64) + PrepareForSleep(true)!
                os.write(w_mon2, props_line * 200 + sleep_true)
                return True
            def release(self):
                self.released = True
                self.active = False

        signals2 = {}
        def stop_on_select(*_):
            signals2[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path2)), \
             mock.patch.object(pm, 'STATUS', str(status_path2)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [cleg2]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon2), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'SleepInhibitor', QueueSleepDuringAcquireInh), \
             mock.patch.object(pm, 'preparing_for_sleep', lambda: False), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', tracked_prof), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.signal, 'signal', signals2.__setitem__), \
             mock.patch.object(pm.select, 'select', stop_on_select):
            pm.main()

        # ZERO offline writes and ZERO wasted mid-drain active_profile() calls!
        self.assertEqual(writes2, [])
        self.assertEqual(prof_calls[0], 0)
        self.assertEqual((cpu_root2 / 'cpu6' / 'online').read_text().strip(), '1')

    def test_r8_03_inhibitor_death_before_health_deadline_restores_before_reacquire(self):
        cpu_root, param, debugfs = self._make_cluster_fixture('r803')
        baselines_path = self.base / 'run' / 'baselines.json'
        status_path = self.base / 'run' / 'status.json'
        mon, w_mon, _cm, _ = self._make_live_mon()
        cleg = pm.ClusterLeg(1, [6, 7], {'power-saver': 'offline'},
                             cpu_root=str(cpu_root), param_path=str(param), debugfs_path=str(debugfs))
        r_inh, w_inh = os.pipe()
        inh_stdout = os.fdopen(r_inh, 'rb', buffering=0)
        os.set_blocking(inh_stdout.fileno(), False)
        self.addCleanup(inh_stdout.close)
        self.addCleanup(lambda: os.close(w_inh))

        events = []
        inh_state = {'active': False, 'acquires': 0}

        class InheritedPipeInh:
            @property
            def active(self): return inh_state['active']
            @property
            def has_pidfd(self): return False
            def watch_fds(self): return [inh_stdout]
            def acquire(self):
                inh_state['acquires'] += 1
                events.append(('acquire', (cpu_root / 'cpu6' / 'online').read_text().strip(),
                               (cpu_root / 'cpu7' / 'online').read_text().strip()))
                inh_state['active'] = True
                return True
            def release(self):
                events.append(('release', (cpu_root / 'cpu6' / 'online').read_text().strip(),
                               (cpu_root / 'cpu7' / 'online').read_text().strip()))
                inh_state['active'] = False

        ev_sock = types.SimpleNamespace(close=lambda: None)
        now = [100.0]
        signals = {}
        phase = [0]
        obs = {}

        def fake_select(watched, _w, _x, timeout):
            phase[0] += 1
            if phase[0] == 1:
                self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '0')
                # Inhibitor dies at +100ms (1.9s BEFORE health deadline!), stdout stays open,
                # and an unrelated uevent wakes the loop!
                inh_state['active'] = False
                now[0] = 100.1
                return [ev_sock], [], []
            if phase[0] == 2:
                # MUST have restored CPUs online FIRST with ZERO reacquisition at t=100.1!
                obs['p2_cpus'] = ((cpu_root / 'cpu6' / 'online').read_text().strip(),
                                  (cpu_root / 'cpu7' / 'online').read_text().strip())
                obs['p2_acquires'] = inh_state['acquires']
                obs['p2_timeout'] = timeout
                self.assertIsNotNone(timeout)
                now[0] += timeout  # advance past cluster_acquire_retry_at (t=102.1)
                return [], [], []
            obs['p3_cpus'] = ((cpu_root / 'cpu6' / 'online').read_text().strip(),
                              (cpu_root / 'cpu7' / 'online').read_text().strip())
            obs['p3_acquires'] = inh_state['acquires']
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [cleg]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: ev_sock), \
             mock.patch.object(pm, 'drain_uevents_all', lambda _s: (False, False, False)), \
             mock.patch.object(pm, 'SleepInhibitor', InheritedPipeInh), \
             mock.patch.object(pm, 'preparing_for_sleep', lambda: False), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select):
            pm.main()

        self.assertEqual(obs['p2_cpus'], ('1', '1'))
        self.assertEqual(obs['p2_acquires'], 1)
        self.assertEqual(obs['p3_cpus'], ('0', '0'))
        self.assertEqual(obs['p3_acquires'], 2)
        # Second acquire saw BOTH CPUs already online ('1', '1')!
        acquires = [e for e in events if e[0] == 'acquire']
        self.assertEqual(acquires[1], ('acquire', '1', '1'))

    def test_r8_04_shutdown_bounded_cpu_restore_before_inhibitor_release(self):
        # Subcase A: SIGTERM arrives during suspend restoration while cpu6 hits
        # EBUSY on PrepareForSleep(true) AND on first shutdown attempt -> shutdown()
        # retries at SUSPEND_RESTORE_RETRY, restores cpu6 BEFORE releasing inhibitor!
        cpu_root, param, debugfs = self._make_cluster_fixture('r804a')
        baselines_path = self.base / 'runa' / 'baselines.json'
        status_path = self.base / 'runa' / 'status.json'
        mon, w_mon, _cm, _ = self._make_live_mon()
        cleg = pm.ClusterLeg(1, [6, 7], {'power-saver': 'offline'},
                             cpu_root=str(cpu_root), param_path=str(param), debugfs_path=str(debugfs))
        ebusy_left = {'n': 0}
        recording = [False]
        order = []
        orig_w = cleg._write_online
        def flakey_w(cpu, val):
            if cpu == 6 and val == '1' and ebusy_left['n'] > 0:
                ebusy_left['n'] -= 1
                if recording[0]:
                    order.append('cpu6_ebusy')
                raise OSError(errno.EBUSY, 'transient busy')
            res = orig_w(cpu, val)
            if cpu == 6 and val == '1' and recording[0]:
                order.append('cpu6_online')
            return res
        cleg._write_online = flakey_w

        class TrackInh:
            active = False
            def acquire(self):
                self.active = True
                return True
            def release(self):
                if self.active and recording[0]:
                    order.append(('inhibitor_release', (cpu_root / 'cpu6' / 'online').read_text().strip()))
                self.active = False

        sleep_true = (
            b'{"type":"signal","interface":"org.freedesktop.login1.Manager",'
            b'"member":"PrepareForSleep","payload":{"type":"b","data":[true]}}\n'
        )
        now = [100.0]
        sleeps = []
        def fake_sleep(dt):
            sleeps.append(dt)
            now[0] += dt

        signals = {}
        phase = [0]
        def fake_select(watched, _w, _x, timeout):
            phase[0] += 1
            if phase[0] == 1:
                self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '0')
                recording[0] = True
                ebusy_left['n'] = 2  # fail on PrepareForSleep(true) AND 1st shutdown attempt!
                os.write(w_mon, sleep_true)
                return [mon.stdout], [], []
            # SIGTERM arrives BEFORE the 200ms suspend retry!
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [cleg]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'SleepInhibitor', TrackInh), \
             mock.patch.object(pm, 'preparing_for_sleep', lambda: False), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pm.time, 'sleep', fake_sleep), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select):
            pm.main()

        self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '1')
        self.assertEqual(order, ['cpu6_ebusy', 'cpu6_ebusy', 'cpu6_online', ('inhibitor_release', '1')])
        self.assertTrue(all(dt <= pm.SUSPEND_RESTORE_RETRY + 1e-6 for dt in sleeps))

        # Subcase B: Persistent EBUSY through deadline exhaustion -> releases
        # inhibitor AFTER deadline expires and preserves failed baseline on disk!
        cpu_root2, param2, debugfs2 = self._make_cluster_fixture('r804b')
        baselines_path2 = self.base / 'runb' / 'baselines.json'
        status_path2 = self.base / 'runb' / 'status.json'
        mon2, w_mon2, _cm2, _ = self._make_live_mon()
        cleg2 = pm.ClusterLeg(1, [6, 7], {'power-saver': 'offline'},
                              cpu_root=str(cpu_root2), param_path=str(param2), debugfs_path=str(debugfs2))
        orig_w2 = cleg2._write_online
        fail_always = {'armed': False}
        def always_ebusy(cpu, val):
            if fail_always['armed'] and cpu == 6 and val == '1':
                raise OSError(errno.EBUSY, 'permanently busy')
            return orig_w2(cpu, val)
        cleg2._write_online = always_ebusy

        now2 = [200.0]
        rel_time = []
        class TimedInh:
            active = False
            def acquire(self):
                self.active = True
                return True
            def release(self):
                if self.active:
                    rel_time.append(now2[0])
                self.active = False

        signals2 = {}
        def fake_select_b(*_):
            self.assertEqual((cpu_root2 / 'cpu6' / 'online').read_text().strip(), '0')
            fail_always['armed'] = True
            signals2[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path2)), \
             mock.patch.object(pm, 'STATUS', str(status_path2)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [cleg2]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon2), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'SleepInhibitor', TimedInh), \
             mock.patch.object(pm, 'preparing_for_sleep', lambda: False), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.time, 'monotonic', lambda: now2[0]), \
             mock.patch.object(pm.time, 'sleep', lambda dt: now2.__setitem__(0, now2[0] + dt)), \
             mock.patch.object(pm.signal, 'signal', signals2.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select_b):
            pm.main()

        self.assertGreaterEqual(rel_time[0] - 200.0, pm.SUSPEND_RESTORE_TIMEOUT - 1e-6)
        saved = json.loads(baselines_path2.read_text())
        self.assertEqual(saved.get(str(cpu_root2 / 'cpu6' / 'online')), '1')

    def test_r8_05_delayed_reconnect_and_unpaired_resume_require_current_gen_profile(self):
        # Subcase A: Monitor disconnects -> recreate fails -> monitorless retry
        # caches 'power-saver' -> replacement monitor attaches -> its sleep query
        # returns false BEFORE its fresh ActiveProfile completes -> CPUs MUST
        # stay '1' until the replacement monitor's own ActiveProfile arrives!
        cpu_root, param, debugfs = self._make_cluster_fixture('r805a')
        baselines_path = self.base / 'runa' / 'baselines.json'
        status_path = self.base / 'runa' / 'status.json'
        mon1, _w1, close1, _ = self._make_live_mon()
        mon2, _w2, _c2, _ = self._make_live_mon()
        cleg = pm.ClusterLeg(1, [6, 7], {'power-saver': 'offline'},
                             cpu_root=str(cpu_root), param_path=str(param), debugfs_path=str(debugfs))
        p_init_sq, _, _, _ = self._make_pipe_proc(b'b false\n')
        p_init_prof, _, _, _ = self._make_pipe_proc(b's "power-saver"\n')
        # Monitorless retry returns 'power-saver' while mon is None!
        p_monless_prof, _, _, _ = self._make_pipe_proc(b's "power-saver"\n')
        # Replacement mon2: sleep query completes IMMEDIATELY, profile query stays pending!
        p_m2_sq, _, _, _ = self._make_pipe_proc(b'b false\n')
        p_m2_prof, w_m2_prof, close_m2_prof, st_m2_prof = self._make_pipe_proc(hold_open=True)
        sq_procs = [p_init_sq, p_m2_sq]
        prof_procs = [p_init_prof, p_monless_prof, p_m2_prof]

        def popen_r805a(args, **kwargs):
            if args[-1] == 'PreparingForSleep':
                return sq_procs.pop(0)
            return prof_procs.pop(0)

        class SimpleInh:
            active = False
            def acquire(self):
                self.active = True
                return True
            def release(self):
                self.active = False

        now = [100.0]
        signals = {}
        phase = [0]
        obs = {}

        def fake_select_a(watched, _w, _x, timeout):
            phase[0] += 1
            if phase[0] == 1:
                return [p_init_sq.stdout, p_init_prof.stdout], [], []
            if phase[0] == 2:
                self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '0')
                # Disconnect mon1!
                close1()
                return [mon1.stdout], [], []
            if phase[0] == 3:
                # Advance 1.0s: monitor() returns None (recreate fails) -> mon_retry_at=+1s, profile_retry_at=+1s!
                now[0] += 1.0
                return [], [], []
            if phase[0] == 4:
                # Advance 1.0s: monitor() returns None again AND profile_retry_at fires monitorless discovery!
                now[0] += 1.0
                return [], [], []
            if phase[0] == 5:
                # Complete monitorless discovery returning 'power-saver'!
                self.assertIn(p_monless_prof.stdout, watched)
                return [p_monless_prof.stdout], [], []
            if phase[0] == 6:
                # Advance 1.0s: monitor() now returns mon2!
                now[0] += 1.0
                return [], [], []
            if phase[0] == 7:
                # Complete mon2's sleep query while mon2's profile query is STILL pending!
                self.assertIn(p_m2_sq.stdout, watched)
                self.assertIn(p_m2_prof.stdout, watched)
                return [p_m2_sq.stdout], [], []
            if phase[0] == 8:
                # CPUs MUST STILL be '1' while p_m2_prof is pending (monitorless cache invalidated)!
                obs['cpu6_while_m2_prof_pending'] = (cpu_root / 'cpu6' / 'online').read_text().strip()
                obs['m2_prof_still_watched'] = p_m2_prof.stdout in watched
                # Now deliver fresh current-gen profile = 'power-saver'!
                os.write(w_m2_prof, b's "power-saver"\n')
                close_m2_prof()
                st_m2_prof['rc'] = 0
                return [p_m2_prof.stdout], [], []
            obs['cpu6_after_m2_prof'] = (cpu_root / 'cpu6' / 'online').read_text().strip()
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [cleg]), \
             mock.patch.object(pm, 'monitor', side_effect=[mon1, None, None, mon2]), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'SleepInhibitor', SimpleInh), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.subprocess, 'Popen', side_effect=popen_r805a), \
             mock.patch.object(pm.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select_a):
            pm.main()

        self.assertEqual(obs['cpu6_while_m2_prof_pending'], '1')
        self.assertTrue(obs['m2_prof_still_watched'])
        self.assertEqual(obs['cpu6_after_m2_prof'], '0')

        # Subcase B: Unpaired PrepareForSleep(false) without preceding sleep ->
        # profile is invalidated to None; reconcile_after_resume() MUST NOT bounce
        # while profile is None; if fresh profile is 'performance', bring online with 0 bounces!
        cpu_root2, param2, debugfs2 = self._make_cluster_fixture('r805b')
        baselines_path2 = self.base / 'runb' / 'baselines.json'
        status_path2 = self.base / 'runb' / 'status.json'
        mon_b, w_mon_b, _cb, _ = self._make_live_mon()
        cleg2 = pm.ClusterLeg(1, [6, 7], {'power-saver': 'offline'},
                              cpu_root=str(cpu_root2), param_path=str(param2), debugfs_path=str(debugfs2))
        bounces = []
        orig_rec = cleg2.reconcile_after_resume
        def track_rec(**kw):
            bounces.append(True)
            return orig_rec(**kw)
        cleg2.reconcile_after_resume = track_rec

        p_sq_b, _, _, _ = self._make_pipe_proc(b'b false\n')
        p_prof_b1, _, _, _ = self._make_pipe_proc(b's "power-saver"\n')
        p_prof_b2, w_pb2, close_pb2, st_pb2 = self._make_pipe_proc(hold_open=True)
        sleep_false = (
            b'{"type":"signal","interface":"org.freedesktop.login1.Manager",'
            b'"member":"PrepareForSleep","payload":{"type":"b","data":[false]}}\n'
        )
        now2 = [100.0]
        signals2 = {}
        phase2 = [0]
        obs2 = {}

        def fake_select_b(watched, _w, _x, timeout):
            phase2[0] += 1
            if phase2[0] == 1:
                return [p_sq_b.stdout, p_prof_b1.stdout], [], []
            if phase2[0] == 2:
                self.assertEqual((cpu_root2 / 'cpu6' / 'online').read_text().strip(), '0')
                bounces.clear()
                # Unpaired PrepareForSleep(false) arrives while CPUs are offline!
                os.write(w_mon_b, sleep_false)
                return [mon_b.stdout], [], []
            if phase2[0] == 3:
                # While p_prof_b2 is pending (profile is None), ZERO bounce occurred!
                obs2['bounces_while_unknown'] = len(bounces)
                self.assertIn(p_prof_b2.stdout, watched)
                os.write(w_pb2, b's "performance"\n')
                close_pb2()
                st_pb2['rc'] = 0
                return [p_prof_b2.stdout], [], []
            obs2['bounces_after_perf'] = len(bounces)
            obs2['cpu6_after_perf'] = (cpu_root2 / 'cpu6' / 'online').read_text().strip()
            signals2[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path2)), \
             mock.patch.object(pm, 'STATUS', str(status_path2)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [cleg2]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon_b), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'SleepInhibitor', SimpleInh), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.subprocess, 'Popen', side_effect=[p_sq_b, p_prof_b1, p_prof_b2]), \
             mock.patch.object(pm.time, 'monotonic', lambda: now2[0]), \
             mock.patch.object(pm.signal, 'signal', signals2.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select_b):
            pm.main()

        self.assertEqual(obs2['bounces_while_unknown'], 0)
        self.assertEqual(obs2['bounces_after_perf'], 0)
        self.assertEqual(obs2['cpu6_after_perf'], '1')

    def test_r8_06_async_wifi_no_spin_on_empty_ap_or_failing_scans(self):
        # Subcase A: Empty Wi-Fi sysfs -> timeout=None, 0 subprocesses, ZERO 0.0 spins!
        net_empty = self.base / 'net_empty'
        net_empty.mkdir()
        mon_a, _wa, _ca, _ = self._make_live_mon()
        wleg_a = pm.WifiPowersaveLeg({'power-saver': 'on'}, net_root=str(net_empty), iw_available=True)
        ev_sock = types.SimpleNamespace(close=lambda: None)
        spawns_a = []
        timeouts_a = []
        signals_a = {}

        def fake_select_a(watched, _w, _x, timeout):
            timeouts_a.append(timeout)
            if len(timeouts_a) >= 2:
                signals_a[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(self.base / 'ra' / 'b.json')), \
             mock.patch.object(pm, 'STATUS', str(self.base / 'ra' / 's.json')), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [wleg_a]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon_a), \
             mock.patch.object(pm, 'uevents', lambda: ev_sock), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.subprocess, 'Popen', side_effect=lambda a, **k: spawns_a.append(a)), \
             mock.patch.object(pm.signal, 'signal', signals_a.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select_a):
            pm.main()

        self.assertEqual(spawns_a, [])
        self.assertEqual(timeouts_a, [None, None])

        # Subcase B: Eligible Wi-Fi interface operating in AP mode ->
        # EXACTLY ONE 'iw dev wlan0 info' launch, then timeout=None (ZERO extra launches)!
        net_ap = self.base / 'net_ap'
        drv = self.base / 'drv' / 'brcmfmac'
        drv.mkdir(parents=True)
        wdev = net_ap / 'wlan0' / 'device'
        wdev.mkdir(parents=True)
        (net_ap / 'wlan0' / 'wireless').mkdir()
        (wdev / 'driver').symlink_to(drv)
        mon_b, _wb, _cb, _ = self._make_live_mon()
        wleg_b = pm.WifiPowersaveLeg({'power-saver': 'on'}, net_root=str(net_ap), iw_available=True)
        p_ap, _, _, _ = self._make_pipe_proc(b'Interface wlan0\n\ttype AP\n', rc=0)
        spawns_b = []
        timeouts_b = []
        signals_b = {}

        def popen_b(args, **kwargs):
            spawns_b.append(list(args))
            return p_ap

        def fake_select_b(watched, _w, _x, timeout):
            timeouts_b.append(timeout)
            if len(timeouts_b) == 1:
                return [p_ap.stdout], [], []
            if len(timeouts_b) >= 4:
                signals_b[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(self.base / 'rb' / 'b.json')), \
             mock.patch.object(pm, 'STATUS', str(self.base / 'rb' / 's.json')), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [wleg_b]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon_b), \
             mock.patch.object(pm, 'uevents', lambda: ev_sock), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.subprocess, 'Popen', side_effect=popen_b), \
             mock.patch.object(pm.signal, 'signal', signals_b.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select_b):
            pm.main()

        self.assertEqual(len(spawns_b), 1)
        self.assertEqual(spawns_b[0], ['iw', 'dev', 'wlan0', 'info'])
        self.assertEqual(timeouts_b[1:], [None, None, None])

        # Subcase C: Repeated 'iw dev wlan0 info' failure -> gated by 2s, 4s, 6s
        # backoff (1 initial + 3 retries = 4 launches max), then timeout=None!
        mon_c, _wc, _cc, _ = self._make_live_mon()
        wleg_c = pm.WifiPowersaveLeg({'power-saver': 'on'}, net_root=str(net_ap), iw_available=True)
        fail_procs = [self._make_pipe_proc(b'err\n', rc=1)[0] for _ in range(4)]
        recovered_procs = [self._make_pipe_proc(data, rc=0)[0] for data in (
            b'Interface wlan0\n\ttype managed\n', b'\n', b'Power save: off\n', b'')]
        spawns_c = []
        backoff_timeouts = []
        now_c = [100.0]
        signals_c = {}

        def popen_c(args, **kwargs):
            spawns_c.append(list(args))
            if fail_procs or recovered_procs:
                return (fail_procs or recovered_procs).pop(0)
            raise FileNotFoundError('no more simulated radio commands')

        def fake_select_c(watched, _w, _x, timeout):
            # If an iw proc is watched, complete it; otherwise record backoff timeout.
            iw_ready = [w for w in watched if w not in (mon_c.stdout, ev_sock) and not isinstance(w, int)]
            if iw_ready:
                return iw_ready, [], []
            backoff_timeouts.append(timeout)
            if timeout is None and len(backoff_timeouts) == 4:
                # The radio has recovered. A battery notification on the same
                # source must allow a fresh scan after the usual delay.
                self.assertEqual(len(spawns_c), 4)
                now_c[0] += 3.0
                return [ev_sock], [], []
            if timeout is None or len(backoff_timeouts) >= 6:
                self.assertEqual(len(spawns_c), 8)
                self.assertEqual(spawns_c[-1], ['iw', 'dev', 'wlan0', 'set', 'power_save', 'on'])
                self.assertFalse(wleg_c._needs_retry)
                signals_c[signal.SIGTERM](signal.SIGTERM, None)
                return [], [], []
            now_c[0] += timeout
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(self.base / 'rc' / 'b.json')), \
             mock.patch.object(pm, 'STATUS', str(self.base / 'rc' / 's.json')), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [wleg_c]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon_c), \
             mock.patch.object(pm, 'uevents', lambda: ev_sock), \
             mock.patch.object(pm, 'drain_uevents_all', lambda _s: (True, False, False)), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.subprocess, 'Popen', side_effect=popen_c), \
             mock.patch.object(pm.time, 'monotonic', lambda: now_c[0]), \
             mock.patch.object(pm.signal, 'signal', signals_c.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select_c):
            pm.main()

        self.assertEqual(backoff_timeouts, [2.0, 4.0, 6.0, None, 2.0, None])

    def test_r8_07_failed_async_profile_setter_exponential_backoff(self):
        baselines_path = self.base / 'run' / 'baselines.json'
        status_path = self.base / 'run' / 'status.json'
        mon, _wm, _cm, _ = self._make_live_mon()
        ev_sock = types.SimpleNamespace(close=lambda: None)
        cur_src = ['battery']
        p_prof, _, _, _ = self._make_pipe_proc(b's "balanced"\n')
        setter_attempts = [0]

        def popen_eagain(args, **kwargs):
            if 'get-property' in args:
                return p_prof
            setter_attempts[0] += 1
            raise OSError(errno.EAGAIN, 'resource temporarily unavailable')

        now = [100.0]
        timeouts = []
        signals = {}
        phase = [0]

        def fake_select(watched, _w, _x, timeout):
            phase[0] += 1
            if phase[0] == 1:
                return [p_prof.stdout], [], []
            timeouts.append(timeout)
            if len(timeouts) <= 3:
                self.assertIsNotNone(timeout)
                self.assertGreater(timeout, 0.0)
                now[0] += timeout
                return [], [], []
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', lambda: {'low_power_mode': 'battery'}), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: []), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: ev_sock), \
             mock.patch.object(pm, 'power_source', lambda: cur_src[0]), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.subprocess, 'Popen', side_effect=popen_eagain), \
             mock.patch.object(pm.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select):
            pm.main()

        # Exponential backoff: 2.0s, 4.0s, 8.0s, 16.0s — ZERO 0.0s spin!
        self.assertEqual(timeouts[:4], [2.0, 4.0, 8.0, 16.0])
        self.assertEqual(setter_attempts[0], 4 * len(pm.PPD))

    def test_r8_08_emergency_shortens_restore_deadline_and_caps_one_attempt_per_tick(self):
        # Subcase A: Ordinary online EBUSY arms 2.0s retry; monitor loss 100ms
        # later with live inhibitor hits EBUSY -> deadline shortened to <= 0.2s!
        cpu_root, param, debugfs = self._make_cluster_fixture('r808a')
        baselines_path = self.base / 'runa' / 'baselines.json'
        status_path = self.base / 'runa' / 'status.json'
        mon, w_mon, close_mon, _ = self._make_live_mon()
        cleg = pm.ClusterLeg(1, [6, 7], {'power-saver': 'offline'},
                             cpu_root=str(cpu_root), param_path=str(param), debugfs_path=str(debugfs))
        orig_w = cleg._write_online
        fail_cpu6 = {'n': 0}
        def flakey_w(cpu, val):
            if cpu == 6 and val == '1' and fail_cpu6['n'] > 0:
                fail_cpu6['n'] -= 1
                raise OSError(errno.EBUSY, 'busy')
            return orig_w(cpu, val)
        cleg._write_online = flakey_w

        class LiveInh:
            active = False
            def acquire(self):
                self.active = True
                return True
            def release(self):
                self.active = False

        cur_prof = ['power-saver']
        now = [100.0]
        signals = {}
        phase = [0]
        obs = {}

        def fake_select_a(watched, _w, _x, timeout):
            phase[0] += 1
            if phase[0] == 1:
                self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '0')
                # Switch to performance with EBUSY -> ordinary 2.0s restore deadline armed!
                fail_cpu6['n'] = 2
                cur_prof[0] = 'performance'
                os.write(w_mon, b'{}\n')
                return [mon.stdout], [], []
            if phase[0] == 2:
                obs['ordinary_timeout'] = timeout
                self.assertAlmostEqual(timeout, 2.0, places=3)
                # Monitor EOF 100ms later with live inhibitor -> emergency hits EBUSY
                # and MUST shorten retry deadline to SUSPEND_RESTORE_RETRY (0.2s)!
                now[0] = 100.1
                close_mon()
                return [mon.stdout], [], []
            obs['emergency_timeout'] = timeout
            self.assertIsNotNone(timeout)
            self.assertLessEqual(timeout, pm.SUSPEND_RESTORE_RETRY + 1e-6)
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [cleg]), \
             mock.patch.object(pm, 'monitor', side_effect=[mon, None]), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'SleepInhibitor', LiveInh), \
             mock.patch.object(pm, 'preparing_for_sleep', lambda: False), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: cur_prof[0]), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select_a):
            pm.main()

        self.assertLessEqual(obs['emergency_timeout'], pm.SUSPEND_RESTORE_RETRY + 1e-6)

        # Subcase B: Startup recovery with an already-offline CPU hitting EBUSY ->
        # cluster receives AT MOST ONE restoration attempt in the iteration!
        cpu_root2, param2, debugfs2 = self._make_cluster_fixture('r808b')
        (cpu_root2 / 'cpu6' / 'online').write_text('0\n')
        baselines_path2 = self.base / 'runb' / 'baselines.json'
        baselines_path2.parent.mkdir(parents=True)
        baselines_path2.write_text(json.dumps({
            str(cpu_root2 / 'cpu6' / 'online'): '1',
            str(cpu_root2 / 'cpu7' / 'online'): '1',
        }))
        status_path2 = self.base / 'runb' / 'status.json'
        mon2, _w2, _c2, _ = self._make_live_mon()
        cleg2 = pm.ClusterLeg(1, [6, 7], {'power-saver': 'offline'},
                              cpu_root=str(cpu_root2), param_path=str(param2), debugfs_path=str(debugfs2))
        attempts_tick1 = [0]
        orig_w2 = cleg2._write_online
        fail_tick1 = {'on': True}
        def count_w(cpu, val):
            if cpu == 6 and val == '1' and fail_tick1['on']:
                attempts_tick1[0] += 1
                raise OSError(errno.EBUSY, 'busy')
            return orig_w2(cpu, val)
        cleg2._write_online = count_w

        signals2 = {}
        def stop_first(*_):
            obs_count = attempts_tick1[0]
            self.assertEqual(obs_count, 1)
            fail_tick1['on'] = False
            signals2[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path2)), \
             mock.patch.object(pm, 'STATUS', str(status_path2)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [cleg2]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon2), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'SleepInhibitor', LiveInh), \
             mock.patch.object(pm, 'preparing_for_sleep', lambda: False), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'performance'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.signal, 'signal', signals2.__setitem__), \
             mock.patch.object(pm.select, 'select', stop_first):
            pm.main()

    def test_r8_09_rollback_completion_and_transient_offline_failure_schedule_offline_retry(self):
        # Subcase A: Offline fails on cpu7 + rollback fails on cpu6 -> rollback
        # retry completes ('1','1'), AND arms finite cluster_acquire_retry_at so
        # subsequent retry offlines ('0','0') instead of stranding with timeout=None!
        cpu_root, param, debugfs = self._make_cluster_fixture('r809a')
        baselines_path = self.base / 'runa' / 'baselines.json'
        status_path = self.base / 'runa' / 'status.json'
        mon, _wm, _cm, _ = self._make_live_mon()
        cleg = pm.ClusterLeg(1, [6, 7], {'power-saver': 'offline'},
                             cpu_root=str(cpu_root), param_path=str(param), debugfs_path=str(debugfs))
        orig_w = cleg._write_online
        faults = {'cpu7_off': 1, 'cpu6_rb': 1}
        def flakey_w(cpu, val):
            if cpu == 7 and val == '0' and faults['cpu7_off'] > 0:
                faults['cpu7_off'] -= 1
                raise OSError(errno.EBUSY, 'cpu7 off busy')
            if cpu == 6 and val == '1' and faults['cpu6_rb'] > 0:
                faults['cpu6_rb'] -= 1
                raise OSError(errno.EBUSY, 'cpu6 rb busy')
            return orig_w(cpu, val)
        cleg._write_online = flakey_w

        class SimpleInh:
            active = False
            def acquire(self):
                self.active = True
                return True
            def release(self):
                self.active = False

        now = [100.0]
        signals = {}
        phase = [0]
        obs = {}

        def fake_select_a(watched, _w, _x, timeout):
            phase[0] += 1
            if phase[0] == 1:
                # Incomplete rollback pending: finite restore retry armed.
                self.assertTrue(cleg._rollback_pending)
                self.assertIsNotNone(timeout)
                now[0] += timeout
                return [], [], []
            if phase[0] == 2:
                # Rollback completed ('1','1'), yet profile STILL wants 'offline' ->
                # timeout MUST be finite (NOT None!) to retry offlining!
                obs['p2_cpus'] = ((cpu_root / 'cpu6' / 'online').read_text().strip(),
                                  (cpu_root / 'cpu7' / 'online').read_text().strip())
                obs['p2_rb'] = cleg._rollback_pending
                obs['p2_timeout'] = timeout
                self.assertIsNotNone(timeout)
                now[0] += timeout
                return [], [], []
            obs['p3_cpus'] = ((cpu_root / 'cpu6' / 'online').read_text().strip(),
                              (cpu_root / 'cpu7' / 'online').read_text().strip())
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [cleg]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'SleepInhibitor', SimpleInh), \
             mock.patch.object(pm, 'preparing_for_sleep', lambda: False), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select_a):
            pm.main()

        self.assertEqual(obs['p2_cpus'], ('1', '1'))
        self.assertFalse(obs['p2_rb'])
        self.assertIsNotNone(obs['p2_timeout'])
        self.assertEqual(obs['p3_cpus'], ('0', '0'))

        # Subcase B: Transient offline failure whose initial rollback SUCCEEDS
        # immediately -> still arms finite offline retry and offlines on retry!
        cpu_root2, param2, debugfs2 = self._make_cluster_fixture('r809b')
        baselines_path2 = self.base / 'runb' / 'baselines.json'
        status_path2 = self.base / 'runb' / 'status.json'
        mon2, _wm2, _cm2, _ = self._make_live_mon()
        cleg2 = pm.ClusterLeg(1, [6, 7], {'power-saver': 'offline'},
                              cpu_root=str(cpu_root2), param_path=str(param2), debugfs_path=str(debugfs2))
        orig_w2 = cleg2._write_online
        fail_once = {'n': 1}
        def fail_cpu7_once(cpu, val):
            if cpu == 7 and val == '0' and fail_once['n'] > 0:
                fail_once['n'] -= 1
                raise OSError(errno.EBUSY, 'transient off busy')
            return orig_w2(cpu, val)
        cleg2._write_online = fail_cpu7_once

        now2 = [100.0]
        signals2 = {}
        phase2 = [0]
        obs2 = {}

        def fake_select_b(watched, _w, _x, timeout):
            phase2[0] += 1
            if phase2[0] == 1:
                obs2['p1_cpus'] = ((cpu_root2 / 'cpu6' / 'online').read_text().strip(),
                                   (cpu_root2 / 'cpu7' / 'online').read_text().strip())
                obs2['p1_timeout'] = timeout
                self.assertIsNotNone(timeout)
                now2[0] += timeout
                return [], [], []
            obs2['p2_cpus'] = ((cpu_root2 / 'cpu6' / 'online').read_text().strip(),
                               (cpu_root2 / 'cpu7' / 'online').read_text().strip())
            signals2[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path2)), \
             mock.patch.object(pm, 'STATUS', str(status_path2)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [cleg2]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon2), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'SleepInhibitor', SimpleInh), \
             mock.patch.object(pm, 'preparing_for_sleep', lambda: False), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.time, 'monotonic', lambda: now2[0]), \
             mock.patch.object(pm.signal, 'signal', signals2.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select_b):
            pm.main()

        self.assertEqual(obs2['p1_cpus'], ('1', '1'))
        self.assertIsNotNone(obs2['p1_timeout'])
        self.assertEqual(obs2['p2_cpus'], ('0', '0'))

    def test_r8_10_stale_async_wifi_cancelled_on_monitor_eof_and_nm_activation(self):
        net_root = self.base / 'net'
        drv = self.base / 'drv' / 'brcmfmac'
        drv.mkdir(parents=True)
        wdev = net_root / 'wlan0' / 'device'
        wdev.mkdir(parents=True)
        (net_root / 'wlan0' / 'wireless').mkdir()
        (wdev / 'driver').symlink_to(drv)
        ev_sock = types.SimpleNamespace(close=lambda: None)

        # Subcase A: Monitor EOF arrives alongside 'iw get power_save' completion ->
        # profile is invalidated AND stale Wi-Fi op is cancelled before 'iw set'!
        mon_a, _wa, close_a, _ = self._make_live_mon()
        wleg_a = pm.WifiPowersaveLeg({'power-saver': 'on'}, net_root=str(net_root), iw_available=True)
        p_info, _, _, _ = self._make_pipe_proc(b'Interface wlan0\n\ttype managed\n', rc=0)
        p_nm_uuid, _, _, _ = self._make_pipe_proc(b'\n', rc=0)
        p_get, w_get, close_get, st_get = self._make_pipe_proc(hold_open=True)
        cmds_a = []
        procs_a = [p_info, p_nm_uuid, p_get]

        def popen_a(args, **kwargs):
            cmds_a.append(list(args))
            return procs_a.pop(0)

        signals_a = {}
        phase_a = [0]

        def fake_select_a(watched, _w, _x, timeout):
            phase_a[0] += 1
            if phase_a[0] == 1:
                return [p_info.stdout], [], []
            if phase_a[0] == 2:
                return [p_nm_uuid.stdout], [], []
            if phase_a[0] == 3:
                # Deliver monitor EOF AT THE SAME TIME as 'iw get power_save' output!
                self.assertIn(p_get.stdout, watched)
                os.write(w_get, b'Power save: off\n')
                close_get()
                st_get['rc'] = 0
                close_a()
                return [mon_a.stdout, p_get.stdout], [], []
            signals_a[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(self.base / 'ra' / 'b.json')), \
             mock.patch.object(pm, 'STATUS', str(self.base / 'ra' / 's.json')), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [wleg_a]), \
             mock.patch.object(pm, 'monitor', side_effect=[mon_a, None]), \
             mock.patch.object(pm, 'uevents', lambda: ev_sock), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.subprocess, 'Popen', side_effect=popen_a), \
             mock.patch.object(pm.signal, 'signal', signals_a.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select_a):
            pm.main()

        self.assertFalse(any('set' in c for c in cmds_a))

        # Subcase B: NM StateChanged(ACTIVATED=100) arrives while 'iw get' is in flight ->
        # stale op is cancelled BEFORE 'iw set', and fresh reconcile runs after delay!
        mon_b, w_b, _cb, _ = self._make_live_mon()
        wleg_b = pm.WifiPowersaveLeg({'power-saver': 'on'}, net_root=str(net_root), iw_available=True)
        p_info1, _, _, _ = self._make_pipe_proc(b'Interface wlan0\n\ttype managed\n', rc=0)
        p_nm1, _, _, _ = self._make_pipe_proc(b'\n', rc=0)
        p_get1, w_get1, close_get1, st_get1 = self._make_pipe_proc(hold_open=True)
        # Fresh reconcile after NM activation sees explicit NM powersave override (2 = disable)!
        p_info2, _, _, _ = self._make_pipe_proc(b'Interface wlan0\n\ttype managed\n', rc=0)
        p_nm2, _, _, _ = self._make_pipe_proc(b'1111-2222\n', rc=0)
        p_nm_ps2, _, _, _ = self._make_pipe_proc(b'2\n', rc=0)
        cmds_b = []
        procs_b = [p_info1, p_nm1, p_get1, p_info2, p_nm2, p_nm_ps2]

        def popen_b(args, **kwargs):
            cmds_b.append(list(args))
            return procs_b.pop(0)

        nm_act = json.dumps({
            'type': 'signal', 'interface': pm.NM_DEVICE_IFACE,
            'member': 'StateChanged', 'payload': {'type': 'uuu', 'data': [100, 70, 0]},
        }).encode() + b'\n'
        now_b = [100.0]
        signals_b = {}
        phase_b = [0]
        obs_b = {}

        def fake_select_b(watched, _w, _x, timeout):
            phase_b[0] += 1
            if phase_b[0] == 1:
                return [p_info1.stdout], [], []
            if phase_b[0] == 2:
                return [p_nm1.stdout], [], []
            if phase_b[0] == 3:
                # NM activation arrives at same time as stale 'iw get'!
                os.write(w_get1, b'Power save: off\n')
                close_get1()
                st_get1['rc'] = 0
                os.write(w_b, nm_act)
                return [mon_b.stdout, p_get1.stdout], [], []
            if phase_b[0] == 4:
                # Reconcile delay (2.0s) armed; advance to trigger fresh scan!
                self.assertIsNotNone(timeout)
                now_b[0] += timeout
                return [], [], []
            if phase_b[0] == 5:
                return [p_info2.stdout], [], []
            if phase_b[0] == 6:
                return [p_nm2.stdout], [], []
            if phase_b[0] == 7:
                return [p_nm_ps2.stdout], [], []
            obs_b['applied'] = wleg_b.applied
            signals_b[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(self.base / 'rb' / 'b.json')), \
             mock.patch.object(pm, 'STATUS', str(self.base / 'rb' / 's.json')), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [wleg_b]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon_b), \
             mock.patch.object(pm, 'uevents', lambda: ev_sock), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.subprocess, 'Popen', side_effect=popen_b), \
             mock.patch.object(pm.time, 'monotonic', lambda: now_b[0]), \
             mock.patch.object(pm.signal, 'signal', signals_b.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select_b):
            pm.main()

        # Stale 'iw set power_save on' MUST NEVER be launched; fresh scan respected NM override!
        self.assertFalse(any('set' in c for c in cmds_b))
        self.assertEqual(obs_b['applied'], 'override')

    def test_r8_11_shutdown_cancels_inflight_wifi_setter_before_end_and_retains_uncertain_baseline(self):
        net_root = self.base / 'net'
        drv = self.base / 'drv' / 'brcmfmac'
        drv.mkdir(parents=True)
        wdev = net_root / 'wlan0' / 'device'
        wdev.mkdir(parents=True)
        (net_root / 'wlan0' / 'wireless').mkdir()
        (wdev / 'driver').symlink_to(drv)
        baselines_path = self.base / 'run' / 'baselines.json'
        status_path = self.base / 'run' / 'status.json'
        mon, _wm, _cm, _ = self._make_live_mon()
        ev_sock = types.SimpleNamespace(close=lambda: None)

        p_info, _, _, _ = self._make_pipe_proc(b'Interface wlan0\n\ttype managed\n', rc=0)
        p_nm, _, _, _ = self._make_pipe_proc(b'\n', rc=0)
        p_get, _, _, _ = self._make_pipe_proc(b'Power save: off\n', rc=0)
        # In-flight 'iw set power_save on' whose kill() does NOT confirm exit yet (poll() stays None)!
        r_set, w_set = os.pipe()
        self.addCleanup(lambda: os.close(w_set))
        set_state = {'killed': False}
        p_set = types.SimpleNamespace(
            stdout=os.fdopen(r_set, 'rb', buffering=0),
            poll=lambda: None,  # unconfirmed termination!
            kill=lambda: set_state.__setitem__('killed', True),
            wait=lambda *a, **k: (_ for _ in ()).throw(AssertionError('blocking wait forbidden')),
        )
        self.addCleanup(lambda: (not p_set.stdout.closed) and p_set.stdout.close())

        end_saw_killed = []

        class InspectEndWifiLeg(pm.WifiPowersaveLeg):
            def end(self):
                end_saw_killed.append(set_state['killed'])
                # Simulate readback observing 'off' before unconfirmed setter finishes!
                return {}

        wleg = InspectEndWifiLeg({'power-saver': 'on'}, net_root=str(net_root), iw_available=True)
        procs = [p_info, p_nm, p_get, p_set]
        signals = {}
        phase = [0]

        def fake_select(watched, _w, _x, timeout):
            phase[0] += 1
            if phase[0] == 1:
                return [p_info.stdout], [], []
            if phase[0] == 2:
                return [p_nm.stdout], [], []
            if phase[0] == 3:
                return [p_get.stdout], [], []
            # Now 'iw set power_save on' is in flight -> SIGTERM!
            self.assertIn(p_set.stdout, watched)
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [wleg]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: ev_sock), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.subprocess, 'Popen', side_effect=procs), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select):
            pm.main()

        # Setter was killed BEFORE WifiPowersaveLeg.end() ran, AND because setter
        # termination was unconfirmed, baselines.json retained 'wifi_ps:wlan0': 'off'!
        self.assertEqual(end_saw_killed, [True])
        self.assertTrue(baselines_path.exists())
        saved = json.loads(baselines_path.read_text())
        self.assertEqual(saved.get('wifi_ps:wlan0'), 'off')

    def test_r8_12_persistent_baseline_save_failure_still_restores_non_cluster_legs(self):
        rt = self.base / 'rt_floor'
        rt.write_text('0\n')
        eas = self.base / 'eas'
        eas.write_text('1\n')
        cpu_root, param, debugfs = self._make_cluster_fixture('r812')
        baselines_path = self.base / 'run' / 'baselines.json'
        baselines_path.parent.mkdir(parents=True)
        # Recovered saved baselines: rt_floor had baseline 1024 (currently 0),
        # eas has baseline 1 (wants '0' on performance? no, test override blocked!).
        baselines_path.write_text(json.dumps({
            str(rt): '1024',
            str(eas): '1',
            str(cpu_root / 'cpu6' / 'online'): '1',
            str(cpu_root / 'cpu7' / 'online'): '1',
        }))
        status_path = self.base / 'run' / 'status.json'
        mon, _wm, _cm, _ = self._make_live_mon()
        rt_leg = pm.Leg('rt_floor', str(rt), {'power-saver': '0'})
        eas_leg = pm.Leg('eas', str(eas), {'performance': '0'})
        cleg = pm.ClusterLeg(1, [6, 7], {'performance': 'offline'},
                             cpu_root=str(cpu_root), param_path=str(param), debugfs_path=str(debugfs))

        class SimpleInh:
            active = False
            def acquire(self):
                self.active = True
                return True
            def release(self):
                self.active = False

        signals = {}
        obs = {}

        def fake_select(*_):
            # DURING normal event loop (BEFORE shutdown!) with persistent save_baselines()=False:
            # - rt_floor MUST ALREADY be restored from '0' back to '1024'!
            # - eas new override ('1' -> '0') MUST be BLOCKED!
            # - cluster offlining MUST be BLOCKED!
            obs['rt_in_loop'] = rt.read_text().strip()
            obs['eas_in_loop'] = eas.read_text().strip()
            obs['cpu6_in_loop'] = (cpu_root / 'cpu6' / 'online').read_text().strip()
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [rt_leg, eas_leg, cleg]), \
             mock.patch.object(pm, 'save_baselines', lambda *a, **k: False), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'SleepInhibitor', SimpleInh), \
             mock.patch.object(pm, 'preparing_for_sleep', lambda: False), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'performance'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select):
            pm.main()

        self.assertEqual(obs['rt_in_loop'], '1024')
        self.assertEqual(obs['eas_in_loop'], '1')
        self.assertEqual(obs['cpu6_in_loop'], '1')

    def test_r8_13_scheduler_preserves_acknowledged_across_suspend_overrides_and_reversals(self):
        # Case 1: Acknowledged balanced -> power-saver survives suspend;
        # returning to AC after resume restores 'balanced'!
        s1 = pm.Scheduler('battery')
        prev_w, prev_p = s1.wanted, s1.previous
        t = s1.update('battery', 'balanced', discovery_gen=1)
        self.assertEqual(t, 'power-saver')
        self.assertEqual(s1.previous, 'balanced')
        s1.mark_submitted(t, 1, prev_w, prev_p)
        s1.mark_acknowledged(2)
        s1.on_suspend()  # MUST NOT roll back acknowledged transition!
        self.assertEqual(s1.previous, 'balanced')
        self.assertEqual(s1.pending_state, 'acknowledged')
        # Resume on AC with fresh discovery confirming 'power-saver': restores 'balanced'!
        self.assertEqual(s1.update('adapter', 'power-saver', discovery_gen=3), 'balanced')

        # Case 2: Fresh 'performance' user override concurrent with AC return ->
        # MUST evaluate user override FIRST and NOT issue stale 'balanced'!
        s2 = pm.Scheduler('battery')
        prev_w, prev_p = s2.wanted, s2.previous
        t2 = s2.update('battery', 'balanced', discovery_gen=1)
        self.assertEqual(t2, 'power-saver')
        s2.mark_submitted(t2, 1, prev_w, prev_p)
        s2.mark_acknowledged(2)
        # Before gen 3, stale gen 2 does not clear previous or fire prematurely:
        self.assertIsNone(s2.update('adapter', 'balanced', discovery_gen=2))
        # Fresh gen 3 reads 'performance' alongside AC return -> user choice wins!
        self.assertIsNone(s2.update('adapter', 'performance', discovery_gen=3))
        self.assertIsNone(s2.previous)

        # Case 3: Rapid battery -> adapter -> battery before AC restoration confirms ->
        # defers during pending gen, then re-requests 'power-saver' once fresh 'balanced' arrives!
        s3 = pm.Scheduler('battery')
        # First switch to power-saver and confirm:
        pw, pp = s3.wanted, s3.previous
        t3a = s3.update('battery', 'balanced', discovery_gen=1)
        self.assertEqual(t3a, 'power-saver')
        s3.mark_submitted(t3a, 1, pw, pp)
        s3.mark_acknowledged(2)
        self.assertIsNone(s3.update('battery', 'power-saver', discovery_gen=3))
        # Switch to AC -> requests 'balanced' restoration:
        pw, pp = s3.wanted, s3.previous
        t3b = s3.update('adapter', 'power-saver', discovery_gen=3)
        self.assertEqual(t3b, 'balanced')
        s3.mark_submitted(t3b, 3, pw, pp)
        s3.mark_acknowledged(4)
        # Rapidly return to battery BEFORE gen 5 confirms 'balanced' -> deferred!
        self.assertIsNone(s3.update('battery', 'power-saver', discovery_gen=4))
        # Fresh gen 5 confirms 'balanced' -> immediately re-requests 'power-saver'!
        self.assertEqual(s3.update('battery', 'balanced', discovery_gen=5), 'power-saver')

        # Unacknowledged 'submitted' transition DOES roll back cleanly on suspend:
        s4 = pm.Scheduler('battery')
        pw, pp = s4.wanted, s4.previous
        t4 = s4.update('battery', 'balanced', discovery_gen=1)
        s4.mark_submitted(t4, 1, pw, pp)
        s4.on_suspend()
        self.assertIsNone(s4.wanted)
        self.assertIsNone(s4.previous)

    def test_r8_14_strict_profiles_parser_and_no_cross_provider_negative_fallback(self):
        # Subcase A: Invalid / empty / malformed Profiles responses MUST return None (never False)!
        for bad in (
            '{"data":[]}',
            '{"data":[null]}',
            '{"data":[{}]}',
            '{"data":[{"PlatformDriver":"platform_profile"}]}',
            '{"data":[{"Driver":{"type":"s","data":"tuned"}},{"PlatformDriver":"platform_profile"}]}',
            '{"data":[{"Profile":{"type":"s","data":"balanced"}}]}',
            '{"data":[{"Driver":{"type":"s","data":""}}]}',
        ):
            self.assertIsNone(pm._parse_profiles_drive_class(bad), msg=f'expected None for {bad}')

        # Valid responses still return True / False accurately:
        self.assertTrue(pm._parse_profiles_drive_class(
            '{"data":[{"Driver":{"type":"s","data":"placeholder"},"PlatformDriver":{"type":"s","data":"platform_profile"}}]}'
        ))
        self.assertFalse(pm._parse_profiles_drive_class(
            '{"data":[{"Driver":{"type":"s","data":"tuned"}}]}'
        ))

        # Subcase B: Provider A supplied ActiveProfile, A's Profiles fails,
        # Provider B would return Driver=tuned (False) -> AsyncModeDiscovery MUST
        # NOT query Provider B for Profiles and MUST report driven=None!
        reaper = pm.ChildReaper()
        disc = pm.AsyncModeDiscovery(reaper=reaper)
        p_ap0, _, _, _ = self._make_pipe_proc(b's "power-saver"\n', rc=0)
        p_cls0_fail, _, _, _ = self._make_pipe_proc(b'', rc=1)
        p_cls1_tuned, _, _, _ = self._make_pipe_proc(
            b'{"data":[{"Driver":{"type":"s","data":"tuned"}}]}\n', rc=0
        )
        queried = []
        procs = [p_ap0, p_cls0_fail, p_cls1_tuned]

        def popen_track(args, **kwargs):
            queried.append((args[-4], args[-1]))
            return procs.pop(0)

        with mock.patch.object(pm.subprocess, 'Popen', side_effect=popen_track):
            disc.request(100.0, need_class=True, generation=1, mon_gen=1)
            done, prof, drv, _r, _g, _co, _mg = disc.poll(100.1, [p_ap0.stdout])
            self.assertFalse(done)
            done, prof, drv, _r, _g, _co, _mg = disc.poll(100.2, [p_cls0_fail.stdout])
            self.assertTrue(done)
            self.assertEqual(prof, 'power-saver')
            self.assertIsNone(drv)

        # Provider B (PPD[1]) was NEVER queried for Profiles!
        self.assertEqual(queried, [
            (pm.PPD[0][0], 'ActiveProfile'),
            (pm.PPD[0][0], 'Profiles'),
        ])

    def test_r8_15_platform_leg_shutdown_respects_ownership_and_indeterminate_class(self):
        plat_root = self.base / 'plat'
        d = plat_root / 'platform-profile-0'
        d.mkdir(parents=True)
        (d / 'name').write_text('acpi-ec\n')
        (d / 'choices').write_text('low-power balanced performance\n')
        prof_f = d / 'profile'

        # Subcase A: Saved baseline 'balanced', live 'performance', indeterminate
        # class_driven=None -> main() shutdown MUST NOT overwrite 'performance'
        # AND MUST preserve {path: 'balanced'} in baselines.json!
        prof_f.write_text('performance\n')
        baselines_path = self.base / 'runa' / 'baselines.json'
        baselines_path.parent.mkdir(parents=True)
        baselines_path.write_text(json.dumps({str(prof_f): 'balanced'}))
        status_path = self.base / 'runa' / 'status.json'
        mon, _wm, _cm, _ = self._make_live_mon()
        pleg = pm.platform_legs(str(plat_root))[0]

        signals = {}
        def stop_on_select(*_):
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [pleg]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: None), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', stop_on_select):
            pm.main()

        self.assertEqual(prof_f.read_text().strip(), 'performance')
        saved = json.loads(baselines_path.read_text())
        self.assertEqual(saved.get(str(prof_f)), 'balanced')

        # Subcase B: Daemon writes 'low-power' (_owned=True), then external writer
        # changes live value to 'performance' -> end(class_driven=False) MUST NOT
        # overwrite 'performance' and returns {}!
        prof_f.write_text('balanced\n')
        pleg2 = pm.platform_legs(str(plat_root))[0]
        self.assertTrue(pleg2.start())
        self.assertTrue(pleg2.apply('power-saver'))
        self.assertEqual(prof_f.read_text().strip(), 'low-power')
        self.assertTrue(pleg2._owned)
        prof_f.write_text('performance\n')  # external takeover
        self.assertEqual(pleg2.end(class_driven=False), {})
        self.assertEqual(prof_f.read_text().strip(), 'performance')

        # Subcase C: Daemon writes 'low-power' (_owned=True), then class_driven
        # becomes None -> end(class_driven=None) MUST NOT write AND MUST preserve
        # both baseline and #owned marker!
        prof_f.write_text('balanced\n')
        pleg3 = pm.platform_legs(str(plat_root))[0]
        self.assertTrue(pleg3.start())
        self.assertTrue(pleg3.apply('power-saver'))
        failed = pleg3.end(class_driven=None)
        self.assertEqual(prof_f.read_text().strip(), 'low-power')
        self.assertEqual(failed, {
            str(prof_f): 'balanced',
            str(prof_f) + pm.PLATFORM_OWNED_SUFFIX: 'low-power',
        })

    def _run_profile_events(self, *events, source='battery', mode='battery'):
        # Run the daemon with an explicitly ordered sequence of monitor events,
        # power notifications and pipe completions. An empty Wi-Fi leg subscribes
        # to logind without offlining CPUs or starting any radio commands.
        mon, write_mon, _, _ = self._make_live_mon()
        ev_sock = types.SimpleNamespace(close=lambda: None)
        root = Path(tempfile.mkdtemp(dir=self.base))
        net = root / 'empty-net'
        net.mkdir()
        wifi = pm.WifiPowersaveLeg({'power-saver': 'on'}, net_root=str(net), iw_available=True)
        status = root / 'events' / 'status.json'
        targets = []
        signals = {}
        procs = {}
        actions = iter(events)
        observation = {}
        late_reads = []
        after_probe = []
        pipe_read = os.read
        now = 100.0

        def read(fd, size):
            try:
                return pipe_read(fd, size)
            except BlockingIOError:
                # The output may arrive between EAGAIN and the next select.
                if after_probe:
                    proc, write_fd, close_fd, _ = procs['get-property']
                    if fd == proc.stdout.fileno():
                        os.write(write_fd, f's "{after_probe.pop()}"\n'.encode())
                        close_fd()
                raise

        def drain_power(_socket):
            # The helper can write after select() took its readiness snapshot
            # but while the daemon is still handling the charger event.
            for value in late_reads:
                _, write_fd, close_fd, _ = procs['get-property']
                os.write(write_fd, f's "{value}"\n'.encode())
                close_fd()
            late_reads.clear()
            return True, False, False

        def popen(args, **kwargs):
            self.assertEqual(args[0], 'busctl')
            self.assertIn('ActiveProfile', args)
            kind = args[2]
            if kind == 'set-property':
                targets.append(args[-1])
            procs[kind] = self._make_pipe_proc(hold_open=True)
            return procs[kind][0]

        def signal_event(event):
            if event == 'notify' or event.startswith('notify-'):
                message = {'type': 'signal', 'interface': 'org.freedesktop.DBus.Properties',
                           'member': 'PropertiesChanged'}
                if event.startswith('notify-'):
                    value = event.removeprefix('notify-')
                    name, path = pm.PPD[1 if value.startswith('legacy-') else 0]
                    variant = {'type': 's', 'data': value.removeprefix('legacy-')}
                    message['path'] = path
                    message['payload'] = {'type': 'sa{sv}as',
                                          'data': [name, {'ActiveProfile': variant}, []]}
            elif event in ('ip', 'nm'):
                message = {'type': 'signal', 'interface': pm.NM_DEVICE_IFACE, 'member': 'StateChanged',
                           'payload': {'type': 'uuu', 'data': [70, 60, 0] if event == 'ip' else [100, 90, 0]}}
            else:
                self.assertIn(event, ('sleep', 'resume'))
                message = {'type': 'signal', 'interface': pm.LOGIN1_IFACE,
                           'member': 'PrepareForSleep', 'payload': {'type': 'b', 'data': [event == 'sleep']}}
            os.write(write_mon, (json.dumps(message) + '\n').encode())

        def select(watched, _w, _x, timeout):
            nonlocal source, now
            batch = next(actions, None)
            if batch is None:
                observation.update(json.loads(status.read_text()))
                signals[signal.SIGTERM](signal.SIGTERM, None)
                return [], [], []
            ready = []
            for event in batch.split('+'):
                if event in ('adapter', 'battery'):
                    source = event
                    if ev_sock in watched:
                        observation['before_source'] = json.loads(status.read_text())
                        ready.append(ev_sock)
                elif event.startswith('notify') or event in ('sleep', 'resume', 'nm', 'ip'):
                    signal_event(event)
                    self.assertIn(mon.stdout, watched)
                    if mon.stdout not in ready:
                        ready.append(mon.stdout)
                elif event.startswith('late-'):
                    self.assertIn(ev_sock, ready)
                    self.assertIn(procs['get-property'][0].stdout, watched)
                    value = event.removeprefix('late-').removesuffix('-eof')
                    self.assertIn(value, pm.PROFILES)
                    late_reads.append(value)
                elif event.startswith('sample-'):
                    # PPD has replied before the charger event, but busctl
                    # has not yet written that reply to its stdout pipe.
                    proc, _, _, state = procs['get-property']
                    self.assertIn(proc.stdout, watched)
                    state['sample'] = source, event.removeprefix('sample-')
                    state['sampled_before_ack'] = 'set-property' in procs
                elif event in ('reply-eof', 'reply-after-ack'):
                    proc, write_fd, close_fd, state = procs['get-property']
                    sampled_on, value = state.pop('sample')
                    if event == 'reply-after-ack':
                        self.assertTrue(state['sampled_before_ack'])
                        self.assertNotIn('set-property', procs)
                        state['rc'] = 0
                        del procs['get-property']
                    else:
                        self.assertNotEqual(sampled_on, source)
                    self.assertIn(proc.stdout, watched)
                    os.write(write_fd, f's "{value}"\n'.encode())
                    close_fd()
                    ready.append(proc.stdout)
                elif event.startswith('after-probe-'):
                    self.assertIn(ev_sock, ready)
                    value = event.removeprefix('after-probe-')
                    if value == 'sample':
                        sampled_on, value = procs['get-property'][3].pop('sample')
                        self.assertNotEqual(sampled_on, source)
                    self.assertIn(value, pm.PROFILES)
                    after_probe.append(value)
                elif event == 'readable':
                    proc = procs['get-property'][0]
                    self.assertIn(proc.stdout, watched)
                    self.assertFalse(after_probe)
                    ready.append(proc.stdout)
                elif event in ('get-failed', 'get-timeout'):
                    proc, _, close_fd, state = procs['get-property']
                    self.assertIn(proc.stdout, watched)
                    if event == 'get-timeout':
                        now += pm.PROFILE_QUERY_TIMEOUT
                    else:
                        close_fd()
                        state['rc'] = 1
                        ready.append(proc.stdout)
                elif event == 'exit':
                    self.assertAlmostEqual(timeout, pm.REAP_POLL_INTERVAL, delta=0.01)
                    proc, _, _, state = procs.pop('get-property')
                    self.assertNotIn(proc.stdout, watched)
                    state['rc'] = 0
                else:
                    kind = 'set-property' if event == 'ack' else 'get-property'
                    proc, write_fd, close_fd, state = procs[kind]
                    self.assertIn(proc.stdout, watched)
                    if event != 'ack':
                        value = event.removesuffix('-eof')
                        self.assertIn(value, pm.PROFILES)
                        os.write(write_fd, f's "{value}"\n'.encode())
                    close_fd()
                    ready.append(proc.stdout)
                    if not event.endswith('-eof'):
                        state['rc'] = 0
                        del procs[kind]
            return ready, [], []

        with mock.patch.object(pm, 'BASELINES', str(status.parent / 'b.json')), \
             mock.patch.object(pm, 'STATUS', str(status)), \
             mock.patch.object(pm, 'load_config', lambda: {'low_power_mode': mode}), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [wifi]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: ev_sock), \
             mock.patch.object(pm, 'drain_uevents_all', drain_power), \
             mock.patch.object(pm.os, 'read', read), \
             mock.patch.object(pm, 'power_source', lambda: source), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.time, 'monotonic', lambda: now), \
             mock.patch.object(pm.subprocess, 'Popen', side_effect=popen), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', select):
            pm.main()
        return targets, observation

    def test_f01_overlapping_discoveries_observe_kde_departure_from_power_saver(self):
        targets, state = self._run_profile_events(
            'balanced', 'ack', 'power-saver', 'notify', 'notify', 'performance', 'power-saver', 'adapter')
        self.assertEqual(targets, ['power-saver'])
        self.assertIsNone(state['restore'])
        self.assertEqual(state['profile'], 'power-saver')

    def test_f01_discovery_before_ack_can_relinquish_restore(self):
        targets, state = self._run_profile_events(
            'balanced', 'notify', 'ack', 'notify', 'notify', 'performance', 'power-saver', 'adapter')
        self.assertEqual(targets, ['power-saver'])
        self.assertIsNone(state['restore'])

    def test_f01_override_to_original_profile_after_ack(self):
        targets, state = self._run_profile_events(
            'balanced', 'notify', 'ack', 'notify', 'notify', 'balanced', 'power-saver', 'adapter')
        self.assertEqual(targets, ['power-saver'])
        self.assertIsNone(state['restore'])

    def test_f01_pre_ack_read_of_original_without_later_notification_is_stale(self):
        targets, state = self._run_profile_events(
            'balanced', 'notify', 'ack', 'balanced', 'power-saver', 'adapter')
        self.assertEqual(targets, ['power-saver', 'balanced'])

    def test_f01_kde_returns_to_original_as_setter_exits(self):
        targets, state = self._run_profile_events(
            'balanced', 'notify-power-saver', 'notify-balanced+ack', 'balanced',
            'notify-power-saver', 'power-saver', 'power-saver', 'adapter')
        self.assertIsNone(state['before_source']['restore'])
        self.assertEqual(targets, ['power-saver'])

    def test_f01_both_kde_notifications_arrive_with_setter_exit(self):
        targets, state = self._run_profile_events(
            'balanced', 'notify-power-saver', 'notify-balanced+notify-power-saver+ack',
            'balanced', 'power-saver', 'adapter')
        self.assertIsNone(state['before_source']['restore'])
        self.assertEqual(targets, ['power-saver'])

    def test_f01_delayed_original_profile_signal_after_unplug(self):
        targets, state = self._run_profile_events(
            'performance', 'ip', 'balanced+battery', 'notify-balanced+notify-power-saver+ack',
            'power-saver', 'power-saver', 'adapter', source='adapter')
        self.assertEqual(state['before_source']['restore'], 'balanced')
        self.assertEqual(targets, ['power-saver', 'balanced'])

    def test_f01_delayed_original_signal_after_confirmation_read(self):
        targets, state = self._run_profile_events(
            'performance', 'ip', 'balanced+battery', 'ack', 'power-saver',
            'notify-balanced+notify-power-saver', 'power-saver', 'adapter', source='adapter')
        self.assertEqual(state['before_source']['restore'], 'balanced')
        self.assertEqual(targets, ['power-saver', 'balanced'])

    def test_f01_previous_restoration_signal_after_unplug(self):
        targets, state = self._run_profile_events(
            'balanced', 'ack', 'power-saver', 'adapter', 'ack', 'balanced+battery',
            'notify-balanced+notify-power-saver+ack', 'power-saver', 'power-saver', 'adapter')
        self.assertEqual(state['before_source']['restore'], 'balanced')
        self.assertEqual(targets, ['power-saver', 'balanced', 'power-saver', 'balanced'])

    def test_f01_delayed_charger_reversal_signals(self):
        initial = ('balanced', 'ack', 'power-saver', 'adapter', 'ack', 'balanced+battery')
        for sequence in (
                ('notify-power-saver+notify-balanced+notify-power-saver+ack',),
                ('notify-power-saver', 'notify-balanced', 'notify-power-saver+ack'),
                ('ack', 'notify-power-saver+notify-balanced+notify-power-saver'),
                ('notify-power-saver+notify-legacy-power-saver+notify-balanced+notify-legacy-balanced+'
                 'notify-power-saver+notify-legacy-power-saver+ack',)):
            with self.subTest(sequence=sequence):
                targets, state = self._run_profile_events(
                    *initial, *sequence, 'power-saver', 'power-saver', 'adapter')
                self.assertEqual(state['before_source']['restore'], 'balanced')
                self.assertEqual(targets, ['power-saver', 'balanced', 'power-saver', 'balanced'])

    def test_f01_user_override_after_delayed_charger_reversal_signals(self):
        for profile in ('balanced', 'performance'):
            with self.subTest(profile=profile):
                targets, state = self._run_profile_events(
                    'balanced', 'ack', 'power-saver', 'adapter', 'ack', 'balanced+battery',
                    'notify-power-saver+notify-balanced+notify-power-saver+ack',
                    f'notify-{profile}+notify-power-saver', 'power-saver', 'power-saver', 'adapter')
                self.assertIsNone(state['before_source']['restore'])
                self.assertEqual(targets, ['power-saver', 'balanced', 'power-saver'])

    def test_f01_setter_notification_after_ack_is_not_an_override(self):
        targets, state = self._run_profile_events(
            'balanced', 'nm', 'balanced-eof', 'ack', 'notify-power-saver+exit',
            'power-saver', 'adapter')
        self.assertEqual(state['before_source']['restore'], 'balanced')
        self.assertEqual(targets, ['power-saver', 'balanced'])

    def test_f01_power_saver_read_on_ac_before_override_and_unplug(self):
        targets, state = self._run_profile_events(
            'power-saver', 'nm', 'power-saver-eof', 'notify-performance', 'battery', 'exit',
            'performance', source='adapter')
        self.assertEqual(targets, ['power-saver'])
        self.assertEqual(state['restore'], 'performance')

    def test_f01_pre_unplug_read_waiting_for_exit_cannot_satisfy_battery(self):
        targets, state = self._run_profile_events(
            'power-saver', 'ip', 'power-saver-eof', 'nm', 'battery', 'exit',
            'performance', source='adapter')
        self.assertEqual(targets, ['power-saver'])
        self.assertEqual(state['restore'], 'performance')

    def test_f01_power_saver_read_at_unplug_before_override(self):
        targets, state = self._run_profile_events(
            'power-saver', 'ip', 'nm+battery+power-saver', 'notify-performance',
            'performance', 'performance', source='adapter')
        self.assertEqual(targets, [])
        self.assertEqual(state['profile'], 'performance')
        self.assertIsNone(state['restore'])

    def test_f01_power_saver_read_at_unplug_exits_with_override(self):
        targets, state = self._run_profile_events(
            'power-saver', 'ip', 'nm+battery+power-saver-eof', 'notify-performance+exit',
            'performance', source='adapter')
        self.assertEqual(targets, [])
        self.assertEqual(state['profile'], 'performance')
        self.assertIsNone(state['restore'])

    def test_f01_power_saver_read_at_unplug_exits_after_override(self):
        targets, state = self._run_profile_events(
            'power-saver', 'ip', 'nm+battery+power-saver-eof', 'notify-performance', 'exit',
            'performance', source='adapter')
        self.assertEqual(targets, [])
        self.assertEqual(state['profile'], 'performance')
        self.assertIsNone(state['restore'])

    def test_f01_buffered_power_saver_at_unplug_then_user_override(self):
        for sequence in (
                ('power-saver-eof', 'battery', 'notify-performance+exit'),
                ('power-saver-eof', 'battery', 'notify-performance', 'exit'),
                ('power-saver-eof', 'battery+exit', 'notify-performance'),
                ('power-saver-eof', 'nm+battery', 'notify-performance+exit'),
                ('power-saver-eof', 'nm', 'battery', 'notify-performance+exit'),
                ('power-saver-eof', 'nm', 'exit', 'battery', 'notify-performance', 'performance'),
                ('battery+power-saver-eof', 'notify-performance+exit')):
            with self.subTest(sequence=sequence):
                targets, state = self._run_profile_events(
                    'power-saver', 'ip', *sequence, 'performance', source='adapter')
                self.assertEqual(targets, [])
                self.assertEqual(state['profile'], 'performance')
                self.assertIsNone(state['restore'])

    def test_f01_buffered_power_saver_can_supersede_old_balanced_at_unplug(self):
        targets, state = self._run_profile_events(
            'balanced', 'ip', 'power-saver-eof', 'nm+battery', 'notify-performance+exit',
            'performance', source='adapter')
        self.assertEqual(targets, [])
        self.assertEqual(state['profile'], 'performance')
        self.assertIsNone(state['restore'])

    def test_f01_newer_buffered_performance_supersedes_pre_unplug_power_saver(self):
        for mode, start in (('battery', 'adapter'), ('adapter', 'battery')):
            for sequence in (
                    ('performance-eof', mode, 'exit'),
                    ('performance-eof', mode, 'notify-performance+exit', 'performance'),
                    (f'performance-eof+{mode}', 'notify-performance+exit', 'performance'),
                    (f'{mode}+performance-eof', 'exit+notify-performance', 'performance'),
                    (f'performance-eof+{mode}', 'exit', 'notify-performance', 'performance'),
                    (f'performance-eof+{mode}', 'notify-performance', 'exit', 'performance'),
                    (f'performance+{mode}', 'notify-performance', 'performance'),
                    (f'performance+{mode}',)):
                with self.subTest(mode=mode, sequence=sequence):
                    targets, state = self._run_profile_events(
                        'balanced', 'notify-power-saver', *sequence, source=start, mode=mode)
                    self.assertEqual(targets, ['power-saver'])
                    self.assertEqual(state['restore'], 'performance')

    def test_f01_alias_pair_requires_one_sender_and_one_monitor(self):
        sched = pm.Scheduler('battery')
        modern, legacy = (name for name, _ in pm.PPD)
        self.assertFalse(sched.is_profile_alias('performance', modern, ':1.5'))
        self.assertFalse(sched.is_profile_alias('performance', legacy, ':1.6'))
        self.assertTrue(sched.is_profile_alias('performance', modern, ':1.6'))
        self.assertFalse(sched.is_profile_alias('performance', modern, ':1.6'))
        sched.reset_monitor()
        self.assertFalse(sched.is_profile_alias('performance', legacy, ':1.6'))
        self.assertFalse(sched.is_profile_alias(None, None, None))
        self.assertFalse(sched.is_profile_alias('performance', modern, ':1.6'))

    def test_f01_delayed_power_saver_alias_cannot_supersede_newer_performance(self):
        for mode, start in (('battery', 'adapter'), ('adapter', 'battery')):
            for first, second in (('notify-', 'notify-legacy-'), ('notify-legacy-', 'notify-')):
                saver, alias = first + 'power-saver', second + 'power-saver'
                override = first + 'performance+' + second + 'performance'
                for sequence in (
                        (saver, f'{alias}+performance-eof+{mode}', f'{override}+exit'),
                        (saver, f'{alias}+{mode}+late-performance-eof', f'{override}+exit'),
                        (saver, f'{alias}+{mode}', 'performance-eof', f'{override}+exit'),
                        (saver, f'{alias}+{mode}', 'performance', override),
                        (saver, f'{alias}+{mode}', f'performance-eof+{override}', 'exit'),
                        (saver, f'{alias}+{mode}', f'performance+{override}'),
                        (saver, f'{alias}+{mode}+after-probe-performance',
                         f'readable+{override}', 'exit'),
                        (saver, f'performance-eof+{mode}', f'{alias}+{override}+exit'),
                        (saver, 'performance-eof', f'{alias}+{mode}', f'exit+{override}'),
                        (saver, f'{mode}+performance-eof', alias, override, 'exit'),
                        (saver, f'{alias}+performance+{mode}', override),
                        (f'{saver}+{alias}', f'performance-eof+{mode}', f'exit+{override}')):
                    with self.subTest(mode=mode, sequence=sequence):
                        targets, state = self._run_profile_events(
                            'balanced', *sequence, 'performance', source=start, mode=mode)
                        self.assertEqual(targets, ['power-saver'])
                        self.assertEqual(state['restore'], 'performance')

    def test_f01_pre_source_sample_supersedes_confirmed_saver_after_empty_probe(self):
        for mode, start in (('battery', 'adapter'), ('adapter', 'battery')):
            for first, second in (('notify-', 'notify-legacy-'), ('notify-legacy-', 'notify-')):
                saver, alias = first + 'power-saver', second + 'power-saver'
                for profile in ('balanced', 'performance'):
                    signals = f'{first}{profile}+{second}{profile}'
                    change = f'sample-{profile}+{alias}+{mode}'
                    # The outstanding Get can be started by the first
                    # signal or by an earlier, independently queued refresh.
                    for prefix in (('nm', 'power-saver'), ('ip', 'nm+power-saver'),
                                   ('notify', 'ip+power-saver')):
                        for transition, reply in (
                                (f'{change}+after-probe-sample', 'readable'),
                                (change, 'reply-eof')):
                            with self.subTest(mode=mode, first=first, profile=profile,
                                              prefix=prefix, reply=reply):
                                targets, state = self._run_profile_events(
                                    'balanced', *prefix, saver, transition,
                                    f'{reply}+{signals}', 'exit', profile, source=start, mode=mode)
                                self.assertEqual(targets, ['power-saver'])
                                self.assertEqual(state['restore'], profile)

    def test_f01_completed_get_supersedes_older_saver_confirmation(self):
        for mode, start in (('battery', 'adapter'), ('adapter', 'battery')):
            for first, second in (('notify-', 'notify-legacy-'), ('notify-legacy-', 'notify-')):
                saver, alias = first + 'power-saver', second + 'power-saver'
                for profile in ('balanced', 'performance'):
                    signals = f'{first}{profile}+{second}{profile}'
                    # A queued refresh starts before the first notification.
                    # Either reply can precede its notification. An older
                    # Saver notification must not undo a confirmed departure.
                    for sequence in (
                            (saver, profile, f'{alias}+{mode}'),
                            (saver, f'{profile}+{alias}', mode),
                            (saver, f'{profile}-eof', f'{alias}+{mode}+exit'),
                            (saver, f'{profile}+{alias}+{mode}'),
                            (saver, f'{profile}-eof', f'{alias}+{mode}', 'exit'),
                            (profile, saver, f'{alias}+{mode}'),
                            (f'{profile}-eof', saver, f'{alias}+{mode}+exit'),
                            (f'{profile}-eof', saver, 'exit', f'{alias}+{mode}'),
                            (f'{profile}+{saver}', f'{alias}+{mode}'),
                            (f'{profile}-eof+{saver}', f'{alias}+{mode}+exit')):
                        with self.subTest(mode=mode, profile=profile, sequence=sequence):
                            targets, state = self._run_profile_events(
                                'balanced', 'ip', 'nm+power-saver', *sequence,
                                signals, profile, profile, source=start, mode=mode)
                            if sequence[-1] in (mode, f'{alias}+{mode}'):
                                self.assertEqual(state['before_source']['profile'], profile)
                            self.assertEqual(targets, ['power-saver'])
                            self.assertEqual(state['restore'], profile)

                    # An earlier Get can also return Power Saver after the
                    # departure signal. It cannot restore the old confirmation.
                    for sequence in (('power-saver', mode), (mode, 'power-saver')):
                        with self.subTest(mode=mode, profile=profile, first=first, sequence=sequence):
                            targets, state = self._run_profile_events(
                                'balanced', 'ip', 'nm+power-saver', saver, f'{alias}+{signals}',
                                *sequence, profile, source=start, mode=mode)
                            self.assertEqual(targets, ['power-saver'])
                            self.assertEqual(state['restore'], profile)

    def test_f01_delayed_saver_entry_before_setter_keeps_restoration_target(self):
        for mode, start in (('battery', 'adapter'), ('adapter', 'battery')):
            for first, second in (('notify-', 'notify-legacy-'), ('notify-legacy-', 'notify-')):
                saver = f'{first}power-saver+{second}power-saver'
                for profile in ('balanced', 'performance'):
                    departure = f'{first}{profile}+{second}{profile}'
                    delayed = f'{saver}+{departure}'
                    for confirmed in ((profile, mode), (f'{profile}-eof', 'exit', mode)):
                        for sequence in (
                                (delayed, f'{saver}+ack', 'power-saver', 'power-saver'),
                                (delayed, f'sample-{profile}+{saver}+ack', 'reply-after-ack', 'power-saver'),
                                (delayed, f'sample-{profile}+ack', saver, 'reply-after-ack', 'power-saver'),
                                (delayed, f'sample-{profile}+{saver}', 'ack', 'reply-after-ack', 'power-saver'),
                                ('ack', 'power-saver', f'{delayed}+{saver}', 'power-saver')):
                            with self.subTest(mode=mode, confirmed=confirmed, sequence=sequence):
                                events = ('balanced', 'ip', 'nm+power-saver', *confirmed, *sequence)
                                targets, state = self._run_profile_events(
                                    *events, start, source=start, mode=mode)
                                self.assertEqual(state['before_source']['restore'], profile)
                                self.assertEqual(targets, ['power-saver', profile])
                                # A real manual return after confirmation
                                # relinquishes ownership, even if brief.
                                targets, state = self._run_profile_events(
                                    *events, f'{departure}+{saver}', 'power-saver', start,
                                    source=start, mode=mode)
                                self.assertEqual(targets, ['power-saver'])
                                self.assertIsNone(state['before_source']['restore'])

    def test_f01_get_after_first_setter_confirmation_can_cancel_restoration(self):
        saver = 'notify-power-saver+notify-legacy-power-saver'
        delayed = f'{saver}+notify-performance+notify-legacy-performance'
        for mode, start in (('battery', 'adapter'), ('adapter', 'battery')):
            # The first reply predates the switch. The second was requested
            # after either the acknowledgment or the matching notification.
            for sequence in (
                    ('ack', 'performance', saver, 'performance'),
                    (saver, 'performance', 'ack', 'performance'),
                    ('ack', 'performance', 'performance-eof', f'{saver}+exit'),
                    ('ack', 'performance', f'performance+{saver}'),
                    ('ack', 'power-saver', f'balanced+{saver}')):
                with self.subTest(mode=mode, sequence=sequence):
                    targets, state = self._run_profile_events(
                        'balanced', 'ip', 'nm+power-saver', 'performance', mode,
                        delayed, *sequence, 'power-saver',
                        start, source=start, mode=mode)
                    self.assertEqual(targets, ['power-saver'])
                    self.assertIsNone(state['before_source']['restore'])

    def test_f01_startup_saver_is_not_an_outstanding_notification(self):
        # Power Saver was already active when monitoring began. The first
        # Saver notification belongs to the setter. Do not miss the user's
        # subsequent departure and return in the same monitor batch.
        for mode, start in (('battery', 'adapter'), ('adapter', 'battery')):
            with self.subTest(mode=mode):
                targets, state = self._run_profile_events(
                    'power-saver', 'ip', 'performance', mode, 'ack', 'power-saver',
                    'notify-power-saver+notify-performance+notify-power-saver',
                    'power-saver', start, source=start, mode=mode)
                self.assertEqual(targets, ['power-saver'])
                self.assertIsNone(state['before_source']['restore'])

    def test_f01_delayed_alias_tie_ends_with_the_original_get(self):
        for mode, start in (('battery', 'adapter'), ('adapter', 'battery')):
            prefix = ('balanced', 'nm', 'power-saver', 'notify-power-saver',
                      f'notify-legacy-power-saver+{mode}')
            signals = 'notify-performance+notify-legacy-performance'
            # A post-source choice can have exactly the same observable
            # ordering as a delayed pre-source sample. The prior Get takes
            # precedence once. A later manual selection must still win.
            with self.subTest(mode=mode, case='reselection'):
                targets, state = self._run_profile_events(
                    *prefix, f'performance+{signals}', 'performance', 'ack',
                    'notify-power-saver+notify-legacy-power-saver+power-saver',
                    'power-saver', signals, 'performance', start, source=start, mode=mode)
                self.assertEqual(targets, ['power-saver'])
                self.assertEqual(state['profile'], 'performance')
                self.assertIsNone(state['restore'])
            for refresh in (('nm', 'power-saver'), ('ip', 'nm+power-saver')):
                for event in ('get-failed', 'get-timeout', start):
                    with self.subTest(mode=mode, refresh=refresh, case=event):
                        targets, state = self._run_profile_events(
                            'balanced', *refresh, 'notify-power-saver',
                            f'notify-legacy-power-saver+{mode}', event, f'performance+{signals}',
                            'performance', source=start, mode=mode)
                        self.assertEqual(targets, [])
                        self.assertEqual(state['profile'], 'performance')
                        self.assertIsNone(state['restore'])

    def test_f01_manual_selection_after_source_before_discovery_data(self):
        for mode, start in (('battery', 'adapter'), ('adapter', 'battery')):
            for profile in ('balanced', 'performance'):
                for sequence in (
                        ('notify-power-saver', f'notify-legacy-power-saver+{mode}',
                         f'notify-{profile}', profile),
                        ('ip', 'balanced-eof', f'notify-power-saver+{mode}', f'notify-{profile}+exit'),
                        ('ip', 'balanced-eof', 'notify-power-saver', mode, f'notify-{profile}+exit')):
                    with self.subTest(mode=mode, profile=profile, sequence=sequence):
                        targets, state = self._run_profile_events(
                            'balanced', *sequence, profile, source=start, mode=mode)
                        self.assertEqual(targets, [])
                        self.assertEqual(state['profile'], profile)
                        self.assertIsNone(state['restore'])

    def test_f01_confirmed_power_saver_at_source_retains_later_manual_choice(self):
        for mode, start in (('battery', 'adapter'), ('adapter', 'battery')):
            for first, second in (('notify-', 'notify-legacy-'), ('notify-legacy-', 'notify-')):
                for profile in ('balanced', 'performance'):
                    signals = f'{first}{profile}+{second}{profile}'
                    for sequence in (
                            (f'nm+{mode}', f'{profile}-eof', f'{signals}+exit'),
                            (f'nm+{mode}', f'{profile}-eof+{signals}', 'exit'),
                            (f'nm+{mode}', profile, signals),
                            ('ip', mode, f'{profile}-eof', f'{signals}+exit')):
                        with self.subTest(mode=mode, profile=profile, sequence=sequence):
                            targets, state = self._run_profile_events(
                                'power-saver', *sequence, profile, source=start, mode=mode)
                            self.assertEqual(targets, [])
                            self.assertEqual(state['profile'], profile)
                            self.assertIsNone(state['restore'])

    def test_f01_matching_saver_signal_after_get_preserves_confirmation_at_source(self):
        for mode, start in (('battery', 'adapter'), ('adapter', 'battery')):
            for first, second in (('notify-', 'notify-legacy-'), ('notify-legacy-', 'notify-')):
                saver, alias = first + 'power-saver', second + 'power-saver'
                for profile in ('balanced', 'performance'):
                    signals = f'{first}{profile}+{second}{profile}'
                    # The matching notifications can arrive before the
                    # network refresh exits. The user changes profile later.
                    for sequence in (
                            ('power-saver', f'{saver}+{alias}', mode),
                            ('power-saver', f'{saver}+{alias}+{mode}'),
                            ('power-saver', saver, f'{alias}+{mode}'),
                            ('power-saver-eof', f'{saver}+{alias}+exit', mode),
                            ('power-saver-eof', f'{saver}+{alias}+exit+{mode}'),
                            (f'power-saver-eof+{saver}', f'{alias}+exit+{mode}'),
                            ('ip+power-saver', 'power-saver-eof', saver, f'{alias}+exit+{mode}'),
                            ('ip+power-saver', 'power-saver-eof', f'{saver}+{alias}+exit+{mode}'),
                            (f'power-saver+{saver}+{alias}', mode),
                            (f'power-saver+{saver}', f'{alias}+{mode}')):
                        with self.subTest(mode=mode, profile=profile, sequence=sequence):
                            targets, state = self._run_profile_events(
                                'balanced', 'nm', *sequence, f'{profile}-eof',
                                f'{signals}+exit', profile, source=start, mode=mode)
                            self.assertEqual(targets, [])
                            self.assertEqual(state['profile'], profile)
                            self.assertIsNone(state['restore'])

    def test_f01_delayed_performance_alias_then_real_manual_reselection(self):
        for mode, start in (('battery', 'adapter'), ('adapter', 'battery')):
            for first, second in (('notify-', 'notify-legacy-'), ('notify-legacy-', 'notify-')):
                performance, alias = first + 'performance', second + 'performance'
                saver = first + 'power-saver+' + second + 'power-saver'
                for signals in (f'{performance}+{alias}', f'{alias}+{performance}',
                                f'{saver}+{performance}+{alias}'):
                    with self.subTest(mode=mode, first=first, signals=signals):
                        targets, state = self._run_profile_events(
                            'balanced', performance, f'{alias}+power-saver-eof+{mode}',
                            f'{signals}+exit', 'performance', source=start, mode=mode)
                        self.assertEqual(targets, [])
                        self.assertEqual(state['profile'], 'performance')
                        self.assertIsNone(state['restore'])

    def test_f01_newer_power_saver_at_source_change_preserves_manual_performance(self):
        for mode, start in (('battery', 'adapter'), ('adapter', 'battery')):
            for sequence in (
                    (f'power-saver-eof+{mode}', 'notify-performance+exit'),
                    (f'{mode}+late-power-saver-eof', 'notify-performance+exit'),
                    (mode, 'power-saver-eof', 'notify-performance+exit'),
                    (f'{mode}+power-saver-eof', 'exit+notify-performance'),
                    (f'power-saver-eof+{mode}', 'exit', 'notify-performance'),
                    (f'power-saver-eof+{mode}', 'notify-performance', 'exit'),
                    (f'power-saver+{mode}', 'notify-performance')):
                with self.subTest(mode=mode, sequence=sequence):
                    targets, state = self._run_profile_events(
                        'balanced', 'notify-performance', *sequence, 'performance',
                        source=start, mode=mode)
                    self.assertEqual(targets, [])
                    self.assertIsNone(state['restore'])
                    self.assertEqual(state['profile'], 'performance')

    def test_f01_power_saver_notification_at_unplug_then_user_override(self):
        for sequence in (
                ('notify-power-saver+battery+power-saver-eof', 'exit', 'notify-performance', 'performance'),
                ('notify-power-saver', 'battery+power-saver-eof', 'exit', 'notify-performance', 'performance'),
                ('power-saver-eof', 'notify-power-saver+battery', 'exit', 'notify-performance', 'performance'),
                ('notify-power-saver+battery', 'notify-performance', 'power-saver')):
            with self.subTest(sequence=sequence):
                targets, state = self._run_profile_events(
                    'balanced', 'ip', *sequence, 'performance', source='adapter')
                self.assertEqual(targets, [])
                self.assertEqual(state['profile'], 'performance')
                self.assertIsNone(state['restore'])

    def test_f01_already_satisfied_battery_transition_respects_newer_override(self):
        targets, state = self._run_profile_events(
            'adapter', 'power-saver', 'notify', 'battery', 'notify', 'power-saver', 'performance')
        self.assertEqual(targets, [])
        self.assertEqual(state['profile'], 'performance')
        self.assertIsNone(state['restore'])

    def test_f01_simultaneous_adapter_and_suspend_precede_battery_resume(self):
        targets, state = self._run_profile_events(
            'balanced', 'ack', 'power-saver', 'notify', 'performance',
            'notify', 'adapter+sleep', 'battery', 'resume', 'performance')
        self.assertEqual(targets, ['power-saver', 'power-saver'])
        self.assertEqual(state['restore'], 'performance')

    def test_f02_completed_discovery_before_batched_suspend_resume(self):
        targets, state = self._run_profile_events(
            'balanced', 'ack', 'power-saver', 'notify',
            'performance-eof', 'exit+sleep+resume', 'power-saver', 'adapter')
        self.assertEqual(targets, ['power-saver'])
        self.assertIsNone(state['restore'])

    def test_f01_deferred_adapter_transition_and_battery_resume(self):
        targets, state = self._run_profile_events(
            'balanced', 'ack', 'power-saver', 'notify', 'performance',
            'notify', 'adapter', 'sleep', 'battery', 'resume', 'performance')
        self.assertEqual(targets, ['power-saver', 'power-saver'])
        self.assertEqual(state['restore'], 'performance')

    def test_f02_completed_discovery_preempted_by_sleep(self):
        targets, state = self._run_profile_events(
            'balanced', 'ack', 'power-saver', 'notify',
            'performance-eof', 'exit+sleep', 'adapter', 'resume', 'power-saver')
        self.assertEqual(targets, ['power-saver'])
        self.assertIsNone(state['restore'])

    def test_f02_observed_success_and_override_before_setter_exit_survive_suspend(self):
        targets, state = self._run_profile_events(
            'balanced', 'notify', 'power-saver', 'notify', 'balanced', 'sleep', 'resume', 'balanced')
        self.assertEqual(targets, ['power-saver'])
        self.assertIsNone(state['restore'])
        self.assertEqual(state['profile'], 'balanced')

    def test_f02_restore_can_be_interrupted_twice(self):
        targets, state = self._run_profile_events(
            'balanced', 'ack', 'power-saver', 'adapter',
            'sleep', 'resume', 'power-saver', 'sleep', 'resume', 'power-saver')
        self.assertEqual(targets, ['power-saver', 'balanced', 'balanced', 'balanced'])
        self.assertEqual(state['source'], 'adapter')

    def test_f01_ac_restoration_deferred_while_profile_discovery_pending(self):
        # F-01: low_power_mode=battery switched balanced -> power-saver (confirmed).
        # User picks 'performance' in KDE (PropertiesChanged starts async discovery);
        # AC is connected BEFORE discovery finishes -> MUST defer scheduler and NOT
        # submit stale 'balanced' over 'performance'!
        baselines_path = self.base / 'run_f01' / 'baselines.json'
        status_path = self.base / 'run_f01' / 'status.json'
        mon, w_mon, _cm, _ = self._make_live_mon()
        ev_sock = types.SimpleNamespace(close=lambda: None)
        cur_src = ['battery']

        p_init, _, _, _ = self._make_pipe_proc(b's "balanced"\n', rc=0)
        p_set_ps, _, _, _ = self._make_pipe_proc(b'', rc=0)
        p_conf_ps, _, _, _ = self._make_pipe_proc(b's "power-saver"\n', rc=0)
        p_kde_perf, w_kde_perf, close_kde_perf, st_kde_perf = self._make_pipe_proc(hold_open=True)
        get_procs = [p_init, p_conf_ps, p_kde_perf]
        set_targets = []

        def popen_f01(args, **kwargs):
            if 'set-property' in args:
                set_targets.append(args[-1])
                return p_set_ps
            return get_procs.pop(0)

        props_changed = b'{"type":"signal","interface":"org.freedesktop.DBus.Properties","member":"PropertiesChanged"}\n'
        now = [100.0]
        signals = {}
        phase = [0]
        obs = {}

        def fake_select(watched, _w, _x, timeout):
            phase[0] += 1
            if phase[0] == 1:
                return [p_init.stdout], [], []
            if phase[0] == 2:
                return [p_set_ps.stdout], [], []
            if phase[0] == 3:
                return [p_conf_ps.stdout], [], []
            if phase[0] == 4:
                # Confirmed power-saver on battery; KDE changes to performance!
                os.write(w_mon, props_changed)
                return [mon.stdout], [], []
            if phase[0] == 5:
                # Discovery p_kde_perf is in flight -> AC connected BEFORE it finishes!
                self.assertIn(p_kde_perf.stdout, watched)
                cur_src[0] = 'adapter'
                return [ev_sock], [], []
            if phase[0] == 6:
                # MUST NOT have submitted 'balanced' while p_kde_perf is still pending!
                obs['sets_while_pending'] = list(set_targets)
                self.assertIn(p_kde_perf.stdout, watched)
                os.write(w_kde_perf, b's "performance"\n')
                close_kde_perf()
                st_kde_perf['rc'] = 0
                return [p_kde_perf.stdout], [], []
            obs['sets_after_perf'] = list(set_targets)
            obs['status_after_perf'] = json.loads(status_path.read_text())
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(baselines_path)), \
             mock.patch.object(pm, 'STATUS', str(status_path)), \
             mock.patch.object(pm, 'load_config', lambda: {'low_power_mode': 'battery'}), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: []), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: ev_sock), \
             mock.patch.object(pm, 'drain_uevents_all', lambda _s: (True, False, False)), \
             mock.patch.object(pm, 'power_source', lambda: cur_src[0]), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.subprocess, 'Popen', side_effect=popen_f01), \
             mock.patch.object(pm.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select):
            pm.main()

        self.assertEqual(obs['sets_while_pending'], ['power-saver'])
        self.assertEqual(obs['sets_after_perf'], ['power-saver'])
        self.assertEqual(obs['status_after_perf']['profile'], 'performance')
        self.assertIsNone(obs['status_after_perf']['restore'])

        # Positive path: if pending discovery instead returns 'power-saver',
        # AC restoration ('balanced') IS submitted immediately once discovery completes!
        mon2, w_mon2, _cm2, _ = self._make_live_mon()
        cur_src2 = ['battery']
        p2_init, _, _, _ = self._make_pipe_proc(b's "balanced"\n', rc=0)
        p2_set1, _, _, _ = self._make_pipe_proc(b'', rc=0)
        p2_conf, _, _, _ = self._make_pipe_proc(b's "power-saver"\n', rc=0)
        p2_same, w2_same, close2_same, st2_same = self._make_pipe_proc(hold_open=True)
        p2_set2, _, _, _ = self._make_pipe_proc(b'', rc=0)
        p2_after, _, _, _ = self._make_pipe_proc(b's "balanced"\n', rc=0)
        get2 = [p2_init, p2_conf, p2_same, p2_after]
        set2_procs = [p2_set1, p2_set2]
        sets2 = []

        def popen_f01b(args, **kwargs):
            if 'set-property' in args:
                sets2.append(args[-1])
                return set2_procs.pop(0)
            return get2.pop(0)

        signals2 = {}
        phase2 = [0]

        def fake_select2(watched, _w, _x, timeout):
            phase2[0] += 1
            if phase2[0] == 1: return [p2_init.stdout], [], []
            if phase2[0] == 2: return [p2_set1.stdout], [], []
            if phase2[0] == 3: return [p2_conf.stdout], [], []
            if phase2[0] == 4:
                os.write(w_mon2, props_changed)
                return [mon2.stdout], [], []
            if phase2[0] == 5:
                cur_src2[0] = 'adapter'
                return [ev_sock], [], []
            if phase2[0] == 6:
                self.assertEqual(sets2, ['power-saver'])
                os.write(w2_same, b's "power-saver"\n')
                close2_same()
                st2_same['rc'] = 0
                return [p2_same.stdout], [], []
            if phase2[0] == 7:
                return [p2_set2.stdout], [], []
            if phase2[0] == 8:
                return [p2_after.stdout], [], []
            signals2[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(self.base / 'run_f01b' / 'b.json')), \
             mock.patch.object(pm, 'STATUS', str(self.base / 'run_f01b' / 's.json')), \
             mock.patch.object(pm, 'load_config', lambda: {'low_power_mode': 'battery'}), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: []), \
             mock.patch.object(pm, 'monitor', lambda **_: mon2), \
             mock.patch.object(pm, 'uevents', lambda: ev_sock), \
             mock.patch.object(pm, 'drain_uevents_all', lambda _s: (True, False, False)), \
             mock.patch.object(pm, 'power_source', lambda: cur_src2[0]), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.subprocess, 'Popen', side_effect=popen_f01b), \
             mock.patch.object(pm.signal, 'signal', signals2.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select2):
            pm.main()

        self.assertEqual(sets2, ['power-saver', 'balanced'])

    def test_f02_suspend_preserves_exited_zero_profile_setter(self):
        self._suspend_during_profile_set(exited=True)

    def test_f02_suspend_preserves_ambiguous_inflight_profile_setter(self):
        self._suspend_during_profile_set(exited=False)

    def _suspend_during_profile_set(self, exited):
        sleep_true = (
            b'{"type":"signal","interface":"org.freedesktop.login1.Manager",'
            b'"member":"PrepareForSleep","payload":{"type":"b","data":[true]}}\n'
        )
        sleep_false = (
            b'{"type":"signal","interface":"org.freedesktop.login1.Manager",'
            b'"member":"PrepareForSleep","payload":{"type":"b","data":[false]}}\n'
        )

        class SimpleInh:
            active = False
            def acquire(self):
                self.active = True
                return True
            def release(self):
                self.active = False

        # A cluster enables the production logind subscription. Verify that
        # restoring CPUs takes priority both before and after setter exit.
        cpu_root, param, debugfs = self._make_cluster_fixture('f02a')
        cleg = pm.ClusterLeg(1, [6, 7], {'balanced': 'offline', 'power-saver': 'offline'},
                             cpu_root=str(cpu_root), param_path=str(param), debugfs_path=str(debugfs))
        mon, w_mon, _cm, _ = self._make_live_mon()
        cur_src = ['battery']
        p_sq, _, _, _ = self._make_pipe_proc(b'b false\n', rc=0)
        p_init, _, _, _ = self._make_pipe_proc(b's "balanced"\n', rc=0)
        p_set1, _w_set1, close_set1, st_set1 = self._make_pipe_proc(hold_open=True)
        p_res_prof, _, _, _ = self._make_pipe_proc(b's "power-saver"\n', rc=0)
        p_set2, _, _, _ = self._make_pipe_proc(b'', rc=0)
        p_final_prof, _, _, _ = self._make_pipe_proc(b's "balanced"\n', rc=0)

        sq_q = [p_sq]
        get_q = [p_init, p_res_prof, p_final_prof]
        set_q = [p_set1, p_set2]
        set_targets = []

        def popen_a(args, **kwargs):
            if 'set-property' in args:
                set_targets.append(args[-1])
                return set_q.pop(0)
            if args[-1] == 'PreparingForSleep':
                return sq_q.pop(0)
            return get_q.pop(0)

        signals = {}
        phase = [0]
        obs = {}

        def fake_select_a(watched, _w, _x, timeout):
            phase[0] += 1
            if phase[0] == 1:
                return [p_sq.stdout, p_init.stdout], [], []
            if phase[0] == 2:
                # CPUs are offline and p_set1 (balanced -> power-saver) is active!
                self.assertIn(p_set1.stdout, watched)
                self.assertEqual((cpu_root / 'cpu6' / 'online').read_text().strip(), '0')
                ready = [mon.stdout]
                if exited:
                    close_set1()
                    st_set1['rc'] = 0
                    ready.append(p_set1.stdout)
                os.write(w_mon, sleep_true)
                return ready, [], []
            if phase[0] == 3:
                # CPUs MUST ALREADY be restored online! Resume on AC now!
                obs['cpu6_during_sleep'] = (cpu_root / 'cpu6' / 'online').read_text().strip()
                obs['set1_killed'] = st_set1['killed']
                cur_src[0] = 'adapter'
                os.write(w_mon, sleep_false)
                return [mon.stdout], [], []
            if phase[0] == 4:
                return [p_res_prof.stdout], [], []
            if phase[0] == 5:
                return [p_set2.stdout], [], []
            if phase[0] == 6:
                return [p_final_prof.stdout], [], []
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(self.base / 'f02a' / 'b.json')), \
             mock.patch.object(pm, 'STATUS', str(self.base / 'f02a' / 's.json')), \
             mock.patch.object(pm, 'load_config', lambda: {'low_power_mode': 'battery'}), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [cleg]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: None), \
             mock.patch.object(pm, 'SleepInhibitor', SimpleInh), \
             mock.patch.object(pm, 'power_source', lambda: cur_src[0]), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.subprocess, 'Popen', side_effect=popen_a), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select_a):
            pm.main()

        self.assertEqual(obs['cpu6_during_sleep'], '1')
        self.assertEqual(obs['set1_killed'], not exited)
        self.assertEqual(set_targets, ['power-saver', 'balanced'])

    def test_f02_ambiguous_setter_retries_only_for_unchanged_profile(self):
        for profile, expected in [('balanced', 'power-saver'), ('performance', None)]:
            with self.subTest(profile=profile):
                sched = pm.Scheduler('battery')
                target = sched.update('battery', 'balanced', discovery_gen=1)
                sched.mark_submitted(target, 1, None, None)
                sched.on_suspend(ambiguous=True, gen=2)
                self.assertIsNone(sched.update('battery', 'balanced', discovery_gen=2))
                self.assertEqual(sched.update('battery', profile, discovery_gen=3), expected)
                if profile == 'performance':
                    self.assertIsNone(sched.previous)

    def test_f03_rapid_profile_reversal_during_wifi_setter_invalidates_completed_key(self):
        self._wifi_reversal('set')

    def test_f03_nm_rescan_cancelled_before_setter(self):
        for step in ('nmcli', 'get'):
            with self.subTest(step=step):
                self._wifi_reversal(step)

    def _wifi_reversal(self, step):
        # F-03: Balanced on battery sets Wi-Fi PS 'on' (_completed_key=('balanced','battery')).
        # Performance launches 'iw set power_save off' (succeeds on HW), then user rapidly
        # switches back to Balanced before completion is consumed -> stale _completed_key
        # MUST be invalidated so Balanced reconciles against live 'off' and sets 'on'!
        net_root = self.base / step / 'net_f03'
        drv = self.base / step / 'drv_f03' / 'brcmfmac'
        drv.mkdir(parents=True)
        wdev = net_root / 'wlan0' / 'device'
        wdev.mkdir(parents=True)
        (net_root / 'wlan0' / 'wireless').mkdir()
        (wdev / 'driver').symlink_to(drv)

        mon, w_mon, _cm, _ = self._make_live_mon()
        ev_sock = types.SimpleNamespace(close=lambda: None)
        wleg = pm.WifiPowersaveLeg(
            {'power-saver': 'on', 'balanced.battery': 'on', 'performance': 'off'},
            net_root=str(net_root), iw_available=True,
        )
        hw_ps = ['off']
        cur_prof = ['balanced']
        iw_sets = []
        held_proc = [None]
        now = [100.0]
        nm_activation = json.dumps({
            'type': 'signal', 'interface': pm.NM_DEVICE_IFACE,
            'member': 'StateChanged', 'payload': {'type': 'uuu', 'data': [100, 70, 0]},
        }).encode() + b'\n'

        def popen_f03(args, **kwargs):
            if args[:4] == ['busctl', '--system', 'get-property', pm.PPD[0][0]]:
                return self._make_pipe_proc(f's "{cur_prof[0]}"\n'.encode(), rc=0)[0]
            if args[:3] == ['iw', 'dev', 'wlan0'] and args[3] == 'info':
                return self._make_pipe_proc(b'Interface wlan0\n\ttype managed\n', rc=0)[0]
            if cur_prof[0] == 'performance' and step != 'set' and (
                args[0] == step or args[3] == step
            ):
                held_proc[0] = self._make_pipe_proc(hold_open=True)[0]
                return held_proc[0]
            if args[0] == 'nmcli':
                return self._make_pipe_proc(b'\n', rc=0)[0]
            if args == ['iw', 'dev', 'wlan0', 'get', 'power_save']:
                return self._make_pipe_proc(f'Power save: {hw_ps[0]}\n'.encode(), rc=0)[0]
            if args[:5] == ['iw', 'dev', 'wlan0', 'set', 'power_save']:
                val = args[5]
                iw_sets.append(val)
                hw_ps[0] = val  # hardware mutation already took effect!
                if step == 'set' and len(iw_sets) == 2:
                    # Hold the 'off' setter open while user reverses back to 'balanced'!
                    p, _w, _c, _st = self._make_pipe_proc(hold_open=True)
                    held_proc[0] = p
                    return p
                return self._make_pipe_proc(b'', rc=0)[0]
            raise AssertionError(f'unexpected Popen: {args}')

        props_changed = b'{"type":"signal","interface":"org.freedesktop.DBus.Properties","member":"PropertiesChanged"}\n'
        signals = {}
        stage = [0]
        obs = {}

        def fake_select(watched, _w, _x, timeout):
            obs['ticks'] = obs.get('ticks', 0) + 1
            self.assertLess(obs['ticks'], 32)
            # Step 1: let Balanced complete setting Wi-Fi PS -> 'on'.
            procs_ready = [w for w in watched if w not in (mon.stdout, ev_sock) and not isinstance(w, int)]
            if stage[0] == 0:
                if procs_ready:
                    return procs_ready, [], []
                # Balanced completed! HW is 'on' and _completed_key == ('balanced', 'battery').
                self.assertEqual(hw_ps[0], 'on')
                self.assertEqual(wleg._completed_key, ('balanced', 'battery'))
                if step != 'set':
                    # NetworkManager changed the radio while reconnecting.
                    hw_ps[0] = 'off'
                    stage[0] = -1
                    os.write(w_mon, nm_activation)
                    return [mon.stdout], [], []
            if stage[0] == -1 and procs_ready:
                return procs_ready, [], []
            if stage[0] in (0, -1):
                stage[0] = 1
                cur_prof[0] = 'performance'
                os.write(w_mon, props_changed)
                return [mon.stdout], [], []
            if stage[0] == 1:
                if held_proc[0] is not None and held_proc[0].stdout in watched:
                    # The interrupted scan may still be reading NetworkManager
                    # or iw state, or it may have reached the setter.
                    self.assertEqual(hw_ps[0], 'off')
                    self.assertIsNone(wleg._completed_key)
                    stage[0] = 2
                    cur_prof[0] = 'balanced'
                    os.write(w_mon, props_changed)
                    return [mon.stdout], [], []
                if not procs_ready:
                    self.assertEqual(timeout, 2.0)
                    now[0] += timeout
                return procs_ready, [], []
            # Stage 2: let reversed Balanced reconcile complete!
            if procs_ready:
                return procs_ready, [], []
            obs['hw_ps_final'] = hw_ps[0]
            obs['iw_sets'] = list(iw_sets)
            obs['completed_key'] = wleg._completed_key
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(self.base / 'f03' / 'b.json')), \
             mock.patch.object(pm, 'STATUS', str(self.base / 'f03' / 's.json')), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [wleg]), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: ev_sock), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.subprocess, 'Popen', side_effect=popen_f03), \
             mock.patch.object(pm.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select):
            pm.main()

        self.assertEqual(obs['iw_sets'], ['on', 'off', 'on'] if step == 'set' else ['on', 'on'])
        self.assertEqual(obs['hw_ps_final'], 'on')
        self.assertEqual(obs['completed_key'], ('balanced', 'battery'))

    def test_f04_baseline_persistence_outage_does_not_exhaust_wifi_retries(self):
        # F-04: Temporary save_baselines() outage when wlan0 baseline is first
        # captured lasts 16 seconds (> 3 retry cycles). Restore-only ticks MUST
        # NOT burn Wi-Fi retry budget while unowned; once persistence recovers at
        # t=16s, daemon immediately reconciles Wi-Fi and sets power_save on!
        net_root = self.base / 'net_f04'
        drv = self.base / 'drv_f04' / 'brcmfmac'
        drv.mkdir(parents=True)
        wdev = net_root / 'wlan0' / 'device'
        wdev.mkdir(parents=True)
        (net_root / 'wlan0' / 'wireless').mkdir()
        (wdev / 'driver').symlink_to(drv)

        mon, _wm, _cm, _ = self._make_live_mon()
        ev_sock = types.SimpleNamespace(close=lambda: None)
        wleg = pm.WifiPowersaveLeg({'power-saver': 'on'}, net_root=str(net_root), iw_available=True)

        real_save = pm.save_baselines
        allow_save = [True]
        save_calls = [0]

        def flaky_save(legs_arg, *a, **k):
            save_calls[0] += 1
            if not allow_save[0]:
                return False
            # Allow initial empty-baseline save at startup, then fail when wlan0
            # baseline is captured until t >= 116.0!
            if any(k2.startswith('wifi_ps:') for leg in legs_arg for k2 in leg.baselines()):
                if now[0] < 116.0:
                    allow_save[0] = False
                    return False
            return real_save(legs_arg, *a, **k)

        hw_ps = ['off']
        iw_cmds = []

        def popen_f04(args, **kwargs):
            iw_cmds.append(list(args))
            if args[:4] == ['iw', 'dev', 'wlan0', 'info']:
                return self._make_pipe_proc(b'Interface wlan0\n\ttype managed\n', rc=0)[0]
            if args[0] == 'nmcli':
                return self._make_pipe_proc(b'\n', rc=0)[0]
            if args == ['iw', 'dev', 'wlan0', 'get', 'power_save']:
                return self._make_pipe_proc(f'Power save: {hw_ps[0]}\n'.encode(), rc=0)[0]
            if args[:5] == ['iw', 'dev', 'wlan0', 'set', 'power_save']:
                hw_ps[0] = args[5]
                return self._make_pipe_proc(b'', rc=0)[0]
            raise AssertionError(f'unexpected Popen: {args}')

        now = [100.0]
        signals = {}
        obs = {}

        def fake_select(watched, _w, _x, timeout):
            procs_ready = [w for w in watched if w not in (mon.stdout, ev_sock) and not isinstance(w, int)]
            if procs_ready:
                return procs_ready, [], []
            if now[0] < 116.0:
                # During 16s persistence outage: persist_retry_at MUST stay armed,
                # and ZERO extra Wi-Fi scans should spawn while persistence is broken!
                self.assertIsNotNone(timeout)
                now[0] += timeout
                if now[0] >= 116.0:
                    obs['cmds_during_outage'] = len(iw_cmds)
                    allow_save[0] = True
                return [], [], []
            # After recovery and Wi-Fi completion: HW MUST be 'on' and idle!
            obs['hw_ps_after_recovery'] = hw_ps[0]
            obs['needs_retry_after_recovery'] = wleg._needs_retry
            obs['timeout_after_recovery'] = timeout
            signals[signal.SIGTERM](signal.SIGTERM, None)
            return [], [], []

        with mock.patch.object(pm, 'BASELINES', str(self.base / 'f04' / 'b.json')), \
             mock.patch.object(pm, 'STATUS', str(self.base / 'f04' / 's.json')), \
             mock.patch.object(pm, 'load_config', dict), \
             mock.patch.object(pm, 'legs_from_config', lambda _c: [wleg]), \
             mock.patch.object(pm, 'save_baselines', side_effect=flaky_save), \
             mock.patch.object(pm, 'monitor', lambda **_: mon), \
             mock.patch.object(pm, 'uevents', lambda: ev_sock), \
             mock.patch.object(pm, 'power_source', lambda: 'battery'), \
             mock.patch.object(pm, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pm, 'daemon_drives_class', lambda: False), \
             mock.patch.object(pm, 'log', lambda *_: None), \
             mock.patch.object(pm.subprocess, 'Popen', side_effect=popen_f04), \
             mock.patch.object(pm.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pm.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pm.select, 'select', fake_select):
            pm.main()

        # Only the initial 3 discovery commands (info, nmcli, get) ran during the
        # entire 16-second outage; once persistence recovered, Wi-Fi applied 'on'!
        self.assertEqual(obs['cmds_during_outage'], 3)
        self.assertEqual(obs['hw_ps_after_recovery'], 'on')
        self.assertFalse(obs['needs_retry_after_recovery'])
        self.assertIsNone(obs['timeout_after_recovery'])


if __name__ == '__main__':
    unittest.main()
