import errno
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
loader = importlib.machinery.SourceFileLoader('power_budget', str(ROOT / 'power/aurora-power-budget'))
spec = importlib.util.spec_from_loader('power_budget', loader)
pb = importlib.util.module_from_spec(spec)
loader.exec_module(pb)

# Two clusters shaped like a small/large pair; microwatts per CPU per operating point.
E_OPPS = {600000: 26000, 1284000: 88000, 2424000: 351000}
P_OPPS = {660000: 133000, 1704000: 441000, 2400000: 855000, 3204000: 2159000}


def be(value, width):
    return value.to_bytes(width, 'big')


class FakeSystem:
    def __init__(self, base, missing_microwatt=False):
        self.dt = base / 'dt'
        self.sys = base / 'sys'
        for phandle, (table, cpus) in enumerate(((E_OPPS, (0, 1)), (P_OPPS, (2, 3))), start=7):
            node = self.dt / ('opp-table-%d' % phandle)
            node.mkdir(parents=True)
            (node / 'phandle').write_bytes(be(phandle, 4))
            for i, (khz, uw) in enumerate(sorted(table.items())):
                opp = node / ('opp%02d' % i)
                opp.mkdir()
                (opp / 'opp-hz').write_bytes(be(khz * 1000, 8))
                if not missing_microwatt:
                    (opp / 'opp-microwatt').write_bytes(be(uw, 4))
            policy = self.sys / 'cpufreq' / ('policy%d' % cpus[0])
            policy.mkdir(parents=True)
            (policy / 'related_cpus').write_text(' '.join(map(str, cpus)) + '\n')
            (policy / 'cpuinfo_min_freq').write_text('%d\n' % min(table))
            (policy / 'cpuinfo_max_freq').write_text('%d\n' % max(table))
            (policy / 'scaling_max_freq').write_text('%d\n' % max(table))
            (policy / 'scaling_cur_freq').write_text('%d\n' % max(table))
            for cpu in cpus:
                (self.sys / ('cpu%d' % cpu)).mkdir(parents=True, exist_ok=True)
                (self.sys / ('cpu%d' % cpu) / 'cpu_capacity').write_text('%d\n' % (571 if phandle == 7 else 1024))
                of_node = self.sys / ('cpu%d' % cpu) / 'of_node'
                of_node.mkdir(parents=True)
                (of_node / 'operating-points-v2').write_bytes(be(phandle, 4))


class PowerBudgetTests(unittest.TestCase):
    def test_energy_model_comes_from_the_device_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeSystem(Path(tmp))
            cl = pb.clusters(str(fake.sys), str(fake.dt))
            self.assertEqual([c.cpus for c in cl], [[0, 1], [2, 3]])
            self.assertEqual(cl[1].opps[-1], (3204000, 2159.0))
            self.assertEqual(cl[0].power(1000000), 88.0)

    def test_no_energy_model_means_no_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeSystem(Path(tmp), missing_microwatt=True)
            self.assertIsNone(pb.clusters(str(fake.sys), str(fake.dt)))

    def test_budget_policy_fraction_and_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeSystem(Path(tmp))
            cl = pb.clusters(str(fake.sys), str(fake.dt))
            # 0.45 x fmax, interpolated: E 1090.8 MHz between 600 and 1284, P 1441.8 MHz between 660 and 1704.
            e = 26 + (88 - 26) * (1090800 - 600000) / (1284000 - 600000)
            p = 133 + (441 - 133) * (1441800 - 660000) / (1704000 - 660000)
            self.assertAlmostEqual(pb.budget_mw(cl, {}), 2 * e + 2 * p)
            self.assertEqual(pb.budget_mw(cl, {'budget_mw': '1500'}), 1500)
            # Below the table the lowest point's power is used.
            self.assertEqual(pb.budget_mw(cl, {'fraction': '0.2'}), 2 * 26 + 2 * 133)

    def test_ceiling_holds_only_the_biggest_cores(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeSystem(Path(tmp))
            cl = pb.clusters(str(fake.sys), str(fake.dt))
            # 0.64 x 3204 MHz = 2050 MHz: the highest P point at or below it is 1704 MHz.
            self.assertEqual(pb.ceilings(cl, {}), [2424000, 1704000])
            self.assertEqual(pb.ceilings(cl, {'ceiling': '1'}), [2424000, 3204000])

    def test_budget_goes_to_the_cheapest_capacity_first(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeSystem(Path(tmp))
            e, p = pb.clusters(str(fake.sys), str(fake.dt))
            self.assertEqual((e.capacity, p.capacity), (571, 1024))
            # Both clusters fully busy: the E cluster keeps its top point, P gives way.
            self.assertEqual(pb.allocate(2 * 351 + 2 * 441, [(e, 2, e.fmax), (p, 2, p.fmax)]), [2424000, 1704000])
            # Nothing affordable above the floor: both stay at their lowest point.
            self.assertEqual(pb.allocate(10, [(e, 2, e.fmax), (p, 2, p.fmax)]), [600000, 660000])
            # A cluster is never raised past what it asks for.
            self.assertEqual(pb.allocate(10000, [(e, 2, 1284000), (p, 2, p.fmax)]), [1284000, 3204000])

    def test_an_idle_cluster_keeps_headroom_for_a_burst(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeSystem(Path(tmp))
            e, p = pb.clusters(str(fake.sys), str(fake.dt))
            # P busy and over budget; idle E gets what one CPU can afford from the rest.
            self.assertEqual(pb.allocate(2 * 441 + 351, [(e, 0.0, e.fmin), (p, 2, p.fmax)]), [2424000, 1704000])

    def test_config_parser_ignores_comments(self):
        with tempfile.TemporaryDirectory() as tmp:
            conf = Path(tmp) / 'power-budget.conf'
            conf.write_text('# comment\nbudget_mw = 2500  # watts x1000\nnoise\n')
            self.assertEqual(pb.load_config(str(conf)), {'budget_mw': '2500'})


def handler(root, dev='platform-profile-0', name='apple-clpc',
            choices='low-power balanced performance', profile='balanced'):
    d = Path(root) / dev
    d.mkdir(parents=True)
    (d / 'name').write_text(name + '\n')
    (d / 'choices').write_text(choices + '\n')
    (d / 'profile').write_text(profile + '\n')
    return d / 'profile'


def failing_writes(err):
    """open() for the module under test that refuses every write, as a kernel handler can."""
    real = open

    def fake(path, mode='r', *args, **kwargs):
        if 'w' in mode:
            raise OSError(err, os.strerror(err), path)
        return real(path, mode, *args, **kwargs)
    return fake


class CpuWrites:
    """os.open() and os.write() for the module under test: records cap writes, and refuses them on offline clusters."""

    def __init__(self, offline=()):
        self.offline, self.paths, self.written = set(offline), {}, []
        self.open, self.write = os.open, os.write

    def __enter__(self):
        self.patches = [mock.patch.object(pb.os, 'open', self.fake_open),
                        mock.patch.object(pb.os, 'write', self.fake_write)]
        for p in self.patches:
            p.start()
        return self

    def __exit__(self, *_):
        for p in self.patches:
            p.stop()

    def fake_open(self, path, flags, *args, **kwargs):
        if Path(path).parent.name in self.offline:     # sysfs refuses the write itself: leave the file alone
            flags &= ~os.O_TRUNC
        fd = self.open(path, flags, *args, **kwargs)
        self.paths[fd] = Path(path).parent.name
        return fd

    def fake_write(self, fd, data):
        name = self.paths.get(fd)
        if name in self.offline:
            raise OSError(errno.EBUSY, os.strerror(errno.EBUSY))
        self.written.append((name, data))
        return self.write(fd, data)


def counting_writes(writes):
    real = open

    def fake(path, mode='r', *args, **kwargs):
        if 'w' in mode:
            writes.append(path)
        return real(path, mode, *args, **kwargs)
    return fake


class KernelHandlerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.logged = []
        patcher = mock.patch.object(pb, 'log', self.logged.append)
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        self.tmp.cleanup()

    def test_only_named_handlers_count(self):
        self.assertEqual(pb.KernelHandlers(str(self.root / 'missing')).devices(), [])
        self.assertEqual(pb.KernelHandlers(str(self.root)).devices(), [])
        handler(self.root, 'platform-profile-0', name='thinkpad-acpi')
        self.assertEqual(pb.KernelHandlers(str(self.root)).devices(), [])
        handler(self.root, 'platform-profile-1')
        self.assertEqual(pb.KernelHandlers(str(self.root)).devices(),
                         [('platform-profile-1', 'apple-clpc', ['low-power', 'balanced', 'performance'])])

    def test_names_come_from_the_choices_file(self):
        apple = 'low-power balanced performance'.split()
        self.assertEqual([pb.platform_value(p, apple) for p in ('power-saver', 'balanced', 'performance')],
                         ['low-power', 'balanced', 'performance'])
        # power-profiles-daemon 0.30's fallback for power-saver.
        self.assertEqual(pb.platform_value('power-saver', ['cool', 'quiet', 'balanced']), 'quiet')
        self.assertIsNone(pb.platform_value('power-saver', ['cool', 'balanced']))
        self.assertIsNone(pb.platform_value('power-saver', ['balanced', 'performance']))
        # A Mac without High Power mode: balanced is the handler's fastest.
        self.assertEqual(pb.platform_value('performance', ['low-power', 'balanced']), 'balanced')
        self.assertIsNone(pb.platform_value('performance', ['low-power']))
        self.assertIsNone(pb.platform_value(None, apple))

    def test_each_profile_reaches_the_handler(self):
        profile = handler(self.root)
        kernel = pb.KernelHandlers(str(self.root))
        self.assertEqual(kernel.hand_over('power-saver'), ({'platform-profile-0': 'low-power'}, 'apple-clpc'))
        self.assertEqual(profile.read_text(), 'low-power')
        self.assertEqual(kernel.hand_over('performance'), ({'platform-profile-0': 'performance'}, None))
        self.assertEqual(profile.read_text(), 'performance')
        self.assertEqual(kernel.hand_over('balanced'), ({'platform-profile-0': 'balanced'}, None))
        self.assertEqual(profile.read_text(), 'balanced')

    def test_performance_lifts_the_ceiling_without_high_power_mode(self):
        profile = handler(self.root, choices='low-power balanced')
        kernel = pb.KernelHandlers(str(self.root))
        self.assertEqual(kernel.hand_over('power-saver'), ({'platform-profile-0': 'low-power'}, 'apple-clpc'))
        self.assertEqual(kernel.hand_over('performance'), ({'platform-profile-0': 'balanced'}, None))
        self.assertEqual(profile.read_text(), 'balanced')
        self.assertEqual(self.logged[-1], 'apple-clpc (platform-profile-0): balanced for performance')

    def test_a_handler_that_holds_the_value_is_not_written(self):
        # power-profiles-daemon writes the class before it announces the profile.
        handler(self.root, profile='low-power')
        writes = []
        with mock.patch.object(pb, 'open', counting_writes(writes), create=True):
            state, held = pb.KernelHandlers(str(self.root)).hand_over('power-saver')
        self.assertEqual((state, held, writes), ({'platform-profile-0': 'low-power'}, 'apple-clpc', []))

    def test_unknown_profile_leaves_the_handler_alone(self):
        profile = handler(self.root, profile='performance')
        kernel = pb.KernelHandlers(str(self.root))
        self.assertEqual(kernel.hand_over(None), ({}, None))
        self.assertEqual(kernel.hand_over('custom'), ({}, None))
        self.assertEqual(profile.read_text(), 'performance\n')

    def test_no_class_device_is_a_no_op(self):
        for root in (self.root / 'missing', self.root):
            self.assertEqual(pb.KernelHandlers(str(root)).hand_over('power-saver'), ({}, None))
        # So the CPU budget applies, as without a handler before.
        self.assertTrue(pb.cap_wanted('power-saver', None, True))

    def test_a_refused_write_leaves_power_saver_to_the_budget(self):
        handler(self.root)
        kernel = pb.KernelHandlers(str(self.root))
        with mock.patch.object(pb, 'open', failing_writes(errno.EOPNOTSUPP), create=True):
            self.assertEqual(kernel.hand_over('power-saver'), ({}, None))
            kernel.hand_over('power-saver')
        self.assertEqual(len([m for m in self.logged if 'cannot set low-power' in m]), 1)
        self.assertTrue(pb.cap_wanted('power-saver', None, True))

    def test_a_handler_without_a_power_saver_choice_does_not_hold_it(self):
        profile = handler(self.root, choices='balanced performance')
        state, held = pb.KernelHandlers(str(self.root)).hand_over('power-saver')
        self.assertEqual((state, held), ({'platform-profile-0': 'balanced'}, None))
        self.assertEqual(profile.read_text(), 'balanced\n')
        self.assertTrue(any('offers nothing for power-saver' in m for m in self.logged))

    def test_each_change_is_logged_once(self):
        handler(self.root)
        kernel = pb.KernelHandlers(str(self.root))
        for p in ('power-saver', 'power-saver', 'balanced', 'balanced', 'power-saver'):
            kernel.hand_over(p)
        self.assertEqual(self.logged, ['apple-clpc (platform-profile-0): low-power for power-saver',
                                       'apple-clpc (platform-profile-0): balanced for balanced',
                                       'apple-clpc (platform-profile-0): low-power for power-saver'])

    def test_stop_puts_balanced_back_where_this_daemon_set_the_handler(self):
        # tuned-ppd: this daemon is the class's only writer.
        profile = handler(self.root)
        kernel = pb.KernelHandlers(str(self.root))
        kernel.hand_over('power-saver')
        kernel.hand_over('power-saver')     # still ours on a repeat
        kernel.release()
        self.assertEqual(profile.read_text(), 'balanced')
        self.assertIn('apple-clpc (platform-profile-0): back to balanced at stop', self.logged)

    def test_stop_leaves_a_value_this_daemon_did_not_write(self):
        # power-profiles-daemon set it before announcing the profile.
        profile = handler(self.root, profile='low-power')
        kernel = pb.KernelHandlers(str(self.root))
        kernel.hand_over('power-saver')
        writes = []
        with mock.patch.object(pb, 'open', counting_writes(writes), create=True):
            kernel.release()
        self.assertEqual((profile.read_text(), writes), ('low-power\n', []))

    def test_stop_leaves_a_handler_someone_changed_since(self):
        profile = handler(self.root)
        kernel = pb.KernelHandlers(str(self.root))
        kernel.hand_over('power-saver')
        profile.write_text('performance\n')
        kernel.release()
        self.assertEqual(profile.read_text(), 'performance\n')

    def test_stop_after_balanced_writes_nothing(self):
        profile = handler(self.root, profile='performance')
        kernel = pb.KernelHandlers(str(self.root))
        kernel.hand_over('balanced')
        writes = []
        with mock.patch.object(pb, 'open', counting_writes(writes), create=True):
            kernel.release()
        self.assertEqual((profile.read_text(), writes), ('balanced', []))

    def test_who_caps(self):
        self.assertTrue(pb.cap_wanted('power-saver', None, True))
        self.assertFalse(pb.cap_wanted('power-saver', 'apple-clpc', True))
        self.assertFalse(pb.cap_wanted('power-saver', None, False))
        self.assertFalse(pb.cap_wanted('balanced', None, True))
        self.assertFalse(pb.cap_wanted(None, None, True))

    def test_idle_status(self):
        self.assertEqual(pb.idle_status('power-saver', 1234.4, {'platform-profile-0': 'low-power'}, 'apple-clpc'),
                         {'profile': 'power-saver', 'capping': False, 'budget_mw': 1234,
                          'kernel_profiles': {'platform-profile-0': 'low-power'},
                          'reason': 'kernel apple-clpc holds power-saver'})
        self.assertEqual(pb.idle_status('balanced', None, {}, None),
                         {'profile': 'balanced', 'capping': False, 'reason': 'no energy model'})

    def test_idle_status_gives_no_energy_model_reason_where_headroom_runs(self):
        for state, capping in (('idle', False), ('watching', False), ('capping', True)):
            self.assertEqual(pb.idle_status('balanced', None, {}, None, {'state': state}),
                             {'profile': 'balanced', 'capping': capping, 'gpu_headroom': {'state': state}})


class Done(Exception):
    pass


class MainLoopTests(unittest.TestCase):
    """main() against a fake class device, fake clusters and a fake busctl monitor."""

    def run_main(self, profiles, with_handler=True, with_model=True, refuse=None, headroom=None, script=None,
                 expect_done=True):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        fake = FakeSystem(base, missing_microwatt=not with_model)
        classes = base / 'class'
        classes.mkdir()
        profile = handler(classes) if with_handler else None
        seen, logged, status = [], [], []
        self.signals, self.at_exit = {}, []
        queue = list(profiles)
        r, w = os.pipe()
        # One busctl line per profile read after the first, and one more that ends the run.
        os.write(w, b'{}\n' * len(queue))
        os.close(w)
        mon = types.SimpleNamespace(stdout=os.fdopen(r, 'rb', buffering=0), wait=lambda: None)
        self.addCleanup(mon.stdout.close)

        def active_profile():
            if not queue:
                raise Done()
            p = queue.pop(0)
            if profile is not None:
                seen.append(profile.read_text().strip())
            return p

        real_clusters, real_handlers = pb.clusters, pb.KernelHandlers
        self.budget = pb.budget_mw(real_clusters(str(fake.sys), str(fake.dt)), {}) if with_model else None
        patches = [
            mock.patch.object(pb, 'clusters', lambda: real_clusters(str(fake.sys), str(fake.dt))),
            mock.patch.object(pb, 'KernelHandlers', lambda: real_handlers(str(classes))),
            mock.patch.object(pb, 'load_config', dict),
            mock.patch.object(pb, 'gpu_headroom', lambda conf: headroom),
            mock.patch.object(pb.atexit, 'register', self.at_exit.append),
            mock.patch.object(pb, 'active_profile', active_profile),
            mock.patch.object(pb, 'monitor', lambda: mon),
            mock.patch.object(pb, 'log', logged.append),
            mock.patch.object(pb, 'write_status', status.append),
            mock.patch.object(pb.signal, 'signal', self.signals.__setitem__),
            mock.patch.object(pb.signal, 'pause', mock.Mock(side_effect=Done)),
        ]
        if script is not None:
            steps = iter(script)

            def fake_select(fds, *_):
                # A callable runs before a timeout; None is a D-Bus line.
                action = next(steps, None)
                if action is None:
                    return fds, [], []
                action()
                return [], [], []
            patches.append(mock.patch.object(pb.select, 'select', fake_select))
        if refuse:
            patches.append(mock.patch.object(pb, 'open', failing_writes(refuse), create=True))
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        if expect_done:
            with self.assertRaises(Done):
                pb.main()
        else:
            pb.main()
        if profile is not None:
            seen.append(profile.read_text().strip())
        self.profile = profile
        return seen, logged, status

    def test_tuned_ppd_profiles_reach_the_handler_and_the_kernel_owns_power_saver(self):
        # seen: the handler's profile before each profile read, and at the end.
        seen, logged, status = self.run_main(['balanced', 'power-saver', 'performance', 'balanced'])
        self.assertEqual(seen, ['balanced', 'balanced', 'low-power', 'performance', 'balanced'])
        self.assertFalse(any('CPU budget' in m and 'active' in m for m in logged))
        self.assertIn({'profile': 'power-saver', 'capping': False, 'budget_mw': mock.ANY,
                       'kernel_profiles': {'platform-profile-0': 'low-power'},
                       'reason': 'kernel apple-clpc holds power-saver'}, status)

    def test_sigterm_in_power_saver_puts_the_handler_back_to_balanced(self):
        # Deliver SIGTERM via deferred signal handler once power-saver has set low-power.
        script = [None, lambda: self.signals[pb.signal.SIGTERM](pb.signal.SIGTERM, None)]
        seen, _, status = self.run_main(['balanced', 'power-saver'], script=script, expect_done=False)
        self.assertEqual(seen[-1], 'balanced')
        self.assertEqual(self.profile.read_text().strip(), 'balanced')
        self.assertEqual(status[-1], {'profile': None, 'capping': False})

    def test_a_handler_that_refuses_leaves_the_budget_capping(self):
        seen, logged, _ = self.run_main(['balanced', 'power-saver', 'balanced'], refuse=errno.EOPNOTSUPP)
        self.assertEqual(seen, ['balanced'] * 4)
        self.assertEqual([m for m in logged if m.startswith(('power-saver:', 'profile '))],
                         ['power-saver: CPU budget %.0f mW active' % self.budget, 'profile balanced: CPU caps released'])

    def test_without_a_handler_the_budget_is_unchanged(self):
        _, logged, _ = self.run_main(['power-saver', 'balanced'], with_handler=False)
        self.assertEqual([m for m in logged if m.startswith(('power-saver:', 'profile ', 'kernel '))],
                         ['power-saver: CPU budget %.0f mW active' % self.budget, 'profile balanced: CPU caps released'])

    def test_a_handler_without_an_energy_model_still_gets_the_profile(self):
        seen, logged, _ = self.run_main(['power-saver', 'balanced'], with_model=False)
        self.assertEqual(seen, ['balanced', 'low-power', 'balanced'])
        self.assertIn("no device tree energy model for every CPU cluster: power-saver has only the kernel's budget",
                      logged)

    def test_no_handler_and_no_energy_model_idles_as_before(self):
        _, logged, status = self.run_main(['power-saver'], with_handler=False, with_model=False)
        self.assertEqual(status, [{'profile': None, 'capping': False, 'reason': 'no energy model'}])

    def test_headroom_caps_in_balanced_and_leaves_before_power_saver(self):
        with tempfile.TemporaryDirectory() as tmp:
            mac = HeadroomMac(Path(tmp), M4_LAYOUT)
            headroom = mac.headroom()
            mac.die(86)
            at_switch = []
            # Three saturated samples in balanced, then the switch to power-saver.
            script = [lambda: mac.gpu(96, 13)] + [lambda: mac.gpu(96, 12)] * 2
            script += [lambda: at_switch.append(mac.caps()), None]
            _, _, status = self.run_main(['balanced', 'power-saver'], with_handler=False, headroom=headroom,
                                         script=script)
            self.assertEqual(at_switch, [{'policy0': pb.UNBOUNDED, 'policy4': 4104000}])
            capping = [s for s in status if s.get('gpu_headroom', {}).get('state') == 'capping']
            self.assertTrue(capping and all(s['capping'] and s['profile'] == 'balanced' for s in capping))
            json.dumps(capping)
            self.assertEqual(mac.caps(), {'policy0': pb.UNBOUNDED, 'policy4': pb.UNBOUNDED})

    def test_headroom_never_runs_in_power_saver(self):
        for with_handler in (True, False):
            headroom = mock.Mock(spec=pb.GpuHeadroom, capping=False)
            ticks = [lambda: None] * (0 if with_handler else 4)
            _, _, status = self.run_main(['power-saver'], with_handler=with_handler, headroom=headroom, script=ticks)
            headroom.begin.assert_not_called()
            headroom.step.assert_not_called()
            self.assertFalse(any('gpu_headroom' in s for s in status))
            self.doCleanups()

    def test_headroom_runs_without_an_energy_model_or_a_handler(self):
        with tempfile.TemporaryDirectory() as tmp:
            mac = HeadroomMac(Path(tmp), M5_LAYOUT)
            mac.die(86)
            script = [lambda: mac.gpu(96, 13)] + [lambda: mac.gpu(96, 11)] * 3
            _, _, status = self.run_main(['performance'], with_handler=False, with_model=False,
                                         headroom=mac.headroom(), script=script)
            active = [s for s in status if s.get('profile') == 'performance']
            self.assertEqual(active[-1]['gpu_headroom']['caps_khz'], {'policy12': 4236000})
            self.assertFalse(any('reason' in s for s in status))
            self.assertEqual(status[-1], {'profile': None, 'capping': False})

    def test_switching_between_balanced_and_performance_starts_over(self):
        with tempfile.TemporaryDirectory() as tmp:
            mac = HeadroomMac(Path(tmp), M5_LAYOUT)
            headroom = mac.headroom()
            mac.die(86)
            seen = []

            def look():
                seen.append((mac.caps()['policy12'], headroom.peak))
            dip = [lambda: mac.gpu(96, 13)] + [lambda: mac.gpu(96, 12)] * 2
            # A D-Bus line that changes nothing keeps the caps.  After the switch the
            # lower state is the highest one performance has seen: no pressure there.
            script = dip + [look, None, look, None] + [lambda: None] * 6 + [look, None]
            _, _, status = self.run_main(['balanced', 'balanced', 'performance'], with_handler=False,
                                         headroom=headroom, script=script)
            self.assertEqual(seen[0], (4428000, 13))
            self.assertEqual(seen[1], (4236000, 13))
            self.assertEqual(seen[2], (pb.UNBOUNDED, 12))
            first = next(s for s in status if s['profile'] == 'performance')
            self.assertEqual((first['capping'], first['gpu_headroom']), (False, {'state': 'idle'}))

    def test_a_refused_release_is_retried_after_leaving_the_profile(self):
        # The kernel handler owns power-saver, so nothing else would touch the cap.
        with tempfile.TemporaryDirectory() as tmp:
            mac = HeadroomMac(Path(tmp), M5_LAYOUT)
            mac.headroom()
            mac.die(86)
            seen = []

            def look():
                seen.append(mac.caps()['policy12'])
            with CpuWrites() as cpu:
                script = [lambda: mac.gpu(96, 13)] + [lambda: mac.gpu(96, 12)] * 2
                script += [lambda: cpu.offline.add('policy12'), None, look, cpu.offline.clear, look]
                _, _, status = self.run_main(['balanced', 'power-saver'], headroom=mac.control, script=script)
            self.assertEqual(seen, [4428000, pb.UNBOUNDED])
            states = [(s['capping'], s.get('gpu_headroom')) for s in status if s['profile'] == 'power-saver']
            self.assertEqual(states, [(True, {'state': 'capping', 'caps_khz': {'policy12': 4428000}}), (False, None)])

    def test_a_refused_budget_release_is_retried(self):
        real, made = pb.clusters, []

        def clusters(*args):
            made.extend(real(*args))
            return made
        patcher = mock.patch.object(pb, 'clusters', clusters)
        patcher.start()
        self.addCleanup(patcher.stop)
        with CpuWrites() as cpu:
            script = [lambda: None, lambda: cpu.offline.add('policy2'), None, lambda: None, cpu.offline.clear]
            _, _, status = self.run_main(['power-saver', 'balanced'], with_handler=False, script=script)
        self.assertEqual({c.written for c in made}, {None})
        self.assertEqual([s['capping'] for s in status if s['profile'] == 'balanced'], [True, False])
        self.assertEqual(cpu.written[-1], ('policy2', b'%d' % pb.UNBOUNDED))

    def test_stop_and_failure_drop_the_headroom_caps(self):
        # Signal path: deferred SIGTERM exits cleanly at loop boundary and drops headroom caps.
        with tempfile.TemporaryDirectory() as tmp:
            mac = HeadroomMac(Path(tmp), M5_LAYOUT)
            mac.die(86)
            cap_before_stop = []
            def trigger_sigterm():
                cap_before_stop.append(mac.caps()['policy12'])
                self.signals[pb.signal.SIGTERM](pb.signal.SIGTERM, None)
            script = [lambda: mac.gpu(96, 13)] + [lambda: mac.gpu(96, 12)] * 2 + [trigger_sigterm]
            self.run_main(['balanced'], headroom=mac.headroom(), script=script, expect_done=False)
            self.assertEqual(cap_before_stop, [4428000])
            self.assertEqual(mac.caps()['policy12'], pb.UNBOUNDED)
        self.doCleanups()

        # Failure path: exceptional exit IMMEDIATELY releases headroom caps in finally:,
        # and atexit callback also remains registered as belt-and-suspenders.
        with tempfile.TemporaryDirectory() as tmp:
            mac = HeadroomMac(Path(tmp), M5_LAYOUT)
            mac.die(86)
            cap_before_exc = []
            script = [lambda: mac.gpu(96, 13)] + [lambda: mac.gpu(96, 12)] * 2 + [
                lambda: cap_before_exc.append(mac.caps()['policy12'])
            ]
            self.run_main(['balanced'], headroom=mac.headroom(), script=script)
            self.assertEqual(cap_before_exc, [4428000])
            self.assertEqual(mac.caps()['policy12'], pb.UNBOUNDED)
            self.assertTrue(self.at_exit)
        self.doCleanups()

    def test_profile_wait_stays_blocking_without_headroom(self):
        timeouts = []

        def fake_select(fds, _w, _x, timeout):
            timeouts.append(timeout)
            return fds, [], []
        with mock.patch.object(pb.select, 'select', fake_select):
            self.run_main(['balanced', 'performance'])
        self.assertEqual(set(timeouts), {None})


# cpu, count, capacity, operating points (kHz), microwatts per CPU at each point.
M4_LAYOUT = (
    (0, 4, 700, (1020000, 2592000), (60000, 600000)),
    (4, 4, 1024, (1260000, 3624000, 3744000, 3900000, 4104000, 4296000, 4512000),
     (200000, 3000000, 3300000, 3700000, 4300000, 5000000, 6000000)),
)
M5_M_POINTS = (300000, 1992000, 3240000, 3696000, 4044000, 4284000, 4380000)
M5_LAYOUT = (    # no energy model
    (0, 6, 900, M5_M_POINTS, None),
    (6, 6, 900, M5_M_POINTS, None),
    (12, 6, 1024, (300000, 1980000, 3180000, 3648000, 3828000, 3984000, 4236000, 4428000, 4512000, 4608000), None),
)


class HeadroomMac:
    """A Mac's cpufreq, device tree, GPU statistics, power supplies and die sensor as files."""

    def __init__(self, base, layout, battery=True, die='zone'):
        self.base, self.now = base, 0.0
        for name in ('sys', 'dt', 'drm/card1/device', 'drm/card1-eDP-1', 'supply', 'thermal', 'hwmon'):
            (base / name).mkdir(parents=True)
        self.stats = base / 'drm/card1/device/agx_stats'
        self.gpu(0, 0)
        self.supply('macsmc-ac', 'Mains')
        if battery:
            self.supply('macsmc-battery', 'Battery')
        self.temp = None
        if die == 'zone':
            self.sensor('thermal/thermal_zone0', 'type', 'cpu-thermal', 'temp')
            self.temp = self.sensor('thermal/thermal_zone1', 'type', 'macsmc_soc_die', 'temp')
        elif die == 'hwmon':
            self.temp = self.sensor('hwmon/hwmon3', 'name', 'macsmc_soc_die', 'temp1_input')
        for phandle, (first, count, capacity, points, uw) in enumerate(layout, start=1):
            policy = self.policy(first)
            policy.mkdir(parents=True)
            cpus = range(first, first + count)
            for name, value in (('related_cpus', ' '.join(map(str, cpus))), ('cpuinfo_min_freq', points[0]),
                                ('cpuinfo_max_freq', points[-1]), ('scaling_max_freq', pb.UNBOUNDED),
                                ('scaling_available_frequencies', ' '.join(map(str, points)) + ' ')):
                (policy / name).write_text('%s\n' % value)
            for cpu in cpus:
                node = base / 'sys' / ('cpu%d' % cpu) / 'of_node'
                node.mkdir(parents=True)
                (node.parent / 'cpu_capacity').write_text('%d\n' % capacity)
                (node / 'operating-points-v2').write_bytes(be(phandle, 4))
            table = base / 'dt' / ('opp-table-%d' % phandle)
            table.mkdir()
            (table / 'phandle').write_bytes(be(phandle, 4))
            for i, khz in enumerate(points):
                opp = table / ('opp%02d' % i)
                opp.mkdir()
                (opp / 'opp-hz').write_bytes(be(khz * 1000, 8))
                if uw:
                    (opp / 'opp-microwatt').write_bytes(be(uw[i], 4))

    def policy(self, cpu):
        return self.base / 'sys/cpufreq' / ('policy%d' % cpu)

    def supply(self, name, kind, scope=None):
        d = self.base / 'supply' / name
        d.mkdir()
        (d / 'type').write_text(kind + '\n')
        if scope:
            (d / 'scope').write_text(scope + '\n')

    def sensor(self, where, key, name, value):
        d = self.base / where
        d.mkdir()
        (d / key).write_text(name + '\n')
        (d / value).write_text('60000\n')
        return d / value

    def gpu(self, util, pstate, busy_ns=None):
        """None is a value the driver does not have at the moment."""
        text = 'utilisation_status %s\nutil_device_percent %s\n' % (
            ('stale', 'unsupported') if util is None else ('valid', util))
        text += 'pstate_status %s\npstate %s\n' % (('stale', 'stale') if pstate is None else ('valid', pstate))
        text += 'busy_ns %s\n' % ('unsupported' if busy_ns is None else busy_ns)
        self.stats.write_text(text)

    def die(self, celsius):
        self.temp.write_text('%d\n' % (celsius * 1000))

    def headroom(self, **conf):
        b = self.base
        with mock.patch.object(pb, 'log'):
            self.control = pb.gpu_headroom(conf, str(b / 'sys'), str(b / 'dt'), str(b / 'drm'), str(b / 'supply'),
                                           str(b / 'thermal'), str(b / 'hwmon'))
        return self.control

    def run(self, n, util=96, pstate=13, die=None):
        """n samples at the control's own pace."""
        self.gpu(util, pstate)
        if die is not None:
            self.die(die)
        with mock.patch.object(pb, 'log'):
            for _ in range(n):
                self.now += self.control.period
                self.control.step(self.now)

    def caps(self):
        return {p.name: int((p / 'scaling_max_freq').read_text()) for p in (self.base / 'sys/cpufreq').iterdir()}


class HeadroomTests(unittest.TestCase):
    def mac(self, layout=M5_LAYOUT, **kwargs):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return HeadroomMac(Path(tmp.name), layout, **kwargs)

    def started(self, layout=M5_LAYOUT, conf=None, **kwargs):
        mac = self.mac(layout, **kwargs)
        self.assertIsNotNone(mac.headroom(**(conf or {})))
        return mac

    def assertCaps(self, mac, **caps):
        self.assertEqual({k: v for k, v in mac.caps().items() if v != pb.UNBOUNDED}, caps)

    def test_only_a_laptop_with_gpu_statistics(self):
        self.assertIsNotNone(self.mac().headroom())
        desktop = self.mac(battery=False)
        self.assertIsNone(desktop.headroom())
        # A wireless mouse's battery does not make a laptop.
        desktop.supply('hid-00:11:22:33:44:55-battery', 'Battery', scope='Device')
        self.assertIsNone(desktop.headroom())
        self.assertIsNotNone(desktop.headroom(gpu_headroom='on'))
        no_gpu = self.mac()
        no_gpu.stats.unlink()
        self.assertIsNone(no_gpu.headroom(gpu_headroom='on'))

    def test_config_off(self):
        self.assertIsNone(self.mac().headroom(gpu_headroom='off'))

    def test_the_hungriest_clusters_give_way(self):
        def names(mac):
            return [p.name for p in mac.headroom().policies]
        self.assertEqual(names(self.mac(M5_LAYOUT)), ['policy12'])
        self.assertEqual(names(self.mac(M4_LAYOUT)), ['policy4'])
        # The energy model outranks capacity and frequency.
        e, p = M4_LAYOUT
        self.assertEqual(names(self.mac((e[:4] + ((60000, 9000000),), p))), ['policy0'])
        # Without capacities the maximum frequency decides.
        self.assertEqual(names(self.mac(tuple((c, n, 1024, f, u) for c, n, _, f, u in M5_LAYOUT))), ['policy12'])
        # Two clusters of the same cores go together.
        self.assertEqual(names(self.mac(M4_LAYOUT + ((8,) + p[1:],))), ['policy4', 'policy8'])

    def test_hot_die_steps_the_top_cluster_down_to_the_floor(self):
        # The floor is the lowest operating point at or above 0.83 of the maximum.
        for layout, top, first, floor in ((M5_LAYOUT, 'policy12', 4512000, 3828000),
                                          (M4_LAYOUT, 'policy4', 4296000, 3900000)):
            for die in ('zone', 'hwmon'):
                mac = self.started(layout, die=die)
                mac.run(1, die=96)
                self.assertCaps(mac)    # one sample is not enough
                mac.run(1, die=96)
                self.assertCaps(mac, **{top: first})
                mac.run(20, die=96)
                self.assertCaps(mac, **{top: floor})

    def test_a_dropped_state_is_enough_without_a_die_sensor(self):
        mac = self.started(die=None)
        mac.run(3, pstate=13)
        self.assertCaps(mac)
        mac.run(1, pstate=12)
        self.assertCaps(mac, policy12=4512000)
        mac.run(20, pstate=11)
        self.assertCaps(mac, policy12=3828000)
        self.assertEqual(mac.control.status(), {
            'state': 'capping', 'gpu_percent': 96, 'pstate': 11, 'peak_pstate': 13, 'die_celsius': None,
            'caps_khz': {'policy12': 3828000}})

    def test_the_peak_state_is_the_one_seen(self):
        # M4 Max: states 1 to 10 over 16 GPU operating points.  State 10 is full speed.
        mac = self.started(M4_LAYOUT)
        mac.run(10, pstate=10, die=70)
        self.assertCaps(mac)
        # Off (0) and a state the driver cannot vouch for are not drops.
        mac.run(3, pstate=0)
        mac.run(3, pstate=None)
        self.assertCaps(mac)

    def test_no_pressure_no_cap(self):
        mac = self.started()
        mac.run(50, die=89)
        self.assertCaps(mac)
        self.assertEqual(mac.control.status()['state'], 'watching')
        # Hot, but the GPU is not the bottleneck.
        mac = self.started()
        mac.run(50, util=80, die=99)
        self.assertCaps(mac)
        self.assertEqual(mac.control.status(), {'state': 'idle'})

    def test_unsaturated_gpu_releases_at_once(self):
        mac = self.started()
        mac.run(20, die=96)
        mac.run(1, util=40, die=96)
        self.assertCaps(mac, policy12=3828000)
        mac.run(1, util=40, die=96)
        self.assertCaps(mac)
        self.assertEqual(mac.control.period, pb.HEADROOM_IDLE_PERIOD)
        # One low sample between loaded ones changes nothing.
        mac.run(20, die=96)
        for _ in range(5):
            mac.run(1, util=40, die=96)
            mac.run(1, die=96)
        self.assertCaps(mac, policy12=3828000)

    def test_lost_statistics_release(self):
        mac = self.started()
        mac.run(20, die=96)
        mac.run(pb.HEADROOM_MISSING_SAMPLES - 1, util=None)
        self.assertCaps(mac, policy12=3828000)
        mac.stats.unlink()
        mac.control.step(mac.now)
        self.assertCaps(mac)

    def test_recovery_is_gradual_and_needs_a_cool_die(self):
        mac = self.started()
        mac.run(20, die=96)
        # Between the release and the trigger temperature the caps hold.
        mac.run(100, die=86)
        self.assertCaps(mac, policy12=3828000)
        # So they do on a warm die while the state is still low.
        mac.run(100, util=80, pstate=12, die=86)
        self.assertCaps(mac, policy12=3828000)
        # 5 s without pressure per operating point.
        mac.run(10, die=80)
        self.assertCaps(mac, policy12=3828000)
        mac.run(1, die=80)
        self.assertCaps(mac, policy12=3984000)
        mac.run(9, die=80)
        self.assertCaps(mac, policy12=3984000)
        mac.run(1, die=80)
        self.assertCaps(mac, policy12=4236000)
        # New pressure takes one back and restarts the wait.
        mac.run(1, pstate=12, die=85)
        self.assertCaps(mac, policy12=3984000)
        mac.run(60, die=80)
        self.assertCaps(mac)
        self.assertEqual(mac.control.status()['state'], 'watching')

    def test_a_dropped_state_on_a_cool_die_is_not_pressure(self):
        mac = self.started()
        mac.run(3, pstate=13, die=60)
        mac.run(50, util=90, pstate=12, die=60)
        self.assertEqual(mac.control.peak, 13)
        self.assertCaps(mac)
        # The same state on a warm die is.
        mac.run(20, util=90, pstate=12, die=84)
        self.assertCaps(mac, policy12=3828000)
        # Caps go once the die is cool, though the state stays below the peak.
        mac.run(100, util=90, pstate=12, die=60)
        self.assertCaps(mac)

    def test_a_refused_release_is_retried(self):
        mac = self.started()
        mac.run(20, die=96)
        policy = mac.control.policies[0]
        with CpuWrites(offline=['policy12']):
            mac.run(2, util=5)
            for _ in range(3):
                self.assertCaps(mac, policy12=3828000)
                self.assertEqual((policy.written, policy.level > 0), (3828000, True))
                self.assertEqual(mac.control.status(), {'state': 'capping', 'caps_khz': {'policy12': 3828000}})
                mac.run(1, util=5)
        mac.run(1, util=5)
        self.assertCaps(mac)
        self.assertEqual((policy.written, policy.level), (None, 0))
        self.assertEqual(mac.control.status(), {'state': 'idle'})

    def test_a_refused_write_is_logged_once(self):
        policy = pb.Policy(str(self.mac().policy(12)))
        with CpuWrites(offline=['policy12']) as cpu, mock.patch.object(pb, 'log') as log:
            for _ in range(3):
                policy.write(3828000)
            self.assertEqual((policy.written, log.call_count), (None, 1))
            cpu.offline.clear()
            policy.write(3828000)
            cpu.offline.add('policy12')
            for _ in range(3):
                policy.end()
            self.assertEqual((policy.written, log.call_count), (3828000, 2))

    def test_a_signal_during_a_write_leaves_no_cap(self):
        # A handler that drops the caps and exits, as SIGTERM's does, at each system call of a write
        # — both on the VERY FIRST write (prior=None) and when updating an existing cap.
        for seed_prior in (False, True):
            for call in ('open', 'write', 'close'):
                for khz in ((3828000, pb.UNBOUNDED) if seed_prior else (3828000,)):
                    for when in ('before', 'after'):
                        mac = self.mac()
                        policy = pb.Policy(str(mac.policy(12)))
                        if seed_prior:
                            policy.write(4236000)
                        real, pending = getattr(os, call), [True]

                        def interrupted(*args):
                            if not pending:
                                return real(*args)
                            pending.clear()
                            if when == 'after':
                                real(*args)
                            policy.end()
                            raise SystemExit
                        with self.subTest(seed_prior=seed_prior, call=call, khz=khz, when=when), \
                             mock.patch.object(pb.os, call, interrupted):
                            with self.assertRaises(SystemExit):
                                policy.write(khz)
                            self.assertCaps(mac)

    def test_boost_points_are_steps_too(self):
        mac = self.mac(M4_LAYOUT)
        policy = mac.policy(4)
        (policy / 'scaling_available_frequencies').write_text('1260000 3624000 3744000 3900000 4104000 \n')
        (policy / 'scaling_boost_frequencies').write_text('4296000 4512000 \n')
        mac.headroom()
        self.assertEqual(mac.control.policies[0].ladder, [pb.UNBOUNDED, 4296000, 4104000, 3900000])
        mac.run(2, die=96)
        self.assertCaps(mac, policy4=4296000)

    def test_one_kind_of_cluster_is_left_alone(self):
        e, p = M4_LAYOUT
        for layout in ((p,), (p, (8,) + p[1:])):
            self.assertIsNone(self.mac(layout).headroom(gpu_headroom='on'))

    def test_a_lower_limit_in_force(self):
        # The thermal limit is below the first steps: start under it.
        mac = self.started()
        (mac.policy(12) / 'scaling_max_freq').write_text('4236000\n')
        mac.run(2, die=96)
        self.assertCaps(mac, policy12=3984000)
        # At or below the floor there is nothing to add, and nothing to undo.
        mac = self.started()
        (mac.policy(12) / 'scaling_max_freq').write_text('2000000\n')
        mac.run(20, die=96)
        mac.run(5, util=5)
        self.assertEqual(mac.caps()['policy12'], 2000000)

    def test_config_values(self):
        mac = self.started(conf={'gpu_headroom_floor': '0.9', 'gpu_headroom_temp': '80', 'gpu_headroom_hold': '1'})
        self.assertEqual((mac.control.hot, mac.control.cool, mac.control.hold), (80, 74, 1))
        mac.run(20, die=81)
        self.assertCaps(mac, policy12=4236000)
        # A floor of 1 caps nothing.
        mac = self.started(conf={'gpu_headroom_floor': '1'})
        mac.run(20, die=96)
        self.assertCaps(mac)
        # Nonsense falls back to the defaults.
        control = self.mac().headroom(gpu_headroom='maybe', gpu_headroom_temp='hot', gpu_headroom_hold='nan',
                                      gpu_headroom_release_temp='95', gpu_headroom_floor='83')
        self.assertEqual((control.hot, control.cool, control.hold), (90, 84, 5))
        self.assertEqual(control.policies[0].ladder[-1], 3828000)

    def test_no_frequency_table_goes_straight_to_the_floor(self):
        mac = self.mac()
        (mac.policy(12) / 'scaling_available_frequencies').unlink()
        mac.headroom()
        mac.run(2, die=96)
        self.assertCaps(mac, policy12=3824640)

    def test_busy_time_beats_the_short_utilisation_window(self):
        mac = self.mac()
        gpu = pb.GpuStats(str(mac.base / 'drm'))
        mac.gpu(40, 13, busy_ns=1000000000)
        self.assertEqual(gpu.sample(10.0), (40, 13))    # nothing to average yet
        mac.gpu(40, 13, busy_ns=1480000000)
        self.assertEqual(gpu.sample(10.5), (96, 13))
        mac.gpu(100, 13, busy_ns=1780000000)
        self.assertEqual(gpu.sample(11.0), (60, 13))
        # A counter that restarted gives no average.
        mac.gpu(90, 13, busy_ns=5)
        self.assertEqual(gpu.sample(11.5), (90, 13))

    def test_statistics_without_a_qualified_utilisation(self):
        mac = self.mac()
        gpu = pb.GpuStats(str(mac.base / 'drm'))
        for text in ('unsupported\n', '', 'busy_ns 5\njobs 1\npstate 6\nutil1 100\n'):
            mac.stats.write_text(text)
            self.assertEqual(gpu.sample(1.0), (None, None))

    def test_polling_is_slow_until_the_gpu_is_saturated(self):
        mac = self.started()
        self.assertEqual(mac.control.period, 2.0)
        mac.run(5, util=60)
        self.assertEqual(mac.control.period, 2.0)
        mac.run(1)
        self.assertEqual(mac.control.period, 0.5)

    def test_polling_backs_off_during_sustained_gpu_idle_and_resets_on_activity(self):
        mac = self.started()
        self.assertEqual(mac.control.period, pb.HEADROOM_IDLE_PERIOD)
        expected = [4.0, 8.0, 10.0, 10.0]
        for target in expected:
            mac.run(1, util=0, pstate=0)
            self.assertEqual(mac.control.period, target)
        # Light GPU activity snaps back to HEADROOM_IDLE_PERIOD immediately.
        mac.run(1, util=25, pstate=4)
        self.assertEqual(mac.control.period, pb.HEADROOM_IDLE_PERIOD)
        # Missing stats while idle also back off instead of polling rapidly.
        mac.run(1, util=None, pstate=None)
        self.assertEqual(mac.control.period, 4.0)
        # Saturation switches directly to HEADROOM_PERIOD.
        mac.run(1, util=95, pstate=13)
        self.assertEqual(mac.control.period, pb.HEADROOM_PERIOD)
        # Dropping out of saturation returns to HEADROOM_IDLE_PERIOD.
        mac.run(2, util=20, pstate=2)
        self.assertEqual(mac.control.period, pb.HEADROOM_IDLE_PERIOD)

    def test_refused_release_keeps_retry_cadence_instead_of_backing_off(self):
        mac = self.started()
        mac.run(20, die=96)
        with CpuWrites(offline=['policy12']):
            mac.run(2, util=0)
            self.assertEqual(mac.control.period, pb.HEADROOM_IDLE_PERIOD)
            mac.run(3, util=0)
            self.assertEqual(mac.control.period, pb.HEADROOM_IDLE_PERIOD)
        mac.run(1, util=0)
        self.assertCaps(mac)
        # Once caps are released, subsequent idle samples back off normally.
        mac.run(1, util=0)
        self.assertEqual(mac.control.period, 4.0)

    def test_dbus_activity_does_not_starve_cpu_budget_sampling(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        fake = FakeSystem(base)
        now = [100.0]
        step_count = [0]
        profile_reads = [0]
        r, w = os.pipe()
        os.write(w, b'{}\n' * 60)
        os.close(w)
        mon = types.SimpleNamespace(stdout=os.fdopen(r, 'rb', buffering=0), wait=lambda: None)
        self.addCleanup(mon.stdout.close)

        def fake_active_profile():
            profile_reads[0] += 1
            if now[0] >= 102.0:
                raise Done()
            return 'power-saver'

        def fake_select(fds, _w, _x, timeout):
            # Continuous D-Bus events every 50 ms (< 100 ms PERIOD).
            now[0] += 0.05
            return fds, [], []

        real_step = pb.step

        def counting_step(*args):
            step_count[0] += 1
            return real_step(*args)

        real_clusters, real_handlers = pb.clusters, pb.KernelHandlers
        classes = base / 'class'
        classes.mkdir()
        with mock.patch.object(pb, 'clusters', lambda: real_clusters(str(fake.sys), str(fake.dt))), \
             mock.patch.object(pb, 'KernelHandlers', lambda: real_handlers(str(classes))), \
             mock.patch.object(pb, 'load_config', dict), \
             mock.patch.object(pb, 'gpu_headroom', lambda conf: None), \
             mock.patch.object(pb, 'active_profile', fake_active_profile), \
             mock.patch.object(pb, 'monitor', lambda: mon), \
             mock.patch.object(pb, 'step', counting_step), \
             mock.patch.object(pb, 'log', lambda *_: None), \
             mock.patch.object(pb, 'write_status', lambda *_: None), \
             mock.patch.object(pb.signal, 'signal', lambda *_: None), \
             mock.patch.object(pb.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pb.select, 'select', fake_select):
            with self.assertRaises(Done):
                pb.main()
        # Over 2.0 s at 100 ms PERIOD, ~20 steps must execute despite 50 ms D-Bus floods.
        self.assertGreaterEqual(step_count[0], 18)

    def test_monitorless_capping_still_polls_profile_and_releases_caps(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        fake = FakeSystem(base)
        now = [0.0]
        profile_reads = [0]
        logged = []

        def fake_active_profile():
            profile_reads[0] += 1
            if now[0] >= 40.0:
                raise Done()
            return 'balanced' if now[0] >= 25.0 else 'power-saver'

        def fake_select(fds, _w, _x, timeout):
            now[0] += (timeout if timeout is not None else pb.IDLE_RECHECK)
            return [], [], []

        real_clusters, real_handlers = pb.clusters, pb.KernelHandlers
        classes = base / 'class'
        classes.mkdir()
        with mock.patch.object(pb, 'clusters', lambda: real_clusters(str(fake.sys), str(fake.dt))), \
             mock.patch.object(pb, 'KernelHandlers', lambda: real_handlers(str(classes))), \
             mock.patch.object(pb, 'load_config', dict), \
             mock.patch.object(pb, 'gpu_headroom', lambda conf: None), \
             mock.patch.object(pb, 'active_profile', fake_active_profile), \
             mock.patch.object(pb, 'monitor', lambda: None), \
             mock.patch.object(pb, 'log', logged.append), \
             mock.patch.object(pb, 'write_status', lambda *_: None), \
             mock.patch.object(pb.signal, 'signal', lambda *_: None), \
             mock.patch.object(pb.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pb.select, 'select', fake_select):
            with self.assertRaises(Done):
                pb.main()
        self.assertGreaterEqual(profile_reads[0], 2)
        self.assertTrue(any('CPU caps released' in m for m in logged), logged)

    def test_headroom_resets_deadline_on_profile_switch_and_skips_stale_sample(self):
        with tempfile.TemporaryDirectory() as tmp:
            mac = HeadroomMac(Path(tmp), M5_LAYOUT)
            headroom = mac.headroom()
            now = [0.0]
            # Drive headroom into 10 s idle backoff.
            for _ in range(4):
                now[0] += 1.0
                headroom.step(now[0])
            self.assertEqual(headroom.period, pb.HEADROOM_IDLE_MAX_PERIOD)
            headroom._next_sample = now[0] + headroom.period
            headroom.reset()
            self.assertIsNone(headroom._next_sample)
            self.assertEqual(headroom.period, pb.HEADROOM_IDLE_PERIOD)

            # Simultaneous balanced -> power-saver when a sample is due must not run headroom.step().
            base = Path(tmp) / 'sysroot'
            base.mkdir()
            fake = FakeSystem(base)
            classes = base / 'class'
            classes.mkdir()
            r, w = os.pipe()
            os.write(w, b'{}\n{}\n')
            os.close(w)
            mon = types.SimpleNamespace(stdout=os.fdopen(r, 'rb', buffering=0), wait=lambda: None)
            self.addCleanup(mon.stdout.close)
            profiles = ['balanced', 'power-saver']
            step_profiles = []
            orig_step = headroom.step

            def track_step(t):
                step_profiles.append(current_prof[0])
                return orig_step(t)

            current_prof = ['balanced']

            def next_prof():
                if not profiles:
                    raise Done()
                current_prof[0] = profiles.pop(0)
                return current_prof[0]

            def select_at_due(fds, _w, _x, timeout):
                # Jump straight to the exact due time and deliver the profile switch to power-saver.
                now[0] += (timeout or 0.0)
                return fds, [], []

            real_clusters, real_handlers = pb.clusters, pb.KernelHandlers
            with mock.patch.object(headroom, 'step', side_effect=track_step), \
                 mock.patch.object(pb, 'clusters', lambda: real_clusters(str(fake.sys), str(fake.dt))), \
                 mock.patch.object(pb, 'KernelHandlers', lambda: real_handlers(str(classes))), \
                 mock.patch.object(pb, 'load_config', dict), \
                 mock.patch.object(pb, 'gpu_headroom', lambda conf: headroom), \
                 mock.patch.object(pb, 'active_profile', next_prof), \
                 mock.patch.object(pb, 'monitor', lambda: mon), \
                 mock.patch.object(pb, 'log', lambda *_: None), \
                 mock.patch.object(pb, 'write_status', lambda *_: None), \
                 mock.patch.object(pb.signal, 'signal', lambda *_: None), \
                 mock.patch.object(pb.time, 'monotonic', lambda: now[0]), \
                 mock.patch.object(pb.select, 'select', select_at_due):
                with self.assertRaises(Done):
                    pb.main()
            self.assertEqual(step_profiles, [])

    def test_shared_policy_writer_prevents_stale_budget_release_clobbering_headroom(self):
        mac = self.mac()
        p12 = str(mac.policy(12))
        budget_p = pb.Policy(p12)
        headroom_p = pb.SteppedPolicy(p12, 0.85)
        fake_headroom = types.SimpleNamespace(policies=[headroom_p])
        pb.bind_shared_writers([budget_p], fake_headroom)
        with CpuWrites() as cpu:
            # Budget caps policy12, then cluster goes offline and release fails.
            budget_p.write(4500000)
            cpu.offline.add('policy12')
            budget_p.end()
            self.assertEqual(budget_p.written, 4500000)
            # Cluster comes back online and headroom takes over with its own cap.
            cpu.offline.clear()
            headroom_p.lower()
            self.assertGreater(headroom_p.level, 0)
            expected_level = headroom_p.level
            active_cap = headroom_p.written
            self.assertEqual(mac.caps()['policy12'], active_cap)
            # Delayed budget release retry must NOT write UNBOUNDED over headroom's cap!
            budget_p.end()
            self.assertIsNone(budget_p.written)
            self.assertEqual(headroom_p.written, active_cap)
            self.assertEqual(headroom_p.level, expected_level)
            self.assertEqual(mac.caps()['policy12'], active_cap)
            # Headroom releasing finally drops to UNBOUNDED.
            headroom_p.end()
            self.assertEqual(mac.caps()['policy12'], pb.UNBOUNDED)

    def test_shared_writer_budget_reapplies_same_cap_after_headroom_release(self):
        mac = self.mac()
        p12 = str(mac.policy(12))
        budget_p = pb.Policy(p12)
        headroom_p = pb.SteppedPolicy(p12, 0.85)
        fake_headroom = types.SimpleNamespace(policies=[headroom_p])
        pb.bind_shared_writers([budget_p], fake_headroom)
        with CpuWrites() as cpu:
            budget_p.write(4500000)
            cpu.offline.add('policy12')
            budget_p.end()
            self.assertEqual(budget_p.written, 4500000)
            cpu.offline.clear()
            headroom_p.lower()
            headroom_p.end()
            self.assertEqual(mac.caps()['policy12'], pb.UNBOUNDED)
            # Budget returns and requests the SAME 4500000 kHz: must actually write it!
            budget_p.write(4500000)
            self.assertEqual(budget_p.written, 4500000)
            self.assertEqual(mac.caps()['policy12'], 4500000)

    def test_monitor_reconnect_immediately_reconciles_missed_profile_transition(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        fake = FakeSystem(base)
        classes = base / 'class'
        classes.mkdir()
        now = [0.0]
        logged = []
        r, w = os.pipe()
        mon_reconnected = types.SimpleNamespace(stdout=os.fdopen(r, 'rb', buffering=0), wait=lambda: None)
        self.addCleanup(mon_reconnected.stdout.close)
        self.addCleanup(lambda: os.close(w))
        mon_calls = [0]

        def fake_monitor():
            mon_calls[0] += 1
            # Unavailable at startup (t=0); succeeds on reconnect at t>=1s.
            return None if mon_calls[0] == 1 else mon_reconnected

        def fake_active_profile():
            # Profile changed from power-saver to balanced at t=0.5s while monitorless.
            return 'balanced' if now[0] >= 0.5 else 'power-saver'

        def fake_select(fds, _w, _x, timeout):
            # While monitorless (only wake_r in fds), advance time until monitor reconnects.
            if mon_reconnected.stdout not in fds:
                now[0] += (timeout if timeout is not None else pb.IDLE_RECHECK)
                return [], [], []
            # Reconnected monitor sees no new events; verify caps were ALREADY released on reconnect!
            raise Done()

        real_clusters, real_handlers = pb.clusters, pb.KernelHandlers
        with mock.patch.object(pb, 'clusters', lambda: real_clusters(str(fake.sys), str(fake.dt))), \
             mock.patch.object(pb, 'KernelHandlers', lambda: real_handlers(str(classes))), \
             mock.patch.object(pb, 'load_config', dict), \
             mock.patch.object(pb, 'gpu_headroom', lambda conf: None), \
             mock.patch.object(pb, 'active_profile', fake_active_profile), \
             mock.patch.object(pb, 'monitor', fake_monitor), \
             mock.patch.object(pb, 'log', logged.append), \
             mock.patch.object(pb, 'write_status', lambda *_: None), \
             mock.patch.object(pb.signal, 'signal', lambda *_: None), \
             mock.patch.object(pb.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pb.select, 'select', fake_select):
            with self.assertRaises(Done):
                pb.main()
        self.assertTrue(any('CPU caps released' in m for m in logged), logged)

    def test_monitor_eof_uses_backoff_without_blocking_cpu_budget_sampling(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        fake = FakeSystem(base)
        classes = base / 'class'
        classes.mkdir()
        now = [0.0]
        step_count = [0]
        wait_timeouts = []

        def make_eof_mon():
            r, w = os.pipe()
            os.close(w)
            m = types.SimpleNamespace(stdout=os.fdopen(r, 'rb', buffering=0), wait=lambda: None)
            self.addCleanup(m.stdout.close)
            return m

        def fake_select(fds, _w, _x, timeout):
            # When monitor stdout is present (>1 fd alongside wake_r), report immediate EOF.
            if len(fds) > 1:
                return [fds[1]], [], []
            # Monitorless backoff wait: record timeout and advance clock cleanly.
            wait_timeouts.append(timeout)
            now[0] += timeout
            if now[0] >= 1.5:
                raise Done()
            return [], [], []

        real_step = pb.step

        def counting_step(*args):
            step_count[0] += 1
            return real_step(*args)

        real_clusters, real_handlers = pb.clusters, pb.KernelHandlers
        with mock.patch.object(pb, 'clusters', lambda: real_clusters(str(fake.sys), str(fake.dt))), \
             mock.patch.object(pb, 'KernelHandlers', lambda: real_handlers(str(classes))), \
             mock.patch.object(pb, 'load_config', dict), \
             mock.patch.object(pb, 'gpu_headroom', lambda conf: None), \
             mock.patch.object(pb, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pb, 'monitor', make_eof_mon), \
             mock.patch.object(pb, 'step', counting_step), \
             mock.patch.object(pb, 'log', lambda *_: None), \
             mock.patch.object(pb, 'write_status', lambda *_: None), \
             mock.patch.object(pb.signal, 'signal', lambda *_: None), \
             mock.patch.object(pb.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pb.select, 'select', fake_select):
            with self.assertRaises(Done):
                pb.main()
        # No 1-second blocking sleep; 100 ms sampling runs ~14 times over 1.5 s!
        self.assertTrue(all(dt <= pb.PERIOD + 1e-6 for dt in wait_timeouts), wait_timeouts)
        self.assertGreaterEqual(step_count[0], 13)

    def test_reverse_takeover_resets_stale_headroom_level(self):
        mac = self.mac()
        p12 = str(mac.policy(12))
        budget_p = pb.Policy(p12)
        headroom = mac.headroom()
        headroom_p = headroom.policies[0]
        pb.bind_shared_writers([budget_p], headroom)
        with CpuWrites() as cpu:
            # Drive headroom all the way down to floor.
            while headroom_p.level < len(headroom_p.ladder) - 1:
                headroom_p.lower()
            floor_level = headroom_p.level
            self.assertGreater(floor_level, 0)
            # Refused headroom release keeps floor_level pending.
            cpu.offline.add('policy12')
            headroom_p.end()
            self.assertEqual(headroom_p.level, floor_level)
            # Cluster comes back online; budget takes over and then releases to UNBOUNDED.
            cpu.offline.clear()
            budget_p.write(4500000)
            budget_p.end()
            self.assertEqual(mac.caps()['policy12'], pb.UNBOUNDED)
            # Headroom level & status must immediately reflect 0 / not capping, and lower() must work again!
            self.assertEqual(headroom_p.level, 0)
            self.assertFalse(headroom.capping)
            self.assertNotEqual(headroom.status()['state'], 'capping')
            headroom_p.lower()
            self.assertEqual(headroom_p.level, 1)
            self.assertEqual(mac.caps()['policy12'], headroom_p.ladder[1])

    def test_live_monitor_with_unknown_initial_profile_arms_poll_deadline(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        fake = FakeSystem(base)
        classes = base / 'class'
        classes.mkdir()
        r, w = os.pipe()
        mon = types.SimpleNamespace(stdout=os.fdopen(r, 'rb', buffering=0), wait=lambda: None)
        self.addCleanup(mon.stdout.close)
        self.addCleanup(lambda: os.close(w))
        seen_timeouts = []
        now = [0.0]
        calls = [0]

        def fake_active_profile():
            calls[0] += 1
            return None if calls[0] == 1 else 'balanced'

        def fake_select(fds, _w, _x, timeout):
            seen_timeouts.append(timeout)
            if len(seen_timeouts) == 1:
                now[0] += (timeout or 0.0)
                return [], [], []
            raise Done()

        real_clusters, real_handlers = pb.clusters, pb.KernelHandlers
        with mock.patch.object(pb, 'clusters', lambda: real_clusters(str(fake.sys), str(fake.dt))), \
             mock.patch.object(pb, 'KernelHandlers', lambda: real_handlers(str(classes))), \
             mock.patch.object(pb, 'load_config', dict), \
             mock.patch.object(pb, 'gpu_headroom', lambda conf: None), \
             mock.patch.object(pb, 'active_profile', fake_active_profile), \
             mock.patch.object(pb, 'monitor', lambda: mon), \
             mock.patch.object(pb, 'log', lambda *_: None), \
             mock.patch.object(pb, 'write_status', lambda *_: None), \
             mock.patch.object(pb.signal, 'signal', lambda *_: None), \
             mock.patch.object(pb.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pb.select, 'select', fake_select):
            with self.assertRaises(Done):
                pb.main()
        # First wait with profile=None MUST arm IDLE_RECHECK (never None!), second wait after 'balanced' becomes None.
        self.assertEqual(seen_timeouts[0], pb.IDLE_RECHECK)
        self.assertIsNone(seen_timeouts[1])

    def test_async_profile_discovery_nonblocking_timeout_and_resolution(self):
        # Verify AsyncProfileDiscovery never blocks on hung providers and resolves the second provider.
        class FakeHungProc:
            def __init__(self, output=None, rc=None):
                r, w = os.pipe()
                if output is not None:
                    os.write(w, output)
                    os.close(w)
                else:
                    self._w = w
                self.stdout = os.fdopen(r, 'rb', buffering=0)
                self._rc = rc
                self.killed = False

            def poll(self):
                return self._rc

            def kill(self):
                self.killed = True
                self._rc = -9
                if hasattr(self, '_w'):
                    try:
                        os.close(self._w)
                    except OSError:
                        pass

            def wait(self, timeout=None):
                return self._rc if self._rc is not None else 0

        procs = [FakeHungProc(output=None, rc=None), FakeHungProc(output=b's "balanced"\n', rc=0)]
        self.addCleanup(lambda: [p.stdout.close() for p in procs if not p.stdout.closed])
        created = []

        def fake_popen(*_a, **_kw):
            p = procs[len(created)]
            created.append(p)
            return p

        with mock.patch.object(pb.subprocess, 'Popen', side_effect=fake_popen):
            disc = pb.AsyncProfileDiscovery(timeout=5.0)
            disc.request(100.0)
            self.assertTrue(disc.active)
            # At t=100.1..104.9 (100 ms budget ticks): still non-blocking pending!
            self.assertEqual(disc.poll(100.1, []), (False, None))
            self.assertEqual(disc.poll(104.9, []), (False, None))
            # At t=105.0: hung provider 0 killed, provider 1 launched immediately!
            self.assertEqual(disc.poll(105.0, []), (False, None))
            self.assertTrue(procs[0].killed)
            self.assertEqual(len(created), 2)
            # Provider 1 responds cleanly.
            self.assertEqual(disc.poll(105.1, [procs[1].stdout]), (True, 'balanced'))
            self.assertFalse(disc.active)

    def test_r4_19_exit_between_polls_drains_stdout_through_eof(self):
        # Child exits with output buffered in pipe even when stdout was NOT in ready_fds.
        class ExitBetweenPollsProc:
            def __init__(self, first_chunk, second_chunk=b''):
                r, w = os.pipe()
                os.write(w, first_chunk)
                self._w = w
                self._second = second_chunk
                self.stdout = os.fdopen(r, 'rb', buffering=0)
                self._polls = 0

            def poll(self):
                self._polls += 1
                if self._polls == 1:
                    return None
                if self._w is not None:
                    if self._second:
                        os.write(self._w, self._second)
                    os.close(self._w)
                    self._w = None
                return 0

            def kill(self):
                pass

            def wait(self, timeout=None):
                raise AssertionError('blocking wait() must never be called')

        # Subcase 1: stdout not in ready_fds; exits on second poll() with full output in pipe.
        p1 = ExitBetweenPollsProc(b's "power-saver"\n')
        self.addCleanup(lambda: (not p1.stdout.closed) and p1.stdout.close())
        with mock.patch.object(pb.subprocess, 'Popen', return_value=p1):
            disc = pb.AsyncProfileDiscovery(timeout=5.0)
            disc.request(100.0)
            self.assertEqual(disc.poll(100.1, []), (False, None))
            self.assertEqual(disc.poll(100.2, []), (True, 'power-saver'))
            self.assertFalse(disc.active)

        # Subcase 2: partial chunk read on tick 1, remainder written on exit before tick 2.
        p2 = ExitBetweenPollsProc(b's "power-', b'saver"\n')
        self.addCleanup(lambda: (not p2.stdout.closed) and p2.stdout.close())
        with mock.patch.object(pb.subprocess, 'Popen', return_value=p2):
            disc = pb.AsyncProfileDiscovery(timeout=5.0)
            disc.request(100.0)
            self.assertEqual(disc.poll(100.1, [p2.stdout]), (False, None))
            self.assertEqual(disc.poll(100.2, []), (True, 'power-saver'))

    def test_r4_19_all_popen_failures_emit_completion_and_schedule_retry(self):
        # Direct unit test: all Popen() calls failing produces an explicit failed completion.
        with mock.patch.object(pb.subprocess, 'Popen', side_effect=OSError(errno.ENOMEM, 'no mem')):
            disc = pb.AsyncProfileDiscovery(timeout=5.0)
            self.assertFalse(disc.request(100.0))
            self.assertTrue(disc.active)
            self.assertTrue(disc.has_pending_failure)
            self.assertEqual(disc.poll(100.0, []), (True, None))
            self.assertFalse(disc.active)

        # End-to-end main() test (async mode): live monitor + cached 'balanced' profile,
        # monitor event fires while all Popen() fail -> bounded retry deadline MUST be armed
        # independently of cached profile, and once Popen() recovers it discovers 'power-saver'.
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        fake = FakeSystem(base)
        classes = base / 'class'
        classes.mkdir()
        r_mon, w_mon = os.pipe()
        mon = types.SimpleNamespace(stdout=os.fdopen(r_mon, 'rb', buffering=0))
        self.addCleanup(mon.stdout.close)
        self.addCleanup(lambda: os.close(w_mon))

        def make_ok_proc(profile_name):
            r, w = os.pipe()
            os.write(w, ('s "%s"\n' % profile_name).encode())
            os.close(w)
            p = types.SimpleNamespace(
                stdout=os.fdopen(r, 'rb', buffering=0),
                poll=lambda: 0,
                kill=lambda: None,
                wait=lambda *a, **k: (_ for _ in ()).throw(AssertionError('wait forbidden')),
            )
            self.addCleanup(lambda obj=p: (not obj.stdout.closed) and obj.stdout.close())
            return p

        popen_phase = ['init']
        popen_calls = [0]

        def fake_popen(*_a, **_kw):
            popen_calls[0] += 1
            if popen_phase[0] == 'init':
                return make_ok_proc('balanced')
            if popen_phase[0] == 'fail':
                raise OSError(errno.EAGAIN, 'spawn failed')
            return make_ok_proc('power-saver')

        now = [100.0]
        logged = []
        seen_timeouts = []
        step_idx = [0]

        def fake_select(fds, _w, _x, timeout):
            seen_timeouts.append(timeout)
            step_idx[0] += 1
            if step_idx[0] == 1:
                # Deliver initial async discovery result ('balanced').
                return [f for f in fds if f is not mon.stdout], [], []
            if step_idx[0] == 2:
                # Emit D-Bus change line while all Popen() calls fail!
                popen_phase[0] = 'fail'
                os.write(w_mon, b'{}\n')
                return [mon.stdout], [], []
            if step_idx[0] == 3:
                # Bounded retry deadline must have been armed (NOT None!).
                self.assertIsNotNone(timeout)
                self.assertLessEqual(timeout, pb.DISCOVERY_RETRY_INITIAL + 1e-6)
                popen_phase[0] = 'recover'
                now[0] += timeout
                return [], [], []
            if step_idx[0] == 4:
                # Deliver recovered async discovery ('power-saver').
                return [f for f in fds if f is not mon.stdout], [], []
            raise Done()

        real_clusters, real_handlers = pb.clusters, pb.KernelHandlers
        with mock.patch.object(pb, 'clusters', lambda: real_clusters(str(fake.sys), str(fake.dt))), \
             mock.patch.object(pb, 'KernelHandlers', lambda: real_handlers(str(classes))), \
             mock.patch.object(pb, 'load_config', dict), \
             mock.patch.object(pb, 'gpu_headroom', lambda conf: None), \
             mock.patch.object(pb, 'monitor', lambda: mon), \
             mock.patch.object(pb, 'log', logged.append), \
             mock.patch.object(pb, 'write_status', lambda *_: None), \
             mock.patch.object(pb.signal, 'signal', lambda *_: None), \
             mock.patch.object(pb.subprocess, 'Popen', side_effect=fake_popen), \
             mock.patch.object(pb.subprocess, 'run', side_effect=AssertionError('sync run forbidden')), \
             mock.patch.object(pb.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pb.select, 'select', fake_select):
            with self.assertRaises(Done):
                pb.main()
        self.assertTrue(any('CPU budget' in m and 'active' in m for m in logged), logged)

    def test_r4_20_zero_blocking_wait_early_eof_reaping_and_set_blocking_failure(self):
        # 1. Early EOF before exit status is ready + hung child reaping: NEVER calls wait().
        class NoWaitProc:
            def __init__(self, output=None, exit_on_poll=3):
                r, w = os.pipe()
                if output is not None:
                    os.write(w, output)
                    os.close(w)
                    self._w = None
                else:
                    self._w = w
                self.stdout = os.fdopen(r, 'rb', buffering=0)
                self._polls = 0
                self._exit_on_poll = exit_on_poll
                self.killed = False
                self._rc = None

            def poll(self):
                self._polls += 1
                if self._rc is not None:
                    return self._rc
                if self.killed and self._polls >= self._exit_on_poll:
                    self._rc = -9
                elif not self.killed and self._w is None and self._polls >= self._exit_on_poll:
                    self._rc = 0
                return self._rc

            def kill(self):
                self.killed = True
                if self._w is not None:
                    try:
                        os.close(self._w)
                    except OSError:
                        pass
                    self._w = None

            def wait(self, timeout=None):
                raise AssertionError('blocking wait() is forbidden')

        # Early EOF: output + EOF arrives immediately, exit status arrives on 3rd poll().
        p_eof = NoWaitProc(output=b's "power-saver"\n', exit_on_poll=3)
        self.addCleanup(lambda: (not p_eof.stdout.closed) and p_eof.stdout.close())
        with mock.patch.object(pb.subprocess, 'Popen', return_value=p_eof):
            disc = pb.AsyncProfileDiscovery(timeout=5.0)
            disc.request(100.0)
            self.assertEqual(disc.poll(100.01, [p_eof.stdout]), (False, None))
            # After EOF, stdout must NOT stay in fds() (no select() EOF spin!),
            # and next_deadline() must expose a short exit-poll deadline.
            self.assertEqual(disc.fds(), [])
            self.assertIsNotNone(disc.next_deadline())
            self.assertLess(disc.next_deadline(), 100.2)
            self.assertEqual(disc.poll(100.06, []), (False, None))
            self.assertEqual(disc.poll(100.11, []), (True, 'power-saver'))

        # Timeout kill + delayed kernel reap via subsequent poll() iterations (zero wait()).
        p_hung = NoWaitProc(output=None, exit_on_poll=4)
        p_ok = NoWaitProc(output=b's "balanced"\n', exit_on_poll=1)
        self.addCleanup(lambda: (not p_hung.stdout.closed) and p_hung.stdout.close())
        self.addCleanup(lambda: (not p_ok.stdout.closed) and p_ok.stdout.close())
        seq = [p_hung, p_ok]
        with mock.patch.object(pb.subprocess, 'Popen', side_effect=seq):
            disc = pb.AsyncProfileDiscovery(timeout=5.0)
            disc.request(100.0)
            self.assertEqual(disc.poll(105.0, []), (False, None))
            self.assertTrue(p_hung.killed)
            # p_hung still awaiting async poll() reaping while p_ok resolves cleanly.
            self.assertIsNotNone(disc._reaper.next_deadline())
            self.assertEqual(disc.poll(105.05, [p_ok.stdout]), (True, 'balanced'))
            # Reap ticks finish reaping p_hung without calling wait().
            for t in (105.10, 105.15, 105.20):
                disc.reap(t)
            self.assertIsNone(disc._reaper.next_deadline())

        # 2. Failed os.set_blocking() treated as provider failure (moves to provider 1).
        p_bad_nb = NoWaitProc(output=None, exit_on_poll=1)
        p_good = NoWaitProc(output=b's "performance"\n', exit_on_poll=1)
        self.addCleanup(lambda: (not p_bad_nb.stdout.closed) and p_bad_nb.stdout.close())
        self.addCleanup(lambda: (not p_good.stdout.closed) and p_good.stdout.close())
        real_set_blocking = os.set_blocking
        bad_fd = p_bad_nb.stdout.fileno()

        def fail_first_nb(fd, blocking):
            if fd == bad_fd:
                raise OSError(errno.EPERM, 'cannot set nonblocking')
            return real_set_blocking(fd, blocking)

        with mock.patch.object(pb.subprocess, 'Popen', side_effect=[p_bad_nb, p_good]), \
             mock.patch.object(pb.os, 'set_blocking', side_effect=fail_first_nb):
            disc = pb.AsyncProfileDiscovery(timeout=5.0)
            self.assertTrue(disc.request(200.0))
            self.assertTrue(p_bad_nb.killed)
            self.assertIs(disc.proc, p_good)
            self.assertEqual(disc.poll(200.05, [p_good.stdout]), (True, 'performance'))

        # 3. monitor() failing os.set_blocking() returns None without calling wait().
        p_mon_bad = NoWaitProc(output=None, exit_on_poll=1)
        self.addCleanup(lambda: (not p_mon_bad.stdout.closed) and p_mon_bad.stdout.close())
        with mock.patch.object(pb.subprocess, 'Popen', return_value=p_mon_bad), \
             mock.patch.object(pb.os, 'set_blocking', side_effect=OSError(errno.EINVAL, 'bad')):
            self.assertIsNone(pb.monitor())
            self.assertTrue(p_mon_bad.killed)

    def test_r4_20_monitor_incomplete_line_and_eof_never_block_budget_or_call_wait(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        fake = FakeSystem(base)
        classes = base / 'class'
        classes.mkdir()

        r_mon, w_mon = os.pipe()
        real_stdout = os.fdopen(r_mon, 'rb', buffering=0)
        self.addCleanup(real_stdout.close)

        class StrictStdout:
            def fileno(self):
                return real_stdout.fileno()
            def close(self):
                real_stdout.close()
            def readline(self, *a, **k):
                raise AssertionError('blocking readline() is forbidden on monitor')

        class StrictMonitor:
            def __init__(self):
                self.stdout = StrictStdout()
                self._polls = 0
                self.terminated = False

            def terminate(self):
                self.terminated = True

            def kill(self):
                self.terminated = True

            def poll(self):
                self._polls += 1
                return 0 if self._polls >= 3 else None

            def wait(self, *a, **k):
                raise AssertionError('blocking wait() is forbidden on monitor')

        mon = StrictMonitor()
        now = [100.0]
        step_count = [0]
        phase = [0]
        w_open = [True]

        def close_w():
            if w_open[0]:
                w_open[0] = False
                os.close(w_mon)
        self.addCleanup(close_w)

        def make_prof_proc(name):
            r, w = os.pipe()
            os.write(w, ('s "%s"\n' % name).encode())
            os.close(w)
            p = types.SimpleNamespace(
                stdout=os.fdopen(r, 'rb', buffering=0),
                poll=lambda: 0,
                kill=lambda: None,
                wait=lambda *a, **k: (_ for _ in ()).throw(AssertionError('wait forbidden')),
            )
            self.addCleanup(lambda obj=p: (not obj.stdout.closed) and obj.stdout.close())
            return p

        profile_replies = ['power-saver', 'power-saver', 'balanced']

        def fake_popen(*_a, **_kw):
            name = profile_replies.pop(0) if profile_replies else 'balanced'
            return make_prof_proc(name)

        real_step = pb.step

        def counting_step(*args):
            step_count[0] += 1
            return real_step(*args)

        def fake_select(fds, _w, _x, timeout):
            phase[0] += 1
            if phase[0] == 1:
                # Initial async discovery resolves 'power-saver' (zero sync active_profile!).
                return [f for f in fds if f is not mon.stdout], [], []
            if phase[0] == 2:
                # Write an INCOMPLETE monitor line (no newline): must NOT block!
                os.write(w_mon, b'{"type":"signal",')
                return [mon.stdout], [], []
            if phase[0] in (3, 4, 5):
                # Budget 100 ms ticks keep firing right on schedule while partial line is buffered!
                self.assertLessEqual(timeout, pb.PERIOD + 1e-6)
                now[0] += timeout
                return [], [], []
            if phase[0] == 6:
                # Complete the monitor line -> triggers async discovery.
                os.write(w_mon, b'"member":"PropertiesChanged"}\n')
                return [mon.stdout], [], []
            if phase[0] == 7:
                return [f for f in fds if f is not mon.stdout], [], []
            if phase[0] == 8:
                # Close monitor (EOF): must retire + reap via poll(), NEVER call wait()!
                close_w()
                return [mon.stdout], [], []
            if phase[0] in (9, 10, 11, 12):
                now[0] += (timeout or 0.05)
                return [], [], []
            raise Done()

        mon_calls = [0]

        def fake_monitor():
            mon_calls[0] += 1
            return mon if mon_calls[0] == 1 else None

        real_clusters, real_handlers = pb.clusters, pb.KernelHandlers
        with mock.patch.object(pb, 'clusters', lambda: real_clusters(str(fake.sys), str(fake.dt))), \
             mock.patch.object(pb, 'KernelHandlers', lambda: real_handlers(str(classes))), \
             mock.patch.object(pb, 'load_config', dict), \
             mock.patch.object(pb, 'gpu_headroom', lambda conf: None), \
             mock.patch.object(pb, 'monitor', fake_monitor), \
             mock.patch.object(pb, 'step', counting_step), \
             mock.patch.object(pb, 'log', lambda *_: None), \
             mock.patch.object(pb, 'write_status', lambda *_: None), \
             mock.patch.object(pb.signal, 'signal', lambda *_: None), \
             mock.patch.object(pb.subprocess, 'Popen', side_effect=fake_popen), \
             mock.patch.object(pb.subprocess, 'run', side_effect=AssertionError('sync run forbidden')), \
             mock.patch.object(pb.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pb.select, 'select', fake_select):
            with self.assertRaises(Done):
                pb.main()
        # Budget stepped at least 3 times while the partial monitor line sat buffered,
        # and mon was retired + reaped via poll() without ever calling wait() or readline()!
        self.assertGreaterEqual(step_count[0], 3)
        self.assertTrue(mon.terminated)
        self.assertGreaterEqual(mon._polls, 3)

    def test_r5_21_drain_tristate_eagain_error_and_strict_profile_validation(self):
        # 1. Process exits while pipe temporarily hits BlockingIOError ('again') with truncated
        #    fragment b's "power-': must keep waiting nonblockingly until genuine EOF, NEVER parse 'power-'!
        r1, w1 = os.pipe()
        os.write(w1, b's "power-')
        p1 = types.SimpleNamespace(
            stdout=os.fdopen(r1, 'rb', buffering=0),
            poll=lambda: 0,
            kill=lambda: None,
            wait=lambda *a, **k: (_ for _ in ()).throw(AssertionError('wait forbidden')),
        )
        self.addCleanup(lambda: (not p1.stdout.closed) and p1.stdout.close())
        w1_open = [True]
        def close_w1():
            if w1_open[0]:
                w1_open[0] = False
                os.close(w1)
        self.addCleanup(close_w1)

        with mock.patch.object(pb.subprocess, 'Popen', return_value=p1):
            disc = pb.AsyncProfileDiscovery(timeout=5.0)
            disc.request(100.0)
            # rc==0, but stdout has no EOF yet (EAGAIN after b's "power-'): must stay pending!
            self.assertEqual(disc.poll(100.1, [p1.stdout]), (False, None))
            self.assertTrue(disc.active)
            self.assertEqual(disc.fds(), [p1.stdout])
            self.assertIsNotNone(disc.next_deadline())
            # Now remaining bytes + genuine EOF arrive -> resolves cleanly to 'power-saver'!
            os.write(w1, b'saver"\n')
            close_w1()
            self.assertEqual(disc.poll(100.2, [p1.stdout]), (True, 'power-saver'))
            self.assertFalse(disc.active)

        # 2. Hard read OSError (EIO) after partial output must NOT be treated as EOF;
        #    provider fails over cleanly to provider 1 instead of returning truncated 'power-'!
        r_err, w_err = os.pipe()
        os.write(w_err, b's "power-')
        os.close(w_err)
        p_err = types.SimpleNamespace(
            stdout=os.fdopen(r_err, 'rb', buffering=0),
            poll=lambda: 0,
            kill=lambda: None,
        )
        r_ok, w_ok = os.pipe()
        os.write(w_ok, b's "balanced"\n')
        os.close(w_ok)
        p_ok = types.SimpleNamespace(
            stdout=os.fdopen(r_ok, 'rb', buffering=0),
            poll=lambda: 0,
            kill=lambda: None,
        )
        self.addCleanup(lambda: (not p_err.stdout.closed) and p_err.stdout.close())
        self.addCleanup(lambda: (not p_ok.stdout.closed) and p_ok.stdout.close())
        err_fd = p_err.stdout.fileno()
        err_reads = [0]
        real_read = os.read

        def read_then_eio(fd, n):
            if fd == err_fd:
                err_reads[0] += 1
                if err_reads[0] == 1:
                    return real_read(fd, n)
                raise OSError(errno.EIO, 'pipe read error')
            return real_read(fd, n)

        with mock.patch.object(pb.subprocess, 'Popen', side_effect=[p_err, p_ok]), \
             mock.patch.object(pb.os, 'read', side_effect=read_then_eio):
            disc = pb.AsyncProfileDiscovery(timeout=5.0)
            disc.request(200.0)
            # Provider 0 hits EIO -> falls over to Provider 1 (does NOT return 'power-'!).
            self.assertEqual(disc.poll(200.1, [p_err.stdout]), (False, None))
            self.assertIs(disc.proc, p_ok)
            self.assertEqual(disc.poll(200.2, [p_ok.stdout]), (True, 'balanced'))

        # 3. Truncated / incomplete / unknown profile outputs even at genuine EOF are rejected!
        for bad_out in (b's "power-', b's "balanc', b's "power-saver"', b's "unknown"\n', b's ""\n', b'\n'):
            r_b, w_b = os.pipe()
            os.write(w_b, bad_out)
            os.close(w_b)
            p_b = types.SimpleNamespace(
                stdout=os.fdopen(r_b, 'rb', buffering=0),
                poll=lambda: 0,
                kill=lambda: None,
            )
            self.addCleanup(lambda obj=p_b: (not obj.stdout.closed) and obj.stdout.close())
            with mock.patch.object(pb.subprocess, 'Popen', return_value=p_b):
                disc = pb.AsyncProfileDiscovery(providers=(pb.PPD[0],), timeout=5.0)
                disc.request(300.0)
                self.assertEqual(disc.poll(300.1, [p_b.stdout]), (True, None), bad_out)

    def test_r5_22_signal_during_kernel_handoff_deferred_and_restores_balanced(self):
        # 1. SIGTERM arriving immediately after writing 'low-power' to apple-clpc (before
        #    hand_over() finishes readback/returns) MUST be deferred so handoff bookkeeping
        #    completes and shutdown restores apple-clpc back to 'balanced'!
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        fake = FakeSystem(base)
        classes = base / 'class'
        classes.mkdir()
        profile_path = handler(classes, profile='balanced')

        r_mon, w_mon = os.pipe()
        mon = types.SimpleNamespace(stdout=os.fdopen(r_mon, 'rb', buffering=0), terminate=lambda: None, poll=lambda: 0)
        self.addCleanup(mon.stdout.close)
        self.addCleanup(lambda: os.close(w_mon))

        signals = {}
        status = []
        sig_fired = [False]
        real_open = open

        class SignalAfterWriteFile:
            def __init__(self, f):
                self._f = f
            def __enter__(self):
                return self
            def write(self, data):
                res = self._f.write(data)
                self._f.flush()
                if not sig_fired[0] and data == 'low-power':
                    sig_fired[0] = True
                    # Deliver SIGTERM right after kernel write succeeds, before hand_over() returns!
                    signals[pb.signal.SIGTERM](pb.signal.SIGTERM, None)
                return res
            def __exit__(self, *exc):
                return self._f.__exit__(*exc)

        def wrapped_open(path, mode='r', *args, **kwargs):
            f = real_open(path, mode, *args, **kwargs)
            if str(path) == str(profile_path) and 'w' in mode:
                return SignalAfterWriteFile(f)
            return f

        real_clusters, real_handlers = pb.clusters, pb.KernelHandlers
        with mock.patch.object(pb, 'clusters', lambda: real_clusters(str(fake.sys), str(fake.dt))), \
             mock.patch.object(pb, 'KernelHandlers', lambda: real_handlers(str(classes))), \
             mock.patch.object(pb, 'load_config', dict), \
             mock.patch.object(pb, 'gpu_headroom', lambda conf: None), \
             mock.patch.object(pb, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pb, 'monitor', lambda: mon), \
             mock.patch.object(pb, 'log', lambda *_: None), \
             mock.patch.object(pb, 'write_status', status.append), \
             mock.patch.object(pb.signal, 'signal', signals.__setitem__), \
             mock.patch('builtins.open', side_effect=wrapped_open):
            pb.main()

        self.assertTrue(sig_fired[0])
        self.assertEqual(profile_path.read_text().strip(), 'balanced')
        self.assertEqual(status[-1], {'profile': None, 'capping': False})

        # 2. Failed write in KernelHandlers.hand_over() rolls back self.wrote cleanly.
        profile_path.write_text('balanced\n')
        kh = pb.KernelHandlers(str(classes))
        with mock.patch.object(pb, 'open', failing_writes(errno.EIO), create=True), \
             mock.patch.object(pb, 'log', lambda *_: None):
            kh.hand_over('power-saver')
        self.assertEqual(kh.wrote, {})

        # 3. Self-pipe wakes real select() immediately on SIGTERM even with timeout=None.
        profile_path.write_text('balanced\n')
        signals2 = {}
        r2, w2 = os.pipe()
        mon2 = types.SimpleNamespace(stdout=os.fdopen(r2, 'rb', buffering=0), terminate=lambda: None, poll=lambda: 0)
        self.addCleanup(mon2.stdout.close)
        self.addCleanup(lambda: os.close(w2))
        real_select = pb.select.select

        def select_and_sigterm(watched, _w, _x, timeout):
            self.assertIsNone(timeout)
            signals2[pb.signal.SIGTERM](pb.signal.SIGTERM, None)
            return real_select(watched, _w, _x, 1.0)

        with mock.patch.object(pb, 'clusters', lambda: real_clusters(str(fake.sys), str(fake.dt))), \
             mock.patch.object(pb, 'KernelHandlers', lambda: real_handlers(str(classes))), \
             mock.patch.object(pb, 'load_config', dict), \
             mock.patch.object(pb, 'gpu_headroom', lambda conf: None), \
             mock.patch.object(pb, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pb, 'monitor', lambda: mon2), \
             mock.patch.object(pb, 'log', lambda *_: None), \
             mock.patch.object(pb, 'write_status', lambda *_: None), \
             mock.patch.object(pb.signal, 'signal', signals2.__setitem__), \
             mock.patch.object(pb.select, 'select', select_and_sigterm):
            pb.main()
        self.assertEqual(profile_path.read_text().strip(), 'balanced')

    def test_r6_06_exceptional_exit_releases_kernel_handler_and_caps_with_isolation(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        fake = FakeSystem(base)
        classes = base / 'class'
        classes.mkdir()
        profile_path = handler(classes, profile='balanced')
        r_mon, w_mon = os.pipe()
        mon = types.SimpleNamespace(stdout=os.fdopen(r_mon, 'rb', buffering=0), terminate=lambda: None, poll=lambda: None)
        self.addCleanup(mon.stdout.close)
        self.addCleanup(lambda: os.close(w_mon))

        # Inject a failure in one cluster's end() to prove error isolation so the
        # other cluster AND kernel.release() STILL restore hardware cleanly!
        real_clusters, real_handlers = pb.clusters, pb.KernelHandlers
        built = []

        def make_clusters():
            cl = real_clusters(str(fake.sys), str(fake.dt))
            built.extend(cl)
            orig_end0 = cl[0].end
            def exploding_end():
                orig_end0()
                raise RuntimeError('cluster0 end boom')
            cl[0].end = exploding_end
            return cl

        status = []

        def boom_select(*_):
            self.assertEqual(profile_path.read_text().strip(), 'low-power')
            # Also manually cap cluster1 to confirm cluster1.end() runs despite cluster0 exploding!
            built[1].write(1704000)
            raise OSError(errno.EIO, 'budget loop boom')

        with mock.patch.object(pb, 'clusters', make_clusters), \
             mock.patch.object(pb, 'KernelHandlers', lambda: real_handlers(str(classes))), \
             mock.patch.object(pb, 'load_config', dict), \
             mock.patch.object(pb, 'gpu_headroom', lambda conf: None), \
             mock.patch.object(pb, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pb, 'monitor', lambda: mon), \
             mock.patch.object(pb, 'log', lambda *_: None), \
             mock.patch.object(pb, 'write_status', status.append), \
             mock.patch.object(pb.signal, 'signal', lambda *_: None), \
             mock.patch.object(pb.select, 'select', boom_select):
            with self.assertRaisesRegex(OSError, 'budget loop boom'):
                pb.main()

        # Original exception propagated; kernel handler restored to balanced AND
        # cluster1 cap dropped to UNBOUNDED despite cluster0 raising!
        self.assertEqual(profile_path.read_text().strip(), 'balanced')
        self.assertEqual(int((fake.sys / 'cpufreq' / 'policy2' / 'scaling_max_freq').read_text().strip()),
                         pb.UNBOUNDED)
        self.assertEqual(status[-1], {'profile': None, 'capping': False})

    def test_r6_11_failed_kernel_handoff_retried_and_release_retries_and_retains(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        fake = FakeSystem(base)
        classes = base / 'class'
        classes.mkdir()
        profile_path = handler(classes, profile='balanced')

        # 1. Start in power-saver (sets low-power), transition to balanced while the
        #    first write of 'balanced' raises EBUSY -> next select timeout MUST be finite
        #    (next_kernel_retry), and retry succeeds leaving handler in 'balanced'!
        r_mon, w_mon = os.pipe()
        mon = types.SimpleNamespace(stdout=os.fdopen(r_mon, 'rb', buffering=0), terminate=lambda: None, poll=lambda: None)
        self.addCleanup(mon.stdout.close)
        self.addCleanup(lambda: os.close(w_mon))

        real_open = open
        fail_balanced_writes = {'remaining': 0}

        def flakey_profile_open(path, mode='r', *args, **kwargs):
            if str(path) == str(profile_path) and 'w' in mode and fail_balanced_writes['remaining'] > 0:
                fail_balanced_writes['remaining'] -= 1
                raise OSError(errno.EBUSY, 'transient clpc write busy')
            return real_open(path, mode, *args, **kwargs)

        profiles = ['power-saver', 'balanced']
        cur_prof = ['power-saver']
        def next_prof():
            if profiles:
                cur_prof[0] = profiles.pop(0)
            return cur_prof[0]

        now = [100.0]
        signals = {}
        phase = [0]
        obs = {}

        def fake_select(watched, _w, _x, timeout):
            phase[0] += 1
            if phase[0] == 1:
                self.assertEqual(profile_path.read_text().strip(), 'low-power')
                # Switch to balanced while first write fails with EBUSY!
                fail_balanced_writes['remaining'] = 1
                os.write(w_mon, b'{}\n')
                return [mon.stdout], [], []
            if phase[0] == 2:
                # Handler is STILL low-power -> next_kernel_retry MUST be armed (finite, NOT None)!
                obs['after_fail_handler'] = profile_path.read_text().strip()
                obs['retry_timeout'] = timeout
                self.assertIsNotNone(timeout)
                self.assertLessEqual(timeout, pb.KERNEL_RETRY_INITIAL + 1e-6)
                now[0] += timeout
                return [], [], []
            if phase[0] == 3:
                # Retry succeeded -> handler is now 'balanced' and timeout is None!
                obs['after_retry_handler'] = profile_path.read_text().strip()
                obs['idle_timeout'] = timeout
                signals[pb.signal.SIGTERM](pb.signal.SIGTERM, None)
                return [], [], []
            return [], [], []

        real_clusters, real_handlers = pb.clusters, pb.KernelHandlers
        with mock.patch.object(pb, 'clusters', lambda: real_clusters(str(fake.sys), str(fake.dt))), \
             mock.patch.object(pb, 'KernelHandlers', lambda: real_handlers(str(classes))), \
             mock.patch.object(pb, 'load_config', dict), \
             mock.patch.object(pb, 'gpu_headroom', lambda conf: None), \
             mock.patch.object(pb, 'active_profile', next_prof), \
             mock.patch.object(pb, 'monitor', lambda: mon), \
             mock.patch.object(pb, 'log', lambda *_: None), \
             mock.patch.object(pb, 'write_status', lambda *_: None), \
             mock.patch.object(pb.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pb.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pb.select, 'select', fake_select), \
             mock.patch('builtins.open', side_effect=flakey_profile_open):
            pb.main()

        self.assertEqual(obs['after_fail_handler'], 'low-power')
        self.assertEqual(obs['after_retry_handler'], 'balanced')
        self.assertIsNone(obs['idle_timeout'])

        # 2. Transient release() failure retries within deadline and restores 'balanced';
        #    persistent release() failure retains unresolved ownership in self.wrote!
        profile_path.write_text('balanced\n')
        kh = pb.KernelHandlers(str(classes))
        with mock.patch.object(pb, 'log', lambda *_: None):
            kh.hand_over('power-saver')
            self.assertEqual(profile_path.read_text().strip(), 'low-power')
            self.assertEqual(kh.wrote, {'platform-profile-0': 'low-power'})

            # Single-shot failure retains self.wrote (does NOT discard ownership!).
            fail_balanced_writes['remaining'] = 1
            with mock.patch('builtins.open', side_effect=flakey_profile_open):
                unresolved = kh.release()
            self.assertEqual(unresolved, {'platform-profile-0': 'low-power'})
            self.assertEqual(kh.wrote, {'platform-profile-0': 'low-power'})

            # Transient failure with bounded deadline retries and succeeds cleanly!
            fail_balanced_writes['remaining'] = 2
            with mock.patch('builtins.open', side_effect=flakey_profile_open), \
                 mock.patch.object(pb.time, 'sleep', lambda _dt: None):
                unresolved2 = kh.release(deadline=pb.time.monotonic() + 1.0, retry_interval=0.01)
            self.assertEqual(unresolved2, {})
            self.assertEqual(kh.wrote, {})
            self.assertEqual(profile_path.read_text().strip(), 'balanced')

            # Device identity recheck on release(): if platform-profile-0 is rebound
            # to a different driver name, release() MUST NOT write to it!
            kh.hand_over('power-saver')
            self.assertEqual(profile_path.read_text().strip(), 'low-power')
            (classes / 'platform-profile-0' / 'name').write_text('other-driver\n')
            unresolved3 = kh.release()
            self.assertEqual(unresolved3, {})
            self.assertEqual(profile_path.read_text().strip(), 'low-power')
            (classes / 'platform-profile-0' / 'name').write_text('apple-clpc\n')

    def test_r7_14_shutdown_retries_transient_cpufreq_release_and_reports_unresolved(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        fake = FakeSystem(base)
        r_mon, w_mon = os.pipe()
        mon = types.SimpleNamespace(stdout=os.fdopen(r_mon, 'rb', buffering=0), terminate=lambda: None, poll=lambda: None)
        self.addCleanup(mon.stdout.close)
        self.addCleanup(lambda: os.close(w_mon))

        real_clusters, real_handlers = pb.clusters, pb.KernelHandlers
        built = []
        def make_clusters():
            cl = real_clusters(str(fake.sys), str(fake.dt))
            built.extend(cl)
            return cl

        # Case 1: Transient EBUSY on first UNBOUNDED write during exceptional shutdown ->
        # bounded retry drops cap cleanly and publishes capping=False!
        cap_file = fake.sys / 'cpufreq' / 'policy2' / 'scaling_max_freq'
        real_os_open = pb.os.open
        ebusy_left = {'n': 0}
        def flakey_os_open(path, flags, *args, **kwargs):
            if str(path) == str(cap_file) and ebusy_left['n'] > 0:
                ebusy_left['n'] -= 1
                raise OSError(errno.EBUSY, 'transient cpufreq busy')
            return real_os_open(path, flags, *args, **kwargs)

        status = []
        def boom_select(*_):
            built[1].write(1704000)
            self.assertEqual(int(cap_file.read_text().strip()), 1704000)
            ebusy_left['n'] = 1
            raise OSError(errno.EIO, 'loop crash')

        with mock.patch.object(pb, 'clusters', make_clusters), \
             mock.patch.object(pb, 'KernelHandlers', lambda: real_handlers(str(base / 'empty'))), \
             mock.patch.object(pb, 'load_config', dict), \
             mock.patch.object(pb, 'gpu_headroom', lambda conf: None), \
             mock.patch.object(pb, 'active_profile', lambda: 'balanced'), \
             mock.patch.object(pb, 'monitor', lambda: mon), \
             mock.patch.object(pb, 'log', lambda *_: None), \
             mock.patch.object(pb, 'write_status', status.append), \
             mock.patch.object(pb.signal, 'signal', lambda *_: None), \
             mock.patch.object(pb.time, 'sleep', lambda _dt: None), \
             mock.patch.object(pb.select, 'select', boom_select), \
             mock.patch.object(pb.os, 'open', side_effect=flakey_os_open):
            with self.assertRaisesRegex(OSError, 'loop crash'):
                pb.main()

        self.assertEqual(ebusy_left['n'], 0)
        self.assertEqual(int(cap_file.read_text().strip()), pb.UNBOUNDED)
        self.assertEqual(built[1]._writer.pending_owners, set())
        self.assertEqual(status[-1], {'profile': None, 'capping': False})

        # Case 2: Persistent EBUSY exhausts shutdown deadline -> reports capping=True + unresolved_caps!
        built.clear()
        status.clear()
        r_mon2, w_mon2 = os.pipe()
        mon2 = types.SimpleNamespace(stdout=os.fdopen(r_mon2, 'rb', buffering=0), terminate=lambda: None, poll=lambda: None)
        self.addCleanup(mon2.stdout.close)
        self.addCleanup(lambda: os.close(w_mon2))
        now = [100.0]
        def advance_sleep(dt):
            now[0] += dt
        def boom_persist(*_):
            built[1].write(1704000)
            ebusy_left['n'] = 999
            raise OSError(errno.EIO, 'loop crash 2')

        with mock.patch.object(pb, 'clusters', make_clusters), \
             mock.patch.object(pb, 'KernelHandlers', lambda: real_handlers(str(base / 'empty'))), \
             mock.patch.object(pb, 'load_config', dict), \
             mock.patch.object(pb, 'gpu_headroom', lambda conf: None), \
             mock.patch.object(pb, 'active_profile', lambda: 'balanced'), \
             mock.patch.object(pb, 'monitor', lambda: mon2), \
             mock.patch.object(pb, 'log', lambda *_: None), \
             mock.patch.object(pb, 'write_status', status.append), \
             mock.patch.object(pb.signal, 'signal', lambda *_: None), \
             mock.patch.object(pb.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pb.time, 'sleep', advance_sleep), \
             mock.patch.object(pb.select, 'select', boom_persist), \
             mock.patch.object(pb.os, 'open', side_effect=flakey_os_open):
            with self.assertRaisesRegex(OSError, 'loop crash 2'):
                pb.main()

        self.assertTrue(status[-1]['capping'])
        self.assertIn('policy2', status[-1]['unresolved_caps'])

    def test_r7_15_kernel_handler_ambiguous_readback_replacement_identity_and_missing_balanced(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        classes = base / 'class'
        classes.mkdir()
        profile_path = handler(classes, choices='low-power balanced performance', profile='balanced')

        # Case 1: Owned low-power -> ignored 'performance' write + readback EIO ->
        # shutdown release() MUST still recognize confirmed low-power ownership and restore balanced!
        kh = pb.KernelHandlers(str(classes))
        with mock.patch.object(pb, 'log', lambda *_: None):
            kh.hand_over('power-saver')
            self.assertEqual(profile_path.read_text().strip(), 'low-power')

            real_open = open
            class NoopWriter:
                def __enter__(self): return self
                def write(self, _data): return len(_data)
                def __exit__(self, *a): return False

            read_calls = [0]

            def ignore_perf_write_and_fail_rb(p, mode='r', *a, **k):
                if str(p) == str(profile_path):
                    if 'w' in mode:
                        return NoopWriter()
                    if 'r' in mode:
                        read_calls[0] += 1
                        if read_calls[0] == 2:
                            raise OSError(errno.EIO, 'readback failed after ignored write')
                return real_open(p, mode, *a, **k)

            with mock.patch('builtins.open', side_effect=ignore_perf_write_and_fail_rb):
                kh.hand_over('performance')
            self.assertEqual(read_calls[0], 2)
            # Disk STILL reads 'low-power'; release() MUST restore it to 'balanced'!
            self.assertEqual(profile_path.read_text().strip(), 'low-power')
            self.assertEqual(kh.release(), {})
            self.assertEqual(profile_path.read_text().strip(), 'balanced')

        # Case 2: Same-driver ('apple-clpc') device replacement at same pathname ->
        # release() MUST detect changed inode/realpath and NOT touch replacement device!
        import shutil
        with mock.patch.object(pb, 'log', lambda *_: None):
            kh2 = pb.KernelHandlers(str(classes))
            kh2.hand_over('power-saver')
            self.assertEqual(profile_path.read_text().strip(), 'low-power')
            # Replace directory with a brand-new device at the same path & same driver name!
            shutil.rmtree(classes / 'platform-profile-0')
            new_prof = handler(classes, name='apple-clpc', profile='low-power')
            self.assertEqual(kh2.release(), {})
            # Replacement device MUST remain untouched ('low-power')!
            self.assertEqual(new_prof.read_text().strip(), 'low-power')

        # Case 3: Owned low-power handler temporarily omits 'balanced' from choices ->
        # release() MUST retain unresolved ownership instead of returning {}!
        new_prof.write_text('balanced\n')
        (classes / 'platform-profile-0' / 'choices').write_text('low-power balanced\n')
        with mock.patch.object(pb, 'log', lambda *_: None):
            kh3 = pb.KernelHandlers(str(classes))
            kh3.hand_over('power-saver')
            self.assertEqual(new_prof.read_text().strip(), 'low-power')
            (classes / 'platform-profile-0' / 'choices').write_text('low-power performance\n')
            unresolved = kh3.release()
            self.assertEqual(unresolved, {'platform-profile-0': 'low-power'})
            self.assertEqual(kh3.wrote, {'platform-profile-0': 'low-power'})
            # Once 'balanced' reappears in choices, release() restores it cleanly!
            (classes / 'platform-profile-0' / 'choices').write_text('low-power balanced performance\n')
            self.assertEqual(kh3.release(), {})
            self.assertEqual(new_prof.read_text().strip(), 'balanced')

    def test_r7_16_initial_kernel_enum_failure_enters_event_loop_with_retry(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        classes = base / 'class'
        classes.mkdir()
        profile_path = handler(classes, profile='balanced')
        r_mon, w_mon = os.pipe()
        mon = types.SimpleNamespace(stdout=os.fdopen(r_mon, 'rb', buffering=0), terminate=lambda: None, poll=lambda: None)
        self.addCleanup(mon.stdout.close)
        self.addCleanup(lambda: os.close(w_mon))

        real_listdir = pb.os.listdir
        fail_enum = {'remaining': 2}  # fail startup probe + initial hand_over, then recover!
        def flakey_listdir(p):
            if str(p) == str(classes) and fail_enum['remaining'] > 0:
                fail_enum['remaining'] -= 1
                raise OSError(errno.EIO, 'transient sysfs enum failure')
            return real_listdir(p)

        now = [100.0]
        signals = {}
        phase = [0]
        obs = {}

        def fake_select(watched, _w, _x, timeout):
            phase[0] += 1
            if phase[0] == 1:
                # Entered active event loop (did NOT call signal.pause()) with finite retry timeout!
                obs['p1_timeout'] = timeout
                self.assertIsNotNone(timeout)
                self.assertLessEqual(timeout, pb.KERNEL_RETRY_INITIAL + 1e-6)
                now[0] += timeout
                return [], [], []
            obs['p2_profile'] = profile_path.read_text().strip()
            signals[pb.signal.SIGTERM](pb.signal.SIGTERM, None)
            return [], [], []

        real_handlers = pb.KernelHandlers
        with mock.patch.object(pb, 'clusters', lambda: None), \
             mock.patch.object(pb, 'KernelHandlers', lambda: real_handlers(str(classes))), \
             mock.patch.object(pb, 'load_config', dict), \
             mock.patch.object(pb, 'gpu_headroom', lambda conf: None), \
             mock.patch.object(pb, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pb, 'monitor', lambda: mon), \
             mock.patch.object(pb, 'log', lambda *_: None), \
             mock.patch.object(pb, 'write_status', lambda *_: None), \
             mock.patch.object(pb.os, 'listdir', side_effect=flakey_listdir), \
             mock.patch.object(pb.signal, 'pause', side_effect=AssertionError('must not pause on enum failure')), \
             mock.patch.object(pb.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pb.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pb.select, 'select', fake_select):
            pb.main()

        self.assertEqual(obs['p2_profile'], 'low-power')

    def test_r8_16_headroom_shutdown_isolates_per_policy_exceptions_and_unregisters_atexit(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        for pname, cpus in (('policy0', '0 1'), ('policy1', '2 3')):
            pdir = base / pname
            pdir.mkdir(parents=True)
            (pdir / 'related_cpus').write_text(cpus + '\n')
            (pdir / 'cpuinfo_min_freq').write_text('1500000\n')
            (pdir / 'cpuinfo_max_freq').write_text('3000000\n')
            (pdir / 'scaling_max_freq').write_text('3000000\n')
            (pdir / 'scaling_available_frequencies').write_text('1500000 2242800 3000000\n')
        p0_file = base / 'policy0' / 'scaling_max_freq'
        p1_file = base / 'policy1' / 'scaling_max_freq'

        class BoomAfterReleasePolicy(pb.SteppedPolicy):
            def __init__(self, *a, **k):
                super().__init__(*a, **k)
                self.end_calls = 0

            def end(self):
                self.end_calls += 1
                super().end()
                raise RuntimeError('policy0 end boom')

        pol0 = BoomAfterReleasePolicy(str(base / 'policy0'), 0.5)
        pol1 = pb.SteppedPolicy(str(base / 'policy1'), 0.5)
        headroom = pb.GpuHeadroom([pol0, pol1], pb.GpuStats(str(base / 'none')), find_temp=lambda: None)
        pb.bind_shared_writers([], headroom)
        # Cap BOTH policies independently!
        pol0.lower()
        pol1.lower()
        self.assertEqual(p0_file.read_text().strip(), '2242800')
        self.assertEqual(p1_file.read_text().strip(), '2242800')
        headroom.said = True

        r_mon, w_mon = os.pipe()
        mon = types.SimpleNamespace(stdout=os.fdopen(r_mon, 'rb', buffering=0), terminate=lambda: None, poll=lambda: None)
        self.addCleanup(mon.stdout.close)
        self.addCleanup(lambda: os.close(w_mon))

        statuses = []
        unregistered = []
        signals = {}

        def stop_on_first_select(*_):
            signals[pb.signal.SIGTERM](pb.signal.SIGTERM, None)
            return [], [], []

        real_handlers = pb.KernelHandlers
        with mock.patch.object(pb, 'clusters', lambda: None), \
             mock.patch.object(pb, 'KernelHandlers', lambda: real_handlers(str(base / 'empty'))), \
             mock.patch.object(pb, 'load_config', dict), \
             mock.patch.object(pb, 'gpu_headroom', lambda conf: headroom), \
             mock.patch.object(pb, 'active_profile', lambda: 'balanced'), \
             mock.patch.object(pb, 'monitor', lambda: mon), \
             mock.patch.object(pb, 'log', lambda *_: None), \
             mock.patch.object(pb, 'write_status', lambda st: statuses.append(dict(st))), \
             mock.patch.object(pb.atexit, 'register', lambda fn: None), \
             mock.patch.object(pb.atexit, 'unregister', lambda fn: unregistered.append(fn)), \
             mock.patch.object(pb.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pb.select, 'select', stop_on_first_select):
            pb.main()

        # Policy0 raised in end(), yet policy1 MUST ALSO have released its cap!
        self.assertGreaterEqual(pol0.end_calls, 1)
        self.assertEqual(p0_file.read_text().strip(), str(pb.UNBOUNDED))
        self.assertEqual(p1_file.read_text().strip(), str(pb.UNBOUNDED))
        self.assertFalse(statuses[-1]['capping'])
        self.assertNotIn('unresolved_caps', statuses[-1])
        self.assertIn(headroom.end, unregistered)

    def test_r8_17_kernel_handler_mid_operation_replacement_blocked_by_pinned_fd_fstat(self):
        import shutil
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        classes = base / 'class'
        classes.mkdir()
        profile_path = handler(classes, name='apple-clpc', choices='low-power balanced performance', profile='balanced')

        # Subcase A: Replace handler with a NEW same-name ('apple-clpc') device
        # AFTER release() reads profile and BEFORE release() writes 'balanced'!
        kh = pb.KernelHandlers(str(classes))
        with mock.patch.object(pb, 'log', lambda *_: None):
            kh.hand_over('power-saver')
            self.assertEqual(profile_path.read_text().strip(), 'low-power')
            orig_pin = kh._pin_and_inspect
            replaced = {'done': False, 'new_prof': None}

            def pin_then_replace(dev):
                res = orig_pin(dev)
                if not replaced['done']:
                    replaced['done'] = True
                    shutil.rmtree(classes / dev)
                    replaced['new_prof'] = handler(classes, name='apple-clpc',
                                                   choices='low-power balanced performance',
                                                   profile='low-power')
                return res

            with mock.patch.object(kh, '_pin_and_inspect', side_effect=pin_then_replace):
                unresolved = kh.release()
            self.assertEqual(unresolved, {})
            self.assertEqual(kh.wrote, {})
            # New replacement device MUST remain untouched ('low-power')!
            self.assertEqual(replaced['new_prof'].read_text().strip(), 'low-power')

        # Subcase B: Replace enumerated 'apple-clpc' with a DIFFERENT driver
        # AFTER devices() lists it and BEFORE hand_over() pins/writes it!
        shutil.rmtree(classes / 'platform-profile-0')
        handler(classes, name='apple-clpc', choices='low-power balanced', profile='balanced')
        kh2 = pb.KernelHandlers(str(classes))
        orig_devices = kh2.devices
        other_prof = [None]

        def devices_then_swap_driver():
            devs = orig_devices()
            shutil.rmtree(classes / 'platform-profile-0')
            other_prof[0] = handler(classes, name='other-driver', choices='low-power balanced', profile='balanced')
            return devs

        with mock.patch.object(pb, 'log', lambda *_: None), \
             mock.patch.object(kh2, 'devices', side_effect=devices_then_swap_driver):
            state, held = kh2.hand_over('power-saver')
        self.assertIsNone(held)
        self.assertEqual(state, {})
        self.assertEqual(other_prof[0].read_text().strip(), 'balanced')
        self.assertTrue(kh2.needs_retry)

        # Subcase C: Replace with a NEW 'apple-clpc' device AFTER hand_over()
        # reads profile and BEFORE _write_profile_in_dir() writes 'low-power'!
        shutil.rmtree(classes / 'platform-profile-0')
        handler(classes, name='apple-clpc', choices='low-power balanced', profile='balanced')
        kh3 = pb.KernelHandlers(str(classes))
        orig_pin3 = kh3._pin_and_inspect
        swapped3 = [None]

        def pin_then_replace_handover(dev):
            res = orig_pin3(dev)
            if swapped3[0] is None:
                shutil.rmtree(classes / dev)
                swapped3[0] = handler(classes, name='apple-clpc', choices='low-power balanced', profile='balanced')
            return res

        with mock.patch.object(pb, 'log', lambda *_: None), \
             mock.patch.object(kh3, '_pin_and_inspect', side_effect=pin_then_replace_handover):
            state3, held3 = kh3.hand_over('power-saver')
        self.assertIsNone(held3)
        self.assertEqual(state3, {})
        self.assertEqual(swapped3[0].read_text().strip(), 'balanced')
        self.assertTrue(kh3.needs_retry)

    def test_r8_18_missing_runtime_choice_arms_kernel_retry_and_reconciles(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        classes = base / 'class'
        classes.mkdir()
        profile_path = handler(classes, choices='low-power balanced performance', profile='balanced')
        choices_path = classes / 'platform-profile-0' / 'choices'

        r_mon, w_mon = os.pipe()
        mon = types.SimpleNamespace(stdout=os.fdopen(r_mon, 'rb', buffering=0), terminate=lambda: None, poll=lambda: None)
        self.addCleanup(mon.stdout.close)
        self.addCleanup(lambda: os.close(w_mon))

        cur_prof = ['power-saver']
        now = [100.0]
        signals = {}
        phase = [0]
        obs = {}

        def fake_select(watched, _w, _x, timeout):
            phase[0] += 1
            if phase[0] == 1:
                self.assertEqual(profile_path.read_text().strip(), 'low-power')
                # Remove 'balanced' from choices and switch profile to 'balanced'!
                choices_path.write_text('low-power performance\n')
                cur_prof[0] = 'balanced'
                os.write(w_mon, b'changed\n')
                return [mon.stdout], [], []
            if phase[0] == 2:
                # Daemon still owns 'low-power' while 'balanced' is missing ->
                # MUST arm finite next_kernel_retry timeout (NEVER None)!
                obs['p2_profile'] = profile_path.read_text().strip()
                obs['p2_timeout'] = timeout
                self.assertIsNotNone(timeout)
                self.assertLessEqual(timeout, pb.KERNEL_RETRY_INITIAL + 1e-6)
                # Restore 'balanced' in choices and advance to retry deadline!
                choices_path.write_text('low-power balanced performance\n')
                now[0] += timeout
                return [], [], []
            obs['p3_profile'] = profile_path.read_text().strip()
            obs['p3_timeout'] = timeout
            signals[pb.signal.SIGTERM](pb.signal.SIGTERM, None)
            return [], [], []

        real_handlers = pb.KernelHandlers
        with mock.patch.object(pb, 'clusters', lambda: None), \
             mock.patch.object(pb, 'KernelHandlers', lambda: real_handlers(str(classes))), \
             mock.patch.object(pb, 'load_config', dict), \
             mock.patch.object(pb, 'gpu_headroom', lambda conf: None), \
             mock.patch.object(pb, 'active_profile', lambda: cur_prof[0]), \
             mock.patch.object(pb, 'monitor', lambda: mon), \
             mock.patch.object(pb, 'log', lambda *_: None), \
             mock.patch.object(pb, 'write_status', lambda *_: None), \
             mock.patch.object(pb.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pb.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pb.select, 'select', fake_select):
            pb.main()

        self.assertEqual(obs['p2_profile'], 'low-power')
        self.assertEqual(obs['p3_profile'], 'balanced')
        self.assertIsNone(obs['p3_timeout'])

    def test_r8_19_partial_startup_enumeration_missing_choices_enters_event_loop(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        classes = base / 'class'
        dev_dir = classes / 'platform-profile-0'
        dev_dir.mkdir(parents=True)
        (dev_dir / 'name').write_text('apple-clpc\n')
        (dev_dir / 'profile').write_text('balanced\n')
        # 'choices' is temporarily missing (FileNotFoundError while dev_dir exists)!

        kh_probe = pb.KernelHandlers(str(classes))
        self.assertEqual(kh_probe.devices(), [])
        self.assertTrue(kh_probe._enum_failed)
        self.assertTrue(kh_probe.needs_retry)

        r_mon, w_mon = os.pipe()
        mon = types.SimpleNamespace(stdout=os.fdopen(r_mon, 'rb', buffering=0), terminate=lambda: None, poll=lambda: None)
        self.addCleanup(mon.stdout.close)
        self.addCleanup(lambda: os.close(w_mon))

        now = [100.0]
        signals = {}
        phase = [0]
        obs = {}

        def fake_select(watched, _w, _x, timeout):
            phase[0] += 1
            if phase[0] == 1:
                obs['p1_timeout'] = timeout
                self.assertIsNotNone(timeout)
                self.assertLessEqual(timeout, pb.KERNEL_RETRY_INITIAL + 1e-6)
                # Populate choices before retry deadline!
                (dev_dir / 'choices').write_text('low-power balanced performance\n')
                now[0] += timeout
                return [], [], []
            obs['p2_profile'] = (dev_dir / 'profile').read_text().strip()
            signals[pb.signal.SIGTERM](pb.signal.SIGTERM, None)
            return [], [], []

        real_handlers = pb.KernelHandlers
        with mock.patch.object(pb, 'clusters', lambda: None), \
             mock.patch.object(pb, 'KernelHandlers', lambda: real_handlers(str(classes))), \
             mock.patch.object(pb, 'load_config', dict), \
             mock.patch.object(pb, 'gpu_headroom', lambda conf: None), \
             mock.patch.object(pb, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pb, 'monitor', lambda: mon), \
             mock.patch.object(pb, 'log', lambda *_: None), \
             mock.patch.object(pb, 'write_status', lambda *_: None), \
             mock.patch.object(pb.signal, 'pause', side_effect=AssertionError('must not pause on partial enum')), \
             mock.patch.object(pb.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pb.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pb.select, 'select', fake_select):
            pb.main()

        self.assertEqual(obs['p2_profile'], 'low-power')

    def test_f05_failed_pinned_inspection_schedules_kernel_retry_and_drops_duplicate_cap(self):
        # F-05: KernelHandlers.devices() enumerates 'apple-clpc' (which ALREADY
        # holds 'low-power' independently of Aurora), then _pin_and_inspect()
        # hits a transient OSError(EIO) BEFORE 'value' is assigned.
        # MUST set _enum_failed=True (needs_retry=True) and arm next_kernel_retry
        # so the duplicate userspace CPU budget cap is dropped once inspection succeeds!
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        fake = FakeSystem(base)
        classes = base / 'class'
        classes.mkdir()
        profile_path = handler(classes, name='apple-clpc', choices='low-power balanced performance', profile='low-power')

        real_handlers = pb.KernelHandlers
        kh = real_handlers(str(classes))
        orig_pin = kh._pin_and_inspect
        fail_pin = {'remaining': 1}

        def flaky_pin(dev):
            if fail_pin['remaining'] > 0:
                fail_pin['remaining'] -= 1
                raise OSError(errno.EIO, 'transient pinned inspection failure')
            return orig_pin(dev)

        kh._pin_and_inspect = flaky_pin

        r_mon, w_mon = os.pipe()
        mon = types.SimpleNamespace(stdout=os.fdopen(r_mon, 'rb', buffering=0), terminate=lambda: None, poll=lambda: None)
        self.addCleanup(mon.stdout.close)
        self.addCleanup(lambda: os.close(w_mon))

        now = [100.0]
        signals = {}
        statuses = []
        phase = [0]
        obs = {}

        def fake_select(watched, _w, _x, timeout):
            phase[0] += 1
            if phase[0] == 1:
                # After initial transient _pin_and_inspect() EIO:
                # kernel.needs_retry MUST be True and finite retry timeout armed!
                obs['p1_enum_failed'] = kh._enum_failed
                obs['p1_needs_retry'] = kh.needs_retry
                obs['p1_timeout'] = timeout
                self.assertTrue(kh.needs_retry)
                self.assertIsNotNone(timeout)
                # Run a budget tick before the retry to exercise real releases.
                self.assertAlmostEqual(timeout, pb.PERIOD)
                now[0] += timeout
                return [], [], []
            if phase[0] == 2:
                for policy in ('policy0', 'policy2'):
                    maximum = fake.sys / 'cpufreq' / policy / 'scaling_max_freq'
                    self.assertLess(int(maximum.read_text()), int((maximum.parent / 'cpuinfo_max_freq').read_text()))
                now[0] = 100.0 + pb.KERNEL_RETRY_INITIAL
                return [], [], []
            # After kernel retry succeeded: kernel 'apple-clpc' holds power-saver,
            # userspace CPU caps are released, and needs_retry is False!
            obs['p2_needs_retry'] = kh.needs_retry
            obs['p2_timeout'] = timeout
            obs['p2_status'] = dict(statuses[-1]) if statuses else {}
            obs['p2_policy0_max'] = (fake.sys / 'cpufreq' / 'policy0' / 'scaling_max_freq').read_text().strip()
            obs['p2_policy2_max'] = (fake.sys / 'cpufreq' / 'policy2' / 'scaling_max_freq').read_text().strip()
            signals[pb.signal.SIGTERM](pb.signal.SIGTERM, None)
            return [], [], []

        real_clusters = pb.clusters
        with mock.patch.object(pb, 'clusters', lambda: real_clusters(str(fake.sys), str(fake.dt))), \
             mock.patch.object(pb, 'KernelHandlers', lambda: kh), \
             mock.patch.object(pb, 'load_config', lambda: {'budget_mw': '1'}), \
             mock.patch.object(pb.CpuTimes, 'busy', lambda self: dict.fromkeys(range(4), 1.0)), \
             mock.patch.object(pb, 'gpu_headroom', lambda conf: None), \
             mock.patch.object(pb, 'active_profile', lambda: 'power-saver'), \
             mock.patch.object(pb, 'monitor', lambda: mon), \
             mock.patch.object(pb, 'log', lambda *_: None), \
             mock.patch.object(pb, 'write_status', lambda st: statuses.append(dict(st))), \
             mock.patch.object(pb.signal, 'signal', signals.__setitem__), \
             mock.patch.object(pb.time, 'monotonic', lambda: now[0]), \
             mock.patch.object(pb.select, 'select', fake_select):
            pb.main()

        self.assertTrue(obs['p1_enum_failed'])
        self.assertTrue(obs['p1_needs_retry'])
        self.assertFalse(obs['p2_needs_retry'])
        self.assertIsNone(obs['p2_timeout'])
        self.assertEqual(obs['p2_status']['reason'], 'kernel apple-clpc holds power-saver')
        self.assertEqual(obs['p2_status']['kernel_profiles'], {'platform-profile-0': 'low-power'})
        self.assertFalse(obs['p2_status']['capping'])
        self.assertEqual(obs['p2_policy0_max'], str(pb.UNBOUNDED))
        self.assertEqual(obs['p2_policy2_max'], str(pb.UNBOUNDED))
        # Kernel profile remained 'low-power' (Aurora never claimed ownership of it).
        self.assertEqual(profile_path.read_text().strip(), 'low-power')


if __name__ == '__main__':
    unittest.main()
