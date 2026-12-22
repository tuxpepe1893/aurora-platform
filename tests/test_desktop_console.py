# SPDX-License-Identifier: MIT
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


CONSOLE = Path(__file__).parent / "owner-boot" / "desktop" / "trial-console"
TEST_INPUT = b"c" * 64 + b"\n"
PROMPT = "Enter passphrase for /dev/vdc:"
VERIFIED = "\r\nDRACUT verified A\r\n\r\nDRACUT opening A state\r\n"


class TestDesktopConsole(unittest.TestCase):
    def run_guest(self, count, code):
        result = subprocess.run(
            [sys.executable, "-ISB", CONSOLE, str(count), sys.executable, "-ISB", "-c", code],
            input=TEST_INPUT,
            capture_output=True,
            timeout=10,
        )
        self.assertNotIn(TEST_INPUT.rstrip(), result.stdout + result.stderr)
        return result

    def test_two_boot_prompts(self):
        code = (
            "import sys\n"
            "for _ in range(2):\n"
            f"    print({VERIFIED + PROMPT!r}, end='', flush=True)\n"
            "    if len(sys.stdin.readline()) != 65: sys.exit(1)\n"
        )
        result = self.run_guest(2, code)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"PASS console prompts 2", result.stdout)

    def test_zero_prompt_refusal(self):
        result = self.run_guest(0, "print('DRACUT refused A integrity')")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_unverified_or_inconsistent_root(self):
        for prefix in ("", VERIFIED.replace("opening A", "opening B")):
            with self.subTest(prefix=prefix):
                result = self.run_guest(1, f"print({prefix + PROMPT!r})")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b"unexpected guest unlock prompt", result.stderr)

    def test_block_echoed_input(self):
        result = self.run_guest(
            1, f"print({VERIFIED + PROMPT!r}, flush=True)\nprint(input())"
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"guest echoed the disposable passphrase", result.stderr)

    def test_missing_prompt(self):
        result = self.run_guest(1, "print('no unlock')")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"0/1 prompts", result.stderr)


class TestInterruptedTrial(unittest.TestCase):
    def run_stub(self, code):
        # Only the stub is on PATH. A real VM is never started by this suite.
        with tempfile.TemporaryDirectory() as tmp:
            child = Path(tmp) / "qemu-system-aarch64"
            child.symlink_to(sys.executable)
            result = subprocess.run(
                [sys.executable, "-ISB", CONSOLE, "--power-cut", child.name, "-ISB", "-c", code],
                env={"PATH": tmp}, input=TEST_INPUT, capture_output=True, timeout=10,
            )
        self.assertNotIn(TEST_INPUT.rstrip(), result.stdout + result.stderr)
        return result

    def start_trial(self, slot="B"):
        prefix = VERIFIED.replace("verified A", f"verified {slot}").replace("opening A", f"opening {slot}")
        return (
            "import signal, sys\n"
            "signal.alarm(4)\n"
            f"print({prefix + PROMPT!r}, end='', flush=True)\n"
            "if len(sys.stdin.readline()) != 65: sys.exit(1)\n"
        )

    def test_synced_trial_aborts_before_completion(self):
        child = self.start_trial() + (
            "print('\\r\\nDRACUT authenticated B state\\r\\nDRACUT mounted B luks2\\r\\nTRIAL synced B\\r', flush=True)\n"
            "signal.pause()\n"
        )
        result = self.run_stub(child)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"PASS console prompts 1", result.stdout)

    def test_early_sync_is_rejected(self):
        for child in ("", self.start_trial()):
            with self.subTest(after_prompt=bool(child)):
                result = self.run_stub(child + "print('\\nTRIAL synced B', flush=True)")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b"unexpected power-cut marker", result.stderr)

    def test_normal_exit_is_not_a_power_cut(self):
        result = self.run_stub(self.start_trial() + "print('\\nDRACUT mounted B luks2')")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"guest failed", result.stderr)

    def test_requires_direct_child(self):
        result = subprocess.run(
            [sys.executable, "-ISB", CONSOLE, "--power-cut", sys.executable, "-c", "print('launched')"],
            input=TEST_INPUT, capture_output=True, timeout=10,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(b"launched", result.stdout)
        self.assertIn(b"power cut requires a direct QEMU child", result.stderr)

    def test_interrupt_requires_b_and_ordered_state_checks(self):
        result = self.run_stub(self.start_trial("A"))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"unexpected guest unlock prompt", result.stderr)
        for events in (
            "DRACUT mounted B luks2",
            "DRACUT mounted B luks2\\nDRACUT authenticated B state",
            "DRACUT authenticated A state\\nDRACUT mounted B luks2",
        ):
            with self.subTest(events=events):
                child = self.start_trial() + f"print('\\n{events}\\nTRIAL synced B', flush=True)"
                result = self.run_stub(child)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b"unexpected power-cut marker", result.stderr)
