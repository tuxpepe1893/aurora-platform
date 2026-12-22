# SPDX-License-Identifier: MIT
from pathlib import Path
import subprocess
import sys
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
