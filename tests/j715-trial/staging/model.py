"""J715 staging simulator. No paths, images, certificates or commands are accepted."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import tempfile

HERE = Path(__file__).resolve().parent
MIB = 1 << 20
# Fictional storage geometry and image sizes, all in bytes.
STATFS_UNIT = 4096
TOTAL = 512 * MIB
AVAILABLE = 152 * MIB
FIXTURE_UKI = 82 * MIB + 1
LEGACY_IMAGE = 4 * MIB
OLD_RECEIPT = 384
S2_ALLOWANCE = 16 * MIB
RESERVE = 32 * MIB
DIRECTORY_ALLOWANCE = 4
FAT_LIMIT = (1 << 32) - 1

# Logical identifiers only. Every physical file has an inert .model suffix.
A = 'EFI/BOOT/BOOTAA64.EFI'
S = 'm1n1/boot-ctxr.bin'
PREV = S + '.prev'
RECEIPT = S + '.next.json'
LEGACY = 'm1n1/boot.bin'
SHIM = A + '.aurora-shim'
B = 'EFI/BOOT/J715TRY.EFI'
T = 'm1n1/j715-try.bin'
M = 'aura-try'
TMP = {B: 'EFI/BOOT/J7K0001.TMP', T: 'm1n1/J7L0001.TMP', M: 'J7M0001.TMP'}
PROTECTED = (A, S, PREV, RECEIPT, LEGACY, SHIM)
CONFLICTS = (S + '.next', S + '.prev.saved', 'm1n1/ctxr.pin', 'm1n1/ctxr.tmp',
             *TMP.keys(), *TMP.values())
ALL_NAMES = (*PROTECTED, *CONFLICTS)
# Deliberately invalid firmware data, including a 24-byte surrogate attempt.
ATTEMPT = b'MODEL ONLY / NOT A TRIAL'
assert len(ATTEMPT) == 24


class Refusal(Exception):
    """Unmet precondition or failed read-back. Never authorizes a reboot."""


class Interrupted(Exception):
    """A synthetic failure at an operation boundary."""


@dataclass(frozen=True)
class Budget:
    cluster: int = STATFS_UNIT
    free: int = AVAILABLE
    uki: int = FIXTURE_UKI
    stage2: int = S2_ALLOWANCE

    def __post_init__(self):
        if any(type(n) is not int for n in (self.cluster, self.free, self.uki, self.stage2)):
            raise Refusal('noninteger capacity')
        if self.cluster not in (4096, 8192, 16384, 32768, 65536):
            raise Refusal('unknown model allocation unit')
        if not 0 <= self.free <= TOTAL or not 0 < self.uki <= min(128 * MIB, FAT_LIMIT):
            raise Refusal('invalid free space or UKI length')
        if not 0 < self.stage2 <= min(S2_ALLOWANCE, FAT_LIMIT):
            raise Refusal('trial Stage 2 exceeds modeled allowance')

    def allocation(self, n):
        if type(n) is not int or not 0 < n <= FAT_LIMIT:
            raise Refusal('invalid FAT file length')
        return (n + self.cluster - 1) // self.cluster * self.cluster

    @property
    def aligned_free(self):
        return self.free // self.cluster * self.cluster

    @property
    def overhead(self):
        return DIRECTORY_ALLOWANCE * self.cluster + self.allocation(len(ATTEMPT))

    @property
    def peak(self):
        return self.allocation(self.uki) + self.allocation(self.stage2) + self.overhead

    @property
    def max_uki(self):
        return max(0, min(128 * MIB, self.aligned_free - RESERVE -
                          self.allocation(self.stage2) - self.overhead))

    def enough(self, lost=0):
        if type(lost) is not int or lost < 0:
            raise Refusal('unknown concurrent use')
        if self.peak + RESERVE > self.aligned_free - lost:
            raise Refusal('insufficient space including reserve')


def fingerprint(data):
    return hashlib.sha256(data).hexdigest()


def fixture(label, size):
    # A logical-size descriptor and deterministic test payload. Never executable.
    tag = f'MODEL-v1 / {label} / logical size {size}\n'.encode('ascii')
    return tag + hashlib.sha256(tag).digest() * 4


@dataclass(frozen=True)
class Preconditions:
    release_approved: bool = True
    both_signatures: bool = True
    committed_baseline: bool = True
    measured_boot: bool = True
    exclusive_transaction: bool = True
    watchdog_qualified: bool = True
    matching_esp: bool = True
    dt_compatible: bool = True
    recovery_available: bool = True

    def verify(self):
        # All positive values are hypothetical, never evidence from this host.
        if any(value is not True for value in vars(self).values()):
            raise Refusal('missing simulated approval, trust, exclusivity or recovery')


class DryRun:
    """Self-owned throwaway namespace. No caller can choose an output directory."""
    def __init__(self, budget=Budget(), checks=Preconditions(), *, fault='', disturbance=''):
        self.tmp = tempfile.TemporaryDirectory(prefix='.j715-model-', dir=HERE)
        self.directory = Path(self.tmp.name)
        self.budget = budget
        self.checks = checks
        self.fault = fault
        self.disturbance = disturbance
        self.edges = []
        self.lost = 0
        self.journal = 'none'
        self.changed = False
        self.attempt_visible = False
        self.max_used = 0
        self._sizes = {B: budget.uki, T: budget.stage2, M: len(ATTEMPT)}
        self.expected = {
            A: fixture('prior-UKI', FIXTURE_UKI), S: fixture('configured-ctxr', 'unmeasured'),
            PREV: fixture('prior-ctxr', 'unmeasured'), RECEIPT: fixture('receipt', OLD_RECEIPT),
            LEGACY: fixture('legacy-only', LEGACY_IMAGE), SHIM: fixture('shim', MIB),
            B: fixture('candidate-UKI', budget.uki), T: fixture('trial-only-ctxr', budget.stage2),
            M: ATTEMPT,
        }
        for name in PROTECTED:
            self._path(name).write_bytes(self.expected[name])
        self.baseline = self.originals()
        self.durable = self.view()
        self.directory_cache = self.durable.copy()
        self.file_cache = {}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.tmp.cleanup()

    def _path(self, name):
        # A folded, closed name table models FAT's case-insensitive lookup.
        # Slot numbers and the suffix ensure no file is usable by Aura/EFI.
        key = name.casefold()
        for i, known in enumerate(ALL_NAMES):
            if key == known.casefold():
                return self.directory / f'slot-{i:02}.model'
        raise Refusal('outside fixed simulation namespace')

    def inject_conflict(self, name):
        if name.casefold() not in {n.casefold() for n in CONFLICTS}:
            raise Refusal('only conflict slots may be populated')
        self._create(name, b'UNRESOLVED MODEL SLOT')

    def _create(self, name, data):
        if name.casefold() not in {n.casefold() for n in CONFLICTS}:
            raise Refusal('protected path')
        with self._path(name).open('xb') as f:
            if f.write(data) != len(data):
                raise Refusal('short model write')

    def originals(self):
        # Test both contents and file identity. A replaced copy is also a failure.
        result = {}
        for name in PROTECTED:
            path = self._path(name)
            info = path.stat()
            result[name] = (info.st_ino, info.st_mtime_ns, info.st_size, path.read_bytes())
        return result

    def view(self):
        return {name: self._path(name).read_bytes() for name in ALL_NAMES
                if self._path(name).exists()}

    def status(self, view):
        if any(view.get(name) != self.expected[name] for name in PROTECTED):
            return 'hold-defaults'
        if M not in view:
            return 'no-marker'
        if (view[M] == self.expected[M] and
                all(view.get(name) == self.expected[name] for name in (T, B))):
            return 'complete-trial-visible'
        return 'hold-ambiguous'

    def _boundary(self, edge):
        self.edges.append(edge)
        if self.fault == edge:
            raise Interrupted(edge)

    def _execute(self, label, operation):
        self._boundary('before ' + label)
        operation()
        self._boundary('after ' + label)

    def _preflight(self):
        self.checks.verify()
        self.budget.enough(self.lost)
        if self.originals() != self.baseline or self.changed:
            raise Refusal('baseline or transaction changed')
        if any(self._path(n).exists() for n in CONFLICTS) or self.journal != 'none':
            raise Refusal('unresolved files or receipt')

    def _file_barrier(self, tmp):
        self.file_cache[tmp] = self._path(tmp).read_bytes()

    def _dir_barrier(self):
        self.directory_cache = self.view()

    def _flush(self):
        # Logical barriers only. Neither file nor directory flush by itself
        # makes us call a new directory entry power-loss durable.
        self.durable = self.directory_cache.copy()

    def _verify(self, actual, expected):
        path = self._path(actual)
        if not path.is_file() or path.is_symlink():
            raise Refusal('missing model record')
        data = path.read_bytes()
        wanted = self.expected[expected]
        if len(data) != len(wanted) or fingerprint(data) != fingerprint(wanted):
            raise Refusal('read-back failed')

    def _usage(self):
        used = DIRECTORY_ALLOWANCE * self.budget.cluster
        for dest, tmp in TMP.items():
            used += self.budget.allocation(self._sizes[dest]) * sum(
                self._path(p).exists() for p in (dest, tmp))
        self.max_used = max(self.max_used, used)
        if used + RESERVE + self.lost > self.budget.aligned_free:
            raise Refusal('reserve lost')

    def _check(self):
        self.checks.verify()
        if self.originals() != self.baseline or self.changed:
            raise Refusal('transaction lost')
        if any(self._path(n).exists() for n in CONFLICTS if n not in TMP and n not in TMP.values()):
            raise Refusal('another update appeared')
        self.budget.enough(self.lost)
        self._usage()

    def _prepare(self, dest, label):
        tmp = TMP[dest]
        data = self.expected[dest]
        mid = len(data) // 2

        def start():
            self._check()
            self._create(tmp, data[:mid])
            self._usage()

        def finish():
            with self._path(tmp).open('ab') as f:
                if f.write(data[mid:]) != len(data) - mid:
                    raise Refusal('partial model write')
            if self.disturbance == 'truncate ' + label:
                self._path(tmp).write_bytes(data[:mid])

        self._execute(label + '.partial', start)
        self._execute(label + '.complete', finish)
        self._execute(label + '.file-barrier', lambda: self._file_barrier(tmp))
        self._execute(label + '.temporary-readback', lambda: self._verify(tmp, dest))

    def _publish(self, dest, label):
        tmp = TMP[dest]

        def rename():
            self._check()
            if dest == M:
                self._verify(B, B)
                self._verify(T, T)
                if self.journal != 'candidate-verified':
                    raise Refusal('missing verified intent')
            self._verify(tmp, dest)
            if self.file_cache.get(tmp) != self.expected[dest]:
                raise Refusal('missing candidate file barrier')
            if self._path(dest).exists():
                raise Refusal('destination conflict')
            # No replacement of existing files. Private and single-writer.
            self._path(tmp).rename(self._path(dest))
            if dest == M:
                self.attempt_visible = True
            self._usage()

        self._execute(label + '.rename', rename)
        self._execute(label + '.directory-barrier', self._dir_barrier)
        self._execute(label + '.volume-barrier', self._flush)
        self._execute(label + '.published-readback', lambda: self._verify(dest, dest))

    def _receipt(self, state):
        # Separate synthetic transaction state, outside the ESP allocation budget.
        # Never reused as an updater receipt or a real source of trust.
        record = self.directory / ('audit-' + state + '.model')
        data = fixture(state + fingerprint(self.expected[B]) + fingerprint(self.expected[T]), 0)
        with record.open('xb') as f:
            if f.write(data) != len(data):
                raise Refusal('short simulated receipt')
        if record.read_bytes() != data:
            raise Refusal('receipt comparison failed')
        self.journal = state

    def _verify_pair(self):
        self._check()
        self._verify(B, B)
        self._verify(T, T)
        if any(self.durable.get(n) != self.expected[n] for n in (B, T)):
            raise Refusal('candidate pair is not durable')

    def stage(self):
        self._execute('preflight', self._preflight)
        self._execute('journal.intent', lambda: self._receipt('pending'))
        for dest, label in [(B, 'uki'), (T, 'stage2')]:
            self._prepare(dest, label)
            self._publish(dest, label)
        self._execute('check-pair', self._verify_pair)
        self._execute('journal.checked', lambda: self._receipt('candidate-verified'))
        self._prepare(M, 'attempt')
        # Inject test events after the complete pair has been read back.
        if self.disturbance == 'lost-space':
            self.lost = self.budget.aligned_free
        elif self.disturbance == 'lost-lease':
            self.changed = True
        elif self.disturbance == 'unexpected-update':
            self.inject_conflict(S + '.next')
        elif self.disturbance == 'changed-uki':
            self._path(B).write_bytes(b'UNEXPECTED MODEL BYTES')
        elif self.disturbance == 'changed-stage2':
            self._path(T).write_bytes(b'UNEXPECTED MODEL BYTES')
        self._execute('before-marker-check', self._verify_pair)
        self._publish(M, 'attempt')
        self._execute('final-pair', self._verify_pair)
        self._execute('final-attempt', lambda: self._verify(M, M))
        self._execute('journal.complete', lambda: self._receipt('simulated-only'))
        return 'simulation-finished'
