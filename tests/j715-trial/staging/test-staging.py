#!/usr/bin/python3
"""Deterministic, zero-input, private scratch simulation. No live targets."""
from collections import Counter
from dataclasses import fields, replace
import hashlib
from pathlib import Path
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from model import (A, B, T, M, S, PREV, TMP, AVAILABLE, TOTAL, MIB, FAT_LIMIT,
                   CONFLICTS, PROTECTED, FIXTURE_UKI, S2_ALLOWANCE, LEGACY_IMAGE,
                   OLD_RECEIPT, RESERVE, DryRun, Refusal, Interrupted,
                   Budget, Preconditions)


def refuses(f):
    try:
        f()
    except Refusal as error:
        return str(error)
    raise AssertionError('unexpected acceptance')


def intact(v):
    assert v.originals() == v.baseline
    for view in (v.view(), v.directory_cache, v.durable):
        assert all(view.get(n) == v.expected[n] for n in PROTECTED)
    assert all(p.is_file() and not p.is_symlink() and p.suffix == '.model'
               for p in v.directory.iterdir())


def size_check():
    assert TOTAL == 512 * MIB and AVAILABLE == 152 * MIB
    assert (FIXTURE_UKI, LEGACY_IMAGE, OLD_RECEIPT) == (82 * MIB + 1, 4 * MIB, 384)
    print(f'Synthetic ESP bytes: total {TOTAL}, available {AVAILABLE}, prior UKI {FIXTURE_UKI}')
    print('Model: trial Stage 2 <= 16 MiB, headroom 32 MiB, four directory clusters, one marker.')
    print('cluster  projected peak  free after  above reserve  largest trial UKI')
    for cluster in (4096, 8192, 16384, 32768, 65536):
        b = Budget(cluster)
        b.enough()
        left = b.aligned_free - b.peak
        print(f'{cluster:7}  {b.peak:14}  {left:10}  {left - RESERVE:13}  {b.max_uki:17}')
        assert 2 * b.allocation(FIXTURE_UKI) > b.aligned_free
        assert b.allocation(1) == cluster
        assert b.allocation(cluster + 1) == 2 * cluster
        refuses(lambda: b.allocation(FAT_LIMIT + 1))
        exact = replace(b, free=b.peak + RESERVE)
        exact.enough()
        refuses(replace(exact, free=exact.free - 1).enough)
        assert replace(b, uki=b.max_uki).peak + RESERVE == b.aligned_free
        refuses(replace(b, uki=b.max_uki + 1).enough)
        with DryRun(exact) as v:
            assert v.stage() == 'simulation-finished'
            assert v.max_used == exact.peak
            intact(v)
        with DryRun(replace(exact, free=exact.free - 1)) as v:
            assert 'insufficient' in refuses(v.stage)
            assert not v.attempt_visible and v.journal == 'none'
            assert not set(v.view()) & set(CONFLICTS)
            intact(v)
    for kwargs in ({'cluster': 0}, {'free': True}, {'free': -1}, {'free': TOTAL + 1},
                   {'uki': 0}, {'uki': 128 * MIB + 1}, {'stage2': 0},
                   {'stage2': S2_ALLOWANCE + 1}, {'cluster': 6000}):
        refuses(lambda: Budget(**kwargs))
    b = Budget()
    print('Shortfall for two full UKI files before Stage 2 or any reserve:',
          2 * b.allocation(FIXTURE_UKI) - b.aligned_free, 'bytes')


def synthetic_length_readback():
    """One sparse rehearsal, with SHA-256 of every logical byte after rename.

    FAT accounting above independently charges the full rounded byte lengths.
    The underlying scratch filesystem has no bearing on the budget estimates.
    """
    with tempfile.TemporaryDirectory(dir=HERE, prefix='.j715-size-') as directory:
        private = Path(directory)
        for key, length in [('trial-uki', FIXTURE_UKI), ('trial-stage2', S2_ALLOWANCE)]:
            src = private / (key + '.part.model')
            dst = private / (key + '.full.model')
            tag = b'BOOT-INELIGIBLE-SYNTHETIC-LENGTH-CHECK'
            expected = hashlib.sha256(tag)
            zero = bytes(MIB)
            count, leftover = divmod(length - 2 * len(tag), len(zero))
            for _ in range(count):
                expected.update(zero)
            expected.update(zero[:leftover])
            expected.update(tag)
            with src.open('xb') as stream:
                stream.write(tag)
                stream.seek(length - len(tag))
                stream.write(tag)
            inode = src.stat().st_ino
            src.rename(dst)
            assert not src.exists() and dst.stat().st_size == length and dst.stat().st_ino == inode
            with dst.open('rb') as stream:
                assert hashlib.file_digest(stream, 'sha256').digest() == expected.digest()
        print('Full logical byte read-back passed on sparse synthetic files, including an inode-preserving rename.')


def crash_matrix():
    with DryRun() as v:
        assert v.stage() == 'simulation-finished'
        assert v.status(v.view()) == v.status(v.durable) == 'complete-trial-visible'
        assert v.max_used == v.budget.peak and not set(TMP.values()) & set(v.view())
        intact(v)
        edges = v.edges.copy()
        assert len(edges) == len(set(edges)) == 64
        assert all(edges[i][7:] == edges[i + 1][6:] for i in range(0, len(edges), 2))
        assert edges.index('after journal.checked') < edges.index('before attempt.partial')
        assert edges.index('after stage2.volume-barrier') < edges.index('before attempt.rename')
        assert edges.index('after uki.volume-barrier') < edges.index('before attempt.rename')
        # No restaging after a committed simulation, even in the same process.
        before = v.view()
        refuses(v.stage)
        assert v.view() == before
    counts = Counter()
    rows = ['position\tvisible\tdirectory-barrier\tvolume-barrier\tjournal\tdefaults-unchanged']
    for number, failure in enumerate(edges):
        with DryRun(fault=failure) as v:
            try:
                v.stage()
            except Interrupted as error:
                assert str(error) == failure
            else:
                raise AssertionError('injection not reached')
            assert v.edges == edges[:number + 1]
            intact(v)
            states = [v.status(view) for view in (v.view(), v.directory_cache, v.durable)]
            for state, boundary in zip(states, ('rename', 'directory-barrier', 'volume-barrier')):
                published = number >= edges.index('after attempt.' + boundary)
                assert state == ('complete-trial-visible' if published else 'no-marker')
            if M in v.view():
                assert all(v.durable.get(n) == v.expected[n] for n in (B, T))
                assert v.journal in ('candidate-verified', 'simulated-only')
            assert v.max_used <= v.budget.peak
            counts[tuple(states)] += 1
            rows.append('\t'.join([failure, *states, v.journal, 'yes']))
            # A second request must leave every unresolved record untouched.
            if v.journal != 'none':
                before = v.view()
                v.fault = ''
                refuses(v.stage)
                assert v.view() == before
                intact(v)
        assert not v.directory.exists()
    print(f'{len(edges)} before/after failures across {len(edges)//2} operations. All default files unchanged.')
    for (visible, directory, volume), count in counts.items():
        print(f'  {count:2} failures: current {visible}, directory {directory}, last volume {volume}')
    # Emit only text to stdout. The working script has no result-file target.
    return rows


def refusals():
    count = 0
    for field in fields(Preconditions):
        with DryRun(checks=replace(Preconditions(), **{field.name: False})) as v:
            refuses(v.stage)
            assert not v.attempt_visible and v.journal == 'none'
            intact(v)
            count += 1
    for path in CONFLICTS:
        with DryRun() as v:
            v.inject_conflict(path.swapcase())
            before = v.view()
            refuses(v.stage)
            assert before == v.view() and v.journal == 'none'
            intact(v)
            count += 1
    for problem in ('truncate uki', 'truncate stage2', 'truncate attempt',
                    'lost-space', 'lost-lease', 'unexpected-update', 'changed-uki', 'changed-stage2'):
        with DryRun(disturbance=problem) as v:
            refuses(v.stage)
            assert not v.attempt_visible and M not in v.view() and M not in v.durable
            intact(v)
            count += 1
    with DryRun() as v:
        for name in (*PROTECTED, '../escape', '/another-system', 'unknown'):
            refuses(lambda: v.inject_conflict(name))
            intact(v)
            count += 1
        v.stage()
        assert v.status({**v.view(), M: b'torn'}) == 'hold-ambiguous'
        assert v.status({**v.view(), B: b'missing'}) == 'hold-ambiguous'
        assert v.status({**v.view(), S: b'damaged'}) == 'hold-defaults'
        assert v.status({**v.view(), PREV: b'missing'}) == 'hold-defaults'
    print(f'{count} prerequisite, collision, malformed input, lease and write refusals passed.')
    print('Torn attempt, changed candidate and damaged baseline views classified as unresolved.')


if __name__ == '__main__':
    if not __debug__ or len(sys.argv) != 1:
        raise SystemExit('Assertions must be enabled and no arguments are allowed.')
    size_check()
    synthetic_length_readback()
    matrix = crash_matrix()
    refusals()
    print('Simulation only. No live boot path, device, signature or power-loss behavior was tested.')
    print('--- synthetic boundary results ---')
    print('\n'.join(matrix))
