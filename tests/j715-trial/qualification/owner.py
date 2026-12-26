"""In-memory cross-check of the isolated trial path with two vendor metadata checks."""
import ast
import hashlib
from functools import lru_cache
from pathlib import Path
import posixpath
import re
import sys
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from paired import PRIOR, PRIOR_PATHS, TRIAL_PATHS, need

# Only these four declarations from this checkout match the pinned public
# functions used here. The rest of the source is never evaluated.
FUNCTIONS = {
    "check_trial_markers": "ce7d04ebe87485c98c10114fdd6d471d5f09b9efa4ab2db7ccb80f79b29da863",
    "check_committed_images": "cd88254bc9442ff939b12b1d0479fadfd0407e185cd4d21a2ea0dfbe2715527f",
    "newer_fedora_kernel": "2509d7ae86e04f7d895745d44f38a1e138a2b3a2e9710b56b97925d7a803157a",
    "vercmp": "ea472481e24d0c06652c7bdd74e818c27ea3bb7aac980b29c00abfb08deaa078",
}
SOURCE = HERE.parents[2] / "secboot/aurora-secboot"
SOURCE_HASH = "7cfeabb6ee9e032a8141bb001040ee34b8c1e8192a7b12ec5be4a19816d63b49"
ESP = "/in-memory-fixture"
STAGE = ESP + "/" + PRIOR_PATHS[0]
TRIAL = "7.4.0-96.model.fc45.aurora.sprr.aarch64"
ACTIVE = b"inert prior label"
BACKUP = b"inert backup label"


class Refusal(ValueError):
    pass


@lru_cache(maxsize=1)
def inert_source():
    need(SOURCE.resolve(strict=True) == SOURCE and SOURCE.is_file() and SOURCE.stat().st_size < 160000,
         "missing pinned source")
    data = SOURCE.read_bytes()
    need(hashlib.sha256(data).hexdigest() == SOURCE_HASH, "pinned source changed")
    lines = data.decode().splitlines()
    bodies = {}
    for fn in ast.parse(data).body:
        if isinstance(fn, ast.FunctionDef) and fn.name in FUNCTIONS:
            block = "\n".join(lines[fn.lineno - 1:fn.end_lineno])
            need(not fn.decorator_list and fn.name not in bodies and
                 hashlib.sha256(block.encode()).hexdigest() == FUNCTIONS[fn.name], "vendor function changed")
            bodies[fn.name] = block
    need(bodies.keys() == FUNCTIONS.keys(), "missing metadata check")
    return "\n\n".join(bodies.values())


def metadata(*, spent, chosen, kernel, backup=BACKUP):
    # No path in the vendor functions reaches the OS. Record reads and lstat
    # operate on a fixed in-memory map. The labels are not bootable images.
    details = dict(path=PRIOR_PATHS[0] + ".next", kernel=PRIOR, generation=1, dtb_offset=4096,
                   sha256=hashlib.sha256(ACTIVE).hexdigest(),
                   previous_sha256=hashlib.sha256(BACKUP).hexdigest())
    records = {STAGE + ".next.json": details, "/var/lib/aurora-stage2/attempts/" + details["sha256"]:
               dict(details, result="committed")}
    markers = {ESP + "/aura-try": "spent mock record"} if spent else {}

    def lstat(path):
        if path not in markers:
            raise FileNotFoundError(path)
        return markers[path]

    def property_value(machine, name):
        need(name == "/chosen/aurora,trial", "unknown synthetic property")
        return chosen

    names = "any bool dict FileNotFoundError int isinstance len str type zip".split()
    scope = {
        "__builtins__": {key: vars(sys.modules["builtins"])[key] for key in names},
        "Refusal": Refusal, "hashlib": SimpleNamespace(sha256=hashlib.sha256), "re": re,
        "STAGE2_CONFINED": PRIOR_PATHS[0], "DT_ROOTS": ("/synthetic-a", "/synthetic-b"),
        "dt_str": property_value, "trial_record": records.__getitem__,
        "os": SimpleNamespace(lstat=lstat, path=SimpleNamespace(
            relpath=posixpath.relpath, join=posixpath.join, dirname=posixpath.dirname)),
    }
    # Each declaration is independently pinned before evaluation.
    exec(inert_source(), scope)
    system = SimpleNamespace(path=lambda path: path)
    try:
        scope["check_committed_images"](system, ESP, STAGE, ACTIVE, backup, kernel)
        ledger = "consistent"
    except Refusal as exc:
        if "booted trial path differs" in str(exc):
            ledger = "different trial path"
        elif "must match both images" in str(exc):
            ledger = "backup differs"
        else:
            raise
    try:
        scope["check_trial_markers"](ESP, STAGE, committed=True)
        marker = "clear"
    except Refusal as exc:
        need("armed or unresolved" in str(exc), "unexpected marker refusal")
        marker = "unresolved"
    return ledger, marker


def compare():
    rows = {
        "committed control": metadata(spent=False, chosen=None, kernel=PRIOR),
        "proposed disposable Stage 2": metadata(spent=True, chosen=TRIAL_PATHS[0], kernel=TRIAL),
        "prior 95 after reset with spent marker": metadata(spent=True, chosen=None, kernel=PRIOR),
        "changed backup after reset": metadata(spent=True, chosen=None, kernel=PRIOR,
                                               backup=b"different inert backup"),
    }
    need(rows == {
        "committed control": ("consistent", "clear"),
        "proposed disposable Stage 2": ("different trial path", "unresolved"),
        "prior 95 after reset with spent marker": ("consistent", "unresolved"),
        "changed backup after reset": ("backup differs", "unresolved"),
    }, "unexpected owner metadata outcome")
    return rows


if __name__ == "__main__":
    need(len(sys.argv) == 1, "fixed offline fixtures only")
    print("In-memory metadata checks only. No trust or deployment verdict.")
    print("case | committed metadata | trial marker")
    for name, checks in compare().items():
        print(" | ".join((name, *checks)))
