#!/usr/bin/env python3
"""Tamper suite for SIA-7. Every semantic mutation is re-signed with the study key, so only
recomputation can reject it. A case passes when the standalone verifier exits non-zero."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "artifacts/sia7"
BUNDLE = SRC / "bundle"
KEY = SRC / "keys/sia7.pem"


def canon(o) -> bytes:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def merkle(fs):
    l = sorted(sha(p.read_bytes()) for p in fs)
    while len(l) > 1:
        if len(l) % 2:
            l.append(l[-1])
        l = [sha((l[i] + l[i + 1]).encode()) for i in range(0, len(l), 2)]
    return l[0] if l else sha(b"")


def resign(out: Path) -> None:
    k = serialization.load_pem_private_key(KEY.read_bytes(), password=None)
    man = json.loads((out / "MANIFEST.json").read_text())
    files = sorted(p for p in out.rglob("*") if p.is_file() and p.name not in
                   ("MANIFEST.json", "MERKLE_ROOT.txt", "VERIFICATION_RESULTS.json", "TAMPER_RESULTS.json"))
    man["files"] = {str(p.relative_to(out)): sha(p.read_bytes()) for p in files}
    man["merkle_root"] = merkle(files)
    body = {x: man[x] for x in ("schema", "study", "status", "name", "created_at", "verifier", "pubkey_ed25519",
                                "files", "merkle_root", "engine_withheld", "external_review", "model_calls")}
    man["signature"] = k.sign(canon(body)).hex()
    (out / "MANIFEST.json").write_text(json.dumps(man, indent=1, sort_keys=True))
    (out / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def patch(path: Path, fn) -> None:
    d = json.loads(path.read_text())
    fn(d)
    path.write_text(json.dumps(d, indent=1, sort_keys=True) if path.name != "SIA7_ROWS.json" else json.dumps(d, separators=(",", ":")))


CASES = {}

def case(name):
    def deco(fn):
        CASES[name] = fn
        return fn
    return deco


@case("verdict_flip")
def _(o):
    patch(o / "SIA7_RUN_REPORT.json", lambda d: d.__setitem__("verdict", "NOT_SUPPORTED"))

@case("hypothesis_flip")
def _(o):
    patch(o / "SIA7_RUN_REPORT.json", lambda d: d["hypotheses"]["H1_ancova_power_gain_hetero"].__setitem__("supported", False))

@case("part_a_cell")
def _(o):
    def f(d):
        k = sorted(d["part_a"]["cells"])[0]
        d["part_a"]["cells"][k]["mean_est"] = round(d["part_a"]["cells"][k]["mean_est"] + 0.01, 9)
    patch(o / "SIA7_RUN_REPORT.json", f)

@case("part_a_row")
def _(o):
    patch(o / "SIA7_ROWS.json", lambda d: d["rows"][7].__setitem__("ancova_est", d["rows"][7]["ancova_est"] + 1e-6))

@case("part_b_se")
def _(o):
    def f(d):
        k = sorted(k for k in d["part_b"]["cells"] if "|500|strat" in k)[0]
        d["part_b"]["cells"][k]["mean_se"] = round(d["part_b"]["cells"][k]["mean_se"] * 0.5, 9)
    patch(o / "SIA7_RUN_REPORT.json", f)

@case("real_row_effect")
def _(o):
    patch(o / "SIA7_ROWS.json", lambda d: (d["real"][3].__setitem__("e", d["real"][3]["e"] + 1)))

@case("eta2")
def _(o):
    patch(o / "SIA7_RUN_REPORT.json", lambda d: d["part_b"]["population"].__setitem__("eta2_base", 0.10))

@case("salt")
def _(o):
    patch(o / "SIA7_ROWS.json", lambda d: d["design"]["salts"].reverse())

@case("drop_file")
def _(o):
    (o / "SIA7_PREREGISTRATION.json").unlink()

@case("population")
def _(o):
    patch(o / "SIA7_RUN_REPORT.json", lambda d: d["part_b"]["population"]["strata"]["1"].__setitem__("mean", 0.01))


def main() -> int:
    results = []
    for name, fn in CASES.items():
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "b"
            shutil.copytree(BUNDLE, out)
            fn(out)
            if name != "drop_file":
                resign(out)
            p = subprocess.run([sys.executable, str(out / "verify_sia7_offline.py"), str(out)],
                               capture_output=True, text=True)
            results.append({"case": name, "rejected": p.returncode != 0, "exit": p.returncode})
    ok = sum(r["rejected"] for r in results)
    (SRC / "SIA7_TAMPER_RESULTS.json").write_text(json.dumps({"cases": results, "rejected": ok, "total": len(results)}, indent=1))
    print(json.dumps({"rejected": ok, "total": len(results), "cases": results}, indent=1))
    return 0 if ok == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
