#!/usr/bin/env python3
"""Tamper suite for XIR-1: every mutation must make the standalone verifier exit non-zero."""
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
SRC = ROOT / "artifacts/xir"
B = SRC / "bundle"
KEY = SRC / "keys/xir.pem"


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def merkle(fs):
    l = sorted(sha(p.read_bytes()) for p in fs)
    while len(l) > 1:
        if len(l) % 2:
            l.append(l[-1])
        l = [sha((l[i] + l[i + 1]).encode()) for i in range(0, len(l), 2)]
    return l[0] if l else sha(b"")


def resign(d: Path):
    k = serialization.load_pem_private_key(KEY.read_bytes(), password=None)
    man = json.loads((d / "MANIFEST.json").read_text())
    files = sorted(p for p in d.rglob("*") if p.is_file()
                   and p.name not in ("MANIFEST.json", "MERKLE_ROOT.txt", "VERIFICATION_RESULTS.json", "TAMPER_RESULTS.json"))
    man["files"] = {str(p.relative_to(d)): sha(p.read_bytes()) for p in files}
    man["merkle_root"] = merkle(files)
    body = {kk: v for kk, v in man.items() if kk != "signature"}
    man["signature"] = k.sign(canon(body)).hex()
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1, sort_keys=True))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def run(d: Path):
    p = subprocess.run([sys.executable, "-I", str(d / "verify_xir_offline.py"), str(d)],
                       capture_output=True, text=True)
    return p.returncode


MUT = []


def mut(name, resign_after=False):
    def deco(fn):
        MUT.append((name, fn, resign_after))
        return fn
    return deco


@mut("verdict flipped")
def _(d):
    r = json.loads((d / "XIR_RUN_REPORT.json").read_text())
    r["verdict"] = "CLEAN_ROOM_REPLICATION_SUPPORTED"
    (d / "XIR_RUN_REPORT.json").write_text(json.dumps(r, indent=1))


@mut("H1 flipped to true")
def _(d):
    r = json.loads((d / "XIR_RUN_REPORT.json").read_text())
    r["hypotheses"]["H1_recall_non_inferior"] = True
    (d / "XIR_RUN_REPORT.json").write_text(json.dumps(r, indent=1))


@mut("gated count changed")
def _(d):
    r = json.loads((d / "XIR_RUN_REPORT.json").read_text())
    r["gated_supported"] = 7
    (d / "XIR_RUN_REPORT.json").write_text(json.dumps(r, indent=1))


@mut("one row false count changed")
def _(d):
    rows = json.loads((d / "XIR_ROWS.json").read_text())
    rows[0]["policies"]["pilot20"]["counts"]["0.70"][1] += 1
    (d / "XIR_ROWS.json").write_text(json.dumps(rows))


@mut("a summary cell changed")
def _(d):
    r = json.loads((d / "XIR_RUN_REPORT.json").read_text())
    r["summary"]["primary"]["base"]["pilot20"]["true"] = 6.0
    (d / "XIR_RUN_REPORT.json").write_text(json.dumps(r, indent=1))


@mut("revealed salt changed")
def _(d):
    s = json.loads((d / "SALTS.revealed.json").read_text())
    s["primary"] = "00" * 32
    (d / "SALTS.revealed.json").write_text(json.dumps(s, indent=1))


@mut("prereg hypothesis text edited")
def _(d):
    p = json.loads((d / "XIR_PREREGISTRATION.json").read_text())
    p["hypotheses"]["H1_recall_non_inferior"] = "pilot20 true >= uniform true - 1.0"
    (d / "XIR_PREREGISTRATION.json").write_text(json.dumps(p, indent=1))


@mut("clean-room declaration flipped")
def _(d):
    p = json.loads((d / "XIR_PREREGISTRATION.json").read_text())
    p["clean_room"]["original_engines_read"] = True
    (d / "XIR_PREREGISTRATION.json").write_text(json.dumps(p, indent=1))


@mut("row mutated and manifest re-signed", resign_after=True)
def _(d):
    rows = json.loads((d / "XIR_ROWS.json").read_text())
    rows[5]["policies"]["uniform"]["counts"]["0.70"] = [99, 99]
    (d / "XIR_ROWS.json").write_text(json.dumps(rows))


@mut("verdict flipped and manifest re-signed", resign_after=True)
def _(d):
    r = json.loads((d / "XIR_RUN_REPORT.json").read_text())
    r["verdict"] = "CLEAN_ROOM_REPLICATION_SUPPORTED"
    r["gated_supported"] = 7
    for k in r["hypotheses"]:
        r["hypotheses"][k] = True
    (d / "XIR_RUN_REPORT.json").write_text(json.dumps(r, indent=1))


@mut("unlisted extra file added", resign_after=True)
def _(d):
    (d / "EXTRA.txt").write_text("extra\n")


def main():
    results = []
    for name, fn, resign_after in MUT:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "bundle"
            shutil.copytree(B, d)
            fn(d)
            if resign_after:
                resign(d)
            rc = run(d)
            results.append({"mutation": name, "verifier_exit": rc, "rejected": rc != 0})
            print(f"{'REJECT' if rc else 'ACCEPT'}  {name}  (exit {rc})")
    (SRC / "XIR_TAMPER_RESULTS.json").write_text(json.dumps(
        {"schema": "cain42.xir.tamper.v1", "results": results,
         "rejected": sum(r["rejected"] for r in results), "total": len(results)}, indent=1))
    bad = [r for r in results if not r["rejected"]]
    print(f"\n{len(results) - len(bad)}/{len(results)} rejected")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
