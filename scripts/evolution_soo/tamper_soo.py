#!/usr/bin/env python3
"""SOO tamper suite: mutate a copy of the bundle, re-sign the manifest with the study key (so only
semantic recomputation can catch it), and require the standalone auditor to reject each mutation."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from finalize_soo import canon, key, merkle, sha  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
B = ROOT / "artifacts/soo/bundle"


def resign(d):
    k, pub = key()
    m = json.loads((d / "MANIFEST.json").read_text())
    m.pop("signature")
    m["files"] = {p.name: sha(p.read_bytes()) for p in d.iterdir()
                  if p.is_file() and p.name not in ("MANIFEST.json", "MERKLE_ROOT.txt")}
    m["merkle_root"] = merkle(list(m["files"].values()))
    (d / "MANIFEST.json").write_text(json.dumps({**m, "signature": k.sign(canon(m)).hex()}, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(m["merkle_root"] + "\n")


def mut_report(fn):
    def go(d):
        r = json.loads((d / "SOO_RUN_REPORT.json").read_text())
        fn(r)
        (d / "SOO_RUN_REPORT.json").write_text(json.dumps(r))
        resign(d)
    return go


def first_q(r):
    return next(e for e in r["results"]["salt1"]["store_export"]["entries"]
                if e["kind"] == "question" and e["value"]["question"]["kind"] != "EXTERNAL")


def set_(path_fn):
    return path_fn


CASES = {
    "verdict flipped": mut_report(lambda r: r["results"]["salt1"].__setitem__("verdict", "X")),
    "H3 flipped": mut_report(lambda r: r["results"]["salt1"]["hypotheses"].__setitem__(
        "H3_research_judgment", not r["results"]["salt1"]["hypotheses"]["H3_research_judgment"])),
    "ENDO regret improved": mut_report(lambda r: r["results"]["salt1"]["arms"]["ENDO"].__setitem__(
        "regret", r["results"]["salt1"]["arms"]["ENDO"]["regret"] - 0.05)),
    "sealed row edited": mut_report(lambda r: r["results"]["salt2"]["arms"]["FIXED"]["sealed"][0][0].__setitem__("regret", 0.99)),
    "question origin erased (re-signed store would still need a valid chain)":
        mut_report(lambda r: first_q(r)["value"]["question"].__setitem__("hypothesis", "")),
    "question authorization forged": mut_report(lambda r: first_q(r)["value"]["authorization"].__setitem__("authorized", False)),
    "promotion flipped": mut_report(lambda r: r["results"]["salt1"]["promotion"].__setitem__(
        "R1_over_R0", not r["results"]["salt1"]["promotion"]["R1_over_R0"])),
    "salt substituted": lambda d: ((d / "SALTS_REVEALED.json").write_text(json.dumps({"salts": ["00", "11"]})), resign(d)),
    "unlisted file added": lambda d: (d / "extra.txt").write_text("x"),
    "file deleted": lambda d: (d / "SOO_ACCEPTANCE.json").unlink(),
    "manifest signature corrupted": lambda d: (d / "MANIFEST.json").write_text(
        (d / "MANIFEST.json").read_text().replace('"signature": "', '"signature": "00')),
}


def main():
    out = {}
    for name, fn in CASES.items():
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / "b"
            shutil.copytree(B, d)
            fn(d)
            res = subprocess.run([sys.executable, "-I", "verify_soo_offline.py", "."], cwd=d, capture_output=True, text=True)
            out[name] = {"rejected": res.returncode != 0,
                         "failures": [l for l in res.stdout.splitlines() if l.startswith("FAIL")][:4]}
    rej = sum(v["rejected"] for v in out.values())
    (ROOT / "artifacts/soo/SOO_TAMPER_RESULTS.json").write_text(json.dumps(
        {"rejected": rej, "total": len(out), "cases": out}, indent=1))
    print(f"tamper rejected {rej}/{len(out)}")
    for k, v in out.items():
        if not v["rejected"]:
            print("NOT REJECTED:", k)
    return 0 if rej == len(out) else 1


if __name__ == "__main__":
    raise SystemExit(main())
