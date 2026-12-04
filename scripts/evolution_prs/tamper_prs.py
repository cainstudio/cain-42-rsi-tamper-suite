#!/usr/bin/env python3
"""Tamper suite for PRS-1: every mutation must be rejected by the standalone verifier.

Semantic mutations are re-signed with the bundle key, so only recomputation can catch
them. A manifest-only hash edit is also tested.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
B = ROOT / "artifacts/prs/bundle"
KEYDIR = ROOT / "artifacts/prs/keys"
sys.path.insert(0, str(ROOT))
from cain.pure_rsi import memory  # noqa: E402


def resign(d: Path):
    man = json.loads((d / "MANIFEST.json").read_text())
    key, pub = memory.keypair(KEYDIR)
    files = {p.name: memory.sha(p.read_bytes()) for p in sorted(d.iterdir())
             if p.is_file() and p.name not in ("MANIFEST.json", "MERKLE_ROOT.txt")}
    body = {"schema": man["schema"], "study": man["study"], "name": man["name"],
            "files": files, "public_key": pub}
    man = dict(body, signature=key.sign(memory.canon(body)).hex(), signed_at=man.get("signed_at"))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1, sort_keys=True))
    import hashlib
    leaves = sorted(files.values())
    (d / "MERKLE_ROOT.txt").write_text(hashlib.sha256("".join(leaves).encode()).hexdigest() + "\n")


def run(d: Path) -> int:
    p = subprocess.run([sys.executable, str(d / "verify_prs_offline.py"), str(d)],
                       capture_output=True, text=True)
    return p.returncode


def case(name, mutate, resign_after=True):
    with tempfile.TemporaryDirectory() as t:
        d = Path(t) / "b"
        shutil.copytree(B, d)
        mutate(d)
        if resign_after:
            resign(d)
        rc = run(d)
        return {"case": name, "rejected": rc != 0}


def main():
    def set_verdict(d):
        r = json.loads((d / "PRS_RUN_REPORT.json").read_text())
        r["verdict"] = "PURE_RSI_IMPROVEMENT_PROCEDURE_SUPPORTED"
        (d / "PRS_RUN_REPORT.json").write_text(json.dumps(r, indent=1))

    def flip_row(d):
        r = json.loads((d / "PRS_RUN_REPORT.json").read_text())
        s = r["salts"][0]
        cell = r["arms"][s]["I1"]["generations"]["4"]
        row = next(x for x in cell["rows"] if not x["solved"])
        row["solved"] = True
        (d / "PRS_RUN_REPORT.json").write_text(json.dumps(r, indent=1))

    def swap_program(d):
        r = json.loads((d / "PRS_RUN_REPORT.json").read_text())
        s = r["salts"][0]
        cell = r["arms"][s]["I1"]["generations"]["4"]
        row = next(x for x in cell["rows"] if x["solved"])
        row["program"] = [["rev", 0], ["rev", 0], ["rev", 0]]
        (d / "PRS_RUN_REPORT.json").write_text(json.dumps(r, indent=1))

    def bump_totals(d):
        r = json.loads((d / "PRS_RUN_REPORT.json").read_text())
        s = r["salts"][0]
        r["totals"][s]["I0"]["solved_g1_4"] = 40
        (d / "PRS_RUN_REPORT.json").write_text(json.dumps(r, indent=1))

    def swap_salt(d):
        sal = json.loads((d / "SALTS.revealed.json").read_text())
        sal["salt_1"] = "0" * 32
        (d / "SALTS.revealed.json").write_text(json.dumps(sal, indent=1))

    def break_h1(d):
        r = json.loads((d / "PRS_RUN_REPORT.json").read_text())
        r["hypotheses"]["H1_inheritance_improves_the_improver"]["pass"] = False
        (d / "PRS_RUN_REPORT.json").write_text(json.dumps(r, indent=1))

    def drop_file(d):
        (d / "PRS_LIMITATIONS.md").unlink()

    def hash_edit(d):
        man = json.loads((d / "MANIFEST.json").read_text())
        man["files"]["PRS_REPORT.md"] = "0" * 64
        (d / "MANIFEST.json").write_text(json.dumps(man, indent=1, sort_keys=True))

    cases = [case("verdict_upgraded", set_verdict),
             case("solved_row_flipped", flip_row),
             case("program_substituted", swap_program),
             case("totals_inflated", bump_totals),
             case("salt_replaced", swap_salt),
             case("H1_flipped", break_h1),
             case("file_dropped", drop_file),
             case("manifest_hash_edited_unsigned", hash_edit, resign_after=False)]
    with tempfile.TemporaryDirectory() as t:
        d = Path(t) / "clean"
        shutil.copytree(B, d)
        clean = run(d) == 0
    out = {"schema": "cain42.prs.tamper.v1", "clean_bundle_verifies": clean,
           "cases": cases, "rejected": sum(1 for c in cases if c["rejected"]), "count": len(cases),
           "note": "every semantic mutation is re-signed with the bundle key; only recomputation can reject it"}
    (ROOT / "artifacts/prs/PRS_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
