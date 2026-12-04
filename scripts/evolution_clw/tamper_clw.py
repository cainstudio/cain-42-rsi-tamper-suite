#!/usr/bin/env python3
"""CLW tamper suite: every mutation is applied to a fresh copy of the bundle and the standalone
auditor must reject it. Semantic mutations are re-signed with the study key, so only independent
recomputation can catch them."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
B = ROOT / "artifacts/clw/bundle"
A = ROOT / "artifacts/clw"
PRIV = Path("/root/.cain-clw/clw_signing_key.pem")

from cryptography.hazmat.primitives import serialization as ser


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def merkle(vals):
    l = sorted(vals)
    while len(l) > 1:
        if len(l) % 2:
            l.append(l[-1])
        l = [sha((l[i] + l[i + 1]).encode()) for i in range(0, len(l), 2)]
    return l[0] if l else sha(b"")


def resign(b: Path):
    man = json.loads((b / "MANIFEST.json").read_text())
    man.pop("signature", None)
    man["files"] = {p.name: sha(p.read_bytes()) for p in b.iterdir() if p.is_file() and p.name != "MANIFEST.json"}
    man["merkle_root"] = merkle(list(man["files"].values()))
    (b / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")
    k = ser.load_pem_private_key(PRIV.read_bytes(), password=None)
    man["signature"] = k.sign(canon(man)).hex()
    (b / "MANIFEST.json").write_text(json.dumps(man, indent=1))


def run(b: Path):
    r = subprocess.run([sys.executable, "-I", "verify_clw_offline.py", "."], cwd=b,
                       capture_output=True, text=True)
    return r.returncode == 0, (r.stdout or r.stderr)[-400:]


def mutate(name, fn, resign_after=False):
    with tempfile.TemporaryDirectory() as td:
        d = Path(td) / "b"
        shutil.copytree(B, d)
        fn(d)
        if resign_after:
            resign(d)
        ok, out = run(d)
        return {"mutation": name, "accepted": bool(ok), "rejected": not ok, "tail": out.strip().splitlines()[-1:]}


def edit_json(d, name, fn):
    p = d / name
    o = json.loads(p.read_text())
    fn(o)
    p.write_text(json.dumps(o, indent=1))


def main():
    muts = [
        mutate("verdict_flip", lambda d: edit_json(d, "CLW_RUN_REPORT.json",
               lambda o: o["results"]["salt1"].__setitem__("verdict", "CLOSED_LOOP_COMPOUNDING_SUPPORTED"
                                                           if o["results"]["salt1"]["verdict"] != "CLOSED_LOOP_COMPOUNDING_SUPPORTED"
                                                           else "NOT_SUPPORTED"))),
        mutate("hypothesis_flip", lambda d: edit_json(d, "CLW_RUN_REPORT.json",
               lambda o: o["results"]["salt1"]["hypotheses"].__setitem__("H1_closed_loop",
                                                                        not o["results"]["salt1"]["hypotheses"]["H1_closed_loop"]))),
        mutate("metric_inflated", lambda d: edit_json(d, "CLW_RUN_REPORT.json",
               lambda o: o["results"]["salt1"]["stages"]["F_application"]["metrics"].__setitem__(
                   "planning_score", 0.999))),
        mutate("selection_changed", lambda d: edit_json(d, "CLW_RUN_REPORT.json",
               lambda o: o["results"]["salt1"]["stages"]["B_research"].__setitem__(
                   "selected", "wm-pe7-s02" if o["results"]["salt1"]["stages"]["B_research"]["selected"] != "wm-pe7-s02" else "wm-pe4-s02"))),
        mutate("store_value_changed", lambda d: edit_json(d, "STORE_EXPORT.json",
               lambda o: o["stores"][0]["entries"][2].__setitem__("value", {"tampered": True}))),
        mutate("salt_changed", lambda d: edit_json(d, "SALTS_REVEALED.json",
               lambda o: o.__setitem__("salts", ["0" * 32, o["salts"][1]]))),
        mutate("manifest_signature_corrupt", lambda d: edit_json(d, "MANIFEST.json",
               lambda o: o.__setitem__("signature", "00" * 64))),
        mutate("merkle_root_changed", lambda d: edit_json(d, "MANIFEST.json",
               lambda o: o.__setitem__("merkle_root", "11" * 32))),
        mutate("unlisted_file_added", lambda d: (d / "EXTRA.txt").write_text("x")),
        mutate("file_deleted", lambda d: (d / "CLW_LIMITATIONS.md").unlink(missing_ok=True)
               if (d / "CLW_LIMITATIONS.md").exists() else (d / "PUBLICATION.json").unlink()),
        mutate("resigned_metric_inflated", lambda d: edit_json(d, "CLW_RUN_REPORT.json",
               lambda o: o["results"]["salt1"]["stages"]["H_improved_mechanism"]["app2_v2"].__setitem__(
                   "planning_score", o["results"]["salt1"]["stages"]["H_improved_mechanism"]["app2_v1"]["planning_score"] + 0.5)),
               resign_after=True),
    ]
    out = {"schema": "cain42.clw.tamper.v1", "total": len(muts),
           "rejected": sum(1 for m in muts if m["rejected"]), "mutations": muts}
    (A / "CLW_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({"rejected": out["rejected"], "total": out["total"]}, indent=1))
    for m in muts:
        print(("REJECTED " if m["rejected"] else "ACCEPTED ") + m["mutation"])
    return 0 if out["rejected"] == out["total"] else 1


if __name__ == "__main__":
    sys.exit(main())
