#!/usr/bin/env python3
"""CAP tamper suite: unsigned and re-signed semantic edits must be rejected."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/cap"
B = A / "bundle"
KD = Path("/root/.cain-cap")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def merkle(hs):
    l = sorted(hs)
    while len(l) > 1:
        if len(l) % 2:
            l.append(l[-1])
        l = [sha((l[i] + l[i + 1]).encode()) for i in range(0, len(l), 2)]
    return l[0] if l else sha(b"")


def resign(d: Path):
    from cryptography.hazmat.primitives import serialization
    k = serialization.load_pem_private_key((KD / "cap_bundle_key.pem").read_bytes(), password=None)
    man = json.loads((d / "MANIFEST.json").read_text())
    skip = {"MANIFEST.json", "MERKLE_ROOT.txt", "CAP_SIGNED_BODY.json", "PUBLICATION.json", "CAP_OMEGA_SEAL.json"}
    man["files"] = {p.name: sha(p.read_bytes()) for p in sorted(d.iterdir()) if p.is_file() and p.name not in skip}
    man["merkle_root"] = merkle(list(man["files"].values()))
    man.pop("signature", None)
    man["signature"] = k.sign(canon(man)).hex()
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def edit(path: Path, fn):
    d = json.loads(path.read_text())
    fn(d)
    path.write_text(json.dumps(d, indent=1))


MUT = [
    ("verdict_flipped_unsigned", "CAP_RUN_REPORT.json", lambda d: d.__setitem__("verdict", "CAPABILITY_ACTIVATION_LEVEL3_SUPPORTED"), False),
    ("h6_flipped_resigned", "CAP_RUN_REPORT.json", lambda d: d["hypotheses"]["H6_improver_level2"].__setitem__("verdict", "SUPPORTED"), True),
    ("gated_refusal_removed_resigned", "CAP_ACTIVATION.json", lambda d: [r.__setitem__("refused", False) for r in d["rows"] if r["arm"] == "GATED" and r["task"] == "T2_calibrated_promotion"], True),
    ("trace_dropped_resigned", "CAP_ACTIVATION.json", lambda d: d["summary"].__setitem__("PLANE:T1_cross_shard_lookup", {"n": 48, "success": 0, "refused": 0, "rate": 0.0}), True),
    ("improver_inflated_resigned", "CAP_IMPROVER.json", lambda d: d["arms"].__setitem__("M2", d["arms"]["M1"] + 0.10), True),
    ("normalization_edit_flag_resigned", "CAP_LEGACY_NORMALIZATION.json", lambda d: d.__setitem__("edited_originals", 7), True),
    ("replay_inflated_resigned", "CAP_ACTIVATION.json", lambda d: d.__setitem__("replay_rate", 0.999), True),
]


def main():
    out = []
    for name, f, fn, rs in MUT:
        t = Path(tempfile.mkdtemp(prefix="cap-tamper-"))
        try:
            d = t / "bundle"
            shutil.copytree(B, d)
            edit(d / f, fn)
            if rs:
                resign(d)
            p = subprocess.run([sys.executable, str(d / "verify_cap_offline.py"), str(d)], capture_output=True, text=True)
            out.append({"mutation": name, "rejected": p.returncode != 0, "failed": [l.split()[1] for l in p.stdout.splitlines() if l.startswith("FAIL ")][:4]})
        finally:
            shutil.rmtree(t, ignore_errors=True)
    doc = {"schema": "cain42.cap.tamper.v1", "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "count": len(out), "rejected": sum(o["rejected"] for o in out), "results": out}
    (A / "CAP_TAMPER_RESULTS.json").write_text(json.dumps(doc, indent=1))
    print(json.dumps({"rejected": doc["rejected"], "count": doc["count"],
                      "missed": [o["mutation"] for o in out if not o["rejected"]]}, indent=1))
    return 0 if doc["rejected"] == doc["count"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
