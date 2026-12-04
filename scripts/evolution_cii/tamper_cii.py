#!/usr/bin/env python3
"""CII tamper suite: prove the standalone verifier rejects both unsigned edits and
re-signed semantic edits (the manifest is re-signed with the study key, so only
re-derivation from the shipped record can catch the mutation)."""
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
A = ROOT / "artifacts/cii"
B = A / "bundle"
KEYDIR = Path("/root/.cain-cii")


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


def sign(d: Path):
    from cryptography.hazmat.primitives import serialization
    k = serialization.load_pem_private_key((KEYDIR / "cii_signing_key.pem").read_bytes(), password=None)
    man = json.loads((d / "MANIFEST.json").read_text())
    man["files"] = {p.name: sha(p.read_bytes()) for p in sorted(d.iterdir())
                    if p.is_file() and p.name not in ("MANIFEST.json", "MERKLE_ROOT.txt",
                                                      "CII_SIGNED_BODY.json", "PUBLICATION.json",
                                                      "CII_OMEGA_SEAL.json")}
    man["merkle_root"] = merkle(list(man["files"].values()))
    man.pop("signature", None)
    man["signature"] = k.sign(canon(man)).hex()
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def edit_json(path: Path, fn):
    d = json.loads(path.read_text())
    fn(d)
    path.write_text(json.dumps(d, indent=1, ensure_ascii=False))


MUTATIONS = [
    ("report_verdict_flipped_unsigned", "CII_RUN_REPORT.json",
     lambda d: d.__setitem__("verdict", "CUMULATIVE_ARCHITECTURE_VERIFIED"), False),
    ("report_verdict_flipped_resigned", "CII_RUN_REPORT.json",
     lambda d: d.__setitem__("verdict", "CUMULATIVE_ARCHITECTURE_VERIFIED"), True),
    ("hypothesis_h8_flipped_resigned", "CII_RUN_REPORT.json",
     lambda d: d["hypotheses"]["H8_second_order_compounding"].__setitem__("verdict", "SUPPORTED"), True),
    ("index_row_dropped_resigned", "CANONICAL_EVIDENCE_INDEX.json",
     lambda d: (d["rows"].pop(), d.__setitem__("counts", d["counts"])), True),
    ("registry_state_upgraded_resigned", "CAPABILITY_REGISTRY.json",
     lambda d: [c.__setitem__("state", "TRANSFER_TESTED") for c in d["capabilities"]], True),
    ("composition_pairs_inflated_resigned", "COMPOSITION_MATRIX.json",
     lambda d: d.__setitem__("measured_pairs", d["measured_pairs"] + 5), True),
    ("baseline_count_inflated_resigned", "PROTECTED_BASELINE.json",
     lambda d: d.__setitem__("recertified_count", d["core_count"] + 1), True),
    ("reconciliation_disagreements_zeroed_resigned", "SURFACE_RECONCILIATION.json",
     lambda d: d["counts"].__setitem__("verdict_or_seal_disagreements", 0), True),
    ("prereg_hypothesis_text_edited", "CII_PREREGISTRATION.json",
     lambda d: d["hypotheses"].__setitem__("H8_second_order_compounding", "weaker wording"), True),
    ("map_scope_shrunk_resigned", "CAPABILITY_MAP.json",
     lambda d: d["core"].pop(), True),
    ("index_status_line_changed_resigned", "CANONICAL_EVIDENCE_INDEX.json",
     lambda d: d.__setitem__("status", "AGI: ACHIEVED"), True),
]


def main():
    results = []
    for name, fname, fn, resign in MUTATIONS:
        tmp = Path(tempfile.mkdtemp(prefix=f"cii-tamper-{name}-"))
        try:
            d = tmp / "bundle"
            shutil.copytree(B, d)
            edit_json(d / fname, fn)
            if resign:
                sign(d)
            p = subprocess.run([sys.executable, str(d / "verify_cii_offline.py"), str(d)],
                               capture_output=True, text=True)
            results.append({"mutation": name, "file": fname, "resigned": resign,
                            "verifier_exit": p.returncode,
                            "rejected": p.returncode != 0,
                            "failed_checks": [ln.split()[1] for ln in p.stdout.splitlines()
                                              if ln.startswith("FAIL ")][:6]})
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    doc = {"schema": "cain42.cii.tamper.v1", "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "count": len(results), "rejected": sum(1 for r in results if r["rejected"]),
           "results": results}
    (A / "CII_TAMPER_RESULTS.json").write_text(json.dumps(doc, indent=1))
    print(json.dumps({"rejected": doc["rejected"], "count": doc["count"],
                      "missed": [r["mutation"] for r in results if not r["rejected"]]}, indent=1))
    return 0 if doc["rejected"] == doc["count"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
