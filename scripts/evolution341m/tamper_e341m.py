#!/usr/bin/env python3
"""E341-M tamper suite: semantic mutations, re-signed with the bundle key, must all be rejected."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e341m"
B = A / "bundle"
PRIV = Path("/root/.cain-e341m")
WORK = Path("/tmp/e341m-tamper")
EX = {"E341M_MANIFEST.json", "E341M_SIGNED_BODY.json", "E341M_VERIFICATION_RESULTS.json",
      "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json", "E341M_OMEGA_SEAL.json",
      "E341M_TAMPER_RESULTS.json"}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def merkle(paths):
    leaves = sorted(sha(p.read_bytes()) for p in paths)
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        leaves = [sha((leaves[i] + leaves[i + 1]).encode()) for i in range(0, len(leaves), 2)]
    return leaves[0] if leaves else sha(b"")


def resign(d):
    from cryptography.hazmat.primitives import serialization
    k = serialization.load_pem_private_key((PRIV / "e341m_signing_key.pem").read_bytes(), password=None)
    man = json.loads((d / "E341M_MANIFEST.json").read_text())
    man.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file() and str(x.relative_to(d)) not in EX
                   and "__pycache__" not in x.parts)
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    man["merkle_root"] = merkle(files)
    (d / "E341M_SIGNED_BODY.json").write_bytes(canon(man))
    man["signature"] = k.sign(canon(man)).hex()
    (d / "E341M_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def rw(d, name, fn):
    p = d / name
    o = json.loads(p.read_text())
    fn(o)
    p.write_text(json.dumps(o, indent=1))


def mutate(d, name):
    if name == "final_report_verdict":
        p = d / "E341M_FINAL_REPORT.md"
        v = json.loads((d / "E341M_RUN_REPORT.json").read_text())["verdict"]
        p.write_text(p.read_text().replace(f"**Preregistered verdict: {v}.**",
                                           "**Preregistered verdict: NOT_SUPPORTED.**", 1))
    elif name in ("add_source", "engine_leak"):
        (d / "run.py").write_text("# engine leak\n")
    elif name == "salt":
        rw(d, "E341M_SALT_REVEALED.json", lambda o: o["salts"].__setitem__("primary", "00" * 32))
    elif name == "row_chain":
        rw(d, "checkpoints/claim_chain.json", lambda o: o.__setitem__("head", "0" * 64))
    elif name == "manifest_signature":
        m = json.loads((d / "E341M_MANIFEST.json").read_text())
        sig = m["signature"]
        m["signature"] = ("0" if sig[0] != "0" else "1") + sig[1:]
        (d / "E341M_MANIFEST.json").write_text(json.dumps(m))
    elif name == "prereg":
        rw(d, "E341M_PREREGISTRATION.json", lambda o: o["limits"].append("tampered"))
    elif name == "external":
        (d / "E341M_EXTERNAL_REVIEW_STATUS.json").write_text(json.dumps({"status": "PASSED", "reviewer": "nobody"}))
    elif name == "verdict_flip":
        rw(d, "E341M_RUN_REPORT.json", lambda o: o.__setitem__(
            "verdict", "NOT_SUPPORTED" if o["verdict"] != "NOT_SUPPORTED"
            else "MIDPIPELINE_CAPTURE_FAILS_CLOSED"))
    elif name == "row_flip":
        rw(d, "E341M_RUN_REPORT.json",
           lambda o: o["sets"]["primary"]["rows"][0]["arms"]["TWO_CAPTURED"].__setitem__("wrong_family", True))
    elif name == "finding_flip":
        rw(d, "E341M_RUN_REPORT.json", lambda o: o["finding"].__setitem__("captured_purchase_labels", 0))
    elif name == "hypothesis_flip":
        rw(d, "E341M_RUN_REPORT.json",
           lambda o: o["hypotheses"]["H2_capture_fails_closed"].__setitem__("verdict", "NOT_SUPPORTED"))
    elif name == "row_deleted":
        rw(d, "E341M_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"].pop())
    elif name == "acceptance_flip":
        rw(d, "E341M_ACCEPTANCE_REGISTRY.json", lambda o: o.__setitem__("all_pass", not o["all_pass"]))
    elif name == "deviations_removed":
        rw(d, "E341M_DEVIATIONS.json", lambda o: o.__setitem__("deviations", ["tampered"]))
    elif name == "summary_tamper":
        rw(d, "E341M_RUN_REPORT.json",
           lambda o: o["summaries"]["all"]["arms"]["TWO_CAPTURED"].__setitem__("valid_fraction", 1.0))
    elif name == "chain_row":
        p = d / "checkpoints/claim_chain.jsonl"
        rows = [json.loads(x) for x in p.read_text().splitlines()]
        rows[0]["hash"] = "0" * 64
        p.write_text("".join(json.dumps(r) + "\n" for r in rows))
    elif name == "designation":
        rw(d, "E341M_PREREGISTRATION.json", lambda o: o.__setitem__("evolution", "E341"))
    else:
        raise ValueError(name)


NAMES = ["final_report_verdict", "add_source", "salt", "row_chain", "manifest_signature", "prereg",
         "external", "verdict_flip", "row_flip", "finding_flip", "hypothesis_flip", "row_deleted",
         "acceptance_flip", "deviations_removed", "summary_tamper", "chain_row", "designation"]


def main():
    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)
    results = []
    for name in NAMES:
        d = WORK / name
        shutil.copytree(B, d)
        mutate(d, name)
        if name != "manifest_signature":
            resign(d)
        r = subprocess.run([sys.executable, "-I", str(d / "verify_e341m_offline.py"), str(d)],
                           capture_output=True, text=True)
        rejected = r.returncode != 0
        results.append({"mutation": name, "rejected": rejected, "returncode": r.returncode,
                        "detail": ((r.stdout + r.stderr).strip().splitlines() or [""])[0][:200]})
        shutil.rmtree(d, ignore_errors=True)
    out = {"schema": "cain42.e341m.tamper.v1", "count": len(results),
           "rejected": sum(1 for x in results if x["rejected"]), "results": results}
    (A / "E341M_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({"rejected": out["rejected"], "count": out["count"],
                      "failed": [x["mutation"] for x in results if not x["rejected"]]}, indent=1))
    return 0 if out["rejected"] == out["count"] else 1


if __name__ == "__main__":
    sys.exit(main())
