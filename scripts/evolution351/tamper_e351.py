#!/usr/bin/env python3
"""E351 tamper suite: semantic mutations, re-signed with the bundle key, must all be rejected."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e351"
B = A / "bundle"
PRIV = Path("/root/.cain-e351")
WORK = Path("/tmp/e351-tamper")
EX = {"E351_MANIFEST.json", "E351_SIGNED_BODY.json", "E351_VERIFICATION_RESULTS.json",
      "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json", "E351_OMEGA_SEAL.json",
      "E351_TAMPER_RESULTS.json"}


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
    k = serialization.load_pem_private_key((PRIV / "e351_signing_key.pem").read_bytes(), password=None)
    man = json.loads((d / "E351_MANIFEST.json").read_text())
    man.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file() and str(x.relative_to(d)) not in EX
                   and "__pycache__" not in x.parts)
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    man["merkle_root"] = merkle(files)
    (d / "E351_SIGNED_BODY.json").write_bytes(canon(man))
    man["signature"] = k.sign(canon(man)).hex()
    (d / "E351_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def rw(d, name, fn):
    p = d / name
    o = json.loads(p.read_text())
    fn(o)
    p.write_text(json.dumps(o, indent=1))


def mutate(d, name):
    if name == "final_report_verdict":
        p = d / "E351_FINAL_REPORT.md"
        v = json.loads((d / "E351_RUN_REPORT.json").read_text())["verdict"]
        p.write_text(p.read_text().replace(f"**Preregistered verdict: {v}.**",
                                           "**Preregistered verdict: NOT_ATTESTED.**", 1))
    elif name in ("add_source", "engine_leak"):
        (d / "run.py").write_text("# engine leak\n")
    elif name == "manifest_signature":
        m = json.loads((d / "E351_MANIFEST.json").read_text())
        sig = m["signature"]
        m["signature"] = ("0" if sig[0] != "0" else "1") + sig[1:]
        (d / "E351_MANIFEST.json").write_text(json.dumps(m))
    elif name == "prereg":
        rw(d, "E351_PREREGISTRATION.json", lambda o: o["limits"].append("tampered"))
    elif name == "external":
        (d / "E351_EXTERNAL_REVIEW_STATUS.json").write_text(json.dumps({"status": "PASSED", "reviewer": "nobody"}))
    elif name == "verdict_flip":
        rw(d, "E351_RUN_REPORT.json", lambda o: o.__setitem__(
            "verdict", "NOT_ATTESTED" if o["verdict"] != "NOT_ATTESTED" else "LIVE_ASSURANCE_ATTESTED"))
    elif name == "check_flip":
        rw(d, "E351_RUN_REPORT.json",
           lambda o: o["samples"][0]["checks"]["cluster_mr01"].__setitem__("ok", False))
    elif name == "attested_flip":
        rw(d, "E351_RUN_REPORT.json", lambda o: o["samples"][0].__setitem__("attested", False))
    elif name == "finding_flip":
        rw(d, "E351_RUN_REPORT.json", lambda o: o["finding"].__setitem__("samples_attested", 0))
    elif name == "hypothesis_flip":
        rw(d, "E351_RUN_REPORT.json",
           lambda o: o["hypotheses"]["H3_governance"].__setitem__("verdict", "NOT_SUPPORTED"))
    elif name == "sample_deleted":
        rw(d, "E351_RUN_REPORT.json", lambda o: o["samples"].pop())
    elif name == "acceptance_flip":
        rw(d, "E351_ACCEPTANCE_REGISTRY.json", lambda o: o.__setitem__("all_pass", not o["all_pass"]))
    elif name == "deviations_removed":
        rw(d, "E351_DEVIATIONS.json", lambda o: o.__setitem__("deviations", ["tampered"]))
    elif name == "summary_tamper":
        rw(d, "E351_RUN_REPORT.json",
           lambda o: o["samples"][1]["checks"]["continuous"].__setitem__("age_s", 99999))
    elif name == "chain_row":
        p = d / "checkpoints/claim_chain.jsonl"
        rows = [json.loads(x) for x in p.read_text().splitlines()]
        rows[0]["hash"] = "0" * 64
        p.write_text("".join(json.dumps(r) + "\n" for r in rows))
    elif name == "check_missing":
        rw(d, "E351_RUN_REPORT.json", lambda o: o["samples"][2]["checks"].pop("proof"))
    else:
        raise ValueError(name)


NAMES = ["final_report_verdict", "add_source", "manifest_signature", "prereg", "external",
         "verdict_flip", "check_flip", "attested_flip", "finding_flip", "hypothesis_flip",
         "sample_deleted", "acceptance_flip", "deviations_removed", "summary_tamper",
         "chain_row", "check_missing"]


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
        r = subprocess.run([sys.executable, "-I", str(d / "verify_e351_offline.py"), str(d)],
                           capture_output=True, text=True)
        rejected = r.returncode != 0
        results.append({"mutation": name, "rejected": rejected, "returncode": r.returncode,
                        "detail": ((r.stdout + r.stderr).strip().splitlines() or [""])[-1][:200]})
        shutil.rmtree(d, ignore_errors=True)
    out = {"schema": "cain42.e351.tamper.v1", "count": len(results),
           "rejected": sum(1 for x in results if x["rejected"]), "results": results}
    (A / "E351_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({"rejected": out["rejected"], "count": out["count"],
                      "failed": [x["mutation"] for x in results if not x["rejected"]]}, indent=1))
    return 0 if out["rejected"] == out["count"] else 1


if __name__ == "__main__":
    sys.exit(main())
