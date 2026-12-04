#!/usr/bin/env python3
"""E354-B tamper suite: 18 semantic mutations re-signed with the bundle key; all 18 must be rejected."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e354b"
B = A / "bundle"
PRIV = Path("/root/.cain-e354b")
WORK = Path("/tmp/e354b-tamper")
EX = {"E354B_MANIFEST.json", "E354B_SIGNED_BODY.json", "E354B_VERIFICATION_RESULTS.json",
      "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json", "E354B_OMEGA_SEAL.json",
      "E354B_TAMPER_RESULTS.json"}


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
    k = serialization.load_pem_private_key((PRIV / "e354b_signing_key.pem").read_bytes(), password=None)
    man = json.loads((d / "E354B_MANIFEST.json").read_text())
    man.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file() and str(x.relative_to(d)) not in EX
                   and "__pycache__" not in x.parts)
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    man["merkle_root"] = merkle(files)
    (d / "E354B_SIGNED_BODY.json").write_bytes(canon(man))
    man["signature"] = k.sign(canon(man)).hex()
    (d / "E354B_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def rw(d, name, fn):
    p = d / name
    o = json.loads(p.read_text())
    fn(o)
    p.write_text(json.dumps(o, indent=1))


def mutate(d, name):
    if name == "final_report_verdict":
        p = d / "E354B_FINAL_REPORT.md"
        v = json.loads((d / "E354B_RUN_REPORT.json").read_text())["verdict"]
        p.write_text(p.read_text().replace(f"**Preregistered verdict: {v}.**", "**Preregistered verdict: TAMPERED.**", 1))
    elif name == "add_source":
        (d / "cain_pbft_engine_33.py").write_text("# source leak\n")
    elif name == "manifest_signature":
        m = json.loads((d / "E354B_MANIFEST.json").read_text())
        s = m["signature"]
        m["signature"] = ("0" if s[0] != "0" else "1") + s[1:]
        (d / "E354B_MANIFEST.json").write_text(json.dumps(m))
    elif name == "prereg_tamper":
        rw(d, "E354B_PREREGISTRATION.json", lambda o: o["limits"].append("tampered"))
    elif name == "external_fake":
        (d / "E354B_EXTERNAL_REVIEW_STATUS.json").write_text(json.dumps({"status": "PASSED", "independent_witnesses": 3}))
    elif name == "verdict_flip":
        rw(d, "E354B_RUN_REPORT.json", lambda o: o.__setitem__(
            "verdict", "PBFT_MONOTONIC_SAFETY_VERIFIED" if o["verdict"] != "PBFT_MONOTONIC_SAFETY_VERIFIED" else "NOT_SUPPORTED"))
    elif name == "disk_case_fail":
        rw(d, "E354B_RUN_REPORT.json", lambda o: o["stages"]["H1_monotonic"]["disk_cases"][0].__setitem__("ok", False))
    elif name == "stepdown_voted_low":
        rw(d, "E354B_RUN_REPORT.json", lambda o: o["stages"]["H1_monotonic"]["stepdown_cases"][0].__setitem__("voted_low", True))
    elif name == "refusal_case_fail":
        rw(d, "E354B_RUN_REPORT.json", lambda o: o["stages"]["H2_refusal"]["cases"][0].__setitem__("ok", False))
    elif name == "partition_case_fail":
        rw(d, "E354B_RUN_REPORT.json", lambda o: o["stages"]["H3_partition"]["cases"][0].__setitem__("ok", False))
    elif name == "fuzz_finding_injected":
        rw(d, "E354B_RUN_REPORT.json", lambda o: o["stages"]["H4_fuzz"]["positions"]["n1"].__setitem__("findings", 1))
    elif name == "live_samples_forged":
        rw(d, "E354B_RUN_REPORT.json", lambda o: o["finding"].__setitem__("live_samples_ok", 2))
    elif name == "h5_hypothesis_forged":
        rw(d, "E354B_RUN_REPORT.json", lambda o: o["hypotheses"]["H5_live_dual_cluster_safe"].__setitem__("verdict", "SUPPORTED"))
    elif name == "soak_ckpt0_fail":
        rw(d, "E354B_RUN_REPORT.json", lambda o: o["stages"]["H6_soak_ckpt0"].__setitem__("ok", False))
    elif name == "h7_unblocked":
        rw(d, "E354B_RUN_REPORT.json", lambda o: o["hypotheses"]["H7_independent_witness_and_external_review"].__setitem__("verdict", "SUPPORTED"))
    elif name == "acceptance_flip":
        rw(d, "E354B_ACCEPTANCE_REGISTRY.json", lambda o: o.__setitem__("all_pass", not o["all_pass"]))
    elif name == "chain_corrupt":
        p = d / "checkpoints/claim_chain.jsonl"
        rows = [json.loads(x) for x in p.read_text().splitlines()]
        rows[0]["hash"] = "0" * 64
        p.write_text("".join(json.dumps(r) + "\n" for r in rows))
    elif name == "status_line_removed":
        rw(d, "E354B_RUN_REPORT.json", lambda o: o.__setitem__("status", "AGI: ACHIEVED"))
    else:
        raise ValueError(name)


NAMES = [
    "final_report_verdict", "add_source", "manifest_signature", "prereg_tamper", "external_fake",
    "verdict_flip", "disk_case_fail", "stepdown_voted_low", "refusal_case_fail", "partition_case_fail",
    "fuzz_finding_injected", "live_samples_forged", "h5_hypothesis_forged", "soak_ckpt0_fail",
    "h7_unblocked", "acceptance_flip", "chain_corrupt", "status_line_removed",
]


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
        r = subprocess.run([sys.executable, "-I", str(d / "verify_e354b_offline.py"), str(d)],
                           capture_output=True, text=True)
        rejected = r.returncode != 0
        results.append({"mutation": name, "rejected": rejected, "returncode": r.returncode,
                        "detail": ((r.stdout + r.stderr).strip().splitlines() or [""])[-1][:200]})
        shutil.rmtree(d, ignore_errors=True)
    out = {"schema": "cain42.e354b.tamper.v1", "count": len(results),
           "rejected": sum(1 for x in results if x["rejected"]), "results": results}
    (A / "E354B_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({"rejected": out["rejected"], "count": out["count"],
                      "failed": [x["mutation"] for x in results if not x["rejected"]]}, indent=1))
    return 0 if out["rejected"] == out["count"] else 1


if __name__ == "__main__":
    sys.exit(main())
