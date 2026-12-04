#!/usr/bin/env python3
"""E375-P tamper suite: 18 semantic mutations re-signed with the bundle key; all 18 must be rejected."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e375p"
B = A / "bundle"
PRIV = Path("/root/.cain-e375p")
WORK = Path("/tmp/e375p-tamper")
EX = {"E375P_MANIFEST.json", "E375P_SIGNED_BODY.json", "E375P_VERIFICATION_RESULTS.json",
      "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json", "E375P_OMEGA_SEAL.json",
      "E375P_TAMPER_RESULTS.json"}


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
    k = serialization.load_pem_private_key((PRIV / "e375p_signing_key.pem").read_bytes(), password=None)
    man = json.loads((d / "E375P_MANIFEST.json").read_text())
    man.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file() and str(x.relative_to(d)) not in EX
                   and "__pycache__" not in x.parts)
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    man["merkle_root"] = merkle(files)
    (d / "E375P_SIGNED_BODY.json").write_bytes(canon(man))
    man["signature"] = k.sign(canon(man)).hex()
    (d / "E375P_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def rw(d, name, fn):
    p = d / name
    o = json.loads(p.read_text())
    fn(o)
    p.write_text(json.dumps(o, indent=1))


def mutate(d, name):
    if name == "final_report_verdict":
        p = d / "E375P_FINAL_REPORT.md"
        v = json.loads((d / "E375P_RUN_REPORT.json").read_text())["verdict"]
        p.write_text(p.read_text().replace(f"**Preregistered verdict: {v}.**", "**Preregistered verdict: TAMPERED.**", 1))
    elif name == "add_source":
        (d / "cain_pbft_engine_33.py").write_text("# source leak\n")
    elif name == "manifest_signature":
        m = json.loads((d / "E375P_MANIFEST.json").read_text())
        s = m["signature"]
        m["signature"] = ("0" if s[0] != "0" else "1") + s[1:]
        (d / "E375P_MANIFEST.json").write_text(json.dumps(m))
    elif name == "prereg_tamper":
        rw(d, "E375P_PREREGISTRATION.json", lambda o: o["limits"].append("tampered"))
    elif name == "external_fake":
        (d / "E375P_EXTERNAL_REVIEW_STATUS.json").write_text(json.dumps({"status": "PASSED", "independent_witnesses": 3}))
    elif name == "verdict_flip":
        rw(d, "E375P_RUN_REPORT.json", lambda o: o.__setitem__(
            "verdict", "NOT_SUPPORTED" if o["verdict"] == "PBFT_WAL_INDEXING_VERIFIED" else "PBFT_WAL_INDEXING_VERIFIED"))
    elif name == "equiv_case_fail":
        rw(d, "E375P_RUN_REPORT.json", lambda o: o["stages"]["H1_equivalence"]["cases"][0].__setitem__("ok", False))
    elif name == "plan_scan_injected":
        rw(d, "E375P_RUN_REPORT.json", lambda o: o["stages"]["H2_query_plans"]["plan_recover"].append("SCAN pbft_wal"))
    elif name == "recover_too_slow":
        rw(d, "E375P_RUN_REPORT.json", lambda o: o["stages"]["H3_real_wal_speedup"].__setitem__("recover_total_ms", 999.0))
    elif name == "speedup_too_low":
        rw(d, "E375P_RUN_REPORT.json", lambda o: o["stages"]["H3_real_wal_speedup"].__setitem__("dchain_speedup_x", 10.0))
    elif name == "wrong_deployed_image":
        rw(d, "E375P_RUN_REPORT.json", lambda o: o["stages"]["H4_live_rollout"].__setitem__("mr03_image", "cain-cluster-node:mr-253d410"))
    elif name == "rollout_too_slow":
        rw(d, "E375P_RUN_REPORT.json", lambda o: o["stages"]["H4_live_rollout"]["mr03_per_node_s"].__setitem__("cain-mr3-node-1", 171.0))
    elif name == "witness_deleted":
        rw(d, "E375P_RUN_REPORT.json", lambda o: o["stages"]["H4_live_rollout"].__setitem__("witness_file_preserved", False))
    elif name == "live_poll_timeout":
        rw(d, "E375P_RUN_REPORT.json", lambda o: o["stages"]["H5_live_status"]["polls"][0].__setitem__("ok", False))
    elif name == "h6_unblocked":
        rw(d, "E375P_RUN_REPORT.json", lambda o: o["hypotheses"]["H6_independent_witness_and_external_review"].__setitem__("verdict", "SUPPORTED"))
    elif name == "acceptance_flip":
        rw(d, "E375P_ACCEPTANCE_REGISTRY.json", lambda o: o.__setitem__("all_pass", not o["all_pass"]))
    elif name == "chain_corrupt":
        p = d / "checkpoints/claim_chain.jsonl"
        rows = [json.loads(x) for x in p.read_text().splitlines()]
        rows[0]["hash"] = "0" * 64
        p.write_text("".join(json.dumps(r) + "\n" for r in rows))
    elif name == "status_line_removed":
        rw(d, "E375P_RUN_REPORT.json", lambda o: o.__setitem__("status", "AGI: ACHIEVED"))
    else:
        raise ValueError(name)


NAMES = [
    "final_report_verdict", "add_source", "manifest_signature", "prereg_tamper", "external_fake",
    "verdict_flip", "equiv_case_fail", "plan_scan_injected", "recover_too_slow", "speedup_too_low",
    "wrong_deployed_image", "rollout_too_slow", "witness_deleted", "live_poll_timeout",
    "h6_unblocked", "acceptance_flip", "chain_corrupt", "status_line_removed",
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
        r = subprocess.run([sys.executable, "-I", str(d / "verify_e375p_offline.py"), str(d)],
                           capture_output=True, text=True)
        rejected = r.returncode != 0
        results.append({"mutation": name, "rejected": rejected, "returncode": r.returncode,
                        "detail": ((r.stdout + r.stderr).strip().splitlines() or [""])[-1][:200]})
        shutil.rmtree(d, ignore_errors=True)
    out = {"schema": "cain42.e375p.tamper.v1", "count": len(results),
           "rejected": sum(1 for x in results if x["rejected"]), "results": results}
    (A / "E375P_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({"rejected": out["rejected"], "count": out["count"],
                      "failed": [x["mutation"] for x in results if not x["rejected"]]}, indent=1))
    return 0 if out["rejected"] == out["count"] else 1


if __name__ == "__main__":
    sys.exit(main())
