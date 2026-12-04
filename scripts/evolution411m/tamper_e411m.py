#!/usr/bin/env python3
"""E411-M tamper suite: 18 semantic mutations (re-signed with the bundle key) must all be rejected."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e411m"
B = A / "bundle"
PRIV = Path("/root/.cain-e411m")
WORK = Path("/tmp/e411m-tamper")
NAME = "e411m-dedup-shared-memory-rsi-2026-11-27"
EX = {
    "E411-M_MANIFEST.json",
    "E411-M_SIGNED_BODY.json",
    "E411-M_VERIFICATION_RESULTS.json",
    "MANIFEST.json",
    "MERKLE_ROOT.txt",
    "PUBLICATION.json",
    "E411-M_OMEGA_SEAL.json",
    "E411-M_TAMPER_RESULTS.json",
}
MUTATIONS = [
    "manifest_signature",
    "salt_commitment",
    "preregistration",
    "engine_source_leak",
    "governed_memory_sig",
    "governed_memory_chain",
    "governed_memory_payload",
    "curve_inflation",
    "tier_inflation",
    "mcnemar_tamper",
    "hypothesis_flip",
    "verdict_flip",
    "checkpoint_head",
    "checkpoint_link",
    "final_report_verdict",
    "public_summary_verdict",
    "acceptance_verdict",
    "resources_model_calls",
]


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def canon(o) -> bytes:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def merkle(paths) -> str:
    leaves = sorted(sha(p.read_bytes()) for p in paths)
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        leaves = [sha((leaves[i] + leaves[i + 1]).encode()) for i in range(0, len(leaves), 2)]
    return leaves[0] if leaves else sha(b"")


def resign(d: Path) -> None:
    from cryptography.hazmat.primitives import serialization
    k = serialization.load_pem_private_key((PRIV / "e411m_signing_key.pem").read_bytes(), password=None)
    man = json.loads((d / "E411-M_MANIFEST.json").read_text())
    man.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file()
                   and str(x.relative_to(d)) not in EX and "__pycache__" not in x.parts)
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    man["merkle_root"] = merkle(files)
    (d / "E411-M_SIGNED_BODY.json").write_bytes(canon(man))
    man["signature"] = k.sign(canon(man)).hex()
    (d / "E411-M_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def rw(d: Path, name: str, fn) -> None:
    p = d / name
    o = json.loads(p.read_text())
    fn(o)
    p.write_text(json.dumps(o, indent=1))


def mutate(d: Path, name: str) -> None:
    if name == "manifest_signature":
        m = json.loads((d / "E411-M_MANIFEST.json").read_text())
        sig = m["signature"]
        m["signature"] = ("0" if sig[0] != "0" else "1") + sig[1:]
        (d / "E411-M_MANIFEST.json").write_text(json.dumps(m, indent=1))
    elif name == "salt_commitment":
        rw(d, "E411-M_SALT_REVEALED.json", lambda o: o["salts"].__setitem__("primary", "00" * 32))
    elif name == "preregistration":
        rw(d, "E411-M_PREREGISTRATION.json", lambda o: o["limits"].append("tampered"))
    elif name == "engine_source_leak":
        (d / "run.py").write_text("# leaked engine\n")
    elif name == "governed_memory_sig":
        p = d / "checkpoints/primary_governed_byzantine_memory.jsonl"
        lines = p.read_text().splitlines()
        o = json.loads(lines[0])
        o["sig"] = ("0" if o["sig"][0] != "0" else "1") + o["sig"][1:]
        lines[0] = json.dumps(o, sort_keys=True)
        p.write_text("\n".join(lines) + "\n")
    elif name == "governed_memory_chain":
        p = d / "checkpoints/primary_governed_clean_memory.jsonl"
        lines = p.read_text().splitlines()
        o = json.loads(lines[1])
        o["prev"] = "0" * 64
        lines[1] = json.dumps(o, sort_keys=True)
        p.write_text("\n".join(lines) + "\n")
    elif name == "governed_memory_payload":
        p = d / "checkpoints/replication_governed_byzantine_memory.jsonl"
        lines = p.read_text().splitlines()
        o = json.loads(lines[0])
        o["payload"]["generation"] = 999
        lines[0] = json.dumps(o, sort_keys=True)
        p.write_text("\n".join(lines) + "\n")
    elif name == "curve_inflation":
        rw(d, "E411-M_RUN_REPORT.json",
           lambda o: o["salts"]["primary"]["arms"]["ISOLATED_AGENTS"]["curve"].__setitem__(3, 64))
    elif name == "tier_inflation":
        rw(d, "E411-M_RUN_REPORT.json",
           lambda o: o["salts"]["replication"]["arms"]["UNGOVERNED_BYZANTINE"]["by_tier_final"].__setitem__("SEALED_T4_DEEP", 16))
    elif name == "mcnemar_tamper":
        rw(d, "E411-M_RUN_REPORT.json",
           lambda o: o["salts"]["primary"]["contrasts"]["GOVERNED_CLEAN_vs_ISOLATED_AGENTS"].__setitem__("p_value", 0.5))
    elif name == "hypothesis_flip":
        rw(d, "E411-M_RUN_REPORT.json",
           lambda o: o["hypotheses"]["H5_security_and_memory_invariants"].__setitem__("verdict", "NOT_SUPPORTED"))
    elif name == "verdict_flip":
        rw(d, "E411-M_RUN_REPORT.json", lambda o: o.__setitem__("verdict", "NOT_SUPPORTED"))
    elif name == "checkpoint_head":
        rw(d, "checkpoints/rsi_chain.json", lambda o: o.__setitem__("head", "0" * 64))
    elif name == "checkpoint_link":
        p = d / "checkpoints/rsi_chain.jsonl"
        lines = p.read_text().splitlines()
        o = json.loads(lines[0])
        o["hash"] = "0" * 64
        lines[0] = json.dumps(o, sort_keys=True)
        p.write_text("\n".join(lines) + "\n")
    elif name == "final_report_verdict":
        p = d / "E411-M_FINAL_REPORT.md"
        v = json.loads((d / "E411-M_RUN_REPORT.json").read_text())["verdict"]
        p.write_text(p.read_text().replace(f"**Preregistered verdict: {v}.**",
                                           "**Preregistered verdict: NOT_SUPPORTED.**", 1))
    elif name == "public_summary_verdict":
        p = d / "E411-M_PUBLIC_SUMMARY.md"
        v = json.loads((d / "E411-M_RUN_REPORT.json").read_text())["verdict"]
        p.write_text(p.read_text().replace(v, "NOT_SUPPORTED"))
    elif name == "acceptance_verdict":
        rw(d, "E411-M_ACCEPTANCE_REGISTRY.json", lambda o: o.__setitem__("verdict", "NOT_SUPPORTED"))
    elif name == "resources_model_calls":
        rw(d, "E411-M_RUN_REPORT.json", lambda o: o["resources"].__setitem__("model_calls", 1))
    else:
        raise ValueError(f"Unknown mutation {name}")


def _run_one(name: str) -> dict:
    d = WORK / name
    shutil.copytree(B, d)
    mutate(d, name)
    if name != "manifest_signature":
        resign(d)
    rv = subprocess.run([sys.executable, "-I", str(d / "verify_e411m_offline.py"), str(d)],
                        capture_output=True, text=True)
    failed_lines = [ln for ln in (rv.stdout + rv.stderr).splitlines() if ln.startswith("FAIL ")]
    return {
        "mutation": name,
        "rejected": rv.returncode != 0,
        "returncode": rv.returncode,
        "failed_checks": failed_lines[:5],
    }


def main() -> int:
    from concurrent.futures import ThreadPoolExecutor
    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)
    with ThreadPoolExecutor(max_workers=6) as ex:
        results = list(ex.map(_run_one, MUTATIONS))
    rejected = sum(1 for r in results if r["rejected"])
    out = {
        "schema": "cain42.e411m.tamper.v1",
        "evolution": "E411-M",
        "tested_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "count": len(results),
        "rejected": rejected,
        "all_rejected": rejected == len(results),
        "results": results,
    }
    for dst in (
        A / "E411-M_TAMPER_RESULTS.json",
        B / "E411-M_TAMPER_RESULTS.json",
        ROOT / "clawx-site/evidence" / NAME / "E411-M_TAMPER_RESULTS.json",
        ROOT / "platform-gateway/frontend/proof/bundle" / NAME / "E411-M_TAMPER_RESULTS.json",
    ):
        if dst.parent.exists():
            dst.write_text(json.dumps(out, indent=1))
    print(json.dumps({"rejected": rejected, "count": len(results), "all_rejected": out["all_rejected"]}, indent=1))
    return 0 if out["all_rejected"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
