#!/usr/bin/env python3
"""Build Ed25519-signed E245 bundle, verify offline in clean temp dir, and run 16-mutation tamper suite."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ART = ROOT / "artifacts/e245"
BUNDLE = ART / "bundle"
PRIV = Path("/root/.cain-e245")
STATUS = "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL"

BUNDLE_FILES = [
    "E245_INHERITANCE_MANIFEST.json",
    "E245_FORENSIC_REPOSITORY_REPORT.md",
    "E245_OMEGA_AUTHORIZATION_RECONCILIATION.md",
    "E245_CHRONOLOGY_AND_LINEAGE_REPORT.md",
    "E245_FRONTIER_RESEARCH_REVIEW.md",
    "E245_CHAMPION_REGISTRY.json",
    "E245_ARCHITECTURE.md",
    "E245_RESEARCH_ROADMAP.md",
    "E245_PREREGISTRATION.json",
    "E245_PREREGISTRATION.md",
    "E245_PREREGISTRATION_FREEZE.json",
    "E245_EXPERIMENT_REGISTRY.json",
    "E245_SALTS_REVEALED.json",
    "E245_RUN_REPORT.json",
    "E245_GOVERNANCE.json",
    "E245_WITNESSES.json",
    "E245_AST_EVOLUTION_REPORT.md",
    "E245_RSI_REPORT.md",
    "E245_META_RESEARCH_REPORT.md",
    "E245_GENERALIZATION_REPORT.md",
    "E245_TRANSFER_REPORT.md",
    "E245_DISCOVERY_REPORT.md",
    "E245_CAUSAL_WORLD_MODEL_REPORT.md",
    "E245_COLLECTIVE_INTELLIGENCE_REPORT.md",
    "E245_PERSISTENCE_REPORT.md",
    "E245_ADVERSARIAL_INTEGRITY_REPORT.md",
    "E245_GOVERNANCE_REPORT.md",
    "E245_EXTERNAL_AUDIT_PACKAGE.md",
    "E245_BENCHMARK_READINESS_REPORT.md",
    "E245_FAILURES_AND_LIMITATIONS.md",
    "E245_REPLICATION_REPORT.md",
    "E245_ACCEPTANCE_REGISTRY.json",
    "E245_EXECUTIVE_SUMMARY.md",
]


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def canon(o) -> bytes:
    return json.dumps(o, sort_keys=True, separators=(",", ":")).encode("utf-8")


def merkle(paths) -> str:
    leaves = sorted(sha(p.read_bytes()) for p in paths)
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        leaves = [sha((leaves[i] + leaves[i + 1]).encode("ascii")) for i in range(0, len(leaves), 2)]
    return leaves[0]


def get_key():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    kp = PRIV / "e245_signing_key.pem"
    if not kp.exists():
        k = Ed25519PrivateKey.generate()
        kp.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        os.chmod(kp, 0o600)
    k = serialization.load_pem_private_key(kp.read_bytes(), password=None)
    return k, k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def run_tamper(bundle_dir: Path) -> dict:
    def edit_j(p: Path, fn):
        o = json.loads(p.read_text("utf-8")); fn(o); p.write_text(json.dumps(o, indent=1), "utf-8")

    def tm(name, fn):
        with tempfile.TemporaryDirectory(prefix="e245_tam_") as td:
            d = Path(td) / "b"; shutil.copytree(bundle_dir, d); fn(d)
            r = subprocess.run([sys.executable, "-I", str(d / "verify_e245_offline.py"), str(d)], capture_output=True, text=True, timeout=60)
            return {"mutation": name, "rejected": r.returncode != 0, "returncode": r.returncode}

    muts = [
        ("T01_corrupt_sig", lambda d: edit_j(d / "E245_MANIFEST.json", lambda o: o.__setitem__("signature", "00" * 64))),
        ("T02_corrupt_merkle", lambda d: edit_j(d / "E245_MANIFEST.json", lambda o: o.__setitem__("merkle_root", "ff" * 32))),
        ("T03_modify_signed_body", lambda d: (d / "E245_SIGNED_BODY.json").write_bytes((d / "E245_SIGNED_BODY.json").read_bytes() + b" ")),
        ("T04_delete_prereg", lambda d: (d / "E245_PREREGISTRATION.json").unlink()),
        ("T05_tamper_salt", lambda d: edit_j(d / "E245_SALTS_REVEALED.json", lambda o: o["salts"].__setitem__("salt_main", "aa" * 32))),
        ("T06_tamper_freeze", lambda d: edit_j(d / "E245_PREREGISTRATION_FREEZE.json", lambda o: o.__setitem__("preregistration_sha256", "bb" * 32))),
        ("T07_forge_agi", lambda d: edit_j(d / "E245_RUN_REPORT.json", lambda o: o.__setitem__("status", "AGI: ACHIEVED"))),
        ("T08_forge_weights", lambda d: edit_j(d / "E245_RUN_REPORT.json", lambda o: o.__setitem__("neural_weight_modification", True))),
        ("T09_tamper_bus", lambda d: edit_j(d / "E245_RUN_REPORT.json", lambda o: o["bus_events"][0].__setitem__("summary", "forged"))),
        ("T10_tamper_gov_receipt", lambda d: edit_j(d / "E245_GOVERNANCE.json", lambda o: o["governance"]["stages"][0]["receipt"].__setitem__("result_sha256", "cc" * 32))),
        ("T11_tamper_witness", lambda d: edit_j(d / "E245_WITNESSES.json", lambda o: o["witnesses"][0]["witness"].append("shl"))),
        ("T12_tamper_stat_p", lambda d: edit_j(d / "E245_RUN_REPORT.json", lambda o: o["hypotheses"]["H01_champion_ast_rsi"]["vs_e243"].__setitem__("p_one_sided", 0.99))),
        ("T13_drop_gate", lambda d: edit_j(d / "E245_ACCEPTANCE_REGISTRY.json", lambda o: o["gates"].pop())),
        ("T14_inject_root_path", lambda d: (d / "E245_EXECUTIVE_SUMMARY.md").write_text((d / "E245_EXECUTIVE_SUMMARY.md").read_text() + "\n/root/x\n")),
        ("T15_inject_key", lambda d: (d / "E245_GOVERNANCE_REPORT.md").write_text((d / "E245_GOVERNANCE_REPORT.md").read_text() + "\n-----BEGIN PRIVATE KEY-----\n")),
        ("T16_corrupt_champion_reg", lambda d: edit_j(d / "E245_CHAMPION_REGISTRY.json", lambda o: o.__setitem__("selected_strongest_champion", "FAKE"))),
    ]
    res = [tm(n, f) for n, f in muts]
    return {"schema": "cain42.e245.tamper.v1", "generated_at": now(), "count": len(res), "rejected": sum(1 for r in res if r["rejected"]), "all_rejected": all(r["rejected"] for r in res), "results": res}


def main():
    if BUNDLE.exists():
        shutil.rmtree(BUNDLE)
    BUNDLE.mkdir(parents=True)
    for fn in BUNDLE_FILES:
        shutil.copy2(ART / fn, BUNDLE / fn)
    shutil.copy2(ROOT / "cain/cain2027/e245/verify_e245_offline.py", BUNDLE / "verify_e245_offline.py")

    files = sorted(p for p in BUNDLE.rglob("*") if p.is_file() and "__pycache__" not in p.parts)
    k, pub = get_key()
    rep = json.loads((ART / "E245_RUN_REPORT.json").read_text("utf-8"))
    reg = json.loads((ART / "E245_ACCEPTANCE_REGISTRY.json").read_text("utf-8"))
    mroot = merkle(files)
    man = {"schema": "cain42.e245.manifest.v1", "evolution": "E245", "entity": "FIRME AI CORPORATION", "label": rep["verdict"], "status": STATUS, "generated_at": now(), "files": {str(p.relative_to(BUNDLE)): sha(p.read_bytes()) for p in files}, "merkle_root": mroot, "pubkey_ed25519": pub, "pubkey_fingerprint": pub[:16], "key_note": "self-generated for E245 (integrity, not third-party identity)", "headline": {"verdict": rep["verdict"], "hypotheses_supported": rep["hypotheses_supported"], "hypotheses_total": rep["hypotheses_total"], "registry_counts": reg["counts"]}}
    sb = canon(man)
    (BUNDLE / "E245_SIGNED_BODY.json").write_bytes(sb)
    man["signature"] = k.sign(sb).hex()
    (BUNDLE / "E245_MANIFEST.json").write_text(json.dumps(man, indent=1, ensure_ascii=False))
    (BUNDLE / "E245_MERKLE_ROOT.txt").write_text(mroot + "\n")
    (ART / "E245_EVIDENCE_MANIFEST.json").write_text(json.dumps(man, indent=1, ensure_ascii=False))

    with tempfile.TemporaryDirectory(prefix="e245_cl_") as td:
        cl = Path(td) / "b"; shutil.copytree(BUNDLE, cl)
        rv = subprocess.run([sys.executable, "-I", str(cl / "verify_e245_offline.py"), str(cl)], capture_output=True, text=True, timeout=120)
    ver = {"schema": "cain42.e245.verification.v1", "generated_at": now(), "returncode": rv.returncode, "passed": rv.returncode == 0, "output": (rv.stdout + rv.stderr).strip()[-4000:]}
    (ART / "E245_VERIFICATION_RESULTS.json").write_text(json.dumps(ver, indent=1, ensure_ascii=False))

    tam = run_tamper(BUNDLE)
    (ART / "E245_TAMPER_RESULTS.json").write_text(json.dumps(tam, indent=1, ensure_ascii=False))
    print(json.dumps({"verifier_passed": ver["passed"], "verifier_out": ver["output"], "tamper_all_rejected": tam["all_rejected"], "tamper_count": f"{tam['rejected']}/{tam['count']}", "merkle_root": mroot}, indent=1))
    return 0 if (ver["passed"] and tam["all_rejected"]) else 1


if __name__ == "__main__":
    sys.exit(main())
