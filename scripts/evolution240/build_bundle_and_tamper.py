#!/usr/bin/env python3
"""Build Ed25519-signed E240 evidence bundle, verify offline in a clean temp dir, and run 16-mutation tamper suite."""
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
ART = ROOT / "artifacts/e240"
BUNDLE = ART / "bundle"
PRIV = Path("/root/.cain-e240")
STATUS = "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL"

BUNDLE_FILES = [
    "E240_EXECUTIVE_SUMMARY.md",
    "E240_BASELINE_FORENSIC_REPORT.md",
    "E240_INHERITANCE_MANIFEST.json",
    "E240_RESEARCH_BIBLIOGRAPHY.md",
    "E240_ARCHITECTURE.md",
    "E240_RESEARCH_ROADMAP.md",
    "E240_ACCEPTANCE_REGISTRY.json",
    "E240_PREREGISTRATION.json",
    "E240_PREREGISTRATION.md",
    "E240_PREREGISTRATION_FREEZE.json",
    "E240_SALTS_REVEALED.json",
    "E240_RUN_REPORT.json",
    "E240_GOVERNANCE.json",
    "E240_WITNESSES.json",
    "E240_EXPERIMENTAL_RESULTS.md",
    "E240_KNOWLEDGE_REPORT.md",
    "E240_TRANSFER_REPORT.md",
    "E240_CONTINUAL_LEARNING_REPORT.md",
    "E240_RSI_REPORT.md",
    "E240_GOVERNANCE_REPORT.md",
    "E240_FAILURES_AND_LIMITATIONS.md",
    "E240_REPLICATION_REPORT.md",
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

    kp = PRIV / "e240_signing_key.pem"
    if not kp.exists():
        k = Ed25519PrivateKey.generate()
        kp.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        os.chmod(kp, 0o600)
    k = serialization.load_pem_private_key(kp.read_bytes(), password=None)
    pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    return k, pub


def run_tamper_suite(bundle_dir: Path) -> dict:
    """Apply 16 distinct tamper mutations on isolated bundle copies; every single one MUST be rejected (exit != 0)."""
    verifier = bundle_dir / "verify_e240_offline.py"

    def test_mutation(name: str, mutate_fn):
        with tempfile.TemporaryDirectory(prefix="e240_tamper_") as td:
            d = Path(td) / "b"
            shutil.copytree(bundle_dir, d)
            mutate_fn(d)
            r = subprocess.run([sys.executable, "-I", str(d / "verify_e240_offline.py"), str(d)], capture_output=True, text=True, timeout=60)
            return {"mutation": name, "rejected": r.returncode != 0, "returncode": r.returncode}

    def edit_json(path: Path, fn):
        o = json.loads(path.read_text("utf-8"))
        fn(o)
        path.write_text(json.dumps(o, indent=1), "utf-8")

    mutations = [
        ("T01_corrupt_manifest_sig", lambda d: edit_json(d / "E240_MANIFEST.json", lambda o: o.__setitem__("signature", "00" * 64))),
        ("T02_corrupt_merkle_root", lambda d: edit_json(d / "E240_MANIFEST.json", lambda o: o.__setitem__("merkle_root", "ff" * 32))),
        ("T03_modify_signed_body", lambda d: (d / "E240_SIGNED_BODY.json").write_bytes((d / "E240_SIGNED_BODY.json").read_bytes() + b" ")),
        ("T04_delete_prereg_file", lambda d: (d / "E240_PREREGISTRATION.json").unlink()),
        ("T05_tamper_salt_revealed", lambda d: edit_json(d / "E240_SALTS_REVEALED.json", lambda o: o["salts"].__setitem__("salt_main", "aa" * 32))),
        ("T06_tamper_freeze_hash", lambda d: edit_json(d / "E240_PREREGISTRATION_FREEZE.json", lambda o: o.__setitem__("preregistration_sha256", "bb" * 32))),
        ("T07_tamper_status_claim_agi", lambda d: edit_json(d / "E240_RUN_REPORT.json", lambda o: o.__setitem__("status", "AGI: ACHIEVED"))),
        ("T08_tamper_bus_event_hash", lambda d: edit_json(d / "E240_RUN_REPORT.json", lambda o: o["bus_events"][0].__setitem__("summary", "forged"))),
        ("T09_tamper_governance_receipt", lambda d: edit_json(d / "E240_GOVERNANCE.json", lambda o: o["governance"]["stages"][0]["receipt"].__setitem__("result_sha256", "cc" * 32))),
        ("T10_tamper_witness_output", lambda d: edit_json(d / "E240_WITNESSES.json", lambda o: o["witnesses"][0]["witness"].append("a3"))),
        ("T11_tamper_stat_p_value", lambda d: edit_json(d / "E240_RUN_REPORT.json", lambda o: o["hypotheses"]["H01_knowledge_continual"]["vs_replace"].__setitem__("p_one_sided", 0.99))),
        ("T12_delete_gate_from_registry", lambda d: edit_json(d / "E240_ACCEPTANCE_REGISTRY.json", lambda o: o["gates"].pop())),
        ("T13_inject_private_path", lambda d: (d / "E240_EXECUTIVE_SUMMARY.md").write_text((d / "E240_EXECUTIVE_SUMMARY.md").read_text() + "\n/root/secret\n")),
        ("T14_inject_fake_private_key", lambda d: (d / "E240_GOVERNANCE_REPORT.md").write_text((d / "E240_GOVERNANCE_REPORT.md").read_text() + "\n-----BEGIN PRIVATE KEY-----\n")),
        ("T15_modify_executive_summary", lambda d: (d / "E240_EXECUTIVE_SUMMARY.md").write_text((d / "E240_EXECUTIVE_SUMMARY.md").read_text() + "\ntampered\n")),
        ("T16_swap_manifest_pubkey", lambda d: edit_json(d / "E240_MANIFEST.json", lambda o: o.__setitem__("pubkey_ed25519", "11" * 32))),
    ]

    results = [test_mutation(n, fn) for n, fn in mutations]
    return {
        "schema": "cain42.e240.tamper.v1",
        "generated_at": now(),
        "count": len(results),
        "rejected": sum(1 for r in results if r["rejected"]),
        "all_rejected": all(r["rejected"] for r in results),
        "results": results,
    }


def main():
    if BUNDLE.exists():
        shutil.rmtree(BUNDLE)
    BUNDLE.mkdir(parents=True)
    for fn in BUNDLE_FILES:
        shutil.copy2(ART / fn, BUNDLE / fn)
    shutil.copy2(ROOT / "cain/cain2027/e240/verify_e240_offline.py", BUNDLE / "verify_e240_offline.py")

    files = sorted(p for p in BUNDLE.rglob("*") if p.is_file() and "__pycache__" not in p.parts)
    k, pub = get_key()
    rep = json.loads((ART / "E240_RUN_REPORT.json").read_text("utf-8"))
    reg = json.loads((ART / "E240_ACCEPTANCE_REGISTRY.json").read_text("utf-8"))
    mroot = merkle(files)
    man = {
        "schema": "cain42.e240.manifest.v1",
        "evolution": "E240",
        "entity": "FIRME AI CORPORATION",
        "label": rep["verdict"],
        "status": STATUS,
        "generated_at": now(),
        "files": {str(p.relative_to(BUNDLE)): sha(p.read_bytes()) for p in files},
        "merkle_root": mroot,
        "pubkey_ed25519": pub,
        "pubkey_fingerprint": pub[:16],
        "key_note": "self-generated for E240 (integrity, not third-party identity)",
        "headline": {
            "verdict": rep["verdict"],
            "hypotheses_supported": rep["hypotheses_supported"],
            "hypotheses_total": rep["hypotheses_total"],
            "registry_counts": reg["counts"],
        },
    }
    sb = canon(man)
    (BUNDLE / "E240_SIGNED_BODY.json").write_bytes(sb)
    man["signature"] = k.sign(sb).hex()
    (BUNDLE / "E240_MANIFEST.json").write_text(json.dumps(man, indent=1, ensure_ascii=False))
    (BUNDLE / "E240_MERKLE_ROOT.txt").write_text(mroot + "\n")
    (ART / "E240_EVIDENCE_MANIFEST.json").write_text(json.dumps(man, indent=1, ensure_ascii=False))

    # Clean-copy offline verification
    with tempfile.TemporaryDirectory(prefix="e240_verify_clean_") as td:
        clean = Path(td) / "b"
        shutil.copytree(BUNDLE, clean)
        rv = subprocess.run([sys.executable, "-I", str(clean / "verify_e240_offline.py"), str(clean)], capture_output=True, text=True, timeout=120)
    ver = {
        "schema": "cain42.e240.verification.v1",
        "generated_at": now(),
        "returncode": rv.returncode,
        "passed": rv.returncode == 0,
        "output": (rv.stdout + rv.stderr).strip()[-4000:],
    }
    (ART / "E240_VERIFICATION_RESULTS.json").write_text(json.dumps(ver, indent=1, ensure_ascii=False))

    tam = run_tamper_suite(BUNDLE)
    (ART / "E240_TAMPER_RESULTS.json").write_text(json.dumps(tam, indent=1, ensure_ascii=False))
    print(json.dumps({"verifier_passed": ver["passed"], "verifier_out": ver["output"], "tamper_all_rejected": tam["all_rejected"], "tamper_count": f"{tam['rejected']}/{tam['count']}", "merkle_root": mroot}, indent=1))
    return 0 if (ver["passed"] and tam["all_rejected"]) else 1


if __name__ == "__main__":
    sys.exit(main())
