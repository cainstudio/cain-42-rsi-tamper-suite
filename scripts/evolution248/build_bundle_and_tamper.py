#!/usr/bin/env python3
"""Build Ed25519-signed E248 bundle, verify offline in clean temp dir, and run 16-mutation tamper suite."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Sequence

ROOT = Path(__file__).resolve().parents[2]
ART = ROOT / "artifacts/e248"
BUNDLE = ART / "bundle"
PRIV = Path("/root/.cain-e248")
STATUS = "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL"

BUNDLE_FILES = [
    "E248_FORENSIC_INHERITANCE_REPORT.md",
    "E248_E245_STATISTICAL_REANALYSIS.md",
    "E248_CHAMPION_SELECTION_AUDIT.md",
    "E248_LINEAGE_AND_AUTHORIZATION_REPORT.md",
    "E248_FRONTIER_RESEARCH_REVIEW.md",
    "E248_ARCHITECTURE.md",
    "E248_CHAMPION_REGISTRY.json",
    "E248_PREREGISTRATION.json",
    "E248_PREREGISTRATION.md",
    "E248_PREREGISTRATION_FREEZE.json",
    "E248_SALTS_REVEALED.json",
    "E248_RUN_REPORT.json",
    "E248_GOVERNANCE.json",
    "E248_WITNESSES.json",
    "E248_RSI_REPORT.md",
    "E248_MULTIGENERATIONAL_REPORT.md",
    "E248_CAUSAL_ADAPTATION_REPORT.md",
    "E248_GENERALIZATION_REPORT.md",
    "E248_DISCOVERY_REPORT.md",
    "E248_COLLECTIVE_INTELLIGENCE_REPORT.md",
    "E248_PERSISTENCE_REPORT.md",
    "E248_GOVERNANCE_REPORT.md",
    "E248_REPLICATION_REPORT.md",
    "E248_FAILURES_AND_LIMITATIONS.md",
    "E248_EXTERNAL_AUDIT_PACKAGE.md",
    "E248_ACCEPTANCE_REGISTRY.json",
    "E248_EXECUTIVE_SUMMARY.md",
]


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def canon(o) -> bytes:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def merkle_root_hex(leaves: Sequence[bytes]) -> str:
    layer = [hashlib.sha256(b"\x00" + x).digest() for x in leaves]
    while len(layer) > 1:
        nxt = []
        for i in range(0, len(layer), 2):
            left = layer[i]
            right = layer[i + 1] if i + 1 < len(layer) else left
            nxt.append(hashlib.sha256(b"\x01" + left + right).digest())
        layer = nxt
    return layer[0].hex()


def get_key():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    kp = PRIV / "e248_signing_key.pem"
    if not kp.exists():
        k = Ed25519PrivateKey.generate()
        kp.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        os.chmod(kp, 0o600)
    k = serialization.load_pem_private_key(kp.read_bytes(), password=None)
    pub_raw = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return k, pub_raw


def run_tamper(bundle_dir: Path) -> dict:
    def edit_j(p: Path, fn):
        o = json.loads(p.read_text("utf-8")); fn(o); p.write_text(json.dumps(o, indent=1), "utf-8")

    def tm(name, fn):
        with tempfile.TemporaryDirectory(prefix="e248_tam_") as td:
            d = Path(td) / "b"; shutil.copytree(bundle_dir, d); fn(d)
            r = subprocess.run([sys.executable, "-I", str(d / "verify_e248_offline.py"), str(d)], capture_output=True, text=True, timeout=60)
            return {"mutation": name, "rejected": r.returncode != 0, "returncode": r.returncode}

    muts = [
        ("T01_corrupt_sig", lambda d: edit_j(d / "E248_SIGNED_BODY.json", lambda o: o.__setitem__("signature_b64", base64.b64encode(b"\x00" * 64).decode()))),
        ("T02_corrupt_merkle", lambda d: edit_j(d / "E248_MANIFEST.json", lambda o: o.__setitem__("merkle_root", "ff" * 32))),
        ("T03_modify_signed_body", lambda d: edit_j(d / "E248_SIGNED_BODY.json", lambda o: o["body"].__setitem__("evolution", "E999"))),
        ("T04_delete_prereg", lambda d: (d / "E248_PREREGISTRATION.json").unlink()),
        ("T05_tamper_salt", lambda d: edit_j(d / "E248_SALTS_REVEALED.json", lambda o: o["salts_hex"].__setitem__("salt_main", "aa" * 32))),
        ("T06_tamper_freeze", lambda d: edit_j(d / "E248_PREREGISTRATION_FREEZE.json", lambda o: o.__setitem__("preregistration_sha256", "bb" * 32))),
        ("T07_forge_agi", lambda d: edit_j(d / "E248_RUN_REPORT.json", lambda o: o.__setitem__("status", "AGI: ACHIEVED"))),
        ("T08_forge_weights", lambda d: edit_j(d / "E248_RUN_REPORT.json", lambda o: o.__setitem__("neural_weight_modification", True))),
        ("T09_tamper_bus", lambda d: edit_j(d / "E248_RUN_REPORT.json", lambda o: o["bus_verification"].__setitem__("all_15_connected", False))),
        ("T10_tamper_witness", lambda d: edit_j(d / "E248_WITNESSES.json", lambda o: o["witnesses"][0]["witness"].append("swap_ab"))),
        ("T11_tamper_stat_p", lambda d: edit_j(d / "E248_RUN_REPORT.json", lambda o: o["contrasts"]["H01_vs_frozen_e243"].__setitem__("p_one_sided", 0.99))),
        ("T12_drop_gate", lambda d: edit_j(d / "E248_ACCEPTANCE_REGISTRY.json", lambda o: o["gates"].pop())),
        ("T13_forge_ext_audit", lambda d: edit_j(d / "E248_ACCEPTANCE_REGISTRY.json", lambda o: [g.__setitem__("status", "PASS") for g in o["gates"] if g["id"] == "G22"])),
        ("T14_inject_root_path", lambda d: (d / "E248_EXECUTIVE_SUMMARY.md").write_text((d / "E248_EXECUTIVE_SUMMARY.md").read_text() + "\n/root/x\n")),
        ("T15_inject_key", lambda d: (d / "E248_GOVERNANCE_REPORT.md").write_text((d / "E248_GOVERNANCE_REPORT.md").read_text() + "\n-----BEGIN PRIVATE KEY-----\n")),
        ("T16_corrupt_verdict", lambda d: edit_j(d / "E248_MANIFEST.json", lambda o: o.__setitem__("verdict", "FAKE_VERDICT"))),
    ]
    res = [tm(n, f) for n, f in muts]
    return {"schema": "cain42.e248.tamper.v1", "generated_at": now(), "count": len(res), "rejected": sum(1 for r in res if r["rejected"]), "all_rejected": all(r["rejected"] for r in res), "results": res}


def main() -> int:
    if BUNDLE.exists():
        shutil.rmtree(BUNDLE)
    BUNDLE.mkdir(parents=True)
    for fn in BUNDLE_FILES:
        shutil.copy2(ART / fn, BUNDLE / fn)
    shutil.copy2(ROOT / "cain/cain2027/e248/verify_e248_offline.py", BUNDLE / "verify_e248_offline.py")

    files = sorted(p for p in BUNDLE.rglob("*") if p.is_file() and "__pycache__" not in p.parts)
    files_map = {str(p.relative_to(BUNDLE)): sha(p.read_bytes()) for p in files}
    leaves = [(k + ":" + files_map[k]).encode("utf-8") for k in sorted(files_map.keys())]
    mroot = merkle_root_hex(leaves)

    k, pub_raw = get_key()
    pub_hex = pub_raw.hex()
    rep = json.loads((ART / "E248_RUN_REPORT.json").read_text("utf-8"))
    reg = json.loads((ART / "E248_ACCEPTANCE_REGISTRY.json").read_text("utf-8"))

    body = {
        "schema": "cain42.e248.signed_body.v1",
        "evolution": "E248",
        "directive_ref": "E246",
        "entity": "FIRME AI CORPORATION",
        "status": STATUS,
        "verdict": rep["verdict"],
        "merkle_root": mroot,
        "generated_at": now(),
    }
    sig_raw = k.sign(canon(body))
    sbody = {
        "key_id": f"e248-ed25519-{pub_hex[:12]}",
        "public_key_b64": base64.b64encode(pub_raw).decode("ascii"),
        "signature_b64": base64.b64encode(sig_raw).decode("ascii"),
        "body": body,
    }
    (BUNDLE / "E248_SIGNED_BODY.json").write_text(json.dumps(sbody, indent=1, sort_keys=True), "utf-8")

    man = {
        "schema": "cain42.e248.manifest.v1",
        "evolution": "E248",
        "directive_ref": "E246",
        "entity": "FIRME AI CORPORATION",
        "status": STATUS,
        "verdict": rep["verdict"],
        "generated_at": now(),
        "files": files_map,
        "merkle_root": mroot,
        "pubkey_ed25519": pub_hex,
        "pubkey_fingerprint": pub_hex[:16],
        "headline": {
            "verdict": rep["verdict"],
            "hypotheses_supported": rep["hypotheses_supported"],
            "hypotheses_total": rep["hypotheses_total"],
            "registry_counts": reg["counts"],
        },
    }
    (BUNDLE / "E248_MANIFEST.json").write_text(json.dumps(man, indent=1, ensure_ascii=False), "utf-8")
    (BUNDLE / "E248_MERKLE_ROOT.txt").write_text(mroot + "\n", "utf-8")
    (ART / "E248_MANIFEST.json").write_text(json.dumps(man, indent=1, ensure_ascii=False), "utf-8")

    with tempfile.TemporaryDirectory(prefix="e248_cl_") as td:
        cl = Path(td) / "b"; shutil.copytree(BUNDLE, cl)
        rv = subprocess.run([sys.executable, "-I", str(cl / "verify_e248_offline.py"), str(cl)], capture_output=True, text=True, timeout=120)
    ver = {"schema": "cain42.e248.verification.v1", "generated_at": now(), "returncode": rv.returncode, "passed": rv.returncode == 0, "output": (rv.stdout + rv.stderr).strip()[-4000:]}
    (ART / "E248_VERIFICATION_RESULTS.json").write_text(json.dumps(ver, indent=1, ensure_ascii=False), "utf-8")

    tam = run_tamper(BUNDLE)
    (ART / "E248_TAMPER_RESULTS.json").write_text(json.dumps(tam, indent=1, ensure_ascii=False), "utf-8")
    print(json.dumps({"verifier_passed": ver["passed"], "verifier_out": ver["output"], "tamper_all_rejected": tam["all_rejected"], "tamper_count": f"{tam['rejected']}/{tam['count']}", "merkle_root": mroot}, indent=1))
    return 0 if (ver["passed"] and tam["all_rejected"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
