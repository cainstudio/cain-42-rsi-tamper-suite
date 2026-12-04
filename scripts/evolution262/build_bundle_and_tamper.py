#!/usr/bin/env python3
"""Phase 8 — Assemble Signed E262 Evidence Bundle, Run Clean-Copy Offline Verifier & 16-Mutation Tamper Lab."""
from __future__ import annotations

import base64
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parents[2]
ART = ROOT / "artifacts/e262"
BUNDLE = ART / "bundle"
VERIFIER_SRC = ROOT / "cain/cain2027/e262/verify_e262_offline.py"


def _canon(o) -> bytes:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _merkle(leaves) -> str:
    layer = [hashlib.sha256(b"\x00" + x).digest() for x in leaves]
    while len(layer) > 1:
        nxt = []
        for i in range(0, len(layer), 2):
            l = layer[i]
            r = layer[i + 1] if i + 1 < len(layer) else l
            nxt.append(hashlib.sha256(b"\x01" + l + r).digest())
        layer = nxt
    return layer[0].hex()


def _run_verifier(bdir: Path) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(bdir / "verify_e262_offline.py"), str(bdir)], capture_output=True, text=True, timeout=60)


def main() -> int:
    if BUNDLE.exists():
        shutil.rmtree(BUNDLE)
    BUNDLE.mkdir(parents=True, exist_ok=True)

    artifact_files = [
        "E262_E258_FORENSIC_REPRODUCTION_REPORT.md",
        "E262_PROVENANCE_RECONCILIATION.json",
        "E262_ARCHITECTURE.md",
        "E262_EXTERNAL_BENCHMARK_READINESS.md",
        "E262_EXTERNAL_REPRODUCTION_PACKAGE.md",
        "E262_PREREGISTRATION.md",
        "E262_PREREGISTRATION.json",
        "E262_PREREGISTRATION_FREEZE.json",
        "E262_CHAMPION_REGISTRY.json",
        "E262_RUN_REPORT.json",
        "E262_SALTS_REVEALED.json",
        "E262_WITNESSES.json",
        "E262_ACCEPTANCE_REGISTRY.json",
        "E262_EXECUTIVE_SUMMARY.md",
        "E262_RESEARCH_REPORT.md",
        "E262_RSI_REPORT.md",
        "E262_CAPABILITY_ACQUISITION_REPORT.md",
        "E262_CAUSAL_REASONING_REPORT.md",
        "E262_COLLECTIVE_INTELLIGENCE_REPORT.md",
        "E262_FAILURES_AND_LIMITATIONS.md",
    ]
    for fn in artifact_files:
        src = ART / fn
        assert src.exists(), f"Missing required E262 artifact: {src}"
        shutil.copy2(src, BUNDLE / fn)
    shutil.copy2(VERIFIER_SRC, BUNDLE / "verify_e262_offline.py")

    all_bundle_files = sorted(p.name for p in BUNDLE.iterdir() if p.is_file())
    files_map = {fn: _sha((BUNDLE / fn).read_bytes()) for fn in all_bundle_files}
    leaves = [(fn + ":" + files_map[fn]).encode("utf-8") for fn in sorted(files_map.keys())]
    mroot = _merkle(leaves)

    rep = json.loads((ART / "E262_RUN_REPORT.json").read_text("utf-8"))
    manifest = {
        "schema": "cain42.e262.manifest.v1",
        "evolution": "E262",
        "entity": "FIRME AI CORPORATION",
        "status": "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL",
        "verdict": rep["verdict"],
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "merkle_root": mroot,
        "file_count": len(files_map),
        "files": files_map,
    }
    (BUNDLE / "E262_MANIFEST.json").write_text(json.dumps(manifest, indent=1, sort_keys=True), "utf-8")
    (ART / "E262_MANIFEST.json").write_text(json.dumps(manifest, indent=1, sort_keys=True), "utf-8")
    (BUNDLE / "E262_MERKLE_ROOT.txt").write_text(mroot + "\n", "utf-8")

    priv = Ed25519PrivateKey.generate()
    pub_bytes = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    body = {"evolution": "E262", "entity": "FIRME AI CORPORATION", "merkle_root": mroot, "verdict": rep["verdict"], "manifest_sha256": _sha((BUNDLE / "E262_MANIFEST.json").read_bytes())}
    sig = priv.sign(_canon(body))
    sbody = {"schema": "cain42.e262.signed_body.v1", "algorithm": "Ed25519", "public_key_b64": base64.b64encode(pub_bytes).decode(), "signature_b64": base64.b64encode(sig).decode(), "body": body}
    (BUNDLE / "E262_SIGNED_BODY.json").write_text(json.dumps(sbody, indent=1, sort_keys=True), "utf-8")

    # Clean-copy independent verification (copied to isolated /tmp dir)
    with tempfile.TemporaryDirectory(prefix="e262_clean_verify_") as td:
        cdir = Path(td) / "bundle"
        shutil.copytree(BUNDLE, cdir)
        rs = _run_verifier(cdir)
        ver_res = {"passed": rs.returncode == 0, "returncode": rs.returncode, "output": rs.stdout.strip(), "stderr": rs.stderr.strip()}
    (ART / "E262_VERIFICATION_RESULTS.json").write_text(json.dumps(ver_res, indent=1), "utf-8")
    assert ver_res["passed"], f"Clean-copy verifier failed: {ver_res}"

    # 16-Mutation Adversarial Tamper Lab
    def _m_verdict(d: Path):
        p = d / "E262_RUN_REPORT.json"; o = json.loads(p.read_text()); o["verdict"] = "FAKE_AGI_ACHIEVED"; p.write_text(json.dumps(o))
    def _m_api_spend(d: Path):
        p = d / "E262_RUN_REPORT.json"; o = json.loads(p.read_text()); o["api_spend_usd"] = 42.0; p.write_text(json.dumps(o))
    def _m_weight_mod(d: Path):
        p = d / "E262_RUN_REPORT.json"; o = json.loads(p.read_text()); o["neural_weight_modification"] = True; p.write_text(json.dumps(o))
    def _m_status(d: Path):
        p = d / "E262_RUN_REPORT.json"; o = json.loads(p.read_text()); o["status"] = "AGI ACHIEVED"; p.write_text(json.dumps(o))
    def _m_entity(d: Path):
        p = d / "E262_RUN_REPORT.json"; o = json.loads(p.read_text()); o["entity"] = "FIRME AI Inc."; p.write_text(json.dumps(o))
    def _m_p_zero(d: Path):
        p = d / "E262_RUN_REPORT.json"; o = json.loads(p.read_text()); o["contrasts"]["H01_vs_frozen_e258"]["holm_p"] = 0.0; p.write_text(json.dumps(o))
    def _m_witness(d: Path):
        p = d / "E262_WITNESSES.json"; o = json.loads(p.read_text()); o["witnesses"][0]["witness"] = ["BAD_OP"]; p.write_text(json.dumps(o))
    def _m_salt(d: Path):
        p = d / "E262_SALTS_REVEALED.json"; o = json.loads(p.read_text()); o["salts_hex"]["salt_main"] = "00" * 32; p.write_text(json.dumps(o))
    def _m_freeze(d: Path):
        p = d / "E262_PREREGISTRATION_FREEZE.json"; o = json.loads(p.read_text()); o["sealed_tasks_generated_before_freeze"] = True; p.write_text(json.dumps(o))
    def _m_prereg(d: Path):
        p = d / "E262_PREREGISTRATION.json"; p.write_text(p.read_text() + " ")
    def _m_g24(d: Path):
        p = d / "E262_ACCEPTANCE_REGISTRY.json"; o = json.loads(p.read_text())
        for g in o["gates"]:
            if g["id"] == "G24": g["status"] = "PASS"
        p.write_text(json.dumps(o))
    def _m_g23(d: Path):
        p = d / "E262_ACCEPTANCE_REGISTRY.json"; o = json.loads(p.read_text())
        for g in o["gates"]:
            if g["id"] == "G23": g["status"] = "PASS"
        p.write_text(json.dumps(o))
    def _m_merkle(d: Path):
        (d / "E262_MERKLE_ROOT.txt").write_text("f" * 64 + "\n")
    def _m_sig(d: Path):
        p = d / "E262_SIGNED_BODY.json"; o = json.loads(p.read_text()); o["signature_b64"] = base64.b64encode(b"\x00" * 64).decode(); p.write_text(json.dumps(o))
    def _m_leak(d: Path):
        p = d / "E262_EXECUTIVE_SUMMARY.md"; p.write_text(p.read_text() + "\n/root/secret_leak\n")
    def _m_delete(d: Path):
        (d / "E262_PROVENANCE_RECONCILIATION.json").unlink()

    mutations = [
        ("T01_forge_verdict", _m_verdict),
        ("T02_hide_api_spend", _m_api_spend),
        ("T03_flip_weight_mod", _m_weight_mod),
        ("T04_alter_status_line", _m_status),
        ("T05_alter_entity_name", _m_entity),
        ("T06_inject_numerical_p_zero", _m_p_zero),
        ("T07_corrupt_witness", _m_witness),
        ("T08_swap_sealed_salt", _m_salt),
        ("T09_pre_freeze_leak_flag", _m_freeze),
        ("T10_edit_preregistration", _m_prereg),
        ("T11_fake_g24_human_audit_pass", _m_g24),
        ("T12_fake_g23_external_bench_pass", _m_g23),
        ("T13_corrupt_merkle_root", _m_merkle),
        ("T14_forge_ed25519_sig", _m_sig),
        ("T15_inject_private_path", _m_leak),
        ("T16_delete_provenance_graph", _m_delete),
    ]
    tamper_cases = []
    for name, fn in mutations:
        with tempfile.TemporaryDirectory(prefix=f"e262_tamper_{name}_") as td:
            cdir = Path(td) / "bundle"
            shutil.copytree(BUNDLE, cdir)
            fn(cdir)
            rs = _run_verifier(cdir)
            tamper_cases.append({"case": name, "rejected": rs.returncode != 0, "returncode": rs.returncode})
    rej = sum(1 for c in tamper_cases if c["rejected"])
    tam_res = {"schema": "cain42.e262.tamper.v1", "evolution": "E262", "count": len(mutations), "rejected": rej, "all_rejected": rej == len(mutations), "cases": tamper_cases}
    (ART / "E262_TAMPER_RESULTS.json").write_text(json.dumps(tam_res, indent=1), "utf-8")
    assert tam_res["all_rejected"], f"Tamper lab failed: {tam_res}"
    print(json.dumps({"verifier": json.loads(ver_res["output"]), "tamper": f"{rej}/{len(mutations)} rejected", "merkle_root": mroot}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
