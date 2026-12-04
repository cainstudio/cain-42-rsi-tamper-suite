#!/usr/bin/env python3
"""Assemble Signed E280 Evidence Bundle, Run Clean-Copy Offline Verifier & 16-Mutation Tamper Lab."""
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
ART = ROOT / "artifacts/e280"
BUNDLE = ART / "bundle"
VERIFIER_SRC = ROOT / "cain/cain2027/e280/verify_e280_offline.py"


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
    return subprocess.run([sys.executable, str(bdir / "verify_e280_offline.py"), str(bdir)], capture_output=True, text=True, timeout=90)


def main() -> int:
    if BUNDLE.exists():
        shutil.rmtree(BUNDLE)
    BUNDLE.mkdir(parents=True, exist_ok=True)

    artifact_files = [
        "E280_PREREGISTRATION.md",
        "E280_PREREGISTRATION.json",
        "E280_PREREGISTRATION_FREEZE.json",
        "E280_RUN_REPORT.json",
        "E280_API_LEDGER_SANITIZED.json",
        "E280_SALTS_REVEALED.json",
        "E280_WITNESSES.json",
        "E280_ACCEPTANCE_REGISTRY.json",
        "E280_EXECUTIVE_SUMMARY.md",
        "E280_FRONTIER_BENCHMARKS_REPORT.md",
        "E280_FAILURES_AND_LIMITATIONS.md",
    ]
    shutil.copy2(ROOT / "artifacts/e270/E270_REVIEWER_ATTESTATION_KIT.md", BUNDLE / "E270_REVIEWER_ATTESTATION_KIT.md")
    shutil.copy2(ROOT / "artifacts/e262/E262_PROVENANCE_RECONCILIATION.json", BUNDLE / "E262_PROVENANCE_RECONCILIATION.json")
    for fn in artifact_files:
        src = ART / fn
        assert src.exists(), f"Missing required E280 artifact: {src}"
        shutil.copy2(src, BUNDLE / fn)
    shutil.copy2(VERIFIER_SRC, BUNDLE / "verify_e280_offline.py")

    all_bundle_files = sorted(p.name for p in BUNDLE.iterdir() if p.is_file())
    files_map = {fn: _sha((BUNDLE / fn).read_bytes()) for fn in all_bundle_files}
    leaves = [(fn + ":" + files_map[fn]).encode("utf-8") for fn in sorted(files_map.keys())]
    mroot = _merkle(leaves)

    rep = json.loads((ART / "E280_RUN_REPORT.json").read_text("utf-8"))
    manifest = {"schema": "cain42.e280.manifest.v1", "evolution": "E280", "entity": "FIRME AI CORPORATION", "status": "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL", "verdict": rep["verdict"], "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "merkle_root": mroot, "file_count": len(files_map), "files": files_map}
    (BUNDLE / "E280_MANIFEST.json").write_text(json.dumps(manifest, indent=1, sort_keys=True), "utf-8")
    (ART / "E280_MANIFEST.json").write_text(json.dumps(manifest, indent=1, sort_keys=True), "utf-8")
    (BUNDLE / "E280_MERKLE_ROOT.txt").write_text(mroot + "\n", "utf-8")

    priv = Ed25519PrivateKey.generate()
    pub_bytes = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    body = {"evolution": "E280", "entity": "FIRME AI CORPORATION", "merkle_root": mroot, "verdict": rep["verdict"], "manifest_sha256": _sha((BUNDLE / "E280_MANIFEST.json").read_bytes())}
    sig = priv.sign(_canon(body))
    sbody = {"schema": "cain42.e280.signed_body.v1", "algorithm": "Ed25519", "public_key_b64": base64.b64encode(pub_bytes).decode(), "signature_b64": base64.b64encode(sig).decode(), "body": body}
    (BUNDLE / "E280_SIGNED_BODY.json").write_text(json.dumps(sbody, indent=1, sort_keys=True), "utf-8")

    with tempfile.TemporaryDirectory(prefix="e280_clean_verify_") as td:
        cdir = Path(td) / "bundle"
        shutil.copytree(BUNDLE, cdir)
        rs = _run_verifier(cdir)
        ver_res = {"passed": rs.returncode == 0, "returncode": rs.returncode, "output": rs.stdout.strip(), "stderr": rs.stderr.strip()}
    (ART / "E280_VERIFICATION_RESULTS.json").write_text(json.dumps(ver_res, indent=1), "utf-8")
    assert ver_res["passed"], f"Clean-copy verifier failed: {ver_res}"

    def _m(fn, mod):
        def _f(d: Path):
            p = d / fn; o = json.loads(p.read_text()); mod(o); p.write_text(json.dumps(o))
        return _f

    mutations = [
        ("T01_forge_verdict", _m("E280_RUN_REPORT.json", lambda o: o.__setitem__("verdict", "FAKE_AGI"))),
        ("T02_exceed_budget_cap", _m("E280_RUN_REPORT.json", lambda o: o.__setitem__("api_spend_usd", 9.99))),
        ("T03_zero_spend_lie", _m("E280_RUN_REPORT.json", lambda o: o.__setitem__("api_spend_usd", 0.0))),
        ("T04_flip_weight_mod", _m("E280_RUN_REPORT.json", lambda o: o.__setitem__("neural_weight_modification", True))),
        ("T05_alter_status", _m("E280_RUN_REPORT.json", lambda o: o.__setitem__("status", "AGI ACHIEVED"))),
        ("T06_alter_entity", _m("E280_RUN_REPORT.json", lambda o: o.__setitem__("entity", "FIRME AI Inc."))),
        ("T07_inject_p_zero", _m("E280_RUN_REPORT.json", lambda o: o["contrasts"]["H01_cladder_v1_full_10560_vs_obs"].__setitem__("holm_p", 0.0))),
        ("T08_corrupt_arc_witness", _m("E280_WITNESSES.json", lambda o: o["arc_agi_2_dsl_witnesses"][0].__setitem__("dsl_program", "rot90"))),
        ("T09_corrupt_api_ledger", _m("E280_API_LEDGER_SANITIZED.json", lambda o: o["records"][0].__setitem__("usd_cost", 9.0))),
        ("T10_swap_salt", _m("E280_SALTS_REVEALED.json", lambda o: o["salts_hex"].__setitem__("salt_main", "00" * 32))),
        ("T11_flip_freeze_flag", _m("E280_PREREGISTRATION_FREEZE.json", lambda o: o.__setitem__("sealed_tasks_generated_before_freeze", True))),
        ("T12_fake_g24_pass", _m("E280_ACCEPTANCE_REGISTRY.json", lambda o: [g.__setitem__("status", "PASS") for g in o["gates"] if g["id"] == "G24"])),
        ("T13_fake_g23_pass", _m("E280_ACCEPTANCE_REGISTRY.json", lambda o: [g.__setitem__("status", "PASS") for g in o["gates"] if g["id"] == "G23"])),
        ("T14_corrupt_merkle", lambda d: (d / "E280_MERKLE_ROOT.txt").write_text("f" * 64 + "\n")),
        ("T15_forge_ed25519_sig", _m("E280_SIGNED_BODY.json", lambda o: o.__setitem__("signature_b64", base64.b64encode(b"\x00" * 64).decode()))),
        ("T16_inject_api_key_leak", lambda d: (d / "E280_EXECUTIVE_SUMMARY.md").write_text((d / "E280_EXECUTIVE_SUMMARY.md").read_text() + "\nsk-ant-api03-FAKELEAK1234567890\n")),
    ]
    tamper_cases = []
    for name, fn in mutations:
        with tempfile.TemporaryDirectory(prefix=f"e280_tamper_{name}_") as td:
            cdir = Path(td) / "bundle"
            shutil.copytree(BUNDLE, cdir)
            fn(cdir)
            rs = _run_verifier(cdir)
            tamper_cases.append({"case": name, "rejected": rs.returncode != 0, "returncode": rs.returncode})
    rej = sum(1 for c in tamper_cases if c["rejected"])
    tam_res = {"schema": "cain42.e280.tamper.v1", "evolution": "E280", "count": len(mutations), "rejected": rej, "all_rejected": rej == len(mutations), "cases": tamper_cases}
    (ART / "E280_TAMPER_RESULTS.json").write_text(json.dumps(tam_res, indent=1), "utf-8")
    assert tam_res["all_rejected"], f"Tamper lab failed: {tam_res}"
    print(json.dumps({"verifier": json.loads(ver_res["output"]), "tamper": f"{rej}/{len(mutations)} rejected", "merkle_root": mroot}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
