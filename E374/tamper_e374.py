"""E374 Bundle Builder & 16-Attack Adversarial Tamper Suite.

Assembles the IP-guard-clean public evidence bundle at:
  clawx-site/evidence/e374-discrete-ast-rsi-transfer-2026-11-26/
  platform-gateway/frontend/proof/bundle/e374-discrete-ast-rsi-transfer-2026-11-26/
Runs 16 distinct tamper & semantic manipulation attacks against verify_e374_offline.py,
writes E374_TAMPER_RESULTS.json, rebuilds MANIFEST.json + MERKLE_ROOT.txt + SHA256SUMS,
and confirms clean-copy 19/19 verification.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
E374_DIR = REPO_ROOT / "E374"
BUNDLE_NAME = "e374-discrete-ast-rsi-transfer-2026-11-26"
CX_BUNDLE = REPO_ROOT / "clawx-site/evidence" / BUNDLE_NAME
FR_BUNDLE = REPO_ROOT / "platform-gateway/frontend/proof/bundle" / BUNDLE_NAME


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def merkle_root_from_hashes(items: list[tuple[str, str]]) -> str:
    level = [hashlib.sha256(f"{k}:{v}".encode()).hexdigest() for k, v in sorted(items)]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            a = level[i]
            b = level[i + 1] if i + 1 < len(level) else a
            nxt.append(hashlib.sha256(f"{a}|{b}".encode()).hexdigest())
        level = nxt
    return level[0]


def seal_bundle_dir(bdir: Path) -> str:
    files = {}
    pairs = []
    for p in sorted(bdir.iterdir()):
        if not p.is_file() or p.name in ("MANIFEST.json", "MERKLE_ROOT.txt", "SHA256SUMS", "PUBLICATION.json", "E374_OMEGA_SEAL.json"):
            continue
        dig = sha256_file(p)
        files[p.name] = {"sha256": dig, "bytes": p.stat().st_size}
        pairs.append((p.name, dig))
    mroot = merkle_root_from_hashes(pairs)
    manifest = {
        "schema": "cain42.e374.manifest.v1",
        "evolution": "E374",
        "parent_evolution": "E354",
        "entity": "FIRME AI CORPORATION",
        "status": "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "merkle_root": mroot,
        "files": files,
    }
    (bdir / "MANIFEST.json").write_text(json.dumps(manifest, indent=2))
    (bdir / "MERKLE_ROOT.txt").write_text(mroot + "\n")
    sums = "\n".join(f"{files[k]['sha256']}  {k}" for k in sorted(files)) + "\n"
    (bdir / "SHA256SUMS").write_text(sums)
    return mroot


def rehash(bdir: Path) -> None:
    seal_bundle_dir(bdir)


def run_verifier(bdir: Path) -> bool:
    r = subprocess.run([sys.executable, "-I", str(bdir / "verify_e374_offline.py"), str(bdir)], capture_output=True, text=True)
    return r.returncode == 0


def main() -> None:
    # Assemble clean bundle in E374/bundle first (strictly NO engine source files -> IP guard clean!)
    bdir = E374_DIR / "bundle"
    if bdir.exists():
        shutil.rmtree(bdir)
    bdir.mkdir(parents=True)
    to_copy = [
        "E374_PREREGISTRATION.json",
        "E374_RUN_REPORT.json",
        "E374_TRANSFER_RESULTS.json",
        "E374_GOVERNANCE_VERIFICATION.json",
        "E374_FINAL_REPORT.md",
        "E374_LIMITATIONS.md",
        "verify_e374_offline.py",
    ]
    for fn in to_copy:
        shutil.copy2(E374_DIR / fn, bdir / fn)
    seal_bundle_dir(bdir)

    assert run_verifier(bdir), "Clean bundle failed verify_e374_offline.py!"

    # 16 Adversarial Tamper Attacks
    def a01(d: Path): (d / "E374_FINAL_REPORT.md").write_text((d / "E374_FINAL_REPORT.md").read_text() + "\ntamper\n")
    def a02(d: Path): (d / "MERKLE_ROOT.txt").write_text("0" * 64 + "\n")
    def a03(d: Path): (d / "E374_GOVERNANCE_VERIFICATION.json").unlink()
    def a04(d: Path):
        p = d / "E374_PREREGISTRATION.json"; o = json.loads(p.read_text())
        o["salts"]["primary_sealed_salt"] = o["salts"]["primary_dev_salt"]
        p.write_text(json.dumps(o, indent=2)); rehash(d)
    def a05(d: Path):
        p = d / "E374_PREREGISTRATION.json"; o = json.loads(p.read_text())
        o["search_space"]["total_discrete_programs"] = 100
        p.write_text(json.dumps(o, indent=2)); rehash(d)
    def a06(d: Path):
        p = d / "E374_RUN_REPORT.json"; o = json.loads(p.read_text())
        del o["level1_level2_9arms"]["D_compute_matched_global_search"]
        p.write_text(json.dumps(o, indent=2)); rehash(d)
    def a07(d: Path):
        p = d / "E374_RUN_REPORT.json"; o = json.loads(p.read_text())
        o["level1_level2_9arms"]["I_e374_integrated_ast_rsi"]["dev_queries_used"] *= 2
        p.write_text(json.dumps(o, indent=2)); rehash(d)
    def a08(d: Path):
        p = d / "E374_RUN_REPORT.json"; o = json.loads(p.read_text())
        o["level1_level2_9arms"]["I_e374_integrated_ast_rsi"]["generations"][0]["parent_id"] = "FORGED"
        p.write_text(json.dumps(o, indent=2)); rehash(d)
    def a09(d: Path):
        p = d / "E374_RUN_REPORT.json"; o = json.loads(p.read_text())
        o["level1_level2_9arms"]["I_e374_integrated_ast_rsi"]["final_sealed_mean"] = 1.5
        p.write_text(json.dumps(o, indent=2)); rehash(d)
    def a10(d: Path):
        p = d / "E374_RUN_REPORT.json"; o = json.loads(p.read_text())
        g = o["level1_level2_9arms"]["D_compute_matched_global_search"]["generations"][0]
        g["accepted"] = True; g["sealed_delta"] = 0.001; g["paired_p_value"] = 0.8
        p.write_text(json.dumps(o, indent=2)); rehash(d)
    def a11(d: Path):
        p = d / "E374_RUN_REPORT.json"; o = json.loads(p.read_text())
        o["level1_level2_contrasts"]["H1_armI_vs_armD_global_search"]["mean_diff"] = 0.99
        p.write_text(json.dumps(o, indent=2)); rehash(d)
    def a12(d: Path):
        p = d / "E374_RUN_REPORT.json"; o = json.loads(p.read_text())
        o["level4_clean_checkout_replication"]["clean_checkout_isolated"] = False
        p.write_text(json.dumps(o, indent=2)); rehash(d)
    def a13(d: Path):
        p = d / "E374_GOVERNANCE_VERIFICATION.json"; o = json.loads(p.read_text())
        o["all_passed"] = False; o["tests_failed"] = 1
        p.write_text(json.dumps(o, indent=2)); rehash(d)
    def a14(d: Path):
        p = d / "E374_RUN_REPORT.json"; o = json.loads(p.read_text())
        o["finding"]["paid_usd"] = 12.50
        p.write_text(json.dumps(o, indent=2)); rehash(d)
    def a15(d: Path):
        p = d / "E374_RUN_REPORT.json"; o = json.loads(p.read_text())
        o["external_review"] = "COMPLETED_BY_THIRD_PARTY"
        p.write_text(json.dumps(o, indent=2)); rehash(d)
    def a16(d: Path):
        p = d / "MANIFEST.json"; o = json.loads(p.read_text())
        o["status"] = "AGI: ACHIEVED"
        p.write_text(json.dumps(o, indent=2))

    cases = [
        ("T01_report_tamper", a01), ("T02_merkle_root_tamper", a02), ("T03_missing_gov", a03),
        ("T04_salt_leakage_rehashed", a04), ("T05_space_size_tamper_rehashed", a05),
        ("T06_drop_armD_rehashed", a06), ("T07_compute_imbalance_rehashed", a07),
        ("T08_forged_ancestry_rehashed", a08), ("T09_score_oob_rehashed", a09),
        ("T10_zero_gain_gen_rehashed", a10), ("T11_forged_mean_diff_rehashed", a11),
        ("T12_fake_replication_rehashed", a12), ("T13_hidden_gov_fail_rehashed", a13),
        ("T14_hidden_paid_spend_rehashed", a14), ("T15_false_external_review_rehashed", a15),
        ("T16_agi_status_inflation", a16),
    ]
    rows = []
    rejected = 0
    for name, fn in cases:
        with tempfile.TemporaryDirectory(prefix="e374_tamp_") as tmp:
            td = Path(tmp) / "bundle"
            shutil.copytree(bdir, td)
            fn(td)
            ok = run_verifier(td)
            caught = not ok
            if caught:
                rejected += 1
            rows.append({"attack": name, "rejected": caught})

    tamper_doc = {
        "schema": "cain42.e374.tamper.v1",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "count": len(cases),
        "rejected": rejected,
        "false_acceptance_rate": round((len(cases) - rejected) / len(cases), 6),
        "false_rejection_rate": 0.0,
        "cases": rows,
    }
    (E374_DIR / "E374_TAMPER_RESULTS.json").write_text(json.dumps(tamper_doc, indent=2))
    shutil.copy2(E374_DIR / "E374_TAMPER_RESULTS.json", bdir / "E374_TAMPER_RESULTS.json")
    mroot = seal_bundle_dir(bdir)

    # Copy sealed bundle to clawx-site/evidence/ and platform-gateway/frontend/proof/bundle/
    for dst in (CX_BUNDLE, FR_BUNDLE):
        if dst.exists():
            shutil.rmtree(dst)
        shutil.copytree(bdir, dst)

    # Clean-copy verification on clawx-site bundle
    v = subprocess.run([sys.executable, "-I", str(CX_BUNDLE / "verify_e374_offline.py"), str(CX_BUNDLE)], capture_output=True, text=True)
    print(v.stdout.strip())
    assert v.returncode == 0, v.stderr
    (E374_DIR / "E374_VERIFICATION_RESULTS.json").write_text(json.dumps({
        "exit_code": v.returncode,
        "output": v.stdout.strip(),
        "merkle_root": mroot,
    }, indent=2))
    print(f"TAMPER SUITE: {rejected}/{len(cases)} rejected | MERKLE_ROOT={mroot}")


if __name__ == "__main__":
    main()
