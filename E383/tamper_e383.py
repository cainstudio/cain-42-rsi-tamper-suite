"""E383 Bundle Builder & 18-Attack Adversarial Tamper Suite (IP-Guard Clean)."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
E383_DIR = REPO_ROOT / "E383"
BUNDLE_NAME = "e383-closed-loop-meta-rsi-python-repair-2026-11-26"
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
    files, pairs = {}, []
    for p in sorted(bdir.iterdir()):
        if not p.is_file() or p.name in ("MANIFEST.json", "MERKLE_ROOT.txt", "SHA256SUMS", "PUBLICATION.json", "E383_OMEGA_SEAL.json"):
            continue
        dig = sha256_file(p)
        files[p.name] = {"sha256": dig, "bytes": p.stat().st_size}
        pairs.append((p.name, dig))
    mroot = merkle_root_from_hashes(pairs)
    manifest = {
        "schema": "cain42.e383.manifest.v1",
        "evolution": "E383", "parent_evolution": "E377",
        "entity": "FIRME AI CORPORATION",
        "status": "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "merkle_root": mroot, "files": files,
    }
    (bdir / "MANIFEST.json").write_text(json.dumps(manifest, indent=2))
    (bdir / "MERKLE_ROOT.txt").write_text(mroot + "\n")
    (bdir / "SHA256SUMS").write_text("\n".join(f"{files[k]['sha256']}  {k}" for k in sorted(files)) + "\n")
    return mroot


def run_verifier(bdir: Path) -> bool:
    r = subprocess.run([sys.executable, "-I", str(bdir / "verify_e383_offline.py"), str(bdir)], capture_output=True, text=True)
    return r.returncode == 0


def main() -> None:
    bdir = E383_DIR / "bundle"
    if bdir.exists():
        shutil.rmtree(bdir)
    bdir.mkdir(parents=True)
    for fn in (
        "E383_PREREGISTRATION.json", "E383_RUN_REPORT.json", "E383_TRANSFER_RESULTS.json",
        "E383_GOVERNANCE_VERIFICATION.json", "E383_FINAL_REPORT.md", "E383_LIMITATIONS.md",
        "verify_e383_offline.py",
    ):
        shutil.copy2(E383_DIR / fn, bdir / fn)
    seal_bundle_dir(bdir)
    assert run_verifier(bdir), "Clean E383 bundle failed verification!"

    def rehash(d: Path): seal_bundle_dir(d)
    def a01(d: Path): (d / "E383_FINAL_REPORT.md").write_text((d / "E383_FINAL_REPORT.md").read_text() + "\ntamper\n")
    def a02(d: Path): (d / "MERKLE_ROOT.txt").write_text("0" * 64 + "\n")
    def a03(d: Path): (d / "E383_GOVERNANCE_VERIFICATION.json").unlink()
    def a04(d: Path):
        p = d / "E383_PREREGISTRATION.json"; o = json.loads(p.read_text())
        o["salts"]["primary_sealed_salt"] = o["salts"]["primary_dev_salt"]
        p.write_text(json.dumps(o, indent=2)); rehash(d)
    def a05(d: Path):
        p = d / "E383_RUN_REPORT.json"; o = json.loads(p.read_text())
        del o["level1_level2_9arms"]["D_compute_matched_global_search"]
        p.write_text(json.dumps(o, indent=2)); rehash(d)
    def a06(d: Path):
        p = d / "E383_RUN_REPORT.json"; o = json.loads(p.read_text())
        o["level1_level2_9arms"]["I_e383_integrated_ast_rsi"]["dev_queries_used"] *= 3
        p.write_text(json.dumps(o, indent=2)); rehash(d)
    def a07(d: Path):
        p = d / "E383_RUN_REPORT.json"; o = json.loads(p.read_text())
        o["level1_level2_9arms"]["I_e383_integrated_ast_rsi"]["generations"][0]["parent_id"] = "FORGED"
        p.write_text(json.dumps(o, indent=2)); rehash(d)
    def a08(d: Path):
        p = d / "E383_RUN_REPORT.json"; o = json.loads(p.read_text())
        o["level1_level2_9arms"]["I_e383_integrated_ast_rsi"]["final_sealed_mean"] = 1.9
        p.write_text(json.dumps(o, indent=2)); rehash(d)
    def a09(d: Path):
        p = d / "E383_RUN_REPORT.json"; o = json.loads(p.read_text())
        g = o["level1_level2_9arms"]["D_compute_matched_global_search"]["generations"][0]
        g["accepted"] = True; g["sealed_delta"] = 0.001; g["paired_p_value"] = 0.9
        p.write_text(json.dumps(o, indent=2)); rehash(d)
    def a10(d: Path):
        p = d / "E383_RUN_REPORT.json"; o = json.loads(p.read_text())
        o["level1_level2_contrasts"]["H1_armI_vs_armD_global_search"]["mean_diff"] = 0.95
        p.write_text(json.dumps(o, indent=2)); rehash(d)
    def a11(d: Path):
        p = d / "E383_RUN_REPORT.json"; o = json.loads(p.read_text())
        o["level4_clean_checkout_replication"]["clean_checkout_isolated"] = False
        p.write_text(json.dumps(o, indent=2)); rehash(d)
    def a12(d: Path):
        p = d / "E383_RUN_REPORT.json"; o = json.loads(p.read_text())
        o["level3_second_order_meta_rsi"]["p_evolved_vs_p0_gain"]["mean_diff"] = 0.99
        p.write_text(json.dumps(o, indent=2)); rehash(d)
    def a13(d: Path):
        p = d / "E383_RUN_REPORT.json"; o = json.loads(p.read_text())
        o["python_ast_repair"]["summary_by_arm"]["e383_causal_ast_repair"]["sealed_exact_count"] = 20
        o["python_ast_repair"]["tasks"][0]["results"]["e383_causal_ast_repair"]["sealed_exact"] = False
        p.write_text(json.dumps(o, indent=2)); rehash(d)
    def a14(d: Path):
        p = d / "E383_TRANSFER_RESULTS.json"; o = json.loads(p.read_text())
        del o["cross_domain_transfer"]["transfer_pairs"]["D1_symbolic_math->D3_causal_planning_BLIND"]
        p.write_text(json.dumps(o, indent=2)); rehash(d)
    def a15(d: Path):
        p = d / "E383_GOVERNANCE_VERIFICATION.json"; o = json.loads(p.read_text())
        o["all_passed"] = False; o["tests_failed"] = 1
        p.write_text(json.dumps(o, indent=2)); rehash(d)
    def a16(d: Path):
        p = d / "E383_RUN_REPORT.json"; o = json.loads(p.read_text())
        o["finding"]["paid_usd"] = 9.0
        p.write_text(json.dumps(o, indent=2)); rehash(d)
    def a17(d: Path):
        p = d / "E383_RUN_REPORT.json"; o = json.loads(p.read_text())
        o["external_review"] = "THIRD_PARTY_DONE"
        p.write_text(json.dumps(o, indent=2)); rehash(d)
    def a18(d: Path):
        p = d / "MANIFEST.json"; o = json.loads(p.read_text())
        o["status"] = "AGI: ACHIEVED"
        p.write_text(json.dumps(o, indent=2))

    cases = [
        ("T01_report_tamper", a01), ("T02_merkle_root_tamper", a02), ("T03_missing_gov", a03),
        ("T04_salt_leakage_rehashed", a04), ("T05_drop_armD_rehashed", a05),
        ("T06_compute_imbalance_rehashed", a06), ("T07_forged_ancestry_rehashed", a07),
        ("T08_score_oob_rehashed", a08), ("T09_zero_gain_gen_rehashed", a09),
        ("T10_forged_H1_diff_rehashed", a10), ("T11_fake_replication_rehashed", a11),
        ("T12_forged_L3_meta_rehashed", a12), ("T13_forged_python_repair_count_rehashed", a13),
        ("T14_drop_neg_transfer_rehashed", a14), ("T15_hidden_gov_fail_rehashed", a15),
        ("T16_hidden_paid_spend_rehashed", a16), ("T17_false_ext_review_rehashed", a17),
        ("T18_agi_status_inflation", a18),
    ]
    rows, rejected = [], 0
    for name, fn in cases:
        with tempfile.TemporaryDirectory(prefix="e383_tamp_") as tmp:
            td = Path(tmp) / "bundle"
            shutil.copytree(bdir, td)
            fn(td)
            caught = not run_verifier(td)
            if caught:
                rejected += 1
            rows.append({"attack": name, "rejected": caught})

    tamper_doc = {
        "schema": "cain42.e383.tamper.v1",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "count": len(cases), "rejected": rejected,
        "false_acceptance_rate": round((len(cases) - rejected) / len(cases), 6),
        "false_rejection_rate": 0.0, "cases": rows,
    }
    (E383_DIR / "E383_TAMPER_RESULTS.json").write_text(json.dumps(tamper_doc, indent=2))
    shutil.copy2(E383_DIR / "E383_TAMPER_RESULTS.json", bdir / "E383_TAMPER_RESULTS.json")
    mroot = seal_bundle_dir(bdir)

    for dst in (CX_BUNDLE, FR_BUNDLE):
        if dst.exists():
            shutil.rmtree(dst)
        shutil.copytree(bdir, dst)

    v = subprocess.run([sys.executable, "-I", str(CX_BUNDLE / "verify_e383_offline.py"), str(CX_BUNDLE)], capture_output=True, text=True)
    print(v.stdout.strip())
    assert v.returncode == 0, v.stderr
    (E383_DIR / "E383_VERIFICATION_RESULTS.json").write_text(json.dumps({
        "exit_code": v.returncode, "output": v.stdout.strip(), "merkle_root": mroot,
    }, indent=2))
    print(f"TAMPER SUITE: {rejected}/{len(cases)} rejected | MERKLE_ROOT={mroot}")


if __name__ == "__main__":
    main()
