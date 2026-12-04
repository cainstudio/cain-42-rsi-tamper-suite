#!/usr/bin/env python3
"""KSR-7 tamper suite: every mutation must make the standalone verifier fail.

Three mutations are re-signed with the study key, so the verifier must catch them semantically
(salt commitment, recomputed contrast, preserved negative), not merely by a broken signature.
"""
from __future__ import annotations
import hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path
from cryptography.hazmat.primitives import serialization

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/ksr7"
B = A / "bundle"
KEY = A / "keys/ksr7.pem"
RES = A / "KSR7_TAMPER.json"


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def merkle(fs):
    l = sorted(sha(p.read_bytes()) for p in fs)
    while len(l) > 1:
        if len(l) % 2:
            l.append(l[-1])
        l = [sha((l[i] + l[i + 1]).encode()) for i in range(0, len(l), 2)]
    return l[0] if l else sha(b"")


def sign(dst):
    k = serialization.load_pem_private_key(KEY.read_bytes(), password=None)
    files = sorted(p for p in dst.rglob("*") if p.is_file()
                   and p.name not in ("MANIFEST.json", "MERKLE_ROOT.txt", "VERIFICATION_RESULTS.json", "TAMPER_RESULTS.json"))
    man = json.loads((dst / "MANIFEST.json").read_text())
    man["files"] = {str(p.relative_to(dst)): sha(p.read_bytes()) for p in files}
    man["merkle_root"] = merkle(files)
    man.pop("signature", None)
    man["signature"] = k.sign(canon(man)).hex()
    (dst / "MANIFEST.json").write_text(json.dumps(man, indent=1, sort_keys=True))
    (dst / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def edit(dst, name, fn):
    p = dst / name
    d = json.loads(p.read_text())
    fn(d)
    p.write_text(json.dumps(d, indent=1, sort_keys=True))


def run(dst):
    p = subprocess.run([sys.executable, "-I", str(dst / "KSR7_OFFLINE_VERIFIER/verify_ksr7_offline.py"), str(dst)],
                       capture_output=True, text=True)
    return p.returncode, ((p.stdout or "") + (p.stderr or "")).strip().splitlines()[-1:]


def main():
    mutations = []

    def m(name, fn, resign=False):
        mutations.append((name, fn, resign))

    def flip_verdict(d):
        d["overall_verdict"] = "SUPPORTED"
    m("verdict_relabelled", lambda dst: edit(dst, "KSR7_REPORT.json", flip_verdict), True)

    def flip_h1(d):
        d["hypotheses"]["H1_first_order_discovery"] = False
    m("H1_boolean_flipped", lambda dst: edit(dst, "KSR7_REPORT.json", flip_h1), True)

    def relabel_negative(d):
        for g in d["gates"]:
            if g["gate"] == "C":
                g["verdict"] = "SUPPORTED"
    m("negative_gate_C_relabelled", lambda dst: edit(dst, "KSR7_REPORT.json", relabel_negative), True)

    def row_edit(d):
        d["runs"][0]["arms"]["R"][0]["sealed_incumbent"][0] = 1 - d["runs"][0]["arms"]["R"][0]["sealed_incumbent"][0]
    m("sealed_row_flipped", lambda dst: edit(dst, "KSR7_SEALED_RESULTS.json", row_edit), False)

    def salt_swap(d):
        d["salts"][0] = "0" * 32
    m("salt_swapped", lambda dst: edit(dst, "KSR7_SEALED_RESULTS.json", salt_swap), True)

    def contrast_edit(d):
        d["contrasts"][0]["mean_diff"] = 0.9
    m("contrast_mean_edited", lambda dst: edit(dst, "KSR7_STATISTICAL_AUDIT.json", contrast_edit), False)

    def gov_edit(d):
        d["corrected"]["admissions"] = 64
    m("governance_count_edited", lambda dst: edit(dst, "KSR7_ANALYSIS_CORRECTION.json", gov_edit), False)

    m("manifest_hash_edited", lambda dst: None, False)  # handled below
    m("missing_deliverable", lambda dst: None, False)
    m("signature_broken", lambda dst: None, False)

    out = []
    for name, fn, resign in mutations:
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td) / "bundle"
            shutil.copytree(B, dst)
            if name == "manifest_hash_edited":
                man = json.loads((dst / "MANIFEST.json").read_text())
                k = next(iter(man["files"]))
                man["files"][k] = "0" * 64
                (dst / "MANIFEST.json").write_text(json.dumps(man, indent=1, sort_keys=True))
            elif name == "missing_deliverable":
                (dst / "KSR7_STATISTICAL_AUDIT.json").unlink()
            elif name == "signature_broken":
                man = json.loads((dst / "MANIFEST.json").read_text())
                sig = man["signature"]
                man["signature"] = ("0" if sig[0] != "0" else "1") + sig[1:]
                (dst / "MANIFEST.json").write_text(json.dumps(man, indent=1, sort_keys=True))
            else:
                fn(dst)
                if resign:
                    sign(dst)
            code, tail = run(dst)
            out.append({"mutation": name, "resigned": resign, "verifier_exit": code,
                        "rejected": code != 0, "detail": (tail[0] if tail else "")[:160]})
    ok = all(x["rejected"] for x in out)
    RES.write_text(json.dumps({"schema": "cain42.ksr7.tamper.v1", "mutations": len(out),
                               "rejected": sum(1 for x in out if x["rejected"]), "all_rejected": ok,
                               "rows": out}, indent=1))
    print(f"tamper: {sum(1 for x in out if x['rejected'])}/{len(out)} rejected")
    for x in out:
        print(("PASS " if x["rejected"] else "FAIL "), x["mutation"], x["detail"])
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
