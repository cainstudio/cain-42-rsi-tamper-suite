#!/usr/bin/env python3
"""RFL tamper fixtures: every mutation is re-signed with the bundle key, then the auditor must fail."""
import hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]; A = ROOT / "artifacts/rfl"; B = A / "bundle"
PRIV = Path("/root/.cain-rfl/rfl_signing_key.pem"); VER = "verify_rfl_offline.py"
EX = {"RFL_MANIFEST.json", "RFL_SIGNED_BODY.json", "RFL_VERIFICATION_RESULTS.json", "RFL_TAMPER_RESULTS.json",
      "RFL_PUBLIC_CHECK.json", "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json", "RFL_OMEGA_SEAL.json", "RFL_PUBKEY.pem"}
def sha(b): return hashlib.sha256(b).hexdigest()
def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
def merkle(ps):
    l = sorted(sha(p.read_bytes()) for p in ps)
    while len(l) > 1:
        if len(l) % 2: l.append(l[-1])
        l = [sha((l[i] + l[i + 1]).encode()) for i in range(0, len(l), 2)]
    return l[0] if l else sha(b"")
def load_key():
    from cryptography.hazmat.primitives import serialization
    return serialization.load_pem_private_key(PRIV.read_bytes(), password=None)
def resign(d, k):
    fs = sorted(x for x in d.rglob("*") if x.is_file() and str(x.relative_to(d)) not in EX and "__pycache__" not in x.parts)
    man = json.loads((d / "MANIFEST.json").read_text())
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in fs}
    man["merkle_root"] = merkle(fs); man.pop("signature", None); man["signature"] = k.sign(canon(man)).hex()
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1)); (d / "RFL_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")
MUT = {
    "verdict": ("RFL_RUN_REPORT.json", lambda r: r.update({"verdict": "NOT_SUPPORTED" if r["verdict"] != "NOT_SUPPORTED" else "RETRIEVAL_FLOOD_SUPPORTED"})),
    "h1": ("RFL_RUN_REPORT.json", lambda r: r["hypotheses"]["H1_claim_ranking_is_captured"].update({"verdict": "NOT_SUPPORTED" if r["hypotheses"]["H1_claim_ranking_is_captured"]["verdict"] == "SUPPORTED" else "SUPPORTED"})),
    "h3": ("RFL_RUN_REPORT.json", lambda r: r["hypotheses"]["H3_quota_must_be_per_root"].update({"ok": False, "verdict": "NOT_SUPPORTED"})),
    "recency": ("RFL_RUN_REPORT.json", lambda r: r["measures"]["salt1"]["RECENCY"].update({"success": 1.0})),
    "audits": ("RFL_RUN_REPORT.json", lambda r: r["measures"]["salt2"]["AUDIT"].update({"audits_per_query": 0.0})),
    "quota_root": ("RFL_RUN_REPORT.json", lambda r: r["measures"]["salt1"]["QUOTA_ROOT"].update({"success": 0.0})),
    "world": ("RFL_WORLDS.json", lambda r: r["salt1"]["VERIFIED"][0].update({"success": 0.0})),
    "memory_count": ("RFL_RUN_REPORT.json", lambda r: r["memory"]["salt1"]["VERIFIED"].update({"entries": r["memory"]["salt1"]["VERIFIED"]["entries"] + 1})),
    "memory_value": ("RFL_MEMORY.json", lambda r: r["salt1"]["VERIFIED"][5].update({"value": {"tampered": True}})),
    "memory_hash": ("RFL_MEMORY.json", lambda r: r["salt2"]["AUDIT"][7].update({"hash": "0" * 64})),
    "salt": ("SALTS.json", lambda r: r.update({"salt1": "0" * 64})),
}
def main():
    k = load_key(); results = []
    for name, (fname, fn) in MUT.items():
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "b"; shutil.copytree(B, d); p = d / fname
            obj = json.loads(p.read_text()); fn(obj); p.write_text(json.dumps(obj, indent=1)); resign(d, k)
            r = subprocess.run([sys.executable, "-I", str(d / VER), str(d)], capture_output=True, text=True)
            results.append({"mutation": name, "rejected": r.returncode != 0, "tail": (r.stdout.strip().splitlines() or [""])[-1][:120]})
    good = sum(x["rejected"] for x in results)
    (A / "RFL_TAMPER_RESULTS.json").write_text(json.dumps({"schema": "cain42.rfl.tamper.v1", "count": len(results), "rejected": good, "results": results}, indent=1))
    print(json.dumps({"rejected": good, "count": len(results), "failed": [x["mutation"] for x in results if not x["rejected"]]}, indent=1))
    return 0 if good == len(results) else 1
if __name__ == "__main__":
    sys.exit(main())
