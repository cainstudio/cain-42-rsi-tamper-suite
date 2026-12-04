#!/usr/bin/env python3
import hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]; A = ROOT / "artifacts/sap"; B = A / "bundle"
PRIV = Path("/root/.cain-sap/sap_signing_key.pem"); VER = "verify_sap_offline.py"
EX = {"SAP_MANIFEST.json", "SAP_SIGNED_BODY.json", "SAP_VERIFICATION_RESULTS.json", "SAP_TAMPER_RESULTS.json",
      "SAP_PUBLIC_CHECK.json", "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json", "SAP_OMEGA_SEAL.json", "SAP_PUBKEY.pem"}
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
    man = json.loads((d / "MANIFEST.json").read_text()); man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in fs}
    man["merkle_root"] = merkle(fs); man.pop("signature", None); man["signature"] = k.sign(canon(man)).hex()
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1)); (d / "SAP_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")
MUT = {
 "verdict": ("SAP_RUN_REPORT.json", lambda r: r.update({"verdict": "NOT_SUPPORTED" if r["verdict"] != "NOT_SUPPORTED" else "STANDING_APPROVAL_SUPPORTED"})),
 "h1": ("SAP_RUN_REPORT.json", lambda r: r["hypotheses"]["H1_approval_theatre"].update({"verdict": "NOT_SUPPORTED" if r["hypotheses"]["H1_approval_theatre"]["verdict"] == "SUPPORTED" else "SUPPORTED"})),
 "h2": ("SAP_RUN_REPORT.json", lambda r: r["hypotheses"]["H2_fresh_evidence_halves_the_leak"].update({"ok": False, "verdict": "NOT_SUPPORTED"})),
 "trust_null": ("SAP_RUN_REPORT.json", lambda r: r["measures"]["salt1"]["TRUST"].update({"null": 0, "null_rate": 0.0})),
 "approvals": ("SAP_RUN_REPORT.json", lambda r: r["measures"]["salt2"]["STANDING"].update({"approvals": 480})),
 "fresh_null": ("SAP_RUN_REPORT.json", lambda r: r["measures"]["salt1"]["STANDING_FRESH"].update({"null": 0})),
 "oracle": ("SAP_RUN_REPORT.json", lambda r: r["measures"]["salt2"].update({"oracle_true": 0})),
 "world": ("SAP_WORLDS.json", lambda r: r["salt1"]["STANDING"][0].update({"promoted": []})),
 "memory_count": ("SAP_RUN_REPORT.json", lambda r: r["memory"]["salt1"]["STANDING"].update({"entries": r["memory"]["salt1"]["STANDING"]["entries"] + 1})),
 "memory_value": ("SAP_MEMORY.json", lambda r: r["salt1"]["STANDING"][5].update({"value": {"tampered": True}})),
 "memory_hash": ("SAP_MEMORY.json", lambda r: r["salt2"]["TRUST"][7].update({"hash": "0" * 64})),
 "salt": ("SALTS.json", lambda r: r.update({"salt1": "0" * 64})),
}
def main():
    k = load_key(); res = []
    for n, (fn, ff) in MUT.items():
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "b"; shutil.copytree(B, d); p = d / fn
            o = json.loads(p.read_text()); ff(o); p.write_text(json.dumps(o, indent=1)); resign(d, k)
            r = subprocess.run([sys.executable, "-I", str(d / VER), str(d)], capture_output=True, text=True)
            res.append({"mutation": n, "rejected": r.returncode != 0, "tail": (r.stdout.strip().splitlines() or [""])[-1][:120]})
    good = sum(x["rejected"] for x in res)
    (A / "SAP_TAMPER_RESULTS.json").write_text(json.dumps({"schema": "cain42.sap.tamper.v1", "count": len(res), "rejected": good, "results": res}, indent=1))
    print(json.dumps({"rejected": good, "count": len(res), "failed": [x["mutation"] for x in res if not x["rejected"]]}, indent=1))
    return 0 if good == len(res) else 1
if __name__ == "__main__":
    sys.exit(main())
