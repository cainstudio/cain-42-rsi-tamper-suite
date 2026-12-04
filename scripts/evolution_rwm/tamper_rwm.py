#!/usr/bin/env python3
import gzip, hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]; A = ROOT / "artifacts/rwm"; B = A / "bundle"
PRIV = Path("/root/.cain-rwm/rwm_signing_key.pem"); VER = "verify_rwm_offline.py"
EX = {"RWM_MANIFEST.json", "RWM_SIGNED_BODY.json", "RWM_VERIFICATION_RESULTS.json", "RWM_TAMPER_RESULTS.json",
      "RWM_PUBLIC_CHECK.json", "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json", "RWM_OMEGA_SEAL.json", "RWM_PUBKEY.pem"}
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
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1)); (d / "RWM_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")
def edit_rows(d):
    with gzip.open(d / "RWM_ROWS.jsonl.gz", "rt") as f: rows = [json.loads(x) for x in f if x.strip()]
    for r in rows:
        if r["a"] == 1: r["a"] = 0; r["r"] = "TAMPERED"; break
    with gzip.open(d / "RWM_ROWS.jsonl.gz", "wt") as f:
        for r in rows: f.write(json.dumps(r, separators=(",", ":")) + "\n")
def edit_mem(d):
    with gzip.open(d / "RWM_MEMORY.json.gz", "rt") as f: e = json.load(f)
    e[0]["value"] = {"route": "tampered"}
    with gzip.open(d / "RWM_MEMORY.json.gz", "wt") as f: json.dump(e, f, separators=(",", ":"))
MUT = {
 "verdict": ("RWM_RUN_REPORT.json", lambda r: r.update({"verdict": "NOT_SUPPORTED" if r["verdict"] != "NOT_SUPPORTED" else "REAL_WORKLOAD_GOVERNED_MEMORY_SUPPORTED"})),
 "h3": ("RWM_RUN_REPORT.json", lambda r: r["hypotheses"]["H3_fence_stops_writes"].update({"ok": False, "verdict": "NOT_SUPPORTED"})),
 "fence_writes": ("RWM_RUN_REPORT.json", lambda r: r["measures"].update({"fence_writes": 7})),
 "latency": ("RWM_RUN_REPORT.json", lambda r: r["measures"]["latency_us"].update({"p95": 999999.0})),
 "window_root": ("RWM_RUN_REPORT.json", lambda r: r["measures"].update({"window_root": "0" * 64})),
 "admitted": ("RWM_RUN_REPORT.json", lambda r: r["measures"].update({"admitted": 1})),
 "row": ("ROWS", edit_rows),
 "memory": ("MEMORY", edit_mem),
}
def main():
    k = load_key(); res = []
    for n, (fn, ff) in MUT.items():
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "b"; shutil.copytree(B, d)
            if fn == "ROWS": edit_rows(d)
            elif fn == "MEMORY": edit_mem(d)
            else:
                p = d / fn; o = json.loads(p.read_text()); ff(o); p.write_text(json.dumps(o, indent=1))
            resign(d, k)
            r = subprocess.run([sys.executable, "-I", str(d / VER), str(d)], capture_output=True, text=True)
            res.append({"mutation": n, "rejected": r.returncode != 0, "tail": (r.stdout.strip().splitlines() or [""])[-1][:120]})
    good = sum(x["rejected"] for x in res)
    (A / "RWM_TAMPER_RESULTS.json").write_text(json.dumps({"schema": "cain42.rwm.tamper.v1", "count": len(res), "rejected": good, "results": res}, indent=1))
    print(json.dumps({"rejected": good, "count": len(res), "failed": [x["mutation"] for x in res if not x["rejected"]]}, indent=1))
    return 0 if good == len(res) else 1
if __name__ == "__main__":
    sys.exit(main())
