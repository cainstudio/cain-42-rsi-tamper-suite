#!/usr/bin/env python3
"""CFI tamper suite: semantic mutations re-signed with the study key."""
import hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path
R = Path(__file__).resolve().parents[2]
A = R / "artifacts/cfi"; VER = A / "verify_cfi_offline.py"
PRIV = Path("/root/.cain-cfi/cfi_signing_key.pem")
def sha(b): return hashlib.sha256(b).hexdigest()
def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
def merkle(files):
    l = sorted(sha(p.read_bytes()) for p in files)
    while len(l) > 1:
        if len(l) % 2: l.append(l[-1])
        l = [sha((l[i] + l[i + 1]).encode()) for i in range(0, len(l), 2)]
    return l[0] if l else sha(b"")
def reseal(root):
    from cryptography.hazmat.primitives import serialization
    man = json.loads((root / "CFI_MANIFEST.json").read_text())
    files = [root / n for n in man["files"]]
    man["files"] = {n: sha((root / n).read_bytes()) for n in man["files"]}
    man["merkle_root"] = merkle(files)
    key = serialization.load_pem_private_key(PRIV.read_bytes(), password=None)
    man["signature"] = key.sign(canon(man)).hex()
    (root / "CFI_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (root / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (root / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")
def load(root, n): return json.loads((root / n).read_text())
def store(root, n, o): (root / n).write_text(json.dumps(o, indent=1))
def mutate(root, fn):
    r = load(root, "CFI_RUN_REPORT.json"); fn(r); store(root, "CFI_RUN_REPORT.json", r)
def main():
    tmp = Path(tempfile.mkdtemp(prefix="cfi-tamper-")); clean = tmp / "clean"
    shutil.copytree(A / "bundle", clean); cases = []
    def case(name, fn, reseal_after=True):
        w = tmp / name; shutil.copytree(clean, w); fn(w)
        if reseal_after: reseal(w)
        p = subprocess.run([sys.executable, str(VER), str(w)], capture_output=True, text=True)
        cases.append({"name": name, "rejected": p.returncode != 0,
                      "detail": (p.stdout or p.stderr).strip().splitlines()[-1][:160]})
        shutil.rmtree(w, ignore_errors=True)
    case("verdict_flip", lambda w: mutate(w, lambda r: r.__setitem__("verdict", "NOT_SUPPORTED")))
    case("h1_flip", lambda w: mutate(w, lambda r: r["hypotheses"]["H1_coverage"].__setitem__("verdict", "NOT_SUPPORTED")))
    case("coverage", lambda w: mutate(w, lambda r: r["scenarios"]["salt1"]["arms"]["conformal90"].__setitem__("coverage_conformal", 0.1)))
    case("width", lambda w: mutate(w, lambda r: r["scenarios"]["salt2"]["arms"]["conformal90"].__setitem__("width_mean", 0.9)))
    case("promoted_p", lambda w: mutate(w, lambda r: r["scenarios"]["salt1"]["arms"]["point"].__setitem__("promoted_p_mean", 0.0)))
    case("q90", lambda w: mutate(w, lambda r: r["scenarios"]["salt2"]["arms"]["conformal90"].__setitem__("q90_mean", 0.0)))
    case("row_promoted", lambda w: mutate(w, lambda r: r["scenarios"]["salt1"]["worlds"]["conformal90"][0].__setitem__("promoted", 999)))
    case("memory_entry", lambda w: mutate(w, lambda r: r["scenarios"]["salt1"]["memory"]["entries"][0]["value"].__setitem__("success", 1 - r["scenarios"]["salt1"]["memory"]["entries"][0]["value"]["success"])))
    case("replay", lambda w: mutate(w, lambda r: r["scenarios"]["salt1"]["memory"].__setitem__("replay_equal", False)))
    case("tenant", lambda w: mutate(w, lambda r: r["scenarios"]["salt2"]["memory"].__setitem__("tenant_visible", 5)))
    case("salt_swap", lambda w: store(w, "SALTS.json", dict(load(w, "SALTS.json"), salt1=load(w, "SALTS.json")["salt2"])))
    case("manifest_merkle", lambda w: (lambda m: ((m.__setitem__("merkle_root", "0" * 64)),
        (w / "CFI_MANIFEST.json").write_text(json.dumps(m, indent=1)),
        (w / "MANIFEST.json").write_text(json.dumps(m, indent=1))))(load(w, "CFI_MANIFEST.json")), reseal_after=False)
    out = {"schema": "cain42.cfi.tamper.v1", "count": len(cases),
           "rejected": sum(1 for c in cases if c["rejected"]), "cases": cases}
    (A / "CFI_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({"count": out["count"], "rejected": out["rejected"]}, indent=1))
    for c in cases:
        if not c["rejected"]: print("NOT REJECTED:", c["name"])
    shutil.rmtree(tmp, ignore_errors=True)
    return 0 if out["rejected"] == out["count"] else 1
if __name__ == "__main__":
    sys.exit(main())
