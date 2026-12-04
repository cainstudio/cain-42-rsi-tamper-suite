#!/usr/bin/env python3
"""EVG tamper fixtures: every mutation is re-signed with the bundle key, then the auditor must fail."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/evg"
B = A / "bundle"
PRIV = Path("/root/.cain-evg/evg_signing_key.pem")
VER = "verify_evg_offline.py"
EX = {"EVG_MANIFEST.json", "EVG_SIGNED_BODY.json", "EVG_VERIFICATION_RESULTS.json",
      "EVG_TAMPER_RESULTS.json", "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json",
      "EVG_OMEGA_SEAL.json", "EVG_PUBKEY.pem"}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def merkle(ps):
    l = sorted(sha(p.read_bytes()) for p in ps)
    while len(l) > 1:
        if len(l) % 2:
            l.append(l[-1])
        l = [sha((l[i] + l[i + 1]).encode()) for i in range(0, len(l), 2)]
    return l[0] if l else sha(b"")


def load_key():
    from cryptography.hazmat.primitives import serialization
    return serialization.load_pem_private_key(PRIV.read_bytes(), password=None)


def resign(d, k):
    fs = sorted(x for x in d.rglob("*") if x.is_file() and str(x.relative_to(d)) not in EX
                and "__pycache__" not in x.parts)
    man = json.loads((d / "EVG_MANIFEST.json").read_text())
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in fs}
    man["merkle_root"] = merkle(fs)
    man.pop("signature", None)
    man["signature"] = k.sign(canon(man)).hex()
    (d / "EVG_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def upd(path, fn):
    d = json.loads(path.read_text())
    fn(d)
    path.write_text(json.dumps(d, indent=1))


def M():
    """Focused suite: each fixture attacks a different binding."""
    return [
        ("verdict", lambda d: upd(d / "EVG_RUN_REPORT.json",
                                  lambda r: r.update({"verdict": "NOT_SUPPORTED" if r["verdict"] != "NOT_SUPPORTED" else "BOUNDED_MEMORY_EVICTION_SUPPORTED"}))),
        ("final_total", lambda d: upd(d / "EVG_RUN_REPORT.json",
                                      lambda r: r["measurements"]["salt1"]["LRU"].update({"final": r["measurements"]["salt1"]["LRU"]["final"] + 4}))),
        ("memory_entries", lambda d: upd(d / "EVG_RUN_REPORT.json",
                                         lambda r: r["measurements"]["salt2"]["REGRESSION"].update({"memory_entries": r["measurements"]["salt2"]["REGRESSION"]["memory_entries"] + 1}))),
        ("row", lambda d: upd(d / "EVG_ROWS.json", lambda rows: rows[0]["log"][0].update({"decision": "ADMIT" if rows[0]["log"][0]["decision"] != "ADMIT" else "REJECT_INVALID"}))),
        ("salt", lambda d: upd(d / "SALTS.json", lambda s: s.update({"salt2": s["salt2"][::-1]}))),
        ("hypothesis_detail", lambda d: upd(d / "EVG_RUN_REPORT.json",
                                            lambda r: r["hypotheses"]["H4_the_frontier_is_the_price"]["detail"]["salt1"].update({"delta": 0}))),
    ]


def _run_one(args):
    idx, label = args
    k = load_key()
    base = Path(tempfile.mkdtemp(prefix=f"evg-tamper-{idx}-"))
    d = base / label
    shutil.copytree(B, d)
    M()[idx][1](d)
    resign(d, k)
    p = subprocess.run([sys.executable, str(d / VER), str(d)], capture_output=True, text=True, timeout=1800)
    shutil.rmtree(base, ignore_errors=True)
    return {"mutation": label, "rejected": p.returncode != 0, "rc": p.returncode,
            "tail": (p.stdout.strip().splitlines() or [""])[-1]}


def main():
    import concurrent.futures as cf
    import os
    items = list(enumerate([label for label, _ in M()]))
    workers = min(8, max(2, (os.cpu_count() or 4)))
    with cf.ProcessPoolExecutor(max_workers=workers) as ex:
        results = list(ex.map(_run_one, items))
    out = {"schema": "cain42.evg.tamper.v1", "count": len(results),
           "rejected": sum(1 for r in results if r["rejected"]), "results": results,
           "note": "every mutation was re-signed with the study key; only the auditor's recomputation can reject it"}
    (A / "EVG_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    (B / "EVG_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({"rejected": out["rejected"], "of": out["count"]}, indent=1))
    return 0 if out["rejected"] == out["count"] else 1


if __name__ == "__main__":
    sys.exit(main())
