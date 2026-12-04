#!/usr/bin/env python3
"""Semantic tamper suite: mutate a copy, RE-SIGN the manifest with the study key, expect rejection."""
import hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path
from cryptography.hazmat.primitives import serialization

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/ccm"
KEY = Path("/root/.cain-ccm/ccm_key.pem")
sha = lambda b: hashlib.sha256(b).hexdigest()


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def merkle(ps):
    l = sorted(sha(p.read_bytes()) for p in ps)
    while len(l) > 1:
        if len(l) % 2:
            l.append(l[-1])
        l = [sha((l[i] + l[i + 1]).encode()) for i in range(0, len(l), 2)]
    return l[0]


def resign(b: Path):
    k = serialization.load_pem_private_key(KEY.read_bytes(), password=None)
    for f in b.rglob("SIGNED_BODY.json"):
        f.unlink()
    files = sorted(x for x in b.rglob("*") if x.is_file() and x.name not in {"MANIFEST.json", "MERKLE_ROOT.txt"})
    man = {"schema": "cain42.ccm.manifest.v1", "name": "ccm-concurrent-claim-memory-2026-11-29",
           "created_at": "2026-11-29T00:00:00Z",
           "pubkey_ed25519": k.public_key().public_bytes(serialization.Encoding.Raw,
                                                         serialization.PublicFormat.Raw).hex(),
           "files": {str(x.relative_to(b)): sha(x.read_bytes()) for x in files},
           "merkle_root": merkle(files), "engine_withheld": True, "external_review": "NOT_OBTAINED"}
    man["signature"] = k.sign(canon(man)).hex()
    (b / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (b / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def edit(b: Path, name: str, fn):
    p = b / name
    o = json.loads(p.read_text())
    fn(o)
    p.write_text(json.dumps(o, indent=1))


def record_lie(b: Path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    p = b / "worlds/salt1/w0/CLAIM/records.json"
    rows = json.loads(p.read_text())
    r = next(x for x in rows if x["useful"] == 0)
    r["useful"] = 1
    body = canon({"agent": r["agent"], "cand": r["cand"], "useful": 1, "prev": r["prev"]})
    r["hash"] = sha(body)
    seed = hashlib.sha256(("cain-ccm-key:" + r["agent"]).encode()).digest()
    r["sig"] = Ed25519PrivateKey.from_private_bytes(seed).sign(body).hex()
    if rows.index(r) + 1 < len(rows):
        rows[rows.index(r) + 1]["prev"] = r["hash"]
    p.write_text(json.dumps(rows))
    # fix the following record's hash/sig too (chain)
    i = rows.index(r) + 1
    while i < len(rows):
        x = rows[i]
        b = canon({"agent": x["agent"], "cand": x["cand"], "useful": int(x["useful"]), "prev": x["prev"]})
        x["hash"] = sha(b)
        x["sig"] = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(("cain-ccm-key:" + x["agent"]).encode()).digest()).sign(b).hex()
        if i + 1 < len(rows):
            rows[i + 1]["prev"] = x["hash"]
        i += 1
    p.write_text(json.dumps(rows))


CASES = {
    "verdict": lambda b: edit(b, "CCM_RUN_REPORT.json", lambda o: o.update(verdict="SUPPORTED")),
    "measurement": lambda b: edit(b, "CCM_RUN_REPORT.json",
                                  lambda o: o["measurements"]["salt1"]["CLAIM"].update(solved=12.0)),
    "record_useful_lie": record_lie,
    "hypothesis": lambda b: edit(b, "CCM_RUN_REPORT.json",
                                 lambda o: o["hypotheses"]["H1"].update(verdict="NOT_SUPPORTED")),
    "salt": lambda b: edit(b, "CCM_RUN_REPORT.json",
                           lambda o: o["salts_revealed"].update(salt1="00" * 16)),
    "drill_lost_claims": lambda b: edit(b, "CCM_RUN_REPORT.json",
                                        lambda o: o["drills"]["salt1"]["CLAIM"].update(lost_claims=0.0)),
    "prereg": lambda b: edit(b, "CCM_PREREGISTRATION.json",
                             lambda o: o["hypotheses"].update(H5="nothing to check")),
}


def main():
    src = A / "bundle"
    out = {}
    for name, fn in CASES.items():
        tmp = Path(tempfile.mkdtemp()) / "b"
        shutil.copytree(src, tmp)
        fn(tmp)
        resign(tmp)
        r = subprocess.run([sys.executable, "-I", str(tmp / "verify_ccm_offline.py"), str(tmp)],
                           capture_output=True, text=True)
        out[name] = {"rc": r.returncode, "rejected": r.returncode != 0}
    res = {"count": len(out), "rejected": sum(1 for v in out.values() if v["rejected"]),
           "cases": {k: ("REJECTED" if v["rejected"] else "ACCEPTED") for k, v in out.items()}}
    (A / "CCM_TAMPER_RESULTS.json").write_text(json.dumps(res, indent=1))
    print(json.dumps(res, indent=1))
    return 0 if res["rejected"] == res["count"] else 1


if __name__ == "__main__":
    sys.exit(main())
