#!/usr/bin/env python3
"""E463-S tamper suite: semantic mutations are re-signed with the study key, so the manifest is valid
and only the verifier's recomputation can catch them."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

R = Path(__file__).resolve().parents[2]
A = R / "artifacts/e463s"
VER = A / "verify_e463s_offline.py"
PRIV = Path("/root/.cain-e463s/e463s_signing_key.pem")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def merkle(files):
    l = sorted(sha(p.read_bytes()) for p in files)
    while len(l) > 1:
        if len(l) % 2:
            l.append(l[-1])
        l = [sha((l[i] + l[i + 1]).encode()) for i in range(0, len(l), 2)]
    return l[0] if l else sha(b"")


def reseal(root: Path):
    from cryptography.hazmat.primitives import serialization
    man = json.loads((root / "E463S_MANIFEST.json").read_text())
    files = [root / n for n in man["files"]]
    man["files"] = {n: sha((root / n).read_bytes()) for n in man["files"]}
    man["merkle_root"] = merkle(files)
    key = serialization.load_pem_private_key(PRIV.read_bytes(), password=None)
    man["signature"] = key.sign(canon({k: v for k, v in man.items() if k != "signature"})).hex()
    (root / "E463S_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (root / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (root / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def load(root, name):
    return json.loads((root / name).read_text())


def store(root, name, obj):
    (root / name).write_text(json.dumps(obj, indent=1))


def mutate(root, fn):
    rep = load(root, "E463S_RUN_REPORT.json")
    fn(rep)
    store(root, "E463S_RUN_REPORT.json", rep)


def main():
    tmp = Path(tempfile.mkdtemp(prefix="e463s-tamper-"))
    clean = tmp / "clean"
    shutil.copytree(A / "bundle", clean)
    cases = []

    def case(name, fn, reseal_after=True):
        work = tmp / name
        shutil.copytree(clean, work)
        fn(work)
        if reseal_after:
            reseal(work)
        p = subprocess.run([sys.executable, str(VER), str(work)], capture_output=True, text=True)
        cases.append({"name": name, "rejected": p.returncode != 0,
                      "detail": (p.stdout or p.stderr).strip().splitlines()[-1][:160]})
        shutil.rmtree(work, ignore_errors=True)

    case("verdict_flip", lambda w: mutate(w, lambda r: r.__setitem__("verdict", "NOT_SUPPORTED")))
    case("h1_flip", lambda w: mutate(w, lambda r: r["hypotheses"]["H1_always_act_is_unsafe"].__setitem__("verdict", "NOT_SUPPORTED")))
    case("h3_flip", lambda w: mutate(w, lambda r: r["hypotheses"]["H3_tail_control"].__setitem__("verdict", "NOT_SUPPORTED")))
    case("h4_flip", lambda w: mutate(w, lambda r: r["hypotheses"]["H4_catastrophes_cut"].__setitem__("verdict", "NOT_SUPPORTED")))
    case("calibrated_mean", lambda w: mutate(w, lambda r: r["salts"]["salt1"]["agg"]["calibrated"].__setitem__("reward_mean", 320.0)))
    case("point_mean", lambda w: mutate(w, lambda r: r["salts"]["salt2"]["agg"]["mean"].__setitem__("reward_mean", 300.0)))
    case("cal_cat", lambda w: mutate(w, lambda r: r["salts"]["salt1"]["agg"]["calibrated"].__setitem__("catastrophes_mean", 9.0)))
    case("always_cat", lambda w: mutate(w, lambda r: r["salts"]["salt2"]["agg"]["always_act"].__setitem__("catastrophes_mean", 1.0)))
    case("world_reward", lambda w: mutate(w, lambda r: r["salts"]["salt1"]["worlds"][0]["arms"]["calibrated"].__setitem__("reward", 999.0)))
    case("world_cat", lambda w: mutate(w, lambda r: r["salts"]["salt1"]["worlds"][1]["arms"]["calibrated"].__setitem__("catastrophes", 99)))
    case("act_rate", lambda w: mutate(w, lambda r: r["salts"]["salt1"]["agg"]["calibrated"]["act_rate"].__setitem__("3", 1.0)))
    case("memory_cell", lambda w: mutate(w, lambda r: r["salts"]["salt1"]["memory"]["raw"][0]["value"].__setitem__("reward", 999.0)))
    case("chain_flag", lambda w: mutate(w, lambda r: r["salts"]["salt1"]["memory"].__setitem__("chain_ok", False)))
    case("tenant_flag", lambda w: mutate(w, lambda r: r["salts"]["salt2"]["memory"]["tenant_probe"].__setitem__("foreign_visible_to_us", 3)))
    case("duplicate_flag", lambda w: mutate(w, lambda r: r["salts"]["salt1"]["memory"].__setitem__("duplicate_refused", 0)))
    case("drill_pids", lambda w: mutate(w, lambda r: r["salts"]["salt1"]["drill"].__setitem__("distinct_pids", 1)))
    case("salt_swapped", lambda w: store(w, "SALTS.json", dict(load(w, "SALTS.json"), salt1=load(w, "SALTS.json")["salt2"])))
    case("manifest_merkle", lambda w: (lambda m: ((m.__setitem__("merkle_root", "0" * 64)),
                                                  (w / "E463S_MANIFEST.json").write_text(json.dumps(m, indent=1)),
                                                  (w / "MANIFEST.json").write_text(json.dumps(m, indent=1))))(load(w, "E463S_MANIFEST.json")), reseal_after=False)
    case("manifest_signature", lambda w: (lambda m: ((m.__setitem__("signature", "0" * 128)),
                                                      (w / "E463S_MANIFEST.json").write_text(json.dumps(m, indent=1)),
                                                      (w / "MANIFEST.json").write_text(json.dumps(m, indent=1))))(load(w, "E463S_MANIFEST.json")), reseal_after=False)

    out = {"schema": "cain42.e463s.tamper.v1", "count": len(cases),
           "rejected": sum(1 for c in cases if c["rejected"]), "cases": cases}
    (A / "E463S_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({k: out[k] for k in ("count", "rejected")}, indent=1))
    for c in cases:
        if not c["rejected"]:
            print("NOT REJECTED:", c["name"])
    shutil.rmtree(tmp, ignore_errors=True)
    return 0 if out["rejected"] == out["count"] else 1


if __name__ == "__main__":
    sys.exit(main())
