#!/usr/bin/env python3
"""E455-M tamper suite: semantic mutations are re-signed with the study key, so the manifest is valid
and only the verifier's recomputation can catch them."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

R = Path(__file__).resolve().parents[2]
A = R / "artifacts/e455m"
VER = A / "verify_e455m_offline.py"
PRIV = Path("/root/.cain-e455m/e455m_signing_key.pem")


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
    man = json.loads((root / "E455M_MANIFEST.json").read_text())
    files = [root / n for n in man["files"]]
    man["files"] = {n: sha((root / n).read_bytes()) for n in man["files"]}
    man["merkle_root"] = merkle(files)
    key = serialization.load_pem_private_key(PRIV.read_bytes(), password=None)
    body = canon(man)
    man["signature"] = key.sign(body).hex()
    (root / "E455M_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (root / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (root / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def load(root, name):
    return json.loads((root / name).read_text())


def store(root, name, obj):
    (root / name).write_text(json.dumps(obj, indent=1))


def mutate(root, fn):
    rep = load(root, "E455M_RUN_REPORT.json")
    fn(rep)
    store(root, "E455M_RUN_REPORT.json", rep)


def main():
    tmp = Path(tempfile.mkdtemp(prefix="e455m-tamper-"))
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

    # semantic mutations, re-signed: only recomputation can catch them
    case("verdict_flip", lambda w: mutate(w, lambda r: r.__setitem__("verdict", "NOT_SUPPORTED")))
    case("h3_flip", lambda w: mutate(w, lambda r: r["hypotheses"]["H3_capability_recovered"].__setitem__("verdict", "NOT_SUPPORTED")))
    case("solved_count", lambda w: mutate(w, lambda r: r["scenarios"]["salt1"]["RECOVERABLE"]["capability"]["solved"].__setitem__("derive", 23)))
    case("derivation_depth", lambda w: mutate(w, lambda r: r["scenarios"]["salt1"]["RECOVERABLE"]["derivation"].__setitem__("depth", 3)))
    case("derivation_word", lambda w: mutate(w, lambda r: r["scenarios"]["salt1"]["RECOVERABLE"]["derivation"].__setitem__("word", ["prim:p5", "inv:trace:4/5", "prim:p0"])))
    case("closure_size", lambda w: mutate(w, lambda r: r["scenarios"]["salt1"]["PARITY_BLOCKED"]["derivation"].__setitem__("closure_size", 2521)))
    case("entry_count", lambda w: mutate(w, lambda r: r["scenarios"]["salt1"]["RECOVERABLE"]["chain"].__setitem__("entries", 22)))
    case("tenant_leak", lambda w: mutate(w, lambda r: r["scenarios"]["salt1"]["RECOVERABLE"]["tenant_probe"].__setitem__("foreign_visible_to_us", 1)))
    case("target_flip", lambda w: mutate(w, lambda r: r["raw"]["targets"]["salt1:RECOVERABLE"][0].__setitem__("behaviour", [0] * 7)))
    case("primitive_only", lambda w: mutate(w, lambda r: r["scenarios"]["salt1"]["RECOVERABLE"]["primitive_only"].__setitem__("found", True)))
    case("drill_pids", lambda w: mutate(w, lambda r: r["drill"].__setitem__("distinct_pids", 1)))
    case("entry_payload", lambda w: mutate(w, lambda r: r["raw"]["entries"]["salt1:RECOVERABLE"][0]["value"].__setitem__("scenario", "TAMPERED")))
    case("salt_swapped", lambda w: store(w, "SALTS.json", dict(load(w, "SALTS.json"), salt1=load(w, "SALTS.json")["salt2"])))
    # naive mutations: the manifest itself no longer matches
    case("manifest_merkle", lambda w: (lambda m: ((m.__setitem__("merkle_root", "0" * 64)),
                                                  (w / "E455M_MANIFEST.json").write_text(json.dumps(m, indent=1)),
                                                  (w / "MANIFEST.json").write_text(json.dumps(m, indent=1))))(load(w, "E455M_MANIFEST.json")), reseal_after=False)
    case("manifest_signature", lambda w: (lambda m: ((m.__setitem__("signature", "0" * 128)),
                                                      (w / "E455M_MANIFEST.json").write_text(json.dumps(m, indent=1)),
                                                      (w / "MANIFEST.json").write_text(json.dumps(m, indent=1))))(load(w, "E455M_MANIFEST.json")), reseal_after=False)

    out = {"schema": "cain42.e455m.tamper.v1", "count": len(cases),
           "rejected": sum(1 for c in cases if c["rejected"]), "cases": cases}
    (A / "E455M_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({k: out[k] for k in ("count", "rejected")}, indent=1))
    for c in cases:
        if not c["rejected"]:
            print("NOT REJECTED:", c["name"])
    shutil.rmtree(tmp, ignore_errors=True)
    return 0 if out["rejected"] == out["count"] else 1


if __name__ == "__main__":
    sys.exit(main())
