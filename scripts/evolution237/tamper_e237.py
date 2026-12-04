#!/usr/bin/env python3
"""E237 tamper suite. Each fixture edits the bundle, recomputes the manifest and
RE-SIGNS it with the same self-generated key, then asserts the verifier still
rejects it. This proves the semantic checks, not only the signature envelope."""
import hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
B = ROOT / "artifacts/e237/bundle"
PRIV = Path("/root/.cain-e237")
EXCLUDE = {"E237_MANIFEST.json", "E237_SIGNED_BODY.json", "E237_VERIFICATION_RESULTS.json",
           "PUBLICATION.json", "E237_OMEGA_SEAL.json", "E237_TAMPER_RESULTS.json", "MANIFEST.json", "MERKLE_ROOT.txt"}


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def merkle(paths):
    leaves = sorted(sha(p.read_bytes()) for p in paths)
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        leaves = [sha((leaves[i] + leaves[i + 1]).encode()) for i in range(0, len(leaves), 2)]
    return leaves[0] if leaves else sha(b"")


def resign(d: Path):
    from cryptography.hazmat.primitives import serialization
    key = serialization.load_pem_private_key((PRIV / "e237_signing_key.pem").read_bytes(), password=None)
    man = json.loads((d / "E237_MANIFEST.json").read_text())
    man.pop("signature", None)
    files = sorted(p for p in d.rglob("*") if p.is_file() and p.name not in EXCLUDE and "__pycache__" not in p.parts)
    man["files"] = {str(p.relative_to(d)): sha(p.read_bytes()) for p in files}
    man["merkle_root"] = merkle(files)
    man["signature"] = key.sign(canon(man)).hex()
    (d / "E237_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def run(d: Path):
    p = subprocess.run([sys.executable, "-I", str(d / "verify_e237_offline.py"), str(d)], capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr).strip()[-400:]


def edit_json(d: Path, name: str, fn):
    p = d / name
    o = json.loads(p.read_text())
    fn(o)
    p.write_text(json.dumps(o, indent=1))


def main():
    fixtures = []

    def case(name, fn, add_file=None, resign_it=True):
        d = Path(tempfile.mkdtemp(prefix="e237t-")) / "bundle"
        shutil.copytree(B, d)
        fn(d)
        if add_file:
            (d / add_file[0]).write_text(add_file[1])
        if resign_it:
            resign(d)
        rc, out = run(d)
        fixtures.append({"fixture": name, "verifier_rc": rc, "rejected": rc != 0, "tail": out[-160:]})
        shutil.rmtree(d.parent, ignore_errors=True)

    case("witness_output_changed", lambda d: edit_json(d, "E237_EPISODES.json",
         lambda o: o["A:sealed"]["solved"][0]["outputs"].__setitem__(0, "TAMPERED")))
    case("journal_hash_changed", lambda d: edit_json(d, "E237_RUN_REPORT.json",
         lambda o: o["reference"]["journal"][3].__setitem__("hash", "0" * 64)))
    case("verdict_flipped", lambda d: edit_json(d, "E237_RUN_REPORT.json",
         lambda o: o.__setitem__("verdict", "NOT_SUPPORTED" if o["verdict"].endswith("SUPPORTED") else "PERSISTENT_GOVERNED_ORGANISM_SUPPORTED")))
    case("killswitch_effects", lambda d: edit_json(d, "E237_RUN_REPORT.json",
         lambda o: o["killswitch"].__setitem__("commits_after_fence", 2)))
    case("conformance_flipped", lambda d: edit_json(d, "E237_RUN_REPORT.json",
         lambda o: o["conformance"][0].__setitem__("refused", True)))
    case("recovery_removed", lambda d: edit_json(d, "E237_RUN_REPORT.json",
         lambda o: o["interrupted"].__setitem__("recoveries", [])))
    case("salt_commitment_changed", lambda d: edit_json(d, "E237_PREREGISTRATION.json",
         lambda o: o["salt_commitments_sha256"].__setitem__("salt_A", "0" * 64)))
    case("unlisted_file", lambda d: None, add_file=("EXTRA.txt", "not in the manifest\n"), resign_it=False)
    case("engine_source_added", lambda d: None, add_file=("campaign.py", "# engine source\n"))

    # control: the untouched copy must still pass
    d = Path(tempfile.mkdtemp(prefix="e237c-")) / "bundle"
    shutil.copytree(B, d)
    rc, out = run(d)
    control = {"fixture": "control_untouched", "verifier_rc": rc, "passed": rc == 0, "tail": out[-160:]}
    shutil.rmtree(d.parent, ignore_errors=True)

    ok = all(f["rejected"] for f in fixtures) and control["passed"]
    res = {"schema": "cain42.e237.tamper.v1", "count": len(fixtures), "all_rejected": ok,
           "control": control, "fixtures": fixtures}
    (ROOT / "artifacts/e237/E237_TAMPER_RESULTS.json").write_text(json.dumps(res, indent=1))
    print(json.dumps(res, indent=1))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
