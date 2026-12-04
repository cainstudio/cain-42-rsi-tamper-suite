#!/usr/bin/env python3
"""E242 semantic tamper suite: edit, re-sign with the same key, expect rejection."""
import hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
B = ROOT / "artifacts/e242/bundle"; PRIV = Path("/root/.cain-e242")
EXCLUDE = {"E242_MANIFEST.json", "E242_SIGNED_BODY.json", "E242_VERIFICATION_RESULTS.json", "MANIFEST.json",
           "MERKLE_ROOT.txt", "PUBLICATION.json", "E242_OMEGA_SEAL.json", "E242_TAMPER_RESULTS.json"}


def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
def sha(b): return hashlib.sha256(b).hexdigest()


def merkle(paths):
    leaves = sorted(sha(p.read_bytes()) for p in paths)
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        leaves = [sha((leaves[i] + leaves[i + 1]).encode()) for i in range(0, len(leaves), 2)]
    return leaves[0] if leaves else sha(b"")


def resign(d):
    from cryptography.hazmat.primitives import serialization
    key = serialization.load_pem_private_key((PRIV / "e242_signing_key.pem").read_bytes(), password=None)
    man = json.loads((d / "E242_MANIFEST.json").read_text()); man.pop("signature", None)
    files = sorted(p for p in d.rglob("*") if p.is_file() and p.name not in EXCLUDE and "__pycache__" not in p.parts)
    man["files"] = {str(p.relative_to(d)): sha(p.read_bytes()) for p in files}; man["merkle_root"] = merkle(files)
    man["signature"] = key.sign(canon(man)).hex()
    (d / "E242_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def run(d):
    p = subprocess.run([sys.executable, "-I", str(d / "verify_e242_offline.py"), str(d)], capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr).strip()[-300:]


def edit(d, name, fn):
    p = d / name; o = json.loads(p.read_text()); fn(o); p.write_text(json.dumps(o, indent=1))


def main():
    fixtures = []

    def case(name, fn, add=None, resign_it=True):
        d = Path(tempfile.mkdtemp(prefix="e242t-")) / "bundle"; shutil.copytree(B, d); fn(d)
        if add:
            (d / add[0]).write_text(add[1])
        if resign_it:
            resign(d)
        rc, out = run(d); fixtures.append({"fixture": name, "verifier_rc": rc, "rejected": rc != 0, "tail": out[-160:]})
        shutil.rmtree(d.parent, ignore_errors=True)

    case("sealed_witness_changed", lambda d: edit(d, "E242_RUN_REPORT.json",
         lambda o: o["sealed"]["model_top"]["families"]["D"]["witnesses"][0]["outputs"].__setitem__(0, "TAMPERED")))
    case("sealed_count_changed", lambda d: edit(d, "E242_RUN_REPORT.json",
         lambda o: o["sealed"]["model_top"].__setitem__("pooled_solved", 120)))
    case("verdict_flipped", lambda d: edit(d, "E242_RUN_REPORT.json",
         lambda o: o.__setitem__("verdict", "MODEL_PROPOSER_SUPPORTED" if o["verdict"] != "MODEL_PROPOSER_SUPPORTED" else "NOT_SUPPORTED")))
    case("ledger_spend_changed", lambda d: edit(d, "E242_RUN_REPORT.json",
         lambda o: o["model"].__setitem__("spent_usd", 0.0)))
    case("model_commitment_changed", lambda d: edit(d, "E242_MODEL_OUTPUTS_COMMITMENT.json",
         lambda o: o.__setitem__("selector_commitments_sha256", "0" * 64)))
    case("validity_changed", lambda d: edit(d, "E242_RUN_REPORT.json",
         lambda o: o["hypotheses"]["H4_selector_validity"].__setitem__("valid", 31)))
    case("unlisted_file", lambda d: None, add=("EXTRA.txt", "x\n"), resign_it=False)
    case("engine_source", lambda d: None, add=("sandbox.py", "# source\n"))

    d = Path(tempfile.mkdtemp(prefix="e242c-")) / "bundle"; shutil.copytree(B, d); rc, out = run(d)
    control = {"fixture": "control_untouched", "verifier_rc": rc, "passed": rc == 0, "tail": out[-160:]}
    shutil.rmtree(d.parent, ignore_errors=True)
    ok = all(f["rejected"] for f in fixtures) and control["passed"]
    res = {"schema": "cain42.e242.tamper.v1", "count": len(fixtures), "all_rejected": ok, "control": control, "fixtures": fixtures}
    (ROOT / "artifacts/e242/E242_TAMPER_RESULTS.json").write_text(json.dumps(res, indent=1))
    print(json.dumps(res, indent=1)); return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
