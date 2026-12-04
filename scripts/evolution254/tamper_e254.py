#!/usr/bin/env python3
"""E254 — tamper fixtures: each fixture edits a copy of the bundle (most are re-signed with the real key so only the
semantic check can catch them) and the standalone verifier must reject it; an untouched copy must pass."""
import json, shutil, subprocess, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]; sys.path.insert(0, str(ROOT / "scripts/evolution254"))
import build_e254 as BLD
B = ROOT / "artifacts/e254/bundle"


def run(d):
    p = subprocess.run([sys.executable, "-I", str(d / "verify_e254_offline.py"), str(d)], capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr).strip()[-220:]


def edit(d, rel, fn):
    p = d / rel; o = json.loads(p.read_text()); fn(o); p.write_text(json.dumps(o))


def first_policy_rows(o, d="SCM"):
    return o["domains"][d]["rows"][o["domains"][d]["policies"]["C*"]]


def main():
    label = json.loads((B / "E254_MANIFEST.json").read_text())["label"]; out = []

    def case(name, fn, resign=True):
        d = Path(tempfile.mkdtemp(prefix="e254t-")) / "bundle"; shutil.copytree(B, d); fn(d)
        if resign: BLD.sign(d, label)
        rc, tail = run(d); out.append({"fixture": name, "verifier_rc": rc, "rejected": rc != 0, "tail": tail}); shutil.rmtree(d.parent, ignore_errors=True)
    case("sealed_row_inflated", lambda d: edit(d, "runs/main/SEALED_A.json", lambda o: first_policy_rows(o).__setitem__(0, dict(first_policy_rows(o)[0], p_true=1.0))))
    case("verdict_flipped", lambda d: edit(d, "E254_RUN_REPORT.json", lambda o: o["verdicts"].__setitem__("H02", "SUPPORTED" if o["verdicts"]["H02"] != "SUPPORTED" else "NOT_SUPPORTED")))
    case("headline_flipped", lambda d: edit(d, "E254_RUN_REPORT.json", lambda o: o.__setitem__("headline_label", "BREAKTHROUGH_SUPPORTED" if o["headline_label"] != "BREAKTHROUGH_SUPPORTED" else "BREAKTHROUGH_NOT_ESTABLISHED")))
    case("test_status_flipped", lambda d: edit(d, "E254_RUN_REPORT.json", lambda o: o["tests"]["H02_vs_DET248@SCM"].__setitem__("status", "SUPPORTED" if o["tests"]["H02_vs_DET248@SCM"]["status"] != "SUPPORTED" else "INCONCLUSIVE")))
    case("external_review_faked", lambda d: edit(d, "E254_EXTERNAL_REVIEW_STATUS.json", lambda o: o.__setitem__("status", "OBTAINED")))
    case("checkpoint_edited", lambda d: next((d / "runs/main/checkpoints").glob("SCM/0001-*/candidates.json")).write_text('["(div eig cost)"]'))
    case("spend_understated", lambda d: (d / "E254_API_LEDGER.jsonl").write_text("\n".join(json.dumps(dict(x, usd=0.0) if x["event"] == "settle" else x) for x in map(json.loads, (d / "E254_API_LEDGER.jsonl").read_text().splitlines())) + "\n"))
    case("salt_swapped", lambda d: edit(d, "E254_SALTS_REVEALED.json", lambda o: o["salts"].__setitem__("A", "00" * 32)))
    case("champion_swapped", lambda d: edit(d, "runs/main/SCM/SYNTHESIS.json", lambda o: o["arms"]["DET248"].__setitem__("champion", o["arms"]["DET248"]["order"][-1])))
    case("prompt_leaks_salt", lambda d: [edit(d, str(p.relative_to(d)), lambda o: o["user"].__setitem__("note", json.loads((d / "E254_SALTS_REVEALED.json").read_text())["salts"]["A"])) for p in list((d / "runs/main/calls").glob("*.intent.json"))[:1]])
    case("unlisted_file", lambda d: (d / "EXTRA.txt").write_text("x"), resign=False)
    case("engine_source_added", lambda d: (d / "dsl.py").write_text("# source\n"))
    case("unsigned_edit", lambda d: edit(d, "E254_RUN_REPORT.json", lambda o: o.__setitem__("generated_at", "2000-01-01T00:00:00Z")), resign=False)
    d = Path(tempfile.mkdtemp(prefix="e254c-")) / "bundle"; shutil.copytree(B, d); rc, tail = run(d); shutil.rmtree(d.parent, ignore_errors=True)
    res = {"schema": "cain42.e254.tamper.v1", "count": len(out), "all_rejected": all(x["rejected"] for x in out) and rc == 0,
           "control": {"verifier_rc": rc, "passed": rc == 0, "tail": tail}, "fixtures": out}
    (ROOT / "artifacts/e254/E254_TAMPER_RESULTS.json").write_text(json.dumps(res, indent=1)); print(json.dumps({k: res[k] for k in ("count", "all_rejected")}), [x["fixture"] for x in out if not x["rejected"]])
    return 0 if res["all_rejected"] else 1


if __name__ == "__main__":
    sys.exit(main())
