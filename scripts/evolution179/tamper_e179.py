"""E179 tamper fixtures: each mutates one thing in a copy of the bundle and the offline verifier must reject it."""
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
B = ROOT / "artifacts/e179/bundle"


def _edit_jsonl(p, fn):
    rows = [json.loads(x) for x in p.read_text().splitlines() if x.strip()]
    fn(rows)
    p.write_text("".join(json.dumps(r) + "\n" for r in rows))


def _resign(d):
    """Re-hash the manifest after a content edit (an attacker without the key): signature must then fail."""
    import hashlib
    man = json.loads((d / "E179_MANIFEST.json").read_text())
    for f in man["files"]:
        man["files"][f] = hashlib.sha256((d / f).read_bytes()).hexdigest()
    L = sorted(man["files"].values())
    while len(L) > 1:
        if len(L) % 2:
            L.append(L[-1])
        L = [hashlib.sha256((L[i] + L[i + 1]).encode()).hexdigest() for i in range(0, len(L), 2)]
    man["merkle_root"] = L[0]
    (d / "E179_MANIFEST.json").write_text(json.dumps(man, indent=1))


def _ej(p, fn):
    d = json.loads(p.read_text()); fn(d); p.write_text(json.dumps(d, indent=1))


def fixtures():
    return {
        "child_quality_inflated": lambda d: _edit_jsonl(d / "raw/sealed_rows.jsonl", lambda r: r[0].update(child_q=r[0]["child_q"] + 0.5)),
        "parent_quality_deflated": lambda d: _edit_jsonl(d / "raw/sealed_rows.jsonl", lambda r: r[-1].update(parent_q=r[-1]["parent_q"] - 0.5)),
        "row_deleted": lambda d: _edit_jsonl(d / "raw/sealed_rows.jsonl", lambda r: r.pop(3)),
        "generation_verdict_flipped": lambda d: _ej(d / "raw/main.json", lambda x: x[2]["sealed_vs_parent"].update(supported=not x[2]["sealed_vs_parent"]["supported"])),
        "stat_inflated": lambda d: _ej(d / "raw/main.json", lambda x: x[1]["sealed_vs_parent"]["task_level"].update(mean_diff=0.9)),
        "verdict_upgraded": lambda d: _ej(d / "E179_STATISTICAL_ANALYSIS.json", lambda x: x.update(verdict="COMPOUNDING_SUPPORTED" if x["verdict"] != "COMPOUNDING_SUPPORTED" else "COMPOUNDING_NOT_ESTABLISHED")),
        "generations_inflated": lambda d: _ej(d / "E179_STATISTICAL_ANALYSIS.json", lambda x: x["consecutive_supported_generations"].update(main=6)),
        "salt_swapped": lambda d: _ej(d / "E179_MASTERS_REVEALED.json", lambda x: x.update(main="0" * 64)),
        "prereg_edited": lambda d: (lambda p: p.write_text(p.read_text().replace(">= 3 consecutive", ">= 2 consecutive")))(d / "E179_PREREGISTRATION.json"),
        "resigned_without_key": lambda d: (_edit_jsonl(d / "raw/sealed_rows.jsonl", lambda r: r[0].update(child_q=r[0]["child_q"] + 0.5)), _resign(d)),
        "source_smuggled": lambda d: ((d / "raw/researcher.py").write_text("def select(problem, adm, reports, rng):\n    pass\n"), _resign(d)),
    }


def main():
    res = {}
    for name, fn in fixtures().items():
        d = Path(tempfile.mkdtemp(prefix="e179-tamper-")) / "b"
        shutil.copytree(B, d)
        before = {str(p.relative_to(d)): p.read_bytes() for p in d.rglob("*") if p.is_file()}
        try:
            fn(d)
            after = {str(p.relative_to(d)): p.read_bytes() for p in d.rglob("*") if p.is_file()}
            if after == before:
                raise RuntimeError("fixture made no change")
        except Exception as e:  # noqa: BLE001
            res[name] = {"rejected": False, "error": f"fixture failed: {e}"}
            continue
        v = subprocess.run([sys.executable, "-I", str(d / "verify_e179_offline.py"), str(d)], capture_output=True, text=True)
        fails = [l for l in v.stdout.splitlines() if l.startswith("FAIL")]
        res[name] = {"rejected": v.returncode != 0, "failed_checks": [l.split()[1] for l in fails][:6]}
        shutil.rmtree(d.parent, ignore_errors=True)
    clean = subprocess.run([sys.executable, "-I", str(B / "verify_e179_offline.py"), str(B)], capture_output=True, text=True)
    out = {"fixtures": res, "all_rejected": all(v["rejected"] for v in res.values()), "untampered_passes": clean.returncode == 0,
           "n": len(res)}
    (ROOT / "artifacts/e179/E179_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({k: v["rejected"] for k, v in res.items()}), "all_rejected", out["all_rejected"], "clean", out["untampered_passes"])
    return 0 if out["all_rejected"] and out["untampered_passes"] else 1


if __name__ == "__main__":
    sys.exit(main())
