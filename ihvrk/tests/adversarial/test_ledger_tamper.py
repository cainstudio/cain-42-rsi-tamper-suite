"""Attack class G: ledger manipulation. Each case edits the file the way an attacker with write access could."""
import json

import pytest

from ihvrk.ledger.append_only_ledger import record_digest
from ihvrk.ledger.checkpoint import CheckpointError, WitnessLog, make_checkpoint
from ihvrk.ledger.ledger_verifier import verify_ledger
from ihvrk.crypto.canonical_encoding import canonical_bytes


def _lines(lab):
    return open(lab.ledger.path, "rb").read().splitlines(keepends=True)


def _write(lab, lines):
    open(lab.ledger.path, "wb").write(b"".join(lines))


def _codes(lab, **kw):
    return {f["code"] for f in verify_ledger(lab.ledger.path, **kw)["findings"]}


def _rehash(rec):
    rec["digest"] = record_digest(rec)
    return canonical_bytes(rec) + b"\n"


@pytest.fixture
def filled(lab):
    for _ in range(3):
        lab.full_flow()
    assert verify_ledger(lab.ledger.path)["ok"]
    return lab


def test_G1_modify_one_record(filled):
    ls = _lines(filled)
    ls[5] = ls[5].replace(b'"agent":"agent:alpha"', b'"agent":"agent:gamma"')
    _write(filled, ls)
    assert "DIGEST_MISMATCH" in _codes(filled)


def test_G2_modify_and_rehash_one_record_breaks_the_chain(filled):
    ls = _lines(filled)
    rec = json.loads(ls[5])
    rec["principals"]["agent"] = "agent:gamma"
    ls[5] = _rehash(rec)
    _write(filled, ls)
    assert "CHAIN_BREAK" in _codes(filled)


def test_G3_delete_record(filled):
    ls = _lines(filled)
    del ls[4]
    _write(filled, ls)
    assert {"CHAIN_BREAK", "SEQ_GAP"} <= _codes(filled)


def test_G4_reorder_records(filled):
    ls = _lines(filled)
    ls[3], ls[4] = ls[4], ls[3]
    _write(filled, ls)
    assert "CHAIN_BREAK" in _codes(filled)


def test_G5_duplicate_record(filled):
    ls = _lines(filled)
    ls.insert(6, ls[5])
    _write(filled, ls)
    assert {"DUPLICATE_EVENT", "CHAIN_BREAK"} <= _codes(filled)


def test_G6_replayed_approval_rewritten_consistently(filled):
    # attacker rebuilds the whole chain so it is internally consistent, but reuses one approval nonce twice
    ls = [json.loads(x) for x in _lines(filled)]
    approvals = [r for r in ls if r["event"] == "APPROVAL_VERIFIED"]
    approvals[1]["evidence"]["nonce"] = approvals[0]["evidence"]["nonce"]
    prev, out = "0" * 64, []
    for r in ls:
        r["prev"] = prev
        out.append(_rehash(r))
        prev = r["digest"]
    _write(filled, out)
    assert _codes(filled) == {"REPLAYED_APPROVAL"}


def test_G7_permit_without_evidence_rewritten_consistently(filled):
    ls = [json.loads(x) for x in _lines(filled)]
    drop = next(i for i, r in enumerate(ls) if r["event"] == "APPROVAL_VERIFIED")
    del ls[drop]
    prev, out = "0" * 64, []
    for i, r in enumerate(ls):
        r["prev"], r["seq"] = prev, i
        out.append(_rehash(r))
        prev = r["digest"]
    _write(filled, out)
    assert "UNEXPLAINED_AUTHORIZATION" in _codes(filled)


def test_G8_full_rewrite_is_invisible_without_checkpoint_but_caught_with_one(filled):
    cp = make_checkpoint(filled.ledger, filled.ks, "checkpoint-1", filled.clock.now)
    keys = {"checkpoint-1": filled.pub["checkpoint-1"]}
    ls = [json.loads(x) for x in _lines(filled)]
    ls[2]["resource"] = "bank:account:ATTACKER"
    prev, out = "0" * 64, []
    for r in ls:
        r["prev"] = prev
        out.append(_rehash(r))
        prev = r["digest"]
    _write(filled, out)
    assert _codes(filled) == set()  # documented limitation: a consistent rewrite passes the chain alone
    assert "CHECKPOINT_MISMATCH" in _codes(filled, checkpoints=[cp], checkpoint_keys=keys)


def test_G9_rollback_truncation(filled):
    cp = make_checkpoint(filled.ledger, filled.ks, "checkpoint-1", filled.clock.now)
    keys = {"checkpoint-1": filled.pub["checkpoint-1"]}
    _write(filled, _lines(filled)[:-6])
    assert _codes(filled) == set()  # truncation alone is undetectable
    assert "ROLLBACK" in _codes(filled, checkpoints=[cp], checkpoint_keys=keys)


def test_G10_forged_and_conflicting_checkpoints(filled):
    keys = {"checkpoint-1": filled.pub["checkpoint-1"]}
    cp = make_checkpoint(filled.ledger, filled.ks, "checkpoint-1", filled.clock.now)
    forged = dict(cp, head="a" * 64)
    assert "CHECKPOINT_INVALID" in _codes(filled, checkpoints=[forged], checkpoint_keys=keys)
    other = filled.ks.sign("checkpoint-1", "IHVRK/v1/ledger-checkpoint", {
        "protocol": "ihvrk/1", "type": "ledger-checkpoint", "ledger_id": "ihvrk-ledger", "count": cp["count"],
        "head": "b" * 64, "issued_at": filled.clock.now})
    assert "CONFLICTING_CHECKPOINTS" in _codes(filled, checkpoints=[cp, other], checkpoint_keys=keys)
    rogue = filled.ks.sign("rogue-k1", "IHVRK/v1/ledger-checkpoint", {k: cp[k] for k in cp
                                                                        if k not in ("alg", "kid", "signature")})
    assert "CHECKPOINT_INVALID" in _codes(filled, checkpoints=[rogue], checkpoint_keys=keys)


def test_G11_witness_refuses_conflict_and_rollback(filled, tmp_path):
    keys = {"checkpoint-1": filled.pub["checkpoint-1"]}
    w = WitnessLog(str(tmp_path / "witness.jsonl"), keys)
    cp1 = make_checkpoint(filled.ledger, filled.ks, "checkpoint-1", filled.clock.now)
    w.accept(cp1)
    filled.full_flow()
    w.accept(make_checkpoint(filled.ledger, filled.ks, "checkpoint-1", filled.clock.now))
    with pytest.raises(CheckpointError, match="CHECKPOINT_ROLLBACK"):
        w.accept(cp1)
    fork = filled.ks.sign("checkpoint-1", "IHVRK/v1/ledger-checkpoint", {
        "protocol": "ihvrk/1", "type": "ledger-checkpoint", "ledger_id": "ihvrk-ledger",
        "count": w.all()[-1]["count"], "head": "c" * 64, "issued_at": filled.clock.now})
    with pytest.raises(CheckpointError, match="CONFLICTING_CHECKPOINT"):
        w.accept(fork)


def test_G12_clock_regression_and_incomplete_execution(filled):
    ls = [json.loads(x) for x in _lines(filled)]
    ls[-4]["ts"]["wall"] -= 10_000
    started = max(i for i, r in enumerate(ls) if r["event"] == "EXECUTION_STARTED")
    del ls[started + 1]  # drop the matching EXECUTION_COMPLETED
    prev, out = "0" * 64, []
    for i, r in enumerate(ls):
        r["prev"], r["seq"] = prev, i
        out.append(_rehash(r))
        prev = r["digest"]
    _write(filled, out)
    assert {"CLOCK_REGRESSION", "INCOMPLETE_EXECUTION"} <= _codes(filled)


def test_G13_torn_tail_detected_and_repaired_on_next_append(filled):
    with open(filled.ledger.path, "ab") as f:
        f.write(b'{"schema":"ihvrk.ledger.rec')
    assert "TORN_TAIL" in _codes(filled)
    filled.ledger.append("INTEGRITY_CHECK", evidence={"ok": True})
    rep = verify_ledger(filled.ledger.path)
    assert rep["ok"], rep["findings"]
    recovery = [json.loads(x) for x in _lines(filled) if b'"RECOVERY"' in x]
    assert recovery and recovery[0]["evidence"]["action"] == "TORN_TAIL_TRUNCATED"


def test_G14_export_is_deterministic(filled, tmp_path):
    from ihvrk.ledger.export_bundle import export_bundle
    keys = {"checkpoint-1": filled.pub["checkpoint-1"]}
    cp = make_checkpoint(filled.ledger, filled.ks, "checkpoint-1", filled.clock.now)
    a = export_bundle(filled.ledger.path, [cp], str(tmp_path / "a"), keys)
    b = export_bundle(filled.ledger.path, [cp], str(tmp_path / "b"), keys)
    assert a == b and a["verified_ok"]
    assert open(tmp_path / "a" / "BUNDLE.json", "rb").read() == open(tmp_path / "b" / "BUNDLE.json", "rb").read()
