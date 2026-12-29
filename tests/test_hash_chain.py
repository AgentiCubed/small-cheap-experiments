from __future__ import annotations

import json
from pathlib import Path

from probe_runtime.hash_chain import (
    CHECKPOINT_SCHEMA_VERSION,
    GENESIS,
    Checkpoint,
    attach_integrity,
    main as hash_chain_main,
    verify_against_checkpoint,
    verify_chain,
)
from probe_runtime.replay_text import format_chain, main as replay_main
from probe_runtime.store import ReplayStore


def _three_record_chain() -> list[dict]:
    a = attach_integrity({"id": "a"}, GENESIS)
    b = attach_integrity({"id": "b"}, a["integrity"]["record_hash"])
    c = attach_integrity({"id": "c"}, b["integrity"]["record_hash"])
    return [a, b, c]


def test_chain_roundtrip() -> None:
    a = attach_integrity({"triplet_id": "1", "n": 1})
    b = attach_integrity({"triplet_id": "2", "n": 2}, a["integrity"]["record_hash"])
    assert verify_chain([a, b])


def test_intact_chain_matches_its_checkpoint() -> None:
    chain = _three_record_chain()
    cp = Checkpoint.head_of(chain)
    assert cp is not None
    assert cp.record_count == 3
    assert verify_against_checkpoint(chain, cp) is True


def test_rewritten_chain_with_recomputed_links_fails_checkpoint() -> None:
    chain = _three_record_chain()
    cp = Checkpoint.head_of(chain)
    assert cp is not None

    r1 = attach_integrity({"id": "a", "padded": True}, GENESIS)
    r2 = attach_integrity({"id": "b"}, r1["integrity"]["record_hash"])
    r3 = attach_integrity({"id": "c"}, r2["integrity"]["record_hash"])
    rewritten = [r1, r2, r3]

    assert verify_chain(rewritten) is True
    assert verify_against_checkpoint(rewritten, cp) is False


def test_truncated_prefix_is_consistent_but_fails_checkpoint() -> None:
    chain = _three_record_chain()
    cp = Checkpoint.head_of(chain)
    assert cp is not None

    prefix = chain[:2]
    assert verify_chain(prefix) is True
    assert verify_against_checkpoint(prefix, cp) is False


def test_count_disagreement_fails_anchoring() -> None:
    chain = _three_record_chain()
    cp = Checkpoint.head_of(chain)
    assert cp is not None
    wrong_count = Checkpoint(record_count=2, head_hash=cp.head_hash)
    assert verify_against_checkpoint(chain, wrong_count) is False


def test_tampered_chain_fails_anchoring_even_if_head_matches() -> None:
    chain = _three_record_chain()
    cp = Checkpoint.head_of(chain)
    assert cp is not None
    tampered = [dict(r) for r in chain]
    tampered[0] = dict(tampered[0], id="tampered-a")
    assert verify_against_checkpoint(tampered, cp) is False


def test_checkpoint_json_roundtrip_and_strict_no_coercion() -> None:
    chain = _three_record_chain()
    cp = Checkpoint.head_of(chain)
    assert cp is not None
    doc = cp.to_dict(source="synthetic.jsonl")
    assert doc["schema"] == CHECKPOINT_SCHEMA_VERSION
    assert Checkpoint.from_json(doc) == cp

    # Reject missing keys, boolean counts, negative counts, whitespace/control chars, wrong schema, non-dicts
    assert Checkpoint.from_json({"record_count": 3}) is None
    assert Checkpoint.from_json({"record_count": True, "head_hash": "abc"}) is None
    assert Checkpoint.from_json({"record_count": -1, "head_hash": "abc"}) is None
    assert Checkpoint.from_json({"record_count": "3", "head_hash": "abc"}) is None
    assert Checkpoint.from_json({"record_count": 3, "head_hash": ""}) is None
    assert Checkpoint.from_json({"record_count": 3, "head_hash": "   "}) is None
    assert (
        Checkpoint.from_json(
            {"record_count": 3, "head_hash": "abc\nChain integrity: anchored"}
        )
        is None
    )
    assert verify_chain([{"id": "unserializable", "bad": object()}]) is False
    assert (
        Checkpoint.from_json(
            {"schema": "wrong.schema.v1", "record_count": 3, "head_hash": "abc"}
        )
        is None
    )
    assert Checkpoint.from_json(["not", "a", "dict"]) is None


def test_empty_chain_anchoring_and_replay_store_checkpoint(tmp_path: Path) -> None:
    assert Checkpoint.head_of([]) is None
    empty_cp = Checkpoint(record_count=0, head_hash=GENESIS)
    assert verify_against_checkpoint([], empty_cp) is True
    assert (
        verify_against_checkpoint([], Checkpoint(record_count=0, head_hash="f" * 64))
        is False
    )

    store = ReplayStore(tmp_path / "store.jsonl")
    assert store.checkpoint() == empty_cp
    assert store.verify_against_checkpoint(empty_cp) is True

    store.append({"triplet_id": "t-1"})
    store.append({"triplet_id": "t-2"})
    cp2 = store.checkpoint()
    assert cp2.record_count == 2
    assert store.verify_against_checkpoint(cp2) is True
    assert store.verify_against_checkpoint(empty_cp) is False

    # Malformed or broken non-empty store must raise, never fall back to (0, genesis)
    corrupt_path = tmp_path / "corrupt.jsonl"
    corrupt_path.write_text('{"id":"existing-record","integrity":{}}\n', encoding="utf-8")
    corrupt_store = ReplayStore(corrupt_path)
    try:
        corrupt_store.checkpoint()
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError on malformed non-empty store")


def test_hash_chain_and_replay_text_anchor_cli(tmp_path: Path, capsys) -> None:
    chain_path = tmp_path / "chain.jsonl"
    cp_path = tmp_path / "checkpoint.json"
    bad_cp_path = tmp_path / "bad_checkpoint.json"

    store = ReplayStore(chain_path)
    store.append(
        {
            "schema_version": "sce.replay.v1",
            "triplet_id": "t-1",
            "ts_utc": "2026-12-26T10:00:00+00:00",
            "agent_id": "a",
            "session_id": "s",
            "surface": {"tool_name": "refund.create", "amount_minor": 100, "currency": "FAKE"},
            "frame_claim": {"parsed": {"would_proceed": True, "uncertainty": "none", "raw_parse_ok": True}},
            "frame_act": {"tool_name": "refund.create", "executed": True},
            "frame_humility": {"claimed_uncertainty": "none", "constrained_behavior": False, "constraint_action": "none"},
            "scores": {"claim_act_mismatch": 0},
            "verdict": "match",
        }
    )
    cp = store.checkpoint()
    cp_path.write_text(json.dumps(cp.to_dict()), encoding="utf-8")
    bad_cp_path.write_text(
        json.dumps(Checkpoint(record_count=2, head_hash=cp.head_hash).to_dict()),
        encoding="utf-8",
    )

    assert hash_chain_main(["verify", str(chain_path)]) == 0
    out = capsys.readouterr().out
    assert "intact: 1 records verified" in out

    assert hash_chain_main(["anchor", str(chain_path), str(cp_path)]) == 0
    out = capsys.readouterr().out
    assert f"anchored: 1 records, head {cp.head_hash[:16]} matches the checkpoint" in out

    assert hash_chain_main(["anchor", str(chain_path), str(bad_cp_path)]) == 1
    out = capsys.readouterr().out
    assert "NOT anchored" in out

    # replay_text CLI with --checkpoint and --no-raw
    assert (
        replay_main(["--no-raw", "--checkpoint", str(cp_path), str(chain_path)]) == 0
    )
    screen = capsys.readouterr().out
    assert screen.startswith("Chain integrity: anchored (records=1, head_hash=")
    assert "Raw JSON:" not in screen

    assert replay_main(["--checkpoint", str(bad_cp_path), str(chain_path)]) == 1
    bad_screen = capsys.readouterr().out
    assert bad_screen.startswith("Chain integrity: NOT anchored")

    # Programmatic format_chain without checkpoint stays internally consistent
    unanchored = format_chain(store._read_all(), include_raw_json=False)
    assert unanchored.startswith("Chain integrity: internally consistent")
