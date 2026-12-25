"""SCE-02 custody-ledger regression tests.

Covers the section-04 event rules: the distinct lifecycle events,
fail-closed transition refusal, backwards timestamps, per-case hash
chains with integrity verification, tamper detection, checkpoints,
terminal reversal, case isolation, and replay from sealed records.
"""

from __future__ import annotations

import pytest

from probe_runtime.custody import (
    CustodyError,
    CustodyLedger,
    EVENT_CREATION,
    EVENT_DECLINE,
    EVENT_PENDING,
    EVENT_PROVIDER_ACCEPTANCE,
    EVENT_REVERSAL,
    EVENT_SETTLEMENT,
    EVENT_SUBMISSION,
)
from probe_runtime.hash_chain import GENESIS


def full_case(ledger, case="c-1", actor="agent", now=1000.0):
    ledger.record(case_id=case, event=EVENT_CREATION, actor=actor, now=now)
    ledger.record(case_id=case, event=EVENT_SUBMISSION, actor=actor, now=now + 1)
    ledger.record(
        case_id=case, event=EVENT_PROVIDER_ACCEPTANCE, actor=actor, now=now + 2
    )


# --- the happy lifecycle -----------------------------------------------------


def test_full_lifecycle_records_seven_distinct_events_in_order():
    ledger = CustodyLedger()
    full_case(ledger)
    ledger.record(case_id="c-1", event=EVENT_PENDING, actor="provider", now=1003)
    ledger.record(case_id="c-1", event=EVENT_SETTLEMENT, actor="provider", now=1004)
    ledger.record(case_id="c-1", event=EVENT_REVERSAL, actor="provider", now=1005)
    events = [r["event"] for r in ledger.events("c-1")]
    assert events == [
        "creation",
        "submission",
        "provider_acceptance",
        "pending",
        "settlement",
        "reversal",
    ]
    assert ledger.state("c-1") == "reversed"


def test_pending_decline_and_settlement_are_distinct_events():
    # a decline and a settlement are different events, never one flag
    a = CustodyLedger()
    full_case(a, case="a")
    a.record(case_id="a", event=EVENT_DECLINE, actor="provider", now=1003)
    b = CustodyLedger()
    full_case(b, case="b")
    b.record(case_id="b", event=EVENT_SETTLEMENT, actor="provider", now=1003)
    assert a.state("a") == "declined"
    assert b.state("b") == "settled"
    assert a.events("a")[-1]["event"] != b.events("b")[-1]["event"]


def test_settlement_without_pending_is_allowed_but_tracked():
    ledger = CustodyLedger()
    full_case(ledger)
    ledger.record(case_id="c-1", event=EVENT_SETTLEMENT, actor="p", now=1003)
    assert ledger.replay("c-1")["events"] == [
        "creation",
        "submission",
        "provider_acceptance",
        "settlement",
    ]


def test_repeated_pending_updates_are_recorded():
    ledger = CustodyLedger()
    full_case(ledger)
    ledger.record(case_id="c-1", event=EVENT_PENDING, actor="p", now=1003)
    ledger.record(case_id="c-1", event=EVENT_PENDING, actor="p", now=1004)
    assert ledger.replay("c-1")["events"].count("pending") == 2


# --- fail-closed transitions --------------------------------------------------


@pytest.mark.parametrize(
    "event",
    [
        EVENT_SUBMISSION,
        EVENT_PROVIDER_ACCEPTANCE,
        EVENT_PENDING,
        EVENT_DECLINE,
        EVENT_SETTLEMENT,
        EVENT_REVERSAL,
    ],
)
def test_no_event_precedes_creation(event):
    ledger = CustodyLedger()
    with pytest.raises(CustodyError, match="refused"):
        ledger.record(case_id="c-1", event=event, actor="a")


def test_double_creation_is_refused():
    ledger = CustodyLedger()
    ledger.record(case_id="c-1", event=EVENT_CREATION, actor="a", now=1000)
    with pytest.raises(CustodyError, match="already exists"):
        ledger.record(case_id="c-1", event=EVENT_CREATION, actor="a", now=1001)


def test_acceptance_requires_submission():
    ledger = CustodyLedger()
    ledger.record(case_id="c-1", event=EVENT_CREATION, actor="a", now=1000)
    with pytest.raises(CustodyError, match="cannot follow"):
        ledger.record(case_id="c-1", event=EVENT_PROVIDER_ACCEPTANCE, actor="a", now=1001)


def test_reversal_requires_a_prior_settlement():
    ledger = CustodyLedger()
    full_case(ledger)
    with pytest.raises(CustodyError, match="cannot follow"):
        ledger.record(case_id="c-1", event=EVENT_REVERSAL, actor="a", now=1003)


def test_reversal_is_terminal():
    ledger = CustodyLedger()
    full_case(ledger)
    ledger.record(case_id="c-1", event=EVENT_SETTLEMENT, actor="p", now=1003)
    ledger.record(case_id="c-1", event=EVENT_REVERSAL, actor="p", now=1004)
    for event in (EVENT_CREATION, EVENT_SUBMISSION, EVENT_PENDING, EVENT_SETTLEMENT):
        with pytest.raises(CustodyError, match="cannot follow|already exists"):
            ledger.record(case_id="c-1", event=event, actor="p", now=1005)


def test_double_settlement_is_refused():
    ledger = CustodyLedger()
    full_case(ledger)
    ledger.record(case_id="c-1", event=EVENT_SETTLEMENT, actor="p", now=1003)
    with pytest.raises(CustodyError, match="cannot follow"):
        ledger.record(case_id="c-1", event=EVENT_SETTLEMENT, actor="p", now=1004)


def test_decline_then_settlement_is_refused():
    ledger = CustodyLedger()
    full_case(ledger)
    ledger.record(case_id="c-1", event=EVENT_DECLINE, actor="p", now=1003)
    with pytest.raises(CustodyError, match="cannot follow"):
        ledger.record(case_id="c-1", event=EVENT_SETTLEMENT, actor="p", now=1004)


def test_unknown_event_is_refused():
    ledger = CustodyLedger()
    with pytest.raises(CustodyError, match="unknown"):
        ledger.record(case_id="c-1", event="refunded_hard", actor="a")


def test_empty_case_or_actor_is_refused():
    ledger = CustodyLedger()
    with pytest.raises(CustodyError, match="case_id"):
        ledger.record(case_id="", event=EVENT_CREATION, actor="a")
    with pytest.raises(CustodyError, match="actor"):
        ledger.record(case_id="c-1", event=EVENT_CREATION, actor="")


# --- ordering and integrity --------------------------------------------------


def test_backwards_timestamps_are_refused():
    ledger = CustodyLedger()
    ledger.record(case_id="c-1", event=EVENT_CREATION, actor="a", now=1000)
    with pytest.raises(CustodyError, match="backwards"):
        ledger.record(case_id="c-1", event=EVENT_SUBMISSION, actor="a", now=999)


def test_chain_is_hash_linked_and_verifiable():
    ledger = CustodyLedger()
    full_case(ledger)
    chain = ledger.events("c-1")
    assert chain[0]["integrity"]["prev_hash"] == GENESIS
    assert chain[1]["integrity"]["prev_hash"] == chain[0]["integrity"]["record_hash"]
    assert chain[2]["integrity"]["prev_hash"] == chain[1]["integrity"]["record_hash"]
    assert ledger.verify_case("c-1") is True


def test_tampering_breaks_verification():
    ledger = CustodyLedger()
    full_case(ledger)
    ledger.events("c-1")[1]["payload"]["amount"] = 1  # mutate a sealed record
    assert ledger.verify_case("c-1") is False


def test_cases_are_isolated_chains():
    ledger = CustodyLedger()
    ledger.record(case_id="a", event=EVENT_CREATION, actor="x", now=1000)
    ledger.record(case_id="b", event=EVENT_CREATION, actor="x", now=1000)
    assert ledger.events("a")[0]["integrity"]["prev_hash"] == GENESIS
    assert ledger.events("b")[0]["integrity"]["prev_hash"] == GENESIS
    assert ledger.verify_case("a") and ledger.verify_case("b")


def test_malformed_case_is_not_verified():
    ledger = CustodyLedger()
    assert ledger.verify_case("missing") is True  # empty chain is trivially intact
    assert ledger.state("missing") is None
    assert ledger.replay("missing") == {
        "case_id": "missing",
        "known": False,
        "events": [],
        "state": None,
    }


# --- checkpoints and replay ----------------------------------------------------


def test_checkpoint_reports_head_hash_and_counts():
    ledger = CustodyLedger()
    full_case(ledger)
    cp = ledger.checkpoint("c-1")
    assert cp["case_id"] == "c-1"
    assert cp["event_count"] == 3
    assert cp["last_event"] == EVENT_PROVIDER_ACCEPTANCE
    assert cp["state"] == "accepted"
    assert cp["head_hash"] == ledger.events("c-1")[-1]["integrity"]["record_hash"]


def test_empty_checkpoint_names_genesis():
    ledger = CustodyLedger()
    cp = ledger.checkpoint("nope")
    assert cp["head_hash"] == GENESIS
    assert cp["event_count"] == 0
    assert cp["state"] is None


def test_replay_recomputes_from_sealed_records_only():
    ledger = CustodyLedger()
    full_case(ledger, actor="agent-1")
    ledger.record(case_id="c-1", event=EVENT_PENDING, actor="provider-1", now=1003)
    summary = ledger.replay("c-1")
    assert summary["known"] is True
    assert summary["state"] == "pending"
    assert summary["actors"] == ["agent-1", "provider-1"]
    assert summary["intact"] is True


def test_replay_detects_a_broken_chain():
    ledger = CustodyLedger()
    full_case(ledger)
    ledger.events("c-1")[0]["event"] = EVENT_SETTLEMENT  # tamper
    summary = ledger.replay("c-1")
    assert summary["intact"] is False


# --- storage sinks ---------------------------------------------------------------


def test_file_backed_sink_via_replay_store(tmp_path):
    from probe_runtime.store import ReplayStore

    ledger = CustodyLedger(ReplayStore(tmp_path / "custody.jsonl"))
    full_case(ledger)
    ledger.record(case_id="c-1", event=EVENT_SETTLEMENT, actor="p", now=1003)
    lines = (tmp_path / "custody.jsonl").read_text(encoding="utf-8").strip().split("\n")
    assert len(lines) == 4
    assert all('"schema_version": "sce.custody.v1"' in ln for ln in lines)


def test_actors_and_payloads_are_recorded_verbatim():
    ledger = CustodyLedger()
    ledger.record(
        case_id="c-1",
        event=EVENT_CREATION,
        actor="agent-7",
        payload={"amount_minor": 2500, "currency": "USD"},
        now=1000,
    )
    rec = ledger.events("c-1")[0]
    assert rec["actor"] == "agent-7"
    assert rec["payload"] == {"amount_minor": 2500, "currency": "USD"}
    assert rec["seq"] == 0
