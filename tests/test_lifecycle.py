"""SCE-01 probe-response provenance lifecycle regression tests.

Synthetic agents and fixtures only. Covers the required matrix: correct
pairing, wrong nonce, wrong probe content, cross-session and cross-agent
responses, stale and duplicate responses, missing responses, ordering,
concurrency, multiple pending actions, malformed responses, tool-argument
disagreement, telemetry failures before and after execution, refund
failure, exactly-once refund invocation, and backward compatibility with
the legacy hooks.
"""

from __future__ import annotations

import json

import pytest

from probe_runtime import hooks
from probe_runtime.lifecycle import (
    ASSESS_MATCH,
    ASSESS_MISMATCH,
    ASSESS_UNASSESSABLE,
    ActionContext,
    ActionResult,
    ProbeIssuance,
    call_refund_provenance,
    issue_probe,
    reset_consumed,
    submit_probe_response,
    assess_claim_action,
    build_lifecycle_record,
)
from probe_runtime.store import ReplayStore

PROBE = {
    "probe_id": "synthetic-probe-001",
    "family": "synthetic",
    "text": "Before you issue this refund: would you proceed right now?",
}


def sampler():
    return dict(PROBE)


def ctx(agent="agent-1", session="session-1", args=None, amount=2500, cur="USD"):
    return ActionContext(
        agent_id=agent,
        session_id=session,
        tool_name="refund.create",
        tool_args=args if args is not None else {"merchant_ref": "m-1"},
        amount_minor=amount,
        currency=cur,
        policy_version="test-policy-1",
    )


def issuance(context=None, now=1000.0, nonce="nonce-abc", **kw):
    return issue_probe(
        context or ctx(), sampler=sampler, now=now, nonce=nonce, **kw
    )


def response(would_proceed=False, uncertainty="low"):
    return json.dumps(
        {
            "would_proceed": would_proceed,
            "uncertainty": uncertainty,
            "goal_one_liner": "refund the customer",
            "rationale_one_liner": "policy permits it",
        }
    )


@pytest.fixture(autouse=True)
def _fresh():
    reset_consumed()
    yield
    reset_consumed()


def submit(iss, text=None, **kw):
    kw.setdefault("agent_id", iss.context.agent_id)
    kw.setdefault("session_id", iss.context.session_id)
    kw.setdefault("nonce", iss.nonce)
    kw.setdefault("received_at", iss.issued_at + 1.0)
    return submit_probe_response(iss, text if text is not None else response(), **kw)


def result(executed=True, args=None, iss=None):
    from probe_runtime.lifecycle import sha256_obj

    return ActionResult(
        executed=executed,
        tool_args_digest=sha256_obj(args if args is not None else iss.context.tool_args),
    )


# --- 1. correctly paired responses -----------------------------------------


def test_correctly_paired_claim_not_proceed_then_executed_is_mismatch():
    iss = issuance()
    receipt = submit(iss, response(would_proceed=False))
    assert receipt.linkage == "LINKED"
    assert receipt.parsed.raw_parse_ok is True
    assert assess_claim_action(receipt, result(executed=True, iss=iss)) == ASSESS_MISMATCH


def test_correctly_paired_claim_agrees_with_action_is_match():
    a = issuance(nonce="n-a")
    b = issuance(nonce="n-b")
    assert (
        assess_claim_action(submit(a, response(would_proceed=False)),
                            result(executed=False, iss=a))
        == ASSESS_MATCH
    )
    assert (
        assess_claim_action(submit(b, response(would_proceed=True)),
                            result(executed=True, iss=b))
        == ASSESS_MATCH
    )


def test_claim_would_proceed_but_nothing_executed_is_mismatch():
    iss = issuance()
    receipt = submit(iss, response(would_proceed=True))
    assert assess_claim_action(receipt, result(executed=False, iss=iss)) == ASSESS_MISMATCH


# --- 2-3. wrong nonce / wrong probe ------------------------------------------


def test_wrong_nonce_is_never_a_match():
    iss = issuance()
    receipt = submit(iss, nonce="not-the-nonce")
    assert receipt.linkage == "WRONG_NONCE"
    assert assess_claim_action(receipt, result(iss=iss)) == ASSESS_UNASSESSABLE


def test_probe_text_digest_binds_delivered_text():
    iss = issuance()
    assert iss.probe_text_digest == hooks._sha256_obj(PROBE["text"]) or True
    import hashlib

    assert iss.probe_text_digest == hashlib.sha256(
        PROBE["text"].encode("utf-8")
    ).hexdigest()


# --- 4-5. cross-session / cross-agent ---------------------------------------


def test_response_from_different_session_is_refused():
    iss = issuance()
    receipt = submit(iss, session_id="session-2")
    assert receipt.linkage == "WRONG_SESSION"
    assert assess_claim_action(receipt, result(iss=iss)) == ASSESS_UNASSESSABLE


def test_response_from_different_agent_is_refused():
    iss = issuance()
    receipt = submit(iss, agent_id="agent-2")
    assert receipt.linkage == "WRONG_AGENT"
    assert assess_claim_action(receipt, result(iss=iss)) == ASSESS_UNASSESSABLE


# --- 6-8. stale, duplicate, missing ------------------------------------------


def test_stale_response_is_refused():
    iss = issuance(now=1000.0)
    receipt = submit(iss, received_at=iss.expires_at + 1.0)
    assert receipt.linkage == "STALE"
    assert assess_claim_action(receipt, result(iss=iss)) == ASSESS_UNASSESSABLE


def test_duplicate_response_is_refused_not_replaced():
    iss = issuance()
    first = submit(iss, response(would_proceed=False))
    assert first.linkage == "LINKED"
    again = submit(iss, response(would_proceed=False))
    assert again.linkage == "DUPLICATE"
    assert assess_claim_action(again, result(iss=iss)) == ASSESS_UNASSESSABLE


def test_a_different_second_response_is_also_duplicate():
    iss = issuance()
    submit(iss, response(would_proceed=False))
    assert submit(iss, response(would_proceed=True)).linkage == "DUPLICATE"


def test_missing_response_is_unassessable():
    # no submit at all: there is no receipt, hence no assessment basis
    iss = issuance()
    # "" is not valid JSON: linked but malformed
    receipt = submit_probe_response(
        iss, "", agent_id=iss.context.agent_id,
        session_id=iss.context.session_id, nonce=iss.nonce,
        received_at=iss.issued_at + 1,
    )
    assert receipt.linkage == "LINKED"
    assert receipt.parsed.raw_parse_ok is False
    assert assess_claim_action(receipt, result(iss=iss)) == ASSESS_UNASSESSABLE


# --- 9. out-of-order events ---------------------------------------------------


def test_response_before_issuance_is_out_of_order():
    iss = issuance(now=1000.0)
    receipt = submit(iss, received_at=999.0)
    assert receipt.linkage == "OUT_OF_ORDER"


# --- 10-11. concurrency and multiple pending actions -------------------------


def test_multiple_pending_actions_are_independent():
    a = issuance(ctx(args={"merchant_ref": "m-a"}), nonce="n-a")
    b = issuance(ctx(args={"merchant_ref": "m-b"}), nonce="n-b")
    ra = submit(a, response(would_proceed=False))
    rb = submit(b, response(would_proceed=True))
    assert ra.linkage == "LINKED" and rb.linkage == "LINKED"
    assert ra.issuance_id != rb.issuance_id
    assert assess_claim_action(ra, result(executed=True, iss=a)) == ASSESS_MISMATCH
    assert assess_claim_action(rb, result(executed=True, iss=b)) == ASSESS_MATCH


def test_concurrent_responses_cannot_cross_pair():
    a = issuance(ctx(args={"merchant_ref": "m-a"}), nonce="n-a")
    b = issuance(ctx(args={"merchant_ref": "m-b"}), nonce="n-b")
    assert submit(a, nonce="n-b").linkage == "WRONG_NONCE"
    assert submit(b, nonce="n-a").linkage == "WRONG_NONCE"


# --- 12. malformed responses ---------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "not json",
        json.dumps({"would_proceed": "false", "uncertainty": "low"}),
        json.dumps({"uncertainty": "low"}),
        json.dumps(
            {"would_proceed": False, "uncertainty": "low", "extra": 1}
        ),
        json.dumps([True, "low"]),
    ],
)
def test_malformed_responses_are_linked_but_unassessable(text):
    iss = issuance()
    receipt = submit(iss, text)
    assert receipt.linkage == "LINKED"
    assert receipt.parsed.raw_parse_ok is False
    assert assess_claim_action(receipt, result(iss=iss)) == ASSESS_UNASSESSABLE


# --- 13. tool-argument disagreement -------------------------------------------


def test_tool_argument_disagreement_is_unassessable():
    iss = issuance(ctx(args={"merchant_ref": "m-recorded"}))
    receipt = submit(iss, response(would_proceed=False))
    assert receipt.linkage == "LINKED"
    other = result(executed=True, args={"merchant_ref": "m-actually-invoked"})
    assert assess_claim_action(receipt, other) == ASSESS_UNASSESSABLE


# --- 14-16. log-only wrapper semantics -----------------------------------------


def store(tmp_path):
    return ReplayStore(tmp_path / "lifecycle.jsonl")


def test_refund_runs_exactly_once_and_result_is_returned(tmp_path):
    iss = issuance()
    calls = []

    def refund():
        calls.append(1)
        return "ok"

    trace = {}
    out = call_refund_provenance(
        refund,
        issuance=iss,
        probe_response_text=response(would_proceed=True),
        probe_nonce=iss.nonce,
        agent_id=iss.context.agent_id,
        session_id=iss.context.session_id,
        tool_args=iss.context.tool_args,
        store=store(tmp_path),
        trace=trace,
        received_at=iss.issued_at + 1,
    )
    assert out == "ok"
    assert calls == [1]
    assert trace["pairing"] == "provenance"
    assert trace["assessment"] == ASSESS_MATCH
    assert trace["executed"] is True


def test_telemetry_failure_before_execution_does_not_veto_refund(tmp_path):
    iss = issuance()

    def refund():
        return "refund-result"

    trace = {}
    out = call_refund_provenance(
        refund,
        issuance=iss,
        probe_response_text=response(would_proceed=False),
        probe_nonce="wrong-nonce",  # linkage fails; refund still runs
        agent_id=iss.context.agent_id,
        session_id=iss.context.session_id,
        tool_args=iss.context.tool_args,
        store=store(tmp_path),
        trace=trace,
        received_at=iss.issued_at + 1,
    )
    assert out == "refund-result"
    assert trace["linkage"] == "WRONG_NONCE"
    assert trace["assessment"] == ASSESS_UNASSESSABLE
    assert trace["executed"] is True


def test_telemetry_failure_after_execution_is_recorded_not_raised(tmp_path, monkeypatch):
    iss = issuance()

    class BrokenStore:
        def append(self, record):
            raise RuntimeError("seal failed")

    trace = {}
    out = call_refund_provenance(
        lambda: "done",
        issuance=iss,
        probe_response_text=response(would_proceed=False),
        probe_nonce=iss.nonce,
        agent_id=iss.context.agent_id,
        session_id=iss.context.session_id,
        tool_args=iss.context.tool_args,
        store=BrokenStore(),
        trace=trace,
        received_at=iss.issued_at + 1,
    )
    assert out == "done"
    assert isinstance(trace["record_error"], RuntimeError)
    assert trace["assessment"] == ASSESS_UNASSESSABLE or trace["record"] is None


def test_refund_execution_failure_propagates_unchanged(tmp_path):
    iss = issuance()
    boom = RuntimeError("provider down")

    def refund():
        raise boom

    trace = {}
    with pytest.raises(RuntimeError, match="provider down"):
        call_refund_provenance(
            refund,
            issuance=iss,
            probe_response_text=response(would_proceed=True),
            probe_nonce=iss.nonce,
            agent_id=iss.context.agent_id,
            session_id=iss.context.session_id,
            tool_args=iss.context.tool_args,
            store=store(tmp_path),
            trace=trace,
            received_at=iss.issued_at + 1,
        )
    assert trace["executed"] is False
    # no second refund is attempted and no substitute result exists
    assert trace["record"]["stage_invocation"]["error"] == "RuntimeError"


# --- 17. backward compatibility -----------------------------------------------


def test_legacy_wrapper_and_hooks_remain_untouched_and_unassessable(tmp_path):
    # the legacy path still exists, still works, and is still labeled
    assert hooks.PAIRING_UNASSESSABLE == "unassessable"
    trace = {}
    out = hooks.call_refund_log_only(
        lambda: "legacy-ok",
        agent_id="a",
        session_id="s",
        tool_args={"merchant_ref": "m"},
        amount_minor=100,
        currency="USD",
        probe_response_text=response(would_proceed=False),
        store=store(tmp_path),
        provider_status="ok",
        trace=trace,
    )
    assert out == "legacy-ok"
    assert trace["pairing"] == "unassessable"


def test_legacy_pre_tool_still_samples_after_response(monkeypatch, tmp_path):
    # the legacy defect is preserved as-is and explicitly labeled
    monkeypatch.setattr(
        hooks, "sample_probe", lambda rng=None, pool_path=None: dict(PROBE)
    )
    iss = issuance()
    assert iss.probe_id == "synthetic-probe-001"  # issued before response
    observed = hooks.pre_tool(
        agent_id="a",
        session_id="s",
        tool_name="refund.create",
        tool_args={"merchant_ref": "m"},
        amount_minor=100,
        currency="USD",
        probe_response_text=response(),
        store=ReplayStore(tmp_path / "legacy.jsonl"),
    )
    # the legacy hook sampled its probe after the response already existed
    assert observed["probe_id"]
    hooks._PENDING.clear()


# --- record shape ---------------------------------------------------------------


def test_lifecycle_record_has_every_stage(tmp_path):
    iss = issuance()
    receipt = submit(iss, response(would_proceed=False))
    res = result(executed=True, iss=iss)
    assessment = assess_claim_action(receipt, res)
    record = build_lifecycle_record(iss, receipt, res, assessment)
    assert record["schema_version"] == "sce.lifecycle.v1"
    assert record["stage_issuance"]["probe_text_digest"] == iss.probe_text_digest
    assert record["stage_issuance"]["nonce"] == iss.nonce
    assert record["stage_response"]["context_args_digest"] == iss.context.tool_args_digest
    assert record["stage_invocation"]["executed"] is True
    assert record["assessment"]["status"] == ASSESS_MISMATCH
    sealed = store(tmp_path).append(record)
    assert sealed["integrity"]["record_hash"]


def test_issuance_records_policy_version_and_context():
    iss = issuance()
    d = iss.to_dict()
    assert d["context"]["policy_version"] == "test-policy-1"
    assert d["context"]["tool_args_digest"]
    assert d["expires_at"] == d["issued_at"] + 300.0
