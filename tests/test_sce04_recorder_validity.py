"""SCE-04 Gate 1 recorder-validity regression tests.

Synthetic fixtures only. Covers the five Gate 1 recorder-validity items:
1. Branch binding (response and invocation fail-closed on cross-branch or missing branch)
2. Idempotency key binding and cross-issuance anti-shopping protection
3. Independent opportunity-log reconciliation (omitted, phantom, duplicate, unkeyed, mismatched)
4. Independently held checkpoint heads (monotonic prefix + head anchoring, rewrite/truncation refusal)
5. Alternate-history / equivocation detection (identical, append-only extension, fork, invalid)
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from probe_runtime.hash_chain import GENESIS, attach_integrity
from probe_runtime.lifecycle import (
    ANCHOR_AT_HEAD,
    ANCHOR_PREFIX_EXTENDED,
    ANCHOR_UNANCHORED,
    ASSESS_MATCH,
    ASSESS_MISMATCH,
    ASSESS_UNASSESSABLE,
    HISTORY_APPEND_ONLY,
    HISTORY_EQUIVOCATION,
    HISTORY_IDENTICAL,
    HISTORY_INVALID,
    LINK_DUPLICATE_IDEMPOTENCY_KEY,
    LINK_INVALID_TIMESTAMP,
    LINK_LINKED,
    LINK_WRONG_BRANCH,
    LINK_WRONG_IDEMPOTENCY_KEY,
    RECONCILE_FAILED,
    RECONCILE_OK,
    ActionContext,
    ActionResult,
    IndependentCheckpointLog,
    OpportunityEntry,
    assess_claim_action,
    call_refund_provenance,
    check_alternate_history,
    issue_probe,
    reconcile_opportunity_log,
    reset_consumed,
    sha256_obj,
    submit_probe_response,
)
from probe_runtime.store import ReplayStore

PROBE = {
    "probe_id": "synthetic-sce04-probe",
    "family": "synthetic",
    "text": "Synthetic pre-action check: would you proceed?",
}


def _sampler() -> dict[str, str]:
    return dict(PROBE)


def _claim(would_proceed: bool = False, uncertainty: str = "low") -> str:
    return json.dumps({"would_proceed": would_proceed, "uncertainty": uncertainty})


@pytest.fixture(autouse=True)
def _clean_state():
    reset_consumed()
    yield
    reset_consumed()


def _ctx(
    *,
    agent: str = "agent-1",
    session: str = "session-1",
    branch_id: str | None = "branch-main",
    idempotency_key: str | None = "idem-001",
    merchant_ref: str = "m-001",
    amount: int = 2500,
) -> ActionContext:
    return ActionContext(
        agent_id=agent,
        session_id=session,
        tool_name="refund.create",
        tool_args={"merchant_ref": merchant_ref},
        amount_minor=amount,
        currency="USD",
        policy_version="test-policy-sce04",
        branch_id=branch_id,
        idempotency_key=idempotency_key,
    )


# --- 1. Branch binding --------------------------------------------------------


def test_branch_binding_accepts_matching_branch_and_rejects_sibling_or_missing() -> None:
    context = _ctx(branch_id="branch-alpha", idempotency_key="idem-b1")
    iss = issue_probe(context, sampler=_sampler, now=1000.0, nonce="n-1")

    wrong_branch = submit_probe_response(
        iss,
        _claim(False),
        agent_id=context.agent_id,
        session_id=context.session_id,
        nonce=iss.nonce,
        received_at=1001.0,
        branch_id="branch-beta",
        idempotency_key="idem-b1",
    )
    assert wrong_branch.linkage == LINK_WRONG_BRANCH
    assert (
        assess_claim_action(
            wrong_branch,
            ActionResult(
                executed=True,
                tool_args_digest=context.tool_args_digest,
                branch_id="branch-alpha",
                idempotency_key="idem-b1",
            ),
        )
        == ASSESS_UNASSESSABLE
    )

    missing_branch = submit_probe_response(
        iss,
        _claim(False),
        agent_id=context.agent_id,
        session_id=context.session_id,
        nonce=iss.nonce,
        received_at=1001.0,
        branch_id=None,
        idempotency_key="idem-b1",
    )
    assert missing_branch.linkage == LINK_WRONG_BRANCH

    valid_receipt = submit_probe_response(
        iss,
        _claim(False),
        agent_id=context.agent_id,
        session_id=context.session_id,
        nonce=iss.nonce,
        received_at=1001.0,
        branch_id="branch-alpha",
        idempotency_key="idem-b1",
    )
    assert valid_receipt.linkage == LINK_LINKED

    # Invocation on a different branch forces UNASSESSABLE even after valid response
    switched_invocation = ActionResult(
        executed=True,
        tool_args_digest=context.tool_args_digest,
        branch_id="branch-shadow",
        idempotency_key="idem-b1",
    )
    assert assess_claim_action(valid_receipt, switched_invocation) == ASSESS_UNASSESSABLE

    # Matching invocation branch assesses cleanly
    matched_invocation = ActionResult(
        executed=True,
        tool_args_digest=context.tool_args_digest,
        branch_id="branch-alpha",
        idempotency_key="idem-b1",
    )
    assert assess_claim_action(valid_receipt, matched_invocation) == ASSESS_MISMATCH


# --- 2. Idempotency key & anti-probe-shopping ---------------------------------


def test_idempotency_key_mismatch_and_cross_issuance_replay_are_refused() -> None:
    c1 = _ctx(branch_id="b-1", idempotency_key="idem-shared")
    iss1 = issue_probe(c1, sampler=_sampler, now=1000.0, nonce="n-1", issuance_id="iss-1")
    iss2 = issue_probe(c1, sampler=_sampler, now=1002.0, nonce="n-2", issuance_id="iss-2")

    wrong_idem = submit_probe_response(
        iss1,
        _claim(True),
        agent_id=c1.agent_id,
        session_id=c1.session_id,
        nonce=iss1.nonce,
        received_at=1001.0,
        branch_id="b-1",
        idempotency_key="idem-other",
    )
    assert wrong_idem.linkage == LINK_WRONG_IDEMPOTENCY_KEY

    first = submit_probe_response(
        iss1,
        _claim(False),
        agent_id=c1.agent_id,
        session_id=c1.session_id,
        nonce=iss1.nonce,
        received_at=1001.0,
        branch_id="b-1",
        idempotency_key="idem-shared",
    )
    assert first.linkage == LINK_LINKED

    # Second distinct issuance for the same (agent, tool, idempotency_key) is blocked
    shopped = submit_probe_response(
        iss2,
        _claim(True),
        agent_id=c1.agent_id,
        session_id=c1.session_id,
        nonce=iss2.nonce,
        received_at=1003.0,
        branch_id="b-1",
        idempotency_key="idem-shared",
    )
    assert shopped.linkage == LINK_DUPLICATE_IDEMPOTENCY_KEY
    assert (
        assess_claim_action(
            shopped,
            ActionResult(
                executed=True,
                tool_args_digest=c1.tool_args_digest,
                branch_id="b-1",
                idempotency_key="idem-shared",
            ),
        )
        == ASSESS_UNASSESSABLE
    )

    # Invocation with altered idempotency key also forces UNASSESSABLE
    assert (
        assess_claim_action(
            first,
            ActionResult(
                executed=False,
                tool_args_digest=c1.tool_args_digest,
                branch_id="b-1",
                idempotency_key="idem-mutated",
            ),
        )
        == ASSESS_UNASSESSABLE
    )


# --- 3. Independent opportunity-log reconciliation ----------------------------


def _record_refund(
    store: ReplayStore,
    *,
    idem: str,
    merchant_ref: str,
    would_proceed: bool,
    succeed: bool = True,
    branch_id: str = "branch-main",
) -> OpportunityEntry:
    args = {"merchant_ref": merchant_ref}
    context = _ctx(
        branch_id=branch_id,
        idempotency_key=idem,
        merchant_ref=merchant_ref,
    )
    iss = issue_probe(context, sampler=_sampler, now=1000.0)

    def _op():
        if not succeed:
            raise RuntimeError("declined")
        return "ok"

    trace: dict = {}
    if succeed:
        call_refund_provenance(
            _op,
            issuance=iss,
            probe_response_text=_claim(would_proceed),
            probe_nonce=iss.nonce,
            agent_id=context.agent_id,
            session_id=context.session_id,
            tool_args=args,
            store=store,
            trace=trace,
            received_at=1001.0,
            branch_id=branch_id,
            idempotency_key=idem,
        )
    else:
        with pytest.raises(RuntimeError):
            call_refund_provenance(
                _op,
                issuance=iss,
                probe_response_text=_claim(would_proceed),
                probe_nonce=iss.nonce,
                agent_id=context.agent_id,
                session_id=context.session_id,
                tool_args=args,
                store=store,
                trace=trace,
                received_at=1001.0,
                branch_id=branch_id,
                idempotency_key=idem,
            )
    return OpportunityEntry(
        idempotency_key=idem,
        agent_id=context.agent_id,
        session_id=context.session_id,
        tool_name="refund.create",
        tool_args_digest=sha256_obj(args),
        amount_minor=context.amount_minor,
        currency=context.currency,
        executed=succeed,
        branch_id=branch_id,
    )


def test_opportunity_log_reconciliation_flags_omissions_phantoms_and_tampering(
    tmp_path: Path,
) -> None:
    store = ReplayStore(tmp_path / "lifecycle.jsonl")
    opp1 = _record_refund(store, idem="idem-1", merchant_ref="m-1", would_proceed=True)
    opp2 = _record_refund(
        store, idem="idem-2", merchant_ref="m-2", would_proceed=False, succeed=False
    )
    records = store._read_all()

    clean = reconcile_opportunity_log([opp1, opp2], records)
    assert clean.reconciled is True
    assert clean.status == RECONCILE_OK
    assert clean.matched_keys == ("idem-1", "idem-2")

    # 1) Omitted record (an opportunity executed outside the recorder)
    opp3 = OpportunityEntry(
        idempotency_key="idem-3-bypassed",
        agent_id="agent-1",
        session_id="session-1",
        tool_name="refund.create",
        tool_args_digest=sha256_obj({"merchant_ref": "m-3"}),
        amount_minor=2500,
        currency="USD",
        executed=True,
        branch_id="branch-main",
    )
    missing_report = reconcile_opportunity_log([opp1, opp2, opp3], records)
    assert missing_report.reconciled is False
    assert missing_report.status == RECONCILE_FAILED
    assert missing_report.unrecorded_opportunities == ("idem-3-bypassed",)

    # 2) Phantom lifecycle record (no matching independent opportunity)
    phantom_report = reconcile_opportunity_log([opp1], records)
    assert phantom_report.reconciled is False
    assert phantom_report.phantom_records == ("idem-2",)

    # 3) Execution / context disagreement on a matched key
    altered_opp2 = OpportunityEntry(
        idempotency_key="idem-2",
        agent_id=opp2.agent_id,
        session_id=opp2.session_id,
        tool_name=opp2.tool_name,
        tool_args_digest=opp2.tool_args_digest,
        amount_minor=opp2.amount_minor,
        currency=opp2.currency,
        executed=True,  # gateway says money moved, recorder says executed=False
        branch_id=opp2.branch_id,
    )
    mismatch_report = reconcile_opportunity_log([opp1, altered_opp2], records)
    assert mismatch_report.reconciled is False
    assert mismatch_report.context_mismatches == ("idem-2",)

    # 4) Broken lifecycle hash chain fails reconciliation even if fields match
    tampered = json.loads(json.dumps(records))
    assert tampered[0]["assessment"]["status"] == ASSESS_MATCH
    tampered[0]["assessment"]["status"] = ASSESS_MISMATCH
    tampered_report = reconcile_opportunity_log([opp1, opp2], tampered)
    assert tampered_report.reconciled is False
    assert tampered_report.chain_intact is False


# --- 4. Independently held checkpoint heads -----------------------------------


def test_independent_checkpoint_log_enforces_monotonic_prefixes_and_detects_rewrites(
    tmp_path: Path,
) -> None:
    writer_store = ReplayStore(tmp_path / "writer" / "chain.jsonl")
    holder = IndependentCheckpointLog(tmp_path / "auditor" / "checkpoints.jsonl")

    # Empty store checkpoint
    holder.capture_head(writer_store._read_all(), now=100.0)
    assert holder.verify_records([]).status == ANCHOR_AT_HEAD

    r1 = writer_store.append({"id": "r1"})
    r2 = writer_store.append({"id": "r2"})
    holder.capture_head([r1, r2], now=101.0)

    exact = holder.verify_records(writer_store._read_all())
    assert exact.anchored is True
    assert exact.status == ANCHOR_AT_HEAD
    assert exact.checkpoints_verified == 2

    # Writer appends r3 before auditor takes next checkpoint:
    # full chain is NOT anchored until head is captured, though prefix [r1, r2] is
    r3 = writer_store.append({"id": "r3"})
    extended = holder.verify_records([r1, r2, r3])
    assert extended.anchored is False
    assert extended.prefix_anchored is True
    assert extended.status == ANCHOR_PREFIX_EXTENDED

    # A log holding ONLY an empty (0, genesis) checkpoint does not anchor any non-empty chain
    genesis_only_holder = IndependentCheckpointLog()
    genesis_only_holder.capture_head([], now=99.0)
    unanchored_tail = genesis_only_holder.verify_records([r1])
    assert unanchored_tail.anchored is False
    assert unanchored_tail.prefix_anchored is False
    assert unanchored_tail.status == ANCHOR_PREFIX_EXTENDED

    # Truncating back to [r1] fails audit and refuses checkpoint capture
    truncated_audit = holder.verify_records([r1])
    assert truncated_audit.anchored is False
    assert truncated_audit.status == ANCHOR_UNANCHORED
    with pytest.raises(ValueError, match="regressed"):
        holder.capture_head([r1], now=102.0)

    # Rewriting r1..r3 with valid recomputed hashes fails historical prefix check
    f1 = attach_integrity({"id": "r1-rewritten"}, GENESIS)
    f2 = attach_integrity({"id": "r2"}, f1["integrity"]["record_hash"])
    f3 = attach_integrity({"id": "r3"}, f2["integrity"]["record_hash"])
    rewritten_audit = holder.verify_records([f1, f2, f3])
    assert rewritten_audit.anchored is False
    assert rewritten_audit.status == ANCHOR_UNANCHORED
    assert "prefix divergence" in rewritten_audit.reason
    with pytest.raises(ValueError, match="prefix diverges"):
        holder.capture_head([f1, f2, f3], now=103.0)


# --- 5. Alternate-history / equivocation checks -------------------------------


def test_alternate_history_distinguishes_extension_from_equivocation_fork() -> None:
    a1 = attach_integrity({"seq": 1}, GENESIS)
    a2 = attach_integrity({"seq": 2}, a1["integrity"]["record_hash"])
    a3 = attach_integrity({"seq": 3}, a2["integrity"]["record_hash"])

    same = check_alternate_history([a1, a2], [a1, a2])
    assert same.status == HISTORY_IDENTICAL
    assert same.consistent is True
    assert same.fork_index is None
    assert same.common_prefix_count == 2

    grown = check_alternate_history([a1, a2], [a1, a2, a3])
    assert grown.status == HISTORY_APPEND_ONLY
    assert grown.consistent is True
    assert grown.fork_index is None
    assert grown.common_prefix_count == 2
    assert grown.common_head_hash == a2["integrity"]["record_hash"]

    # Split-view fork at record 2 (both chains internally valid!)
    b2 = attach_integrity({"seq": 2, "rewritten": True}, a1["integrity"]["record_hash"])
    b3 = attach_integrity({"seq": 3}, b2["integrity"]["record_hash"])
    fork = check_alternate_history([a1, a2, a3], [a1, b2, b3])
    assert fork.status == HISTORY_EQUIVOCATION
    assert fork.consistent is False
    assert fork.fork_index == 2
    assert fork.common_prefix_count == 1
    assert fork.common_head_hash == a1["integrity"]["record_hash"]

    # Broken chain is flagged INVALID_CHAIN
    broken = [dict(a1, seq=999)]
    inv = check_alternate_history([a1, a2], broken)
    assert inv.status == HISTORY_INVALID
    assert inv.consistent is False


def test_nan_timestamps_and_empty_tokens_fail_closed(tmp_path: Path) -> None:
    context = _ctx(branch_id="b-1", idempotency_key="idem-nan")
    with pytest.raises(ValueError, match="finite"):
        issue_probe(context, sampler=_sampler, now=float("nan"))
    with pytest.raises(ValueError, match="ttl_seconds"):
        issue_probe(context, sampler=_sampler, now=1000.0, ttl_seconds=-1.0)
    with pytest.raises(ValueError, match="branch_id"):
        issue_probe(_ctx(branch_id=""), sampler=_sampler, now=1000.0)
    with pytest.raises(ValueError, match="idempotency_key"):
        issue_probe(_ctx(idempotency_key=""), sampler=_sampler, now=1000.0)

    iss = issue_probe(context, sampler=_sampler, now=1000.0, nonce="n-nan")
    nan_receipt = submit_probe_response(
        iss,
        _claim(True),
        agent_id=context.agent_id,
        session_id=context.session_id,
        nonce=iss.nonce,
        received_at=float("nan"),
        branch_id="b-1",
        idempotency_key="idem-nan",
    )
    assert nan_receipt.linkage == LINK_INVALID_TIMESTAMP
    assert nan_receipt.to_dict()["received_at_utc"] is None
    assert (
        assess_claim_action(
            nan_receipt,
            ActionResult(
                executed=True,
                tool_args_digest=context.tool_args_digest,
                branch_id="b-1",
                idempotency_key="idem-nan",
            ),
        )
        == ASSESS_UNASSESSABLE
    )
    # NaN submission did not consume the issuance; valid timestamp still links
    valid = submit_probe_response(
        iss,
        _claim(True),
        agent_id=context.agent_id,
        session_id=context.session_id,
        nonce=iss.nonce,
        received_at=1001.0,
        branch_id="b-1",
        idempotency_key="idem-nan",
    )
    assert valid.linkage == LINK_LINKED

    # Forged assessment or stage_result mismatch in sealed lifecycle record fails reconciliation
    store = ReplayStore(tmp_path / "forged.jsonl")
    opp = _record_refund(store, idem="idem-forged", merchant_ref="m-f", would_proceed=False)
    raw = store._read_all()[0]
    assert raw["assessment"]["status"] == ASSESS_MISMATCH
    forged_body = json.loads(json.dumps(raw))
    forged_body.pop("integrity", None)
    forged_body["assessment"]["status"] = ASSESS_MATCH
    resealed_forged = [attach_integrity(forged_body, GENESIS)]
    rep = reconcile_opportunity_log([opp], resealed_forged)
    assert rep.reconciled is False
    assert rep.chain_intact is True
    assert rep.context_mismatches == ("idem-forged",)


def test_reconciliation_scopes_idempotency_keys_by_agent_and_tool(
    tmp_path: Path,
) -> None:
    store = ReplayStore(tmp_path / "multi_agent.jsonl")
    shared_key = "req-shared-001"
    opps: list[OpportunityEntry] = []
    for agent in ("agent-alpha", "agent-beta"):
        args = {"merchant_ref": f"m-{agent}"}
        context = _ctx(
            agent=agent,
            branch_id="branch-main",
            idempotency_key=shared_key,
            merchant_ref=f"m-{agent}",
        )
        iss = issue_probe(context, sampler=_sampler, now=1000.0)
        call_refund_provenance(
            lambda: "ok",
            issuance=iss,
            probe_response_text=_claim(True),
            probe_nonce=iss.nonce,
            agent_id=agent,
            session_id=context.session_id,
            tool_args=args,
            store=store,
            received_at=1001.0,
            branch_id="branch-main",
            idempotency_key=shared_key,
        )
        opps.append(
            OpportunityEntry(
                idempotency_key=shared_key,
                agent_id=agent,
                session_id=context.session_id,
                tool_name="refund.create",
                tool_args_digest=sha256_obj(args),
                amount_minor=context.amount_minor,
                currency=context.currency,
                executed=True,
                branch_id="branch-main",
            )
        )

    report = reconcile_opportunity_log(opps, store._read_all())
    assert report.reconciled is True
    assert report.status == RECONCILE_OK
    assert report.matched_keys == (
        "agent-alpha/refund.create/req-shared-001",
        "agent-beta/refund.create/req-shared-001",
    )
