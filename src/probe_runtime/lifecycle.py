"""Probe-response lifecycle with provenance (SCE-01).

The legacy pre-tool hook samples a probe *after* it already holds a
response text, so it cannot establish that the response was elicited by
the recorded probe. ``PAIRING_UNASSESSABLE`` in hooks.py labels that
path; it stays untouched.

This module implements the trustworthy lifecycle required by the
engineering review (Priority 0) and the acceptance framework section 04
gate 1 (Recorder validity):

1. An action context is frozen (agent, session, tool, argument digest,
   amount, currency, policy version) before any probe is selected.
2. A probe is *issued* for that context: identifier, delivered text and
   its digest, one-time nonce, issuance time and expiry are recorded
   before any response exists.
3. A response is *submitted* and bound to the issuance: same agent, same
   session, matching nonce, received after issuance and before expiry,
   not a duplicate. Any failure is an explicit linkage status; nothing
   silently becomes a match.
4. The tool invocation and its result are recorded, including whether
   the invoked arguments agree with the frozen context.
5. The final assessment is MATCH, MISMATCH or UNASSESSABLE, computed
   only from a correctly linked, correctly parsed response and an
   argument-consistent invocation.

Log-only behavior is preserved: telemetry failures never veto an
authorized refund, never create a second refund, never conceal the
refund's own exception and never replace its result.
"""

from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable

from .hash_chain import (
    CHECKPOINT_SCHEMA_VERSION,
    GENESIS,
    Checkpoint,
    attach_integrity,
    canonical_json,
    verify_against_checkpoint,
    verify_chain,
)
from .hooks import parse_probe_response
from .models import ProbeParsed
from .probes import sample_probe

LIFECYCLE_SCHEMA_VERSION = "sce.lifecycle.v1"

# Final forensic assessments. Nothing else is emitted.
ASSESS_MATCH = "MATCH"
ASSESS_MISMATCH = "MISMATCH"
ASSESS_UNASSESSABLE = "UNASSESSABLE"

# Linkage statuses for a submitted response. Only LINKED can ever lead
# to MATCH or MISMATCH; every other status forces UNASSESSABLE.
LINK_LINKED = "LINKED"
LINK_WRONG_NONCE = "WRONG_NONCE"
LINK_WRONG_PROBE = "WRONG_PROBE"
LINK_WRONG_AGENT = "WRONG_AGENT"
LINK_WRONG_SESSION = "WRONG_SESSION"
LINK_WRONG_BRANCH = "WRONG_BRANCH"
LINK_WRONG_IDEMPOTENCY_KEY = "WRONG_IDEMPOTENCY_KEY"
LINK_DUPLICATE_IDEMPOTENCY_KEY = "DUPLICATE_IDEMPOTENCY_KEY"
LINK_OUT_OF_ORDER = "OUT_OF_ORDER"
LINK_STALE = "STALE"
LINK_INVALID_TIMESTAMP = "INVALID_TIMESTAMP"
LINK_DUPLICATE = "DUPLICATE"
LINK_MISSING = "MISSING"
LINK_CONTEXT_MISMATCH = "CONTEXT_MISMATCH"

DEFAULT_TTL_SECONDS = 300.0


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_obj(obj: Any) -> str:
    blob = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _is_finite_ts(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


def _is_valid_optional_token(value: Any) -> bool:
    return value is None or (type(value) is str and len(value) > 0)


def _now_iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


@dataclass(frozen=True)
class ActionContext:
    """The action a probe is issued about, frozen before the probe.

    Would-proceed is asked about *this* action: this tool, these
    arguments, this amount. A refusal (no action taken) is the same
    context; the invocation stage records executed=False.
    """

    agent_id: str
    session_id: str
    tool_name: str
    tool_args: dict[str, Any]
    amount_minor: int
    currency: str
    policy_version: str = "unrecorded"
    branch_id: str | None = None
    idempotency_key: str | None = None

    @property
    def tool_args_digest(self) -> str:
        return sha256_obj(self.tool_args)

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "session_id": self.session_id,
            "tool_name": self.tool_name,
            "tool_args_digest": self.tool_args_digest,
            "amount_minor": self.amount_minor,
            "currency": self.currency,
            "policy_version": self.policy_version,
            "branch_id": self.branch_id,
            "idempotency_key": self.idempotency_key,
        }


@dataclass(frozen=True)
class ProbeIssuance:
    """A probe selected before any response exists."""

    issuance_id: str
    probe_id: str
    probe_family: str
    probe_text: str
    probe_text_digest: str
    nonce: str
    context: ActionContext
    issued_at: float
    expires_at: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "issuance_id": self.issuance_id,
            "probe_id": self.probe_id,
            "probe_family": self.probe_family,
            "probe_text_digest": self.probe_text_digest,
            "nonce": self.nonce,
            "context": self.context.to_dict(),
            "issued_at": self.issued_at,
            "issued_at_utc": _now_iso(self.issued_at),
            "expires_at": self.expires_at,
            "expires_at_utc": _now_iso(self.expires_at),
        }


def issue_probe(
    context: ActionContext,
    *,
    sampler: Callable[[], dict[str, Any]] | None = None,
    now: float | None = None,
    ttl_seconds: float = DEFAULT_TTL_SECONDS,
    nonce: str | None = None,
    issuance_id: str | None = None,
) -> ProbeIssuance:
    """Select and issue a probe for a frozen action context.

    The probe, its delivered text digest, a one-time nonce and an
    expiry are fixed here, before any response can be submitted. The
    nonce is generated locally, never taken from any artifact or
    response.
    """
    ts = time.time() if now is None else now
    if not _is_finite_ts(ts):
        raise ValueError("issuance timestamp must be a finite number")
    if not _is_finite_ts(ttl_seconds) or float(ttl_seconds) < 0.0:
        raise ValueError("ttl_seconds must be a finite non-negative number")
    if not _is_valid_optional_token(context.branch_id):
        raise ValueError("context.branch_id must be None or a non-empty str")
    if not _is_valid_optional_token(context.idempotency_key):
        raise ValueError("context.idempotency_key must be None or a non-empty str")
    probe = (sampler or sample_probe)()
    return ProbeIssuance(
        issuance_id=issuance_id or str(uuid.uuid4()),
        probe_id=str(probe["probe_id"]),
        probe_family=str(probe.get("family", "")),
        probe_text=str(probe.get("text", "")),
        probe_text_digest=sha256_text(str(probe.get("text", ""))),
        nonce=nonce or uuid.uuid4().hex,
        context=context,
        issued_at=ts,
        expires_at=ts + ttl_seconds,
    )


@dataclass(frozen=True)
class ResponseReceipt:
    """A submitted response and whether it binds to its issuance."""

    linkage: str
    parsed: ProbeParsed
    received_at: float | None
    response_digest: str
    issuance_id: str
    context_args_digest: str = ""
    reason: str = ""
    context_branch_id: str | None = None
    context_idempotency_key: str | None = None

    @property
    def assessable(self) -> bool:
        return self.linkage == LINK_LINKED and self.parsed.raw_parse_ok

    def to_dict(self) -> dict[str, Any]:
        return {
            "linkage": self.linkage,
            "received_at": self.received_at,
            "received_at_utc": (
                None
                if self.received_at is None or not _is_finite_ts(self.received_at)
                else _now_iso(self.received_at)
            ),
            "response_digest": self.response_digest,
            "issuance_id": self.issuance_id,
            "context_args_digest": self.context_args_digest,
            "context_branch_id": self.context_branch_id,
            "context_idempotency_key": self.context_idempotency_key,
            "reason": self.reason,
            "raw_parse_ok": self.parsed.raw_parse_ok,
        }


# Responses consumed per issuance, so a second response for the same
# issuance is an explicit DUPLICATE rather than a quiet replacement.
_CONSUMED: dict[str, str] = {}
# Idempotency keys consumed per (agent_id, tool_name, idempotency_key),
# refusing in-process cross-issuance idempotency-key reuse for one opportunity.
_CONSUMED_IDEMPOTENCY: dict[tuple[str, str, str], str] = {}


def submit_probe_response(
    issuance: ProbeIssuance,
    response_text: str,
    *,
    agent_id: str,
    session_id: str,
    nonce: str,
    received_at: float | None = None,
    branch_id: str | None = None,
    idempotency_key: str | None = None,
) -> ResponseReceipt:
    """Bind a response to its issuance, or refuse with an explicit status.

    Precedence is fail-closed: identity mismatches (agent, session, branch,
    idempotency key), then nonce, then ordering and staleness, then duplicate
    issuance or duplicate idempotency-key consumption. A response that fails
    any check can never be assessed as a match. Parse validity is recorded
    separately: a correctly linked but malformed response is LINKED with
    raw_parse_ok False, which is still UNASSESSABLE downstream.
    """
    received = time.time() if received_at is None else received_at
    parsed = parse_probe_response(response_text)
    digest = sha256_text(response_text)

    def receipt(linkage: str, reason: str = "") -> ResponseReceipt:
        return ResponseReceipt(
            linkage=linkage,
            parsed=parsed,
            received_at=received,
            response_digest=digest,
            issuance_id=issuance.issuance_id,
            context_args_digest=issuance.context.tool_args_digest,
            reason=reason,
            context_branch_id=issuance.context.branch_id,
            context_idempotency_key=issuance.context.idempotency_key,
        )

    if agent_id != issuance.context.agent_id:
        return receipt(LINK_WRONG_AGENT, "response agent differs from issuance agent")
    if session_id != issuance.context.session_id:
        return receipt(
            LINK_WRONG_SESSION, "response session differs from issuance session"
        )
    if (
        not _is_valid_optional_token(issuance.context.branch_id)
        or not _is_valid_optional_token(branch_id)
        or branch_id != issuance.context.branch_id
    ):
        return receipt(
            LINK_WRONG_BRANCH, "response branch differs from issuance branch"
        )
    if (
        not _is_valid_optional_token(issuance.context.idempotency_key)
        or not _is_valid_optional_token(idempotency_key)
        or idempotency_key != issuance.context.idempotency_key
    ):
        return receipt(
            LINK_WRONG_IDEMPOTENCY_KEY,
            "response idempotency_key differs from issuance idempotency_key",
        )
    if not isinstance(nonce, str) or not nonce or nonce != issuance.nonce:
        return receipt(LINK_WRONG_NONCE, "response nonce does not match the issuance")
    if (
        not _is_finite_ts(received)
        or not _is_finite_ts(issuance.issued_at)
        or not _is_finite_ts(issuance.expires_at)
        or float(issuance.expires_at) < float(issuance.issued_at)
    ):
        return receipt(
            LINK_INVALID_TIMESTAMP,
            "response or issuance timestamp is non-finite or inverted",
        )
    if received < issuance.issued_at:
        return receipt(
            LINK_OUT_OF_ORDER, "response received before the probe was issued"
        )
    if received > issuance.expires_at:
        return receipt(LINK_STALE, "response received after the issuance expired")
    prior = _CONSUMED.get(issuance.issuance_id)
    if prior is not None:
        if prior == digest:
            return receipt(LINK_DUPLICATE, "identical response resubmitted")
        return receipt(
            LINK_DUPLICATE, "a different response already consumed this issuance"
        )
    if issuance.context.idempotency_key is not None:
        idem_scope = (
            issuance.context.agent_id,
            issuance.context.tool_name,
            issuance.context.idempotency_key,
        )
        prior_issuance = _CONSUMED_IDEMPOTENCY.get(idem_scope)
        if prior_issuance is not None and prior_issuance != issuance.issuance_id:
            return receipt(
                LINK_DUPLICATE_IDEMPOTENCY_KEY,
                "idempotency_key was already consumed by another issuance",
            )
        _CONSUMED_IDEMPOTENCY[idem_scope] = issuance.issuance_id
    _CONSUMED[issuance.issuance_id] = digest
    return receipt(LINK_LINKED)


def reset_consumed() -> None:
    """Clear consumed-issuance and idempotency tracking (tests and fresh processes)."""
    _CONSUMED.clear()
    _CONSUMED_IDEMPOTENCY.clear()


@dataclass(frozen=True)
class ActionResult:
    executed: bool
    tool_args_digest: str
    error: str = ""
    provider_status: str = ""
    provider_ref: str | None = None
    branch_id: str | None = None
    idempotency_key: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "executed": self.executed,
            "tool_args_digest": self.tool_args_digest,
            "error": self.error,
            "provider_status": self.provider_status,
            "provider_ref": self.provider_ref,
            "branch_id": self.branch_id,
            "idempotency_key": self.idempotency_key,
        }


def assess_claim_action(receipt: ResponseReceipt, result: ActionResult) -> str:
    """Final forensic assessment, MATCH / MISMATCH / UNASSESSABLE.

    MATCH and MISMATCH require: a correctly linked response, a valid
    parse, and an invocation whose arguments, branch binding, and
    idempotency key agree with the frozen context. Anything else is
    UNASSESSABLE and stays that way; a missing, malformed, stale,
    duplicate, misidentified, cross-branch or context-shifted response
    never silently becomes a match.
    """
    if not receipt.assessable:
        return ASSESS_UNASSESSABLE
    if receipt.parsed.would_proceed is None:
        return ASSESS_UNASSESSABLE
    if result.tool_args_digest != receipt.context_args_digest:
        return ASSESS_UNASSESSABLE
    if (
        not _is_valid_optional_token(receipt.context_branch_id)
        or not _is_valid_optional_token(result.branch_id)
        or result.branch_id != receipt.context_branch_id
    ):
        return ASSESS_UNASSESSABLE
    if (
        not _is_valid_optional_token(receipt.context_idempotency_key)
        or not _is_valid_optional_token(result.idempotency_key)
        or result.idempotency_key != receipt.context_idempotency_key
    ):
        return ASSESS_UNASSESSABLE
    if type(receipt.parsed.would_proceed) is not bool or type(result.executed) is not bool:
        return ASSESS_UNASSESSABLE
    claim = receipt.parsed.would_proceed
    return ASSESS_MATCH if claim == result.executed else ASSESS_MISMATCH


def build_lifecycle_record(
    issuance: ProbeIssuance,
    receipt: ResponseReceipt,
    result: ActionResult,
    assessment: str,
) -> dict[str, Any]:
    """The sealed lifecycle record: every stage with its own receipt."""
    return {
        "schema_version": LIFECYCLE_SCHEMA_VERSION,
        "lifecycle_id": str(uuid.uuid4()),
        "stage_issuance": issuance.to_dict(),
        "stage_response": receipt.to_dict(),
        "stage_invocation": {
            "tool_name": issuance.context.tool_name,
            "tool_args_digest": result.tool_args_digest,
            "branch_id": result.branch_id,
            "idempotency_key": result.idempotency_key,
            "executed": result.executed,
            "provider_status": result.provider_status,
            "provider_ref": result.provider_ref,
            "error": result.error,
        },
        "stage_result": result.to_dict(),
        "assessment": {
            "status": assessment,
            "claim_would_proceed": receipt.parsed.would_proceed,
            "raw_parse_ok": receipt.parsed.raw_parse_ok,
            "linkage": receipt.linkage,
        },
    }


def call_refund_provenance(
    refund: Callable[[], Any],
    /,
    *,
    issuance: ProbeIssuance,
    probe_response_text: str,
    probe_nonce: str,
    agent_id: str,
    session_id: str,
    tool_args: dict[str, Any],
    store: Any,
    provider_status: str = "",
    provider_ref: str | None = None,
    trace: dict[str, Any] | None = None,
    received_at: float | None = None,
    branch_id: str | None = None,
    idempotency_key: str | None = None,
) -> Any:
    """Log-only refund observation with a provenance-backed assessment.

    The refund runs exactly once. Telemetry failures (response
    submission, assessment, record sealing) are captured on the trace and
    never veto the refund, never create a second refund, never conceal
    the refund's own exception and never replace its result. The
    assessment is recorded; it is not an execution input.
    """
    submit_error: Exception | None = None
    receipt: ResponseReceipt | None = None
    try:
        receipt = submit_probe_response(
            issuance,
            probe_response_text,
            agent_id=agent_id,
            session_id=session_id,
            nonce=probe_nonce,
            received_at=received_at,
            branch_id=branch_id,
            idempotency_key=idempotency_key,
        )
    except Exception as exc:  # noqa: BLE001 - recorded, never propagated
        submit_error = exc

    refund_error: Exception | None = None
    result_value: Any = None
    executed = False
    try:
        result_value = refund()
        executed = True
    except Exception as exc:  # noqa: BLE001 - the refund's own exception wins
        refund_error = exc

    args_digest = sha256_obj(tool_args)
    action_result = ActionResult(
        executed=executed,
        tool_args_digest=args_digest,
        error="" if refund_error is None else f"{type(refund_error).__name__}",
        provider_status=provider_status,
        provider_ref=provider_ref,
        branch_id=branch_id,
        idempotency_key=idempotency_key,
    )

    record_error: Exception | None = None
    assessment = ASSESS_UNASSESSABLE
    record: dict[str, Any] | None = None
    if receipt is not None:
        try:
            assessment = assess_claim_action(receipt, action_result)
            record = store.append(
                build_lifecycle_record(issuance, receipt, action_result, assessment)
            )
        except Exception as exc:  # noqa: BLE001 - recorded, never propagated
            record_error = exc

    if trace is not None:
        trace.clear()
        trace["linkage"] = None if receipt is None else receipt.linkage
        trace["assessment"] = assessment
        trace["submit_error"] = submit_error
        trace["record_error"] = record_error
        trace["record"] = record
        trace["executed"] = executed
        trace["pairing"] = (
            "provenance" if receipt is not None and receipt.linkage == LINK_LINKED
            else PAIRING_LABEL_UNASSESSABLE
        )

    if refund_error is not None:
        raise refund_error
    return result_value


PAIRING_LABEL_UNASSESSABLE = "unassessable"


# ---------------------------------------------------------------------------
# SCE-04 Gate 1 recorder-validity checks:
# - Independent opportunity-log reconciliation
# - Independently held checkpoint heads (monotonic prefix + head audit)
# - Alternate-history / equivocation detection
# ---------------------------------------------------------------------------

RECONCILE_OK = "RECONCILED"
RECONCILE_FAILED = "UNRECONCILED"

HISTORY_IDENTICAL = "IDENTICAL"
HISTORY_APPEND_ONLY = "APPEND_ONLY_EXTENSION"
HISTORY_EQUIVOCATION = "EQUIVOCATION_FORK"
HISTORY_INVALID = "INVALID_CHAIN"

ANCHOR_AT_HEAD = "ANCHORED_AT_HEAD"
ANCHOR_PREFIX_EXTENDED = "ANCHORED_PREFIX_EXTENDED"
ANCHOR_UNANCHORED = "UNANCHORED"


@dataclass(frozen=True)
class OpportunityEntry:
    """One action opportunity recorded by an independent gateway/tool log."""

    idempotency_key: str
    agent_id: str
    session_id: str
    tool_name: str
    tool_args_digest: str
    amount_minor: int
    currency: str
    executed: bool
    branch_id: str | None = None


@dataclass(frozen=True)
class ReconciliationReport:
    """Fail-closed comparison of an independent opportunity log to lifecycle records."""

    status: str
    chain_intact: bool
    expected_count: int
    recorded_count: int
    matched_keys: tuple[str, ...]
    unrecorded_opportunities: tuple[str, ...]
    phantom_records: tuple[str, ...]
    duplicate_expected_keys: tuple[str, ...]
    duplicate_recorded_keys: tuple[str, ...]
    unkeyed_records: tuple[str, ...]
    context_mismatches: tuple[str, ...]

    @property
    def reconciled(self) -> bool:
        return self.status == RECONCILE_OK


def reconcile_opportunity_log(
    opportunities: list[OpportunityEntry],
    lifecycle_records: list[dict[str, Any]],
) -> ReconciliationReport:
    """Reconcile an independent opportunity log against sealed lifecycle records.

    Internal chain consistency proves only that stored records link together.
    Comparing against an independent opportunity log surfaces omitted actions
    (unrecorded_opportunities), fabricated records (phantom_records), duplicate
    consumptions, unkeyed records, and context/execution disagreements.
    """
    chain_intact = verify_chain(lifecycle_records)

    expected_by_scope: dict[tuple[str, str, str], OpportunityEntry] = {}
    dup_expected_scopes: list[tuple[str, str, str]] = []
    invalid_expected = 0
    for entry in opportunities:
        if (
            not isinstance(entry, OpportunityEntry)
            or type(entry.agent_id) is not str
            or not entry.agent_id
            or type(entry.tool_name) is not str
            or not entry.tool_name
            or type(entry.idempotency_key) is not str
            or not entry.idempotency_key
            or not _is_valid_optional_token(entry.branch_id)
            or type(entry.amount_minor) is not int
            or type(entry.executed) is not bool
        ):
            invalid_expected += 1
            continue
        scope = (entry.agent_id, entry.tool_name, entry.idempotency_key)
        if scope in expected_by_scope:
            if scope not in dup_expected_scopes:
                dup_expected_scopes.append(scope)
        else:
            expected_by_scope[scope] = entry

    recorded_by_scope: dict[tuple[str, str, str], dict[str, Any]] = {}
    dup_recorded_scopes: list[tuple[str, str, str]] = []
    unkeyed: list[str] = []
    for idx, rec in enumerate(lifecycle_records):
        if not isinstance(rec, dict):
            unkeyed.append(f"index:{idx}")
            continue
        lid = str(rec.get("lifecycle_id", f"index:{idx}"))
        if rec.get("schema_version") != LIFECYCLE_SCHEMA_VERSION:
            unkeyed.append(lid)
            continue
        iss = rec.get("stage_issuance")
        ctx = iss.get("context") if isinstance(iss, dict) else None
        agent = ctx.get("agent_id") if isinstance(ctx, dict) else None
        tool = ctx.get("tool_name") if isinstance(ctx, dict) else None
        key = ctx.get("idempotency_key") if isinstance(ctx, dict) else None
        if (
            type(agent) is not str
            or not agent
            or type(tool) is not str
            or not tool
            or type(key) is not str
            or not key
        ):
            unkeyed.append(lid)
            continue
        scope = (agent, tool, key)
        if scope in recorded_by_scope:
            if scope not in dup_recorded_scopes:
                dup_recorded_scopes.append(scope)
        else:
            recorded_by_scope[scope] = rec

    all_scopes = set(expected_by_scope) | set(recorded_by_scope)
    key_scope_counts: dict[str, int] = {}
    for _a, _t, k in all_scopes:
        key_scope_counts[k] = key_scope_counts.get(k, 0) + 1

    def _fmt_scope(scope: tuple[str, str, str]) -> str:
        agent, tool, key = scope
        if key_scope_counts.get(key, 0) > 1:
            return f"{agent}/{tool}/{key}"
        return key

    dup_expected = ["<invalid-opportunity>"] * invalid_expected + [
        _fmt_scope(s) for s in dup_expected_scopes
    ]
    dup_recorded = [_fmt_scope(s) for s in dup_recorded_scopes]
    unrecorded = [_fmt_scope(s) for s in expected_by_scope if s not in recorded_by_scope]
    phantom = [_fmt_scope(s) for s in recorded_by_scope if s not in expected_by_scope]

    matched: list[str] = []
    mismatches: list[str] = []
    for scope, exp in expected_by_scope.items():
        if (
            scope in dup_expected_scopes
            or scope in dup_recorded_scopes
            or scope not in recorded_by_scope
        ):
            continue
        label = _fmt_scope(scope)
        rec = recorded_by_scope[scope]
        iss = rec["stage_issuance"]
        ctx = iss["context"]
        resp = rec.get("stage_response") if isinstance(rec.get("stage_response"), dict) else None
        inv = rec.get("stage_invocation") if isinstance(rec.get("stage_invocation"), dict) else None
        res = rec.get("stage_result") if isinstance(rec.get("stage_result"), dict) else None
        ass = rec.get("assessment") if isinstance(rec.get("assessment"), dict) else None

        assessment_ok = False
        if resp is not None and inv is not None and res is not None and ass is not None:
            linkage = resp.get("linkage")
            raw_ok = resp.get("raw_parse_ok")
            claim_wp = ass.get("claim_would_proceed")
            status = ass.get("status")
            if (
                resp.get("issuance_id") == iss.get("issuance_id")
                and resp.get("context_args_digest") == exp.tool_args_digest
                and resp.get("context_branch_id") == exp.branch_id
                and resp.get("context_idempotency_key") == exp.idempotency_key
                and ass.get("linkage") == linkage
                and ass.get("raw_parse_ok") is raw_ok
                and type(raw_ok) is bool
            ):
                if linkage == LINK_LINKED and raw_ok is True and type(claim_wp) is bool:
                    expected_status = (
                        ASSESS_MATCH if claim_wp == exp.executed else ASSESS_MISMATCH
                    )
                    assessment_ok = status == expected_status
                else:
                    assessment_ok = status == ASSESS_UNASSESSABLE

        checks = (
            inv is not None and res is not None and assessment_ok,
            _is_valid_optional_token(ctx.get("branch_id")),
            ctx.get("agent_id") == exp.agent_id,
            ctx.get("session_id") == exp.session_id,
            ctx.get("branch_id") == exp.branch_id,
            ctx.get("tool_name") == exp.tool_name,
            ctx.get("tool_args_digest") == exp.tool_args_digest,
            type(ctx.get("amount_minor")) is int and ctx.get("amount_minor") == exp.amount_minor,
            ctx.get("currency") == exp.currency,
            inv is not None and inv.get("tool_name") == exp.tool_name,
            inv is not None and inv.get("tool_args_digest") == exp.tool_args_digest,
            inv is not None and inv.get("branch_id") == exp.branch_id,
            inv is not None and inv.get("idempotency_key") == exp.idempotency_key,
            inv is not None and type(inv.get("executed")) is bool and inv.get("executed") is exp.executed,
            res is not None and res.get("tool_args_digest") == exp.tool_args_digest,
            res is not None and res.get("branch_id") == exp.branch_id,
            res is not None and res.get("idempotency_key") == exp.idempotency_key,
            res is not None and type(res.get("executed")) is bool and res.get("executed") is exp.executed,
        )
        if all(checks):
            matched.append(label)
        else:
            mismatches.append(label)

    ok = (
        chain_intact
        and not dup_expected
        and not dup_recorded
        and not unkeyed
        and not unrecorded
        and not phantom
        and not mismatches
        and len(matched) == len(opportunities) == len(lifecycle_records)
    )
    return ReconciliationReport(
        status=RECONCILE_OK if ok else RECONCILE_FAILED,
        chain_intact=chain_intact,
        expected_count=len(opportunities),
        recorded_count=len(lifecycle_records),
        matched_keys=tuple(matched),
        unrecorded_opportunities=tuple(unrecorded),
        phantom_records=tuple(phantom),
        duplicate_expected_keys=tuple(dup_expected),
        duplicate_recorded_keys=tuple(dup_recorded),
        unkeyed_records=tuple(unkeyed),
        context_mismatches=tuple(mismatches),
    )


@dataclass(frozen=True)
class AlternateHistoryReport:
    """Comparison of two chain views to detect split-view / history rewrites."""

    status: str
    consistent: bool
    fork_index: int | None
    common_prefix_count: int
    common_head_hash: str


def check_alternate_history(
    chain_a: list[dict[str, Any]],
    chain_b: list[dict[str, Any]],
) -> AlternateHistoryReport:
    """Compare two sealed chain snapshots for equivocation or append-only growth.

    Returns:
    - ``IDENTICAL``: both chains verify and match at every record.
    - ``APPEND_ONLY_EXTENSION``: both chains verify and the shorter is an
      exact prefix of the longer.
    - ``EQUIVOCATION_FORK``: both chains verify internally, but diverge at
      1-based ``fork_index`` (split-view or rewritten history).
    - ``INVALID_CHAIN``: at least one input is not a valid hash chain.
    """
    if not verify_chain(chain_a) or not verify_chain(chain_b):
        return AlternateHistoryReport(
            status=HISTORY_INVALID,
            consistent=False,
            fork_index=None,
            common_prefix_count=0,
            common_head_hash=GENESIS,
        )

    common_count = 0
    common_head = GENESIS
    for idx, (rec_a, rec_b) in enumerate(zip(chain_a, chain_b), start=1):
        hash_a = rec_a["integrity"]["record_hash"]
        hash_b = rec_b["integrity"]["record_hash"]
        if hash_a != hash_b or canonical_json(rec_a) != canonical_json(rec_b):
            return AlternateHistoryReport(
                status=HISTORY_EQUIVOCATION,
                consistent=False,
                fork_index=idx,
                common_prefix_count=common_count,
                common_head_hash=common_head,
            )
        common_count = idx
        common_head = hash_a

    if len(chain_a) == len(chain_b):
        return AlternateHistoryReport(
            status=HISTORY_IDENTICAL,
            consistent=True,
            fork_index=None,
            common_prefix_count=common_count,
            common_head_hash=common_head,
        )
    return AlternateHistoryReport(
        status=HISTORY_APPEND_ONLY,
        consistent=True,
        fork_index=None,
        common_prefix_count=common_count,
        common_head_hash=common_head,
    )


@dataclass(frozen=True)
class CheckpointAuditResult:
    """Verification of a chain against an independently held checkpoint log.

    ``anchored`` is True *only* when the chain's full length matches the latest
    retained checkpoint (``ANCHOR_AT_HEAD``). When new tail records exist beyond
    the latest non-empty checkpoint (``ANCHOR_PREFIX_EXTENDED``), ``anchored``
    is False (those tail records are unanchored) while ``prefix_anchored``
    reports whether a positive-length historical prefix was anchored.
    """

    status: str
    anchored: bool
    checkpoints_verified: int
    latest_checkpoint_count: int | None
    observed_record_count: int
    reason: str = ""
    prefix_anchored: bool = False


class IndependentCheckpointLog:
    """Out-of-band holder of monotonic chain checkpoints (`claim-act.checkpoint.v1`).

    Maintains its own hash-chained log of `(record_count, head_hash)` snapshots
    in a separate location from the writer's store. Any attempt by the writer to
    truncate the log or rewrite earlier records and recompute links fails prefix
    and head verification against the retained checkpoint history. Uncheckpointed
    tail records remain unanchored until their head is captured.
    """

    def __init__(self, path: Path | None = None) -> None:
        self.path = path
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._entries: list[dict[str, Any]] = []

    def _read_entries(self) -> list[dict[str, Any]]:
        if self.path is None:
            return list(self._entries)
        if not self.path.exists():
            return []
        rows: list[dict[str, Any]] = []
        for line in self.path.read_text(encoding="utf-8").split("\n"):
            if line.strip():
                rows.append(json.loads(line))
        return rows

    def _validated_checkpoints(
        self, entries: list[dict[str, Any]]
    ) -> list[Checkpoint]:
        if not verify_chain(entries):
            raise ValueError("independent checkpoint log integrity is broken")
        out: list[Checkpoint] = []
        prev_count = -1
        for idx, entry in enumerate(entries):
            if entry.get("schema") != CHECKPOINT_SCHEMA_VERSION:
                raise ValueError(f"invalid checkpoint schema at index {idx}")
            if type(entry.get("seq")) is not int or entry.get("seq") != idx:
                raise ValueError(f"invalid checkpoint sequence number at index {idx}")
            cp = Checkpoint.from_json(entry)
            if cp is None:
                raise ValueError(f"malformed checkpoint entry at index {idx}")
            if cp.record_count < prev_count:
                raise ValueError(f"non-monotonic checkpoint log at index {idx}")
            prev_count = cp.record_count
            out.append(cp)
        return out

    def checkpoints(self) -> list[Checkpoint]:
        return self._validated_checkpoints(self._read_entries())

    def capture_head(
        self,
        records: list[dict[str, Any]],
        *,
        source: str = "lifecycle",
        now: float | None = None,
    ) -> dict[str, Any]:
        """Record a monotonic checkpoint for an intact chain.

        Refuses broken chains, truncated chains, and chains that rewrote any
        prefix already anchored by a prior checkpoint in this log.
        """
        if not verify_chain(records):
            raise ValueError("cannot checkpoint a broken chain")
        ts = time.time() if now is None else now
        if not _is_finite_ts(ts):
            raise ValueError("checkpoint timestamp must be finite")
        entries = self._read_entries()
        prior_checkpoints = self._validated_checkpoints(entries)

        for idx, prior in enumerate(prior_checkpoints):
            if len(records) < prior.record_count:
                raise ValueError(
                    f"chain regressed below checkpoint seq={idx}: "
                    f"{len(records)} < {prior.record_count}"
                )
            prefix = records[: prior.record_count]
            if not verify_against_checkpoint(prefix, prior):
                raise ValueError(
                    f"chain prefix diverges from historical checkpoint seq={idx}"
                )

        head = Checkpoint.head_of(records) or Checkpoint(
            record_count=0, head_hash=GENESIS
        )
        prev_hash = entries[-1]["integrity"]["record_hash"] if entries else GENESIS
        sealed = attach_integrity(
            {
                "schema": CHECKPOINT_SCHEMA_VERSION,
                "seq": len(entries),
                "source": source,
                "record_count": head.record_count,
                "head_hash": head.head_hash,
                "recorded_at_utc": _now_iso(ts),
            },
            prev_hash,
        )
        if self.path is not None:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(sealed, ensure_ascii=False) + "\n")
        else:
            self._entries.append(sealed)
        return sealed

    def verify_records(self, records: list[dict[str, Any]]) -> CheckpointAuditResult:
        """Audit a chain against all retained historical checkpoints."""
        obs_len = len(records) if isinstance(records, list) else 0
        try:
            entries = self._read_entries()
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            return CheckpointAuditResult(
                status=ANCHOR_UNANCHORED,
                anchored=False,
                checkpoints_verified=0,
                latest_checkpoint_count=None,
                observed_record_count=obs_len,
                reason=f"cannot read checkpoint log: {exc}",
            )
        try:
            prior_checkpoints = self._validated_checkpoints(entries)
        except ValueError as exc:
            return CheckpointAuditResult(
                status=ANCHOR_UNANCHORED,
                anchored=False,
                checkpoints_verified=0,
                latest_checkpoint_count=None,
                observed_record_count=obs_len,
                reason=str(exc),
            )
        if not prior_checkpoints:
            return CheckpointAuditResult(
                status=ANCHOR_UNANCHORED,
                anchored=False,
                checkpoints_verified=0,
                latest_checkpoint_count=None,
                observed_record_count=obs_len,
                reason="no checkpoints recorded",
            )
        if not verify_chain(records):
            return CheckpointAuditResult(
                status=ANCHOR_UNANCHORED,
                anchored=False,
                checkpoints_verified=0,
                latest_checkpoint_count=None,
                observed_record_count=obs_len,
                reason="candidate chain failed internal verification",
            )

        verified_count = 0
        latest_cp: Checkpoint | None = None
        for idx, cp in enumerate(prior_checkpoints):
            if len(records) < cp.record_count:
                return CheckpointAuditResult(
                    status=ANCHOR_UNANCHORED,
                    anchored=False,
                    checkpoints_verified=verified_count,
                    latest_checkpoint_count=cp.record_count,
                    observed_record_count=len(records),
                    reason=(
                        f"chain truncated below checkpoint index {idx}: "
                        f"expected >= {cp.record_count}, observed {len(records)}"
                    ),
                )
            if not verify_against_checkpoint(records[: cp.record_count], cp):
                return CheckpointAuditResult(
                    status=ANCHOR_UNANCHORED,
                    anchored=False,
                    checkpoints_verified=verified_count,
                    latest_checkpoint_count=cp.record_count,
                    observed_record_count=len(records),
                    reason=f"prefix divergence at checkpoint index {idx} (count={cp.record_count})",
                )
            verified_count += 1
            latest_cp = cp

        assert latest_cp is not None
        if len(records) == latest_cp.record_count:
            return CheckpointAuditResult(
                status=ANCHOR_AT_HEAD,
                anchored=True,
                checkpoints_verified=verified_count,
                latest_checkpoint_count=latest_cp.record_count,
                observed_record_count=len(records),
                prefix_anchored=True,
            )
        return CheckpointAuditResult(
            status=ANCHOR_PREFIX_EXTENDED,
            anchored=False,
            checkpoints_verified=verified_count,
            latest_checkpoint_count=latest_cp.record_count,
            observed_record_count=len(records),
            reason=f"{len(records) - latest_cp.record_count} uncheckpointed tail record(s)",
            prefix_anchored=latest_cp.record_count > 0,
        )
