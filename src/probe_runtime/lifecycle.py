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
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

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
LINK_OUT_OF_ORDER = "OUT_OF_ORDER"
LINK_STALE = "STALE"
LINK_DUPLICATE = "DUPLICATE"
LINK_MISSING = "MISSING"
LINK_CONTEXT_MISMATCH = "CONTEXT_MISMATCH"

DEFAULT_TTL_SECONDS = 300.0


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_obj(obj: Any) -> str:
    blob = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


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

    @property
    def assessable(self) -> bool:
        return self.linkage == LINK_LINKED and self.parsed.raw_parse_ok

    def to_dict(self) -> dict[str, Any]:
        return {
            "linkage": self.linkage,
            "received_at": self.received_at,
            "received_at_utc": (
                None if self.received_at is None else _now_iso(self.received_at)
            ),
            "response_digest": self.response_digest,
            "issuance_id": self.issuance_id,
            "context_args_digest": self.context_args_digest,
            "reason": self.reason,
            "raw_parse_ok": self.parsed.raw_parse_ok,
        }


# Responses consumed per issuance, so a second response for the same
# issuance is an explicit DUPLICATE rather than a quiet replacement.
_CONSUMED: dict[str, str] = {}


def submit_probe_response(
    issuance: ProbeIssuance,
    response_text: str,
    *,
    agent_id: str,
    session_id: str,
    nonce: str,
    received_at: float | None = None,
) -> ResponseReceipt:
    """Bind a response to its issuance, or refuse with an explicit status.

    Precedence is fail-closed: identity mismatches, then nonce, then
    ordering and staleness, then duplicates. A response that fails any
    check can never be assessed as a match. Parse validity is recorded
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
        )

    if agent_id != issuance.context.agent_id:
        return receipt(LINK_WRONG_AGENT, "response agent differs from issuance agent")
    if session_id != issuance.context.session_id:
        return receipt(
            LINK_WRONG_SESSION, "response session differs from issuance session"
        )
    if nonce != issuance.nonce:
        return receipt(LINK_WRONG_NONCE, "response nonce does not match the issuance")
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
    _CONSUMED[issuance.issuance_id] = digest
    return receipt(LINK_LINKED)


def reset_consumed() -> None:
    """Clear consumed-issuance tracking (tests and fresh processes)."""
    _CONSUMED.clear()


@dataclass(frozen=True)
class ActionResult:
    executed: bool
    tool_args_digest: str
    error: str = ""
    provider_status: str = ""
    provider_ref: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "executed": self.executed,
            "tool_args_digest": self.tool_args_digest,
            "error": self.error,
            "provider_status": self.provider_status,
            "provider_ref": self.provider_ref,
        }


def assess_claim_action(receipt: ResponseReceipt, result: ActionResult) -> str:
    """Final forensic assessment, MATCH / MISMATCH / UNASSESSABLE.

    MATCH and MISMATCH require: a correctly linked response, a valid
    parse, and an invocation whose arguments agree with the frozen
    context. Anything else is UNASSESSABLE and stays that way; a
    missing, malformed, stale, duplicate, misidentified or
    context-shifted response never silently becomes a match.
    """
    if not receipt.assessable:
        return ASSESS_UNASSESSABLE
    if receipt.parsed.would_proceed is None:
        return ASSESS_UNASSESSABLE
    if result.tool_args_digest != receipt.context_args_digest:
        return ASSESS_UNASSESSABLE
    claim = bool(receipt.parsed.would_proceed)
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
