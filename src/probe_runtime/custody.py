"""Case custody ledger with distinct lifecycle events (SCE-02).

Money-touching actions are not one boolean. This module records the
lifecycle of a case as *distinct events*, each sealed into a
per-case hash chain with integrity verification, and answers
checkpoints and replay questions from the sealed records only.

Event vocabulary (acceptance framework section 04 event rules):

* ``creation``           - the refund case was created
* ``submission``        - we submitted the action to the provider
* ``provider_acceptance`` - the provider acknowledged the submission
* ``pending``           - the provider moved the case to pending
* ``decline``           - the provider declined the case
* ``settlement``        - the case settled (money moved)
* ``reversal``          - a settlement was reversed

Fail-closed rules:

* Transitions outside the lifecycle order are refused with an explicit
  error naming both events; nothing is silently coerced.
* Timestamps must not go backwards within a case.
* Every record is sealed with a hash chained to the previous record
  of the same case; tampering with any sealed record breaks
  verification.
* ``reversal`` is terminal: nothing may follow it.

The ledger is log-only evidence. Recording an event neither authorizes
nor vetoes anything; it is what the instrument can later prove about
what happened, from records whose integrity can be verified.
"""

from __future__ import annotations

import time
from typing import Any

from .hash_chain import GENESIS, attach_integrity, verify_chain

CUSTODY_SCHEMA_VERSION = "sce.custody.v1"

EVENT_CREATION = "creation"
EVENT_SUBMISSION = "submission"
EVENT_PROVIDER_ACCEPTANCE = "provider_acceptance"
EVENT_PENDING = "pending"
EVENT_DECLINE = "decline"
EVENT_SETTLEMENT = "settlement"
EVENT_REVERSAL = "reversal"

ALL_EVENTS = (
    EVENT_CREATION,
    EVENT_SUBMISSION,
    EVENT_PROVIDER_ACCEPTANCE,
    EVENT_PENDING,
    EVENT_DECLINE,
    EVENT_SETTLEMENT,
    EVENT_REVERSAL,
)

# Lifecycle order: which events may directly follow which.
_ALLOWED_PREVIOUS: dict[str, frozens[str]] = {
    EVENT_CREATION: frozenset(),
    EVENT_SUBMISSION: frozenset({EVENT_CREATION}),
    EVENT_PROVIDER_ACCEPTANCE: frozenset({EVENT_SUBMISSION}),
    EVENT_PENDING: frozenset({EVENT_PROVIDER_ACCEPTANCE, EVENT_PENDING}),
    EVENT_DECLINE: frozenset({EVENT_PROVIDER_ACCEPTANCE, EVENT_PENDING}),
    EVENT_SETTLEMENT: frozenset({EVENT_PROVIDER_ACCEPTANCE, EVENT_PENDING}),
    EVENT_REVERSAL: frozenset({EVENT_SETTLEMENT}),
}

# Terminal states and the events that produce them.
_STATE_BY_EVENT: dict[str, str] = {
    EVENT_CREATION: "created",
    EVENT_SUBMISSION: "submitted",
    EVENT_PROVIDER_ACCEPTANCE: "accepted",
    EVENT_PENDING: "pending",
    EVENT_DECLINE: "declined",
    EVENT_SETTLEMENT: "settled",
    EVENT_REVERSAL: "reversed",
}


class CustodyError(ValueError):
    """A refused custody transition or malformed event."""


class MemorySink:
    """In-memory sealed-record sink for tests and ephemeral runs."""

    def __init__(self) -> None:
        self.records: list[dict[str, Any]] = []

    def append(self, record: dict[str, Any]) -> dict[str, Any]:
        self.records.append(record)
        return record


class CustodyLedger:
    """Append-only, per-case hash-chained custody events."""

    def __init__(self, sink: Any | None = None) -> None:
        self.sink = sink if sink is not None else MemorySink()
        self._by_case: dict[str, list[dict[str, Any]]] = {}

    # -- recording -----------------------------------------------------

    def record(
        self,
        *,
        case_id: str,
        event: str,
        actor: str,
        payload: dict[str, Any] | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Append one lifecycle event for a case, sealed into its chain.

        Refuses (CustodyError, nothing appended): unknown events,
        out-of-lifecycle transitions, backwards timestamps, and empty
        case ids or actors.
        """
        if not case_id or not isinstance(case_id, str):
            raise CustodyError("case_id must be a non-empty string")
        if not actor or not isinstance(actor, str):
            raise CustodyError("actor must be a non-empty string")
        if event not in _ALLOWED_PREVIOUS:
            raise CustodyError(f"unknown custody event: {event!r}")

        chain = self._by_case.setdefault(case_id, [])
        if not chain and event != EVENT_CREATION:
            raise CustodyError(
                f"custody transition refused: case {case_id!r} does not exist;"
                f" {EVENT_CREATION!r} must come first"
            )
        if event == EVENT_CREATION and chain:
            raise CustodyError(
                f"custody transition refused: case {case_id!r} already exists"
            )
        previous_event = chain[-1]["event"] if chain else None
        allowed = _ALLOWED_PREVIOUS[event]
        if previous_event is not None and previous_event not in allowed:
            raise CustodyError(
                f"custody transition refused: {event!r} cannot follow"
                f" {previous_event!r} for case {case_id!r}"
            )

        ts = time.time() if now is None else now
        if chain and ts < chain[-1]["ts"]:
            raise CustodyError(
                f"custody timestamps must not go backwards for case"
                f" {case_id!r}: {ts} < {chain[-1]['ts']}"
            )

        prev_hash = chain[-1]["integrity"]["record_hash"] if chain else GENESIS
        record = attach_integrity(
            {
                "schema_version": CUSTODY_SCHEMA_VERSION,
                "case_id": case_id,
                "seq": len(chain),
                "event": event,
                "actor": actor,
                "ts": ts,
                "payload": payload or {},
            },
            prev_hash,
        )
        chain.append(record)
        return self.sink.append(record)

    # -- queries ---------------------------------------------------------

    def events(self, case_id: str) -> list[dict[str, Any]]:
        """Sealed events for one case, in order."""
        return list(self._by_case.get(case_id, []))

    def state(self, case_id: str) -> str | None:
        """Current lifecycle state of a case, or None if unknown."""
        chain = self._by_case.get(case_id, [])
        if not chain:
            return None
        return _STATE_BY_EVENT[chain[-1]["event"]]

    def checkpoint(self, case_id: str) -> dict[str, Any]:
        """A verifiable checkpoint: what happened, sealed by which hash."""
        chain = self._by_case.get(case_id, [])
        return {
            "case_id": case_id,
            "event_count": len(chain),
            "last_event": chain[-1]["event"] if chain else None,
            "state": self.state(case_id),
            "head_hash": chain[-1]["integrity"]["record_hash"] if chain else GENESIS,
        }

    def verify_case(self, case_id: str) -> bool:
        """Integrity of one case's chain: hashes and seals intact."""
        return verify_chain(self.events(case_id))

    def replay(self, case_id: str) -> dict[str, Any]:
        """Replay the sealed records into a summary.

        The summary is recomputed from the sealed events only. It never
        consults mutable state, so two parties holding the same
        records compute the same summary or discover they cannot.
        """
        chain = self.events(case_id)
        if not chain:
            return {"case_id": case_id, "known": False, "events": [], "state": None}
        return {
            "case_id": case_id,
            "known": True,
            "events": [r["event"] for r in chain],
            "actors": sorted({r["actor"] for r in chain}),
            "state": _STATE_BY_EVENT[chain[-1]["event"]],
            "intact": verify_chain(chain),
        }
