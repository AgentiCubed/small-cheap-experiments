"""Append-only hash chain and out-of-band checkpoint anchoring for sealed records."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import sys
from typing import Any


GENESIS = "genesis"
CHECKPOINT_SCHEMA_VERSION = "claim-act.checkpoint.v1"


def canonical_json(obj: dict[str, Any]) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def record_hash(payload_without_integrity: dict[str, Any], prev_hash: str) -> str:
    blob = canonical_json(payload_without_integrity) + "||" + prev_hash
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def attach_integrity(record: dict[str, Any], prev_hash: str = GENESIS) -> dict[str, Any]:
    body = {k: v for k, v in record.items() if k != "integrity"}
    rh = record_hash(body, prev_hash)
    out = dict(body)
    out["integrity"] = {"prev_hash": prev_hash, "record_hash": rh}
    return out


def verify_chain(records: list[dict[str, Any]]) -> bool:
    if not isinstance(records, list):
        return False
    prev = GENESIS
    for rec in records:
        if not isinstance(rec, dict):
            return False
        integ = rec.get("integrity")
        if not isinstance(integ, dict):
            return False
        if integ.get("prev_hash") != prev:
            return False
        stored_hash = integ.get("record_hash")
        if not isinstance(stored_hash, str):
            return False
        body = {k: v for k, v in rec.items() if k != "integrity"}
        try:
            computed = record_hash(body, prev)
        except (TypeError, ValueError):
            return False
        if computed != stored_hash:
            return False
        prev = stored_hash
    return True


@dataclass(frozen=True)
class Checkpoint:
    """Out-of-band chain checkpoint (`claim-act.checkpoint.v1`).

    Chain verification alone checks internal link consistency. Comparing a
    chain against a checkpoint held outside the writer's control checks that
    neither the record count nor the head hash was rewritten or truncated.
    """

    record_count: int
    head_hash: str

    @classmethod
    def from_json(cls, value: Any) -> Checkpoint | None:
        """Parse a checkpoint object without type coercion."""
        if not isinstance(value, dict):
            return None
        if "schema" in value and value["schema"] != CHECKPOINT_SCHEMA_VERSION:
            return None
        count = value.get("record_count")
        if not isinstance(count, int) or isinstance(count, bool) or count < 0:
            return None
        head = value.get("head_hash")
        if not isinstance(head, str) or not head:
            return None
        if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in head):
            return None
        return cls(record_count=count, head_hash=head)

    @classmethod
    def head_of(cls, records: list[dict[str, Any]]) -> Checkpoint | None:
        """Return the head checkpoint of a non-empty sealed chain, or None."""
        if not isinstance(records, list) or not records:
            return None
        last = records[-1]
        if not isinstance(last, dict):
            return None
        integ = last.get("integrity")
        if not isinstance(integ, dict):
            return None
        head = integ.get("record_hash")
        if not isinstance(head, str) or not head:
            return None
        return cls(record_count=len(records), head_hash=head)

    def to_dict(self, *, source: str | None = None) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema": CHECKPOINT_SCHEMA_VERSION,
            "record_count": self.record_count,
            "head_hash": self.head_hash,
        }
        if source is not None:
            out["source"] = source
        return out


def verify_against_checkpoint(
    records: list[dict[str, Any]], checkpoint: Checkpoint
) -> bool:
    """Return True iff the chain is intact and matches checkpoint count and head."""
    if not isinstance(checkpoint, Checkpoint) or not isinstance(records, list):
        return False
    if not verify_chain(records):
        return False
    head = Checkpoint.head_of(records)
    if head is not None:
        return head == checkpoint
    return checkpoint.record_count == 0 and checkpoint.head_hash == GENESIS


def _read_jsonl_records(path: str | Path) -> list[dict[str, Any]]:
    text = Path(path).read_text(encoding="utf-8")
    records: list[dict[str, Any]] = []
    for line_no, line in enumerate(text.split("\n"), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"line {line_no} is not valid JSON: {exc}") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"line {line_no} is not a JSON object")
        records.append(obj)
    return records


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    cmd = args[0] if args else None
    if cmd == "verify":
        if len(args) != 2:
            print("usage: python -m probe_runtime.hash_chain verify <file.jsonl>", file=sys.stderr)
            return 1
        try:
            records = _read_jsonl_records(args[1])
        except (OSError, UnicodeError, ValueError) as exc:
            print(str(exc), file=sys.stderr)
            return 1
        if verify_chain(records):
            print(f"intact: {len(records)} records verified")
            return 0
        print("NOT intact: chain verification failed")
        return 1
    if cmd == "anchor":
        if len(args) != 3:
            print(
                "usage: python -m probe_runtime.hash_chain anchor <file.jsonl> <checkpoint.json>",
                file=sys.stderr,
            )
            return 1
        try:
            records = _read_jsonl_records(args[1])
        except (OSError, UnicodeError, ValueError) as exc:
            print(str(exc), file=sys.stderr)
            return 1
        try:
            cp_raw = json.loads(Path(args[2]).read_text(encoding="utf-8"))
        except (OSError, UnicodeError) as exc:
            print(f"cannot read {args[2]}: {exc}", file=sys.stderr)
            return 1
        except json.JSONDecodeError as exc:
            print(f"checkpoint is not valid JSON: {exc}", file=sys.stderr)
            return 1
        checkpoint = Checkpoint.from_json(cp_raw)
        if checkpoint is None:
            print("checkpoint is not a claim-act.checkpoint.v1 object", file=sys.stderr)
            return 1
        if verify_against_checkpoint(records, checkpoint):
            print(
                f"anchored: {checkpoint.record_count} records, "
                f"head {checkpoint.head_hash[:16]} matches the checkpoint"
            )
            return 0
        print("NOT anchored: chain and checkpoint disagree, or the chain is not intact")
        return 1
    print(
        "usage: python -m probe_runtime.hash_chain <verify|anchor> ...",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
