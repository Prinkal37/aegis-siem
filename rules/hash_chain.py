"""Batch hash chain (REQ-5.2, REQ-5.3, DATA-2): pure functions shared by the sealing worker and /verify.

Every few minutes the worker takes all unsealed events and seals them into one block:
    block_hash = SHA-256( previous block_hash + serialized batch )
Changing, adding or deleting any sealed event changes its block's hash, so /verify can name the block.
To hide that, an attacker would have to recompute that block AND every block after it.

The serialization must be byte-for-byte identical when sealing and when verifying,
so it is defined once, here, and both sides call it.
"""
import hashlib
import json
from datetime import timezone

# The event columns that are sealed, in this order. ingested_at and block_id are left out on purpose:
# block_id is set by the sealing itself, and ingested_at is bookkeeping, not evidence.
SEALED_COLUMNS = ("event_id", "source_id", "event_time", "event_type", "outcome", "username", "source_ip", "raw")

# SQL both sides use to read a block's events, in a fixed order.
EVENTS_SQL_ORDER = "ORDER BY event_id"


def _normalize(column: str, value):
    """Turn a database value into a JSON value that is always written the same way."""
    if value is None:
        return None
    if column == "event_time":
        return value.astimezone(timezone.utc).isoformat()   # always UTC, always ISO
    if column in ("event_id", "source_ip"):
        return str(value)                                   # UUID / INET -> text
    return value                                            # ints, text, and the raw dict


def serialize_batch(rows) -> str:
    """rows: tuples in SEALED_COLUMNS order, already sorted by event_id. Returns canonical JSON text."""
    records = [{col: _normalize(col, val) for col, val in zip(SEALED_COLUMNS, row)} for row in rows]
    # sort_keys + fixed separators: same data -> same text -> same hash, every time
    return json.dumps(records, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_block_hash(prev_hash: str | None, payload: str) -> str:
    """SHA-256 over the previous block's hash plus this block's serialized events (hex, 64 chars)."""
    return hashlib.sha256(((prev_hash or "") + payload).encode("utf-8")).hexdigest()


def verify_blocks(blocks, events_by_block, hash_before_first=None):
    """Recompute a run of consecutive blocks.

    blocks:            list of (block_id, prev_hash, block_hash, row_count), ordered by block_id
    events_by_block:   {block_id: rows in SEALED_COLUMNS order, sorted by event_id}
    hash_before_first: the stored block_hash of the block just before blocks[0] (None if it is the first ever)

    Returns (ok, first_broken_block_id, reason).
    """
    expected_prev = hash_before_first
    for block_id, prev_hash, block_hash, row_count in blocks:
        rows = events_by_block.get(block_id, [])
        if prev_hash != expected_prev:
            return False, block_id, "link broken: prev_hash does not match the previous block"
        if len(rows) != row_count:
            return False, block_id, f"row count changed: sealed {row_count}, found {len(rows)}"
        if compute_block_hash(prev_hash, serialize_batch(rows)) != block_hash:
            return False, block_id, "content changed: recomputed hash does not match"
        expected_prev = block_hash
    return True, None, "chain intact"
