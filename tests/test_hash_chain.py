import uuid
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address

from rules.hash_chain import compute_block_hash, serialize_batch, verify_blocks

# Rows look exactly like what Postgres returns: UUID, int, aware datetime, text, text, text|None, IP, dict.
T = datetime(2026, 11, 28, 10, 0, tzinfo=timezone.utc)


def row(n, outcome="failure"):
    return (uuid.UUID(int=n), 1, T + timedelta(seconds=n), "ssh_login", outcome, "admin",
            ip_address("203.0.113.7"), {"line": f"attempt {n}", "port": 22})


def build_chain():
    """Two sealed blocks, the way seal_events builds them."""
    b1 = [row(1), row(2)]
    b2 = [row(3)]
    h1 = compute_block_hash(None, serialize_batch(b1))
    h2 = compute_block_hash(h1, serialize_batch(b2))
    blocks = [(1, None, h1, 2), (2, h1, h2, 1)]
    return blocks, {1: b1, 2: b2}


def test_intact_chain_verifies():
    blocks, events = build_chain()
    assert verify_blocks(blocks, events) == (True, None, "chain intact")


# The same data written in a different timezone or key order must give the same text (and hash).
def test_serialization_is_canonical():
    a = row(1)
    ist = timezone(timedelta(hours=5, minutes=30))
    b = (a[0], a[1], a[2].astimezone(ist), a[3], a[4], a[5], a[6], {"port": 22, "line": "attempt 1"})
    assert serialize_batch([a]) == serialize_batch([b])


def test_edited_row_names_its_block():
    blocks, events = build_chain()
    events[1][0] = row(1, outcome="success")              # attacker edits a sealed event
    ok, broken, reason = verify_blocks(blocks, events)
    assert (ok, broken) == (False, 1)
    assert "content changed" in reason


def test_deleted_row_is_caught():
    blocks, events = build_chain()
    events[2] = []                                        # attacker deletes the only event in block 2
    ok, broken, reason = verify_blocks(blocks, events)
    assert (ok, broken) == (False, 2)
    assert "row count" in reason


# Rewriting a block's stored hash to hide an edit breaks the NEXT block's link instead.
def test_rewritten_hash_breaks_the_next_link():
    blocks, events = build_chain()
    events[1][0] = row(1, outcome="success")
    new_h1 = compute_block_hash(None, serialize_batch(events[1]))
    blocks[0] = (1, None, new_h1, 2)                      # attacker "fixes" block 1's hash
    ok, broken, reason = verify_blocks(blocks, events)
    assert (ok, broken) == (False, 2)
    assert "link broken" in reason
