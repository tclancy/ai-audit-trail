"""Approved.from_wire enforces SPEC §6 rules 1–7 (I1); Receipt.verify; Keyring strictness.

Every receipt here is a committed vector line or a re-signing of one with the published
gate-test-1 seed. Nothing parses leniently: malformed keyrings are built from canonical bytes
and then broken on purpose.
"""

from __future__ import annotations

import base64
import copy
import dataclasses
import hashlib
import json
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from audittrail.anchor import AnchorReceipt
from audittrail.approved import (
    Approved,
    Candidate,
    GateError,
    InMemorySeenStore,
    SeenStore,
)
from audittrail.keyring import Keyring, KeyringError
from audittrail.log import DecisionFields, Log, Receipt
from audittrail.reasons import Reasons
from audittrail.record import ZERO_HASH, Record, SchemaError, canonical_bytes, parse_object
from audittrail.signing import DOMAIN_RECORD, SoftwareSigner

SPEC = Path(__file__).resolve().parents[3] / "spec"
VECTORS = SPEC / "vectors"
APPROVE_TS = datetime(2026, 10, 10, 0, 0, 1, tzinfo=UTC)
"""`ts` of the decision-approve vector's decision line."""


def vector_lines(name: str) -> list[bytes]:
    """The lines of one vector's single log file, without newlines."""
    [log] = sorted((VECTORS / name).glob("*.jsonl"))
    data = log.read_bytes()
    assert data.endswith(b"\n")
    return data.removesuffix(b"\n").split(b"\n")


class UnaskedSink:
    """A sink for tests that never anchor: asking it fails the test."""

    def append(self, submission: bytes) -> AnchorReceipt:
        """Fail: nothing in these tests anchors."""
        raise AssertionError("a test that does not anchor asked the sink")


def seed(kid: str) -> bytes:
    """The published seed for `kid` from `spec/test-seed.txt`."""
    for raw in (SPEC / "test-seed.txt").read_text(encoding="ascii").splitlines():
        fields = raw.split()
        if fields and not fields[0].startswith("#") and fields[1] == kid:
            return bytes.fromhex(fields[0])
    raise KeyError(kid)


class Cart:
    """A Candidate whose canonical bytes hash to the decision-approve vector's `cart_hash`."""

    def __init__(self, amount: int = 100) -> None:
        """Hold the one value the tests vary."""
        self.amount = amount

    def canonical_bytes(self) -> bytes:
        """JCS of the synthetic cart the vectors were generated from."""
        return canonical_bytes({"account": "acct-0001", "amount": self.amount})


class EmptyCart:
    """A Candidate with no bytes at all."""

    def canonical_bytes(self) -> bytes:
        """Return nothing."""
        return b""


@pytest.fixture
def keyring() -> Keyring:
    """The shared vector keyring: gate-test-1 for every seq, sink-test-1."""
    return Keyring.load(VECTORS / "keyring.json")


@pytest.fixture
def rotation_keyring() -> Keyring:
    """gate-test-1 valid 0..2, gate-test-2 from 3, sink-test-1."""
    return Keyring.load(VECTORS / "positive" / "rotation" / "keyring.json")


@pytest.fixture
def approve_line() -> bytes:
    """The decision-approve vector's decision line (seq 1, gate-test-1)."""
    return vector_lines("positive/decision-approve")[1]


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> None:
    """Freeze `now` at 30 s after the approve vector's `ts`."""
    monkeypatch.setattr(
        "audittrail.approved._now", lambda: APPROVE_TS.replace(second=31), raising=True
    )


def from_wire(line: bytes, keyring: Keyring, **overrides: Any) -> Approved:
    """`Approved.from_wire` with the approve vector's binding values unless overridden."""
    kwargs: dict[str, Any] = {
        "reasons": Reasons.load(SPEC / "reasons.txt"),
        "candidate": Cart(),
        "app": "test-app",
        "log_id": "test",
        "max_age_s": 60,
        "seen": InMemorySeenStore(),
    }
    kwargs.update(overrides)
    return Approved.from_wire(line, keyring, **kwargs)


def resigned(line: bytes, **changes: Any) -> bytes:
    """The line with `changes` applied and re-signed by gate-test-1, as canonical bytes."""
    return signed_with("gate-test-1", line, **changes)


def signed_with(seed_of: str, line: bytes, **changes: Any) -> bytes:
    """The line with `changes` applied, signed with the published seed of the kid `seed_of`.

    Does not set the record's `kid`; a caller that wants it to name the signer passes it.
    """
    fields = dataclasses.asdict(Record.from_line(line))
    fields.update(changes)
    del fields["sig"]
    signer = SoftwareSigner(seed_of, seed(seed_of))
    signature = signer.sign(DOMAIN_RECORD, canonical_bytes(fields))
    fields["sig"] = "ed25519:" + base64.b64encode(signature).decode("ascii")
    return canonical_bytes(fields)


def keyring_bytes(**changes: Any) -> bytes:
    """Canonical bytes of the shared vector keyring with top-level `changes` applied."""
    obj = parse_object((VECTORS / "keyring.json").read_bytes().removesuffix(b"\n"))
    obj.update(changes)
    return canonical_bytes(obj)


def key_bytes(**changes: Any) -> bytes:
    """Canonical keyring bytes with `changes` applied to the gate-test-1 entry."""
    obj = parse_object((VECTORS / "keyring.json").read_bytes().removesuffix(b"\n"))
    obj["keys"][0].update(changes)
    return canonical_bytes(obj)


@pytest.fixture
def dev(monkeypatch: pytest.MonkeyPatch) -> None:
    """Set `AUDITTRAIL_DEV=1` for one test."""
    monkeypatch.setenv("AUDITTRAIL_DEV", "1")


# --- the positive case -------------------------------------------------------


def test_the_approve_vector_is_approved_once(
    approve_line: bytes, keyring: Keyring, clock: None
) -> None:
    """Every §6 rule holds for the vector; the same line a second time is rule 7."""
    seen = InMemorySeenStore()
    approved = from_wire(approve_line, keyring, seen=seen)
    assert isinstance(approved, Approved)
    assert approved.line == approve_line
    assert approved.entry.seq == 1
    assert approved.entry.request_id == "01JAR000000000000000000001"
    with pytest.raises(GateError, match="rule 7"):
        from_wire(approve_line, keyring, seen=seen)


def test_rotation_vector_decision_under_the_new_key_is_approved(
    rotation_keyring: Keyring, monkeypatch: pytest.MonkeyPatch
) -> None:
    """seq 3 signed by gate-test-2 verifies under its window; its ts is 00:00:03."""
    monkeypatch.setattr("audittrail.approved._now", lambda: APPROVE_TS.replace(second=10))
    line = vector_lines("positive/rotation")[3]
    assert from_wire(line, rotation_keyring).entry.kid == "gate-test-2"


# --- rule 1: canonical, schema, decision, approve ---------------------------


def test_rule_1_rejects_non_canonical_bytes(
    approve_line: bytes, keyring: Keyring, clock: None
) -> None:
    """A trailing newline, a flipped byte, a space: none is the line."""
    for bad in (
        approve_line + b"\n",
        approve_line.replace(b'"canary":"pass"', b'"canary": "pass"'),
        approve_line[:-5] + b"A" + approve_line[-4:],
        b"",
    ):
        with pytest.raises(GateError, match="rule 1: (?!not a|reason is not)"):
            from_wire(bad, keyring)


def test_rule_1_rejects_a_reject_record_and_a_non_decision_record(
    keyring: Keyring, clock: None
) -> None:
    """A valid, signed `reject` is not an approval; a boot record is not a decision."""
    with pytest.raises(GateError, match="rule 1: not an approval"):
        from_wire(vector_lines("positive/decision-reject")[1], keyring)
    with pytest.raises(GateError, match="rule 1: not a(n approval| decision record)"):
        from_wire(vector_lines("positive/genesis-boot")[0], keyring)


@pytest.mark.parametrize(
    "change",
    [
        {"oracle": "mismatch"},
        {"oracle": "timeout"},
        {"reason": "R_POLICY_DENY"},
        {"reason": "R_BOOT"},
    ],
    ids=["mismatch", "timeout", "wrong-reason", "reserved-reason"],
)
def test_rule_1_rejects_an_approval_that_is_not_an_oracle_match(
    approve_line: bytes, keyring: Keyring, clock: None, dev: None, change: dict[str, str]
) -> None:
    """Signed by the gate key, bound, fresh and unseen: only SPEC §3.4 refuses it (issue #28).

    The same line re-signed with no change is approved, so the refusal is the change's.
    """
    from_wire(resigned(approve_line), keyring)
    with pytest.raises(GateError, match="rule 1"):
        from_wire(resigned(approve_line, **change), keyring)


@pytest.mark.parametrize(
    "file",
    [b"[v=2]\nR_ORACLE_MATCH\n", b"[v=1]\nR_ORACLE_MISMATCH\nR_BOOT\n"],
    ids=["version-not-in-file", "code-not-in-section"],
)
def test_rule_1_rejects_a_reason_the_consumers_reasons_file_does_not_list(
    approve_line: bytes, keyring: Keyring, clock: None, file: bytes
) -> None:
    """Issue #29: the approve vector, refused only because of the consumer's own reasons file.

    The refusal leaves `request_id` unseen: the same store then accepts the same line under
    a file that lists the code.
    """
    seen = InMemorySeenStore()
    with pytest.raises(GateError, match="rule 1: reason"):
        from_wire(approve_line, keyring, reasons=Reasons.from_bytes(file), seen=seen)
    listed = Reasons.from_bytes(b"[v=1]\nR_ORACLE_MATCH\n")
    assert from_wire(approve_line, keyring, reasons=listed, seen=seen).line == approve_line


def test_rule_1_rejects_a_record_naming_a_reasons_version_the_file_lacks(
    approve_line: bytes, keyring: Keyring, clock: None, dev: None
) -> None:
    """A correctly signed approval with `reason_v` 2 is refused under the committed file."""
    from_wire(resigned(approve_line), keyring)
    with pytest.raises(GateError, match="rule 1: reason"):
        from_wire(resigned(approve_line, reason_v=2), keyring)


def test_reasons_of_the_wrong_type_is_a_caller_bug(
    approve_line: bytes, keyring: Keyring, clock: None
) -> None:
    """A path, a set of codes or None where a `Reasons` belongs is a `TypeError`, not a refusal."""
    for bad in (SPEC / "reasons.txt", {"R_ORACLE_MATCH"}, None):
        with pytest.raises(TypeError, match="reasons"):
            from_wire(approve_line, keyring, reasons=bad)


def test_rule_1_a_non_bytes_line_is_refused(keyring: Keyring, clock: None) -> None:
    """A str, even of the right characters, is not wire bytes."""
    with pytest.raises(GateError, match="rule 1: line is not bytes"):
        from_wire(vector_lines("positive/decision-approve")[1].decode("ascii"), keyring)  # type: ignore[arg-type]


# --- rule 2: signature, role, window, not retired ----------------------------


def test_rule_2_rejects_a_kid_outside_its_window(
    rotation_keyring: Keyring, clock: None, dev: None
) -> None:
    """Past the end of one key's window, and before the start of another's: both refused.

    The retired-kid vector's seq 4 is signed by gate-test-1, whose window ends at 2; that
    key is also retired, and either reason is a correct refusal. The approve line re-signed
    by gate-test-2 at seq 1 and at seq 2 is below that key's start at 3; that key is not
    retired, so only the lower bound of the window refuses it, and at seq 3 it is approved.
    """
    line = vector_lines("negative/retired-kid")[4]
    with pytest.raises(GateError, match="rule 2: (seq is outside the kid's window|kid is retired)"):
        from_wire(line, rotation_keyring)
    approve = vector_lines("positive/decision-approve")[1]
    assert not rotation_keyring.retired("gate-test-2")
    for seq in (1, 2):
        early = signed_with("gate-test-2", approve, kid="gate-test-2", seq=seq)
        with pytest.raises(GateError, match="rule 2: seq is outside the kid's window"):
            from_wire(early, rotation_keyring)
    at_start = signed_with("gate-test-2", approve, kid="gate-test-2", seq=3)
    assert from_wire(at_start, rotation_keyring).entry.seq == 3


def test_a_closed_window_still_has_its_lower_bound(clock: None, dev: None) -> None:
    """A key valid for seq 3 to 5 does not cover seq 2, and does cover 3 and 5.

    Asked of the keyring directly, because a consumer refuses a key with an end to its
    window as retired whatever the seq.
    """
    obj = parse_object((VECTORS / "positive" / "rotation" / "keyring.json").read_bytes()[:-1])
    obj["keys"][1]["valid_to_seq"] = 5
    closed = Keyring.from_bytes(canonical_bytes(obj))
    approve = vector_lines("positive/decision-approve")[1]
    for seq in (3, 5):
        inside = signed_with("gate-test-2", approve, kid="gate-test-2", seq=seq)
        closed.check_record_signature(Record.from_line(inside))
    for seq in (2, 6):
        outside = signed_with("gate-test-2", approve, kid="gate-test-2", seq=seq)
        with pytest.raises(KeyringError, match="seq is outside the kid's window"):
            closed.check_record_signature(Record.from_line(outside))


def test_a_key_window_includes_both_of_its_ends(rotation_keyring: Keyring) -> None:
    """Every line of the rotation vector verifies: seq 2 under 0..2 and seq 3 under 3..

    The rotation record at seq 2 is the last its key may sign and the record at seq 3 is the
    first the next key may sign, so a window that excluded either end would refuse one.
    """
    records = [Record.from_line(line) for line in vector_lines("positive/rotation")]
    assert [(r.seq, r.kid) for r in records[2:4]] == [(2, "gate-test-1"), (3, "gate-test-2")]
    for record in records:
        rotation_keyring.check_record_signature(record)


def test_rule_2_the_window_belongs_to_the_keyring_not_the_line(
    keyring: Keyring, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The same seq-4 line is approved under a keyring where gate-test-1 is never retired."""
    monkeypatch.setattr("audittrail.approved._now", lambda: APPROVE_TS.replace(second=10))
    line = vector_lines("negative/retired-kid")[4]
    assert from_wire(line, keyring).entry.seq == 4


def test_rule_2_rejects_a_retired_key_even_inside_its_window(
    rotation_keyring: Keyring, clock: None
) -> None:
    """seq 1 by gate-test-1 is inside 0..2, but the key is retired; no grace (issue #77)."""
    line = vector_lines("positive/rotation")[1]
    with pytest.raises(GateError, match="rule 2: kid is retired"):
        from_wire(line, rotation_keyring)


def test_rule_2_rejects_a_tampered_signature(
    approve_line: bytes, keyring: Keyring, clock: None, dev: None
) -> None:
    """A changed signature character, and a body signed by another published key, both refuse."""
    fields = dataclasses.asdict(Record.from_line(approve_line))
    sig = fields["sig"]
    changed = sig[:20] + ("A" if sig[20] != "A" else "B") + sig[21:]
    with pytest.raises(GateError, match="rule 2: signature does not verify"):
        from_wire(canonical_bytes({**fields, "sig": changed}), keyring)
    signer = SoftwareSigner("gate-test-2", seed("gate-test-2"))
    del fields["sig"]
    signature = signer.sign(DOMAIN_RECORD, canonical_bytes(fields))
    fields["sig"] = "ed25519:" + base64.b64encode(signature).decode("ascii")
    with pytest.raises(GateError, match="rule 2: signature does not verify"):
        from_wire(canonical_bytes(fields), keyring)


def test_rule_2_rejects_a_non_canonical_base64_signature(
    approve_line: bytes, keyring: Keyring, clock: None
) -> None:
    """The vector's sig ends `A==`; `B==` decodes to the same 64 bytes but is another line.

    One valid line per (contents, key) (SPEC §3.2) holds only if the encoding is canonical,
    so the malleable copy is refused even though the signature bytes verify.
    """
    fields = dataclasses.asdict(Record.from_line(approve_line))
    sig = fields["sig"]
    assert sig.endswith("A==")
    malleable = sig[:-3] + "B=="
    assert base64.b64decode(malleable[8:]) == base64.b64decode(sig[8:])
    with pytest.raises(GateError, match="rule 2: sig is not canonical base64"):
        from_wire(canonical_bytes({**fields, "sig": malleable}), keyring)


def test_rule_2_rejects_an_unknown_kid_and_a_sink_role(
    approve_line: bytes, keyring: Keyring, clock: None
) -> None:
    """A keyring without the kid, and one where the kid's role is sink."""
    without = Keyring.from_bytes(keyring_bytes(keys=[parse_object(keyring_bytes())["keys"][1]]))
    with pytest.raises(GateError, match="rule 2: kid is not in the keyring"):
        from_wire(approve_line, without)
    as_sink = Keyring.from_bytes(key_bytes(role="sink"))
    with pytest.raises(GateError, match="rule 2: kid is not a gate key"):
        from_wire(approve_line, as_sink)


# --- rule 3: log_id ----------------------------------------------------------


def test_rule_3_rejects_another_log_id(approve_line: bytes, keyring: Keyring, clock: None) -> None:
    """The consumer's configured log_id must equal the record's and the keyring's."""
    with pytest.raises(GateError, match="rule 3"):
        from_wire(approve_line, keyring, log_id="other")
    other_ring = Keyring.from_bytes(keyring_bytes(log_id="other"))
    with pytest.raises(GateError, match="rule [23]: "):
        from_wire(approve_line, other_ring, log_id="test")
    with pytest.raises(GateError, match="rule [23]: "):
        from_wire(approve_line, other_ring, log_id="other")


# --- rule 4: app -------------------------------------------------------------


def test_rule_4_rejects_another_app(approve_line: bytes, keyring: Keyring, clock: None) -> None:
    """A receipt for test-app authorizes nothing for other-app."""
    with pytest.raises(GateError, match="rule 4"):
        from_wire(approve_line, keyring, app="other-app")


# --- rule 5: cart binding ----------------------------------------------------


def test_rule_5_rejects_a_candidate_with_another_hash(
    approve_line: bytes, keyring: Keyring, clock: None, dev: None
) -> None:
    """One field off in the cart refuses; so does a zero-hash `cart_hash`, with any candidate.

    A decision record with the zero-hash in `cart_hash` is schema-valid at seq != 0, so a
    comparison that treated the zero-hash as "unbound, so anything goes" would be a bypass.
    """
    with pytest.raises(GateError, match="rule 5"):
        from_wire(approve_line, keyring, candidate=Cart(amount=101))
    unbound = resigned(approve_line, cart_hash=ZERO_HASH)
    with pytest.raises(GateError, match="rule 5"):
        from_wire(unbound, keyring, candidate=Cart())
    with pytest.raises(GateError, match="rule 5"):
        from_wire(unbound, keyring, candidate=EmptyCart())


def test_rule_5_a_candidate_whose_bytes_are_not_bytes_is_refused(
    approve_line: bytes, keyring: Keyring, clock: None
) -> None:
    """`canonical_bytes()` returning a str never hashes; the receipt is not bound to text."""

    class TextCart:
        """A Candidate that returns text."""

        def canonical_bytes(self) -> str:
            """Return the right JSON as a str, which is the wrong type."""
            return '{"account":"acct-0001","amount":100}'

    with pytest.raises(TypeError):
        from_wire(approve_line, keyring, candidate=TextCart())


# --- rule 6: freshness -------------------------------------------------------


def test_rule_6_rejects_a_receipt_older_than_max_age(
    approve_line: bytes, keyring: Keyring, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Exactly max_age_s old passes; one millisecond more does not."""
    monkeypatch.setattr("audittrail.approved._now", lambda: APPROVE_TS.replace(minute=1, second=1))
    assert from_wire(approve_line, keyring).entry.seq == 1
    assert from_wire(approve_line, keyring, max_age_s=2**53 - 1).entry.seq == 1
    monkeypatch.setattr(
        "audittrail.approved._now",
        lambda: APPROVE_TS.replace(minute=1, second=1, microsecond=1000),
    )
    with pytest.raises(GateError, match="rule 6: receipt is older"):
        from_wire(approve_line, keyring)


def test_rule_6_does_not_floor_the_age_to_whole_milliseconds(
    approve_line: bytes, keyring: Keyring, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One microsecond past either bound is refused (issue #27); exactly at a bound it is not.

    A microsecond is `datetime`'s resolution, so this is the tightest probe there is. The
    age used to be rounded down to milliseconds first, which let a receipt up to 0.999 ms
    too old through.
    """

    def now_is(offset: timedelta) -> None:
        """Put the consumer's clock `offset` after the receipt's ts."""
        monkeypatch.setattr("audittrail.approved._now", lambda: APPROVE_TS + offset)

    now_is(timedelta(seconds=60))
    assert from_wire(approve_line, keyring).entry.seq == 1
    now_is(timedelta(seconds=60, microseconds=1))
    with pytest.raises(GateError, match="older than max_age_s"):
        from_wire(approve_line, keyring)
    now_is(timedelta(seconds=-60))
    assert from_wire(approve_line, keyring).entry.seq == 1
    now_is(timedelta(seconds=-60, microseconds=-1))
    with pytest.raises(GateError, match="ahead of now"):
        from_wire(approve_line, keyring)


def test_rule_6_measures_from_the_milliseconds_of_the_ts(
    keyring: Keyring, monkeypatch: pytest.MonkeyPatch, dev: None
) -> None:
    """A `ts` ending `.999`: both bounds sit 999 ms later than for the same second at `.000`."""
    line = resigned(vector_lines("positive/decision-approve")[1], ts="2026-10-10T00:00:01.999Z")
    ts = APPROVE_TS + timedelta(milliseconds=999)

    def now_is(offset: timedelta) -> None:
        """Put the consumer's clock `offset` after the receipt's ts."""
        monkeypatch.setattr("audittrail.approved._now", lambda: ts + offset)

    now_is(timedelta(seconds=60))
    assert from_wire(line, keyring).entry.seq == 1
    now_is(timedelta(seconds=60, microseconds=1))
    with pytest.raises(GateError, match="older than max_age_s"):
        from_wire(line, keyring)
    now_is(timedelta(seconds=-60))
    assert from_wire(line, keyring).entry.seq == 1
    now_is(timedelta(seconds=-60, microseconds=-1))
    with pytest.raises(GateError, match="ahead of now"):
        from_wire(line, keyring)


def test_rule_6_rejects_a_receipt_dated_further_ahead_than_skew(
    approve_line: bytes, keyring: Keyring, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Exactly skew_s ahead passes; one millisecond more does not; skew_s=0 allows no lead."""

    def now_is(lead: timedelta) -> None:
        """Put the consumer's clock `lead` behind the receipt's ts."""
        monkeypatch.setattr("audittrail.approved._now", lambda: APPROVE_TS - lead)

    now_is(timedelta(seconds=60))
    assert from_wire(approve_line, keyring).entry.seq == 1
    now_is(timedelta(seconds=60, milliseconds=1))
    with pytest.raises(GateError, match="rule 6: receipt is dated"):
        from_wire(approve_line, keyring)
    now_is(timedelta(seconds=5))
    assert from_wire(approve_line, keyring, skew_s=5).entry.seq == 1
    with pytest.raises(GateError, match="rule 6: receipt is dated"):
        from_wire(approve_line, keyring, skew_s=4)
    now_is(timedelta(milliseconds=1))
    with pytest.raises(GateError, match="rule 6: receipt is dated"):
        from_wire(approve_line, keyring, skew_s=0)
    now_is(timedelta(0))
    assert from_wire(approve_line, keyring, skew_s=0).entry.seq == 1


@pytest.mark.parametrize(
    "ts",
    [
        "0000-10-10T00:00:01.000Z",
        "2026-13-10T00:00:01.000Z",
        "2026-02-29T00:00:01.000Z",
        "2026-10-10T24:00:01.000Z",
        "2026-10-10T00:60:01.000Z",
        "2026-10-10T00:00:60.000Z",
    ],
)
def test_a_receipt_whose_ts_names_no_instant_is_refused_by_rule_1(
    keyring: Keyring, clock: None, dev: None, ts: str
) -> None:
    """Signed by the gate's key and matching the §3.1 pattern: the strict parse refuses it.

    Rule 1, before the signature is looked at and before rule 6 subtracts anything (#55).
    """
    line = vector_lines("positive/decision-approve")[1]
    assert from_wire(line, keyring).entry.seq == 1
    with pytest.raises(GateError, match="rule 1: .*ts: matches the pattern and names no UTC"):
        from_wire(resigned(line, ts=ts), keyring)


# --- rule 7: single use ------------------------------------------------------


def test_rule_7_a_refused_receipt_does_not_burn_its_request_id(
    approve_line: bytes, keyring: Keyring, clock: None
) -> None:
    """A copy refused on rule 5 leaves the id unseen; the bound copy then passes once."""
    seen = InMemorySeenStore()
    with pytest.raises(GateError, match="rule 5"):
        from_wire(approve_line, keyring, seen=seen, candidate=Cart(amount=1))
    assert from_wire(approve_line, keyring, seen=seen).entry.seq == 1
    with pytest.raises(GateError, match="rule 7"):
        from_wire(approve_line, keyring, seen=seen)


def test_rule_7_the_store_is_asked_last(approve_line: bytes, keyring: Keyring, clock: None) -> None:
    """A store that raises is never reached by a receipt that fails an earlier rule."""

    class Exploding:
        """A SeenStore that fails loudly if consulted."""

        def first_use(self, request_id: str) -> bool:
            """Raise, so the test can tell whether the store was reached."""
            raise RuntimeError("store asked")

    with pytest.raises(GateError, match="rule 4"):
        from_wire(approve_line, keyring, seen=Exploding(), app="other-app")
    with pytest.raises(GateError, match="rule 5"):
        from_wire(approve_line, keyring, seen=Exploding(), candidate=Cart(amount=1))
    with pytest.raises(GateError, match="rule 6"):
        from_wire(approve_line, keyring, seen=Exploding(), skew_s=0, max_age_s=29)
    with pytest.raises(RuntimeError):
        from_wire(approve_line, keyring, seen=Exploding())


def test_rule_7_a_receipt_refused_as_not_yet_valid_can_still_be_used_once(
    approve_line: bytes, keyring: Keyring, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A receipt dated ahead of the consumer's clock is refused without marking its id.

    One second before the receipt's `ts` with no skew allowed it is rule 6; with the clock
    caught up, the same store approves it, then refuses the replay.
    """
    seen = InMemorySeenStore()
    monkeypatch.setattr("audittrail.approved._now", lambda: APPROVE_TS - timedelta(seconds=1))
    with pytest.raises(GateError, match="rule 6: receipt is dated"):
        from_wire(approve_line, keyring, seen=seen, skew_s=0)
    monkeypatch.setattr("audittrail.approved._now", lambda: APPROVE_TS)
    assert from_wire(approve_line, keyring, seen=seen, skew_s=0).entry.seq == 1
    with pytest.raises(GateError, match="rule 7"):
        from_wire(approve_line, keyring, seen=seen, skew_s=0)


class Answering:
    """A SeenStore that answers every id with whatever it was built with."""

    def __init__(self, result: object) -> None:
        """Hold the canned answer."""
        self.result = result

    def first_use(self, request_id: str) -> bool:
        """Return the canned answer, whatever its type."""
        return self.result  # type: ignore[return-value]


@pytest.mark.parametrize("result", ["yes", 1, None, 0, object()])
def test_rule_7_an_answer_that_is_not_a_bool_is_a_type_error(
    approve_line: bytes, keyring: Keyring, clock: None, result: object
) -> None:
    """A truthy string or a 1 is not True and a 0 is not False: the store is broken, not asked."""
    with pytest.raises(TypeError, match="not a bool"):
        from_wire(approve_line, keyring, seen=Answering(result))


def test_rule_7_false_is_a_refusal_and_true_is_first_use(
    approve_line: bytes, keyring: Keyring, clock: None
) -> None:
    """The two bools are the only answers that are not an error, and only True approves."""
    with pytest.raises(GateError, match="rule 7"):
        from_wire(approve_line, keyring, seen=Answering(False))
    assert from_wire(approve_line, keyring, seen=Answering(True)).entry.seq == 1


def test_in_memory_seen_store_is_first_use_once_across_threads() -> None:
    """Exactly one of many concurrent first_use calls for one id returns True."""
    store = InMemorySeenStore()
    assert store.first_use("01JAR000000000000000000001")
    assert not store.first_use("01JAR000000000000000000001")
    results: list[bool] = []
    barrier = threading.Barrier(16)

    def race() -> None:
        """Call first_use for one id once every thread has started."""
        barrier.wait()
        results.append(store.first_use("01JAR000000000000000000002"))

    threads = [threading.Thread(target=race) for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count(True) == 1
    with pytest.raises(SchemaError):
        store.first_use("not a ulid")
    assert isinstance(store, SeenStore)
    assert isinstance(Cart(), Candidate)


# --- parameters are rule-checked (I8) and types are exact --------------------


@pytest.mark.parametrize(
    "overrides",
    [
        {"app": "Test App"},
        {"app": ""},
        {"log_id": "test\n"},
        {"max_age_s": 0},
        {"max_age_s": -1},
        {"max_age_s": True},
        {"max_age_s": 60.0},
        {"max_age_s": 2**53},
        {"skew_s": -1},
        {"skew_s": False},
        {"skew_s": 60.0},
        {"skew_s": 2**53},
    ],
)
def test_binding_parameters_are_validated(
    approve_line: bytes, keyring: Keyring, clock: None, overrides: dict[str, Any]
) -> None:
    """Free text or an out-of-range age is a SchemaError before any rule runs."""
    with pytest.raises(SchemaError):
        from_wire(approve_line, keyring, **overrides)


def test_wrong_object_types_are_type_errors(
    approve_line: bytes, keyring: Keyring, clock: None
) -> None:
    """A keyring, candidate, or store of the wrong shape is a programming error, not a refusal."""
    with pytest.raises(TypeError):
        from_wire(approve_line, {"keys": []})  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        from_wire(approve_line, keyring, candidate=b"bytes are not a candidate")
    with pytest.raises(TypeError):
        from_wire(approve_line, keyring, seen=set())


# --- hygiene -----------------------------------------------------------------


def test_approved_has_no_constructor_but_from_wire(
    approve_line: bytes, keyring: Keyring, clock: None
) -> None:
    """Direct construction, subclassing, copying, and attribute assignment all raise."""
    with pytest.raises(TypeError):
        Approved()
    with pytest.raises(TypeError):
        Approved(approve_line)
    with pytest.raises(TypeError):

        class Sub(Approved):  # type: ignore[misc]
            """Never constructed; the class statement must raise."""

    approved = from_wire(approve_line, keyring)
    with pytest.raises(TypeError):
        copy.copy(approved)
    with pytest.raises(TypeError):
        approved.line = b""
    with pytest.raises(TypeError):
        del approved.entry
    assert "sig" not in repr(approved)


# --- Receipt.verify ----------------------------------------------------------


@pytest.fixture
def receipt(tmp_path: Path, dev: None) -> Receipt:
    """A receipt from a fresh log written by gate-test-1."""
    log = Log(
        tmp_path,
        "test",
        SoftwareSigner("gate-test-1", seed("gate-test-1")),
        reasons=Reasons.load(SPEC / "reasons.txt"),
        keyring_path=SPEC / "vectors" / "keyring.json",
        anchor=UnaskedSink(),
        actor="spiffe://test.local/gate",
        template_hash="sha256:" + hashlib.sha256(b"test-template-v1").hexdigest(),
        model_id="test-model-1",
        policy_hash="sha256:" + hashlib.sha256(b"test-policy-v1").hexdigest(),
    )
    return log.record(
        DecisionFields(
            actor="spiffe://test.local/app/test-app",
            app="test-app",
            template_hash="sha256:" + hashlib.sha256(b"test-template-v1").hexdigest(),
            model_id="test-model-1",
            policy_hash="sha256:" + hashlib.sha256(b"test-policy-v1").hexdigest(),
            input_ref="sha256:" + hashlib.sha256(b"input").hexdigest(),
            cart_hash="sha256:" + hashlib.sha256(Cart().canonical_bytes()).hexdigest(),
            oracle="match",
            oracle_ref="sha256:" + hashlib.sha256(b"oracle").hexdigest(),
            decision="approve",
            reason="R_ORACLE_MATCH",
            canary="pass",
        )
    )


def test_receipt_verifies_under_the_gate_key_only(
    receipt: Receipt, keyring: Keyring, rotation_keyring: Keyring
) -> None:
    """True under any keyring whose gate key window covers seq 1; False otherwise.

    The rotation keyring retires gate-test-1 at seq 2, which still covers this receipt's seq 1:
    `verify` proves signing, and retirement is `Approved.from_wire`'s concern.
    """
    assert receipt.verify(keyring) is True
    assert receipt.verify(rotation_keyring) is True
    seq_zero_only = Keyring.from_bytes(key_bytes(valid_to_seq=0))
    assert receipt.verify(seq_zero_only) is False
    sink_only = Keyring.from_bytes(keyring_bytes(keys=[parse_object(keyring_bytes())["keys"][1]]))
    assert receipt.verify(sink_only) is False
    assert receipt.verify(Keyring.from_bytes(keyring_bytes(log_id="other"))) is False
    assert receipt.verify(Keyring.from_bytes(key_bytes(role="sink"))) is False
    with pytest.raises(TypeError):
        receipt.verify({"keys": []})  # type: ignore[arg-type]


def test_a_fresh_receipt_is_approved_from_its_line(
    receipt: Receipt, keyring: Keyring, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The writer's receipt bytes and the consumer's from_wire agree on the same keyring."""
    approved = from_wire(receipt.line, keyring)
    assert approved.entry.hash() == receipt.entry.hash()


# --- Keyring strictness (SPEC §3.8) ------------------------------------------


def test_keyring_loads_the_vector_files(keyring: Keyring, rotation_keyring: Keyring) -> None:
    """Both committed keyrings load; log_id and windows are what the files say."""
    assert keyring.log_id == "test"
    assert keyring.retired("gate-test-1") is False
    assert rotation_keyring.retired("gate-test-1") is True
    assert rotation_keyring.retired("gate-test-2") is False
    with pytest.raises(KeyringError):
        keyring.retired("gate-test-9")


def test_a_key_retired_at_seq_0_is_retired() -> None:
    """A window of 0..0 has a `valid_to_seq`, and 0 is as much a retirement as any other."""
    ring = Keyring.from_bytes(key_bytes(valid_to_seq=0))
    assert ring.retired("gate-test-1") is True


def test_keyring_load_requires_one_canonical_line_with_newline(tmp_path: Path) -> None:
    """No trailing newline, two lines, or a non-canonical body are each refused."""
    good = (VECTORS / "keyring.json").read_bytes()
    for bad in (good[:-1], good + good, b" " + good, good.replace(b",", b", ")):
        path = tmp_path / "keyring.json"
        path.write_bytes(bad)
        with pytest.raises(KeyringError):
            Keyring.load(path)
    path = tmp_path / "keyring.json"
    path.write_bytes(good)
    assert Keyring.load(path).log_id == "test"


@pytest.mark.parametrize(
    "data",
    [
        keyring_bytes(v=2),
        keyring_bytes(v=True),
        keyring_bytes(log_id="Test"),
        keyring_bytes(extra=1),
        keyring_bytes(keys=[]),
        keyring_bytes(keys={}),
        canonical_bytes({k: v for k, v in parse_object(keyring_bytes()).items() if k != "v"}),
        key_bytes(alg="ed25519-sha512"),
        key_bytes(alg="rsa"),
        key_bytes(kid="Gate Test 1"),
        key_bytes(kid="sink-test-1"),
        key_bytes(pub="84FibkHnAn6kMb/jAJ6UvdJadGvuxGiUjWw8fF3JpUs="),
        keyring_bytes(
            keys=parse_object(keyring_bytes())["keys"]
            + [{**parse_object(keyring_bytes())["keys"][0], "kid": "gate-test-1b"}]
        ),
        key_bytes(role="admin"),
        key_bytes(role=["gate"]),
        key_bytes(role={"gate": 1}),
        key_bytes(alg=["ed25519"]),
        key_bytes(pub="TLWr9q15+/WrvMr8wmnYXNJlHtS4hbWGnyQa7fCluik"),
        key_bytes(pub="TLWr9q15+/WrvMr8wmnYXNJlHtS4hbWGnyQa7fCluil="),
        key_bytes(pub=base64.b64encode(b"\x01" * 31).decode("ascii")),
        key_bytes(pub=base64.b64encode(b"\x01" * 33).decode("ascii")),
        key_bytes(pub="TLWr9q15+_WrvMr8wmnYXNJlHtS4hbWGnyQa7fCluik="),
        key_bytes(valid_from_seq=-1),
        key_bytes(valid_from_seq=5, valid_to_seq=4),
        key_bytes(valid_from_seq=False),
        key_bytes(valid_to_seq=2**53),
        key_bytes(valid_to_seq="2"),
        key_bytes(note="x"),
        canonical_bytes(
            {
                "keys": [
                    {
                        k: v
                        for k, v in parse_object(keyring_bytes())["keys"][0].items()
                        if k != "role"
                    }
                ],
                "log_id": "test",
                "v": 1,
            }
        ),
        b"[]",
        b"{}",
        b"",
        b'{"keys":[[[[1]]]],"log_id":"test","v":1}',
    ],
)
def test_keyring_rejects_every_malformed_file(data: bytes) -> None:
    """Each variant differs from a valid keyring in exactly one rule and is refused."""
    with pytest.raises(KeyringError):
        Keyring.from_bytes(data)


def test_a_retired_key_cannot_sign_on_under_an_alias(
    rotation_keyring: Keyring, clock: None, dev: None
) -> None:
    """The alias keyring that would let gate-test-1 outlive its retirement does not load (#19)."""
    obj = parse_object((VECTORS / "positive" / "rotation" / "keyring.json").read_bytes()[:-1])
    alias = {**obj["keys"][0], "kid": "gate-test-1b", "valid_to_seq": None}
    with pytest.raises(KeyringError):
        Keyring.from_bytes(canonical_bytes({**obj, "keys": [*obj["keys"], alias]}))
    line = resigned(vector_lines("positive/rotation")[1], kid="gate-test-1b")
    with pytest.raises(GateError, match="rule 2: kid is not in the keyring"):
        from_wire(line, rotation_keyring)


def test_keyring_from_bytes_refuses_non_bytes_and_is_final() -> None:
    """A str is refused; subclassing and copying raise."""
    with pytest.raises(KeyringError):
        Keyring.from_bytes(keyring_bytes().decode("ascii"))  # type: ignore[arg-type]
    with pytest.raises(TypeError):

        class Sub(Keyring):  # type: ignore[misc]
            """Never constructed."""

    with pytest.raises(TypeError):
        copy.copy(Keyring.from_bytes(keyring_bytes()))
    with pytest.raises(TypeError):
        Keyring()


def test_keyring_exposes_no_key_material_in_repr(keyring: Keyring) -> None:
    """repr names kids only; a public key is not secret but still not a text channel."""
    text = repr(keyring)
    assert "gate-test-1" in text
    assert "TLWr9q15" not in text
    assert "pub" not in json.dumps(text)
