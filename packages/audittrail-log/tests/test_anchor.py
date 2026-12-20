# SPDX-License-Identifier: Apache-2.0
"""Anchor submissions, sink receipts, `FileAnchorSink` and `Log.anchor` (SPEC §3.7, §4; issue #53).

The committed `anchor` vector is the reference: its submission and its receipt are reproduced
byte for byte from the published test seeds, and its `anchor` record field for field.
"""

from __future__ import annotations

import base64
import copy
import dataclasses
import fcntl
import hashlib
import json
import os
import stat
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import audittrail.anchor as anchor_module
import audittrail.log as log_module
import pytest
from audittrail.anchor import (
    RECEIPT_FIELDS,
    SUBMISSION_FIELDS,
    AnchorError,
    AnchorReceipt,
    AnchorSink,
    FileAnchorSink,
    parse_submission,
    signed_submission,
)
from audittrail.log import DecisionFields, Log, LogUnavailable
from audittrail.reasons import Reasons
from audittrail.record import ZERO_HASH, Record, SchemaError, canonical_bytes
from audittrail.signing import (
    DOMAIN_ANCHOR,
    DOMAIN_ANCHOR_RECEIPT,
    DOMAIN_RECORD,
    SigningError,
    SoftwareSigner,
)
from audittrail_verify.checks import verify_lines
from audittrail_verify.keyring import load_keyring
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

SPEC = Path(__file__).resolve().parents[3] / "spec"
REASONS = SPEC / "reasons.txt"
KEYRING = SPEC / "vectors" / "keyring.json"
VECTOR = SPEC / "vectors" / "positive" / "anchor"
VECTOR_RECEIPT = VECTOR / "anchors" / "test" / "0000000000000001.json"

GATE = "spiffe://test.local/gate"
TEMPLATE = "sha256:" + hashlib.sha256(b"test-template-v1").hexdigest()
POLICY = "sha256:" + hashlib.sha256(b"test-policy-v1").hexdigest()

SET_PER_WRITE = {"seq", "boot", "ts", "mono", "request_id", "prev", "sig"}
"""Fields a writer draws or computes for each line; two honest writers differ in all of them."""


def seed(kid: str) -> bytes:
    """The published seed for `kid` from `spec/test-seed.txt`."""
    for raw in (SPEC / "test-seed.txt").read_text(encoding="ascii").splitlines():
        fields = raw.split()
        if fields and not fields[0].startswith("#") and fields[1] == kid:
            return bytes.fromhex(fields[0])
    raise KeyError(kid)


def public_key(kid: str) -> Ed25519PublicKey:
    """The public key for `kid` from the vectors' committed keyring."""
    ring = json.loads(KEYRING.read_text(encoding="ascii"))
    [entry] = [k for k in ring["keys"] if k["kid"] == kid]
    return Ed25519PublicKey.from_public_bytes(base64.b64decode(entry["pub"]))


def verifies(line: bytes, kid: str, domain: bytes) -> bool:
    """Whether the object's `sig` verifies under `kid`'s public key and `domain`."""
    fields = json.loads(line)
    sig = base64.b64decode(fields.pop("sig").removeprefix("ed25519:"))
    try:
        public_key(kid).verify(sig, domain + canonical_bytes(fields))
    except InvalidSignature:
        return False
    return True


def sha256_of(data: bytes) -> str:
    """`sha256:<hex>` of the bytes."""
    return "sha256:" + hashlib.sha256(data).hexdigest()


def lines_of(log_dir: Path) -> list[bytes]:
    """Every line of every log file in the directory, in order, without newlines."""
    out: list[bytes] = []
    for f in sorted(log_dir.glob("*.jsonl")):
        data = f.read_bytes()
        assert data.endswith(b"\n"), f.name
        out.extend(data.removesuffix(b"\n").split(b"\n"))
    return out


def records_of(log_dir: Path) -> list[Record]:
    """Every record in the directory, strictly parsed, in order."""
    return [Record.from_line(line) for line in lines_of(log_dir)]


def types_of(log_dir: Path) -> list[str]:
    """The `type` of every record in the directory, in order."""
    return [r.type for r in records_of(log_dir)]


def stored(sink_dir: Path) -> dict[str, bytes]:
    """Every file under the sink directory by its path relative to it."""
    return {str(p.relative_to(sink_dir)): p.read_bytes() for p in sorted(sink_dir.rglob("*.json"))}


@pytest.fixture
def signer(monkeypatch: pytest.MonkeyPatch) -> SoftwareSigner:
    """gate-test-1 as a dev signer."""
    monkeypatch.setenv("AUDITTRAIL_DEV", "1")
    return SoftwareSigner("gate-test-1", seed("gate-test-1"))


@pytest.fixture
def sink_signer(monkeypatch: pytest.MonkeyPatch) -> SoftwareSigner:
    """sink-test-1 as a dev signer."""
    monkeypatch.setenv("AUDITTRAIL_DEV", "1")
    return SoftwareSigner("sink-test-1", seed("sink-test-1"))


@pytest.fixture
def sink(tmp_path: Path, sink_signer: SoftwareSigner) -> FileAnchorSink:
    """A file sink on `tmp_path/anchors`, signing as sink-test-1."""
    return FileAnchorSink(tmp_path / "anchors", sink_signer)


def open_log(log_dir: Path, signer: SoftwareSigner, sink: AnchorSink) -> Log:
    """A Log on `log_dir`, made if it is not there, with the vectors' identity values."""
    log_dir.mkdir(exist_ok=True)
    return Log(
        log_dir,
        "test",
        signer,
        reasons=Reasons.load(REASONS),
        keyring_path=KEYRING,
        anchor=sink,
        actor=GATE,
        template_hash=TEMPLATE,
        model_id="test-model-1",
        policy_hash=POLICY,
    )


def approve() -> DecisionFields:
    """The decision the vectors' `decision-approve` record carries."""
    return DecisionFields(
        actor="spiffe://test.local/app/test-app",
        app="test-app",
        template_hash=TEMPLATE,
        model_id="test-model-1",
        policy_hash=POLICY,
        input_ref="sha256:" + hashlib.sha256(b"test-input-0001").hexdigest(),
        cart_hash="sha256:" + hashlib.sha256(b'{"account":"acct-0001","amount":100}').hexdigest(),
        oracle="match",
        oracle_ref="sha256:" + hashlib.sha256(b"acct-0001:100").hexdigest(),
        decision="approve",
        reason="R_ORACLE_MATCH",
        canary="pass",
    )


def vector_submission() -> bytes:
    """The committed submission, without its newline."""
    return (VECTOR / "submission.json").read_bytes().removesuffix(b"\n")


def vector_receipt() -> bytes:
    """The committed sink receipt, without its newline."""
    return VECTOR_RECEIPT.read_bytes().removesuffix(b"\n")


def changed(line: bytes, **members: Any) -> bytes:
    """The canonical bytes of the object in `line` with `members` set; `...` removes one."""
    fields = json.loads(line)
    for name, value in members.items():
        if value is ...:
            del fields[name]
        else:
            fields[name] = value
    return json.dumps(fields, sort_keys=True, separators=(",", ":")).encode("ascii")


class Scripted:
    """A sink that records each submission, then runs the next step of a script.

    A step is `"store"` (hand the submission to the real sink), `"fail"` (raise before the
    real sink sees it), `"store-then-fail"` (the real sink stores it, then this raises), or
    a function: the real sink stores the submission and the function turns the real
    receipt's line into the answer. Past the end of the script every call stores.
    """

    def __init__(self, real: FileAnchorSink, *script: object) -> None:
        """Keep the real sink and the script."""
        self.real = real
        self.script = list(script)
        self.seen: list[dict[str, Any]] = []

    def append(self, submission: bytes) -> AnchorReceipt:
        """Record the submission and do what the script says for this call."""
        self.seen.append(parse_submission(submission))
        step = self.script.pop(0) if self.script else "store"
        if step == "fail":
            raise ConnectionError("the sink is down")
        if step == "store-then-fail":
            self.real.append(submission)
            raise TimeoutError("the answer was lost")
        if step == "store":
            return self.real.append(submission)
        assert callable(step)
        answer: AnchorReceipt = step(self.real.append(submission).line)
        return answer

    def seqs(self) -> list[int]:
        """The `seq` of every submission seen, in order."""
        return [s["seq"] for s in self.seen]


# --- the committed vector ----------------------------------------------------


def test_the_vector_is_what_these_tests_take_it_to_be() -> None:
    """Control: a boot, a decision and an anchor record; the submission and the receipt name
    the decision; the record names the receipt. If this fails the tests below prove nothing."""
    [log] = sorted(VECTOR.glob("*.jsonl"))
    lines = log.read_bytes().removesuffix(b"\n").split(b"\n")
    records = [Record.from_line(line) for line in lines]
    assert [r.type for r in records] == ["boot", "decision", "anchor"]
    submission, receipt = json.loads(vector_submission()), json.loads(vector_receipt())
    assert set(submission) == SUBMISSION_FIELDS and set(receipt) == RECEIPT_FIELDS
    assert submission["head"] == receipt["head"] == sha256_of(lines[1])
    assert submission["seq"] == receipt["seq"] == 1
    assert records[2].cart_hash == sha256_of(lines[1])
    assert records[2].oracle_ref == sha256_of(vector_receipt())
    assert verifies(vector_submission(), "gate-test-1", DOMAIN_ANCHOR)
    assert verifies(vector_receipt(), "sink-test-1", DOMAIN_ANCHOR_RECEIPT)


def test_a_submission_is_the_committed_one_byte_for_byte(signer: SoftwareSigner) -> None:
    """Same head, seq, log and clock as the vector: the same bytes, so the same signature."""
    wanted = json.loads(vector_submission())
    made = signed_submission(
        signer, log_id="test", seq=wanted["seq"], head=wanted["head"], ts=wanted["ts"]
    )
    assert made == vector_submission()


def test_a_submission_is_signed_under_the_anchor_domain_and_no_other(
    signer: SoftwareSigner,
) -> None:
    """The gate's signature on a submission is not one a record or a receipt could carry."""
    made = signed_submission(
        signer, log_id="test", seq=7, head=ZERO_HASH, ts=json.loads(vector_submission())["ts"]
    )
    assert verifies(made, "gate-test-1", DOMAIN_ANCHOR)
    assert not verifies(made, "gate-test-1", DOMAIN_RECORD)
    assert not verifies(made, "gate-test-1", DOMAIN_ANCHOR_RECEIPT)


def test_the_file_sink_stores_the_committed_receipt_byte_for_byte(
    tmp_path: Path, sink: FileAnchorSink, monkeypatch: pytest.MonkeyPatch
) -> None:
    """At the vector's sink clock the stored file is the vector's file, at the vector's key."""
    monkeypatch.setattr(anchor_module, "_ts_now", lambda: json.loads(vector_receipt())["sink_ts"])
    receipt = sink.append(vector_submission())
    assert receipt.line == vector_receipt()
    assert stored(tmp_path / "anchors") == {
        "test/0000000000000001.json": VECTOR_RECEIPT.read_bytes()
    }


def test_an_anchor_record_matches_the_committed_one_field_for_field(
    tmp_path: Path, signer: SoftwareSigner, sink: FileAnchorSink
) -> None:
    """Boot, one decision, anchor is the vector's own sequence. Every field the writer does
    not draw per line equals the vector's, but the two that name this run's own head and
    receipt, which are held to what they must name."""
    [vector] = sorted(VECTOR.glob("*.jsonl"))
    wanted = dataclasses.asdict(Record.from_line(vector.read_bytes().splitlines()[2]))
    log = open_log(tmp_path / "log", signer, sink)
    decision = log.record(approve())
    written = dataclasses.asdict(log.anchor().entry)
    assert set(written) == set(wanted)
    for name in set(wanted) - SET_PER_WRITE - {"cart_hash", "oracle_ref"}:
        assert written[name] == wanted[name], name
    assert written["type"] == "anchor" and written["reason"] == "R_ANCHOR"
    assert written["cart_hash"] == written["prev"] == sha256_of(decision.line)
    [(key, data)] = stored(tmp_path / "anchors").items()
    assert key == "test/0000000000000001.json"
    assert written["oracle_ref"] == sha256_of(data.removesuffix(b"\n"))
    assert written["seq"] == 2


# --- Log.anchor --------------------------------------------------------------


def test_anchor_submits_the_head_signed_by_the_gate_and_the_sink_signs_the_receipt(
    tmp_path: Path, signer: SoftwareSigner, sink: FileAnchorSink
) -> None:
    """The submission names the head's seq and hash; both signatures verify in their domains."""
    seen = Scripted(sink)
    log = open_log(tmp_path / "log", signer, seen)
    head = log.record(approve())
    log.anchor()
    [submission] = seen.seen
    assert (submission["log_id"], submission["seq"], submission["kid"], submission["v"]) == (
        "test",
        1,
        "gate-test-1",
        1,
    )
    assert submission["head"] == sha256_of(head.line)
    assert verifies(canonical_bytes(submission), "gate-test-1", DOMAIN_ANCHOR)
    [data] = stored(tmp_path / "anchors").values()
    receipt = json.loads(data)
    assert verifies(data.removesuffix(b"\n"), "sink-test-1", DOMAIN_ANCHOR_RECEIPT)
    assert (receipt["head"], receipt["seq"], receipt["sink"]) == (
        submission["head"],
        1,
        "sink-test-1",
    )


def test_a_log_with_anchor_records_passes_the_verifiers_checks(
    tmp_path: Path, signer: SoftwareSigner, sink: FileAnchorSink
) -> None:
    """Checks 1 to 5 of the published verifier accept what `anchor` writes."""
    log = open_log(tmp_path / "log", signer, sink)
    log.record(approve())
    log.anchor()
    log.record(approve())
    log.anchor()
    assert types_of(tmp_path / "log") == ["boot", "decision", "anchor", "decision", "anchor"]
    assert verify_lines(lines_of(tmp_path / "log"), load_keyring(KEYRING)) is None


def test_anchors_in_a_row_each_submit_a_new_head_and_write_no_heartbeat(
    tmp_path: Path, signer: SoftwareSigner, sink: FileAnchorSink
) -> None:
    """A stored anchor moves the head by its own record, so the next call has a new seq."""
    seen = Scripted(sink)
    log = open_log(tmp_path / "log", signer, seen)
    log.anchor()
    log.anchor()
    log.anchor()
    assert seen.seqs() == [0, 1, 2]
    assert types_of(tmp_path / "log") == ["boot", "anchor", "anchor", "anchor"]


def test_a_log_is_not_opened_without_a_sink(tmp_path: Path, signer: SoftwareSigner) -> None:
    """The sink is not optional: leaving it out, or passing `None`, opens nothing."""
    (tmp_path / "log").mkdir()
    with pytest.raises(TypeError, match="anchor: not an AnchorSink"):
        open_log(tmp_path / "log", signer, None)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="anchor"):
        Log(  # type: ignore[call-arg]
            tmp_path / "log",
            "test",
            signer,
            reasons=Reasons.load(REASONS),
            keyring_path=KEYRING,
            actor=GATE,
            template_hash=TEMPLATE,
            model_id="test-model-1",
            policy_hash=POLICY,
        )
    assert list((tmp_path / "log").iterdir()) == []


@pytest.mark.parametrize("step", ["fail", "store-then-fail"])
def test_after_a_sink_failure_the_same_seq_is_never_submitted_again(
    tmp_path: Path, signer: SoftwareSigner, sink: FileAnchorSink, step: str
) -> None:
    """Issue #53, option A: the failed call writes nothing; the next writes a heartbeat so
    the head moves, and submits that. Whether or not the sink kept the first submission."""
    seen = Scripted(sink, step)
    log = open_log(tmp_path / "log", signer, seen)
    log.record(approve())
    with pytest.raises(LogUnavailable, match="the anchor sink raised"):
        log.anchor()
    assert types_of(tmp_path / "log") == ["boot", "decision"]
    receipt = log.anchor()
    assert seen.seqs() == [1, 2]
    assert types_of(tmp_path / "log") == ["boot", "decision", "heartbeat", "anchor"]
    heartbeat = records_of(tmp_path / "log")[2]
    assert receipt.entry.cart_hash == sha256_of(heartbeat.line())
    assert verify_lines(lines_of(tmp_path / "log"), load_keyring(KEYRING)) is None


def test_a_receipt_the_sink_kept_for_a_failed_call_has_no_anchor_record(
    tmp_path: Path, signer: SoftwareSigner, sink: FileAnchorSink
) -> None:
    """The lost answer leaves a receipt in the sink that no record names (SPEC §3.7). One key
    holds one receipt, and the retry went to another key."""
    seen = Scripted(sink, "store-then-fail")
    log = open_log(tmp_path / "log", signer, seen)
    with pytest.raises(LogUnavailable):
        log.anchor()
    log.anchor()
    kept = stored(tmp_path / "anchors")
    assert sorted(kept) == ["test/0000000000000000.json", "test/0000000000000001.json"]
    named = {r.oracle_ref for r in records_of(tmp_path / "log") if r.type == "anchor"}
    hashes = {key: sha256_of(data.removesuffix(b"\n")) for key, data in kept.items()}
    assert named == {hashes["test/0000000000000001.json"]}


def test_the_heartbeat_before_a_retry_carries_the_count_and_starts_it_again(
    tmp_path: Path, signer: SoftwareSigner, sink: FileAnchorSink
) -> None:
    """It is an ordinary heartbeat: `since_hb` counts the decision before it."""
    log = open_log(tmp_path / "log", signer, Scripted(sink, "fail"))
    log.record(approve())
    with pytest.raises(LogUnavailable):
        log.anchor()
    log.anchor()
    assert records_of(tmp_path / "log")[2].since_hb == 1
    assert log.heartbeat().entry.since_hb == 0


def test_a_record_written_after_a_failed_call_moves_the_head_and_no_heartbeat_is_needed(
    tmp_path: Path, signer: SoftwareSigner, sink: FileAnchorSink
) -> None:
    """The rule is about the seq, not about failure: a new head is submitted as it is."""
    seen = Scripted(sink, "fail")
    log = open_log(tmp_path / "log", signer, seen)
    with pytest.raises(LogUnavailable):
        log.anchor()
    log.record(approve())
    log.anchor()
    assert seen.seqs() == [0, 1]
    assert types_of(tmp_path / "log") == ["boot", "decision", "anchor"]


WRONG_ANSWERS: dict[str, Any] = {
    "the line as bytes": lambda line: line,
    "nothing": lambda line: None,
    "a dict": lambda line: json.loads(line),
    "another seq": lambda line: AnchorReceipt(changed(line, seq=5)),
    "another log": lambda line: AnchorReceipt(changed(line, log_id="other")),
    "another head": lambda line: AnchorReceipt(changed(line, head=ZERO_HASH)),
}
"""What a sink must not answer with, each made from the receipt it really stored."""


@pytest.mark.parametrize("name", sorted(WRONG_ANSWERS))
def test_an_answer_that_is_not_the_receipt_for_the_submission_is_refused(
    tmp_path: Path, signer: SoftwareSigner, sink: FileAnchorSink, name: str
) -> None:
    """Not an `AnchorReceipt`, or one for another seq, log or head: no anchor record, and
    the seq counts as submitted."""
    seen = Scripted(sink, WRONG_ANSWERS[name])
    log = open_log(tmp_path / "log", signer, seen)
    with pytest.raises(LogUnavailable, match="AnchorReceipt|does not name the head"):
        log.anchor()
    assert types_of(tmp_path / "log") == ["boot"]
    log.anchor()
    assert seen.seqs() == [0, 1]
    assert types_of(tmp_path / "log") == ["boot", "heartbeat", "anchor"]


def test_the_control_for_the_wrong_answers_is_accepted(
    tmp_path: Path, signer: SoftwareSigner, sink: FileAnchorSink
) -> None:
    """The real receipt passed through a function unchanged is taken."""
    log = open_log(tmp_path / "log", signer, Scripted(sink, lambda line: AnchorReceipt(line)))
    assert log.anchor().entry.type == "anchor"


def test_an_anchor_record_that_cannot_be_written_leaves_the_receipt_and_the_seq_is_spent(
    tmp_path: Path, signer: SoftwareSigner, sink: FileAnchorSink, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The sink stored the receipt and the log write failed: `LogUnavailable`, and the next
    call submits a new seq."""
    seen = Scripted(sink)
    log = open_log(tmp_path / "log", signer, seen)
    real_write = log_module._write_line

    def no_space(fd: int, line: bytes) -> None:
        """Fail as a full disk does, before anything is written."""
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(log_module, "_write_line", no_space)
    with pytest.raises(LogUnavailable, match="cannot append"):
        log.anchor()
    monkeypatch.setattr(log_module, "_write_line", real_write)
    assert sorted(stored(tmp_path / "anchors")) == ["test/0000000000000000.json"]
    log.anchor()
    assert seen.seqs() == [0, 1]
    assert types_of(tmp_path / "log") == ["boot", "heartbeat", "anchor"]


def test_a_signer_that_fails_before_the_sink_is_asked_spends_no_seq(
    tmp_path: Path, signer: SoftwareSigner, sink: FileAnchorSink
) -> None:
    """Nothing was submitted, so the next call submits the same head and writes no heartbeat."""

    class Flaky:
        """gate-test-1, refusing the anchor domain while `down` is set."""

        down = True
        kid = "gate-test-1"

        def sign(self, domain: bytes, data: bytes) -> bytes:
            """Sign as gate-test-1 unless down and asked for the anchor domain."""
            if self.down and domain == DOMAIN_ANCHOR:
                raise ConnectionError("the signer is down")
            return signer.sign(domain, data)

    flaky = Flaky()
    seen = Scripted(sink)
    log = open_log(tmp_path / "log", flaky, seen)  # type: ignore[arg-type]
    with pytest.raises(LogUnavailable, match="cannot build the anchor submission"):
        log.anchor()
    assert seen.seen == []
    flaky.down = False
    log.anchor()
    assert seen.seqs() == [0]
    assert types_of(tmp_path / "log") == ["boot", "anchor"]


def test_a_decision_written_while_the_sink_is_asked_is_not_held_up(
    tmp_path: Path, signer: SoftwareSigner, sink: FileAnchorSink
) -> None:
    """`record()` runs during the sink call. The anchor record then follows the decision and
    still names the head that was submitted."""
    log_dir = tmp_path / "log"

    class Slow(Scripted):
        """Writes a decision to the log from inside the sink call."""

        def append(self, submission: bytes) -> AnchorReceipt:
            """Write one decision, then store the submission."""
            log.record(approve())
            return super().append(submission)

    seen = Slow(sink)
    log = open_log(log_dir, signer, seen)
    receipt = log.anchor()
    boot, decision, anchor = lines_of(log_dir)
    assert types_of(log_dir) == ["boot", "decision", "anchor"]
    assert receipt.entry.cart_hash == sha256_of(boot)
    assert receipt.entry.prev == sha256_of(decision)
    assert seen.seqs() == [0]
    assert verify_lines(lines_of(log_dir), load_keyring(KEYRING)) is None


def test_one_anchor_call_runs_at_a_time(
    tmp_path: Path, signer: SoftwareSigner, sink: FileAnchorSink
) -> None:
    """A second call waits for the first, so two calls never have the same head to submit.

    The first call is held inside the sink. A second call that did not wait would reach the
    sink within the half second this allows it.
    """
    entered, release, second_in = threading.Event(), threading.Event(), threading.Event()

    class Held(Scripted):
        """Holds the first call inside the sink until released."""

        def append(self, submission: bytes) -> AnchorReceipt:
            """Signal each arrival; the first waits for `release`."""
            if entered.is_set():
                second_in.set()
            else:
                entered.set()
                assert release.wait(10)
            return super().append(submission)

    seen = Held(sink)
    log = open_log(tmp_path / "log", signer, seen)
    threads = [threading.Thread(target=log.anchor) for _ in range(2)]
    threads[0].start()
    assert entered.wait(10)
    threads[1].start()
    assert not second_in.wait(0.5)
    release.set()
    for t in threads:
        t.join(10)
        assert not t.is_alive()
    assert seen.seqs() == [0, 1]
    assert types_of(tmp_path / "log") == ["boot", "anchor", "anchor"]


def test_after_a_rotation_the_new_key_signs_the_submission(
    tmp_path: Path, signer: SoftwareSigner, sink: FileAnchorSink
) -> None:
    """The submission's `kid` is the log's current key, as a record's is."""
    seen = Scripted(sink)
    log = open_log(tmp_path / "log", signer, seen)
    log.rotate_key(SoftwareSigner("gate-test-2", seed("gate-test-2")))
    assert log.anchor().entry.kid == "gate-test-2"
    assert [s["kid"] for s in seen.seen] == ["gate-test-2"]


def test_a_restarted_log_submits_its_boot_record_and_meets_no_stored_key(
    tmp_path: Path, signer: SoftwareSigner, sink: FileAnchorSink
) -> None:
    """A boot record moves the head, so a new `Log` never repeats a seq the last one sent."""
    first = Scripted(sink, "store-then-fail")
    with pytest.raises(LogUnavailable):
        open_log(tmp_path / "log", signer, first).anchor()
    second = Scripted(sink)
    open_log(tmp_path / "log", signer, second).anchor()
    assert (first.seqs(), second.seqs()) == ([0], [1])
    assert types_of(tmp_path / "log") == ["boot", "boot", "anchor"]


# --- FileAnchorSink ----------------------------------------------------------


def test_a_key_is_written_once_and_a_second_submission_leaves_the_file_as_it_was(
    tmp_path: Path, sink: FileAnchorSink, signer: SoftwareSigner
) -> None:
    """The same submission again, and another head at the same seq, are both refused."""
    sink.append(vector_submission())
    before = stored(tmp_path / "anchors")
    other = signed_submission(
        signer, log_id="test", seq=1, head=ZERO_HASH, ts=json.loads(vector_submission())["ts"]
    )
    for submission in (vector_submission(), other):
        with pytest.raises(AnchorError, match="something is already stored at this key"):
            sink.append(submission)
    assert stored(tmp_path / "anchors") == before
    assert len(before) == 1


def test_receipts_for_two_logs_and_two_seqs_are_four_files(
    tmp_path: Path, sink: FileAnchorSink, signer: SoftwareSigner
) -> None:
    """The key is the log and the seq together."""
    ts = json.loads(vector_submission())["ts"]
    for log_id in ("test", "other"):
        for seq in (1, 2):
            sink.append(signed_submission(signer, log_id=log_id, seq=seq, head=ZERO_HASH, ts=ts))
    assert sorted(stored(tmp_path / "anchors")) == [
        "other/0000000000000001.json",
        "other/0000000000000002.json",
        "test/0000000000000001.json",
        "test/0000000000000002.json",
    ]


def test_a_receipt_file_is_private_to_its_owner_and_ends_with_one_newline(
    tmp_path: Path, sink: FileAnchorSink
) -> None:
    """Mode 0600 whatever the umask allows, and the canonical line plus `\\n`."""
    old = os.umask(0)
    try:
        receipt = sink.append(vector_submission())
    finally:
        os.umask(old)
    path = tmp_path / "anchors" / "test" / "0000000000000001.json"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert path.read_bytes() == receipt.line + b"\n"


def test_the_receipt_file_and_both_directories_are_fsynced_before_the_sink_answers(
    tmp_path: Path, sink: FileAnchorSink, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The file with its whole content first, then its directory, then the sink's own."""
    synced: list[tuple[str, int]] = []
    real = os.fsync

    def recording(fd: int) -> None:
        """Note what is synced and its size, then sync it."""
        info = os.fstat(fd)
        kind = "dir" if stat.S_ISDIR(info.st_mode) else "file"
        synced.append((f"{kind}:{info.st_ino}", info.st_size if kind == "file" else 0))
        real(fd)

    monkeypatch.setattr(os, "fsync", recording)
    receipt = sink.append(vector_submission())
    root = tmp_path / "anchors"
    path = root / "test" / "0000000000000001.json"
    assert synced == [
        (f"file:{path.stat().st_ino}", len(receipt.line) + 1),
        (f"dir:{path.parent.stat().st_ino}", 0),
        (f"dir:{root.stat().st_ino}", 0),
    ]


def bad_submissions() -> dict[str, object]:
    """Bytes that break SPEC §3.7 for a submission, each in one way."""
    good = vector_submission()
    return {
        "not bytes": good.decode("ascii"),
        "with its newline": good + b"\n",
        "with a space": good.replace(b",", b", ", 1),
        "keys unsorted": b'{"v":1,' + good[1:].replace(b',"v":1}', b"}"),
        "not an object": b"[1]",
        "empty": b"",
        "an extra member": changed(good, proof=""),
        "no sig": changed(good, sig=...),
        "no head": changed(good, head=...),
        "seq is a string": changed(good, seq="1"),
        "seq is true": changed(good, seq=True),
        "seq is negative": changed(good, seq=-1),
        "seq is 2^53": changed(good, seq=2**53),
        "v is 2": changed(good, v=2),
        "v is true": changed(good, v=True),
        "head is not a hash": changed(good, head="sha256:00"),
        "head is null": changed(good, head=None),
        "log_id climbs out": changed(good, log_id="../x"),
        "log_id has a slash": changed(good, log_id="a/b"),
        "log_id is empty": changed(good, log_id=""),
        "kid is upper case": changed(good, kid="GATE"),
        "ts is not an instant": changed(good, ts="2026-13-10T00:00:01.250Z"),
        "ts has no milliseconds": changed(good, ts="2026-10-10T00:00:01Z"),
        "sig is empty": changed(good, sig=""),
        "sig is short": changed(good, sig="ed25519:AAAA"),
    }


@pytest.mark.parametrize("name", sorted(bad_submissions()))
def test_the_sink_refuses_a_submission_that_breaks_its_rules_and_stores_nothing(
    tmp_path: Path, sink: FileAnchorSink, name: str
) -> None:
    """Refused before anything is signed or created, the directory included."""
    with pytest.raises(AnchorError):
        sink.append(bad_submissions()[name])  # type: ignore[arg-type]
    assert not (tmp_path / "anchors").exists()


def test_the_control_for_the_bad_submissions_is_stored(sink: FileAnchorSink) -> None:
    """The bytes the bad ones are made from pass, so each fails for its one change."""
    assert parse_submission(vector_submission())["seq"] == 1
    assert sink.append(vector_submission()).seq == 1


def test_a_directory_that_cannot_be_made_is_an_anchor_error(
    tmp_path: Path, sink_signer: SoftwareSigner
) -> None:
    """A file where the sink's directory should be."""
    (tmp_path / "anchors").write_bytes(b"")
    with pytest.raises(AnchorError, match="cannot create the receipt file"):
        FileAnchorSink(tmp_path / "anchors", sink_signer).append(vector_submission())


def test_a_short_write_is_an_anchor_error(
    sink: FileAnchorSink, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A write that lands fewer bytes than the receipt is not a stored receipt."""
    real = os.write
    monkeypatch.setattr(os, "write", lambda fd, data: real(fd, data[:-1]))
    with pytest.raises(AnchorError, match="short write"):
        sink.append(vector_submission())


@pytest.mark.parametrize("failing", [0, 1, 2])
def test_an_fsync_that_fails_is_an_anchor_error(
    sink: FileAnchorSink, monkeypatch: pytest.MonkeyPatch, failing: int
) -> None:
    """The file's, its directory's and the sink directory's: each failure is reported."""
    calls = iter(range(3))
    real = os.fsync

    def sometimes(fd: int) -> None:
        """Fail the chosen call and pass the others on."""
        if next(calls) == failing:
            raise OSError(5, "Input/output error")
        real(fd)

    monkeypatch.setattr(os, "fsync", sometimes)
    with pytest.raises(AnchorError, match="cannot store the receipt"):
        sink.append(vector_submission())


def test_a_sink_signer_that_fails_is_an_anchor_error_and_nothing_is_stored(
    tmp_path: Path,
) -> None:
    """The receipt is signed before the file is created."""

    class Down:
        """A signer whose every call raises."""

        kid = "sink-test-1"

        def sign(self, domain: bytes, data: bytes) -> bytes:
            """Raise as a remote signer would."""
            raise ConnectionError("the signer is down")

    with pytest.raises(AnchorError, match="cannot sign the receipt"):
        FileAnchorSink(tmp_path / "anchors", Down()).append(vector_submission())
    assert not (tmp_path / "anchors").exists()


@pytest.mark.parametrize("answer", [b"\x00" * 63, bytearray(64), "x" * 64, None])
def test_a_signature_that_is_not_64_bytes_is_refused(tmp_path: Path, answer: object) -> None:
    """From the sink's signer and from the gate's alike."""

    class Wrong:
        """A signer that answers with `answer`."""

        kid = "sink-test-1"

        def sign(self, domain: bytes, data: bytes) -> bytes:
            """Return the wrong thing."""
            return answer  # type: ignore[return-value]

    with pytest.raises(AnchorError, match="cannot sign the receipt"):
        FileAnchorSink(tmp_path / "anchors", Wrong()).append(vector_submission())
    with pytest.raises(SigningError, match="64-byte"):
        signed_submission(
            Wrong(), log_id="test", seq=0, head=ZERO_HASH, ts="2026-10-10T00:00:00.000Z"
        )


# --- signed_submission -------------------------------------------------------


@pytest.mark.parametrize(
    "values",
    [
        {"log_id": "Not-An-Id"},
        {"seq": -1},
        {"seq": True},
        {"seq": 2**53},
        {"head": "sha256:xyz"},
        {"ts": "2026-02-30T00:00:00.000Z"},
    ],
    ids=lambda v: next(iter(v)) + "=" + str(next(iter(v.values()))),
)
def test_a_submission_with_a_value_that_breaks_its_rule_is_never_signed(
    values: dict[str, Any],
) -> None:
    """The rules are applied before the signer is asked for a signature."""

    class Counting:
        """A signer that counts what it is asked to sign."""

        kid = "gate-test-1"
        signed = 0

        def sign(self, domain: bytes, data: bytes) -> bytes:
            """Count the call."""
            self.signed += 1
            return b"\x00" * 64

    good: dict[str, Any] = {
        "log_id": "test",
        "seq": 1,
        "head": ZERO_HASH,
        "ts": "2026-10-10T00:00:00.000Z",
    }
    counting = Counting()
    assert parse_submission(signed_submission(counting, **good))["seq"] == 1
    assert counting.signed == 1
    with pytest.raises(AnchorError):
        signed_submission(counting, **{**good, **values})
    assert counting.signed == 1


def test_a_submission_under_a_kid_that_breaks_its_rule_is_never_signed() -> None:
    """The signer's own `kid` is held to the rule too."""

    class Named:
        """A signer with a kid no keyring could list."""

        kid = "Gate Test"

        def sign(self, domain: bytes, data: bytes) -> bytes:
            """Fail the test if asked."""
            raise AssertionError("asked to sign")

    with pytest.raises(AnchorError, match="kid"):
        signed_submission(
            Named(), log_id="test", seq=1, head=ZERO_HASH, ts="2026-10-10T00:00:00.000Z"
        )


# --- AnchorReceipt -----------------------------------------------------------


def test_a_receipt_holds_its_line_and_the_head_it_names() -> None:
    """The committed receipt, and the same receipt unsigned, which SPEC §3.7 allows."""
    receipt = AnchorReceipt(vector_receipt())
    fields = json.loads(vector_receipt())
    assert receipt.line == vector_receipt()
    assert (receipt.log_id, receipt.seq, receipt.head) == ("test", 1, fields["head"])
    unsigned = changed(vector_receipt(), sig="")
    assert AnchorReceipt(unsigned).line == unsigned


def bad_receipts() -> dict[str, object]:
    """Bytes that break SPEC §3.7 for a receipt, each in one way."""
    good = vector_receipt()
    return {
        "not bytes": good.decode("ascii"),
        "with its newline": good + b"\n",
        "with a space": good.replace(b",", b", ", 1),
        "a submission": vector_submission(),
        "an extra member": changed(good, ts="2026-10-10T00:00:01.250Z"),
        "no sig": changed(good, sig=...),
        "no proof": changed(good, proof=...),
        "proof is not empty": changed(good, proof="x"),
        "proof is null": changed(good, proof=None),
        "entry is empty": changed(good, entry=""),
        "entry has a space": changed(good, entry="test/1 .json"),
        "entry is 129 long": changed(good, entry="a" * 129),
        "entry is a number": changed(good, entry=1),
        "sink is upper case": changed(good, sink="SINK"),
        "sink_ts is not an instant": changed(good, sink_ts="2026-10-10T24:00:01.500Z"),
        "sig is short": changed(good, sig="ed25519:AAAA"),
        "sig is null": changed(good, sig=None),
        "seq is true": changed(good, seq=True),
        "seq is negative": changed(good, seq=-1),
        "v is 2": changed(good, v=2),
        "head is not a hash": changed(good, head="787a"),
        "log_id has a slash": changed(good, log_id="a/b"),
    }


@pytest.mark.parametrize("name", sorted(bad_receipts()))
def test_bytes_that_break_the_receipt_rules_are_no_receipt(name: str) -> None:
    """`AnchorReceipt` is built from nothing else."""
    with pytest.raises(AnchorError):
        AnchorReceipt(bad_receipts()[name])  # type: ignore[arg-type]


def test_an_entry_of_128_characters_is_a_receipt() -> None:
    """The longest `entry` the rule admits, next to the 129 that it refuses."""
    assert AnchorReceipt(changed(vector_receipt(), entry="a" * 128)).seq == 1


def test_a_receipt_cannot_be_subclassed_or_copied() -> None:
    """Process hygiene, as for `Receipt`: a receipt travels as its line."""
    receipt = AnchorReceipt(vector_receipt())
    with pytest.raises(TypeError, match="final"):
        type("Other", (AnchorReceipt,), {})
    for move in (copy.copy, copy.deepcopy):
        with pytest.raises(TypeError, match="cannot be copied"):
            move(receipt)


def test_the_file_sink_is_an_anchor_sink(sink: FileAnchorSink) -> None:
    """The protocol `Log` is written against is the one the file sink meets."""
    assert isinstance(sink, AnchorSink)
    assert not isinstance(object(), AnchorSink)


# --- found by review ---------------------------------------------------------


def patched(source: bytes, /, **members: object) -> AnchorReceipt:
    """A receipt for `source` whose members were then set behind the class's back."""
    receipt = AnchorReceipt(source)
    for name, value in members.items():
        object.__setattr__(receipt, name, value)
    return receipt


def bare(**members: object) -> AnchorReceipt:
    """An `AnchorReceipt` that was never parsed, with only these members set."""
    receipt = AnchorReceipt.__new__(AnchorReceipt)
    for name, value in members.items():
        object.__setattr__(receipt, name, value)
    return receipt


FORGED_ANSWERS: dict[str, Any] = {
    "the line swapped after parsing": lambda line: patched(line, line=changed(line, sig="")),
    "another receipt dressed as this one": lambda line: patched(
        vector_receipt(), log_id="test", seq=0, head=json.loads(line)["head"]
    ),
    "never parsed, members set by hand": lambda line: bare(
        line=b"{}", log_id="test", seq=0, head=json.loads(line)["head"]
    ),
    "never parsed, no members": lambda line: bare(),
    "the line as text": lambda line: patched(line, line=line.decode("ascii")),
}
"""`AnchorReceipt` objects whose members do not say what a parse of a stored line says."""


@pytest.mark.parametrize("name", sorted(FORGED_ANSWERS))
def test_a_receipt_object_changed_behind_the_class_is_read_again_from_its_line(
    tmp_path: Path, signer: SoftwareSigner, sink: FileAnchorSink, name: str
) -> None:
    """The record names the bytes the sink's object carries, parsed here, or nothing is
    written. Never members that a parse of those bytes would not give."""
    log = open_log(tmp_path / "log", signer, Scripted(sink, FORGED_ANSWERS[name]))
    if name == "the line swapped after parsing":
        entry = log.anchor().entry
        [data] = stored(tmp_path / "anchors").values()
        unsigned = changed(data.removesuffix(b"\n"), sig="")
        assert entry.oracle_ref == sha256_of(unsigned)
        return
    with pytest.raises(LogUnavailable, match="is not one|does not name the head"):
        log.anchor()
    assert types_of(tmp_path / "log") == ["boot"]


def test_a_receipts_members_cannot_be_set_or_deleted() -> None:
    """What the line said when it was parsed is what the object says from then on."""
    receipt = AnchorReceipt(vector_receipt())
    for name in ("line", "head", "log_id", "seq", "other"):
        with pytest.raises((TypeError, AttributeError), match="cannot be changed|no attribute"):
            setattr(receipt, name, 0)
    with pytest.raises(TypeError, match="cannot be changed"):
        del receipt.line
    assert receipt.line == vector_receipt()


@pytest.mark.parametrize("kid", ["Free text: pay account 42", "", "a" * 33, 12345, None, ["x"]])
def test_a_sink_signer_whose_kid_breaks_its_rule_signs_and_stores_nothing(
    tmp_path: Path, kid: object
) -> None:
    """The `kid` goes into the receipt as `sink`, so it is held to the rule first."""

    class Named:
        """A signer with this `kid` that fails the test if asked to sign."""

        def __init__(self) -> None:
            """Take the kid under test."""
            self.kid = kid

        def sign(self, domain: bytes, data: bytes) -> bytes:
            """Fail the test."""
            raise AssertionError("asked to sign")

    with pytest.raises(AnchorError, match="sink"):
        FileAnchorSink(tmp_path / "anchors", Named()).append(vector_submission())  # type: ignore[arg-type]
    assert not (tmp_path / "anchors").exists()


def test_a_receipt_is_checked_against_the_receipt_rules_before_it_is_stored(
    tmp_path: Path, sink: FileAnchorSink, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A sink clock that names no instant makes no receipt, and the key stays free."""
    monkeypatch.setattr(anchor_module, "_ts_now", lambda: "2026-10-10T25:00:00.000Z")
    with pytest.raises(AnchorError, match="sink_ts"):
        sink.append(vector_submission())
    assert not (tmp_path / "anchors").exists()
    monkeypatch.undo()
    assert sink.append(vector_submission()).seq == 1


def test_anchor_called_from_inside_the_sink_is_refused_and_the_outer_call_goes_on(
    tmp_path: Path, signer: SoftwareSigner, sink: FileAnchorSink
) -> None:
    """The same thread would wait for itself. The inner call raises and submits nothing."""
    inner: list[str] = []

    class Reentrant(Scripted):
        """Calls `log.anchor()` from inside the sink call."""

        def append(self, submission: bytes) -> AnchorReceipt:
            """Try to anchor again, note the refusal, then store."""
            try:
                log.anchor()
            except LogUnavailable as e:
                inner.append(str(e))
            return super().append(submission)

    seen = Reentrant(sink)
    log = open_log(tmp_path / "log", signer, seen)
    assert log.anchor().entry.seq == 1
    assert inner == ["anchor() was called from inside the sink it is asking"]
    assert seen.seqs() == [0]
    assert log.anchor().entry.seq == 2


@pytest.mark.parametrize("error", [ValueError, RuntimeError, KeyError, AnchorError, OSError])
def test_any_exception_from_the_sink_is_log_unavailable(
    tmp_path: Path, signer: SoftwareSigner, error: type[Exception]
) -> None:
    """Not only the errors a network raises."""

    class Raising:
        """A sink that raises `error`."""

        def append(self, submission: bytes) -> AnchorReceipt:
            """Raise."""
            raise error("no")

    log = open_log(tmp_path / "log", signer, Raising())
    with pytest.raises(LogUnavailable, match=f"the anchor sink raised {error.__name__}"):
        log.anchor()


def test_an_interrupt_out_of_the_sink_passes_through_and_the_seq_is_spent(
    tmp_path: Path, signer: SoftwareSigner, sink: FileAnchorSink
) -> None:
    """A `KeyboardInterrupt` is not turned into anything, and the sink may have stored the
    submission before it: the next call moves the head first."""

    class Interrupted(Scripted):
        """Stores the first submission, then is interrupted."""

        def append(self, submission: bytes) -> AnchorReceipt:
            """Interrupt the first call after storing; store the rest."""
            receipt = super().append(submission)
            if len(self.seen) == 1:
                raise KeyboardInterrupt
            return receipt

    seen = Interrupted(sink)
    log = open_log(tmp_path / "log", signer, seen)
    with pytest.raises(KeyboardInterrupt):
        log.anchor()
    log.anchor()
    assert seen.seqs() == [0, 1]
    assert types_of(tmp_path / "log") == ["boot", "heartbeat", "anchor"]


def test_a_log_is_not_opened_with_something_that_is_not_a_sink(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """Refused at the open, before anything is written, not at the first anchor."""
    (tmp_path / "log").mkdir()
    for wrong in ("not a sink", 0, object()):
        with pytest.raises(TypeError, match="anchor: not an AnchorSink"):
            open_log(tmp_path / "log", signer, wrong)  # type: ignore[arg-type]
    assert list((tmp_path / "log").iterdir()) == []


def test_the_submission_carries_the_gates_clock_at_the_call(
    tmp_path: Path, signer: SoftwareSigner, sink: FileAnchorSink, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`ts` is the wall clock `Log` reads when it builds the submission."""
    seen = Scripted(sink)
    log = open_log(tmp_path / "log", signer, seen)
    monkeypatch.setattr(log_module, "_ts_now", lambda: "2099-01-02T03:04:05.678Z")
    log.anchor()
    assert [s["ts"] for s in seen.seen] == ["2099-01-02T03:04:05.678Z"]


def test_the_sinks_clock_is_utc_whatever_the_local_zone(
    sink: FileAnchorSink, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`sink_ts` ends in `Z`, so it is read in UTC: nine hours east of it, still UTC."""
    monkeypatch.setenv("TZ", "Asia/Tokyo")
    time.tzset()
    try:
        before = datetime.now(UTC)
        sink_ts = json.loads(sink.append(vector_submission()).line)["sink_ts"]
    finally:
        monkeypatch.undo()
        time.tzset()
    stamped = datetime.strptime(sink_ts, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)
    assert abs(stamped - before) < timedelta(minutes=5)


def test_the_largest_seq_a_record_can_carry_is_a_submission_and_a_receipt(
    tmp_path: Path, sink: FileAnchorSink, signer: SoftwareSigner
) -> None:
    """2^53 - 1 is accepted, next to the 2^53 that is refused; its key is 16 digits."""
    top = signed_submission(
        signer, log_id="test", seq=2**53 - 1, head=ZERO_HASH, ts="2026-10-10T00:00:00.000Z"
    )
    assert sink.append(top).seq == 2**53 - 1
    assert list(stored(tmp_path / "anchors")) == ["test/9007199254740991.json"]


@pytest.mark.parametrize("error", [ValueError, RuntimeError, OSError])
def test_any_exception_from_a_signer_is_a_signing_error(
    tmp_path: Path, error: type[Exception]
) -> None:
    """From `sign` and from `kid`, for the gate's submission and the sink's receipt."""

    class SignRaises:
        """A signer whose `sign` raises `error`."""

        kid = "gate-test-1"

        def sign(self, domain: bytes, data: bytes) -> bytes:
            """Raise."""
            raise error("no")

    class KidRaises:
        """A signer whose `kid` raises `error`."""

        @property
        def kid(self) -> str:
            """Raise."""
            raise error("no")

        def sign(self, domain: bytes, data: bytes) -> bytes:
            """Fail the test if asked."""
            raise AssertionError("asked to sign")

    good = {"log_id": "test", "seq": 1, "head": ZERO_HASH, "ts": "2026-10-10T00:00:00.000Z"}
    for broken in (SignRaises(), KidRaises()):
        with pytest.raises(SigningError, match=error.__name__):
            signed_submission(broken, **good)  # type: ignore[arg-type]
        with pytest.raises(AnchorError, match="cannot sign the receipt"):
            FileAnchorSink(tmp_path / "anchors", broken).append(vector_submission())
    assert not (tmp_path / "anchors").exists()


def test_a_sink_directory_the_os_refuses_as_a_path_is_an_anchor_error(
    sink_signer: SoftwareSigner,
) -> None:
    """An embedded NUL is a `ValueError` from the OS call, and is reported like any other."""
    with pytest.raises(AnchorError, match="cannot create the receipt file"):
        FileAnchorSink(Path("anchors\x00"), sink_signer).append(vector_submission())


@pytest.mark.parametrize("what", ["a directory", "an empty file", "a link to nowhere"])
def test_anything_already_at_the_key_is_refused_and_left_alone(
    tmp_path: Path, sink: FileAnchorSink, what: str
) -> None:
    """Not only a receipt: the key is taken by whatever is there."""
    key = tmp_path / "anchors" / "test" / "0000000000000001.json"
    key.parent.mkdir(parents=True)
    if what == "a directory":
        key.mkdir()
    elif what == "an empty file":
        key.write_bytes(b"")
    else:
        key.symlink_to(tmp_path / "nowhere")
    with pytest.raises(AnchorError, match="something is already stored at this key"):
        sink.append(vector_submission())
    assert not (tmp_path / "nowhere").exists()
    assert key.is_symlink() or key.is_dir() or key.read_bytes() == b""


# --- the anchor_max_s limit on record() (SPEC §4, §12.1; issue #53) ------------


SECOND_NS = 1_000_000_000
LIMIT_S = 900
"""The default `anchor_max_s`, which `open_log` leaves alone."""


class Clock:
    """The monotonic clock `Log` measures `anchor_max_s` on, under a test's control."""

    def __init__(self) -> None:
        """Start at an arbitrary reading; only differences mean anything."""
        self.ns = 5_000 * SECOND_NS

    def __call__(self) -> int:
        """What the clock reads now."""
        return self.ns

    def pass_s(self, seconds: int) -> None:
        """Let `seconds` go by."""
        self.ns += seconds * SECOND_NS


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    """Replace the limit's clock. Does not touch the wall clock or a record's `mono`."""
    held = Clock()
    monkeypatch.setattr(log_module, "_monotonic_ns", held)
    return held


def test_the_clock_the_tests_replace_is_the_monotonic_one() -> None:
    """`_monotonic_ns` reads `time.monotonic_ns`, not the wall clock."""
    before = time.monotonic_ns()
    assert before <= log_module._monotonic_ns() <= time.monotonic_ns()


def test_record_works_at_the_limit_and_raises_one_second_past_it(
    tmp_path: Path, signer: SoftwareSigner, sink: FileAnchorSink, clock: Clock
) -> None:
    """More than `anchor_max_s` since the opening: no decision, and no line written."""
    log = open_log(tmp_path / "log", signer, sink)
    clock.pass_s(LIMIT_S)
    assert log.record(approve()).entry.seq == 1
    clock.ns += 1
    before = lines_of(tmp_path / "log")
    with pytest.raises(LogUnavailable, match="anchor_max_s"):
        log.record(approve())
    clock.pass_s(1)
    with pytest.raises(LogUnavailable, match="anchor_max_s"):
        log.record(approve())
    assert lines_of(tmp_path / "log") == before


def test_time_spent_waiting_for_the_log_lock_counts(
    tmp_path: Path,
    signer: SoftwareSigner,
    sink: FileAnchorSink,
    clock: Clock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A `record()` called inside the limit that gets the file lock past it writes nothing."""
    log = open_log(tmp_path / "log", signer, sink)
    real = fcntl.flock

    def slow_flock(fd: int, operation: int) -> None:
        """Take the lock as `fcntl.flock` does, 901 s after being asked."""
        clock.pass_s(LIMIT_S + 1)
        real(fd, operation)

    before = lines_of(tmp_path / "log")
    with monkeypatch.context() as held:
        held.setattr(fcntl, "flock", slow_flock)
        with pytest.raises(LogUnavailable, match="anchor_max_s"):
            log.record(approve())
    assert lines_of(tmp_path / "log") == before
    log.heartbeat()


def test_an_anchor_whose_sink_took_longer_than_the_limit_lets_nothing_through(
    tmp_path: Path, signer: SoftwareSigner, sink: FileAnchorSink, clock: Clock
) -> None:
    """The anchor record is written and `record()` still raises: the sink was asked too long ago."""

    def slow(line: bytes) -> AnchorReceipt:
        """Answer with the real receipt, 901 s after being asked."""
        clock.pass_s(LIMIT_S + 1)
        return AnchorReceipt(line)

    log = open_log(tmp_path / "log", signer, Scripted(sink, slow))
    assert log.anchor().entry.type == "anchor"
    with pytest.raises(LogUnavailable, match="anchor_max_s"):
        log.record(approve())
    log.anchor()
    log.record(approve())


def test_the_limit_is_the_one_the_log_was_opened_with(
    tmp_path: Path, signer: SoftwareSigner, sink: FileAnchorSink, clock: Clock
) -> None:
    """`anchor_max_s=7` stops `record()` after 7 s, not after the default."""
    (tmp_path / "log").mkdir()
    log = Log(
        tmp_path / "log",
        "test",
        signer,
        reasons=Reasons.load(REASONS),
        keyring_path=KEYRING,
        anchor=sink,
        actor=GATE,
        template_hash=TEMPLATE,
        model_id="test-model-1",
        policy_hash=POLICY,
        anchor_max_s=7,
    )
    clock.pass_s(7)
    log.record(approve())
    clock.pass_s(1)
    with pytest.raises(LogUnavailable, match="anchor_max_s"):
        log.record(approve())


def test_an_anchor_lets_record_write_again_and_starts_the_clock_again(
    tmp_path: Path, signer: SoftwareSigner, sink: FileAnchorSink, clock: Clock
) -> None:
    """After a good `anchor()` the limit is measured from that anchor."""
    log = open_log(tmp_path / "log", signer, sink)
    clock.pass_s(LIMIT_S + 1)
    with pytest.raises(LogUnavailable, match="anchor_max_s"):
        log.record(approve())
    log.anchor()
    clock.pass_s(LIMIT_S)
    log.record(approve())
    clock.pass_s(1)
    with pytest.raises(LogUnavailable, match="anchor_max_s"):
        log.record(approve())
    assert types_of(tmp_path / "log") == ["boot", "anchor", "decision"]


@pytest.mark.parametrize(
    ("step", "message"),
    [
        ("fail", "raised ConnectionError"),
        ("store-then-fail", "raised TimeoutError"),
        ("wrong", "does not name the head submitted"),
    ],
)
def test_an_anchor_that_fails_does_not_start_the_clock_again(
    tmp_path: Path,
    signer: SoftwareSigner,
    sink: FileAnchorSink,
    clock: Clock,
    step: str,
    message: str,
) -> None:
    """A sink that raised, or answered for another head, is not an anchor."""
    wrong = AnchorReceipt(vector_receipt())
    seen = Scripted(sink, (lambda line: wrong) if step == "wrong" else step)
    log = open_log(tmp_path / "log", signer, seen)
    log.record(approve())
    clock.pass_s(LIMIT_S + 1)
    with pytest.raises(LogUnavailable, match=message):
        log.anchor()
    with pytest.raises(LogUnavailable, match="anchor_max_s"):
        log.record(approve())
    log.anchor()
    assert log.record(approve()).entry.type == "decision"


def test_an_anchor_record_that_cannot_be_written_does_not_start_the_clock_again(
    tmp_path: Path,
    signer: SoftwareSigner,
    sink: FileAnchorSink,
    clock: Clock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The sink kept a receipt, but with no anchor record on disk the limit stands."""
    log = open_log(tmp_path / "log", signer, sink)
    clock.pass_s(LIMIT_S + 1)
    real = Log._append

    def refuse_anchor(self: Log, record_type: str, *args: Any, **kwargs: Any) -> Any:
        """Refuse the anchor record; write every other record as `Log` does."""
        if record_type == "anchor":
            raise LogUnavailable("no room")
        return real(self, record_type, *args, **kwargs)

    monkeypatch.setattr(Log, "_append", refuse_anchor)
    with pytest.raises(LogUnavailable, match="no room"):
        log.anchor()
    monkeypatch.setattr(Log, "_append", real)
    with pytest.raises(LogUnavailable, match="anchor_max_s"):
        log.record(approve())


def test_a_slow_sink_buys_no_time(
    tmp_path: Path, signer: SoftwareSigner, sink: FileAnchorSink, clock: Clock
) -> None:
    """The limit runs from when the sink was asked, not from when it answered."""

    def slow(line: bytes) -> AnchorReceipt:
        """Answer with the real receipt, 600 s after being asked."""
        clock.pass_s(600)
        return AnchorReceipt(line)

    log = open_log(tmp_path / "log", signer, Scripted(sink, slow))
    log.anchor()
    clock.pass_s(300)
    log.record(approve())
    clock.pass_s(1)
    with pytest.raises(LogUnavailable, match="anchor_max_s"):
        log.record(approve())


def test_the_clock_starts_at_the_boot_whatever_anchors_are_on_disk(
    tmp_path: Path, signer: SoftwareSigner, sink: FileAnchorSink, clock: Clock
) -> None:
    """A log reopened long after its last anchor writes decisions at once, for `anchor_max_s`."""
    first = open_log(tmp_path / "log", signer, sink)
    first.anchor()
    clock.pass_s(10 * LIMIT_S)
    with pytest.raises(LogUnavailable, match="anchor_max_s"):
        first.record(approve())
    second = open_log(tmp_path / "log", signer, sink)
    second.record(approve())
    clock.pass_s(LIMIT_S)
    second.record(approve())
    clock.pass_s(1)
    with pytest.raises(LogUnavailable, match="anchor_max_s"):
        second.record(approve())


def test_a_log_with_no_anchor_on_disk_is_also_measured_from_its_boot(
    tmp_path: Path, signer: SoftwareSigner, sink: FileAnchorSink, clock: Clock
) -> None:
    """Reopening is not an anchor: each boot gets `anchor_max_s` and no more."""
    open_log(tmp_path / "log", signer, sink)
    clock.pass_s(LIMIT_S + 1)
    again = open_log(tmp_path / "log", signer, sink)
    again.record(approve())
    clock.pass_s(LIMIT_S + 1)
    with pytest.raises(LogUnavailable, match="anchor_max_s"):
        again.record(approve())


def test_the_wall_clock_does_not_move_the_limit(
    tmp_path: Path,
    signer: SoftwareSigner,
    sink: FileAnchorSink,
    clock: Clock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A wall clock a day ahead stops nothing; the monotonic clock does."""
    log = open_log(tmp_path / "log", signer, sink)
    ahead = (datetime.now(UTC) + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    monkeypatch.setattr(log_module, "_ts_now", lambda: ahead)
    assert log.record(approve()).entry.ts == ahead
    clock.pass_s(LIMIT_S + 1)
    with pytest.raises(LogUnavailable, match="anchor_max_s"):
        log.record(approve())


def test_heartbeat_anchor_and_rotation_records_are_written_past_the_limit(
    tmp_path: Path, signer: SoftwareSigner, sink: FileAnchorSink, clock: Clock
) -> None:
    """Only `record()` stops. The others are what a gate needs to get going again."""
    log = open_log(tmp_path / "log", signer, sink)
    clock.pass_s(LIMIT_S + 1)
    with pytest.raises(LogUnavailable, match="anchor_max_s"):
        log.record(approve())
    log.heartbeat()
    log.rotate_key(SoftwareSigner("gate-test-2", seed("gate-test-2")))
    with pytest.raises(LogUnavailable, match="anchor_max_s"):
        log.record(approve())
    log.anchor()
    assert types_of(tmp_path / "log") == ["boot", "heartbeat", "rotation", "anchor"]


def test_a_boot_record_is_written_past_the_limit_of_the_log_before_it(
    tmp_path: Path, signer: SoftwareSigner, sink: FileAnchorSink, clock: Clock
) -> None:
    """A `Log` that stopped does not stop the next one from opening."""
    log = open_log(tmp_path / "log", signer, sink)
    clock.pass_s(LIMIT_S + 1)
    with pytest.raises(LogUnavailable, match="anchor_max_s"):
        log.record(approve())
    open_log(tmp_path / "log", signer, sink)
    assert types_of(tmp_path / "log") == ["boot", "boot"]


def test_a_refused_record_is_still_checked_for_its_type_first(
    tmp_path: Path, signer: SoftwareSigner, sink: FileAnchorSink, clock: Clock
) -> None:
    """Something that is not a `DecisionFields` is a `SchemaError` on either side of the limit."""
    log = open_log(tmp_path / "log", signer, sink)
    clock.pass_s(LIMIT_S + 1)
    with pytest.raises(SchemaError):
        log.record({"decision": "approve"})  # type: ignore[arg-type]
