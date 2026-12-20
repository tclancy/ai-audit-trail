"""Log.record: genesis boot at init, prev from disk under a lock, fsync, typed failure (I2).

Signatures are checked here with the public key from `spec/vectors/keyring.json` directly, since
the verifier package does not exist yet. Nothing here reads a key seed except the published one.
"""

from __future__ import annotations

import base64
import copy
import dataclasses
import hashlib
import itertools
import json
import os
import shutil
import stat
import subprocess
import sys
import threading
import time
import typing
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from audittrail.anchor import AnchorReceipt
from audittrail.log import BOOT_CONFIG_TEMPLATE, DecisionFields, Log, LogUnavailable, Receipt
from audittrail.reasons import Reasons
from audittrail.record import STRING_RULES, ZERO_HASH, Record, SchemaError, canonical_bytes
from audittrail.signing import DOMAIN_RECORD, SigningError, SoftwareSigner
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

SPEC = Path(__file__).resolve().parents[3] / "spec"
REASONS = SPEC / "reasons.txt"
KEYRING = SPEC / "vectors" / "keyring.json"
"""The shared keyring: gate-test-1 from seq 0 with no end, and no gate-test-2."""
GATE = "spiffe://test.local/gate"
TEMPLATE = "sha256:" + hashlib.sha256(b"test-template-v1").hexdigest()
POLICY = "sha256:" + hashlib.sha256(b"test-policy-v1").hexdigest()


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


def public_key(kid: str) -> Ed25519PublicKey:
    """The public key for `kid` from the rotation vector's committed keyring.

    That keyring lists both gate keys; the shared one lists only gate-test-1, under the same
    public key. Windows and roles are not read here.
    """
    ring = json.loads(
        (SPEC / "vectors" / "positive" / "rotation" / "keyring.json").read_text(encoding="ascii")
    )
    [entry] = [k for k in ring["keys"] if k["kid"] == kid]
    return Ed25519PublicKey.from_public_bytes(base64.b64decode(entry["pub"]))


def assert_signed(record: Record) -> None:
    """Fail unless the record's `sig` verifies under its kid's public key and the record domain."""
    fields = dataclasses.asdict(record)
    sig = base64.b64decode(fields.pop("sig").removeprefix("ed25519:"))
    public_key(record.kid).verify(sig, DOMAIN_RECORD + canonical_bytes(fields))


def lines_of(log_dir: Path) -> list[bytes]:
    """Every line of every log file in the directory, in file then line order, without newlines."""
    out: list[bytes] = []
    for f in sorted(log_dir.glob("*.jsonl")):
        data = f.read_bytes()
        assert data.endswith(b"\n"), f.name
        out.extend(data.removesuffix(b"\n").split(b"\n"))
    return out


@pytest.fixture
def signer(monkeypatch: pytest.MonkeyPatch) -> SoftwareSigner:
    """gate-test-1 as a dev signer."""
    monkeypatch.setenv("AUDITTRAIL_DEV", "1")
    return SoftwareSigner("gate-test-1", seed("gate-test-1"))


def open_log(log_dir: Path, signer: SoftwareSigner, keyring: Path = KEYRING) -> Log:
    """A Log on `log_dir` with the vectors' synthetic identity values, under `keyring`."""
    return Log(
        log_dir,
        "test",
        signer,
        reasons=Reasons.load(REASONS),
        keyring_path=keyring,
        anchor=UnaskedSink(),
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


# --- genesis -----------------------------------------------------------------


def test_init_on_an_empty_directory_writes_a_signed_genesis_boot(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """One file named per SPEC §3.6, one line: a boot at seq 0 with zero prev and cart_hash."""
    open_log(tmp_path, signer)
    [f] = sorted(tmp_path.glob("*.jsonl"))
    assert f.name == "test.0000000000000000.jsonl"
    [line] = lines_of(tmp_path)
    boot = Record.from_line(line)
    assert (boot.type, boot.seq, boot.prev, boot.cart_hash) == ("boot", 0, ZERO_HASH, ZERO_HASH)
    assert (boot.decision, boot.oracle, boot.reason, boot.app) == (
        "reject",
        "not_consulted",
        "R_BOOT",
        "gate",
    )
    assert (boot.actor, boot.kid, boot.since_hb, boot.canary) == (GATE, "gate-test-1", 0, "not_run")
    config = BOOT_CONFIG_TEMPLATE.format(
        heartbeat_s=60, anchor_max_s=900, anchor_every=1000, truncated_bytes=0
    )
    assert boot.oracle_ref == "sha256:" + hashlib.sha256(config.encode("ascii")).hexdigest()
    assert boot.input_ref == ZERO_HASH
    assert_signed(boot)


def test_boot_config_matches_the_genesis_vector_exactly(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """With the vectors' cadence values, `oracle_ref` equals the committed genesis boot's."""
    vector = Record.from_line(
        (SPEC / "vectors/positive/genesis-boot/test.0000000000000000.jsonl")
        .read_bytes()
        .split(b"\n")[0]
    )
    open_log(tmp_path, signer)
    [line] = lines_of(tmp_path)
    assert Record.from_line(line).oracle_ref == vector.oracle_ref


# --- record ------------------------------------------------------------------


def test_record_appends_a_chained_signed_decision_and_returns_its_receipt(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """seq 1, prev is the boot line's hash, fields as given, since_hb 0, signature verifies."""
    log = open_log(tmp_path, signer)
    receipt = log.record(approve())
    boot_line, line = lines_of(tmp_path)
    assert receipt.line == line
    record = receipt.entry
    assert record == Record.from_line(line)
    assert (record.type, record.seq, record.since_hb, record.reason_v) == ("decision", 1, 0, 1)
    assert record.prev == "sha256:" + hashlib.sha256(boot_line).hexdigest()
    assert (record.app, record.decision, record.reason, record.cart_hash) == (
        "test-app",
        "approve",
        "R_ORACLE_MATCH",
        approve().cart_hash,
    )
    assert record.boot == Record.from_line(boot_line).boot
    assert_signed(record)


def test_many_records_chain_and_clocks_never_go_backwards(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """Across 20 records seq steps by one, prev is the previous hash, mono and ts are monotone."""
    log = open_log(tmp_path, signer)
    for _ in range(20):
        log.record(approve())
    records = [Record.from_line(line) for line in lines_of(tmp_path)]
    lines = lines_of(tmp_path)
    for i, r in enumerate(records):
        assert r.seq == i
        if i:
            assert r.prev == "sha256:" + hashlib.sha256(lines[i - 1]).hexdigest()
            assert r.mono >= records[i - 1].mono and r.ts >= records[i - 1].ts
    assert len({r.request_id for r in records}) == len(records)


def test_records_from_threads_still_form_one_chain(tmp_path: Path, signer: SoftwareSigner) -> None:
    """The lock serializes writers: 4 threads x 25 records give 101 lines in one unbroken chain."""
    log = open_log(tmp_path, signer)
    failures: list[BaseException] = []

    def work() -> None:
        """Write 25 records; collect any exception instead of dying silently in the thread."""
        try:
            for _ in range(25):
                log.record(approve())
        except BaseException as e:  # noqa: BLE001 - collected and re-raised below
            failures.append(e)

    threads = [threading.Thread(target=work) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not failures
    lines = lines_of(tmp_path)
    assert len(lines) == 101
    for i in range(1, len(lines)):
        assert (
            Record.from_line(lines[i]).prev == "sha256:" + hashlib.sha256(lines[i - 1]).hexdigest()
        )


# --- restart and re-genesis ----------------------------------------------------


def test_reopening_writes_a_boot_that_names_the_last_line(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """A second Log continues the chain; its boot has a new ULID and cart_hash of the last line."""
    first = open_log(tmp_path, signer)
    first.record(approve())
    open_log(tmp_path, signer)
    lines = lines_of(tmp_path)
    assert len(lines) == 3
    boot2 = Record.from_line(lines[2])
    last_hash = "sha256:" + hashlib.sha256(lines[1]).hexdigest()
    assert (boot2.type, boot2.seq, boot2.prev, boot2.cart_hash) == ("boot", 2, last_hash, last_hash)
    assert boot2.boot != Record.from_line(lines[0]).boot
    assert_signed(boot2)


@pytest.mark.parametrize(
    "tail",
    [b"", b"not json\n", b'{"v":1}\n', b"garbage"],
    ids=["empty-file", "garbage-line", "non-record-object", "no-trailing-newline"],
)
def test_init_refuses_a_log_whose_last_line_is_not_a_record(
    tmp_path: Path, signer: SoftwareSigner, tail: bytes
) -> None:
    """A file that does not end in a parseable record is never re-genesised or extended."""
    f = tmp_path / "test.0000000000000000.jsonl"
    f.write_bytes(tail)
    before = f.read_bytes()
    with pytest.raises(LogUnavailable):
        open_log(tmp_path, signer)
    assert f.read_bytes() == before


# --- I2: raise, never partial ----------------------------------------------------


def test_record_refuses_when_the_disk_head_moved_behind_it(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """Another writer makes this Log's head stale; record() raises and writes nothing."""
    stale = open_log(tmp_path, signer)
    open_log(tmp_path, signer)  # second boot moves the head
    before = lines_of(tmp_path)
    with pytest.raises(LogUnavailable):
        stale.record(approve())
    assert lines_of(tmp_path) == before


def test_record_refuses_when_the_file_was_truncated(tmp_path: Path, signer: SoftwareSigner) -> None:
    """A shortened file is a head mismatch, not a reason to re-genesis."""
    log = open_log(tmp_path, signer)
    log.record(approve())
    f = tmp_path / "test.0000000000000000.jsonl"
    boot_only = f.read_bytes().split(b"\n")[0] + b"\n"
    f.write_bytes(boot_only)
    with pytest.raises(LogUnavailable):
        log.record(approve())
    assert f.read_bytes() == boot_only


def test_record_refuses_when_the_file_is_gone_or_unwritable(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """An I/O failure is LogUnavailable and leaves no partial line behind."""
    log = open_log(tmp_path, signer)
    f = tmp_path / "test.0000000000000000.jsonl"
    before = f.read_bytes()
    f.chmod(0o400)
    try:
        with pytest.raises(LogUnavailable):
            log.record(approve())
    finally:
        f.chmod(0o600)
    assert f.read_bytes() == before
    f.unlink()
    with pytest.raises(LogUnavailable):
        log.record(approve())
    assert not list(tmp_path.glob("*.jsonl"))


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
def test_record_refuses_to_write_an_approval_that_is_not_an_oracle_match(
    tmp_path: Path, signer: SoftwareSigner, change: dict[str, str]
) -> None:
    """Issue #28: no "approved" without a match; nothing is written, and the next write works."""
    log = open_log(tmp_path, signer)
    f = tmp_path / "test.0000000000000000.jsonl"
    before = f.read_bytes()
    with pytest.raises(LogUnavailable):
        log.record(dataclasses.replace(approve(), **change))
    assert f.read_bytes() == before
    assert log.record(approve()).entry.seq == 1


def test_record_refuses_a_rejection_that_carries_another_types_reason(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """Issue #29: a rejection may say R_ORACLE_MISMATCH but never R_HEARTBEAT."""
    log = open_log(tmp_path, signer)
    reject = dataclasses.replace(
        approve(), oracle="mismatch", decision="reject", reason="R_ORACLE_MISMATCH"
    )
    with pytest.raises(LogUnavailable):
        log.record(dataclasses.replace(reject, reason="R_HEARTBEAT"))
    assert log.record(reject).entry.seq == 1


def reject() -> DecisionFields:
    """The decision the vectors' `decision-reject` record carries."""
    return dataclasses.replace(
        approve(), oracle="mismatch", decision="reject", reason="R_ORACLE_MISMATCH"
    )


def test_record_refuses_a_reason_the_reasons_file_does_not_list(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """Issue #29: an unlisted code is not signed or written; the next write works."""
    log = open_log(tmp_path, signer)
    f = tmp_path / "test.0000000000000000.jsonl"
    before = f.read_bytes()
    with pytest.raises(LogUnavailable):
        log.record(dataclasses.replace(reject(), reason="R_NOT_A_REASON"))
    assert f.read_bytes() == before
    assert log.record(reject()).entry.seq == 1


OWN_REASONS = ["R_BOOT", "R_BOOT_TRUNCATED", "R_HEARTBEAT", "R_ANCHOR", "R_KEY_ROTATION"]
"""SPEC §3.4's type-reserved reasons, written out so the module's set cannot define the test."""


def reasons_file(version: int, codes: list[str]) -> bytes:
    """A reasons file with one section holding exactly these codes."""
    return f"[v={version}]\n".encode("ascii") + "".join(c + "\n" for c in codes).encode("ascii")


@pytest.mark.parametrize("missing", OWN_REASONS)
def test_no_log_opens_under_a_reasons_file_that_lacks_one_of_its_own_reasons(
    tmp_path: Path, signer: SoftwareSigner, missing: str
) -> None:
    """Issue #71: each of the five reasons a `Log` writes on its own must be listed before it
    opens. Without any one of them the error names it, no file is created and the signer is
    never asked. Does not wait for the first heartbeat, anchor or rotation to find out.

    The `signer` fixture is here for the dev flag it sets; the signer used is the counting one.
    """
    counting = CountingSigner()
    codes = [c for c in OWN_REASONS if c != missing] + ["R_ORACLE_MISMATCH"]
    with pytest.raises(LogUnavailable, match=f"does not list {missing} at reason_v"):
        log_with(tmp_path, counting, reasons_file(1, codes))
    assert counting.calls == 0
    assert not list(tmp_path.glob("*.jsonl"))


def test_no_log_opens_when_its_own_reasons_are_listed_under_another_version(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """All five under `[v=2]` is none of them at the version a `Log` writes. Under `[v=1]`
    the log opens, writes a listed decision reason and refuses an unlisted one."""
    codes = [*OWN_REASONS, "R_ORACLE_MISMATCH"]
    with pytest.raises(LogUnavailable):
        log_with(tmp_path, signer, reasons_file(2, codes))
    assert not list(tmp_path.glob("*.jsonl"))
    log = log_with(tmp_path, signer, reasons_file(1, codes))
    assert log.record(reject()).entry.reason == "R_ORACLE_MISMATCH"
    with pytest.raises(LogUnavailable):
        log.record(approve())


def test_its_own_reasons_under_another_version_beside_a_listed_boot_reason_open_no_log(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """The five are asked for at the version a `Log` writes, not in any section. `R_BOOT`
    under `[v=1]` with all five under `[v=2]` is issue #71 again: without the check at open
    the boot record is written and the log ends at its first heartbeat."""
    file = reasons_file(1, ["R_BOOT", "R_ORACLE_MATCH"]) + reasons_file(2, OWN_REASONS)
    with pytest.raises(LogUnavailable, match="does not list R_ANCHOR at reason_v"):
        log_with(tmp_path, signer, file)
    assert not list(tmp_path.glob("*.jsonl"))


def test_the_first_missing_reason_in_alphabetical_order_is_the_one_named(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """With several missing the error names one, and the same one on every run."""
    with pytest.raises(LogUnavailable, match="does not list R_ANCHOR at reason_v"):
        log_with(tmp_path, signer, reasons_file(1, ["R_ORACLE_MATCH"]))
    with pytest.raises(LogUnavailable, match="does not list R_BOOT_TRUNCATED at reason_v"):
        log_with(tmp_path, signer, reasons_file(1, ["R_ANCHOR", "R_BOOT"]))


def test_the_reasons_are_asked_for_before_anything_else_can_fail(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With a reasons file lacking `R_HEARTBEAT`, a cadence that is not allowed, an actor
    that fails its rule, a directory that does not exist and no entropy for the boot id, the
    error is the reasons one: nothing was checked, read or drawn before it."""
    import audittrail.log as log_module

    monkeypatch.setattr(log_module, "_ulid", raise_oserror)
    codes = [c for c in OWN_REASONS if c != "R_HEARTBEAT"]
    with pytest.raises(LogUnavailable, match="does not list R_HEARTBEAT at reason_v"):
        Log(
            tmp_path / "absent",
            "test",
            signer,
            reasons=Reasons.from_bytes(reasons_file(1, codes)),
            keyring_path=KEYRING,
            anchor=UnaskedSink(),
            actor="not an actor",
            template_hash=TEMPLATE,
            model_id="test-model-1",
            policy_hash=POLICY,
            heartbeat_s=0,
        )
    assert not (tmp_path / "absent").exists()


def test_a_log_is_not_reopened_under_a_reasons_file_that_lacks_one_of_its_own_reasons(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """The same refusal on an existing log: no boot record is appended and the file is as
    it was."""
    open_log(tmp_path, signer)
    before = lines_of(tmp_path)
    codes = [c for c in OWN_REASONS if c != "R_HEARTBEAT"]
    with pytest.raises(LogUnavailable, match="does not list R_HEARTBEAT at reason_v"):
        log_with(tmp_path, signer, reasons_file(1, codes))
    assert lines_of(tmp_path) == before


class CountingSigner:
    """gate-test-1 that counts how many times it was asked to sign."""

    def __init__(self) -> None:
        """Wrap a dev signer; start at zero."""
        self._inner = SoftwareSigner("gate-test-1", seed("gate-test-1"))
        self.kid = self._inner.kid
        self.calls = 0

    def sign(self, domain: bytes, data: bytes) -> bytes:
        """Count the call, then sign."""
        self.calls += 1
        return self._inner.sign(domain, data)


def log_with(tmp_path: Path, signer: object, file: bytes) -> Log:
    """A Log on `tmp_path` under a reasons file with exactly these bytes."""
    return Log(
        tmp_path,
        "test",
        signer,  # type: ignore[arg-type]
        reasons=Reasons.from_bytes(file),
        keyring_path=KEYRING,
        anchor=UnaskedSink(),
        actor=GATE,
        template_hash=TEMPLATE,
        model_id="test-model-1",
        policy_hash=POLICY,
    )


def test_a_record_with_an_unlisted_reason_is_never_given_to_the_signer(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """Issue #29: the signer is asked once per record written and never for a refused one,
    so no signature over an unlisted reason exists anywhere.

    The decision is refused by the check before each signature. The two refused openings are
    refused by the check at open (issue #71) and never reach a signature; this test does not
    show that the check before each signature covers a boot or a heartbeat.
    """
    counting = CountingSigner()
    with pytest.raises(LogUnavailable):
        log_with(tmp_path, counting, b"[v=1]\nR_ORACLE_MISMATCH\n")
    assert counting.calls == 0
    log = log_with(tmp_path, counting, reasons_file(1, [*OWN_REASONS, "R_ORACLE_MISMATCH"]))
    assert counting.calls == 1
    with pytest.raises(LogUnavailable):
        log.record(approve())
    assert counting.calls == 1
    log.record(reject())
    assert counting.calls == 2
    f = tmp_path / "test.0000000000000000.jsonl"
    before = f.read_bytes()
    with pytest.raises(LogUnavailable):
        log_with(tmp_path, counting, b"[v=1]\nR_ORACLE_MISMATCH\n")
    assert counting.calls == 2
    assert f.read_bytes() == before
    log_with(tmp_path, counting, reasons_file(1, OWN_REASONS))
    assert counting.calls == 3 and len(lines_of(tmp_path)) == 3


def test_log_init_refuses_reasons_of_the_wrong_type(tmp_path: Path, signer: SoftwareSigner) -> None:
    """A path where a `Reasons` belongs is a `TypeError` before any file exists."""
    with pytest.raises(TypeError, match="reasons"):
        Log(
            tmp_path,
            "test",
            signer,
            reasons=REASONS,  # type: ignore[arg-type]
            keyring_path=KEYRING,
            anchor=UnaskedSink(),
            actor=GATE,
            template_hash=TEMPLATE,
            model_id="test-model-1",
            policy_hash=POLICY,
        )
    assert not list(tmp_path.glob("*.jsonl"))


def test_init_refuses_an_unwritable_directory(tmp_path: Path, signer: SoftwareSigner) -> None:
    """Genesis must create a file; a directory that refuses is LogUnavailable, nothing created."""
    if os.geteuid() == 0:
        pytest.fail("this test needs a non-root user; root ignores directory modes")
    tmp_path.chmod(0o500)
    try:
        with pytest.raises(LogUnavailable):
            open_log(tmp_path, signer)
    finally:
        tmp_path.chmod(0o700)
    assert not list(tmp_path.glob("*.jsonl"))


# --- I8 on the inputs; hygiene -------------------------------------------------


def test_every_decision_field_is_a_string_with_a_rule_in_record() -> None:
    """DecisionFields is a strict subset of Record's string fields; nothing else gets in."""
    hints = typing.get_type_hints(DecisionFields)
    assert hints
    for name, annotation in hints.items():
        assert annotation is str and name in STRING_RULES, name


@pytest.mark.parametrize("field", sorted(typing.get_type_hints(DecisionFields)))
def test_free_text_in_any_decision_field_is_rejected(field: str) -> None:
    """A value with a space never constructs (I8), whatever the field."""
    change: dict[str, typing.Any] = {field: "free text here"}
    with pytest.raises(SchemaError):
        dataclasses.replace(approve(), **change)


def test_log_init_validates_its_own_identity_values(tmp_path: Path, signer: SoftwareSigner) -> None:
    """Bad actor, template_hash, model_id or policy_hash is a SchemaError before any file exists."""
    with pytest.raises(SchemaError):
        Log(
            tmp_path,
            "test",
            signer,
            reasons=Reasons.load(REASONS),
            keyring_path=KEYRING,
            anchor=UnaskedSink(),
            actor="not a spiffe id",
            template_hash=TEMPLATE,
            model_id="m",
            policy_hash=POLICY,
        )
    with pytest.raises(SchemaError):
        Log(
            tmp_path,
            "Test Log",
            signer,
            reasons=Reasons.load(REASONS),
            keyring_path=KEYRING,
            anchor=UnaskedSink(),
            actor=GATE,
            template_hash=TEMPLATE,
            model_id="m",
            policy_hash=POLICY,
        )
    assert not list(tmp_path.glob("*.jsonl"))


def test_receipt_is_final_and_not_copyable_by_protocol(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """Subclassing raises; copy and persistence protocols raise; the line is the only transport."""
    receipt = open_log(tmp_path, signer).record(approve())
    assert isinstance(receipt, Receipt)
    with pytest.raises(TypeError):
        copy.copy(receipt)
    with pytest.raises(TypeError):

        class Sub(Receipt):  # type: ignore[misc]
            """Never constructed; the class statement must raise."""

    with pytest.raises(TypeError):

        class SubFields(DecisionFields):  # type: ignore[misc]
            """Never constructed either; a subclass could skip the field rules."""


# --- mechanisms the review found unpinned ------------------------------------


class FailingSigner:
    """A Signer whose key refuses; the Log must turn that into LogUnavailable."""

    kid = "gate-test-1"

    def sign(self, domain: bytes, data: bytes) -> bytes:
        """Always refuse."""
        raise SigningError("refused")


def test_a_failing_signer_is_log_unavailable_at_genesis_and_at_record(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """A SigningError never escapes as itself, and nothing is written for it."""
    with pytest.raises(LogUnavailable):
        Log(
            tmp_path,
            "test",
            FailingSigner(),
            reasons=Reasons.load(REASONS),
            keyring_path=KEYRING,
            anchor=UnaskedSink(),
            actor=GATE,
            template_hash=TEMPLATE,
            model_id="test-model-1",
            policy_hash=POLICY,
        )
    assert not list(tmp_path.glob("*.jsonl"))
    log = open_log(tmp_path, signer)
    before = lines_of(tmp_path)
    log._signer = FailingSigner()
    with pytest.raises(LogUnavailable):
        log.record(approve())
    assert lines_of(tmp_path) == before


def test_genesis_fsyncs_the_file_and_the_directory_and_record_fsyncs_the_file(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every write reaches fsync before returning; genesis also fsyncs the directory."""
    synced: list[bool] = []
    real_fsync = os.fsync

    def spy(fd: int) -> None:
        """Record whether the fd is a directory, then really fsync it."""
        synced.append(stat.S_ISDIR(os.fstat(fd).st_mode))
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", spy)
    log = open_log(tmp_path, signer)
    assert synced == [False, True]
    synced.clear()
    log.record(approve())
    assert synced == [False]


@pytest.mark.parametrize("held", ["LOCK_EX", "LOCK_SH"])
def test_record_waits_for_a_lock_held_by_another_process(
    tmp_path: Path, signer: SoftwareSigner, held: str
) -> None:
    """With another process holding a lock on the file, record() blocks until it is released.

    A shared lock blocks it too: the writer's own lock is exclusive, which is what lets the
    holder of it be the only one to start the next file."""
    log = open_log(tmp_path, signer)
    path = tmp_path / "test.0000000000000000.jsonl"
    holder = subprocess.Popen(  # noqa: S603 - fixed argv, our own interpreter
        [
            sys.executable,
            "-c",
            "import fcntl, sys\n"
            f"fd = open({str(path)!r}, 'rb')\n"
            f"fcntl.flock(fd, fcntl.{held})\n"
            "print('locked', flush=True)\n"
            "sys.stdin.readline()\n",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert holder.stdout is not None and holder.stdin is not None
        assert holder.stdout.readline().strip() == "locked"
        done = threading.Event()

        def write_one() -> None:
            """Append one record, then flag completion."""
            log.record(approve())
            done.set()

        writer = threading.Thread(target=write_one)
        writer.start()
        assert not done.wait(0.5), "record() returned while another process held the lock"
        holder.stdin.write("go\n")
        holder.stdin.flush()
        writer.join(10)
        assert done.is_set()
    finally:
        holder.kill()
        holder.wait()
    assert len(lines_of(tmp_path)) == 2


def test_genesis_create_is_exclusive(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If the file appears between the directory listing and the create, the create refuses."""
    import audittrail.log as log_module

    open_log(tmp_path, signer)
    before = lines_of(tmp_path)
    monkeypatch.setattr(log_module, "_log_files", lambda directory, log_id: [])
    with pytest.raises(LogUnavailable):
        open_log(tmp_path, signer)
    assert lines_of(tmp_path) == before


def _ms_from(ts: str, delta_ms: int) -> str:
    """The SPEC §3.1 `ts` that is `delta_ms` milliseconds after `ts`."""
    moved = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ") + timedelta(milliseconds=delta_ms)
    return moved.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moved.microsecond // 1000:03d}Z"


def test_a_clock_one_millisecond_behind_the_head_is_refused_and_one_level_with_it_is_not(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SPEC §4 (issue #48): the bound is the head's own `ts`. One millisecond earlier is
    refused and nothing is written; the same millisecond is written, with that `ts` and not
    an adjusted one."""
    import audittrail.log as log_module

    log = open_log(tmp_path, signer)
    head_ts = Record.from_line(lines_of(tmp_path)[-1]).ts
    monkeypatch.setattr(log_module, "_ts_now", lambda: _ms_from(head_ts, -1))
    with pytest.raises(LogUnavailable, match="wall clock went backwards"):
        log.record(approve())
    assert len(lines_of(tmp_path)) == 1
    monkeypatch.setattr(log_module, "_ts_now", lambda: head_ts)
    assert log.record(approve()).entry.ts == head_ts


def test_writes_resume_when_the_clock_catches_up_and_no_ts_was_clamped(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A step back is a run of refusals, not a wedge and not a clamp: every record on disk
    carries a `ts` the clock actually gave, in non-decreasing order."""
    import audittrail.log as log_module

    log = open_log(tmp_path, signer)
    head_ts = Record.from_line(lines_of(tmp_path)[-1]).ts
    clock = iter([_ms_from(head_ts, -30_000), _ms_from(head_ts, -1), _ms_from(head_ts, 5)])
    monkeypatch.setattr(log_module, "_ts_now", lambda: next(clock))
    for _ in range(2):
        with pytest.raises(LogUnavailable):
            log.record(approve())
    assert log.record(approve()).entry.ts == _ms_from(head_ts, 5)
    assert [Record.from_line(line).ts for line in lines_of(tmp_path)] == [
        head_ts,
        _ms_from(head_ts, 5),
    ]


def test_a_boot_on_an_existing_log_is_refused_while_the_clock_is_behind_its_head(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SPEC §4 says every write: a restarted gate whose clock is behind the head on disk
    gets no boot record and no `Log`, and the file is untouched. Level with the head, it boots."""
    import audittrail.log as log_module

    open_log(tmp_path, signer)
    before = lines_of(tmp_path)
    head_ts = Record.from_line(before[-1]).ts
    monkeypatch.setattr(log_module, "_ts_now", lambda: _ms_from(head_ts, -1))
    with pytest.raises(LogUnavailable, match="wall clock went backwards"):
        open_log(tmp_path, signer)
    assert lines_of(tmp_path) == before
    monkeypatch.setattr(log_module, "_ts_now", lambda: head_ts)
    open_log(tmp_path, signer)
    boot = Record.from_line(lines_of(tmp_path)[-1])
    assert (boot.type, boot.seq, boot.ts) == ("boot", 1, head_ts)


def test_head_is_compared_by_hash_not_by_seq(tmp_path: Path, signer: SoftwareSigner) -> None:
    """Another log's genesis at the same seq, swapped in behind the writer, is a mismatch."""
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir()
    b.mkdir()
    log_a = open_log(a, signer)
    open_log(b, signer)
    swapped = (b / "test.0000000000000000.jsonl").read_bytes()
    assert Record.from_line(swapped.rstrip(b"\n")).seq == 0
    (a / "test.0000000000000000.jsonl").write_bytes(swapped)
    with pytest.raises(LogUnavailable):
        log_a.record(approve())
    assert (a / "test.0000000000000000.jsonl").read_bytes() == swapped


# --- I2: the signer is untrusted ---------------------------------------------


class RaisingSigner:
    """A Signer whose `sign` raises something that is not a SigningError."""

    kid = "gate-test-1"

    def __init__(self, error: Exception) -> None:
        """Hold the exception to raise. An `Exception`: the boundary deliberately stops there."""
        self._error = error

    def sign(self, domain: bytes, data: bytes) -> bytes:
        """Raise the held exception instead of signing."""
        raise self._error


class WrongReturnSigner:
    """A Signer whose `sign` returns something other than a 64-byte signature."""

    kid = "gate-test-1"

    def __init__(self, value: object) -> None:
        """Hold the value to return. Does not check its type; that is the Log's job."""
        self._value = value

    def sign(self, domain: bytes, data: bytes) -> bytes:
        """Return the held value, whatever its type."""
        return self._value  # type: ignore[return-value]


class KidRaisingSigner:
    """A Signer whose `kid` raises, as a remote signer's would when the key service is down."""

    def __init__(self, error: Exception) -> None:
        """Hold the exception the property raises."""
        self._error = error

    @property
    def kid(self) -> str:
        """Raise instead of naming a key."""
        raise self._error

    def sign(self, domain: bytes, data: bytes) -> bytes:
        """Never reached: `_signed_line` reads `kid` before it signs."""
        return b"\x00" * 64


# A signer factory and the exception type the Log must keep in the cause chain, or None
# where the Log's own boundary is the only thing that noticed.
BAD_SIGNERS = [
    pytest.param(
        lambda: RaisingSigner(RuntimeError("the key service is down")),
        RuntimeError,
        id="sign-raises-RuntimeError",
    ),
    pytest.param(
        lambda: RaisingSigner(ValueError("not a SigningError")), ValueError, id="sign-raises-Value"
    ),
    pytest.param(lambda: RaisingSigner(KeyError("kid")), KeyError, id="sign-raises-KeyError"),
    pytest.param(lambda: RaisingSigner(MemoryError()), MemoryError, id="sign-raises-MemoryError"),
    pytest.param(lambda: WrongReturnSigner("ed25519:not-bytes"), None, id="sign-returns-str"),
    pytest.param(lambda: WrongReturnSigner(None), None, id="sign-returns-None"),
    pytest.param(lambda: WrongReturnSigner(bytearray(64)), None, id="sign-returns-bytearray"),
    pytest.param(lambda: WrongReturnSigner(b"\x00" * 63), None, id="sign-returns-63-bytes"),
    pytest.param(lambda: WrongReturnSigner(b"\x00" * 65), None, id="sign-returns-65-bytes"),
    pytest.param(
        lambda: KidRaisingSigner(RuntimeError("the key service is down")),
        RuntimeError,
        id="kid-raises-RuntimeError",
    ),
]


def causes_of(error: BaseException) -> list[BaseException]:
    """The exception and every `__cause__` behind it, outermost first. Ignores `__context__`."""
    chain: list[BaseException] = []
    current: BaseException | None = error
    while current is not None:
        chain.append(current)
        current = current.__cause__
    return chain


@pytest.mark.parametrize(("make_signer", "planted"), BAD_SIGNERS)
def test_a_misbehaving_signer_is_log_unavailable_at_genesis(
    tmp_path: Path,
    make_signer: typing.Callable[[], typing.Any],
    planted: type[BaseException] | None,
) -> None:
    """Genesis refuses as LogUnavailable, creates no file, and chains the signer's own failure."""
    with pytest.raises(LogUnavailable) as caught:
        Log(
            tmp_path,
            "test",
            make_signer(),
            reasons=Reasons.load(REASONS),
            keyring_path=KEYRING,
            anchor=UnaskedSink(),
            actor=GATE,
            template_hash=TEMPLATE,
            model_id="test-model-1",
            policy_hash=POLICY,
        )
    assert not list(tmp_path.glob("*.jsonl"))
    chain = causes_of(caught.value)
    assert any(isinstance(c, SigningError) for c in chain), chain
    if planted is not None:
        assert any(type(c) is planted for c in chain), chain


@pytest.mark.parametrize(("make_signer", "planted"), BAD_SIGNERS)
def test_a_misbehaving_signer_is_log_unavailable_at_record(
    tmp_path: Path,
    signer: SoftwareSigner,
    make_signer: typing.Callable[[], typing.Any],
    planted: type[BaseException] | None,
) -> None:
    """record() refuses as LogUnavailable and the log is unchanged byte for byte.

    The SigningError in the cause chain is what pins *which layer* refused: a 63-byte
    signature base64-encodes fine, so without the boundary check the first thing to notice
    it is Record's `sig` rule, and the chain would carry a SchemaError instead.
    """
    log = open_log(tmp_path, signer)
    before = lines_of(tmp_path)
    log._signer = make_signer()
    with pytest.raises(LogUnavailable) as caught:
        log.record(approve())
    assert lines_of(tmp_path) == before
    chain = causes_of(caught.value)
    assert any(isinstance(c, SigningError) for c in chain), chain
    if planted is not None:
        assert any(type(c) is planted for c in chain), chain


# --- genesis, boot and append convert the same failures (#33) --------------------


def raise_oserror() -> str:
    """Stand in for `_ulid` when `os.urandom` has no entropy source: always OSError."""
    raise OSError("no entropy source")


def test_an_entropy_failure_is_log_unavailable_at_genesis(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`_ulid` raising OSError is LogUnavailable from `__init__`, and no file is created."""
    import audittrail.log as log_module

    monkeypatch.setattr(log_module, "_ulid", raise_oserror)
    with pytest.raises(LogUnavailable) as caught:
        open_log(tmp_path, signer)
    assert any(type(c) is OSError for c in causes_of(caught.value))
    assert not list(tmp_path.glob("*.jsonl"))


def test_an_entropy_failure_inside_the_genesis_line_is_log_unavailable(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The boot id draws, then the genesis `request_id` fails: LogUnavailable, no file."""
    import audittrail.log as log_module

    real_ulid = log_module._ulid
    calls = iter([real_ulid])
    monkeypatch.setattr(log_module, "_ulid", lambda: next(calls, raise_oserror)())
    with pytest.raises(LogUnavailable) as caught:
        open_log(tmp_path, signer)
    assert any(type(c) is OSError for c in causes_of(caught.value))
    assert not list(tmp_path.glob("*.jsonl"))


def test_an_entropy_failure_is_log_unavailable_at_record(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`_ulid` raising OSError is LogUnavailable from `record()`; the file is unchanged."""
    import audittrail.log as log_module

    log = open_log(tmp_path, signer)
    before = lines_of(tmp_path)
    monkeypatch.setattr(log_module, "_ulid", raise_oserror)
    with pytest.raises(LogUnavailable) as caught:
        log.record(approve())
    assert any(type(c) is OSError for c in causes_of(caught.value))
    assert lines_of(tmp_path) == before


# Written out, not imported from `audittrail.log`: the test is the spec for the set, so
# narrowing the module's tuple cannot narrow what is checked.
BUILD_FAILURES = [
    pytest.param(lambda: OSError("planted"), id="OSError"),
    pytest.param(lambda: SchemaError("planted"), id="RecordError"),
    pytest.param(lambda: SigningError("planted"), id="SigningError"),
]


@pytest.mark.parametrize("make_error", BUILD_FAILURES)
@pytest.mark.parametrize("path", ["genesis", "boot", "append", "heartbeat", "rotation"])
def test_every_write_path_converts_the_same_build_failures(
    tmp_path: Path,
    signer: SoftwareSigner,
    monkeypatch: pytest.MonkeyPatch,
    make_error: typing.Callable[[], Exception],
    path: str,
) -> None:
    """Each failure raised while building a line is LogUnavailable on every path, nothing written.

    `genesis` opens an empty directory, `boot` reopens an existing log (boot through
    `_append`), `append` calls `record()`, `heartbeat` calls `heartbeat()`, `rotation` calls
    `rotate_key()`. The failure is
    planted in `_ts_now`, the first call inside `_signed_line`, which all five share. The
    planted exception in the cause chain proves it was this plant, not some other failure,
    that became LogUnavailable.
    """
    import audittrail.log as log_module

    log = None if path == "genesis" else open_log(tmp_path, signer)
    before = lines_of(tmp_path)
    planted = make_error()

    def fail() -> str:
        """Raise the planted failure instead of reading the clock."""
        raise planted

    monkeypatch.setattr(log_module, "_ts_now", fail)
    with pytest.raises(LogUnavailable) as caught:
        if log is not None and path == "append":
            log.record(approve())
        elif log is not None and path == "heartbeat":
            log.heartbeat()
        elif log is not None and path == "rotation":
            log.rotate_key(SoftwareSigner("gate-test-2", seed("gate-test-2")))
        else:
            open_log(tmp_path, signer)
    assert planted in causes_of(caught.value)
    assert lines_of(tmp_path) == before


# --- failures outside the build: directory reads, close, odd paths ------------------


@pytest.mark.parametrize("existing", [False, True], ids=["genesis", "boot"])
def test_an_unsearchable_directory_is_log_unavailable(
    tmp_path: Path, signer: SoftwareSigner, existing: bool
) -> None:
    """A directory that can be listed but not searched is LogUnavailable; the file is unchanged."""
    if os.geteuid() == 0:
        pytest.fail("this test needs a non-root user; root ignores directory modes")
    if existing:
        open_log(tmp_path, signer)
    before = lines_of(tmp_path)
    tmp_path.chmod(0o600)
    try:
        with pytest.raises(LogUnavailable) as caught:
            open_log(tmp_path, signer)
    finally:
        tmp_path.chmod(0o700)
    assert any(isinstance(c, PermissionError) for c in causes_of(caught.value))
    assert lines_of(tmp_path) == before


def test_a_directory_path_with_a_nul_is_log_unavailable(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """A path `os.listdir` refuses with ValueError is LogUnavailable, and nothing is created."""
    with pytest.raises(LogUnavailable):
        open_log(tmp_path / "a\0b", signer)
    assert not list(tmp_path.iterdir())


def test_a_create_that_refuses_the_path_is_log_unavailable(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`os.open` raising ValueError at the create is LogUnavailable, at genesis and at the
    next file, and nothing is created.

    Planted: the listing meets a NUL in the directory's path first, so no real path reaches
    the create with one.
    """
    planted = ValueError("open: embedded null character in path")
    real_open = os.open

    def refuse_creates(path: typing.Any, flags: int, mode: int = 0o777) -> int:
        """Refuse a create the way `os.open` does for a NUL; open anything else."""
        if flags & os.O_CREAT:
            raise planted
        return real_open(path, flags, mode)

    with monkeypatch.context() as patched:
        patched.setattr(os, "open", refuse_creates)
        with pytest.raises(LogUnavailable) as caught:
            open_log(tmp_path, signer)
    assert planted in causes_of(caught.value)
    assert not list(tmp_path.iterdir())
    log = open_log_with(tmp_path, signer, records_per_file=1)
    before = lines_of(tmp_path)
    with monkeypatch.context() as patched:
        patched.setattr(os, "open", refuse_creates)
        with pytest.raises(LogUnavailable) as caught:
            log.record(approve())
    assert planted in causes_of(caught.value)
    assert lines_of(tmp_path) == before


def test_a_listing_that_refuses_the_path_is_log_unavailable(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`os.listdir` raising ValueError is LogUnavailable from `__init__`, and nothing is created.

    Planted, so that the listing is the call that refuses and not a later `os.open`.
    """
    planted = ValueError("listdir: embedded null character in path")

    def refuse(path: object) -> list[str]:
        """Refuse the directory the way `os.listdir` does for a NUL."""
        raise planted

    with monkeypatch.context() as patched:
        patched.setattr(os, "listdir", refuse)
        with pytest.raises(LogUnavailable) as caught:
            open_log(tmp_path, signer)
    assert planted in causes_of(caught.value)
    assert not list(tmp_path.iterdir())


def test_a_directory_fsync_that_fails_at_genesis_is_log_unavailable(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The first file is written and its directory cannot be fsynced: `__init__` raises
    LogUnavailable with the OSError as its cause, and not the OSError itself."""
    real_fsync = os.fsync
    planted = OSError(5, "fsync EIO")

    def refuse_directories(fd: int) -> None:
        """Fsync a file; fail on a directory."""
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise planted
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", refuse_directories)
    with pytest.raises(LogUnavailable) as caught:
        open_log(tmp_path, signer)
    assert planted in causes_of(caught.value)


def closing_then_eio(real_close: typing.Callable[[int], None]) -> typing.Callable[[int], None]:
    """An `os.close` that really closes, then reports EIO, as close does on failed write-back."""

    def close(fd: int) -> None:
        """Close for real, then raise EIO."""
        real_close(fd)
        raise OSError(5, "close EIO")

    return close


def test_a_failing_close_is_log_unavailable_at_genesis(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """EIO from close after the genesis write is LogUnavailable, not a raw OSError."""
    with monkeypatch.context() as m:
        m.setattr(os, "close", closing_then_eio(os.close))
        with pytest.raises(LogUnavailable):
            open_log(tmp_path, signer)


@pytest.mark.parametrize("signer_works", [True, False], ids=["after-write", "over-refusal"])
def test_a_failing_close_is_log_unavailable_at_record(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch, signer_works: bool
) -> None:
    """EIO from close is LogUnavailable whether the append wrote or was already refusing."""
    log = open_log(tmp_path, signer)
    if not signer_works:
        log._signer = FailingSigner()
    with monkeypatch.context() as m:
        m.setattr(os, "close", closing_then_eio(os.close))
        with pytest.raises(LogUnavailable):
            log.record(approve())


# --- guards the suite did not reach before the test audit ---------------------------


CADENCE_NAMES = ["heartbeat_s", "anchor_every", "anchor_max_s", "records_per_file"]


def open_log_with(log_dir: Path, signer: SoftwareSigner, **cadence: object) -> Log:
    """`open_log` with cadence values replaced. Does not check them; `Log` does."""
    return Log(
        log_dir,
        "test",
        signer,
        reasons=Reasons.load(REASONS),
        keyring_path=KEYRING,
        anchor=UnaskedSink(),
        actor=GATE,
        template_hash=TEMPLATE,
        model_id="test-model-1",
        policy_hash=POLICY,
        **cadence,  # type: ignore[arg-type]
    )


@pytest.mark.parametrize("name", CADENCE_NAMES)
@pytest.mark.parametrize("bad", [0, -1, 2**53, True, 60.0, "60", None])
def test_a_cadence_value_that_is_not_a_positive_integer_opens_no_log(
    tmp_path: Path, signer: SoftwareSigner, name: str, bad: object
) -> None:
    """Zero, a negative, 2^53, a bool, a float, a string and None: refused, nothing written.

    Each of these would otherwise be formatted into the boot configuration and hashed, and
    the log would open under a cadence that means nothing.
    """
    with pytest.raises(SchemaError, match=f"{name}: not a positive integer below 2\\^53"):
        open_log_with(tmp_path, signer, **{name: bad})
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("name", CADENCE_NAMES)
@pytest.mark.parametrize("good", [1, 2**53 - 1])
def test_the_smallest_and_largest_cadence_values_open_a_log(
    tmp_path: Path, signer: SoftwareSigner, name: str, good: int
) -> None:
    """1 and 2^53 - 1 are the ends of the range and both are inside it."""
    open_log_with(tmp_path, signer, **{name: good})
    assert len(lines_of(tmp_path)) == 1


@dataclasses.dataclass(frozen=True, slots=True, kw_only=True)
class LookalikeFields:
    """Every `DecisionFields` field with the same values, plus one field of the writer's own.

    Not a `DecisionFields`. If `record()` took it, `seq` would replace the value the log
    computes, because the caller's fields are laid over the writer's.
    """

    actor: str
    app: str
    template_hash: str
    model_id: str
    policy_hash: str
    input_ref: str
    cart_hash: str
    oracle: str
    oracle_ref: str
    decision: str
    reason: str
    canary: str
    seq: int


def test_record_takes_a_decision_fields_and_nothing_shaped_like_one(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """A dict of the right fields and a dataclass with one field more are both refused.

    Nothing is written for either, and the log goes on to take a real `DecisionFields`.
    """
    log = open_log(tmp_path, signer)
    fields = dataclasses.asdict(approve())
    for not_fields in (fields, LookalikeFields(**fields, seq=7)):
        with pytest.raises(SchemaError, match="fields: not a DecisionFields"):
            log.record(not_fields)  # type: ignore[arg-type]
    assert len(lines_of(tmp_path)) == 1
    assert log.record(approve()).entry.seq == 1


def writing_all_but_the_last_byte(
    real_write: typing.Callable[[int, bytes], int],
) -> typing.Callable[[int, bytes], int]:
    """An `os.write` that leaves the final byte unwritten and reports the shorter count."""

    def write(fd: int, data: bytes) -> int:
        """Write `data` without its last byte, as a full disk or a signal can."""
        return real_write(fd, data[:-1])

    return write


def test_a_short_write_is_log_unavailable_at_genesis_and_at_record(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A write that lands fewer bytes than the line is a failure, never a returned receipt.

    At genesis the log does not open. At `record()` no receipt comes back, and the writer
    refuses every later record because the file now ends in a torn line.
    """
    genesis_dir, record_dir = tmp_path / "genesis", tmp_path / "record"
    genesis_dir.mkdir()
    record_dir.mkdir()
    log = open_log(record_dir, signer)
    with monkeypatch.context() as patched:
        patched.setattr(os, "write", writing_all_but_the_last_byte(os.write))
        with pytest.raises(LogUnavailable, match="short write"):
            open_log(genesis_dir, signer)
        with pytest.raises(LogUnavailable, match="short write"):
            log.record(approve())
    with pytest.raises(LogUnavailable, match="last line is not newline-terminated"):
        log.record(approve())


# --- heartbeats ------------------------------------------------------------------

HEARTBEAT_CART_HASH = "sha256:" + hashlib.sha256(b"audittrail-heartbeat").hexdigest()
"""SPEC §3.4, written out here so the module's constant cannot define what is checked."""

SET_PER_WRITE = {"seq", "boot", "ts", "mono", "request_id", "prev", "sig"}
"""Fields a writer draws or computes for each line; two honest writers differ in all of them."""


def records_of(log_dir: Path) -> list[Record]:
    """Every record in the directory, strictly parsed, in order."""
    return [Record.from_line(line) for line in lines_of(log_dir)]


def counts_owed(records: list[Record]) -> list[int]:
    """What each heartbeat in `records` must carry: decisions since the last heartbeat or boot.

    Counts from the records alone, as a verifier would. Does not look at `since_hb`.
    """
    owed: list[int] = []
    count = 0
    for record in records:
        if record.type == "decision":
            count += 1
        elif record.type == "heartbeat":
            owed.append(count)
            count = 0
        elif record.type == "boot":
            count = 0
    return owed


def counts_carried(records: list[Record]) -> list[int]:
    """The `since_hb` of each heartbeat in `records`, in order."""
    return [r.since_hb for r in records if r.type == "heartbeat"]


def test_heartbeat_appends_a_chained_signed_heartbeat_and_returns_its_receipt(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """After a boot and one decision: seq 2, prev is the decision's hash, the SPEC §3.4 values."""
    log = open_log(tmp_path, signer)
    log.record(approve())
    receipt = log.heartbeat()
    boot_line, decision_line, line = lines_of(tmp_path)
    assert receipt.line == line
    record = receipt.entry
    assert record == Record.from_line(line)
    assert (record.type, record.seq, record.since_hb) == ("heartbeat", 2, 1)
    assert record.prev == "sha256:" + hashlib.sha256(decision_line).hexdigest()
    assert (record.reason, record.cart_hash, record.oracle_ref, record.input_ref) == (
        "R_HEARTBEAT",
        HEARTBEAT_CART_HASH,
        ZERO_HASH,
        ZERO_HASH,
    )
    assert (record.actor, record.app, record.decision, record.oracle, record.canary) == (
        GATE,
        "gate",
        "reject",
        "not_consulted",
        "not_run",
    )
    assert record.boot == Record.from_line(boot_line).boot
    assert_signed(record)


def test_a_heartbeat_matches_the_committed_heartbeat_vector_field_for_field(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """Boot, one decision, heartbeat is the vector's own sequence: every field the writer
    does not draw per line is equal to the vector's, `since_hb` included."""
    [vector] = sorted((SPEC / "vectors" / "positive" / "heartbeat").glob("*.jsonl"))
    expected = [Record.from_line(line) for line in vector.read_bytes().splitlines()]
    assert [r.type for r in expected] == ["boot", "decision", "heartbeat"]
    log = open_log(tmp_path, signer)
    log.record(approve())
    written = dataclasses.asdict(log.heartbeat().entry)
    wanted = dataclasses.asdict(expected[2])
    assert set(written) == set(wanted)
    for name in set(wanted) - SET_PER_WRITE:
        assert written[name] == wanted[name], name


def test_since_hb_counts_decisions_since_the_last_heartbeat_and_then_starts_again(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """Three decisions then a heartbeat is 3; two more is 2; a heartbeat straight after is 0.

    Every record that is not a heartbeat carries 0, whatever the count stands at.
    """
    log = open_log(tmp_path, signer)
    carried = []
    for decisions in (3, 2, 0):
        for _ in range(decisions):
            assert log.record(approve()).entry.since_hb == 0
        carried.append(log.heartbeat().entry.since_hb)
    assert carried == [3, 2, 0]
    records = records_of(tmp_path)
    assert counts_carried(records) == counts_owed(records) == [3, 2, 0]
    assert all(r.since_hb == 0 for r in records if r.type != "heartbeat")


def test_the_count_starts_at_zero_on_every_boot(tmp_path: Path, signer: SoftwareSigner) -> None:
    """Issue #49, option A: decisions written before a restart are not in the next heartbeat.

    Two decisions, a restart, one decision, a heartbeat: 1 and not 3. A restart and a
    heartbeat with nothing between: 0. Nothing is read back from disk to make the count.
    """
    open_log(tmp_path, signer).record(approve())
    second = open_log(tmp_path, signer)
    second.record(approve())
    second.record(approve())
    third = open_log(tmp_path, signer)
    third.record(approve())
    assert third.heartbeat().entry.since_hb == 1
    assert open_log(tmp_path, signer).heartbeat().entry.since_hb == 0
    records = records_of(tmp_path)
    assert [r.type for r in records].count("boot") == 4
    assert counts_carried(records) == counts_owed(records) == [1, 0]


def test_a_refused_decision_is_not_counted_and_a_refused_heartbeat_keeps_the_count(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The count is of decisions on disk. A decision the log refused adds nothing, and a
    heartbeat the log refused takes nothing away: the next one that is written carries it."""
    import audittrail.log as log_module

    log = open_log(tmp_path, signer)
    log.record(approve())
    log.record(approve())
    head_ts = records_of(tmp_path)[-1].ts
    real_now = log_module._ts_now
    monkeypatch.setattr(log_module, "_ts_now", lambda: _ms_from(head_ts, -1))
    with pytest.raises(LogUnavailable):
        log.record(approve())
    with pytest.raises(LogUnavailable):
        log.heartbeat()
    assert len(lines_of(tmp_path)) == 3
    monkeypatch.setattr(log_module, "_ts_now", real_now)
    assert log.heartbeat().entry.since_hb == 2
    assert log.heartbeat().entry.since_hb == 0


def test_heartbeat_refuses_when_the_disk_head_moved_behind_it(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """Another writer makes this Log's head stale; heartbeat() raises and writes nothing,
    as record() does. A heartbeat does not adopt whatever head it finds."""
    stale = open_log(tmp_path, signer)
    open_log(tmp_path, signer)  # second boot moves the head
    before = lines_of(tmp_path)
    with pytest.raises(LogUnavailable, match="not the one this writer last wrote"):
        stale.heartbeat()
    assert lines_of(tmp_path) == before


def test_heartbeats_among_threads_of_decisions_each_carry_what_the_chain_shows(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """4 threads x 25 decisions with 10 heartbeats written among them: every heartbeat's
    `since_hb` is the number of decisions the file holds between it and the one before, and
    with a last heartbeat after the threads finish the counts add up to all 100."""
    log = open_log(tmp_path, signer)
    failures: list[BaseException] = []

    def work() -> None:
        """Write 25 decisions; collect any exception instead of dying silently in the thread."""
        try:
            for _ in range(25):
                log.record(approve())
        except BaseException as e:  # noqa: BLE001 - collected and re-raised below
            failures.append(e)

    threads = [threading.Thread(target=work) for _ in range(4)]
    for t in threads:
        t.start()
    for _ in range(10):
        log.heartbeat()
    for t in threads:
        t.join()
    assert not failures
    log.heartbeat()
    records = records_of(tmp_path)
    assert len(records) == 1 + 100 + 11
    assert counts_carried(records) == counts_owed(records)
    assert sum(counts_carried(records)) == 100
    lines = lines_of(tmp_path)
    for i in range(1, len(lines)):
        assert records[i].prev == "sha256:" + hashlib.sha256(lines[i - 1]).hexdigest()


# --- key rotation (I14) ----------------------------------------------------------

ROTATION_VECTOR = SPEC / "vectors" / "positive" / "rotation"
"""Boot, decision, rotation, decision: gate-test-1 signs seq 0..2 and gate-test-2 from 3."""


def new_kid_hash(kid: str) -> str:
    """SPEC §3.4, written out here: the `cart_hash` of a rotation record that names `kid`."""
    return "sha256:" + hashlib.sha256(b"new_kid=" + kid.encode("ascii")).hexdigest()


@pytest.fixture
def next_signer(signer: SoftwareSigner) -> SoftwareSigner:
    """gate-test-2 as a dev signer. Asks for `signer` so the dev variable is set first."""
    return SoftwareSigner("gate-test-2", seed("gate-test-2"))


class NamedSigner:
    """gate-test-1's key under whatever `kid` it is told to report, which a test may change."""

    def __init__(self, kid: object) -> None:
        """Wrap a dev signer and report `kid`."""
        self._inner = SoftwareSigner("gate-test-1", seed("gate-test-1"))
        self.kid = kid

    def sign(self, domain: bytes, data: bytes) -> bytes:
        """Sign with gate-test-1's key."""
        return self._inner.sign(domain, data)


class Cart:
    """The Candidate whose bytes `approve()` carries the hash of."""

    def canonical_bytes(self) -> bytes:
        """The cart `approve()` was decided on."""
        return b'{"account":"acct-0001","amount":100}'


@pytest.fixture
def keyrings(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """An empty directory for keyring files, apart from any log directory."""
    return tmp_path_factory.mktemp("keyrings")


def write_keyring(directory: Path, change: typing.Callable[[dict[str, typing.Any]], None]) -> Path:
    """Write the rotation vector's keyring with one change made to it; return the file.

    The public keys are the committed ones. `change` edits the parsed keyring in place.
    """
    ring = json.loads((ROTATION_VECTOR / "keyring.json").read_text(encoding="ascii"))
    change(ring)
    path = directory / "keyring.json"
    path.write_bytes(canonical_bytes(ring) + b"\n")
    return path


def keyring_retiring_at(directory: Path, seq: int) -> Path:
    """A keyring that ends gate-test-1's window at `seq` and starts gate-test-2's at the next."""

    def move(ring: dict[str, typing.Any]) -> None:
        """Set the two gate windows around `seq`."""
        ring["keys"][0]["valid_to_seq"] = seq
        ring["keys"][1]["valid_from_seq"] = seq + 1

    return write_keyring(directory, move)


def rotated_log(log_dir: Path, signer: SoftwareSigner, next_signer: SoftwareSigner) -> Log:
    """A Log holding the rotation vector's own sequence: boot, decision, rotation, decision."""
    log = open_log(log_dir, signer)
    log.record(approve())
    log.rotate_key(next_signer)
    log.record(approve())
    return log


def test_rotate_key_appends_a_rotation_record_signed_by_the_old_key(
    tmp_path: Path, signer: SoftwareSigner, next_signer: SoftwareSigner
) -> None:
    """After a boot and one decision: seq 2, chained, the SPEC §3.4 values, the old `kid`.

    `assert_signed` checks the signature under the public key of the record's own `kid`, so
    the `kid` assertion and it together say the old key signed the record.
    """
    log = open_log(tmp_path, signer)
    log.record(approve())
    receipt = log.rotate_key(next_signer)
    boot_line, decision_line, line = lines_of(tmp_path)
    assert type(receipt) is Receipt
    assert receipt.line == line
    record = receipt.entry
    assert record == Record.from_line(line)
    assert (record.type, record.seq, record.kid) == ("rotation", 2, "gate-test-1")
    assert record.prev == "sha256:" + hashlib.sha256(decision_line).hexdigest()
    assert (record.reason, record.cart_hash, record.oracle_ref, record.input_ref) == (
        "R_KEY_ROTATION",
        new_kid_hash("gate-test-2"),
        ZERO_HASH,
        ZERO_HASH,
    )
    assert (record.actor, record.app, record.decision, record.oracle, record.canary) == (
        GATE,
        "gate",
        "reject",
        "not_consulted",
        "not_run",
    )
    assert record.since_hb == 0
    assert record.boot == Record.from_line(boot_line).boot
    assert_signed(record)


def test_every_record_after_a_rotation_is_signed_by_the_new_key(
    tmp_path: Path, signer: SoftwareSigner, next_signer: SoftwareSigner
) -> None:
    """A decision and a heartbeat after the rotation both carry and verify under gate-test-2."""
    log = rotated_log(tmp_path, signer, next_signer)
    log.heartbeat()
    records = records_of(tmp_path)
    assert [(r.type, r.kid) for r in records] == [
        ("boot", "gate-test-1"),
        ("decision", "gate-test-1"),
        ("rotation", "gate-test-1"),
        ("decision", "gate-test-2"),
        ("heartbeat", "gate-test-2"),
    ]
    for record in records:
        assert_signed(record)


def test_a_rotated_log_matches_the_committed_rotation_vector_field_for_field(
    tmp_path: Path, signer: SoftwareSigner, next_signer: SoftwareSigner
) -> None:
    """The vector's own sequence: every field the writer does not draw per line is equal to
    the vector's on all four records, `kid` and the rotation's `cart_hash` included."""
    [vector] = sorted(ROTATION_VECTOR.glob("*.jsonl"))
    expected = [Record.from_line(line) for line in vector.read_bytes().splitlines()]
    assert [(r.type, r.kid) for r in expected] == [
        ("boot", "gate-test-1"),
        ("decision", "gate-test-1"),
        ("rotation", "gate-test-1"),
        ("decision", "gate-test-2"),
    ]
    rotated_log(tmp_path, signer, next_signer)
    written = records_of(tmp_path)
    assert len(written) == len(expected)
    for ours, theirs in zip(written, expected, strict=True):
        got, wanted = dataclasses.asdict(ours), dataclasses.asdict(theirs)
        assert set(got) == set(wanted)
        for name in set(wanted) - SET_PER_WRITE:
            assert got[name] == wanted[name], (theirs.seq, name)


def test_the_verifier_accepts_a_rotated_log_under_the_keyring_with_those_windows(
    tmp_path: Path, signer: SoftwareSigner, next_signer: SoftwareSigner
) -> None:
    """The rotation vector's keyring retires gate-test-1 at seq 2 and starts gate-test-2 at 3.

    A log this library rotated at seq 2 passes every check the verifier has under it. Under
    the shared keyring, where gate-test-1 is never retired and gate-test-2 is not listed,
    check 5 fails the same log at the rotation record.
    """
    from audittrail_verify.bootconfig import load_boot_config
    from audittrail_verify.checks import verify
    from audittrail_verify.keyring import load_keyring
    from audittrail_verify.reasons import load_reasons

    rotated_log(tmp_path, signer, next_signer)
    files = sorted(tmp_path.glob("*.jsonl"))
    now = datetime.fromisoformat(records_of(tmp_path)[-1].ts)

    def report(keyring: Path) -> dict[str, typing.Any]:
        """The verifier's report on the log under one keyring file."""
        return verify(
            files,
            load_keyring(keyring),
            load_reasons(REASONS),
            load_boot_config(SPEC / "vectors" / "boot-config.txt"),
            now,
        )

    passed = report(ROTATION_VECTOR / "keyring.json")
    assert passed["failures"] == []
    assert 5 in passed["checks_run"]
    failed = report(SPEC / "vectors" / "keyring.json")
    assert [(f["check"], f["line"], f["message"]) for f in failed["failures"]] == [
        (5, 3, "rotation record is not at the end of its key's window")
    ]


def test_a_consumer_takes_the_new_keys_receipt_and_refuses_the_retired_keys(
    tmp_path: Path, signer: SoftwareSigner, next_signer: SoftwareSigner
) -> None:
    """Issue #77, option A: no grace. Under the keyring that retires gate-test-1, the decision
    it signed one record before the rotation is refused, and the one gate-test-2 signed
    straight after is approved. The rotation receipt verifies and approves nothing."""
    from audittrail.approved import Approved, GateError, InMemorySeenStore
    from audittrail.keyring import Keyring

    log = open_log(tmp_path, signer)
    before = log.record(approve())
    rotation = log.rotate_key(next_signer)
    after = log.record(approve())
    keyring = Keyring.load(ROTATION_VECTOR / "keyring.json")

    def from_wire(line: bytes) -> Approved:
        """`Approved.from_wire` for the cart `approve()` names, with a fresh seen store."""
        return Approved.from_wire(
            line,
            keyring,
            reasons=Reasons.load(REASONS),
            candidate=Cart(),
            app="test-app",
            log_id="test",
            max_age_s=60,
            seen=InMemorySeenStore(),
        )

    assert before.verify(keyring) and rotation.verify(keyring) and after.verify(keyring)
    with pytest.raises(GateError, match="rule 2: kid is retired"):
        from_wire(before.line)
    with pytest.raises(GateError, match="rule 1: not a decision record"):
        from_wire(rotation.line)
    assert from_wire(after.line).entry.kid == "gate-test-2"


def test_rotate_key_refuses_a_signer_with_the_current_kid(
    tmp_path: Path, signer: SoftwareSigner, next_signer: SoftwareSigner
) -> None:
    """The same signer, and other objects with the same kid: refused, nothing written, and
    the log goes on under the key it had. After a rotation the new kid is the current one.

    One kid is put together here, so it is equal to the current one and not the same object:
    the comparison is of the text.
    """
    log = open_log(tmp_path, signer)
    before = lines_of(tmp_path)
    built = "".join(["gate-test-", "1"])
    assert built == signer.kid and built is not signer.kid
    for same in (signer, NamedSigner("gate-test-1"), NamedSigner(built)):
        with pytest.raises(LogUnavailable, match="the new signer has the current kid"):
            log.rotate_key(same)  # type: ignore[arg-type]
    assert lines_of(tmp_path) == before
    assert log.record(approve()).entry.kid == "gate-test-1"
    log.rotate_key(next_signer)
    held = lines_of(tmp_path)
    with pytest.raises(LogUnavailable, match="the new signer has the current kid"):
        log.rotate_key(next_signer)
    assert lines_of(tmp_path) == held
    assert log.record(approve()).entry.kid == "gate-test-2"


class UncomparableKid:
    """A `kid` that is not a string and raises when compared with anything."""

    def __eq__(self, other: object) -> bool:
        """Raise, as an object from a careless signer library might."""
        raise RuntimeError("planted")

    __hash__ = None  # type: ignore[assignment]


class RaisingKid:
    """A signer whose `kid` raises when read."""

    @property
    def kid(self) -> str:
        """Raise, as a remote signer that is down would."""
        raise RuntimeError("planted")

    def sign(self, domain: bytes, data: bytes) -> bytes:
        """Never reached."""
        raise AssertionError("asked to sign")


@pytest.mark.parametrize(
    "bad",
    [
        pytest.param(lambda: NamedSigner("Gate Test 2"), id="kid outside its rule"),
        pytest.param(lambda: NamedSigner(""), id="empty kid"),
        pytest.param(lambda: NamedSigner(2), id="kid not a string"),
        pytest.param(lambda: NamedSigner(None), id="kid None"),
        pytest.param(lambda: NamedSigner(UncomparableKid()), id="kid that cannot be compared"),
        pytest.param(RaisingKid, id="kid raises"),
        pytest.param(object, id="no kid at all"),
        pytest.param(lambda: None, id="no signer"),
    ],
)
def test_rotate_key_refuses_a_signer_whose_kid_cannot_be_named(
    tmp_path: Path, signer: SoftwareSigner, bad: typing.Callable[[], object]
) -> None:
    """Each is `LogUnavailable` with nothing written, and the old key stays in use.

    `None` in place of a signer is one of them: no rotation record is written that names no
    key, which nothing could write after. The signers are built here, not at collection,
    because a dev signer needs the fixture.
    """
    log = open_log(tmp_path, signer)
    before = lines_of(tmp_path)
    with pytest.raises(LogUnavailable):
        log.rotate_key(bad())  # type: ignore[arg-type]
    assert lines_of(tmp_path) == before
    assert log.record(approve()).entry.kid == "gate-test-1"
    assert log.rotate_key(SoftwareSigner("gate-test-2", seed("gate-test-2"))).entry.seq == 2
    assert log.record(approve()).entry.kid == "gate-test-2"


def test_a_rotation_that_fails_leaves_the_old_key_in_use(
    tmp_path: Path,
    signer: SoftwareSigner,
    next_signer: SoftwareSigner,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The clock is one millisecond behind the head, so the rotation record is refused.
    Nothing is written, and the next two records are signed by the old key; the rotation
    then succeeds and only from there does the new key sign."""
    import audittrail.log as log_module

    log = open_log(tmp_path, signer)
    log.record(approve())
    before = lines_of(tmp_path)
    head_ts = records_of(tmp_path)[-1].ts
    real_now = log_module._ts_now
    monkeypatch.setattr(log_module, "_ts_now", lambda: _ms_from(head_ts, -1))
    with pytest.raises(LogUnavailable):
        log.rotate_key(next_signer)
    assert lines_of(tmp_path) == before
    monkeypatch.setattr(log_module, "_ts_now", real_now)
    assert log.record(approve()).entry.kid == "gate-test-1"
    assert log.heartbeat().entry.kid == "gate-test-1"
    assert log.rotate_key(next_signer).entry.kid == "gate-test-1"
    assert log.record(approve()).entry.kid == "gate-test-2"
    for record in records_of(tmp_path):
        assert_signed(record)


def test_rotate_key_refuses_when_the_disk_head_moved_behind_it(
    tmp_path: Path, signer: SoftwareSigner, next_signer: SoftwareSigner
) -> None:
    """Another writer makes this Log's head stale; rotate_key() raises and writes nothing."""
    stale = open_log(tmp_path, signer)
    open_log(tmp_path, signer)  # second boot moves the head
    before = lines_of(tmp_path)
    with pytest.raises(LogUnavailable, match="not the one this writer last wrote"):
        stale.rotate_key(next_signer)
    assert lines_of(tmp_path) == before


def test_a_rotation_does_not_change_the_count_a_heartbeat_carries(
    tmp_path: Path, signer: SoftwareSigner, next_signer: SoftwareSigner
) -> None:
    """One decision each side of a rotation, then a heartbeat: `since_hb` is 2. A rotation
    is not a decision and does not start the count again."""
    log = rotated_log(tmp_path, signer, next_signer)
    assert log.heartbeat().entry.since_hb == 2
    records = records_of(tmp_path)
    assert counts_carried(records) == counts_owed(records) == [2]


def test_a_rotation_among_threads_of_decisions_splits_the_log_at_one_record(
    tmp_path: Path, signer: SoftwareSigner, next_signer: SoftwareSigner
) -> None:
    """4 threads x 25 decisions with one rotation among them: every record up to and
    including the rotation is signed by the old key and every one after it by the new."""
    log = open_log(tmp_path, signer)
    failures: list[BaseException] = []

    def work() -> None:
        """Write 25 decisions; collect any exception instead of dying silently in the thread."""
        try:
            for _ in range(25):
                log.record(approve())
        except BaseException as e:  # noqa: BLE001 - collected and re-raised below
            failures.append(e)

    threads = [threading.Thread(target=work) for _ in range(4)]
    for t in threads:
        t.start()
    rotation = log.rotate_key(next_signer).entry
    for t in threads:
        t.join()
    assert not failures
    log.record(approve())
    records = records_of(tmp_path)
    assert len(records) == 1 + 100 + 1 + 1
    assert [r.seq for r in records if r.type == "rotation"] == [rotation.seq]
    for record in records:
        assert record.kid == ("gate-test-1" if record.seq <= rotation.seq else "gate-test-2")
        assert_signed(record)


# --- the signer must be the log's current key ------------------------------------


def test_a_log_reopens_under_the_new_key_and_not_under_the_retired_one(
    tmp_path: Path, signer: SoftwareSigner, next_signer: SoftwareSigner
) -> None:
    """After a rotation and one more decision the head is gate-test-2's. A restart with the
    old signer is refused and writes nothing; a restart with the new one writes its boot."""
    rotated_log(tmp_path, signer, next_signer)
    before = lines_of(tmp_path)
    keyring = ROTATION_VECTOR / "keyring.json"
    with pytest.raises(LogUnavailable, match="the signer is not the log's current key"):
        open_log(tmp_path, signer, keyring)
    assert lines_of(tmp_path) == before
    open_log(tmp_path, next_signer, keyring)
    boot = records_of(tmp_path)[-1]
    assert (boot.type, boot.kid, boot.seq) == ("boot", "gate-test-2", len(before))
    assert_signed(boot)


def test_a_log_whose_head_is_a_rotation_reopens_only_under_the_key_it_names(
    tmp_path: Path, signer: SoftwareSigner, next_signer: SoftwareSigner, keyrings: Path
) -> None:
    """The rotation record is the head and is signed by the old key; the current key is the
    one its `cart_hash` names. The old signer is refused and the named one is accepted."""
    open_log(tmp_path, signer).rotate_key(next_signer)
    before = lines_of(tmp_path)
    assert Record.from_line(before[-1]).type == "rotation"
    keyring = keyring_retiring_at(keyrings, 1)
    with pytest.raises(LogUnavailable, match="the signer is not the log's current key"):
        open_log(tmp_path, signer, keyring)
    assert lines_of(tmp_path) == before
    assert open_log(tmp_path, next_signer, keyring).record(approve()).entry.kid == "gate-test-2"
    for record in records_of(tmp_path):
        assert_signed(record)


def log_with_head(head: str, log_dir: Path, signer: object) -> Log:
    """A Log under `signer` whose last record on disk has type `head`."""
    log = open_log(log_dir, signer)  # type: ignore[arg-type]
    if head == "decision":
        log.record(approve())
    if head == "heartbeat":
        log.heartbeat()
    assert records_of(log_dir)[-1].type == head
    return log


HEADS = ["boot", "decision", "heartbeat"]
"""Head types whose own `kid` is the current key. A `rotation` head has its own tests."""


@pytest.mark.parametrize("head", HEADS)
def test_a_log_does_not_open_under_a_key_no_rotation_named(
    tmp_path: Path, signer: SoftwareSigner, next_signer: SoftwareSigner, head: str
) -> None:
    """The head is gate-test-1's and no rotation was written: gate-test-2 is refused, so a
    kid never changes on disk without a rotation record before it. Whatever the head is."""
    log_with_head(head, tmp_path, signer)
    before = lines_of(tmp_path)
    with pytest.raises(LogUnavailable, match="the signer is not the log's current key"):
        open_log(tmp_path, next_signer)
    assert lines_of(tmp_path) == before


@pytest.mark.parametrize("head", HEADS)
def test_a_signer_whose_kid_changes_under_an_open_log_is_refused(
    tmp_path: Path, signer: SoftwareSigner, next_signer: SoftwareSigner, head: str
) -> None:
    """Every write checks the kid, not only the first, and a rotation is a write: a signer
    that starts to report another kid writes nothing, and writes again once it reports the
    log's key."""
    drifting = NamedSigner("gate-test-1")
    log = log_with_head(head, tmp_path, drifting)
    before = lines_of(tmp_path)
    drifting.kid = "gate-test-9"
    with pytest.raises(LogUnavailable, match="the signer is not the log's current key"):
        log.record(approve())
    with pytest.raises(LogUnavailable, match="the signer is not the log's current key"):
        log.heartbeat()
    with pytest.raises(LogUnavailable, match="the signer is not the log's current key"):
        log.rotate_key(next_signer)
    assert lines_of(tmp_path) == before
    drifting.kid = "gate-test-1"
    assert log.record(approve()).entry.seq == len(before)


@pytest.mark.parametrize("head", [*HEADS, "rotation"])
def test_a_current_kid_that_cannot_be_compared_is_log_unavailable(
    tmp_path: Path, signer: SoftwareSigner, next_signer: SoftwareSigner, head: str
) -> None:
    """The signer's kid turns into an object whose `==` raises: every write is
    `LogUnavailable`, not that object's own exception, and nothing is written."""
    if head == "rotation":
        drifting = NamedSigner("gate-test-2")
        log = open_log(tmp_path, signer)
        log.rotate_key(drifting)  # type: ignore[arg-type]
    else:
        drifting = NamedSigner("gate-test-1")
        log = log_with_head(head, tmp_path, drifting)
    before = lines_of(tmp_path)
    drifting.kid = UncomparableKid()
    with pytest.raises(LogUnavailable):
        log.record(approve())
    with pytest.raises(LogUnavailable):
        log.heartbeat()
    with pytest.raises(LogUnavailable):
        log.rotate_key(next_signer)
    assert lines_of(tmp_path) == before


class ChangingKid:
    """gate-test-1's key reporting `gate-test-1` for its first `reads` reads of `kid`, and
    `gate-test-2` on every read after."""

    def __init__(self, reads: int) -> None:
        """Wrap a dev signer; nothing read yet."""
        self._inner = SoftwareSigner("gate-test-1", seed("gate-test-1"))
        self._left = reads

    @property
    def kid(self) -> str:
        """Report the first kid while reads are left, then the second."""
        self._left -= 1
        return "gate-test-1" if self._left >= 0 else "gate-test-2"

    def sign(self, domain: bytes, data: bytes) -> bytes:
        """Sign with gate-test-1's key."""
        return self._inner.sign(domain, data)


@pytest.mark.parametrize("reads", [1, 2, 3, 4, 5])
def test_the_kid_a_record_carries_is_the_one_that_was_checked(
    tmp_path: Path, signer: SoftwareSigner, reads: int
) -> None:
    """A signer whose kid changes after any number of reads never puts the other kid on
    disk: the kid is read once for each write, checked, and that same value is written."""
    log = open_log(tmp_path, ChangingKid(reads))  # type: ignore[arg-type]
    for _ in range(reads - 1):
        log.record(approve())
    for _ in range(3):
        with pytest.raises(LogUnavailable, match="the signer is not the log's current key"):
            log.record(approve())
    records = records_of(tmp_path)
    assert len(records) == reads
    assert {r.kid for r in records} == {"gate-test-1"}


# --- a rotation that fails at the write ------------------------------------------


def test_a_rotation_whose_write_raises_leaves_the_old_key_writing(
    tmp_path: Path,
    signer: SoftwareSigner,
    next_signer: SoftwareSigner,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`os.write` raises, so no rotation line is on disk: the signer is not changed, and
    the next record is written by the old key."""
    log = open_log(tmp_path, signer)
    before = lines_of(tmp_path)

    def refuse(fd: int, data: bytes) -> int:
        """Raise as a full disk does."""
        raise OSError("planted")

    with monkeypatch.context() as patched:
        patched.setattr(os, "write", refuse)
        with pytest.raises(LogUnavailable):
            log.rotate_key(next_signer)
    assert lines_of(tmp_path) == before
    assert log.record(approve()).entry.kid == "gate-test-1"
    assert_signed(records_of(tmp_path)[-1])


def test_a_rotation_whose_fsync_raises_is_on_disk_and_this_writer_stops(
    tmp_path: Path,
    signer: SoftwareSigner,
    next_signer: SoftwareSigner,
    monkeypatch: pytest.MonkeyPatch,
    keyrings: Path,
) -> None:
    """The line is written and `fsync` raises: no receipt, and the rotation is the head.

    This `Log` did not see the write succeed, so it refuses every later write, as after any
    such failure. The log is rotated all the same: it reopens under the new key only.
    """
    log = open_log(tmp_path, signer)

    def refuse(fd: int) -> None:
        """Raise as a failing disk does."""
        raise OSError("planted")

    with monkeypatch.context() as patched:
        patched.setattr(os, "fsync", refuse)
        with pytest.raises(LogUnavailable):
            log.rotate_key(next_signer)
    head = records_of(tmp_path)[-1]
    assert (head.type, head.kid, head.cart_hash) == (
        "rotation",
        "gate-test-1",
        new_kid_hash("gate-test-2"),
    )
    before = lines_of(tmp_path)
    with pytest.raises(LogUnavailable, match="not the one this writer last wrote"):
        log.record(approve())
    keyring = keyring_retiring_at(keyrings, head.seq)
    with pytest.raises(LogUnavailable, match="the signer is not the log's current key"):
        open_log(tmp_path, signer, keyring)
    assert lines_of(tmp_path) == before
    assert open_log(tmp_path, next_signer, keyring).record(approve()).entry.kid == "gate-test-2"


# --- log files (SPEC §3.6) -------------------------------------------------------

TWO_FILES_VECTOR = SPEC / "vectors" / "positive" / "rotation-two-files"
"""The rotation vector's four records in two files: seq 0..2, then seq 3."""

FIRST_FILE = "test.0000000000000000.jsonl"
FOURTH_SEQ_FILE = "test.0000000000000003.jsonl"


def files_of(log_dir: Path) -> dict[str, bytes]:
    """The bytes of every entry in the directory, by name."""
    return {f.name: f.read_bytes() for f in log_dir.iterdir()}


def three_to_a_file(log_dir: Path, signer: SoftwareSigner) -> Log:
    """A Log that holds three records in each file, with its first file full: a boot and
    two decisions."""
    log = open_log_with(log_dir, signer, records_per_file=3)
    log.record(approve())
    log.record(approve())
    return log


def test_the_record_after_a_full_file_is_the_first_line_of_the_next_file(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """Three records to a file: the third stays in the first file, and the fourth opens a file
    named for its own `seq`. `seq` and `prev` go on across the two as if they were one."""
    log = three_to_a_file(tmp_path, signer)
    assert sorted(files_of(tmp_path)) == [FIRST_FILE]
    first = files_of(tmp_path)[FIRST_FILE]
    assert first.count(b"\n") == 3
    receipt = log.record(approve())
    files = files_of(tmp_path)
    assert sorted(files) == [FIRST_FILE, FOURTH_SEQ_FILE]
    assert files[FIRST_FILE] == first
    assert files[FOURTH_SEQ_FILE] == receipt.line + b"\n"
    third_line = first.removesuffix(b"\n").split(b"\n")[-1]
    assert receipt.entry.seq == 3
    assert receipt.entry.prev == "sha256:" + hashlib.sha256(third_line).hexdigest()
    assert_signed(receipt.entry)
    assert stat.S_IMODE((tmp_path / FOURTH_SEQ_FILE).stat().st_mode) == 0o600


def test_every_file_but_the_newest_holds_the_number_of_records_it_was_given(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """Ten records at three to a file are four files, named for seq 0, 3, 6 and 9."""
    log = three_to_a_file(tmp_path, signer)
    for _ in range(7):
        log.record(approve())
    counts = {name: data.count(b"\n") for name, data in files_of(tmp_path).items()}
    assert counts == {
        "test.0000000000000000.jsonl": 3,
        "test.0000000000000003.jsonl": 3,
        "test.0000000000000006.jsonl": 3,
        "test.0000000000000009.jsonl": 1,
    }
    assert [r.seq for r in records_of(tmp_path)] == list(range(10))


def test_one_record_to_a_file_puts_every_record_in_its_own_file(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """The smallest value: the boot, a decision and a heartbeat are three files of one line."""
    log = open_log_with(tmp_path, signer, records_per_file=1)
    log.record(approve())
    log.heartbeat()
    counts = {name: data.count(b"\n") for name, data in files_of(tmp_path).items()}
    assert counts == {
        "test.0000000000000000.jsonl": 1,
        "test.0000000000000001.jsonl": 1,
        "test.0000000000000002.jsonl": 1,
    }
    assert [r.type for r in records_of(tmp_path)] == ["boot", "decision", "heartbeat"]


def test_a_log_left_at_its_default_keeps_one_file(tmp_path: Path, signer: SoftwareSigner) -> None:
    """With no `records_per_file` given, twenty records are one file."""
    log = open_log(tmp_path, signer)
    for _ in range(19):
        log.record(approve())
    assert sorted(files_of(tmp_path)) == [FIRST_FILE]


def test_a_log_split_after_a_key_rotation_matches_the_two_file_vector(
    tmp_path: Path, signer: SoftwareSigner, next_signer: SoftwareSigner
) -> None:
    """The vector's own sequence at three records to a file: the same file names, the same
    number of lines in each, and every field the writer does not draw per line equal."""
    log = open_log_with(tmp_path, signer, records_per_file=3)
    log.record(approve())
    log.rotate_key(next_signer)
    log.record(approve())
    vector = {f.name: f.read_bytes() for f in TWO_FILES_VECTOR.glob("*.jsonl")}
    written = files_of(tmp_path)
    assert sorted(written) == sorted(vector) == [FIRST_FILE, FOURTH_SEQ_FILE]
    for name, data in vector.items():
        ours = [Record.from_line(line) for line in written[name].splitlines()]
        theirs = [Record.from_line(line) for line in data.splitlines()]
        assert len(ours) == len(theirs), name
        for our, their in zip(ours, theirs, strict=True):
            got, wanted = dataclasses.asdict(our), dataclasses.asdict(their)
            for field in set(wanted) - SET_PER_WRITE:
                assert got[field] == wanted[field], (name, their.seq, field)
            assert our.seq == their.seq


def test_the_verifier_accepts_a_log_this_library_split_across_files(
    tmp_path: Path, signer: SoftwareSigner, next_signer: SoftwareSigner
) -> None:
    """The split log passes every check the verifier has, under the two-file vector's keyring.
    Given the second file alone, the same verifier says the prefix is unverified."""
    from audittrail_verify.bootconfig import load_boot_config
    from audittrail_verify.checks import verify
    from audittrail_verify.keyring import load_keyring
    from audittrail_verify.reasons import load_reasons

    log = open_log_with(tmp_path, signer, records_per_file=3)
    log.record(approve())
    log.rotate_key(next_signer)
    log.record(approve())
    files = sorted(tmp_path.glob("*.jsonl"))
    assert [f.name for f in files] == [FIRST_FILE, FOURTH_SEQ_FILE]

    def report(given: list[Path]) -> dict[str, typing.Any]:
        """The verifier's report on the files given."""
        return verify(
            given,
            load_keyring(TWO_FILES_VECTOR / "keyring.json"),
            load_reasons(REASONS),
            load_boot_config(SPEC / "vectors" / "boot-config.txt"),
            datetime.fromisoformat(records_of(tmp_path)[-1].ts),
        )

    whole = report(files)
    assert whole["failures"] == []
    assert {3, 4, 5} <= set(whole["checks_run"])
    assert whole["prefix_unverified"] is False
    assert report(files[1:])["prefix_unverified"] is True


def test_starting_the_next_file_fsyncs_the_old_file_the_new_file_and_the_directory(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SPEC §3.6, in its order: the old file, then the new file with its line, then the
    directory. The new file is created exclusively."""
    log = three_to_a_file(tmp_path, signer)
    synced: list[str] = []
    opened: list[tuple[str, int]] = []
    fds: list[int] = []
    closed: list[int] = []
    real_fsync, real_open, real_close = os.fsync, os.open, os.close

    def fsync_spy(fd: int) -> None:
        """Record what the fd is by what the directory holds at that moment, then fsync."""
        status = os.fstat(fd)
        if stat.S_ISDIR(status.st_mode):
            synced.append("directory")
        elif status.st_ino == (tmp_path / FIRST_FILE).stat().st_ino:
            synced.append("old file")
        else:
            assert status.st_ino == (tmp_path / FOURTH_SEQ_FILE).stat().st_ino
            synced.append(f"new file of {status.st_size} bytes")
        real_fsync(fd)

    def open_spy(path: typing.Any, flags: int, mode: int = 0o777) -> int:
        """Record the name and flags, then open."""
        opened.append((Path(path).name, flags))
        fds.append(real_open(path, flags, mode))
        return fds[-1]

    def close_spy(fd: int) -> None:
        """Record the descriptor, then close it."""
        closed.append(fd)
        real_close(fd)

    monkeypatch.setattr(os, "fsync", fsync_spy)
    monkeypatch.setattr(os, "open", open_spy)
    monkeypatch.setattr(os, "close", close_spy)
    receipt = log.record(approve())
    assert synced == ["old file", f"new file of {len(receipt.line) + 1} bytes", "directory"]
    assert [name for name, _ in opened] == [FIRST_FILE, FOURTH_SEQ_FILE, tmp_path.name]
    assert sorted(closed) == sorted(fds)
    assert (FOURTH_SEQ_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL) in opened


@pytest.mark.parametrize("kind", ["decision", "heartbeat", "rotation", "boot"])
def test_a_record_of_any_type_can_be_the_first_line_of_a_file(
    tmp_path: Path, signer: SoftwareSigner, next_signer: SoftwareSigner, kind: str
) -> None:
    """No special record marks the boundary: whichever record comes next opens the file. A
    heartbeat there still carries the two decisions the first file holds."""
    log = three_to_a_file(tmp_path, signer)
    if kind == "decision":
        log.record(approve())
    if kind == "heartbeat":
        assert log.heartbeat().entry.since_hb == 2
    if kind == "rotation":
        log.rotate_key(next_signer)
    if kind == "boot":
        open_log_with(tmp_path, signer, records_per_file=3)
    [line] = files_of(tmp_path)[FOURTH_SEQ_FILE].splitlines()
    record = Record.from_line(line)
    assert (record.type, record.seq) == (kind, 3)
    assert len(lines_of(tmp_path)) == 4


def test_the_writer_goes_on_in_the_new_file(tmp_path: Path, signer: SoftwareSigner) -> None:
    """After the record that opened the second file, the next two join it there, and the
    one after them opens a third."""
    log = three_to_a_file(tmp_path, signer)
    for _ in range(3):
        log.record(approve())
    assert files_of(tmp_path)[FOURTH_SEQ_FILE].count(b"\n") == 3
    assert files_of(tmp_path)[FIRST_FILE].count(b"\n") == 3
    log.record(approve())
    assert sorted(files_of(tmp_path)) == [
        FIRST_FILE,
        FOURTH_SEQ_FILE,
        "test.0000000000000006.jsonl",
    ]


# --- opening a log that has more than its first file -------------------------------


def copy_two_files_vector(log_dir: Path) -> None:
    """Put the two-file vector's log files, and nothing else of it, in `log_dir`."""
    for f in TWO_FILES_VECTOR.glob("*.jsonl"):
        shutil.copy(f, log_dir / f.name)


@pytest.mark.parametrize("kept", [[FIRST_FILE, FOURTH_SEQ_FILE], [FOURTH_SEQ_FILE]])
def test_a_log_reopens_on_its_newest_file(
    tmp_path: Path, next_signer: SoftwareSigner, kept: list[str]
) -> None:
    """The committed two-file vector, whole and with its first file moved away: the boot
    record is `seq` 4, chained to the vector's last line, appended to the newest file. No
    other file changes and none is created."""
    for name in kept:
        shutil.copy(TWO_FILES_VECTOR / name, tmp_path / name)
    before = files_of(tmp_path)
    log = open_log(tmp_path, next_signer, TWO_FILES_VECTOR / "keyring.json")
    after = files_of(tmp_path)
    assert sorted(after) == kept
    last_line = before[FOURTH_SEQ_FILE].removesuffix(b"\n")
    last_hash = "sha256:" + hashlib.sha256(last_line).hexdigest()
    added = after[FOURTH_SEQ_FILE].removeprefix(before[FOURTH_SEQ_FILE])
    boot = Record.from_line(added.removesuffix(b"\n"))
    assert (boot.type, boot.seq, boot.prev, boot.cart_hash) == ("boot", 4, last_hash, last_hash)
    assert after.get(FIRST_FILE) == before.get(FIRST_FILE)
    assert log.record(approve()).entry.seq == 5
    assert sorted(files_of(tmp_path)) == kept


def test_the_newest_file_is_the_one_with_the_greatest_seq_in_its_name(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """Three files: a reopened log writes to the third, not the first or the second."""
    log = three_to_a_file(tmp_path, signer)
    for _ in range(4):
        log.record(approve())
    before = files_of(tmp_path)
    assert sorted(before) == [FIRST_FILE, FOURTH_SEQ_FILE, "test.0000000000000006.jsonl"]
    open_log_with(tmp_path, signer, records_per_file=3)
    after = files_of(tmp_path)
    assert after[FIRST_FILE] == before[FIRST_FILE]
    assert after[FOURTH_SEQ_FILE] == before[FOURTH_SEQ_FILE]
    assert after["test.0000000000000006.jsonl"].count(b"\n") == 2
    assert Record.from_line(lines_of(tmp_path)[-1]).seq == 7


@pytest.mark.parametrize("newest_first", [False, True])
def test_the_order_the_directory_lists_its_files_in_does_not_matter(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch, newest_first: bool
) -> None:
    """A directory may list its entries in any order. Listed oldest first or newest first,
    the open writer and a new one both go on in the file with the greatest number."""
    log = three_to_a_file(tmp_path, signer)
    for _ in range(4):
        log.record(approve())
    real_listdir = os.listdir

    def ordered(path: typing.Any) -> list[str]:
        """The real listing, put in the order this case asks for."""
        return sorted(real_listdir(path), reverse=newest_first)

    monkeypatch.setattr(os, "listdir", ordered)
    assert log.record(approve()).entry.seq == 7
    open_log_with(tmp_path, signer, records_per_file=3)
    counts = {name: data.count(b"\n") for name, data in files_of(tmp_path).items()}
    assert counts == {
        "test.0000000000000000.jsonl": 3,
        "test.0000000000000003.jsonl": 3,
        "test.0000000000000006.jsonl": 3,
    }


def test_a_boot_onto_a_full_file_opens_the_next_file(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """A log reopened with a smaller number than its newest file holds puts the boot record
    in a new file, and a log reopened with a greater number goes on in the old one."""
    log = open_log_with(tmp_path, signer, records_per_file=5)
    log.record(approve())
    log.record(approve())
    open_log_with(tmp_path, signer, records_per_file=4)
    assert sorted(files_of(tmp_path)) == [FIRST_FILE]
    open_log_with(tmp_path, signer, records_per_file=2)
    assert sorted(files_of(tmp_path)) == [FIRST_FILE, "test.0000000000000004.jsonl"]
    assert [r.type for r in records_of(tmp_path)] == [
        "boot",
        "decision",
        "decision",
        "boot",
        "boot",
    ]


def test_files_of_another_log_and_files_that_are_not_log_files_are_left_alone(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """A file of log `other`, of log `test-2`, and one that does not end `.jsonl`, each with a
    greater number in its name: none is read, written or counted."""
    strangers = {
        "other.0000000000000009.jsonl": b"not a record\n",
        "test-2.0000000000000009.jsonl": b"",
        "test.0000000000000009.jsonl.bak": b"",
        "test.0000000000000009.json": b"",
    }
    for name, data in strangers.items():
        (tmp_path / name).write_bytes(data)
    log = open_log(tmp_path, signer)
    log.record(approve())
    open_log(tmp_path, signer)
    files = files_of(tmp_path)
    assert files.pop(FIRST_FILE).count(b"\n") == 3
    assert files == strangers


BAD_NAMES = [
    "test.3.jsonl",
    "test.000000000000003.jsonl",
    "test.00000000000000003.jsonl",
    "test.000000000000000a.jsonl",
    "test.+000000000000003.jsonl",
    "test.0000000000000003.bak.jsonl",
    "test.0000000000000003..jsonl",
    "test..jsonl",
    "test.jsonl",
    "test.0000000000000003\n.jsonl",
    "test.\n0000000000000003.jsonl",
    "test.٠٠٠٠٠٠٠٠٠٠٠٠٠٠٠٣.jsonl",
]
"""Names that match `test.*.jsonl` and are not `test.<16 ASCII digits>.jsonl`."""


@pytest.mark.parametrize("name", BAD_NAMES)
def test_a_file_of_this_log_with_a_malformed_name_stops_the_log(
    tmp_path: Path, signer: SoftwareSigner, name: str
) -> None:
    """Such a file is not skipped: an open log refuses its next write, no log opens on the
    directory, and an empty directory holding only that file gets no genesis."""
    log = open_log(tmp_path, signer)
    stray = (tmp_path / FIRST_FILE).read_bytes()
    (tmp_path / name).write_bytes(stray)
    before = files_of(tmp_path)
    with pytest.raises(LogUnavailable, match="malformed name"):
        log.record(approve())
    with pytest.raises(LogUnavailable, match="malformed name"):
        open_log(tmp_path, signer)
    assert files_of(tmp_path) == before
    alone = tmp_path / "alone"
    alone.mkdir()
    (alone / name).write_bytes(stray)
    with pytest.raises(LogUnavailable, match="malformed name"):
        open_log(alone, signer)
    assert files_of(alone) == {name: stray}


@pytest.mark.parametrize("tail", [b"", b'{"partial":'], ids=["empty", "torn"])
def test_an_empty_or_torn_newest_file_is_never_written_to(
    tmp_path: Path, signer: SoftwareSigner, tail: bytes
) -> None:
    """SPEC §4: an empty current file with an earlier file beside it is refused, by the open
    writer and by a new one, and the earlier file is not gone back to."""
    log = three_to_a_file(tmp_path, signer)
    (tmp_path / FOURTH_SEQ_FILE).write_bytes(tail)
    before = files_of(tmp_path)
    with pytest.raises(LogUnavailable):
        log.record(approve())
    with pytest.raises(LogUnavailable):
        open_log_with(tmp_path, signer, records_per_file=3)
    assert files_of(tmp_path) == before


def test_a_file_named_for_a_seq_past_its_own_head_is_refused(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """A file whose head is `seq` 2, under the name of `seq` 3: a file cannot hold a record
    numbered below the one it is named for. Named for `seq` 2, where the head is the file's
    one countable record, the same bytes are taken."""
    made = tmp_path / "made"
    made.mkdir()
    three_to_a_file(made, signer)
    data = (made / FIRST_FILE).read_bytes()
    past = tmp_path / "past"
    past.mkdir()
    (past / FOURTH_SEQ_FILE).write_bytes(data)
    with pytest.raises(LogUnavailable, match="named for a seq past its head"):
        open_log(past, signer)
    assert files_of(past) == {FOURTH_SEQ_FILE: data}
    level = tmp_path / "level"
    level.mkdir()
    (level / "test.0000000000000002.jsonl").write_bytes(data)
    open_log(level, signer)
    assert Record.from_line(lines_of(level)[-1]).seq == 3


# --- two writers and the next file ---------------------------------------------------


def test_a_writer_whose_file_is_no_longer_the_newest_writes_nothing(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """Two writers on a full first file. One opens the second file. The other's head is
    still the last line of the first file, which has not changed, and it must not add to
    that file or open the second file again."""
    stale = three_to_a_file(tmp_path, signer)
    other = open_log_with(tmp_path, signer, records_per_file=4)
    assert sorted(files_of(tmp_path)) == [FIRST_FILE]
    first = files_of(tmp_path)[FIRST_FILE]
    other.record(approve())
    before = files_of(tmp_path)
    assert sorted(before) == [FIRST_FILE, "test.0000000000000004.jsonl"]
    assert before[FIRST_FILE] == first
    with pytest.raises(LogUnavailable):
        stale.record(approve())
    assert files_of(tmp_path) == before


def test_a_writer_whose_own_file_is_unchanged_stops_when_a_later_file_appears(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """The head check alone would pass here: the writer's file ends in the line it wrote.
    A later file of this log beside it means another writer went on, so nothing is added."""
    log = open_log(tmp_path, signer)
    log.record(approve())
    (tmp_path / "test.0000000000000002.jsonl").write_bytes(b"")
    before = files_of(tmp_path)
    with pytest.raises(LogUnavailable, match="not the log's newest file"):
        log.record(approve())
    assert files_of(tmp_path) == before


def test_the_newest_file_is_looked_for_after_the_lock_is_taken(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Another writer opens the next file while this one waits for the lock. This one looks
    at the directory only once it holds the lock, so it sees that file and writes nothing."""
    import fcntl

    log = open_log(tmp_path, signer)
    boot_only = (tmp_path / FIRST_FILE).read_bytes()
    real_flock = fcntl.flock

    def flock_after_another_writer(fd: int, operation: int) -> None:
        """Create a later file, as a writer holding the lock would, then take the lock."""
        (tmp_path / "test.0000000000000001.jsonl").write_bytes(b"")
        real_flock(fd, operation)

    monkeypatch.setattr(fcntl, "flock", flock_after_another_writer)
    with pytest.raises(LogUnavailable, match="not the log's newest file"):
        log.record(approve())
    files = files_of(tmp_path)
    assert files.pop("test.0000000000000001.jsonl") == b""
    assert files == {FIRST_FILE: boot_only}


# --- a next file that cannot be started ------------------------------------------------


def test_a_next_file_that_cannot_be_created_is_log_unavailable_and_the_log_goes_on_later(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """A directory that takes no new file: the record that would open one is refused and
    nothing is written. Once the directory takes files again, the same writer opens it."""
    if os.geteuid() == 0:
        pytest.fail("this test needs a non-root user; root ignores directory modes")
    log = three_to_a_file(tmp_path, signer)
    before = files_of(tmp_path)
    tmp_path.chmod(0o500)
    try:
        with pytest.raises(LogUnavailable) as caught:
            log.record(approve())
    finally:
        tmp_path.chmod(0o700)
    assert any(isinstance(c, PermissionError) for c in causes_of(caught.value))
    assert files_of(tmp_path) == before
    assert log.record(approve()).entry.seq == 3
    assert sorted(files_of(tmp_path)) == [FIRST_FILE, FOURTH_SEQ_FILE]


def test_an_old_file_that_cannot_be_fsynced_starts_no_new_file(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The old file's fsync comes first; when it raises, no file is created."""
    log = three_to_a_file(tmp_path, signer)
    before = files_of(tmp_path)

    def refuse(fd: int) -> None:
        """Fail as a disk that cannot flush does."""
        raise OSError(5, "fsync EIO")

    monkeypatch.setattr(os, "fsync", refuse)
    with pytest.raises(LogUnavailable):
        log.record(approve())
    assert files_of(tmp_path) == before


def test_a_short_write_to_the_next_file_leaves_a_log_nothing_writes_to(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The new file is created and its line is one byte short. The call is LogUnavailable
    with no receipt, the first file is unchanged, and neither this writer nor a new one
    writes anything more: an operator has to remove the file."""
    log = three_to_a_file(tmp_path, signer)
    first = files_of(tmp_path)[FIRST_FILE]
    with monkeypatch.context() as patched:
        patched.setattr(os, "write", writing_all_but_the_last_byte(os.write))
        with pytest.raises(LogUnavailable):
            log.record(approve())
    before = files_of(tmp_path)
    assert sorted(before) == [FIRST_FILE, FOURTH_SEQ_FILE]
    assert before[FIRST_FILE] == first
    assert not before[FOURTH_SEQ_FILE].endswith(b"\n")
    with pytest.raises(LogUnavailable):
        log.record(approve())
    with pytest.raises(LogUnavailable):
        open_log_with(tmp_path, signer, records_per_file=3)
    assert files_of(tmp_path) == before


def test_a_next_file_whose_directory_fsync_fails_holds_its_line_and_this_writer_stops(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The line is in the new file, complete, with no receipt. This writer still names the
    old file, so it refuses every later write; a new writer opens on the new file."""
    log = three_to_a_file(tmp_path, signer)
    real_fsync = os.fsync

    def refuse_directories(fd: int) -> None:
        """Fsync a file; fail on a directory."""
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(5, "fsync EIO")
        real_fsync(fd)

    with monkeypatch.context() as patched:
        patched.setattr(os, "fsync", refuse_directories)
        with pytest.raises(LogUnavailable):
            log.record(approve())
    [line] = files_of(tmp_path)[FOURTH_SEQ_FILE].splitlines()
    assert Record.from_line(line).seq == 3
    before = files_of(tmp_path)
    with pytest.raises(LogUnavailable):
        log.record(approve())
    assert files_of(tmp_path) == before
    open_log_with(tmp_path, signer, records_per_file=3)
    assert [r.seq for r in records_of(tmp_path)] == [0, 1, 2, 3, 4]


# --- what the review of the next-file change found unpinned ----------------------------


def test_a_file_holds_a_million_records_unless_told_otherwise() -> None:
    """SPEC §4 (issue #79): the default of `records_per_file` is 1,000,000."""
    import inspect

    assert inspect.signature(Log).parameters["records_per_file"].default == 1_000_000


def test_log_files_are_ordered_by_the_number_in_their_names(tmp_path: Path) -> None:
    """By the whole number, not as text, not by its last digit and not by its last eight:
    2, 9, 10 and 100,000,001 come back in that order whatever order they were made in."""
    from audittrail.log import _log_files

    numbers = [100_000_001, 9, 2, 10]
    for number in numbers:
        (tmp_path / f"test.{number:016d}.jsonl").write_bytes(b"")
    found = _log_files(tmp_path, "test")
    assert [first_seq for first_seq, _ in found] == [2, 9, 10, 100_000_001]
    assert [path for _, path in found] == [
        tmp_path / f"test.{number:016d}.jsonl" for number in sorted(numbers)
    ]


def test_a_directory_that_cannot_be_listed_is_not_taken_for_one_with_no_log(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """The first file has been moved away and the directory can be written and searched
    but not listed. No log opens, and no genesis is written beside the later file."""
    if os.geteuid() == 0:
        pytest.fail("this test needs a non-root user; root ignores directory modes")
    log = three_to_a_file(tmp_path, signer)
    log.record(approve())
    (tmp_path / FIRST_FILE).unlink()
    before = files_of(tmp_path)
    assert sorted(before) == [FOURTH_SEQ_FILE]
    tmp_path.chmod(0o300)
    try:
        with pytest.raises(LogUnavailable, match="cannot read the log directory") as caught:
            open_log(tmp_path, signer)
    finally:
        tmp_path.chmod(0o700)
    assert any(isinstance(c, PermissionError) for c in causes_of(caught.value))
    assert files_of(tmp_path) == before


def test_a_listing_that_fails_stops_an_open_writer_and_a_new_one(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`os.listdir` failing with EIO: LogUnavailable with that error as its cause, for the
    writer that is open and for a new one, and nothing is written or created."""
    log = open_log(tmp_path, signer)
    before = files_of(tmp_path)
    planted = OSError(5, "listdir EIO")

    def refuse(path: object) -> list[str]:
        """Fail as a disk that cannot be read does."""
        raise planted

    with monkeypatch.context() as patched:
        patched.setattr(os, "listdir", refuse)
        for write in (lambda: log.record(approve()), lambda: open_log(tmp_path, signer)):
            with pytest.raises(LogUnavailable, match="cannot read the log directory") as caught:
                write()
            assert planted in causes_of(caught.value)
    assert files_of(tmp_path) == before


def test_a_listing_that_comes_back_empty_stops_an_open_writer(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The writer holds its file open and the directory lists nothing: it is not the newest
    file of anything, so the write is LogUnavailable and not an IndexError."""
    log = open_log(tmp_path, signer)
    before = files_of(tmp_path)
    with monkeypatch.context() as patched:
        patched.setattr(os, "listdir", lambda path: [])
        with pytest.raises(LogUnavailable, match="not the log's newest file"):
            log.record(approve())
    assert files_of(tmp_path) == before


# --- boot self-check (I9, SPEC §4, issue #82) ---------------------------------------


def config_hash(truncated_bytes: int, heartbeat_s: int = 60) -> str:
    """SPEC §3.4, written out here: the `oracle_ref` of a boot that cut off that many bytes."""
    line = (
        f"heartbeat_s={heartbeat_s};anchor_max_s=900;anchor_every=1000;"
        f"truncated_bytes={truncated_bytes}"
    )
    return "sha256:" + hashlib.sha256(line.encode("ascii")).hexdigest()


def three_records(log_dir: Path, signer: SoftwareSigner) -> bytes:
    """Write a boot and two decisions under the shared keyring; return the file's bytes."""
    log = open_log(log_dir, signer)
    log.record(approve())
    log.record(approve())
    return (log_dir / FIRST_FILE).read_bytes()


def last_line_of(whole: bytes) -> bytes:
    """The last line of a file that ends with a newline, without the newline."""
    return whole.removesuffix(b"\n").split(b"\n")[-1]


def hash_of(line: bytes) -> str:
    """SPEC §3.2: `sha256:<hex>` of a line without its newline."""
    return "sha256:" + hashlib.sha256(line).hexdigest()


TORN: dict[str, typing.Callable[[bytes], bytes]] = {
    "one-byte": lambda line: line[:1],
    "half-a-line": lambda line: line[: len(line) // 2],
    "all-but-the-closing-brace": lambda line: line[:-1],
    "a-line-and-one-byte-more": lambda line: line + b"{",
    "not-json": lambda line: b"garbage",
    "not-ascii": lambda line: b"\xff\x00\x80",
    "as-long-as-a-record-can-be": lambda line: b"x" * 1398,
}
"""What a torn write can leave after the last newline, each made from the log's last line."""


@pytest.mark.parametrize("name", sorted(TORN))
def test_a_torn_fragment_is_cut_off_and_the_boot_record_carries_the_count(
    tmp_path: Path, signer: SoftwareSigner, name: str
) -> None:
    """Bytes after the last newline that fail the strict parse are removed, nothing else is,
    and the boot record that follows is `R_BOOT_TRUNCATED` with the number of bytes in the
    line it hashes. It chains to the last complete line."""
    whole = three_records(tmp_path, signer)
    fragment = TORN[name](last_line_of(whole))
    f = tmp_path / FIRST_FILE
    f.write_bytes(whole + fragment)
    open_log(tmp_path, signer)
    after = f.read_bytes()
    assert after.startswith(whole)
    added = after.removeprefix(whole)
    assert added.count(b"\n") == 1
    assert added.endswith(b"\n")
    boot = Record.from_line(added.removesuffix(b"\n"))
    last_hash = hash_of(last_line_of(whole))
    assert (boot.type, boot.seq, boot.prev, boot.cart_hash) == ("boot", 3, last_hash, last_hash)
    assert (boot.reason, boot.oracle_ref) == ("R_BOOT_TRUNCATED", config_hash(len(fragment)))
    assert_signed(boot)


def test_a_truncated_boot_matches_the_committed_vector_field_for_field(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """The `boot-truncated` vector's second boot record cut one byte off. A boot this
    library writes after one torn byte equals it in every field a writer does not draw."""
    vector = SPEC / "vectors" / "positive" / "boot-truncated" / FIRST_FILE
    expected = [Record.from_line(line) for line in vector.read_bytes().splitlines()]
    assert [r.type for r in expected] == ["boot", "decision", "boot", "decision"]
    open_log(tmp_path, signer).record(approve())
    with (tmp_path / FIRST_FILE).open("ab") as fh:
        fh.write(b"{")
    open_log(tmp_path, signer)
    written = dataclasses.asdict(records_of(tmp_path)[2])
    wanted = dataclasses.asdict(expected[2])
    assert wanted["reason"] == "R_BOOT_TRUNCATED"
    assert set(written) == set(wanted)
    for name in set(wanted) - SET_PER_WRITE - {"cart_hash"}:
        assert written[name] == wanted[name], name


def test_a_boot_that_cut_nothing_off_is_r_boot_with_a_count_of_zero(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """A file that ends with a newline loses nothing. The count belongs to one boot: the
    boot after a truncated one is `R_BOOT` again."""
    whole = three_records(tmp_path, signer)
    open_log(tmp_path, signer)
    boot = records_of(tmp_path)[-1]
    assert (boot.reason, boot.oracle_ref) == ("R_BOOT", config_hash(0))
    f = tmp_path / FIRST_FILE
    assert f.read_bytes().startswith(whole)
    with f.open("ab") as fh:
        fh.write(b'{"partial":')
    open_log(tmp_path, signer)
    open_log(tmp_path, signer)
    assert [(r.reason, r.oracle_ref) for r in records_of(tmp_path)[-2:]] == [
        ("R_BOOT_TRUNCATED", config_hash(11)),
        ("R_BOOT", config_hash(0)),
    ]


def test_a_truncated_boot_hashes_the_cadence_this_log_was_opened_with(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """The line a truncated boot hashes is this log's own configuration line, not a default."""
    open_log_with(tmp_path, signer, heartbeat_s=30)
    with (tmp_path / FIRST_FILE).open("ab") as fh:
        fh.write(b"seven..")
    open_log_with(tmp_path, signer, heartbeat_s=30)
    boot = records_of(tmp_path)[-1]
    assert (boot.reason, boot.oracle_ref) == ("R_BOOT_TRUNCATED", config_hash(7, heartbeat_s=30))


def test_the_verifier_accepts_a_log_with_a_truncated_boot(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """Issue #82, option A: the verifier, given the configuration line with its count of 0,
    passes a log whose second boot cut off a fragment as long as a record can be."""
    from audittrail_verify.bootconfig import load_boot_config
    from audittrail_verify.checks import verify
    from audittrail_verify.keyring import load_keyring
    from audittrail_verify.reasons import load_reasons

    whole = three_records(tmp_path, signer)
    (tmp_path / FIRST_FILE).write_bytes(whole + b"x" * 1398)
    open_log(tmp_path, signer).record(approve())
    report = verify(
        sorted(tmp_path.glob("*.jsonl")),
        load_keyring(KEYRING),
        load_reasons(REASONS),
        load_boot_config(SPEC / "vectors" / "boot-config.txt"),
        datetime.fromisoformat(records_of(tmp_path)[-1].ts),
    )
    assert report["failures"] == []
    assert report["records"] == 5
    assert 7 in report["checks_passed"]
    assert records_of(tmp_path)[3].reason == "R_BOOT_TRUNCATED"


def test_a_fragment_longer_than_any_record_is_not_cut_off(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """One byte over the longest record line is not what one torn write leaves: the log does
    not open and the file is unchanged (issue #82)."""
    whole = three_records(tmp_path, signer)
    f = tmp_path / FIRST_FILE
    f.write_bytes(whole + b"x" * 1399)
    with pytest.raises(LogUnavailable, match="more bytes follow the last line"):
        open_log(tmp_path, signer)
    assert f.read_bytes() == whole + b"x" * 1399


PARSING: dict[str, typing.Callable[[bytes], bytes]] = {
    "a-whole-record": lambda line: line,
    "an-empty-object": lambda line: b"{}",
    "an-object-that-is-no-record": lambda line: b'{"v":1}',
}
"""Bytes after the last newline that pass the strict parse, so no torn write left them."""


@pytest.mark.parametrize("name", sorted(PARSING))
def test_a_fragment_that_parses_is_not_cut_off(
    tmp_path: Path, signer: SoftwareSigner, name: str
) -> None:
    """SPEC §4 discards a trailing line that lacks its newline and fails the strict parse.
    One that parses, a complete signed record included, stops the log and stays on disk."""
    whole = three_records(tmp_path, signer)
    damaged = whole + PARSING[name](last_line_of(whole))
    f = tmp_path / FIRST_FILE
    f.write_bytes(damaged)
    with pytest.raises(LogUnavailable, match="they are not a torn write"):
        open_log(tmp_path, signer)
    assert f.read_bytes() == damaged


def test_a_complete_last_record_that_only_lacks_its_newline_stops_the_log(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """The file as written, less its final byte: the last record is whole and unterminated."""
    whole = three_records(tmp_path, signer)
    f = tmp_path / FIRST_FILE
    f.write_bytes(whole[:-1])
    with pytest.raises(LogUnavailable, match="they are not a torn write"):
        open_log(tmp_path, signer)
    assert f.read_bytes() == whole[:-1]


def swapped(data: bytes, old: bytes, new: bytes) -> bytes:
    """`data` with its one occurrence of `old` replaced by `new`."""
    assert data.count(old) == 1
    return data.replace(old, new)


def with_line(whole: bytes, index: int, change: typing.Callable[[bytes], list[bytes]]) -> bytes:
    """`whole` with the line at `index` replaced by the lines `change` makes of it."""
    lines = whole.removesuffix(b"\n").split(b"\n")
    lines[index : index + 1] = change(lines[index])
    return b"".join(line + b"\n" for line in lines)


def other_canary(line: bytes) -> list[bytes]:
    """The decision line with another `canary`: canonical, a record, and its signature broken."""
    return [swapped(line, b'"canary":"pass"', b'"canary":"fail"')]


TAMPERED: dict[str, tuple[int, typing.Callable[[bytes], bytes]]] = {
    "last-line-edited": (5, lambda whole: with_line(whole, 2, other_canary)),
    "earlier-line-edited": (4, lambda whole: with_line(whole, 1, other_canary)),
    "line-removed": (3, lambda whole: with_line(whole, 1, lambda line: [])),
    "line-not-a-record": (2, lambda whole: with_line(whole, 1, lambda line: [b'{"v":1}'])),
    "line-not-json": (1, lambda whole: with_line(whole, 1, lambda line: [b"not json"])),
    "last-line-not-json": (1, lambda whole: with_line(whole, 2, lambda line: [b"not json"])),
    "first-line-doubled": (3, lambda whole: with_line(whole, 0, lambda line: [line, line])),
}
"""Damage to a three-record file that leaves every line newline-terminated, by the check that
finds it. The first is a last line the library's own parser accepts."""


@pytest.mark.parametrize("name", sorted(TAMPERED))
def test_a_log_whose_last_lines_do_not_verify_is_not_opened(
    tmp_path: Path, signer: SoftwareSigner, name: str
) -> None:
    """I9: the last lines must pass the verifier's checks 1 to 5 before a boot record is
    written. Each kind of damage raises, names its check, and leaves the file as it was."""
    check, damage = TAMPERED[name]
    damaged = damage(three_records(tmp_path, signer))
    f = tmp_path / FIRST_FILE
    f.write_bytes(damaged)
    with pytest.raises(LogUnavailable, match=f"boot self-check failed at check {check},"):
        open_log(tmp_path, signer)
    assert f.read_bytes() == damaged


def all_seqs_for_gate_test_1(ring: dict[str, typing.Any]) -> None:
    """Leave gate-test-1 open-ended, as in the shared keyring, and gate-test-2 far away."""
    ring["keys"][0]["valid_to_seq"] = None
    ring["keys"][1]["valid_from_seq"] = 2**52


def window_ended(ring: dict[str, typing.Any]) -> None:
    """End gate-test-1's window at seq 1, before the log's third record."""
    ring["keys"][0]["valid_to_seq"] = 1


def another_log(ring: dict[str, typing.Any]) -> None:
    """The right key and window, for a log with another `log_id`."""
    all_seqs_for_gate_test_1(ring)
    ring["log_id"] = "other"


def another_key(ring: dict[str, typing.Any]) -> None:
    """The right windows, with each gate kid given the other's public key."""
    all_seqs_for_gate_test_1(ring)
    first, second = ring["keys"][0], ring["keys"][1]
    first["pub"], second["pub"] = second["pub"], first["pub"]


def kid_not_listed(ring: dict[str, typing.Any]) -> None:
    """The right key and window under a `kid` the log's records do not carry."""
    all_seqs_for_gate_test_1(ring)
    ring["keys"][0]["kid"] = "gate-test-9"


def not_a_gate_key(ring: dict[str, typing.Any]) -> None:
    """The right key, window and `kid`, listed as a sink's key."""
    all_seqs_for_gate_test_1(ring)
    ring["keys"][0]["role"] = "sink"


WRONG_KEYRINGS: dict[str, typing.Callable[[dict[str, typing.Any]], None]] = {
    "window-ended": window_ended,
    "another-log": another_log,
    "another-key": another_key,
    "kid-not-listed": kid_not_listed,
    "not-a-gate-key": not_a_gate_key,
}
"""Well-formed keyrings under which a log gate-test-1 wrote from seq 0 does not verify."""


def test_the_keyring_the_wrong_ones_are_made_from_opens_the_log(
    tmp_path: Path, signer: SoftwareSigner, keyrings: Path
) -> None:
    """The control for the test below: the same keyring with only the windows moved opens
    the log, so each wrong keyring is refused for the one thing changed in it."""
    three_records(tmp_path, signer)
    open_log(tmp_path, signer, write_keyring(keyrings, all_seqs_for_gate_test_1))
    assert records_of(tmp_path)[-1].type == "boot"
    assert len(lines_of(tmp_path)) == 4


@pytest.mark.parametrize("name", sorted(WRONG_KEYRINGS))
def test_a_log_is_not_opened_under_a_keyring_that_does_not_verify_it(
    tmp_path: Path, signer: SoftwareSigner, keyrings: Path, name: str
) -> None:
    """I9, wrong keyring: check 5 fails, the open raises and the file is unchanged."""
    whole = three_records(tmp_path, signer)
    keyring = write_keyring(keyrings, WRONG_KEYRINGS[name])
    with pytest.raises(LogUnavailable, match="boot self-check failed at check 5,"):
        open_log(tmp_path, signer, keyring)
    assert (tmp_path / FIRST_FILE).read_bytes() == whole


def unusable_keyrings(directory: Path) -> dict[str, Path]:
    """Paths that hold no SPEC §3.8 keyring, each for its own reason."""
    empty, loose, folder = directory / "empty.json", directory / "loose.json", directory / "dir"
    empty.write_bytes(b"")
    loose.write_bytes(KEYRING.read_bytes().replace(b'"v":1', b'"v": 1'))
    folder.mkdir()
    return {
        "missing": directory / "missing.json",
        "empty": empty,
        "not-canonical": loose,
        "a-directory": folder,
        "nul-in-path": directory / "a\x00b.json",
    }


UNUSABLE = ["missing", "empty", "not-canonical", "a-directory", "nul-in-path"]


def test_every_unusable_keyring_is_tried(keyrings: Path) -> None:
    """The names the test below runs over are all the cases `unusable_keyrings` makes."""
    assert sorted(unusable_keyrings(keyrings)) == sorted(UNUSABLE)


@pytest.mark.parametrize("name", UNUSABLE)
def test_no_log_opens_without_a_keyring_that_loads(
    tmp_path: Path, signer: SoftwareSigner, keyrings: Path, name: str
) -> None:
    """The keyring is read on every opening, genesis included: one that does not load is
    `LogUnavailable`, no file is created at genesis and an existing log is not written to."""
    keyring = unusable_keyrings(keyrings)[name]
    fresh, existing = tmp_path / "fresh", tmp_path / "existing"
    fresh.mkdir()
    existing.mkdir()
    whole = three_records(existing, signer)
    for log_dir in (fresh, existing):
        with pytest.raises(LogUnavailable, match="cannot load the keyring"):
            open_log(log_dir, signer, keyring)
    assert list(fresh.iterdir()) == []
    assert files_of(existing) == {FIRST_FILE: whole}


def test_the_boot_self_check_covers_a_thousand_lines() -> None:
    """SPEC §4's `N`, pinned so a change to it is a change someone made on purpose."""
    import audittrail.log as log_module

    assert log_module.BOOT_VERIFY_LINES == 1000


class VerifierSpy:
    """Stands in for `verify_lines`: keeps what it was given and passes it to the real one."""

    def __init__(self) -> None:
        """Start with no call recorded."""
        self.calls: list[tuple[list[bytes], object]] = []

    def __call__(self, lines: list[bytes], keyring: object) -> object:
        """Record the lines and the keyring, then return the verifier's own answer."""
        from audittrail_verify.checks import verify_lines

        self.calls.append((list(lines), keyring))
        return verify_lines(lines, keyring)  # type: ignore[arg-type]


def twelve_records(log_dir: Path, signer: SoftwareSigner) -> bytes:
    """Write a boot and eleven decisions; return the file's bytes."""
    log = open_log(log_dir, signer)
    for _ in range(11):
        log.record(approve())
    return (log_dir / FIRST_FILE).read_bytes()


def test_the_verifier_is_given_exactly_the_last_lines_and_the_keyring_file_as_loaded(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With the count set to 3 and a file several times longer than what is read from its
    end: the verifier gets the last three whole lines, in order, and the keyring the
    verifier's own loader made of the file."""
    import audittrail.log as log_module
    from audittrail_verify.keyring import load_keyring

    whole = twelve_records(tmp_path, signer)
    assert len(whole) > 2 * 4 * 1399
    spy = VerifierSpy()
    monkeypatch.setattr(log_module, "BOOT_VERIFY_LINES", 3)
    monkeypatch.setattr(log_module, "verify_lines", spy)
    open_log(tmp_path, signer)
    [(lines, keyring), (written, written_under)] = spy.calls
    assert lines == whole.removesuffix(b"\n").split(b"\n")[-3:]
    assert keyring == load_keyring(KEYRING)
    assert written == lines_of(tmp_path)[-2:]
    assert written_under == keyring


def test_lines_before_the_last_ones_are_not_checked_and_the_last_ones_are(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The limit of the boot self-check, stated as a test: with the count at 3, damage to
    the fourth line from the end opens the log and the same damage to the third does not.
    The whole log is the verifier's to check."""
    import audittrail.log as log_module

    whole = twelve_records(tmp_path, signer)
    monkeypatch.setattr(log_module, "BOOT_VERIFY_LINES", 3)
    f = tmp_path / FIRST_FILE
    inside = with_line(whole, 9, other_canary)
    f.write_bytes(inside)
    with pytest.raises(LogUnavailable, match="boot self-check failed at check 4, line 2 of the"):
        open_log(tmp_path, signer)
    assert f.read_bytes() == inside
    f.write_bytes(with_line(whole, 7, other_canary))
    open_log(tmp_path, signer)
    assert records_of(tmp_path)[-1].type == "boot"


def test_the_last_lines_are_read_whole_when_every_line_is_as_long_as_can_be(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """What is read from the end of the file is one line longer than the lines to check, so
    a torn fragment of full length pushes none of them out. Here the longest line the file
    holds stands for the longest a record can be, and the monotonic clock is set so that
    the last three lines are all that long: one byte less read would lose one of them."""
    import audittrail.log as log_module

    ticks = itertools.chain([0], itertools.count(10**9))
    with monkeypatch.context() as patched:
        patched.setattr(time, "monotonic_ns", lambda: next(ticks))
        log = open_log(tmp_path, signer)
        for _ in range(12):
            log.record(approve())
    whole = (tmp_path / FIRST_FILE).read_bytes()
    lines = whole.removesuffix(b"\n").split(b"\n")
    longest = max(len(line) for line in lines)
    assert [len(line) for line in lines[-3:]] == [longest] * 3
    spy = VerifierSpy()
    monkeypatch.setattr(log_module, "MAX_LINE_BYTES", longest)
    monkeypatch.setattr(log_module, "BOOT_VERIFY_LINES", 3)
    monkeypatch.setattr(log_module, "verify_lines", spy)
    (tmp_path / FIRST_FILE).write_bytes(whole + b"x" * longest)
    open_log(tmp_path, signer)
    assert spy.calls[0][0] == lines[-3:]
    assert records_of(tmp_path)[-1].oracle_ref == config_hash(longest)


def test_a_short_read_of_the_end_of_the_file_opens_no_log(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A read that returns fewer bytes than the file holds is not taken for the file."""
    whole = three_records(tmp_path, signer)
    real_pread = os.pread
    monkeypatch.setattr(os, "pread", lambda fd, n, offset: real_pread(fd, n, offset)[:-1])
    with pytest.raises(LogUnavailable, match="could not be read whole"):
        open_log(tmp_path, signer)
    assert (tmp_path / FIRST_FILE).read_bytes() == whole


def test_a_boot_that_is_refused_leaves_the_torn_fragment_where_it_was(
    tmp_path: Path,
    signer: SoftwareSigner,
    next_signer: SoftwareSigner,
    keyrings: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The fragment is cut off only once the boot record is signed: a signer that is not the
    log's key, a keyring that does not verify the log, a clock behind the head and a signer
    that fails each leave every byte of the file, the fragment included."""
    import audittrail.log as log_module

    torn = three_records(tmp_path, signer) + b'{"partial":'
    f = tmp_path / FIRST_FILE
    f.write_bytes(torn)
    with pytest.raises(LogUnavailable, match="the signer is not the log's current key"):
        open_log(tmp_path, next_signer)
    assert f.read_bytes() == torn
    with pytest.raises(LogUnavailable, match="boot self-check failed at check 5,"):
        open_log(tmp_path, signer, write_keyring(keyrings, WRONG_KEYRINGS["another-key"]))
    assert f.read_bytes() == torn
    head_ts = records_of_bytes(torn)[-1].ts
    with monkeypatch.context() as patched:
        patched.setattr(log_module, "_ts_now", lambda: _ms_from(head_ts, -1))
        with pytest.raises(LogUnavailable, match="wall clock went backwards"):
            open_log(tmp_path, signer)
    assert f.read_bytes() == torn
    with pytest.raises(
        LogUnavailable, match="cannot append to the log: the signer raised SigningError"
    ):
        open_log(tmp_path, FailingSigner())  # type: ignore[arg-type]
    assert f.read_bytes() == torn
    wrong_key = SoftwareSigner("gate-test-1", seed("gate-test-2"))
    with pytest.raises(LogUnavailable, match="boot record would not verify under the keyring"):
        open_log(tmp_path, wrong_key)
    assert f.read_bytes() == torn


def records_of_bytes(data: bytes) -> list[Record]:
    """The records of the complete lines in a file's bytes; a fragment after them is left out."""
    return [Record.from_line(line) for line in data.split(b"\n")[:-1]]


def test_a_cut_that_fails_opens_no_log_and_changes_nothing(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`ftruncate` raising is `LogUnavailable`, and no boot record is written after it."""
    torn = three_records(tmp_path, signer) + b'{"partial":'
    f = tmp_path / FIRST_FILE
    f.write_bytes(torn)

    def refuse(fd: int, length: int) -> None:
        """Fail as a read-only or failing device does."""
        raise OSError("planted")

    monkeypatch.setattr(os, "ftruncate", refuse)
    with pytest.raises(LogUnavailable, match="planted"):
        open_log(tmp_path, signer)
    assert f.read_bytes() == torn


def test_the_cut_is_fsynced_before_the_boot_record_is_written(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """In order: the file is shortened to its last complete line, fsynced, the boot line is
    written, and the file is fsynced again. A boot that cuts nothing off does not truncate."""
    whole = three_records(tmp_path, signer)
    f = tmp_path / FIRST_FILE
    f.write_bytes(whole + b'{"partial":')
    events: list[tuple[str, int]] = []
    real_ftruncate, real_fsync, real_write = os.ftruncate, os.fsync, os.write

    def ftruncate(fd: int, length: int) -> None:
        """Note the length asked for, then really truncate."""
        events.append(("ftruncate", length))
        real_ftruncate(fd, length)

    def fsync(fd: int) -> None:
        """Note the file's size at the fsync, then really fsync."""
        events.append(("fsync", os.fstat(fd).st_size))
        real_fsync(fd)

    def write(fd: int, data: bytes) -> int:
        """Note the size of the write, then really write."""
        events.append(("write", len(data)))
        return real_write(fd, data)

    monkeypatch.setattr(os, "ftruncate", ftruncate)
    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(os, "write", write)
    open_log(tmp_path, signer)
    boot_bytes = len(f.read_bytes()) - len(whole)
    assert events == [
        ("ftruncate", len(whole)),
        ("fsync", len(whole)),
        ("write", boot_bytes),
        ("fsync", len(whole) + boot_bytes),
    ]
    events.clear()
    open_log(tmp_path, signer)
    assert [name for name, _ in events] == ["write", "fsync"]


def test_a_boot_line_that_cannot_be_written_after_the_cut_leaves_the_log_whole(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The one case with no record of a discard: the fragment is cut off and the boot line's
    write then fails. The file ends at its last complete line, and the next boot finds
    nothing to cut and is `R_BOOT`."""
    whole = three_records(tmp_path, signer)
    f = tmp_path / FIRST_FILE
    f.write_bytes(whole + b'{"partial":')

    def refuse(fd: int, data: bytes) -> int:
        """Fail as a full disk does."""
        raise OSError("planted")

    with monkeypatch.context() as patched:
        patched.setattr(os, "write", refuse)
        with pytest.raises(LogUnavailable, match="planted"):
            open_log(tmp_path, signer)
    assert f.read_bytes() == whole
    open_log(tmp_path, signer)
    assert records_of(tmp_path)[-1].reason == "R_BOOT"


def test_a_truncated_boot_onto_a_full_file_cuts_that_file_and_starts_the_next(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """The newest file is full and has a fragment after its last record: the fragment is
    cut from it, and the `R_BOOT_TRUNCATED` record is the first line of the next file."""
    three_to_a_file(tmp_path, signer)
    f = tmp_path / FIRST_FILE
    whole = f.read_bytes()
    f.write_bytes(whole + b'{"partial":')
    open_log_with(tmp_path, signer, records_per_file=3)
    after = files_of(tmp_path)
    assert sorted(after) == [FIRST_FILE, FOURTH_SEQ_FILE]
    assert after[FIRST_FILE] == whole
    [boot] = records_of_bytes(after[FOURTH_SEQ_FILE])
    assert (boot.type, boot.seq, boot.reason) == ("boot", 3, "R_BOOT_TRUNCATED")
    assert boot.oracle_ref == config_hash(11)
    assert boot.prev == hash_of(last_line_of(whole))


def test_an_open_writer_refuses_a_file_with_a_fragment_and_the_next_boot_goes_on(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A short write that loses the last two bytes of a line leaves a fragment. The writer
    that made it writes nothing more; a new `Log` cuts it off, says so, and records again."""
    log = open_log(tmp_path, signer)
    real_write = os.write
    with monkeypatch.context() as patched:
        patched.setattr(os, "write", lambda fd, data: real_write(fd, data[:-2]))
        with pytest.raises(LogUnavailable, match="short write"):
            log.record(approve())
    with pytest.raises(LogUnavailable, match="last line is not newline-terminated"):
        log.record(approve())
    reopened = open_log(tmp_path, signer)
    assert reopened.record(approve()).entry.seq == 2
    assert [r.reason for r in records_of(tmp_path)] == [
        "R_BOOT",
        "R_BOOT_TRUNCATED",
        "R_ORACLE_MATCH",
    ]


# --- the boot record itself is checked before it is written (review of I9) -----------


def window_ends_at_the_head(ring: dict[str, typing.Any]) -> None:
    """End gate-test-1's window at seq 2, the last record `three_records` writes."""
    ring["keys"][0]["valid_to_seq"] = 2
    ring["keys"][1]["valid_from_seq"] = 2**52


def test_a_boot_outside_its_keys_window_is_not_written(
    tmp_path: Path, signer: SoftwareSigner, keyrings: Path
) -> None:
    """A keyring that verifies every line on disk and ends the key's window at the head: the
    boot record would be the first line outside it, so it is not written. Without this the
    open succeeds once and every later one is refused."""
    whole = three_records(tmp_path, signer)
    keyring = write_keyring(keyrings, window_ends_at_the_head)
    with pytest.raises(
        LogUnavailable, match="boot record would not verify under the keyring: check 5: "
    ):
        open_log(tmp_path, signer, keyring)
    assert (tmp_path / FIRST_FILE).read_bytes() == whole


def test_a_boot_signed_with_another_key_under_the_right_kid_is_not_written(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """`Log` compares the signer with the head by `kid` only (I14); the keyring is what
    catches a signer that reports the log's `kid` and signs with other key bytes."""
    whole = three_records(tmp_path, signer)
    wrong_key = SoftwareSigner("gate-test-1", seed("gate-test-2"))
    with pytest.raises(
        LogUnavailable,
        match="boot record would not verify under the keyring: check 5: signature",
    ):
        open_log(tmp_path, wrong_key)
    assert (tmp_path / FIRST_FILE).read_bytes() == whole
    open_log(tmp_path, signer)
    assert len(lines_of(tmp_path)) == 4


def new_window_starts_late(ring: dict[str, typing.Any]) -> None:
    """End gate-test-1's window at the rotation, seq 1, and start gate-test-2's at 50."""
    ring["keys"][0]["valid_to_seq"] = 1
    ring["keys"][1]["valid_from_seq"] = 50


def new_key_not_listed(ring: dict[str, typing.Any]) -> None:
    """End gate-test-1's window at the rotation, seq 1, and list no gate-test-2."""
    ring["keys"][0]["valid_to_seq"] = 1
    del ring["keys"][1]


@pytest.mark.parametrize("change", [new_window_starts_late, new_key_not_listed])
def test_a_boot_after_a_rotation_is_not_written_unless_the_keyring_has_the_new_key_there(
    tmp_path: Path,
    signer: SoftwareSigner,
    next_signer: SoftwareSigner,
    keyrings: Path,
    change: typing.Callable[[dict[str, typing.Any]], None],
) -> None:
    """The head is a rotation record the keyring verifies; the boot the new key would sign
    at the next `seq` is not in a window of that key, so nothing is written."""
    open_log(tmp_path, signer).rotate_key(next_signer)
    whole = (tmp_path / FIRST_FILE).read_bytes()
    with pytest.raises(
        LogUnavailable, match="boot record would not verify under the keyring: check 5: "
    ):
        open_log(tmp_path, next_signer, write_keyring(keyrings, change))
    assert (tmp_path / FIRST_FILE).read_bytes() == whole


def test_the_control_for_the_rotation_keyrings_opens(
    tmp_path: Path, signer: SoftwareSigner, next_signer: SoftwareSigner, keyrings: Path
) -> None:
    """The same log under a keyring with the new key's window at the next `seq` opens, so
    the two keyrings above are refused for the one thing wrong in each."""
    open_log(tmp_path, signer).rotate_key(next_signer)
    open_log(tmp_path, next_signer, keyring_retiring_at(keyrings, 1))
    assert [(r.type, r.kid) for r in records_of(tmp_path)][-1] == ("boot", "gate-test-2")


@pytest.mark.parametrize("name", ["another-log", "another-key", "kid-not-listed", "not-a-gate-key"])
def test_no_genesis_is_written_under_a_keyring_that_would_not_verify_it(
    tmp_path: Path, signer: SoftwareSigner, keyrings: Path, name: str
) -> None:
    """At genesis the one line checked is the boot record about to be written. A keyring
    for another log, with another key, without the `kid`, or listing it as a sink's creates
    no file."""
    keyring = write_keyring(keyrings, WRONG_KEYRINGS[name])
    with pytest.raises(
        LogUnavailable, match="boot record would not verify under the keyring: check 5: "
    ):
        open_log(tmp_path, signer, keyring)
    assert list(tmp_path.iterdir()) == []


def test_no_genesis_is_written_by_a_signer_whose_key_the_keyring_does_not_list(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """The right `kid` over other key bytes creates no file."""
    wrong_key = SoftwareSigner("gate-test-1", seed("gate-test-2"))
    with pytest.raises(LogUnavailable, match="check 5: signature"):
        open_log(tmp_path, wrong_key)
    assert list(tmp_path.iterdir()) == []


def open_as_mine(log_dir: Path, signer: SoftwareSigner, keyring: Path) -> Log:
    """Open the directory as the log `mine`."""
    return Log(
        log_dir,
        "mine",
        signer,
        reasons=Reasons.load(REASONS),
        keyring_path=keyring,
        anchor=UnaskedSink(),
        actor=GATE,
        template_hash=TEMPLATE,
        model_id="test-model-1",
        policy_hash=POLICY,
    )


def test_a_file_of_another_logs_records_is_not_continued_under_this_logs_name(
    tmp_path: Path, signer: SoftwareSigner, keyrings: Path
) -> None:
    """A file named for `mine` that holds the records of `test`: under the keyring of
    `test` the boot record `mine` would write does not verify, and under a keyring of
    `mine` the lines on disk do not. Either way nothing is written."""
    whole = three_records(tmp_path, signer)
    renamed = tmp_path / "mine.0000000000000000.jsonl"
    (tmp_path / FIRST_FILE).rename(renamed)
    with pytest.raises(LogUnavailable, match="boot record would not verify under the keyring"):
        open_as_mine(tmp_path, signer, KEYRING)
    assert renamed.read_bytes() == whole

    def for_mine(ring: dict[str, typing.Any]) -> None:
        """The shared windows, for the log `mine`."""
        all_seqs_for_gate_test_1(ring)
        ring["log_id"] = "mine"

    with pytest.raises(LogUnavailable, match="boot self-check failed at check 5,"):
        open_as_mine(tmp_path, signer, write_keyring(keyrings, for_mine))
    assert renamed.read_bytes() == whole


# --- faults the review planted that nothing above caught ------------------------------


def test_a_one_line_log_is_verified(tmp_path: Path, signer: SoftwareSigner, keyrings: Path) -> None:
    """A log that holds only its genesis record is checked like any other."""
    open_log(tmp_path, signer)
    whole = (tmp_path / FIRST_FILE).read_bytes()
    with pytest.raises(LogUnavailable, match="boot self-check failed at check 5,"):
        open_log(tmp_path, signer, write_keyring(keyrings, WRONG_KEYRINGS["another-key"]))
    assert (tmp_path / FIRST_FILE).read_bytes() == whole


@pytest.mark.parametrize("where", ["middle", "end"])
def test_a_blank_line_stops_the_log(tmp_path: Path, signer: SoftwareSigner, where: str) -> None:
    """An empty line among the last lines, or a second newline at the end of the file, is a
    line that fails check 1. It is not skipped."""
    whole = three_records(tmp_path, signer)
    damaged = with_line(whole, 1, lambda line: [line, b""]) if where == "middle" else whole + b"\n"
    f = tmp_path / FIRST_FILE
    f.write_bytes(damaged)
    with pytest.raises(LogUnavailable, match="boot self-check failed at check 1,"):
        open_log(tmp_path, signer)
    assert f.read_bytes() == damaged


@pytest.mark.parametrize("fragment", [b" ", b"\r", b"\t\t", b"   ", b"xx"])
def test_a_fragment_of_whitespace_is_cut_and_counted_like_any_other(
    tmp_path: Path, signer: SoftwareSigner, fragment: bytes
) -> None:
    """Every byte after the last newline is counted and removed, whitespace included, and
    the boot line starts where the fragment did."""
    whole = three_records(tmp_path, signer)
    f = tmp_path / FIRST_FILE
    f.write_bytes(whole + fragment)
    open_log(tmp_path, signer)
    assert f.read_bytes().startswith(whole + b"{")
    boot = records_of(tmp_path)[-1]
    assert (boot.reason, boot.oracle_ref) == ("R_BOOT_TRUNCATED", config_hash(len(fragment)))


@pytest.mark.parametrize("fragment", [b" " * 1399, b"x" * 2796, b"x" * 5000])
def test_any_fragment_over_the_bound_is_refused(
    tmp_path: Path, signer: SoftwareSigner, fragment: bytes
) -> None:
    """The bound holds for whitespace and at every length over it, not only at 1399."""
    whole = three_records(tmp_path, signer)
    f = tmp_path / FIRST_FILE
    f.write_bytes(whole + fragment)
    with pytest.raises(LogUnavailable, match="more bytes follow the last line"):
        open_log(tmp_path, signer)
    assert f.read_bytes() == whole + fragment


def test_a_rotation_head_is_verified(
    tmp_path: Path, signer: SoftwareSigner, next_signer: SoftwareSigner
) -> None:
    """A head that is a rotation record is checked like any other line: the shared keyring
    has no window ending at it, so the log does not open (SPEC §3.8)."""
    open_log(tmp_path, signer).rotate_key(next_signer)
    before = lines_of(tmp_path)
    with pytest.raises(LogUnavailable, match="boot self-check failed at check 5,"):
        open_log(tmp_path, next_signer)
    assert lines_of(tmp_path) == before


def test_a_newest_file_that_is_not_the_first_is_verified(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """The check is of the newest file whichever it is: a broken signature in the second
    file stops the open."""
    log = open_log_with(tmp_path, signer, records_per_file=2)
    for _ in range(3):
        log.record(approve())
    newest = sorted(tmp_path.glob("*.jsonl"))[-1]
    assert newest.name != FIRST_FILE
    damaged = with_line(newest.read_bytes(), 1, other_canary)
    newest.write_bytes(damaged)
    with pytest.raises(LogUnavailable, match="boot self-check failed at check 5,"):
        open_log_with(tmp_path, signer, records_per_file=2)
    assert newest.read_bytes() == damaged


def test_the_reasons_are_asked_before_the_keyring_is_read(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """SPEC §4: the reasons come first. With a reason missing and no keyring file, the
    error is the reason's."""
    codes = [c for c in OWN_REASONS if c != "R_HEARTBEAT"]
    with pytest.raises(LogUnavailable, match="does not list R_HEARTBEAT at reason_v"):
        Log(
            tmp_path,
            "test",
            signer,
            reasons=Reasons.from_bytes(reasons_file(1, codes)),
            keyring_path=tmp_path / "missing.json",
            anchor=UnaskedSink(),
            actor=GATE,
            template_hash=TEMPLATE,
            model_id="test-model-1",
            policy_hash=POLICY,
        )


@pytest.fixture
def long_log(tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch) -> bytes:
    """A file longer than what a boot reads from its end: a boot and 1500 decisions.

    Written without fsync, which is the slow part and not what the tests using this check.
    """
    with monkeypatch.context() as patched:
        patched.setattr(os, "fsync", lambda fd: None)
        log = open_log(tmp_path, signer)
        for _ in range(1500):
            log.record(approve())
    whole = (tmp_path / FIRST_FILE).read_bytes()
    assert len(whole) > 1001 * 1399
    return whole


def test_at_the_real_count_the_last_thousand_lines_are_verified(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch, long_log: bytes
) -> None:
    """Nothing is patched here but the spy: with `BOOT_VERIFY_LINES` and `MAX_LINE_BYTES`
    as shipped, the verifier is given the last 1000 lines of a 1501-line file."""
    import audittrail.log as log_module

    spy = VerifierSpy()
    monkeypatch.setattr(log_module, "verify_lines", spy)
    open_log(tmp_path, signer)
    assert spy.calls[0][0] == long_log.removesuffix(b"\n").split(b"\n")[-1000:]


@pytest.mark.parametrize(
    ("fragment", "message"),
    [(b"{}", "they are not a torn write"), (b"x" * 1399, "more bytes follow the last line")],
)
def test_a_file_longer_than_what_is_read_is_held_to_the_fragment_rules(
    tmp_path: Path, signer: SoftwareSigner, long_log: bytes, fragment: bytes, message: str
) -> None:
    """The fragment rules do not depend on whether the whole file was read."""
    f = tmp_path / FIRST_FILE
    f.write_bytes(long_log + fragment)
    with pytest.raises(LogUnavailable, match=message):
        open_log(tmp_path, signer)
    assert f.read_bytes() == long_log + fragment


def test_a_file_with_no_newline_is_named_as_holding_no_line(
    tmp_path: Path, signer: SoftwareSigner
) -> None:
    """A newest file torn at its first line is refused by the rule that says so."""
    f = tmp_path / FIRST_FILE
    f.write_bytes(b'{"partial":')
    with pytest.raises(LogUnavailable, match="holds no complete line; a log never re-genesises"):
        open_log(tmp_path, signer)
    assert f.read_bytes() == b'{"partial":'


def test_a_cut_whose_fsync_fails_opens_no_log_and_the_fragment_is_gone(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The one refused boot that changes the file before any boot line is written (SPEC §4):
    the file was shortened, the fsync of that raised, no boot record follows. What is left
    is the log up to its last complete line."""
    f = tmp_path / FIRST_FILE
    whole = three_records(tmp_path, signer)
    f.write_bytes(whole + b'{"partial":')

    def refuse(fd: int) -> None:
        """Fail as a failing device does."""
        raise OSError("planted")

    monkeypatch.setattr(os, "fsync", refuse)
    with pytest.raises(LogUnavailable, match="cannot append to the log: planted"):
        open_log(tmp_path, signer)
    assert f.read_bytes() == whole


def test_a_boot_line_cut_short_after_the_cut_is_what_the_next_boot_counts(
    tmp_path: Path, signer: SoftwareSigner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SPEC §4's other admitted loss: the 11 torn bytes are cut, then the boot line's own
    write is short. The next boot finds 100 bytes of that line, cuts them, and says 100;
    no record says 11."""
    whole = three_records(tmp_path, signer)
    f = tmp_path / FIRST_FILE
    f.write_bytes(whole + b'{"partial":')
    real_write = os.write
    with monkeypatch.context() as patched:
        patched.setattr(os, "write", lambda fd, data: real_write(fd, data[:100]))
        with pytest.raises(LogUnavailable, match="short write"):
            open_log(tmp_path, signer)
    assert len(f.read_bytes()) == len(whole) + 100
    open_log(tmp_path, signer)
    boot = records_of(tmp_path)[-1]
    assert (boot.reason, boot.oracle_ref) == ("R_BOOT_TRUNCATED", config_hash(100))
    assert [r.reason for r in records_of(tmp_path)].count("R_BOOT_TRUNCATED") == 1
