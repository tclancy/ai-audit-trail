# SPDX-License-Identifier: Apache-2.0
"""Anchor submissions, sink receipts, and the development file sink (SPEC §3.7).

A submission names one head of one log and is signed by the gate under the anchor domain. A
sink stores it once and answers with a receipt, which names the same head and carries the
sink's own clock. `Log.anchor` is the only caller that makes a submission.
Verifies no signature: not the gate's on a submission, not the sink's on a receipt. Whether
a verifier requires the sink's is issue #42. The file sink does not keep submissions, so
nothing can check the gate's signature on one afterwards. Not here: the S3 sink.
"""

from __future__ import annotations

import base64
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, NoReturn, Protocol, final, runtime_checkable

from audittrail.record import (
    RecordError,
    SchemaError,
    canonical_bytes,
    parse_object,
    validate_string_field,
)
from audittrail.signing import (
    DOMAIN_ANCHOR,
    DOMAIN_ANCHOR_RECEIPT,
    SIGNATURE_BYTES,
    Signer,
    SigningError,
)

SUBMISSION_FIELDS = frozenset({"head", "kid", "log_id", "seq", "sig", "ts", "v"})
"""SPEC §3.7: every member of a submission, and no other."""

RECEIPT_FIELDS = frozenset(
    {"entry", "head", "log_id", "proof", "seq", "sig", "sink", "sink_ts", "v"}
)
"""SPEC §3.7: every member of a sink receipt, and no other."""

_ENTRY = re.compile(r"[A-Za-z0-9/._-]{1,128}", re.ASCII)
"""SPEC §3.7: the sink's own id for what it stored."""

_SEQ_LIMIT = 2**53
"""SPEC §3.1: `seq` is below this, as in a record."""


class AnchorError(Exception):
    """A submission or a receipt breaks SPEC §3.7, or a sink could not store one.

    Does not say nothing was stored: a sink may have kept a receipt and failed after.
    """


@final
class AnchorReceipt:
    """One sink receipt: its canonical bytes and the head it names. Final; not copyable.

    Built from bytes that pass the SPEC §3.7 rules for a receipt, and its members cannot be
    set or deleted afterwards. Does not show that a sink signed it: `sig` may be empty, and
    a signature that is there is not verified here. Not proof against code that goes
    around the class with `object.__setattr__`; `Log` parses a sink's answer again from
    its line for that reason.
    """

    __slots__ = ("head", "line", "log_id", "seq")

    line: bytes
    head: str
    log_id: str
    seq: int

    def __init__(self, line: bytes) -> None:
        """Parse `line` strictly and keep it. Raises `AnchorError` on any rule it breaks."""
        fields = _parsed_receipt(line)
        object.__setattr__(self, "line", line)
        object.__setattr__(self, "head", fields["head"])
        object.__setattr__(self, "log_id", fields["log_id"])
        object.__setattr__(self, "seq", fields["seq"])

    def __setattr__(self, name: str, value: object) -> NoReturn:
        """Refuse every assignment; a receipt is what its line said when it was parsed."""
        raise TypeError("AnchorReceipt cannot be changed")

    def __delattr__(self, name: str) -> NoReturn:
        """Refuse every deletion, for the same reason."""
        raise TypeError("AnchorReceipt cannot be changed")

    def __init_subclass__(cls, **kwargs: object) -> NoReturn:
        """Refuse every subclass, so none can skip the receipt rules."""
        raise TypeError("AnchorReceipt is final")

    def __reduce__(self) -> NoReturn:
        """Refuse the copy and persistence protocols; a receipt travels as its line."""
        raise TypeError("AnchorReceipt cannot be copied or serialized; use .line")


@runtime_checkable
class AnchorSink(Protocol):
    """What `Log` needs from a sink: store one submission, answer with its receipt.

    Append only. An implementation never replaces or removes what it stored. The protocol
    does not cover reading receipts back; `tools/anchors-pull` does that for the verifier.
    """

    def append(self, submission: bytes) -> AnchorReceipt:
        """Store `submission` at its own key and return the receipt. Raises on any failure."""
        ...


class FileAnchorSink:
    """A sink that keeps receipts in a directory, for development and tests (SPEC §4).

    Each receipt is one file at `<log_id>/<seq:016d>.json` under the directory, the layout
    the verifier reads. A key is written once: a second submission for the same `log_id`
    and `seq` is refused and the stored file is left as it was. Signs each receipt with its
    own signer under the anchor-receipt domain. Does not verify the submission's signature
    and does not keep the submission. Not tamper-proof: whoever can write the directory can
    replace a receipt or put a link where a log's directory goes, which is why a real
    deployment uses an object-locked bucket. Has no timeout; its calls are local file
    operations.
    """

    def __init__(self, directory: Path, signer: Signer) -> None:
        """Keep the directory and the sink's signer. Creates nothing and reads nothing."""
        self._dir = Path(directory)
        self._signer = signer

    def append(self, submission: bytes) -> AnchorReceipt:
        """Sign a receipt for `submission`, store it at its key, and return it.

        Raises `AnchorError` when the submission breaks SPEC §3.7, when the signer fails or
        its `kid` breaks its rule, when anything is already at the key, and when the file
        cannot be written and fsynced. The receipt is checked against the receipt rules
        before it is stored, so nothing that is not a receipt is written whole. Does not
        retry and does not remove a file a failed write left behind: that key then stays
        taken by bytes that are not a receipt.
        """
        fields = parse_submission(submission)
        name = f"{fields['seq']:016d}.json"
        receipt = AnchorReceipt(self._signed_receipt(fields, f"{fields['log_id']}/{name}"))
        _store_once(self._dir / fields["log_id"], name, receipt.line)
        return receipt

    def _signed_receipt(self, submission: dict[str, Any], entry: str) -> bytes:
        """Return the canonical receipt for a parsed submission, signed by this sink.

        `sink_ts` is this process's wall clock. The signer's `kid` is held to its rule
        before the signer is asked for a signature. Does not store anything.
        """
        try:
            sink = _kid_of(self._signer)
            _require_rule("sink", "kid", sink)
            fields: dict[str, Any] = {
                "entry": entry,
                "head": submission["head"],
                "log_id": submission["log_id"],
                "proof": "",
                "seq": submission["seq"],
                "sink": sink,
                "sink_ts": _ts_now(),
                "v": 1,
            }
            fields["sig"] = _signature_text(self._signer, DOMAIN_ANCHOR_RECEIPT, fields)
            return canonical_bytes(fields)
        except (RecordError, SigningError) as e:
            raise AnchorError(f"cannot sign the receipt: {e}") from e


def signed_submission(signer: Signer, *, log_id: str, seq: int, head: str, ts: str) -> bytes:
    """Return the canonical SPEC §3.7 submission for one head, signed under the anchor domain.

    The values are checked against their rules before the signer is asked for a signature.
    Raises `AnchorError` when a value breaks its rule and `SigningError` when the signer
    fails. Does not send anything and does not check that `head` is the hash of any record.
    """
    fields: dict[str, Any] = {"head": head, "log_id": log_id, "seq": seq, "ts": ts, "v": 1}
    fields["kid"] = _kid_of(signer)
    _require_submission_values(fields)
    try:
        fields["sig"] = _signature_text(signer, DOMAIN_ANCHOR, fields)
        return canonical_bytes(fields)
    except RecordError as e:
        raise AnchorError(f"submission: {e}") from e


def parse_submission(line: bytes) -> dict[str, Any]:
    """Strictly parse one submission and return its members. Raises `AnchorError` otherwise.

    The bytes must be their own canonical form, hold exactly `SUBMISSION_FIELDS`, and every
    value must match its rule. Does not verify `sig`, only its shape.
    """
    fields = _parsed(line, SUBMISSION_FIELDS, "submission")
    _require_submission_values(fields)
    _require_rule("sig", "sig", fields["sig"])
    return fields


def _parsed_receipt(line: bytes) -> dict[str, Any]:
    """Strictly parse one receipt and return its members. Raises `AnchorError` otherwise.

    `proof` must be empty (SPEC §3.7, v0.1). `sig` is empty or has the shape of a signature;
    whether an empty one is acceptable is the verifier's question (issue #42), not this one's.
    """
    fields = _parsed(line, RECEIPT_FIELDS, "receipt")
    _require_head_of_a_log(fields)
    _require_rule("sink", "kid", fields["sink"])
    _require_rule("sink_ts", "ts", fields["sink_ts"])
    if type(fields["entry"]) is not str or _ENTRY.fullmatch(fields["entry"]) is None:
        raise AnchorError("entry: value does not match its rule")
    if fields["proof"] != "":
        raise AnchorError("proof: not empty")
    if fields["sig"] != "":
        _require_rule("sig", "sig", fields["sig"])
    return fields


def _parsed(line: bytes, members: frozenset[str], what: str) -> dict[str, Any]:
    """Strictly parse `line` and require exactly `members`. Does not check any value."""
    try:
        fields = parse_object(line)
    except RecordError as e:
        raise AnchorError(f"{what}: {e}") from e
    if set(fields) != members:
        raise AnchorError(f"{what}: not the members SPEC §3.7 lists")
    return fields


def _require_submission_values(fields: dict[str, Any]) -> None:
    """Raise `AnchorError` unless a submission's values but `sig` match their rules."""
    _require_head_of_a_log(fields)
    _require_rule("kid", "kid", fields["kid"])
    _require_rule("ts", "ts", fields["ts"])


def _require_head_of_a_log(fields: dict[str, Any]) -> None:
    """Raise `AnchorError` unless `head`, `log_id`, `seq` and `v` match their rules.

    These four are in a submission and in a receipt alike. `v` is the integer 1 and `seq`
    an integer from 0 to 2^53 - 1; a `bool` is neither.
    """
    _require_rule("head", "prev", fields["head"])
    _require_rule("log_id", "log_id", fields["log_id"])
    seq = fields["seq"]
    if type(seq) is not int or not 0 <= seq < _SEQ_LIMIT:
        raise AnchorError("seq: not an integer a record could carry")
    if type(fields["v"]) is not int or fields["v"] != 1:
        raise AnchorError("v: not 1")


def _require_rule(name: str, rule: str, value: object) -> None:
    """Raise `AnchorError` unless `value` passes the SPEC §3.1 rule of the record field `rule`.

    `name` is the member the error names. Does not return a cleaned-up value.
    """
    try:
        validate_string_field(rule, value)
    except SchemaError as e:
        raise AnchorError(f"{name}: value does not match its rule") from e


def _kid_of(signer: Signer) -> str:
    """Return the signer's `kid`, turning any `Exception` it raises into `SigningError`.

    Does not check the kid's shape; the caller's rules do. Does not catch a `BaseException`.
    """
    try:
        return signer.kid
    except Exception as e:  # noqa: BLE001 - re-raised as the typed error, never continued
        raise SigningError(f"the signer's kid raised {type(e).__name__}") from e


def _signature_text(signer: Signer, domain: bytes, fields: dict[str, Any]) -> str:
    """Return `ed25519:<base64>` of the signer's signature over `domain || JCS(fields)`.

    `fields` is the object without its `sig` member. Any `Exception` the signer raises, and
    any answer that is not exactly 64 `bytes`, is `SigningError`. Does not verify the
    signature and does not retry.
    """
    data = canonical_bytes(fields)
    try:
        signature = signer.sign(domain, data)
    except Exception as e:  # noqa: BLE001 - re-raised as the typed error, never continued
        raise SigningError(f"the signer raised {type(e).__name__}") from e
    if type(signature) is not bytes or len(signature) != SIGNATURE_BYTES:
        raise SigningError("the signer did not return a 64-byte signature")
    return "ed25519:" + base64.b64encode(signature).decode("ascii")


def _store_once(directory: Path, name: str, line: bytes) -> None:
    """Create `directory/name` exclusively with `line` and a newline, and fsync it.

    The directory is created if it is not there, mode 0700, and both it and its parent
    are fsynced after the file is. Missing directories above it are created too, with the
    mode the umask gives, and are not fsynced: a sink directory made by this call can be
    lost with the power. Anything already at the name, a receipt or not, is `AnchorError`
    and is not opened. Does not remove a file whose write failed.
    """
    try:
        os.makedirs(directory, mode=0o700, exist_ok=True)
        fd = os.open(directory / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as e:
        raise AnchorError("something is already stored at this key") from e
    except (OSError, ValueError) as e:
        raise AnchorError(f"cannot create the receipt file: {e}") from e
    try:
        try:
            _write_all(fd, line + b"\n")
        finally:
            os.close(fd)
        _fsync_directory(directory)
        _fsync_directory(directory.parent)
    except OSError as e:
        raise AnchorError(f"cannot store the receipt: {e}") from e


def _write_all(fd: int, data: bytes) -> None:
    """Write `data` in one call and fsync. A short write is an `OSError`. Does not retry."""
    written = os.write(fd, data)
    if written != len(data):
        raise OSError(f"short write: {written} of {len(data)} bytes")
    os.fsync(fd)


def _fsync_directory(directory: Path) -> None:
    """Open the directory, fsync it and close it. Raises `OSError` when any step fails."""
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _ts_now() -> str:
    """Return the wall clock as SPEC §3.1 `ts`: UTC, millisecond precision, `Z`. Not monotone."""
    now = datetime.now(UTC)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"
