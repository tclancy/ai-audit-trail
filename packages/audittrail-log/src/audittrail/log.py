# SPDX-License-Identifier: Apache-2.0
"""The append-only log writer: a boot at init, then decisions, heartbeats, anchors, rotations.

Every write takes a file lock, reads the last complete line from disk, checks it is the head
this writer last saw, builds and signs the next record, writes the whole line in one call and
`fsync`s it. A record that follows a full file is written as the first line of a new file
(SPEC §3.6). Any failure at any step is `LogUnavailable` and no line is ever rewritten; the one
change to bytes already on disk is the cut of a torn fragment at boot. The
exact guarantee: a line for which `record()`, `heartbeat()` or `rotate_key()` raised may
still be on disk, complete and correctly chained, with no receipt issued; a short write (disk
full, size limit) can leave partial bytes that every open writer then refuses and the next
boot discards. Every write also requires the signer to be the log's current key (I14).
Opening an existing log is the boot self-check (I9): the last `BOOT_VERIFY_LINES` lines of
the newest file must pass checks 1 to 5 of the `audittrail-verify` package under the keyring
file given, and a torn fragment after them is cut off and counted in the boot record. The
boot record itself must pass the same checks under that keyring before it is written, at
genesis too.
`anchor()` submits the head to the sink the log was opened with and writes an anchor record
naming the receipt; it never submits one `seq` twice (SPEC §3.7, issue #53).
Does not write the keyring: its windows are an operator's to set after a rotation (SPEC §3.8).
`record()` stops once `anchor_max_s` has passed with no anchor (issue #53). Not here: any
timing of anchors; the caller decides when `anchor()` runs.
"""

from __future__ import annotations

import base64
import dataclasses
import fcntl
import hashlib
import os
import re
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, NoReturn, final

from audittrail_verify.checks import verify_lines
from audittrail_verify.keyring import Keyring as VerifierKeyring
from audittrail_verify.keyring import load_keyring

from audittrail.anchor import AnchorError, AnchorReceipt, AnchorSink, signed_submission
from audittrail.keyring import Keyring, KeyringError
from audittrail.reasons import Reasons
from audittrail.record import (
    HEARTBEAT_CART_HASH,
    MAX_LINE_BYTES,
    TYPE_RESERVED_REASONS,
    ZERO_HASH,
    ParseError,
    Record,
    RecordError,
    SchemaError,
    canonical_bytes,
    parse_line,
    validate_string_field,
)
from audittrail.signing import DOMAIN_RECORD, SIGNATURE_BYTES, Signer, SigningError

REASON_V = 1
"""The `spec/reasons.txt` section every record written by this version names."""

BOOT_CONFIG_TEMPLATE = (
    "heartbeat_s={heartbeat_s};anchor_max_s={anchor_max_s};"
    "anchor_every={anchor_every};truncated_bytes={truncated_bytes}"
)
"""SPEC §3.4: the ASCII string whose sha256 a boot record carries in `oracle_ref`."""

BOOT_VERIFY_LINES = 1000
"""SPEC §4: how many lines at the end of its newest file a `Log` verifies before it boots."""

_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

_FIRST_SEQ = re.compile(r"[0-9]{16}")
"""SPEC §3.6: the `first_seq` part of a log file's name, `<log_id>.<first_seq:016d>.jsonl`."""

_WRITE_FAILURES = (OSError, RecordError, SigningError)
"""What genesis and `_append` turn into `LogUnavailable` (I2). One tuple, so they cannot drift."""


class LogUnavailable(Exception):
    """The log could not be read, extended, or trusted. The caller rejects.

    Does not say the disk is unchanged: a whole line may be on disk without a receipt, a
    short write may have left part of one, and a boot may have cut a torn fragment off
    before the failure.
    """


@final
@dataclasses.dataclass(frozen=True, slots=True, kw_only=True)
class DecisionFields:
    """What a gate supplies for one decision; every value is rule-checked at construction (I8).

    The log fills in everything else (`seq`, `prev`, clocks, ids, `kid`, `sig`). This holds no
    free text and no content: hashes and enum values only.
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

    def __post_init__(self) -> None:
        """Check every field against its SPEC §3.1 rule. Does not check the reasons file."""
        for f in dataclasses.fields(self):
            validate_string_field(f.name, getattr(self, f.name))

    def __init_subclass__(cls, **kwargs: object) -> NoReturn:
        """Refuse every subclass, so none can skip the field rules."""
        raise TypeError("DecisionFields is final")


@final
class Receipt:
    """The bytes of one line a `Log` wrote and returned, and its record. Final; not copyable.

    Proves that this writer signed and wrote the line. Does not prove inclusion to anyone
    else; that is reconciliation's job (SPEC §6 rule 8).
    """

    __slots__ = ("entry", "line")

    def __init__(self, line: bytes, entry: Record) -> None:
        """Hold a line the log just wrote. Not for arbitrary bytes; `Log` is the only caller."""
        self.line = line
        self.entry = entry

    def __init_subclass__(cls, **kwargs: object) -> NoReturn:
        """Refuse every subclass."""
        raise TypeError("Receipt is final")

    def __reduce__(self) -> NoReturn:
        """Refuse the copy and persistence protocols; a receipt travels as its line."""
        raise TypeError("Receipt cannot be copied or serialized; use .line")

    def verify(self, keyring: Keyring) -> bool:
        """Return whether `sig` verifies under the keyring's gate key for `kid` within its window.

        Proves signing only. Does not check freshness, binding, single use, or inclusion;
        a consumer uses `Approved.from_wire` for SPEC §6. A keyring of the wrong type is a
        `TypeError`, not False.
        """
        if type(keyring) is not Keyring:
            raise TypeError("keyring: not a Keyring")
        try:
            keyring.check_record_signature(self.entry)
        except KeyringError:
            return False
        return True


class Log:
    """One writer for one `log_id` in one directory (SPEC §4). Opening it writes a boot record."""

    def __init__(
        self,
        directory: Path,
        log_id: str,
        signer: Signer,
        *,
        reasons: Reasons,
        keyring_path: Path,
        anchor: AnchorSink,
        actor: str,
        template_hash: str,
        model_id: str,
        policy_hash: str,
        heartbeat_s: int = 60,
        anchor_every: int = 1000,
        anchor_max_s: int = 900,
        records_per_file: int = 1_000_000,
    ) -> None:
        """Validate the identity values, read the head from disk, and write the boot record.

        Genesis happens only when no log file exists for `log_id`. Otherwise the log goes on
        in its newest file, the one with the greatest `first_seq` in its name, whether or not
        the earlier files are still in the directory. A newest file that holds no complete
        line is refused, and so is any file for `log_id` whose name is not
        `<log_id>.<16 digits>.jsonl`. A file holds `records_per_file` records; the record
        after that is the first line of the next file (SPEC §3.6, issue #79), and the value
        may differ from one opening to the next. `reasons` is asked before every
        record is signed, and once at the start, before anything is read, drawn or written,
        for the five reasons a `Log` writes on
        its own: a reasons file without each of them at `REASON_V` opens no log, so a gate
        that would stop at its first heartbeat does not start (issues #29, #71). On an
        existing log `signer` must be the log's current key, by `kid`: the head's, or the one
        a head `rotation` record names (I14); any other opens nothing and writes nothing.
        Does not compare key bytes, only the `kid`. `keyring_path` is the SPEC §3.8 keyring
        file, read once here with the verifier's loader, on every opening; one that does not
        load opens no log. On an existing log the last `BOOT_VERIFY_LINES` lines of the
        newest file must pass the verifier's checks 1 to 5 under it, and a torn fragment
        after the last of them is cut off and counted in the boot record (I9; `_require_torn`
        says which fragments). The boot record must pass the same checks under the keyring
        before it is written, after the head's line or alone at genesis, so a signer whose
        key the keyring does not list for that `seq` opens nothing. Does not verify
        anything before those lines, does not read any file but the newest, does not run
        checks 6, 7 or 9, and does not read the anchor sink; those are the verifier's.
        `anchor` is the sink `anchor()` submits to. Nothing is sent to it here, and nothing
        that is not an `AnchorSink` opens a log. The `anchor_max_s` clock of `record()`
        starts here, at this boot, whatever anchor records the log already holds (issue #53).
        """
        if type(reasons) is not Reasons:
            raise TypeError("reasons: not a Reasons")
        _require_own_reasons(reasons)
        _check_identity(log_id, actor, template_hash, model_id, policy_hash)
        _check_cadence(heartbeat_s, anchor_every, anchor_max_s, records_per_file)
        self._boot_keyring = _load_boot_keyring(keyring_path)
        self._dir = Path(directory)
        self._path = self._dir / _file_name(log_id, 0)
        self._records_per_file = records_per_file
        self._log_id = log_id
        self._signer = signer
        self._reasons = reasons
        self._actor = actor
        self._template_hash = template_hash
        self._model_id = model_id
        self._policy_hash = policy_hash
        if not isinstance(anchor, AnchorSink):
            raise TypeError("anchor: not an AnchorSink")
        self._sink = anchor
        self._anchored_at = _monotonic_ns()
        self._anchor_lock = threading.Lock()
        self._submitted_seq: int | None = None
        self._anchoring_thread: int | None = None
        self._heartbeat_s = heartbeat_s
        self._anchor_every = anchor_every
        self._anchor_max_s = anchor_max_s
        self._lock = threading.Lock()
        self._mono_base = time.monotonic_ns()
        try:
            self._boot = _ulid()
        except OSError as e:
            raise LogUnavailable(f"cannot draw the boot id: {e}") from e
        self._head: Record | None = None
        self._head_hash = ZERO_HASH
        self._since_hb = 0
        self._write_boot()

    def record(self, fields: DecisionFields) -> Receipt:
        """Append one decision record and return its receipt. The only write path for decisions.

        Raises `LogUnavailable` on any failure, including a head on disk that is not the one
        this writer last wrote and a `reason` the reasons file does not list at `REASON_V`
        (issue #29). Also raises once more than `anchor_max_s` seconds have passed since the
        last anchor record this `Log` wrote, or since it was opened if it has written none
        (SPEC §12.1, issue #53). That is asked once the log's lock is held, so time spent
        waiting for the lock counts; the signing, the write and the fsync that follow do
        not. An `anchor()` whose sink was asked less than `anchor_max_s` ago is what lets it
        write again. Does not retry and does not return anything partial.
        """
        if type(fields) is not DecisionFields:
            raise SchemaError("fields: not a DecisionFields")
        return self._append("decision", dataclasses.asdict(fields))

    def heartbeat(self) -> Receipt:
        """Append one heartbeat record and return its receipt (SPEC §3.4).

        Its `since_hb` is the number of decisions this `Log` has written since its last
        heartbeat, or since its boot record if it has written none (issue #49). Raises
        `LogUnavailable` on any failure, as `record` does, and the count then stands. Does
        not decide when a heartbeat is due and starts no thread or timer: the caller's
        request-serving loop calls it. Does not read earlier records to make the count, so
        decisions written before this boot are never in it.
        """
        return self._append("heartbeat", self._heartbeat_fields())

    def anchor(self) -> Receipt:
        """Submit the head to the sink, then append an anchor record naming the sink's receipt.

        The record carries the head hash submitted in `cart_hash` and the sha256 of the
        receipt line in `oracle_ref` (SPEC §3.4). A `seq` is submitted at most once by this
        `Log` (issue #53): when the head is still the one last submitted, because the sink
        failed, answered wrongly, or the anchor record could not be written, a heartbeat is
        written first and the new head is submitted. So each failed call after the first
        costs one heartbeat record. Raises `LogUnavailable` on any failure. A receipt may
        then be in the sink with no anchor record naming it. One call runs at a time;
        `record()` is not held up while the sink is asked. A call made from inside the
        sink's own `append`, on the thread that is already anchoring, is refused. The
        submission is signed by the key the log held when the head was read; after a
        rotation record that is the new key. Has no timeout of its own: a sink that never
        answers holds every later `anchor()` call, and bounding the wait is the sink's job.
        Does not verify the receipt's signature, does not check that the sink kept anything,
        does not decide when an anchor is due, and does not retry.
        """
        if self._anchoring_thread == threading.get_ident():
            raise LogUnavailable("anchor() was called from inside the sink it is asking")
        with self._anchor_lock:
            self._anchoring_thread = threading.get_ident()
            try:
                return self._anchor_once()
            finally:
                self._anchoring_thread = None

    def _anchor_once(self) -> Receipt:
        """Do one `anchor()` call; the caller holds the anchor lock. See `anchor`.

        The `seq` is marked as submitted before the sink is asked and stays marked whatever
        happens after, a `BaseException` out of the sink included. The `anchor_max_s` clock
        of `record()` is set only when the anchor record is on disk, and to the time read
        before the sink was asked, so a slow sink buys no time.
        """
        if self._head_seen()[0].seq == self._submitted_seq:
            self.heartbeat()
        head, head_hash, signer = self._head_seen()
        submission = self._submission_for(signer, head, head_hash)
        self._submitted_seq = head.seq
        asked_at = _monotonic_ns()
        receipt = _receipt_from(self._sink, submission)
        if (receipt.log_id, receipt.seq, receipt.head) != (self._log_id, head.seq, head_hash):
            raise LogUnavailable("the sink's receipt does not name the head submitted")
        written = self._append("anchor", self._anchor_fields(head_hash, receipt))
        self._anchored_at = asked_at
        return written

    def _require_anchored_lately(self) -> None:
        """Raise `LogUnavailable` if more than `anchor_max_s` has passed since the last anchor.

        Measured on the monotonic clock from the last anchor record this `Log` wrote, or
        from its opening. Does not read the log or the sink, and does not look at the wall
        clock. Asked for decision records only: boot, heartbeat, anchor and rotation records
        are written past the limit, since a gate needs them to get going again (issue #53).
        """
        if _monotonic_ns() - self._anchored_at > self._anchor_max_s * 1_000_000_000:
            raise LogUnavailable("more than anchor_max_s has passed since the last anchor")

    def rotate_key(self, new_signer: Signer) -> Receipt:
        """Append one rotation record signed by the current key, then sign with `new_signer`.

        The record names the new signer's `kid` in `cart_hash` (SPEC §3.4) and is the last
        the old signer signs; every later record is signed by `new_signer`. Raises
        `LogUnavailable` on any failure, as `record` does, and also when there is no new
        signer, or its `kid` is the current one, breaks its SPEC §3.1 rule, or cannot be read;
        the old key then stays in use. Does not touch the keyring: until an operator closes
        the old key's window at this record's `seq` and opens the new key's at the next, the
        verifier fails the log. Does not ask `new_signer` to sign anything first. Does not
        know whether its `kid` was used in this log before: a keyring gives a `kid` one
        window, so a log rotated back to an earlier `kid` cannot be verified.
        """
        return self._append("rotation", self._rotation_fields(), next_signer=new_signer)

    def _write_boot(self) -> None:
        """Create the first file with a genesis boot, or append a boot adopting the head on disk.

        With any file for this log_id in the directory there is no genesis: the newest file
        becomes this writer's, and the boot goes through `_append`, which checks the end of
        the file under the lock before it writes. Does not require the first file to be
        there.
        """
        files = _log_files(self._dir, self._log_id)
        if files:
            self._path = files[-1][1]
            self._append("boot", {})
            return
        with self._lock:
            try:
                line = self._signed_line(
                    "boot", self._boot_fields(0), seq=0, prev=ZERO_HASH, kid=_kid_of(self._signer)
                )
            except _WRITE_FAILURES as e:
                raise LogUnavailable(f"cannot build genesis: {e}") from e
            _require_boot_verifies([line], self._boot_keyring)
            _create_with_line(self._path, line)
            self._head, self._head_hash = Record.from_line(line), _sha256_of(line)

    def _boot_fields(self, truncated_bytes: int) -> dict[str, Any]:
        """Return the SPEC §3.4 values of a boot record; `cart_hash` is set at write time.

        `truncated_bytes` is how many bytes this boot cuts off the end of the file. The
        reason is `R_BOOT` for 0 and `R_BOOT_TRUNCATED` for anything else, and `oracle_ref`
        is the hash of the configuration line with that count in it. Does not cut anything.
        """
        config = BOOT_CONFIG_TEMPLATE.format(
            heartbeat_s=self._heartbeat_s,
            anchor_max_s=self._anchor_max_s,
            anchor_every=self._anchor_every,
            truncated_bytes=truncated_bytes,
        )
        return {
            "actor": self._actor,
            "app": "gate",
            "template_hash": self._template_hash,
            "model_id": self._model_id,
            "policy_hash": self._policy_hash,
            "input_ref": ZERO_HASH,
            "cart_hash": ZERO_HASH,
            "oracle": "not_consulted",
            "oracle_ref": _sha256_of(config.encode("ascii")),
            "decision": "reject",
            "reason": "R_BOOT" if truncated_bytes == 0 else "R_BOOT_TRUNCATED",
            "canary": "not_run",
        }

    def _heartbeat_fields(self) -> dict[str, Any]:
        """Return the SPEC §3.4 values of a heartbeat record; `since_hb` is set at write time.

        Does not read the count: only `_append` does, under the lock.
        """
        return {
            "actor": self._actor,
            "app": "gate",
            "template_hash": self._template_hash,
            "model_id": self._model_id,
            "policy_hash": self._policy_hash,
            "input_ref": ZERO_HASH,
            "cart_hash": HEARTBEAT_CART_HASH,
            "oracle": "not_consulted",
            "oracle_ref": ZERO_HASH,
            "decision": "reject",
            "reason": "R_HEARTBEAT",
            "canary": "not_run",
        }

    def _head_seen(self) -> tuple[Record, str, Signer]:
        """Return the record this writer last wrote or adopted, its hash, and the signer.

        All three are read under the write lock, so the signer is the one that signs the
        record after this head. Does not read the disk; `_append` does that before the
        next write.
        """
        with self._lock:
            if self._head is None:
                raise LogUnavailable("the log has no head")
            return self._head, self._head_hash, self._signer

    def _submission_for(self, signer: Signer, head: Record, head_hash: str) -> bytes:
        """Return the signed SPEC §3.7 submission for `head`; any failure is `LogUnavailable`.

        Signed by `signer` at this moment's wall clock. Does not send it.
        """
        try:
            return signed_submission(
                signer, log_id=self._log_id, seq=head.seq, head=head_hash, ts=_ts_now()
            )
        except (AnchorError, SigningError) as e:
            raise LogUnavailable(f"cannot build the anchor submission: {e}") from e

    def _anchor_fields(self, head_hash: str, receipt: AnchorReceipt) -> dict[str, Any]:
        """Return the SPEC §3.4 values of an anchor record for a head and its sink receipt.

        Does not check that the receipt names the head; the caller has.
        """
        return {
            "actor": self._actor,
            "app": "gate",
            "template_hash": self._template_hash,
            "model_id": self._model_id,
            "policy_hash": self._policy_hash,
            "input_ref": ZERO_HASH,
            "cart_hash": head_hash,
            "oracle": "not_consulted",
            "oracle_ref": _sha256_of(receipt.line),
            "decision": "reject",
            "reason": "R_ANCHOR",
            "canary": "not_run",
        }

    def _rotation_fields(self) -> dict[str, Any]:
        """Return the SPEC §3.4 values of a rotation record; `cart_hash` is set at write time.

        Does not read either signer: only `_append` does, under the lock.
        """
        return {
            "actor": self._actor,
            "app": "gate",
            "template_hash": self._template_hash,
            "model_id": self._model_id,
            "policy_hash": self._policy_hash,
            "input_ref": ZERO_HASH,
            "cart_hash": ZERO_HASH,
            "oracle": "not_consulted",
            "oracle_ref": ZERO_HASH,
            "decision": "reject",
            "reason": "R_KEY_ROTATION",
            "canary": "not_run",
        }

    def _append(
        self, record_type: str, specific: dict[str, Any], *, next_signer: Signer | None = None
    ) -> Receipt:
        """Lock, re-read the head from disk, build, sign, write one line, fsync.

        Raises `LogUnavailable` on any failure. A line may be on disk without a receipt if the
        failure came after the write; it is then the head and this writer refuses to go on.
        The file locked must be the log's newest once the lock is held: a later file means
        another writer went on. The line goes where `_write_after` puts it, and that file
        becomes this writer's only once the write has succeeded.
        A heartbeat is given the count of decisions here, and the count moves here, both
        under the lock and only once the line is written. The signer must be the log's
        current key on every call, and its `kid` is read once: the value checked is the
        value written. A rotation record must come with a `next_signer`: the record names
        its `kid`, the current signer signs the record, and `next_signer` replaces it under
        the lock once the line is written and not before. For any other type `next_signer`
        is not read. A boot record is this writer's first write to an existing log: its
        head comes from `_verified_head`, its fields are built here from the number of torn
        bytes found, whatever `specific` holds, and those bytes are cut off after the line
        is signed, has passed `_require_boot_verifies` and before it is written, so a boot
        refused up to there changes nothing. A failure of the cut's own fsync or of the
        write after it leaves the file without the fragment and without a boot record.
        A decision is refused past `anchor_max_s`, asked once the file lock is held.
        """
        with self._lock:
            try:
                fd = os.open(self._path, os.O_RDWR | os.O_APPEND)
            except OSError as e:
                raise LogUnavailable(f"cannot open the log: {e}") from e
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                if record_type == "decision":
                    self._require_anchored_lately()
                first_seq = self._require_newest_file()
                torn = 0
                if record_type == "boot":
                    head, torn = self._verified_head(fd)
                else:
                    head = self._require_disk_head_matches(fd)
                kid = _kid_of(self._signer)
                _require_current_key(head, kid)
                if record_type == "rotation":
                    specific = {**specific, "cart_hash": _hash_of_next_kid(kid, next_signer)}
                if record_type == "boot":
                    specific = {**self._boot_fields(torn), "cart_hash": self._head_hash}
                if record_type == "heartbeat":
                    specific = {**specific, "since_hb": self._since_hb}
                line = self._signed_line(
                    record_type, specific, seq=head.seq + 1, prev=self._head_hash, kid=kid
                )
                if record_type == "boot":
                    _require_boot_verifies([head.line(), line], self._boot_keyring)
                if torn:
                    _cut_from_end(fd, torn)
                path = self._write_after(fd, first_seq, head, line)
            except _WRITE_FAILURES as e:
                raise LogUnavailable(f"cannot append to the log: {e}") from e
            finally:
                _close(fd)
            entry = Record.from_line(line)
            self._path = path
            self._head, self._head_hash = entry, _sha256_of(line)
            self._since_hb = _since_hb_after(record_type, self._since_hb)
            if record_type == "rotation" and next_signer is not None:
                self._signer = next_signer
            return Receipt(line, entry)

    def _write_after(self, fd: int, first_seq: int, head: Record, line: bytes) -> Path:
        """Write `line` as the record after `head` and return the file it is in (SPEC §3.6).

        That is the open file, named for `first_seq`, until it holds `records_per_file`
        records; the record after that is the first line of a new file named for its own
        `seq`, created while the caller still holds the lock on the old one. Raises `OSError`
        or `LogUnavailable` when the line cannot be written. Does not make the new file this
        writer's; the caller does, once this has returned.
        """
        if _records_held(first_seq, head) < self._records_per_file:
            _write_line(fd, line)
            return self._path
        path = self._dir / _file_name(self._log_id, head.seq + 1)
        _start_next_file(fd, path, line)
        return path

    def _require_newest_file(self) -> int:
        """Return the `first_seq` in the name of this writer's file; raise unless it is the newest.

        Reads the directory, so the caller must hold the lock on the file first: the next
        file is only ever created under that lock. Compares names. Does not open any file.
        """
        files = _log_files(self._dir, self._log_id)
        if not files or files[-1][1].name != self._path.name:
            raise LogUnavailable("this writer's file is not the log's newest file")
        return files[-1][0]

    def _require_disk_head_matches(self, fd: int) -> Record:
        """Return the head record on disk; raise unless it is the one this writer last wrote.

        Compares by hash, never by `seq` alone. Not for a boot record: a writer that has
        written nothing has no head of its own, and takes one from `_verified_head`.
        """
        head = _read_head_fd(fd)
        if head is None:
            raise LogUnavailable("the log has no head")
        if head[1] != self._head_hash:
            raise LogUnavailable("the log head on disk is not the one this writer last wrote")
        return head[0]

    def _verified_head(self, fd: int) -> tuple[Record, int]:
        """Check the end of an existing log; return its head and the torn bytes after it (I9).

        The lines `_tail_of` returns must pass the verifier's checks 1 to 5 under the keyring
        this `Log` was opened with, or this raises `LogUnavailable`. The last of them becomes
        this writer's head. Raises `RecordError` if this package's own parser refuses a line
        the verifier passed. Does not cut the torn bytes off, does not write, and catches
        nothing the verifier raises.
        """
        lines, fragment = _tail_of(fd)
        failure = verify_lines(lines, self._boot_keyring)
        if failure is not None:
            raise LogUnavailable(
                f"the boot self-check failed at check {failure.check}, "
                f"line {failure.line} of the last {len(lines)}: {failure.message}"
            )
        head = Record.from_line(lines[-1])
        self._head, self._head_hash = head, _sha256_of(lines[-1])
        return head, len(fragment)

    def _signed_line(
        self, record_type: str, specific: dict[str, Any], *, seq: int, prev: str, kid: str
    ) -> bytes:
        """Build the full field set, sign its body, and return the canonical line (SPEC §3.2).

        Raises `SigningError` when the signer misbehaves, `RecordError` when the fields do not
        pass their rules or the reason is not in the reasons file, and `OSError` when
        `os.urandom` fails; every caller must turn all three into `LogUnavailable` (I2), via
        `_WRITE_FAILURES`. `kid` is the caller's one read of the signer's kid, so the kid a
        caller checked is the kid written. Does not write, does not read the head, and does
        not read the signer's kid.
        """
        ts = _ts_now()
        if self._head is not None and ts < self._head.ts:
            raise LogUnavailable("the wall clock went backwards")
        # `mono` passes 2^53 ns about 104 days into one boot; Record then refuses every write
        # until the process restarts. A policy for long-lived processes is an M2 question.
        fields: dict[str, Any] = {
            "v": 1,
            "log_id": self._log_id,
            "type": record_type,
            "seq": seq,
            "boot": self._boot,
            "ts": ts,
            "mono": time.monotonic_ns() - self._mono_base,
            "request_id": _ulid(),
            "reason_v": REASON_V,
            "since_hb": 0,
            "kid": kid,
            "prev": prev,
            **specific,
        }
        if not self._reasons.contains(fields["reason"], REASON_V):
            raise SchemaError("reason: not in the reasons file at reason_v")
        signature = _signature_of(self._signer, canonical_bytes(fields))
        fields["sig"] = "ed25519:" + base64.b64encode(signature).decode("ascii")
        return Record(**fields).line()


def _receipt_from(sink: AnchorSink, submission: bytes) -> AnchorReceipt:
    """Ask the sink to store `submission` and return its receipt; any failure is `LogUnavailable`.

    That is any `Exception` the sink raises and any answer that is not an `AnchorReceipt`.
    The receipt returned is not the sink's object: it is parsed again here from that
    object's line, so its `log_id`, `seq` and `head` are what the line says whatever was
    done to the object. The sink may have stored the submission all the same. Does not
    retry, does not compare the receipt with the submission, and does not catch a
    `BaseException`.
    """
    try:
        answer = sink.append(submission)
    except Exception as e:  # noqa: BLE001 - re-raised as the typed error, never continued
        raise LogUnavailable(f"the anchor sink raised {type(e).__name__}") from e
    if type(answer) is not AnchorReceipt:
        raise LogUnavailable("the anchor sink did not return an AnchorReceipt")
    try:
        return AnchorReceipt(answer.line)
    except (AnchorError, AttributeError) as e:
        raise LogUnavailable(f"the anchor sink's receipt is not one: {e}") from e


def _load_boot_keyring(path: Path) -> VerifierKeyring:
    """Load the keyring file with the verifier's strict loader; any failure is `LogUnavailable`.

    That is a file that cannot be read, a path the OS refuses, and a file that is not SPEC
    §3.8. Does not check that the keyring is for this log or lists the signer; the checks
    of an existing log's last lines and of the boot record about to be written do.
    """
    try:
        return load_keyring(path)
    except (OSError, ValueError) as e:
        raise LogUnavailable(f"cannot load the keyring: {e}") from e


def _require_boot_verifies(lines: list[bytes], keyring: VerifierKeyring) -> None:
    """Raise `LogUnavailable` unless a boot line about to be written verifies under the keyring.

    `lines` is the boot line alone at genesis, and otherwise the head's line and then the
    boot line; they must pass the verifier's checks 1 to 5 as given. So a signer whose key
    is not the one the keyring lists under its `kid`, a `seq` outside that key's window and
    a keyring for another log all stop the boot before it writes a line the next boot would
    refuse. Does not write, and does not check the lines before the head again.
    """
    failure = verify_lines(lines, keyring)
    if failure is not None:
        raise LogUnavailable(
            f"the boot record would not verify under the keyring: "
            f"check {failure.check}: {failure.message}"
        )


def _tail_of(fd: int) -> tuple[list[bytes], bytes]:
    """Return the last complete lines of an open file and the fragment after them.

    At most `BOOT_VERIFY_LINES` lines, without their newlines, read from the end of the
    file. The fragment is what follows the last newline, and is empty in a file that ends
    with one. Raises `LogUnavailable` for a file with no newline in it, which holds no
    record to go on from (an empty file and a newest file torn at its first line included;
    a log never re-genesises), for a read that comes back short, and for a fragment
    `_require_torn` refuses. Does not change the file and does not check any line.
    """
    size = os.fstat(fd).st_size
    window = (BOOT_VERIFY_LINES + 1) * (MAX_LINE_BYTES + 1)
    start = max(0, size - window)
    tail = os.pread(fd, window, start)
    if len(tail) != size - start:
        raise LogUnavailable("the end of the log file could not be read whole")
    body, newline, fragment = tail.rpartition(b"\n")
    if not newline:
        raise LogUnavailable("the log file holds no complete line; a log never re-genesises")
    _require_torn(fragment)
    lines = body.split(b"\n")
    if start > 0:
        lines = lines[1:]
    return lines[-BOOT_VERIFY_LINES:], fragment


def _require_torn(fragment: bytes) -> None:
    """Raise `LogUnavailable` unless the bytes after the last newline are what a torn write leaves.

    No bytes pass. Otherwise the fragment must be no longer than the longest record line
    (issue #82) and must fail the strict parse (SPEC §4): the start of a line cut short is
    never a whole JSON object, so a fragment that parses, a complete record without its
    newline included, was not left by a torn write and is not discarded. Does not look at
    what the fragment says and does not remove it.
    """
    if not fragment:
        return
    if len(fragment) > MAX_LINE_BYTES:
        raise LogUnavailable("more bytes follow the last line than any record holds")
    if _parses(fragment):
        raise LogUnavailable("the bytes after the last line parse; they are not a torn write")


def _parses(data: bytes) -> bool:
    """Return whether the bytes pass the strict parse of a line (SPEC §5 check 1).

    True for any canonical JSON object within the line bounds, whether or not it is a
    record. Does not apply the schema.
    """
    try:
        parse_line(data)
    except ParseError:
        return False
    return True


def _cut_from_end(fd: int, count: int) -> None:
    """Shorten the open file by `count` bytes and fsync it. Raises `OSError` if either fails.

    The caller holds the lock and has just measured the fragment these bytes are. Does not
    record anything: the boot record written next carries the count, and if that write
    fails the bytes are gone with no record of them.
    """
    os.ftruncate(fd, os.fstat(fd).st_size - count)
    os.fsync(fd)


def _require_own_reasons(reasons: Reasons) -> None:
    """Raise `LogUnavailable` unless the file lists every type-reserved reason at `REASON_V`.

    Those are the reasons of the records a `Log` writes without being given one: boot,
    heartbeat, anchor and rotation (SPEC §3.4, issue #71). Does not replace the check before
    each signature, and does not ask about any decision reason.
    """
    for reason in sorted(TYPE_RESERVED_REASONS):
        if not reasons.contains(reason, REASON_V):
            raise LogUnavailable(f"the reasons file does not list {reason} at reason_v")


def _new_kid_hash(kid: str) -> str:
    """Return the `cart_hash` of a rotation record naming `kid`: sha256 of `new_kid=<kid>`.

    Raises `SchemaError` unless `kid` matches its SPEC §3.1 rule, so the bytes are ASCII.
    """
    validate_string_field("kid", kid)
    return _sha256_of(b"new_kid=" + kid.encode("ascii"))


def _require_current_key(head: Record, kid: str) -> None:
    """Raise `LogUnavailable` unless `kid` is the key the record after `head` must carry (I14).

    That is the kid a head `rotation` record names, and otherwise the head's own. Raises
    `SchemaError` for a `kid` outside its rule, before it is compared with anything.
    Compares names only: does not read the keyring, and does not check that the signer
    holds the key.
    """
    named = _new_kid_hash(kid)
    if head.type == "rotation":
        current = head.cart_hash == named
    else:
        current = head.kid == kid
    if not current:
        raise LogUnavailable("the signer is not the log's current key")


def _hash_of_next_kid(current_kid: str, next_signer: Signer | None) -> str:
    """Return the rotation `cart_hash` for `next_signer`'s kid; refuse the current kid.

    Raises `SigningError` when there is no signer or its kid cannot be read, `SchemaError`
    when the kid breaks its rule, which is checked before the kid is compared, and
    `LogUnavailable` when the two kids are equal. Does not ask the signer to sign.
    """
    if next_signer is None:
        raise SigningError("a rotation needs a new signer")
    next_kid = _kid_of(next_signer)
    named = _new_kid_hash(next_kid)
    if next_kid == current_kid:
        raise LogUnavailable("the new signer has the current kid")
    return named


def _since_hb_after(record_type: str, count: int) -> int:
    """Return the count of decisions since the last heartbeat, after one record of this type.

    A decision adds one and a heartbeat starts it again at 0. A boot record leaves it alone:
    a `Log` writes its one boot record before anything else, when the count is 0 already.
    """
    if record_type == "decision":
        return count + 1
    if record_type == "heartbeat":
        return 0
    return count


def _kid_of(signer: Signer) -> str:
    """Return the signer's `kid`, turning any `Exception` it raises into `SigningError`.

    The signer is the one collaborator `Log` does not own, and a remote one can be down at
    the moment a record is built. Does not check the kid's shape: `Record` applies the SPEC
    §3.1 rule, and a kid of the wrong type reaches it unchanged. Does not catch a
    `BaseException`; a `KeyboardInterrupt` through the signer propagates as itself, and
    nothing has been written at that point either.
    """
    try:
        return signer.kid
    except Exception as e:  # noqa: BLE001 - re-raised as the typed error, never continued
        raise SigningError(f"the signer's kid raised {type(e).__name__}") from e


def _signature_of(signer: Signer, data: bytes) -> bytes:
    """Return the signer's signature over `DOMAIN_RECORD || data`, as exactly 64 `bytes`.

    Any `Exception` the signer raises, and any return value that is not 64 `bytes`, is
    `SigningError` with the original chained; both callers turn that into `LogUnavailable`
    (I2). `bytes` exactly: a `bytearray` of the right length encodes to a `sig` that matches
    its rule, so nothing downstream would refuse it. Does not retry, does not verify the
    signature it is given, and does not catch a `BaseException`.
    """
    try:
        signature = signer.sign(DOMAIN_RECORD, data)
    except Exception as e:  # noqa: BLE001 - re-raised as the typed error, never continued
        raise SigningError(f"the signer raised {type(e).__name__}") from e
    if type(signature) is not bytes or len(signature) != SIGNATURE_BYTES:
        raise SigningError("the signer did not return a 64-byte signature")
    return signature


def _check_identity(
    log_id: str, actor: str, template_hash: str, model_id: str, policy_hash: str
) -> None:
    """Raise `SchemaError` unless each identity value matches its SPEC §3.1 rule."""
    for name, value in (
        ("log_id", log_id),
        ("actor", actor),
        ("template_hash", template_hash),
        ("model_id", model_id),
        ("policy_hash", policy_hash),
    ):
        validate_string_field(name, value)


def _check_cadence(
    heartbeat_s: int, anchor_every: int, anchor_max_s: int, records_per_file: int
) -> None:
    """Raise `SchemaError` unless each cadence value is a positive int below 2^53. Nothing more."""
    for name, value in (
        ("heartbeat_s", heartbeat_s),
        ("anchor_every", anchor_every),
        ("anchor_max_s", anchor_max_s),
        ("records_per_file", records_per_file),
    ):
        if type(value) is not int or not 0 < value < 2**53:
            raise SchemaError(f"{name}: not a positive integer below 2^53")


def _file_name(log_id: str, first_seq: int) -> str:
    """Return the SPEC §3.6 name of the log file whose first record is `first_seq`.

    Sixteen digits hold every `seq` a record can carry, which is below 2^53. Does not check
    either value.
    """
    return f"{log_id}.{first_seq:016d}.jsonl"


def _log_files(directory: Path, log_id: str) -> list[tuple[int, Path]]:
    """Return `(first_seq, path)` for each file of this log in the directory, oldest first.

    A file of this log is any entry whose name starts `<log_id>.` and ends `.jsonl`;
    `log_id` holds no `.`, so no other log's file is one. Raises `LogUnavailable` when the
    directory cannot be listed, a path `os.listdir` refuses as a `ValueError` (an embedded
    NUL) included, and when what lies between the two parts of any such name is not exactly
    sixteen ASCII digits: a file that cannot be placed in order is not skipped. A directory
    that cannot be listed is never taken for one that holds no log (`Path.glob` returns
    nothing for one, which is why it is not used here). Does not open a file and does not
    require the numbers to start at 0 or to agree with what the files hold.
    """
    try:
        names = os.listdir(directory)
    except (OSError, ValueError) as e:
        raise LogUnavailable(f"cannot read the log directory: {e}") from e
    start, end = f"{log_id}.", ".jsonl"
    files: list[tuple[int, Path]] = []
    for name in names:
        if not (name.startswith(start) and name.endswith(end)):
            continue
        if _FIRST_SEQ.fullmatch(name[len(start) : -len(end)]) is None:
            raise LogUnavailable("the directory holds a log file with a malformed name")
        files.append((int(name[len(start) : -len(end)]), directory / name))
    return sorted(files)


def _records_held(first_seq: int, head: Record) -> int:
    """Return how many records a file named for `first_seq` holds when `head` is its last.

    Counts from the two numbers alone and does not read the file. Raises `LogUnavailable`
    when the head's `seq` is below the name's, which no file `Log` wrote can show.
    """
    if head.seq < first_seq:
        raise LogUnavailable("the log file is named for a seq past its head")
    return head.seq - first_seq + 1


def _start_next_file(old_fd: int, path: Path, line: bytes) -> None:
    """Fsync the old file, then create the next file with `line` in it (SPEC §3.6).

    Raises `OSError` when the old file cannot be fsynced, before anything is created, and
    `LogUnavailable` when the new file cannot be created, written or its directory fsynced.
    Writes no record of its own to either file and does not close `old_fd`.
    """
    os.fsync(old_fd)
    _create_with_line(path, line)


def _read_head_fd(fd: int) -> tuple[Record, str] | None:
    """Return the last complete line of an open file as (record, hash). Reads only the tail.

    Raises `LogUnavailable` on an empty file or a tail without its newline, `RecordError` on
    a last line that is not a record. Does not read or check any earlier line.
    """
    size = os.fstat(fd).st_size
    if size == 0:
        raise LogUnavailable("the log file is empty; a log never re-genesises")
    window = MAX_LINE_BYTES + 2
    tail = os.pread(fd, window, max(0, size - window))
    if not tail.endswith(b"\n"):
        raise LogUnavailable("the last line is not newline-terminated")
    line = tail[:-1].rsplit(b"\n", 1)[-1]
    return Record.from_line(line), _sha256_of(line)


def _create_with_line(path: Path, line: bytes) -> None:
    """Create the file exclusively with one line, fsync it, then fsync the directory.

    A path `os.open` refuses as a `ValueError` (an embedded NUL) is `LogUnavailable` like any
    other path it cannot create. Does not remove the file if the write after the create fails.
    """
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except (OSError, ValueError) as e:
        raise LogUnavailable(f"cannot create the log: {e}") from e
    try:
        _write_line(fd, line)
    except OSError as e:
        raise LogUnavailable(f"cannot write the file's first line: {e}") from e
    finally:
        _close(fd)
    try:
        dir_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError as e:
        raise LogUnavailable(f"cannot fsync the log directory: {e}") from e


def _close(fd: int) -> None:
    """Close `fd`; an OSError from close (EIO on write-back) is `LogUnavailable`. Does not retry.

    Raised from a `finally`, it replaces any `LogUnavailable` already on its way out, which
    keeps the type the caller sees the same either way.
    """
    try:
        os.close(fd)
    except OSError as e:
        raise LogUnavailable(f"cannot close the log: {e}") from e


def _write_line(fd: int, line: bytes) -> None:
    """Write `line` plus newline in one call and fsync. A short write is an OSError.

    Does not retry and does not undo a short write; the bytes that landed stay for the boot
    rules to deal with. On Darwin `fsync` does not flush the drive cache; the spec says fsync.
    """
    data = line + b"\n"
    written = os.write(fd, data)
    if written != len(data):
        raise OSError(f"short write: {written} of {len(data)} bytes")
    os.fsync(fd)


def _sha256_of(data: bytes) -> str:
    """Return `sha256:<hex>` of the bytes. Does not strip a newline; callers pass the line."""
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _monotonic_ns() -> int:
    """Return the monotonic clock in nanoseconds, for the `anchor_max_s` limit only.

    Not the wall clock, and not the clock of a record's `mono`. Means nothing across boots.
    """
    return time.monotonic_ns()


def _ts_now() -> str:
    """Return the wall clock as SPEC §3.1 `ts`: UTC, millisecond precision, `Z`. Not monotone."""
    now = datetime.now(UTC)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


def _ulid() -> str:
    """Return a ULID: 48-bit millisecond timestamp, 80 random bits, Crockford base32.

    Not sortable within one millisecond, and not a secret. The timestamp overflows 48 bits in
    the year 10889, where Python's own clock gives out first.
    """
    value = (time.time_ns() // 1_000_000) << 80 | int.from_bytes(os.urandom(10), "big")
    return "".join(_CROCKFORD[(value >> (5 * i)) & 31] for i in range(25, -1, -1))
