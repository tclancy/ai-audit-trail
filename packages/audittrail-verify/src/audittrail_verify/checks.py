# SPDX-License-Identifier: Apache-2.0
"""SPEC §5 checks 1–7 and 9 over an ordered file set, producing the report the CLI prints.

Checks run in order and each stops at its first failure, since a later check on a line that
failed an earlier one means nothing and a report is about the first thing wrong;
`first_failing_check` is therefore what a negative vector's `vector.expect` names. Not here:
checks 8 and 10 (M3 and later), which the report lists under `not_implemented` so nobody
mistakes them for passed, and which hold the exit at 4 until they run (SPEC §5). Also here:
`verify_lines`, checks 1 to 5 over lines given as bytes, which a gate runs over the end of
its own log before it writes a boot record (SPEC §4, I9).
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature

from audittrail_verify.bootconfig import BootConfig
from audittrail_verify.canonical import NotCanonical, canonical_bytes, parse_canonical
from audittrail_verify.keyring import Keyring
from audittrail_verify.reasons import Reasons
from audittrail_verify.schema import ZERO_HASH, NotRecord, check_record, instant_of

DOMAIN_RECORD = b"ai-audit-trail/v1/record\x00"
CHECKS_RUN = (1, 2, 3, 4, 5, 6, 7, 9)
NOT_IMPLEMENTED = (8, 10)
_MICROSECOND = timedelta(microseconds=1)


@dataclasses.dataclass(frozen=True, slots=True)
class Line:
    """One line of one file: where it is and its bytes without the newline. Not parsed."""

    file: str
    number: int
    data: bytes


@dataclasses.dataclass(frozen=True, slots=True)
class Failure:
    """One finding: which check, where, and why. The first of its check; never a list."""

    check: int
    file: str
    line: int
    message: str


def verify(
    files: list[Path], keyring: Keyring, reasons: Reasons, boot_config: BootConfig, now: datetime
) -> dict[str, Any]:
    """Run checks 1–7 and 9 over `files` in the order given and return the report as a dict.

    `exit` is 2 if a check failed, else 4 if the first record is not seq 0 (the prefix is
    unverified) or any check is listed in `not_implemented`, else 0. Never 0 while a check
    is skipped. `findings` lists what check 7 reports without failing. `now` is an aware UTC
    time and is the only clock used. Does not read a clock, does not sort or deduplicate the
    files, does not read the sink, and does not apply checks 8 or 10.
    """
    lines, records, failure = _check_1_read_canonical(files)
    if failure is None:
        failure = _check_2_schema(lines, records)
    prefix_unverified = failure is None and bool(records) and records[0]["seq"] != 0
    if failure is None:
        failure = _check_3_seq(lines, records)
    if failure is None:
        failure = _check_4_prev(lines, records)
    if failure is None:
        failure = _check_5_signatures(lines, records, keyring)
    if failure is None:
        failure = _check_6_clocks(lines, records)
    findings: list[dict[str, Any]] = []
    if failure is None:
        failure, findings = _check_7_heartbeats(lines, records, boot_config, now)
    if failure is None:
        failure = _check_9_reasons(lines, records, reasons)
    first = None if failure is None else failure.check
    return {
        "checks_run": list(CHECKS_RUN),
        "checks_passed": [c for c in CHECKS_RUN if first is None or c < first],
        "not_implemented": list(NOT_IMPLEMENTED),
        "failures": [] if failure is None else [dataclasses.asdict(failure)],
        "findings": findings,
        "first_failing_check": first,
        "prefix_unverified": prefix_unverified,
        "records": len(records),
        "hashes": [_hash_of(line.data) for line in lines] if failure is None else [],
        "exit": 2 if failure is not None else 4 if prefix_unverified or NOT_IMPLEMENTED else 0,
    }


def verify_lines(raw_lines: list[bytes], keyring: Keyring) -> Failure | None:
    """Run checks 1 to 5 over consecutive lines given as bytes; return the first failure or None.

    Each line is given without its newline. The first line is held as the first record of a
    file set is: to the genesis rule and to its own signature, with its predecessor unseen.
    A list with no line in it is a check 1 failure, so nothing is ever passed by being
    absent. A failure names no file, and its line is the position in the list, from 1. Does
    not run checks 6, 7 or 9, reads no file and no clock, and says nothing about any record
    before the first line given.
    """
    if not raw_lines:
        return Failure(1, "", 1, "no lines")
    lines: list[Line] = []
    records: list[dict[str, Any]] = []
    for number, raw in enumerate(raw_lines, start=1):
        try:
            records.append(parse_canonical(raw))
        except NotCanonical as e:
            return Failure(1, "", number, str(e))
        lines.append(Line("", number, raw))
    failure = _check_2_schema(lines, records)
    if failure is None:
        failure = _check_3_seq(lines, records)
    if failure is None:
        failure = _check_4_prev(lines, records)
    if failure is None:
        failure = _check_5_signatures(lines, records, keyring)
    return failure


def _check_1_read_canonical(
    files: list[Path],
) -> tuple[list[Line], list[dict[str, Any]], Failure | None]:
    """Read and parse line by line, stopping at the first line that is not canonical.

    An empty file and a last line without its newline are check 1 too. Returns the lines
    and records up to the failure; does not read past it.
    """
    lines: list[Line] = []
    records: list[dict[str, Any]] = []
    for path in files:
        data = Path(path).read_bytes()
        name = str(path)
        if not data:
            return lines, records, Failure(1, name, 1, "empty file")
        parts = data.split(b"\n")
        for number, raw in enumerate(parts[:-1], start=1):
            try:
                records.append(parse_canonical(raw))
            except NotCanonical as e:
                return lines, records, Failure(1, name, number, str(e))
            lines.append(Line(name, number, raw))
        if parts[-1] != b"":
            return (
                lines,
                records,
                Failure(1, name, len(parts), "last line is not newline-terminated"),
            )
    return lines, records, None


def _check_2_schema(lines: list[Line], records: list[dict[str, Any]]) -> Failure | None:
    """First record without the §3.1 field set and values or the §3.4 per-type values."""
    for line, record in zip(lines, records, strict=True):
        try:
            check_record(record)
        except NotRecord as e:
            return Failure(2, line.file, line.number, str(e))
    return None


def _check_3_seq(lines: list[Line], records: list[dict[str, Any]]) -> Failure | None:
    """First record whose `seq` is not the previous plus 1. Does not require the first to be 0."""
    for i in range(1, len(records)):
        if records[i]["seq"] != records[i - 1]["seq"] + 1:
            return Failure(3, lines[i].file, lines[i].number, "seq is not the previous seq plus 1")
    return None


def _check_4_prev(lines: list[Line], records: list[dict[str, Any]]) -> Failure | None:
    """First record whose `prev` is not the previous line's hash, or zero-hash not at seq 0.

    The first record of the set is held to the genesis rule only; its predecessor is unseen.
    """
    for i, (line, record) in enumerate(zip(lines, records, strict=True)):
        if (record["prev"] == ZERO_HASH) != (record["seq"] == 0):
            return Failure(4, line.file, line.number, "zero-hash prev exactly at seq 0")
        if i > 0 and record["prev"] != _hash_of(lines[i - 1].data):
            return Failure(4, line.file, line.number, "prev is not the hash of the previous line")
    return None


def _check_5_signatures(
    lines: list[Line], records: list[dict[str, Any]], keyring: Keyring
) -> Failure | None:
    """First record whose `sig` does not verify under its kid's gate key within the window.

    A `rotation` record at seq k must be where the old key's window ends, the next record
    must be signed by a key whose window starts at k+1 and whose kid the rotation names in
    `cart_hash`, and the kid never changes between consecutive records otherwise. Does not
    refuse a retired key inside its window; that is a consumer rule (§6), not a verifier check.
    """
    for i, (line, record) in enumerate(zip(lines, records, strict=True)):
        problem = _signature_problem(record, keyring)
        if problem is None and i > 0:
            problem = _succession_problem(records[i - 1], record, keyring)
        if problem is not None:
            return Failure(5, line.file, line.number, problem)
    return None


def _signature_problem(record: dict[str, Any], keyring: Keyring) -> str | None:
    """Return why this record's signature does not verify, or None. Looks at no neighbour."""
    if record["log_id"] != keyring.log_id:
        return "record is not from the keyring's log"
    key = keyring.keys.get(record["kid"])
    if key is None:
        return "kid is not in the keyring"
    if key.role != "gate":
        return "kid is not a gate key"
    if not key.covers(record["seq"]):
        return "seq is outside the kid's window"
    encoded = record["sig"].removeprefix("ed25519:")
    signature = base64.b64decode(encoded, validate=True)
    if base64.b64encode(signature).decode("ascii") != encoded:
        return "sig is not canonical base64"
    body = {k: v for k, v in record.items() if k != "sig"}
    try:
        key.pub.verify(signature, DOMAIN_RECORD + canonical_bytes(body))
    except InvalidSignature:
        return "signature does not verify"
    if record["type"] == "rotation" and key.valid_to_seq != record["seq"]:
        return "rotation record is not at the end of its key's window"
    return None


def _succession_problem(
    previous: dict[str, Any], record: dict[str, Any], keyring: Keyring
) -> str | None:
    """Return why `record` may not follow `previous` under the keyring's windows, or None.

    Assumes both records already passed `_signature_problem`, so both kids are in the ring.
    """
    if previous["type"] == "rotation":
        if record["kid"] == previous["kid"]:
            return "record after a rotation is signed by the old key"
        if keyring.keys[record["kid"]].valid_from_seq != previous["seq"] + 1:
            return "new key's window does not start right after the rotation"
        named = hashlib.sha256(f"new_kid={record['kid']}".encode("ascii")).hexdigest()
        if previous["cart_hash"] != "sha256:" + named:
            return "rotation record does not name the kid that signed next"
    elif record["kid"] != previous["kid"]:
        return "kid changed without a rotation record"
    return None


def _check_6_clocks(lines: list[Line], records: list[dict[str, Any]]) -> Failure | None:
    """First record whose `boot`, `mono` or `ts` breaks SPEC §5 check 6 against the one before.

    `boot` may differ from the previous record's only on a `boot` record; `mono` never falls
    while `boot` stays the same; `ts` never falls at all. `ts` is compared as text, which
    orders the fixed-width §3.1 pattern as time, check 2 having refused any that names no
    instant. Does not require a `boot` record to change `boot`, does not compare `mono`
    across a change of `boot`, and does not look at how far apart two records are (check 7).
    """
    for i in range(1, len(records)):
        problem = _clock_problem(records[i - 1], records[i])
        if problem is not None:
            return Failure(6, lines[i].file, lines[i].number, problem)
    return None


def _clock_problem(previous: dict[str, Any], record: dict[str, Any]) -> str | None:
    """Return why `record` may not follow `previous` under check 6, or None. Reads no clock."""
    if record["boot"] != previous["boot"]:
        if record["type"] != "boot":
            return "boot changed at a record that is not a boot record"
    elif record["mono"] < previous["mono"]:
        return "mono decreased within a boot"
    if record["ts"] < previous["ts"]:
        return "ts decreased"
    return None


def _check_7_heartbeats(
    lines: list[Line], records: list[dict[str, Any]], config: BootConfig, now: datetime
) -> tuple[Failure | None, list[dict[str, Any]]]:
    """First record that breaks SPEC §5 check 7, and the downtime found before it.

    A `boot` record whose `oracle_ref` is not the hash `_boot_hash_problem` requires of it
    fails. A record more than `2 × heartbeat_s` after the one before it fails, unless it is
    a `boot` record: then the gap is a `downtime` finding and not a failure (issue #47). A
    `heartbeat` whose `since_hb` is not the count `_decisions_counted` gives for it fails
    (issue #49). A log none of whose records fails is then held to `_stale`. Does not read
    a clock, does not count heartbeats, and compares no hash for a file set that holds no
    `boot` record: its `heartbeat_s` is the line's alone, and such a set has lost its
    prefix, which is exit 4 already.
    """
    limit_us = 2 * config.heartbeat_s * 1_000_000
    counted = _decisions_counted(records)
    findings: list[dict[str, Any]] = []
    for i, (line, record) in enumerate(zip(lines, records, strict=True)):
        problem = _boot_hash_problem(record, config) if record["type"] == "boot" else None
        if problem is not None:
            return Failure(7, line.file, line.number, problem), findings
        if counted[i] is not None and record["since_hb"] != counted[i]:
            problem = "since_hb is not the decisions since the last heartbeat or boot record"
            return Failure(7, line.file, line.number, problem), findings
        gap_us = 0 if i == 0 else _microseconds_between(records[i - 1]["ts"], record["ts"])
        if gap_us <= limit_us:
            continue
        if record["type"] != "boot":
            problem = "more than 2 x heartbeat_s after the record before it"
            return Failure(7, line.file, line.number, problem), findings
        findings.append(_downtime(records[i - 1], record, gap_us))
    return _stale(lines[-1], records[-1], limit_us, now), findings


def _boot_hash_problem(boot: dict[str, Any], config: BootConfig) -> str | None:
    """Return why a `boot` record's `oracle_ref` is not a hash of the configuration, or None.

    An `R_BOOT` record carries the hash of the line given. An `R_BOOT_TRUNCATED` record
    carries the hash of that line with a count from 1 to the longest record line in place
    of its final 0 (issue #82). Does not say which count it was, and reads no other field.
    """
    if boot["reason"] == "R_BOOT_TRUNCATED":
        if boot["oracle_ref"] not in config.truncated_hashes:
            return "truncated boot record does not hash the configuration with a count it may carry"
    elif boot["oracle_ref"] != config.line_hash:
        return "boot record does not hash the given boot configuration"
    return None


def _decisions_counted(records: list[dict[str, Any]]) -> list[int | None]:
    """For each record, the `since_hb` a `heartbeat` there must carry, or None.

    The count is the `decision` records since the most recent `heartbeat` or `boot` record
    (SPEC §3.1). None for a record that is not a `heartbeat`, and for a `heartbeat` with no
    `heartbeat` or `boot` record before it in the files given: the decisions before those
    files cannot be counted, so that one `heartbeat` is not held to a count. Does not
    compare anything and does not guess a count from the decisions it can see.
    """
    counted: list[int | None] = []
    count: int | None = None
    for record in records:
        counted.append(count if record["type"] == "heartbeat" else None)
        if record["type"] in ("heartbeat", "boot"):
            count = 0
        elif record["type"] == "decision" and count is not None:
            count += 1
    return counted


def _stale(line: Line, last: dict[str, Any], limit_us: int, now: datetime) -> Failure | None:
    """Return the `stale` failure if the last record is more than the limit before `now`.

    Measured in whole microseconds, the resolution of a clock. A `now` earlier than the
    record is not stale. Does not read a clock and looks at no other record.
    """
    if (now - instant_of(last["ts"])) // _MICROSECOND <= limit_us:
        return None
    problem = "stale: the last record is more than 2 x heartbeat_s before now"
    return Failure(7, line.file, line.number, problem)


def _microseconds_between(earlier_ts: str, later_ts: str) -> int:
    """Whole microseconds from one `ts` to another. Negative if the second is the earlier."""
    return (instant_of(later_ts) - instant_of(earlier_ts)) // _MICROSECOND


def _downtime(previous: dict[str, Any], boot: dict[str, Any], gap_us: int) -> dict[str, Any]:
    """Build the finding for a gap that ends at a `boot` record: both `seq` values, its length.

    The length is in whole milliseconds, which is all a `ts` holds. Does not judge the gap.
    """
    return {
        "kind": "downtime",
        "seq_before": previous["seq"],
        "seq_boot": boot["seq"],
        "duration_ms": gap_us // 1000,
    }


def _check_9_reasons(
    lines: list[Line], records: list[dict[str, Any]], reasons: Reasons
) -> Failure | None:
    """First record whose `reason` is not listed in section `reason_v` of the reasons file.

    A `reason_v` the file has no section for is a failure like an unlisted code. Does not
    check which reason goes with which record type or decision; that is check 2.
    """
    for line, record in zip(lines, records, strict=True):
        if record["reason"] not in reasons.get(record["reason_v"], frozenset()):
            return Failure(9, line.file, line.number, "reason is not in section reason_v")
    return None


def _hash_of(data: bytes) -> str:
    """`sha256:<hex>` of a line's bytes without its newline (SPEC §3.2). Does not strip one."""
    return "sha256:" + hashlib.sha256(data).hexdigest()
