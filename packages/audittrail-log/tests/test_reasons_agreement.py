# SPDX-License-Identifier: Apache-2.0
"""The two reasons readers agree: `audittrail.reasons` against `audittrail_verify.reasons`.

Rule 4 keeps the verifier free of `audittrail`, so the reasons file is read by two separate
pieces of code (SPEC §3.5). This test lives in the log package, which may import both, and
feeds each reader every file that can be built from a small set of lines, good and bad.
The gate, the consumer and the verifier must never disagree about which codes exist.
"""

from __future__ import annotations

import itertools
from pathlib import Path

import pytest
from audittrail.reasons import Reasons, ReasonsError
from audittrail_verify.reasons import BadReasons, parse_reasons

REASONS = Path(__file__).resolve().parents[3] / "spec" / "reasons.txt"

LINES = [
    b"# c",
    b"[v=1]",
    b"[v=2]",
    b"R_A",
    b"R_B",
    b"",
    b" R_A",
    b"R_A ",
    b"[v=01]",
    b"[v=1]x",
    b"R_A\r",
    b"# a\tb",
    b"r_a",
]
PROBES = [(code, version) for code in ("R_A", "R_B", "r_a", " R_A") for version in (0, 1, 2)]


REFUSED = ["refused"]
"""What a reader's answer is when it refuses the file. Not a list of bools, so never a match."""


def answers_of_log_reader(data: bytes) -> list[bool] | list[str]:
    """What `audittrail` says each probe is, or `REFUSED` if it refuses the file."""
    try:
        reasons = Reasons.from_bytes(data)
    except ReasonsError:
        return REFUSED
    return [reasons.contains(code, version) for code, version in PROBES]


def answers_of_verifier_reader(data: bytes) -> list[bool] | list[str]:
    """What `audittrail_verify` says each probe is, or `REFUSED` if it refuses the file."""
    try:
        sections = parse_reasons(data)
    except BadReasons:
        return REFUSED
    return [code in sections.get(version, frozenset()) for code, version in PROBES]


@pytest.mark.parametrize("length", [1, 2, 3, 4])
def test_both_readers_give_the_same_answer_for_every_file_of_these_lines(length: int) -> None:
    """Every sequence of `length` lines: both refuse, or both accept with the same contents."""
    accepted = 0
    for lines in itertools.product(LINES, repeat=length):
        data = b"\n".join(lines) + b"\n"
        ours, theirs = answers_of_log_reader(data), answers_of_verifier_reader(data)
        assert ours == theirs, data
        accepted += ours != REFUSED
    assert (accepted > 0) == (length >= 2), "a file needs a header and a code to be accepted"


@pytest.mark.parametrize("ending", [b"", b"\n\n", b"\r\n", b"\x00\n"])
def test_both_readers_refuse_the_same_file_endings(ending: bytes) -> None:
    """The committed file with its final newline replaced is refused by both."""
    data = REASONS.read_bytes()
    assert answers_of_log_reader(data) != REFUSED
    assert answers_of_verifier_reader(data) != REFUSED
    broken = data.removesuffix(b"\n") + ending
    assert answers_of_log_reader(broken) == REFUSED
    assert answers_of_verifier_reader(broken) == REFUSED


def test_both_readers_list_the_same_codes_in_the_committed_file() -> None:
    """Section by section, code by code."""
    sections = parse_reasons(REASONS.read_bytes())
    reasons = Reasons.load(REASONS)
    codes = sorted(set().union(*sections.values()) | {"R_NOT_A_REASON"})
    assert len(codes) == 15
    for version in (0, 1, 2):
        for code in codes:
            assert reasons.contains(code, version) == (code in sections.get(version, frozenset()))
