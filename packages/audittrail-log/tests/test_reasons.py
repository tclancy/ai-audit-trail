# SPDX-License-Identifier: Apache-2.0
"""`Reasons`: the reasons file read strictly and asked by section (SPEC §3.5, issue #29).

The committed `spec/reasons.txt` is the positive fixture. Every malformed variant is built
here from bytes; none is written to `spec/`.
"""

from __future__ import annotations

import copy
from pathlib import Path

import pytest
from audittrail.reasons import Reasons, ReasonsError

REASONS = Path(__file__).resolve().parents[3] / "spec" / "reasons.txt"


def committed_codes() -> list[str]:
    """Every code line of the committed file, in order. Does not read section headers."""
    codes = [line for line in REASONS.read_text(encoding="ascii").splitlines() if line[:2] == "R_"]
    assert len(codes) == 14, codes
    return codes


@pytest.mark.parametrize("code", committed_codes())
def test_the_committed_file_lists_each_code_in_section_1_only(code: str) -> None:
    """Each of the 14 codes is in `[v=1]` and in no other version."""
    reasons = Reasons.load(REASONS)
    assert reasons.contains(code, 1) is True
    assert reasons.contains(code, 0) is False
    assert reasons.contains(code, 2) is False


@pytest.mark.parametrize("code", ["R_NOT_A_REASON", "R_ORACLE_MATCH ", "r_boot", "R_BOOT\n", ""])
def test_a_string_the_file_does_not_list_is_not_contained(code: str) -> None:
    """An unknown code, and a near miss of a known one, are simply not listed."""
    assert Reasons.load(REASONS).contains(code, 1) is False


def test_codes_belong_to_their_own_section() -> None:
    """A code listed under one version says nothing about another."""
    reasons = Reasons.from_bytes(b"[v=1]\nR_BOOT\nR_PARSE\n# later\n[v=2]\nR_BOOT\n")
    assert reasons.contains("R_PARSE", 1) is True
    assert reasons.contains("R_PARSE", 2) is False
    assert reasons.contains("R_BOOT", 2) is True
    assert repr(reasons) == "Reasons(codes_by_version={1: 2, 2: 1})"


MALFORMED: dict[str, object] = {
    "not-bytes": "[v=1]\nR_BOOT\n",
    "empty": b"",
    "no-final-newline": b"[v=1]\nR_BOOT",
    "non-ascii": b"[v=1]\nR_BOOT\n# caf\xc3\xa9\n",
    "blank-line": b"[v=1]\n\nR_BOOT\n",
    "trailing-blank-line": b"[v=1]\nR_BOOT\n\n",
    "crlf": b"[v=1]\r\nR_BOOT\r\n",
    "leading-space": b"[v=1]\n R_BOOT\n",
    "trailing-space": b"[v=1]\nR_BOOT \n",
    "indented-comment": b"[v=1]\nR_BOOT\n # note\n",
    "lowercase-code": b"[v=1]\nr_boot\n",
    "code-too-long": b"[v=1]\nR_" + b"A" * 41 + b"\n",
    "code-before-header": b"R_BOOT\n[v=1]\nR_PARSE\n",
    "no-section": b"# nothing here\n",
    "empty-section": b"[v=1]\nR_BOOT\n[v=2]\n",
    "empty-first-section": b"[v=1]\n[v=2]\nR_BOOT\n",
    "repeated-section": b"[v=1]\nR_BOOT\n[v=1]\nR_PARSE\n",
    "repeated-code": b"[v=1]\nR_BOOT\nR_BOOT\n",
    "header-leading-zero": b"[v=01]\nR_BOOT\n",
    "header-negative": b"[v=-1]\nR_BOOT\n",
    "header-spaces": b"[v = 1]\nR_BOOT\n",
    "header-2-pow-53": b"[v=9007199254740992]\nR_BOOT\n",
    "header-17-digits": b"[v=10000000000000000]\nR_BOOT\n",
}


@pytest.mark.parametrize("data", MALFORMED.values(), ids=MALFORMED.keys())
def test_every_malformed_file_is_refused(data: object) -> None:
    """Each variant breaks one rule of the format; the same bytes without the break load."""
    assert Reasons.from_bytes(b"[v=1]\nR_BOOT\n").contains("R_BOOT", 1)
    with pytest.raises(ReasonsError):
        Reasons.from_bytes(data)  # type: ignore[arg-type]


def test_the_largest_version_below_2_pow_53_loads() -> None:
    """The bound is exclusive at 2^53, as for every schema integer."""
    reasons = Reasons.from_bytes(b"[v=9007199254740991]\nR_BOOT\n[v=0]\nR_PARSE\n")
    assert reasons.contains("R_BOOT", 2**53 - 1) is True
    assert reasons.contains("R_PARSE", 0) is True


def test_contains_refuses_arguments_of_the_wrong_type() -> None:
    """A bool is not a version (True == 1 would find section 1); bytes are not a code."""
    reasons = Reasons.load(REASONS)
    for bad_version in (True, "1", 1.0, None):
        with pytest.raises(TypeError):
            reasons.contains("R_BOOT", bad_version)  # type: ignore[arg-type]
    for bad_reason in (b"R_BOOT", None, 1):
        with pytest.raises(TypeError):
            reasons.contains(bad_reason, 1)  # type: ignore[arg-type]


def test_a_missing_file_is_an_os_error_not_an_empty_reasons(tmp_path: Path) -> None:
    """`load` does not turn an unreadable file into a `Reasons` that lists nothing."""
    with pytest.raises(FileNotFoundError):
        Reasons.load(tmp_path / "reasons.txt")


def test_reasons_is_final_immutable_and_built_only_from_bytes() -> None:
    """No constructor, no subclass, no assignment, and the copy protocol is refused."""
    reasons = Reasons.load(REASONS)
    with pytest.raises(TypeError):
        Reasons()
    with pytest.raises(TypeError):
        type("Sub", (Reasons,), {})
    with pytest.raises(TypeError):
        reasons._sections = {}
    with pytest.raises(TypeError):
        del reasons._sections
    with pytest.raises(TypeError):
        copy.copy(reasons)
    with pytest.raises(TypeError):
        copy.deepcopy(reasons)
