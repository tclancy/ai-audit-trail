# SPDX-License-Identifier: Apache-2.0
"""The verifier's reasons reader and check 9 (SPEC §3.5, §5; issues #29, #59).

The committed `spec/reasons.txt` is the positive fixture. Malformed files are built here from
bytes and written only under `tmp_path`. Nothing is imported from `audittrail`.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from audittrail_verify.canonical import parse_canonical
from audittrail_verify.checks import Line, _check_9_reasons
from audittrail_verify.cli import main
from audittrail_verify.reasons import BadReasons, load_reasons, parse_reasons

SPEC = Path(__file__).resolve().parents[3] / "spec"
VECTORS = SPEC / "vectors"
REASONS = SPEC / "reasons.txt"
CLOCK = ["--boot-config", str(VECTORS / "boot-config.txt"), "--now", "2026-10-10T00:01:00.000Z"]
"""The vectors' boot configuration and a clock the approve vector is not stale at."""


def records_of(name: str) -> list[dict[str, Any]]:
    """The parsed records of a single-file vector."""
    [log] = sorted((VECTORS / name).glob("*.jsonl"))
    return [parse_canonical(line) for line in log.read_bytes().removesuffix(b"\n").split(b"\n")]


def test_the_committed_file_has_one_section_of_fourteen_codes() -> None:
    """Section 1 and nothing else; the codes an approval and a boot need are in it."""
    reasons = load_reasons(REASONS)
    assert sorted(reasons) == [1]
    assert len(reasons[1]) == 14
    assert {"R_BOOT", "R_ORACLE_MATCH", "R_ANCHOR_OVERDUE"} <= reasons[1]
    assert "R_NOT_A_REASON" not in reasons[1]


def test_codes_belong_to_their_own_section() -> None:
    """A code listed under one version says nothing about another."""
    reasons = parse_reasons(b"# c\n[v=1]\nR_BOOT\nR_PARSE\n#\n[v=2]\nR_BOOT\n")
    assert reasons == {1: frozenset({"R_BOOT", "R_PARSE"}), 2: frozenset({"R_BOOT"})}
    top = parse_reasons(b"[v=9007199254740991]\nR_BOOT\n[v=0]\nR_PARSE\n")
    assert sorted(top) == [0, 2**53 - 1]


MALFORMED: dict[str, object] = {
    "not-bytes": "[v=1]\nR_BOOT\n",
    "bytearray": bytearray(b"[v=1]\nR_BOOT\n"),
    "bytes-subclass": type("Sub", (bytes,), {})(b"[v=1]\nR_BOOT\n"),
    "empty": b"",
    "no-final-newline": b"[v=1]\nR_BOOT",
    "trailing-blank-line": b"[v=1]\nR_BOOT\n\n",
    "crlf": b"[v=1]\r\nR_BOOT\r\n",
    "code-before-header": b"R_BOOT\n[v=1]\nR_PARSE\n",
    "no-section": b"# nothing here\n",
    "empty-section": b"[v=1]\nR_BOOT\n[v=2]\n",
    "empty-first-section": b"[v=1]\n[v=2]\nR_BOOT\n",
}


@pytest.mark.parametrize("data", MALFORMED.values(), ids=MALFORMED.keys())
def test_every_malformed_file_is_refused(data: object) -> None:
    """Each breaks one whole-file rule; the same bytes without the break parse."""
    assert parse_reasons(b"[v=1]\nR_BOOT\n") == {1: frozenset({"R_BOOT"})}
    with pytest.raises(BadReasons):
        parse_reasons(data)  # type: ignore[arg-type]


BAD_LINES: dict[str, bytes] = {
    "blank": b"",
    "space-before-code": b" R_PARSE",
    "space-after-code": b"R_PARSE ",
    "cr-after-code": b"R_PARSE\r",
    "lowercase-code": b"r_parse",
    "code-too-long": b"R_" + b"A" * 41,
    "code-repeated": b"R_BOOT",
    "indented-comment": b" # note",
    "tab-before-comment": b"\t# note",
    "cr-in-comment": b"# note\r",
    "tab-in-comment": b"# a\tb",
    "nul-in-comment": b"# a\x00b",
    "form-feed-in-comment": b"# a\x0cb",
    "del-in-comment": b"# a\x7fb",
    "high-byte-in-comment": b"# caf\xc3\xa9",
    "header-leading-zero": b"[v=03]",
    "header-negative": b"[v=-3]",
    "header-plus": b"[v=+3]",
    "header-spaces": b"[v = 3]",
    "header-trailing-text": b"[v=3]x",
    "header-trailing-space": b"[v=3] ",
    "header-trailing-cr": b"[v=3]\r",
    "header-repeated": b"[v=1]",
    "header-2-pow-53": b"[v=9007199254740992]",
    "header-17-digits": b"[v=10000000000000000]",
}
GOOD_LINES = [b"# a comment", b"#", b"R_PARSE", b"[v=3]"]


def among_valid_lines(line: bytes) -> bytes:
    """A two-section file with `line` inside section 1 and a code after it.

    Every other line is valid, so no rule about an empty section or a missing header can
    refuse the file in the line's place.
    """
    return b"[v=1]\nR_BOOT\n" + line + b"\nR_ANCHOR\n[v=2]\nR_BOOT\n"


@pytest.mark.parametrize("line", GOOD_LINES)
def test_a_valid_line_among_valid_lines_parses(line: bytes) -> None:
    """The control for the test below: the surrounding file is not what refuses."""
    assert parse_reasons(among_valid_lines(line))[2] == frozenset({"R_BOOT"})


@pytest.mark.parametrize("line", BAD_LINES.values(), ids=BAD_LINES.keys())
def test_one_bad_line_among_valid_lines_refuses_the_whole_file(line: bytes) -> None:
    """Each line breaks one rule on its own; the reader does not skip it and carry on."""
    with pytest.raises(BadReasons):
        parse_reasons(among_valid_lines(line))


# --- check 9 -----------------------------------------------------------------------


def lines_for(records: list[dict[str, Any]]) -> list[Line]:
    """One placeholder `Line` per record, numbered from 1 in `a.jsonl`."""
    return [Line("a.jsonl", n, b"") for n in range(1, len(records) + 1)]


def test_check_9_passes_every_positive_vector_under_the_committed_file() -> None:
    """Every reason any positive vector carries is listed in section 1."""
    reasons = load_reasons(REASONS)
    names = sorted(p.name for p in (VECTORS / "positive").iterdir())
    assert len(names) >= 8
    for name in names:
        for log in sorted((VECTORS / "positive" / name).glob("*.jsonl")):
            raw = log.read_bytes().removesuffix(b"\n").split(b"\n")
            records = [parse_canonical(line) for line in raw]
            assert _check_9_reasons(lines_for(records), records, reasons) is None, name


def test_check_9_refuses_an_unlisted_code_and_names_its_line() -> None:
    """The first record with a code the section lacks is the failure, on any line."""
    reasons = load_reasons(REASONS)
    records = records_of("positive/rotation")
    for index in range(len(records)):
        broken = [*records]
        broken[index] = {**records[index], "reason": "R_NOT_A_REASON"}
        failure = _check_9_reasons(lines_for(records), broken, reasons)
        assert failure is not None
        assert (failure.check, failure.file, failure.line) == (9, "a.jsonl", index + 1)


def test_check_9_reads_the_section_the_record_names() -> None:
    """A `reason_v` with no section fails; a code listed only under another version fails."""
    genesis, decision = records_of("positive/decision-approve")
    committed = load_reasons(REASONS)
    moved = [genesis, {**decision, "reason_v": 2}]
    assert _check_9_reasons(lines_for(moved), moved, committed) is not None
    two = parse_reasons(b"[v=1]\nR_BOOT\n[v=2]\nR_ORACLE_MATCH\n")
    as_written = [genesis, decision]
    failure = _check_9_reasons(lines_for(as_written), as_written, two)
    assert failure is not None and failure.line == 2
    assert _check_9_reasons(lines_for(moved), moved, two) is None


@pytest.mark.parametrize("version", [11, 21, 100, 101, 1001, 2**53 - 1])
def test_check_9_reads_a_version_as_the_whole_number(version: int) -> None:
    """A `reason_v` that begins or ends with a listed version's digits has no section.

    Does not use a vector for it: every committed record carries a one-digit version.
    """
    genesis, decision = records_of("positive/decision-approve")
    moved = [genesis, {**decision, "reason_v": version}]
    failure = _check_9_reasons(lines_for(moved), moved, load_reasons(REASONS))
    assert failure is not None and (failure.check, failure.line) == (9, 2)
    own = parse_reasons(b"[v=1]\nR_BOOT\n[v=2]\nR_BOOT\n[v=%d]\nR_ORACLE_MATCH\n" % version)
    assert _check_9_reasons(lines_for(moved), moved, own) is None
    as_written = [genesis, decision]
    failure = _check_9_reasons(lines_for(as_written), as_written, own)
    assert failure is not None and failure.line == 2


def test_check_9_crosses_a_file_boundary_and_names_the_second_file() -> None:
    """An unlisted reason is reported in its own file, whichever of the two files holds it."""
    logs = sorted((VECTORS / "positive" / "rotation-two-files").glob("*.jsonl"))
    assert len(logs) == 2
    lines: list[Line] = []
    for log in logs:
        raw = log.read_bytes().removesuffix(b"\n").split(b"\n")
        lines += [Line(log.name, n, data) for n, data in enumerate(raw, start=1)]
    records = [parse_canonical(line.data) for line in lines]
    reasons = load_reasons(REASONS)
    assert _check_9_reasons(lines, records, reasons) is None
    first_of_second = next(i for i, line in enumerate(lines) if line.file == logs[1].name)
    assert 0 < first_of_second < len(lines) and lines[first_of_second].number == 1
    for index, where in ((first_of_second, (logs[1].name, 1)), (1, (logs[0].name, 2))):
        broken = [*records]
        broken[index] = {**records[index], "reason": "R_NOT_A_REASON"}
        failure = _check_9_reasons(lines, broken, reasons)
        assert failure is not None
        assert (failure.file, failure.line) == where


# --- the CLI: the reasons file is configuration (issue #59) -----------------------


def run(reasons: Path | None, capsys: pytest.CaptureFixture[str]) -> tuple[int, dict[str, Any]]:
    """Run the CLI on the approve vector with this reasons path, or with no `--reasons` at all."""
    argv = ["--keyring", str(VECTORS / "keyring.json"), *CLOCK]
    if reasons is not None:
        argv += ["--reasons", str(reasons)]
    [log] = sorted((VECTORS / "positive" / "decision-approve").glob("*.jsonl"))
    code = main([*argv, str(log)])
    return code, json.loads(capsys.readouterr().out)


def test_the_unknown_reason_vector_is_exit_2_at_check_9(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """End to end on a signed log: checks 1–7 pass and check 9 names line 2."""
    [log] = sorted((VECTORS / "negative" / "unknown-reason").glob("*.jsonl"))
    argv = ["--keyring", str(VECTORS / "keyring.json"), "--reasons", str(REASONS), *CLOCK]
    code = main([*argv, str(log)])
    report = json.loads(capsys.readouterr().out)
    assert code == 2
    assert report["first_failing_check"] == 9
    assert report["checks_passed"] == [1, 2, 3, 4, 5, 6, 7]
    assert report["failures"][0]["line"] == 2


def test_the_unknown_reason_version_vector_is_exit_2_at_check_9(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A listed code under a version with no section fails check 9 on line 2.

    It does not show the code is unlisted: the same code in section 1 is what makes the
    version the only thing wrong (issue #63).
    """
    [log] = sorted((VECTORS / "negative" / "unknown-reason-version").glob("*.jsonl"))
    [genesis, decision] = records_of("negative/unknown-reason-version")
    assert (decision["type"], decision["decision"]) == ("decision", "reject")
    assert decision["reason"] in load_reasons(REASONS)[genesis["reason_v"]]
    assert decision["reason_v"] not in load_reasons(REASONS)
    argv = ["--keyring", str(VECTORS / "keyring.json"), "--reasons", str(REASONS), *CLOCK]
    code = main([*argv, str(log)])
    report = json.loads(capsys.readouterr().out)
    assert code == 2
    assert report["first_failing_check"] == 9
    assert report["checks_passed"] == [1, 2, 3, 4, 5, 6, 7]
    assert report["failures"][0]["line"] == 2


def test_a_good_log_under_a_reasons_file_missing_its_codes_is_exit_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A well-formed file that lacks the code judges the log: exit 2, not 3."""
    assert run(REASONS, capsys)[0] == 4
    lacking = tmp_path / "reasons.txt"
    lacking.write_bytes(b"[v=1]\nR_BOOT\n")
    code, report = run(lacking, capsys)
    assert (code, report["first_failing_check"]) == (2, 9)


@pytest.mark.parametrize(
    "content", [None, b"", b"[v=1]\nR_BOOT", b"[v=1]\n\nR_BOOT\n", b"not a reasons file\n"]
)
def test_a_reasons_file_that_fails_its_format_is_exit_3_never_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], content: bytes | None
) -> None:
    """Missing or malformed: the verifier's configuration is broken and no log was judged."""
    path = tmp_path / "reasons.txt"
    if content is not None:
        path.write_bytes(content)
    code, report = run(path, capsys)
    assert code == 3
    assert "first_failing_check" not in report and "failures" not in report


@pytest.mark.parametrize(
    "argv",
    [
        ["--keyring", "K", "--reasons", "BLANK", "--reasons", "R"],
        ["--keyring", "K", "--reasons", "R", "--reasons", "R"],
        ["--keyring", "K", "--keyring", "K", "--reasons", "R"],
        ["--keyring", "K", "--reas", "BLANK", "--reasons", "R"],
    ],
    ids=[
        "reasons-bad-then-good",
        "reasons-twice",
        "keyring-twice",
        "reasons-short-then-full",
    ],
)
def test_a_repeated_option_is_a_usage_error(
    argv: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Exit 3: the last of two paths does not quietly win, however the option is spelled."""
    blank = tmp_path / "blank.txt"
    blank.write_bytes(b"\n")
    paths = {"K": str(VECTORS / "keyring.json"), "R": str(REASONS), "BLANK": str(blank)}
    [log] = sorted((VECTORS / "positive" / "decision-approve").glob("*.jsonl"))
    code = main([*(paths.get(a, a) for a in argv), *CLOCK, str(log)])
    report = json.loads(capsys.readouterr().out)
    assert code == 3 and "usage" in report["error"]


def test_the_reasons_argument_is_required(capsys: pytest.CaptureFixture[str]) -> None:
    """No `--reasons`: a usage error and exit 3, not a run that skips check 9."""
    code, report = run(None, capsys)
    assert code == 3 and "usage" in report["error"]
