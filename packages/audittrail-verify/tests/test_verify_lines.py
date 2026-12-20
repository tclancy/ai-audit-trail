"""`verify_lines`: SPEC §5 checks 1 to 5 over lines given as bytes (SPEC §4 boot, I9).

A gate runs this over the end of its own log before it writes a boot record. Every input
here is a committed vector's bytes, whole, cut or reordered; nothing is signed.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from audittrail_verify import verify_lines as exported
from audittrail_verify.checks import Failure, verify_lines
from audittrail_verify.keyring import Keyring, load_keyring

VECTORS = Path(__file__).resolve().parents[3] / "spec" / "vectors"


def lines_of(name: str) -> list[bytes]:
    """The lines of every log file of a vector, in file order, without newlines.

    A file that does not end with a newline gives its last piece as a line too.
    """
    lines: list[bytes] = []
    for log in sorted((VECTORS / name).glob("*.jsonl")):
        lines.extend(log.read_bytes().removesuffix(b"\n").split(b"\n"))
    assert lines, name
    return lines


def keyring_for(name: str) -> Keyring:
    """The vector's own keyring when it has one, otherwise the shared one."""
    own = VECTORS / name / "keyring.json"
    return load_keyring(own if own.exists() else VECTORS / "keyring.json")


def expected_check(name: str) -> int:
    """The check number in a negative vector's `vector.expect`."""
    text = (VECTORS / name / "vector.expect").read_text(encoding="ascii")
    return int(text.removeprefix("check=").split(" ")[0])


def vectors(kind: str) -> list[str]:
    """Every vector directory of one kind, as `kind/name`."""
    return sorted(f"{kind}/{d.name}" for d in (VECTORS / kind).iterdir() if d.is_dir())


POSITIVE = vectors("positive")
NEGATIVE = vectors("negative")


def test_the_vector_lists_are_not_empty() -> None:
    """The parametrized tests below prove nothing over an empty list."""
    assert len(POSITIVE) >= 15
    assert len(NEGATIVE) >= 78
    assert {expected_check(name) for name in NEGATIVE} >= {1, 2, 4, 5, 6, 7, 8, 9}


def test_the_package_exports_it() -> None:
    """`audittrail_verify.verify_lines` is the function in `checks`."""
    assert exported is verify_lines


@pytest.mark.parametrize("name", POSITIVE)
def test_every_positive_vector_passes(name: str) -> None:
    """All of a positive vector's lines, across its files, pass checks 1 to 5."""
    assert verify_lines(lines_of(name), keyring_for(name)) is None


@pytest.mark.parametrize("name", POSITIVE)
def test_every_tail_of_a_positive_vector_passes(name: str) -> None:
    """Lines from any point to the end pass: the first one given is held to the genesis
    rule and its own signature, and its predecessor is not asked for."""
    lines, keyring = lines_of(name), keyring_for(name)
    assert lines
    for start in range(len(lines)):
        assert verify_lines(lines[start:], keyring) is None


@pytest.mark.parametrize("name", NEGATIVE)
def test_a_negative_vector_fails_at_its_check_if_that_is_one_of_the_five(name: str) -> None:
    """A vector that fails check 1 to 5 fails here at that check. One that fails check 6, 7,
    8 or 9 passes: those are not run."""
    check = expected_check(name)
    failure = verify_lines(lines_of(name), keyring_for(name))
    if check > 5:
        assert failure is None
    else:
        assert failure is not None
        assert failure.check == check


def test_no_lines_is_a_failure() -> None:
    """Nothing given is not nothing wrong: check 1 fails."""
    assert verify_lines([], keyring_for("positive/heartbeat")) == Failure(1, "", 1, "no lines")


def test_a_failure_names_no_file_and_counts_lines_from_one() -> None:
    """The line number is the position in the list given, and there is no file to name."""
    lines = lines_of("positive/heartbeat")
    assert len(lines) == 3
    keyring = keyring_for("positive/heartbeat")
    for position in (1, 2, 3):
        damaged = [*lines]
        damaged[position - 1] = b"not json"
        failure = verify_lines(damaged, keyring)
        assert failure is not None
        assert (failure.check, failure.file, failure.line) == (1, "", position)


def test_a_line_with_its_newline_is_not_a_line() -> None:
    """Lines are given without their newlines; one given with it fails check 1."""
    [line] = lines_of("positive/genesis-boot")
    failure = verify_lines([line + b"\n"], keyring_for("positive/genesis-boot"))
    assert failure is not None
    assert failure.check == 1


def test_check_2_is_run() -> None:
    """A canonical object that is not a record, among good lines, fails check 2 on its line."""
    lines = lines_of("positive/heartbeat")
    failure = verify_lines([lines[0], b'{"v":1}', lines[2]], keyring_for("positive/heartbeat"))
    assert failure is not None
    assert (failure.check, failure.line) == (2, 2)


def test_check_3_is_run() -> None:
    """A line missing from the middle, or one given twice, is a `seq` that does not follow."""
    lines, keyring = lines_of("positive/heartbeat"), keyring_for("positive/heartbeat")
    for damaged in ([lines[0], lines[2]], [lines[0], lines[0]], [lines[1], lines[0]]):
        failure = verify_lines(damaged, keyring)
        assert failure is not None
        assert (failure.check, failure.line) == (3, 2)


def test_check_4_is_run() -> None:
    """Two vectors share their genesis `seq` and differ in bytes: the second line of one
    after the first line of the other has the right `seq` and the wrong `prev`."""
    leap, heartbeat = lines_of("positive/leap-day"), lines_of("positive/heartbeat")
    assert leap[0] != heartbeat[0]
    failure = verify_lines([leap[0], heartbeat[1]], keyring_for("positive/heartbeat"))
    assert failure is not None
    assert (failure.check, failure.line) == (4, 2)


def test_check_4_holds_the_first_line_to_the_genesis_rule() -> None:
    """The `zero-prev-seq-3` vector's last line alone: a zero-hash `prev` away from seq 0
    fails even with no line before it."""
    lines = lines_of("negative/zero-prev-seq-3")
    failure = verify_lines(lines[-1:], keyring_for("negative/zero-prev-seq-3"))
    assert failure is not None
    assert (failure.check, failure.line) == (4, 1)


def test_check_5_is_run_on_every_line_and_on_succession() -> None:
    """The rotation vector under the shared keyring, which has no window ending at the
    rotation and no second key: check 5. Its last line alone, signed by a key that keyring
    does not list: check 5 on the only line given."""
    lines = lines_of("positive/rotation")
    shared = load_keyring(VECTORS / "keyring.json")
    failure = verify_lines(lines, shared)
    assert failure is not None
    assert (failure.check, failure.line) == (5, 3)
    failure = verify_lines(lines[-1:], shared)
    assert failure is not None
    assert (failure.check, failure.line, failure.message) == (5, 1, "kid is not in the keyring")


def test_checks_run_in_order_over_all_the_lines() -> None:
    """A check 1 failure on the last line is reported before a check 2 failure on the first."""
    lines = lines_of("positive/heartbeat")
    failure = verify_lines([b'{"v":1}', lines[1], b"not json"], keyring_for("positive/heartbeat"))
    assert failure is not None
    assert (failure.check, failure.line) == (1, 3)
