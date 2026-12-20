"""The verifier CLI on the committed vectors: checks 1–7 and 9, exits 0/2/3/4 (I3, I4 chain part).

Every input here is a file under `spec/`, or a copy of one with lines removed or bytes changed
in a temporary directory. Nothing is produced by `audittrail`, which is never imported.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from audittrail_verify import checks
from audittrail_verify.bootconfig import load_boot_config
from audittrail_verify.canonical import canonical_bytes, parse_object
from audittrail_verify.checks import verify
from audittrail_verify.cli import main
from audittrail_verify.keyring import load_keyring
from audittrail_verify.reasons import load_reasons
from audittrail_verify.schema import instant_of

VECTORS = Path(__file__).resolve().parents[3] / "spec" / "vectors"
REASONS = VECTORS.parent / "reasons.txt"
BOOT_CONFIG = VECTORS / "boot-config.txt"
NOW = "2026-10-10T00:01:00.000Z"
"""A clock inside `2 × heartbeat_s` of every vector whose `ts` follows `seq`."""


def run(
    files: list[Path],
    keyring: Path,
    capsys: pytest.CaptureFixture[str],
    now: str = NOW,
    boot_config: Path = BOOT_CONFIG,
) -> tuple[int, dict[str, Any]]:
    """Run the CLI in-process at the clock `now` and return (exit code, report)."""
    argv = ["--keyring", str(keyring), "--reasons", str(REASONS)]
    argv += ["--boot-config", str(boot_config), "--now", now]
    code = main([*argv, *map(str, files)])
    report = json.loads(capsys.readouterr().out)
    return code, report


def now_for(name: str) -> str:
    """The clock a vector is verified at: its `vector.now`, without the newline."""
    return (VECTORS / name / "vector.now").read_text(encoding="ascii").removesuffix("\n")


def vector_files(name: str) -> list[Path]:
    """The log files of a vector in seq order, and the keyring it must be verified with."""
    return sorted((VECTORS / name).glob("*.jsonl"))


def keyring_for(name: str) -> Path:
    """The vector's own keyring if it has one, else the shared one."""
    own = VECTORS / name / "keyring.json"
    return own if own.exists() else VECTORS / "keyring.json"


def boot_config_for(name: str) -> Path:
    """The vector's own boot configuration if it has one, else the shared one."""
    own = VECTORS / name / "boot-config.txt"
    return own if own.exists() else BOOT_CONFIG


EXPECT = re.compile(r"check=([1-9][0-9]?)(?: name=([a-z_]+))? exit=2\n")
CHECK_8_NAMES = {"receipt_invalid", "fork", "anchor_unmatched", "clock_bound", "anchor_gap"}


def expected(name: str) -> tuple[int, str | None]:
    """The check number in a negative vector's `vector.expect`, and the name beside it.

    A check 8 vector carries one of the five names of SPEC §5 check 8; no other vector
    carries a name. Anything else in the file fails here."""
    found = EXPECT.fullmatch((VECTORS / name / "vector.expect").read_text(encoding="ascii"))
    assert found is not None, name
    check, rule = int(found[1]), found[2]
    assert (rule in CHECK_8_NAMES) if check == 8 else (rule is None), name
    return check, rule


def expected_check(name: str) -> int:
    """The check number in a negative vector's `vector.expect`."""
    return expected(name)[0]


POSITIVE = sorted(p.name for p in (VECTORS / "positive").iterdir())
EVERY_NEGATIVE = sorted(p.name for p in (VECTORS / "negative").iterdir())
NEGATIVE = [n for n in EVERY_NEGATIVE if expected_check(f"negative/{n}") != 8]
"""The negative vectors that fail a check the verifier runs."""
CHECK_8_NEGATIVE = [n for n in EVERY_NEGATIVE if expected_check(f"negative/{n}") == 8]
"""The negative vectors that fail check 8 alone, which is not built."""


@pytest.mark.parametrize("name", POSITIVE)
def test_every_positive_vector_passes_every_check_run_with_its_hashes_and_exits_4(
    name: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """Checks 1–7 and 9 pass, the report names them, and the hashes equal vector.hash line for line.

    Each is verified at its own `vector.now`. Exit is 4, not 0, because checks 8 and 10 have
    not run (SPEC §5: 0 means all checks ran). It becomes 0 when they are implemented and
    `not_implemented` is empty.
    """
    vector = f"positive/{name}"
    code, report = run(
        vector_files(vector), keyring_for(vector), capsys, now_for(vector), boot_config_for(vector)
    )
    assert code == 4, report
    assert report["not_implemented"] == [8, 10]
    assert report["checks_passed"] == [1, 2, 3, 4, 5, 6, 7, 9]
    assert report["failures"] == []
    assert report["prefix_unverified"] is False
    want = (VECTORS / "positive" / name / "vector.hash").read_text(encoding="ascii").split()
    assert report["hashes"] == want
    assert report["records"] == len(want)


@pytest.mark.parametrize("name", NEGATIVE)
def test_every_negative_vector_fails_at_its_expected_check(
    name: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """Exit 2 and `first_failing_check` equal to vector.expect, for every negative vector."""
    vector = f"negative/{name}"
    want = expected_check(vector)
    code, report = run(vector_files(vector), keyring_for(vector), capsys, now_for(vector))
    assert want not in report["not_implemented"]
    assert code == 2, report
    assert report["first_failing_check"] == want
    assert report["failures"][0]["check"] == want
    assert report["failures"][0]["file"].endswith(".jsonl")
    assert isinstance(report["failures"][0]["line"], int)


def test_the_vectors_that_fail_check_8_alone_are_the_33_of_issue_90() -> None:
    """The split of the negative vectors is not empty on either side, and loses none.

    The two tests around this one are parametrized over the two lists; over an empty list
    either would pass having run nothing."""
    assert len(CHECK_8_NEGATIVE) == 33
    assert len(NEGATIVE) >= 45
    assert sorted(NEGATIVE + CHECK_8_NEGATIVE) == EVERY_NEGATIVE
    assert {expected(f"negative/{n}")[1] for n in CHECK_8_NEGATIVE} == CHECK_8_NAMES


@pytest.mark.parametrize("name", CHECK_8_NEGATIVE)
def test_a_vector_that_fails_check_8_alone_passes_every_check_that_runs(
    name: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """Exit 4 with checks 1–7 and 9 passed: nothing but check 8 can refuse the vector.

    Check 8 is not built, and the verifier is not given the vector's `anchors` directory, so
    this does not show the vector is refused. It shows the log beside the anchors is sound
    under the vector's own keyring and boot configuration, which is what makes its
    `vector.expect` true of check 8 and of no earlier check. When check 8 is built this test
    fails at `not_implemented` and is replaced by one that expects exit 2 and the name.
    """
    vector = f"negative/{name}"
    code, report = run(
        vector_files(vector), keyring_for(vector), capsys, now_for(vector), boot_config_for(vector)
    )
    assert code == 4, report
    assert report["not_implemented"] == [8, 10]
    assert report["checks_passed"] == [1, 2, 3, 4, 5, 6, 7, 9]
    assert report["failures"] == []


def test_a_deleted_line_is_a_seq_gap_and_an_edited_byte_breaks_the_chain_after_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """I4: drop seq 2 → check 3 at line 3; edit a byte in seq 1 → check 4 at line 3.

    The edited line is still canonical and schema-valid, so check 1 and 2 pass; check 4 then
    finds that line 3's `prev` names the original bytes. Check 5 would also fail on the
    edited line, but check 4 runs over every line first.
    """
    [src] = vector_files("positive/rotation")
    lines = src.read_bytes().split(b"\n")
    gapped = tmp_path / src.name
    gapped.write_bytes(b"\n".join(lines[:2] + lines[3:]))
    code, report = run([gapped], keyring_for("positive/rotation"), capsys)
    assert code == 2
    assert report["first_failing_check"] == 3
    assert report["failures"][0]["line"] == 3
    edited = tmp_path / "edited" / src.name
    edited.parent.mkdir()
    changed = lines[1].replace(b'"model_id":"test-model-1"', b'"model_id":"test-model-2"')
    assert changed != lines[1]
    edited.write_bytes(b"\n".join([lines[0], changed] + lines[2:]))
    code, report = run([edited], keyring_for("positive/rotation"), capsys)
    assert code == 2
    assert report["first_failing_check"] == 4
    assert report["failures"][0]["line"] == 3


def test_a_file_set_not_starting_at_seq_0_exits_4_and_never_0(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The second file of rotation-two-files alone: every line verifies, prefix is unverified.

    Run with no check listed as not implemented, so the only thing between this file set and
    exit 0 is its missing prefix. The whole set, under the same condition, exits 0.
    """
    monkeypatch.setattr(checks, "NOT_IMPLEMENTED", ())
    files = vector_files("positive/rotation-two-files")
    assert len(files) == 2
    code, report = run(files[1:], keyring_for("positive/rotation-two-files"), capsys)
    assert report["not_implemented"] == []
    assert report["prefix_unverified"] is True
    assert report["failures"] == []
    assert code == 4
    code, report = run(files, keyring_for("positive/rotation-two-files"), capsys)
    assert report["prefix_unverified"] is False
    assert code == 0


def without_first_lines(tmp_path: Path, vector: str, drop: int, split_after: int) -> list[Path]:
    """Two files holding a single-file vector's lines from index `drop` on, cut in two.

    Lines are removed and moved between files; no byte of any line changes, so every
    signature and every `prev` still holds. Does not rename for seq; the verifier takes the
    order it is given.
    """
    [src] = vector_files(vector)
    lines = src.read_bytes().removesuffix(b"\n").split(b"\n")[drop:]
    first, second = tmp_path / "first.jsonl", tmp_path / "second.jsonl"
    first.write_bytes(b"\n".join(lines[:split_after]) + b"\n")
    second.write_bytes(b"\n".join(lines[split_after:]) + b"\n")
    return [first, second]


@pytest.mark.parametrize(
    ("vector", "drop", "first_type"),
    [("positive/rotation", 1, "decision"), ("positive/restart", 2, "boot")],
    ids=["starts-at-seq-1", "starts-at-a-restart-boot"],
)
def test_a_missing_prefix_is_exit_4_however_the_rest_is_shaped(
    vector: str,
    drop: int,
    first_type: str,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Several records in two files, starting at seq 1 or at a later boot: still unverified.

    The rule is about the first record's `seq` and nothing else: not how many files or
    records follow, not how far from 0 it is, and not whether the first record is a boot.
    """
    monkeypatch.setattr(checks, "NOT_IMPLEMENTED", ())
    files = without_first_lines(tmp_path, vector, drop, split_after=1)
    first = parse_object(files[0].read_bytes().removesuffix(b"\n"))
    assert (first["seq"], first["type"]) == (drop, first_type)
    code, report = run(files, keyring_for(vector), capsys)
    assert report["failures"] == []
    assert report["records"] >= 2
    assert report["prefix_unverified"] is True
    assert code == 4


def test_the_chain_and_the_succession_hold_across_a_file_boundary(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The first record of a second file is compared with the last record of the first.

    rotation-two-files rotates exactly at the boundary: the first file ends with the
    rotation record at seq 2 and the second starts with seq 3 under the new key. Editing a
    byte of the first file's last line is check 4 at line 1 of the second file. A keyring
    whose new key starts one seq early is check 5 at the same line, which is the fourth
    record of the set.
    """
    files = vector_files("positive/rotation-two-files")
    lines = files[0].read_bytes().split(b"\n")
    changed = lines[2].replace(b'"model_id":"test-model-1"', b'"model_id":"test-model-2"')
    assert changed != lines[2] and lines[3] == b""
    edited = tmp_path / files[0].name
    edited.write_bytes(b"\n".join([*lines[:2], changed, b""]))
    code, report = run([edited, files[1]], keyring_for("positive/rotation-two-files"), capsys)
    assert (code, report["first_failing_check"]) == (2, 4)
    assert (report["failures"][0]["file"], report["failures"][0]["line"]) == (str(files[1]), 1)
    code, report = run(files, overlapping_keyring(tmp_path), capsys)
    assert (code, report["first_failing_check"]) == (2, 5)
    assert (report["failures"][0]["file"], report["failures"][0]["line"]) == (str(files[1]), 1)
    assert "does not start right after the rotation" in report["failures"][0]["message"]


def overlapping_keyring(tmp_path: Path) -> Path:
    """The rotation vectors' keyring with gate-test-2's window starting at 2, not 3.

    Both rotation vectors carry the same keyring. Every record of either stays inside its
    key's window under this one; only the succession rule is broken.
    """
    ring = parse_object(keyring_for("positive/rotation").read_bytes().removesuffix(b"\n"))
    assert [k["valid_from_seq"] for k in ring["keys"]] == [0, 3, 0]
    ring["keys"][1]["valid_from_seq"] = 2
    path = tmp_path / "overlapping-keyring.json"
    path.write_bytes(canonical_bytes(ring) + b"\n")
    return path


def test_an_edited_first_line_breaks_the_chain_at_the_second(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Check 4 compares every record with the one before it, from the second record on.

    One byte of the genesis line changes; it stays canonical and schema-valid. Line 2's
    `prev` still names the original bytes, so check 4 fails there, before check 5 gets to
    the edited line's signature.
    """
    [src] = vector_files("positive/decision-approve")
    lines = src.read_bytes().split(b"\n")
    changed = lines[0].replace(b'"model_id":"test-model-1"', b'"model_id":"test-model-2"')
    assert changed != lines[0]
    edited = tmp_path / src.name
    edited.write_bytes(b"\n".join([changed, *lines[1:]]))
    code, report = run([edited], VECTORS / "keyring.json", capsys)
    assert code == 2
    assert report["first_failing_check"] == 4
    assert report["failures"][0]["line"] == 2


def test_a_new_key_whose_window_overlaps_the_rotation_fails_check_5(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The succession rule runs on real files, from the second record on.

    The log is the rotation vector from its rotation record: seq 2 signed by gate-test-1,
    then seq 3 signed by gate-test-2. Every signature verifies. Under the vector's keyring
    the set passes; under one where gate-test-2's window starts at 2, not 3, each record is
    still inside its key's window, and only the rule that a new key starts right after the
    rotation refuses the second line.
    """
    [src] = vector_files("positive/rotation")
    lines = src.read_bytes().split(b"\n")
    tail = tmp_path / "test.0000000000000002.jsonl"
    tail.write_bytes(b"\n".join(lines[2:]))
    code, report = run([tail], keyring_for("positive/rotation"), capsys)
    assert code == 4, report
    assert report["failures"] == []
    code, report = run([tail], overlapping_keyring(tmp_path), capsys)
    assert code == 2, report
    assert report["first_failing_check"] == 5
    assert report["failures"][0]["line"] == 2
    assert "does not start right after the rotation" in report["failures"][0]["message"]


def test_every_vector_the_manifest_lists_is_on_disk_unchanged() -> None:
    """A vector file that is deleted or edited, or a vector directory that is added, fails here.

    The tests above take their cases from a directory listing, so a missing vector would
    otherwise remove its own test and leave the suite green. `spec/vectors.sha256` is the
    generator's list: every file it names must exist with that hash, and the vector
    directories on disk must be the ones it names. Does not look at files the manifest does
    not name (an editor's or the desktop's stray file is not a vector), and does not notice
    a directory removed together with its manifest lines; the generator's own count does.
    """
    manifest = (VECTORS.parent / "vectors.sha256").read_text(encoding="ascii").splitlines()
    listed = {name: digest for digest, name in (line.split("  ", 1) for line in manifest)}
    assert len(listed) == len(manifest) > 0
    for name, digest in listed.items():
        path = VECTORS.parent / name
        assert path.is_file(), name
        assert hashlib.sha256(path.read_bytes()).hexdigest() == digest, name
    for kind in ("positive", "negative"):
        on_disk = {p.name for p in (VECTORS / kind).iterdir() if p.is_dir()}
        named = {n.split("/")[2] for n in listed if n.startswith(f"vectors/{kind}/")}
        assert on_disk == named, kind


def test_files_out_of_order_or_repeated_are_a_seq_failure(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The verifier takes the order it is given and does not sort or deduplicate."""
    files = vector_files("positive/rotation-two-files")
    code, report = run(files[::-1], keyring_for("positive/rotation-two-files"), capsys)
    assert code == 2
    assert report["prefix_unverified"] is True
    assert report["first_failing_check"] == 3
    code, report = run(files + files[1:], keyring_for("positive/rotation-two-files"), capsys)
    assert code == 2
    assert report["first_failing_check"] == 3


def test_a_failure_wins_over_an_unverified_prefix(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Exit 2, not 4, when a later file both lacks its prefix and has a bad signature."""
    [first, second] = vector_files("positive/rotation-two-files")
    data = second.read_bytes()
    bad = tmp_path / second.name
    bad.write_bytes(data.replace(b'"kid":"gate-test-2"', b'"kid":"gate-test-1"', 1))
    code, report = run([bad], keyring_for("positive/rotation-two-files"), capsys)
    assert code == 2
    assert report["prefix_unverified"] is True
    assert report["first_failing_check"] == 5


def test_rotation_record_whose_keyring_does_not_agree_fails_check_5(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The rotation vector under the shared keyring, where gate-test-1 is never retired."""
    code, report = run(vector_files("positive/rotation"), VECTORS / "keyring.json", capsys)
    assert code == 2
    assert report["first_failing_check"] == 5
    assert report["failures"][0]["line"] == 3


GENESIS_LOG = "spec/vectors/positive/genesis-boot/test.0000000000000000.jsonl"
GOOD = ["--keyring", "spec/vectors/keyring.json", "--reasons", "spec/reasons.txt"]
GOOD += ["--boot-config", "spec/vectors/boot-config.txt", "--now", NOW]
WITHOUT_BOOT_CONFIG = [*GOOD[:4], "--now", NOW]
BAD_INVOCATIONS: dict[str, tuple[list[str], str]] = {
    "nothing": ([], "usage"),
    "keyring-without-a-value": (["--keyring"], "usage"),
    "no-log-file": (GOOD, "usage"),
    "no-keyring": ([*GOOD[2:], GENESIS_LOG], "usage"),
    "no-reasons": ([*GOOD[:2], *GOOD[4:], GENESIS_LOG], "usage"),
    "no-boot-config": ([*WITHOUT_BOOT_CONFIG, GENESIS_LOG], "usage"),
    "option-from-a-later-check": ([*GOOD, "--anchors", "spec/vectors", GENESIS_LOG], "usage"),
    "keyring-missing": (
        ["--keyring", "/nonexistent/keyring.json", *GOOD[2:], GENESIS_LOG],
        "FileNotFoundError",
    ),
    "reasons-missing": (
        [*GOOD[:2], "--reasons", "/nonexistent.txt", *GOOD[4:], GENESIS_LOG],
        "FileNotFoundError",
    ),
    "boot-config-missing": (
        [*WITHOUT_BOOT_CONFIG, "--boot-config", "/nonexistent.txt", GENESIS_LOG],
        "FileNotFoundError",
    ),
    "boot-config-is-not-a-boot-config": (
        [*WITHOUT_BOOT_CONFIG, "--boot-config", "spec/reasons.txt", GENESIS_LOG],
        "BadBootConfig",
    ),
    "log-missing": ([*GOOD, "/nonexistent.jsonl"], "FileNotFoundError"),
    "log-is-a-directory": ([*GOOD, "spec/vectors/positive/genesis-boot"], "IsADirectoryError"),
    "keyring-is-not-a-keyring": (
        ["--keyring", "spec/reasons.txt", *GOOD[2:], GENESIS_LOG],
        "BadKeyring",
    ),
    "reasons-is-not-a-reasons-file": (
        [*GOOD[:2], "--reasons", "spec/vectors/keyring.json", *GOOD[4:], GENESIS_LOG],
        "BadReasons",
    ),
}


@pytest.mark.parametrize(("argv", "error"), BAD_INVOCATIONS.values(), ids=BAD_INVOCATIONS.keys())
def test_bad_invocations_exit_3(
    argv: list[str], error: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """Each bad invocation is exit 3 for its own reason, named in the report's `error`.

    Every case that is not about a missing option gives all the others, so it reaches the
    code it is about: a missing keyring is a `FileNotFoundError`, not a usage error for a
    missing `--reasons`. The same arguments with nothing wrong exit 4.
    """
    root = VECTORS.parents[1]
    resolve = [str(root / a) if a.startswith("spec/") else a for a in [*GOOD, GENESIS_LOG]]
    assert main(resolve) == 4
    capsys.readouterr()
    assert main([str(root / a) if a.startswith("spec/") else a for a in argv]) == 3
    report = json.loads(capsys.readouterr().out)
    assert report["exit"] == 3
    assert error in report["error"], report


def test_an_empty_file_and_a_missing_trailing_newline_fail_check_1(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """An empty log and a torn last line are not records (check 1), not errors (exit 3)."""
    empty = tmp_path / "test.0000000000000000.jsonl"
    empty.write_bytes(b"")
    code, report = run([empty], VECTORS / "keyring.json", capsys)
    assert code == 2
    assert report["first_failing_check"] == 1
    [src] = vector_files("positive/decision-approve")
    torn = tmp_path / "torn" / src.name
    torn.parent.mkdir()
    torn.write_bytes(src.read_bytes()[:-1])
    code, report = run([torn], VECTORS / "keyring.json", capsys)
    assert code == 2
    assert report["first_failing_check"] == 1
    assert report["failures"][0]["line"] == 2


def test_the_installed_command_runs_as_a_subprocess() -> None:
    """`python -m audittrail_verify` exits 4 on a positive vector and 2 on a negative one."""
    files = vector_files("positive/decision-approve")
    cmd = [sys.executable, "-m", "audittrail_verify", "--keyring", str(VECTORS / "keyring.json")]
    cmd += ["--reasons", str(REASONS), "--boot-config", str(BOOT_CONFIG), "--now", NOW]
    done = subprocess.run([*cmd, *map(str, files)], capture_output=True, check=False)  # noqa: S603
    assert done.returncode == 4, done.stderr
    assert json.loads(done.stdout)["exit"] == 4
    files = vector_files("negative/zero-prev-seq-3")
    done = subprocess.run([*cmd, *map(str, files)], capture_output=True, check=False)  # noqa: S603
    assert done.returncode == 2
    assert json.loads(done.stdout)["first_failing_check"] == 4


def test_checks_1_to_5_passing_with_a_check_not_run_exits_4_and_never_0(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SPEC §5: 0 means every check ran and passed; a skipped check with nothing failed is 4.

    Pinned on both sides: with checks listed under `not_implemented` the exit is 4, and only
    with none listed is it 0, so neither "always 0" nor "always 4" passes.
    """
    files = vector_files("positive/decision-approve")
    keyring = load_keyring(VECTORS / "keyring.json")
    rest = (load_reasons(REASONS), load_boot_config(BOOT_CONFIG), instant_of(NOW))
    report = verify(files, keyring, *rest)
    assert report["failures"] == []
    assert report["prefix_unverified"] is False
    assert report["not_implemented"] != []
    assert report["exit"] == 4
    for skipped in [(8,), (10,), (8, 10)]:
        monkeypatch.setattr(checks, "NOT_IMPLEMENTED", skipped)
        assert verify(files, keyring, *rest)["exit"] == 4, skipped
    monkeypatch.setattr(checks, "NOT_IMPLEMENTED", ())
    report = verify(files, keyring, *rest)
    assert report["not_implemented"] == []
    assert report["exit"] == 0


def _keyring_line() -> bytes:
    """The committed vector keyring's one line, without its newline."""
    return (VECTORS / "keyring.json").read_bytes().removesuffix(b"\n")


@pytest.mark.parametrize(
    "edit",
    [
        lambda line: line + b" \n",
        lambda line: line.replace(b'"v":1}', b'"v":2}') + b"\n",
        lambda line: line.replace(b'"role":"gate"', b'"role":"king"', 1) + b"\n",
        lambda line: line.replace(b'"alg":"ed25519"', b'"alg":"rsa"', 1) + b"\n",
        lambda line: b"{}\n",
        lambda line: b"",
    ],
    ids=["not-canonical", "version-2", "unknown-role", "unknown-alg", "empty-object", "empty-file"],
)
@pytest.mark.parametrize(
    "log",
    [
        "positive/genesis-boot/test.0000000000000000.jsonl",
        "negative/float-0.5/test.0000000000000000.jsonl",
    ],
)
def test_a_keyring_that_breaks_its_format_is_exit_3_whatever_the_log_holds(
    edit: Any, log: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """SPEC §5 (issue #30): a bad keyring is the verifier's configuration failing, so the exit
    is 3 and never 2, for a sound log and for one that would fail a check alike. The report
    names the keyring error and judges no line."""
    keyring = tmp_path / "keyring.json"
    keyring.write_bytes(edit(_keyring_line()))
    code, report = run([VECTORS / log], keyring, capsys)
    assert (code, report["exit"]) == (3, 3)
    assert report["error"].startswith("BadKeyring: ")
    assert "failures" not in report and "first_failing_check" not in report
