"""SPEC §5 check 7 (I5): the boot configuration, gaps, downtime, `since_hb`, staleness, `--now`.

The vectors prove each rule end to end on signed logs. The function-level tests take a
committed vector's records, change a field in the dict, and call `_check_7_heartbeats`
directly, since an edited line no longer verifies and would stop at check 5. Also here: the
real-instant rule for `ts` (issue #55), which check 7 relies on to subtract two of them.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from audittrail_verify import cli
from audittrail_verify.bootconfig import BadBootConfig, BootConfig, parse_boot_config
from audittrail_verify.canonical import parse_canonical
from audittrail_verify.checks import Line, _check_7_heartbeats
from audittrail_verify.cli import main
from audittrail_verify.schema import STRING_RULES, NotRecord, check_record, instant_of

VECTORS = Path(__file__).resolve().parents[3] / "spec" / "vectors"
REASONS = VECTORS.parent / "reasons.txt"
BOOT_CONFIG = VECTORS / "boot-config.txt"
CONFIG_LINE = b"heartbeat_s=60;anchor_max_s=900;anchor_every=1000;truncated_bytes=0"
CONFIG = parse_boot_config(CONFIG_LINE + b"\n")
LIMIT = timedelta(seconds=120)
MS = timedelta(milliseconds=1)
US = timedelta(microseconds=1)
WRONG_COUNT = "since_hb is not the decisions since the last heartbeat or boot record"
WRONG_HASH = "boot record does not hash the given boot configuration"
WRONG_TRUNCATED_HASH = (
    "truncated boot record does not hash the configuration with a count it may carry"
)


def records_of(name: str) -> list[dict[str, Any]]:
    """The parsed records of a single-file vector, read with the strict parser."""
    [log] = sorted((VECTORS / name).glob("*.jsonl"))
    return [parse_canonical(line) for line in log.read_bytes().removesuffix(b"\n").split(b"\n")]


def now_for(name: str) -> str:
    """The clock a vector is verified at: its `vector.now`, without the newline."""
    return (VECTORS / name / "vector.now").read_text(encoding="ascii").removesuffix("\n")


def check_7(
    records: list[dict[str, Any]], now: datetime, config: BootConfig = CONFIG
) -> tuple[tuple[int, str] | None, list[dict[str, Any]]]:
    """Run check 7 alone over records; return ((line, message) or None, findings)."""
    lines = [Line("a.jsonl", n, b"") for n in range(1, len(records) + 1)]
    failure, findings = _check_7_heartbeats(lines, records, config, now)
    if failure is None:
        return None, findings
    assert (failure.check, failure.file) == (7, "a.jsonl")
    return (failure.line, failure.message), findings


def at(record: dict[str, Any], plus: timedelta = timedelta(0)) -> datetime:
    """The instant of a record's `ts`, moved by `plus`."""
    return instant_of(record["ts"]) + plus


def ts_of(when: datetime) -> str:
    """An instant in the §3.1 `ts` form. Drops anything below a millisecond."""
    return f"{when.year:04d}-{when:%m-%dT%H:%M:%S}.{when.microsecond // 1000:03d}Z"


def run(
    vector: str, capsys: pytest.CaptureFixture[str], *extra: str, boot_config: Path = BOOT_CONFIG
) -> tuple[int, dict[str, Any]]:
    """Run the CLI on a single-file vector with `extra` arguments; return (exit, report)."""
    [log] = sorted((VECTORS / vector).glob("*.jsonl"))
    argv = ["--keyring", str(VECTORS / "keyring.json"), "--reasons", str(REASONS)]
    code = main([*argv, "--boot-config", str(boot_config), *extra, str(log)])
    return code, json.loads(capsys.readouterr().out)


# --- the vectors, end to end ---------------------------------------------------


@pytest.mark.parametrize(
    ("vector", "line", "message"),
    [
        ("boot-config-mismatch", 1, WRONG_HASH),
        ("heartbeat-gap", 3, "more than 2 x heartbeat_s after the record before it"),
        ("stale", 3, "stale: the last record is more than 2 x heartbeat_s before now"),
        ("since-hb-too-high", 3, WRONG_COUNT),
        ("since-hb-too-low", 3, WRONG_COUNT),
        ("since-hb-counts-before-boot", 5, WRONG_COUNT),
        ("boot-truncated-count-zero", 3, WRONG_TRUNCATED_HASH),
        ("boot-truncated-over-limit", 3, WRONG_TRUNCATED_HASH),
        ("boot-count-not-zero", 3, WRONG_HASH),
    ],
)
def test_each_check_7_vector_fails_for_its_own_reason_on_its_own_line(
    vector: str, line: int, message: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """Exit 2 at check 7 with checks 1–6 passed; the failure names the rule and the line."""
    name = f"negative/{vector}"
    code, report = run(name, capsys, "--now", now_for(name))
    assert code == 2
    assert report["first_failing_check"] == 7
    assert report["checks_passed"] == [1, 2, 3, 4, 5, 6]
    assert (report["failures"][0]["line"], report["failures"][0]["message"]) == (line, message)


def test_the_stale_vector_is_sound_one_millisecond_earlier(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Only its `vector.now` fails it: at the limit exactly, the same log passes check 7."""
    last = records_of("negative/stale")[-1]
    assert instant_of(now_for("negative/stale")) == at(last, LIMIT + MS)
    code, report = run("negative/stale", capsys, "--now", ts_of(at(last, LIMIT)))
    assert code == 4
    assert report["first_failing_check"] is None


def test_the_downtime_vector_passes_and_reports_the_gap_as_a_finding(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A gap over the limit that ends at a boot record: no failure, one named finding (#47)."""
    code, report = run("positive/downtime", capsys, "--now", now_for("positive/downtime"))
    assert code == 4
    assert report["failures"] == []
    assert report["findings"] == [
        {"kind": "downtime", "seq_before": 1, "seq_boot": 2, "duration_ms": 3_601_000}
    ]


def test_a_vector_with_no_long_gap_reports_no_finding(capsys: pytest.CaptureFixture[str]) -> None:
    """The restart vector's boot record follows one second after: nothing to report."""
    code, report = run("positive/restart", capsys, "--now", now_for("positive/restart"))
    assert code == 4
    assert report["findings"] == []


# --- the boot configuration -------------------------------------------------------


def test_the_committed_boot_configuration_is_the_line_every_vector_boot_hashes() -> None:
    """`boot-config.txt` parses to the hash in the genesis vector's `oracle_ref`, and to 60."""
    config = parse_boot_config(BOOT_CONFIG.read_bytes())
    assert BOOT_CONFIG.read_bytes() == CONFIG_LINE + b"\n"
    assert config == CONFIG
    assert records_of("positive/genesis-boot")[0]["oracle_ref"] == config.line_hash


@pytest.mark.parametrize(
    "data",
    [
        b"",
        CONFIG_LINE,
        CONFIG_LINE + b"\n\n",
        CONFIG_LINE + b"\n" + CONFIG_LINE + b"\n",
        b" " + CONFIG_LINE + b"\n",
        CONFIG_LINE + b" \n",
        CONFIG_LINE + b"\r\n",
        b"# comment\n" + CONFIG_LINE + b"\n",
        CONFIG_LINE.replace(b"heartbeat_s=60", b"heartbeat_s=0") + b"\n",
        CONFIG_LINE.replace(b"heartbeat_s=60", b"heartbeat_s=060") + b"\n",
        CONFIG_LINE.replace(b"heartbeat_s=60", b"heartbeat_s=+60") + b"\n",
        CONFIG_LINE.replace(b"heartbeat_s=60", b"heartbeat_s=-60") + b"\n",
        CONFIG_LINE.replace(b"heartbeat_s=60", b"heartbeat_s=6e1") + b"\n",
        CONFIG_LINE.replace(b"heartbeat_s=60", b"heartbeat_s=") + b"\n",
        CONFIG_LINE.replace(b"heartbeat_s=60", b"heartbeat_s=" + str(2**53).encode()) + b"\n",
        CONFIG_LINE.replace(b"anchor_max_s=900", b"anchor_max_s=0") + b"\n",
        CONFIG_LINE.replace(b"anchor_every=1000", b"anchor_every=0") + b"\n",
        CONFIG_LINE.replace(b"truncated_bytes=0", b"truncated_bytes=00") + b"\n",
        CONFIG_LINE.replace(b"truncated_bytes=0", b"truncated_bytes=1") + b"\n",
        CONFIG_LINE.replace(b"truncated_bytes=0", b"truncated_bytes=1398") + b"\n",
        CONFIG_LINE.replace(b"truncated_bytes=0", b"truncated_bytes=") + b"\n",
        CONFIG_LINE.replace(b"truncated_bytes=0", b"truncated_bytes=" + str(2**53).encode())
        + b"\n",
        CONFIG_LINE.replace(b";", b"; ") + b"\n",
        CONFIG_LINE.replace(b";truncated_bytes=0", b"") + b"\n",
        b"anchor_max_s=900;heartbeat_s=60;anchor_every=1000;truncated_bytes=0\n",
        CONFIG_LINE.replace(b"heartbeat_s", b"HEARTBEAT_S") + b"\n",
        CONFIG_LINE.replace(b"60", "६०".encode()) + b"\n",
        CONFIG_LINE + b";extra=1\n",
    ],
)
def test_a_boot_configuration_that_is_not_exactly_the_line_is_refused(data: bytes) -> None:
    """One line, its four names in order, plain decimal cadences in range, a count of 0
    (issue #82), one newline."""
    with pytest.raises(BadBootConfig):
        parse_boot_config(data)


def test_a_boot_configuration_given_as_text_is_refused() -> None:
    """`str` is not bytes: nothing is encoded on the caller's behalf."""
    with pytest.raises(BadBootConfig):
        parse_boot_config((CONFIG_LINE + b"\n").decode("ascii"))  # type: ignore[arg-type]


def test_the_largest_numbers_a_boot_configuration_may_hold_are_accepted() -> None:
    """2^53 − 1 for each cadence; `heartbeat_s` is the first number."""
    top = str(2**53 - 1)
    line = f"heartbeat_s=7;anchor_max_s={top};anchor_every={top};truncated_bytes=0\n"
    assert parse_boot_config(line.encode("ascii")).heartbeat_s == 7
    line = f"heartbeat_s={top};anchor_max_s=1;anchor_every=1;truncated_bytes=0\n"
    config = parse_boot_config(line.encode("ascii"))
    assert config.heartbeat_s == 2**53 - 1
    assert config.line_hash == "sha256:" + hashlib.sha256(line.encode("ascii")[:-1]).hexdigest()


def test_a_log_under_another_boot_configuration_is_exit_2_at_its_boot_record(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A well-formed line the log was not written under judges the log: exit 2, not 3."""
    other = tmp_path / "boot-config.txt"
    other.write_bytes(CONFIG_LINE.replace(b"heartbeat_s=60", b"heartbeat_s=61") + b"\n")
    args = ("--now", now_for("positive/restart"))
    assert run("positive/restart", capsys, *args)[0] == 4
    code, report = run("positive/restart", capsys, *args, boot_config=other)
    assert code == 2
    assert report["first_failing_check"] == 7
    assert report["failures"][0]["line"] == 1


def test_the_mismatch_vector_is_sound_under_the_configuration_it_hashes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Its boot record hashes the 30-second line: given that line, nothing fails."""
    other = tmp_path / "boot-config.txt"
    other.write_bytes(CONFIG_LINE.replace(b"heartbeat_s=60", b"heartbeat_s=30") + b"\n")
    name = "negative/boot-config-mismatch"
    code, report = run(name, capsys, "--now", "2026-10-10T00:01:00.000Z", boot_config=other)
    assert code == 4
    assert report["first_failing_check"] is None


def test_every_boot_record_is_held_to_the_configuration_not_only_the_first() -> None:
    """The second boot record of the restart vector with another hash fails on its own line."""
    records = records_of("positive/restart")
    now = at(records[-1])
    assert check_7(records, now) == (None, [])
    assert [r["type"] for r in records] == ["boot", "decision", "boot", "decision"]
    records[2] = {**records[2], "oracle_ref": "sha256:" + "a" * 64}
    assert check_7(records, now)[0] == (
        3,
        "boot record does not hash the given boot configuration",
    )


def test_only_a_boot_record_is_held_to_the_configuration_hash() -> None:
    """A decision's `oracle_ref` is the oracle's answer and is never compared with the line."""
    records = records_of("positive/decision-approve")
    assert records[1]["type"] == "decision" and records[1]["oracle_ref"] != CONFIG.line_hash
    assert check_7(records, at(records[-1])) == (None, [])


# --- gaps ---------------------------------------------------------------------


def test_the_gap_limit_is_twice_heartbeat_s_to_the_millisecond() -> None:
    """Exactly 120 s after the record before is allowed; one millisecond more is not."""
    genesis, decision = records_of("positive/decision-approve")
    late = {**decision, "ts": ts_of(at(genesis, LIMIT))}
    assert check_7([genesis, late], at(late)) == (None, [])
    later = {**decision, "ts": ts_of(at(genesis, LIMIT + MS))}
    assert check_7([genesis, later], at(later))[0] == (
        2,
        "more than 2 x heartbeat_s after the record before it",
    )


def test_the_gap_limit_follows_the_configuration_given() -> None:
    """Under `heartbeat_s=30` the limit is 60 s: the same two records now fail."""
    genesis, decision = records_of("positive/decision-approve")
    half = BootConfig(genesis["oracle_ref"], 30, frozenset())
    on_limit = {**decision, "ts": ts_of(at(genesis, timedelta(seconds=60)))}
    assert check_7([genesis, on_limit], at(on_limit), half) == (None, [])
    over = {**decision, "ts": ts_of(at(genesis, timedelta(seconds=60) + MS))}
    assert check_7([genesis, over], at(over), half)[0] is not None
    assert check_7([genesis, over], at(over)) == (None, [])


@pytest.mark.parametrize("record_type", ["decision", "heartbeat", "anchor", "rotation"])
def test_a_long_gap_fails_at_every_record_type_but_boot(record_type: str) -> None:
    """A heartbeat after the gap does not excuse it: it is the record that came too late."""
    genesis, decision = records_of("positive/decision-approve")
    late = {**decision, "type": record_type, "ts": ts_of(at(genesis, LIMIT + MS))}
    assert check_7([genesis, late], at(late))[0] == (
        2,
        "more than 2 x heartbeat_s after the record before it",
    )


def test_every_pair_is_measured_not_only_the_first_or_the_last() -> None:
    """A long gap between the second and third of four records fails on the third."""
    records = records_of("positive/rotation")
    assert len(records) == 4
    shifted = [
        {**r, "ts": ts_of(at(r, LIMIT + MS if i >= 2 else timedelta(0)))}
        for i, r in enumerate(records)
    ]
    assert check_7(shifted, at(shifted[-1]))[0] == (
        3,
        "more than 2 x heartbeat_s after the record before it",
    )


def test_a_gap_ending_at_a_boot_record_is_a_finding_whatever_its_length() -> None:
    """One millisecond over the limit is reported; the limit exactly is not worth reporting."""
    records = records_of("positive/restart")
    before, boot = records[1], records[2]

    def moved(gap: timedelta) -> list[dict[str, Any]]:
        """The restart vector with its second boot and all after it `gap` after record 1."""
        shift = at(before, gap) - at(boot)
        return [*records[:2], *({**r, "ts": ts_of(at(r, shift))} for r in records[2:])]

    on_limit = moved(LIMIT)
    assert check_7(on_limit, at(on_limit[-1])) == (None, [])
    over = moved(LIMIT + MS)
    assert check_7(over, at(over[-1])) == (
        None,
        [{"kind": "downtime", "seq_before": 1, "seq_boot": 2, "duration_ms": 120_001}],
    )


def test_downtime_does_not_excuse_a_boot_record_under_another_configuration() -> None:
    """A late boot record with the wrong hash fails; the gap before it is not reported first."""
    records = records_of("positive/downtime")
    records[2] = {**records[2], "oracle_ref": "sha256:" + "b" * 64}
    assert check_7(records, at(records[-1])) == (
        (3, "boot record does not hash the given boot configuration"),
        [],
    )


def test_findings_before_a_failure_are_still_reported() -> None:
    """Downtime, then a long gap inside the second boot: the failure and the earlier finding."""
    records = records_of("positive/downtime")
    records[3] = {**records[3], "ts": ts_of(at(records[2], LIMIT + MS))}
    failure, findings = check_7(records, at(records[-1]))
    assert failure == (4, "more than 2 x heartbeat_s after the record before it")
    assert [f["seq_boot"] for f in findings] == [2]


def test_a_stale_log_keeps_its_downtime_finding_and_names_the_clock(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The downtime vector verified an hour late: exit 2 as stale, the finding still listed.

    The report of a failing run carries `findings`, `clock` and `now` like any other.
    """
    late = "2026-10-10T02:00:00.000Z"
    code, report = run("positive/downtime", capsys, "--now", late)
    assert code == 2
    assert report["failures"][0]["message"].startswith("stale:")
    assert [f["kind"] for f in report["findings"]] == ["downtime"]
    assert (report["clock"], report["now"]) == ("now", late)


def test_every_downtime_is_listed_in_order() -> None:
    """Two restarts after two long gaps: two findings, the earlier first."""
    first = records_of("positive/downtime")
    shift = at(first[-1], timedelta(hours=2)) - at(first[2])
    second = [{**r, "seq": r["seq"] + 2, "ts": ts_of(at(r, shift))} for r in first[2:]]
    failure, findings = check_7([*first, *second], at(second[-1]))
    assert failure is None
    assert [(f["seq_before"], f["seq_boot"]) for f in findings] == [(1, 2), (3, 4)]
    assert [f["duration_ms"] for f in findings] == [3_601_000, 7_200_000]


def test_a_boot_record_under_another_configuration_keeps_the_findings_before_it() -> None:
    """Downtime, then a later boot record with the wrong hash: that failure and the finding."""
    records = records_of("positive/downtime")
    again = {**records[2], "seq": 4, "ts": records[3]["ts"], "oracle_ref": "sha256:" + "c" * 64}
    failure, findings = check_7([*records, again], at(again))
    assert failure == (5, "boot record does not hash the given boot configuration")
    assert [f["seq_boot"] for f in findings] == [2]


def test_a_late_boot_record_is_downtime_whatever_its_boot_id() -> None:
    """The exception is for the record's type: a boot record that repeats the old id still counts.

    Check 6 is what judges `boot` ids; check 7 reads only `type`.
    """
    records = records_of("positive/downtime")
    same_id = [*records[:2], {**records[2], "boot": records[1]["boot"]}, records[3]]
    failure, findings = check_7(same_id, at(same_id[-1]))
    assert failure is None
    assert len(findings) == 1


def test_a_gap_across_a_file_boundary_is_measured_like_any_other() -> None:
    """The first record of a second file, late: it fails, and the failure names that file."""
    genesis, decision = records_of("positive/decision-approve")
    late = {**decision, "ts": ts_of(at(genesis, LIMIT + MS))}
    lines = [Line("a.jsonl", 1, b""), Line("b.jsonl", 1, b"")]
    failure, _ = _check_7_heartbeats(lines, [genesis, late], CONFIG, at(late))
    assert failure is not None
    assert (failure.check, failure.file, failure.line) == (7, "b.jsonl", 1)


def test_a_file_set_with_no_boot_record_passes_check_7_and_is_exit_4(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """No boot record, so no hash was compared: the report says the prefix is unverified.

    The second file of the two-file rotation vector alone. Check 7 has nothing to hold the
    configuration to, and the run cannot be exit 0 (SPEC §5, check 7).
    """
    log = sorted((VECTORS / "positive" / "rotation-two-files").glob("*.jsonl"))[1]
    argv = ["--keyring", str(VECTORS / "positive" / "rotation-two-files" / "keyring.json")]
    argv += ["--reasons", str(REASONS), "--boot-config", str(BOOT_CONFIG)]
    code = main([*argv, "--now", "2026-10-10T00:01:00.000Z", str(log)])
    report = json.loads(capsys.readouterr().out)
    assert (code, report["prefix_unverified"]) == (4, True)
    assert 7 in report["checks_passed"]
    assert report["exit"] != 0


@pytest.mark.parametrize(
    ("vector", "check"),
    [("ts-decreases", 6), ("heartbeat-gap", 7), ("stale", 7), ("unknown-reason", 9)],
)
def test_the_checks_run_in_spec_order_around_check_7(
    vector: str, check: int, capsys: pytest.CaptureFixture[str]
) -> None:
    """Each vector verified a day late is stale as well: check 6 still wins, check 9 loses.

    At its own `vector.now` each fails only the check named; a day later every one of them
    also fails check 7, so the first failure reported shows where check 7 sits.
    """
    name = f"negative/{vector}"
    assert run(name, capsys, "--now", now_for(name))[1]["first_failing_check"] == check
    code, report = run(name, capsys, "--now", "2026-10-11T00:00:00.000Z")
    assert code == 2
    assert report["first_failing_check"] == min(check, 7)


# --- since_hb -------------------------------------------------------------------


def counted(*steps: str | int) -> list[dict[str, Any]]:
    """Records for a check 7 count test: a type name, or an int for a heartbeat's `since_hb`.

    Each is a copy of a record from the committed heartbeat vector with only its type (and
    `since_hb`) changed, all at the heartbeat's `ts` so no gap is in play. A "boot" is the
    vector's own boot record, and "reject" is the rejected decision of its own vector. Not
    a log any other check would pass.
    """
    boot, decision, heartbeat = records_of("positive/heartbeat")
    assert [boot["type"], decision["type"], heartbeat["type"]] == ["boot", "decision", "heartbeat"]
    rejection = records_of("positive/decision-reject")[1]
    assert (decision["decision"], rejection["decision"]) == ("approve", "reject")
    records = []
    for step in steps:
        if isinstance(step, int):
            records.append({**heartbeat, "since_hb": step})
        elif step == "boot":
            records.append({**boot, "ts": heartbeat["ts"]})
        elif step == "reject":
            records.append({**rejection, "ts": heartbeat["ts"]})
        else:
            records.append({**decision, "type": step, "ts": heartbeat["ts"]})
    return records


def count_failure(*steps: str | int) -> tuple[int, str] | None:
    """Check 7's failure, or None, over `counted(*steps)` verified at its last record."""
    records = counted(*steps)
    return check_7(records, at(records[-1]))[0]


@pytest.mark.parametrize(
    "vector", ["heartbeat", "heartbeat-after-restart", "heartbeat-counts", "gap-at-limit"]
)
def test_each_positive_vector_with_a_heartbeat_passes_check_7(
    vector: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """A heartbeat whose count is right, at genesis and after a restart: no failure."""
    name = f"positive/{vector}"
    code, report = run(name, capsys, "--now", now_for(name))
    assert code == 4
    assert report["failures"] == []
    assert 7 in report["checks_passed"]


def test_the_restart_vectors_differ_only_in_the_count_the_heartbeat_carries() -> None:
    """One decision each side of the second boot: 1 passes; 2 counts both and is the negative."""
    good = records_of("positive/heartbeat-after-restart")
    bad = records_of("negative/since-hb-counts-before-boot")
    shape = ["boot", "decision", "boot", "decision", "heartbeat"]
    assert [r["type"] for r in good] == shape == [r["type"] for r in bad]
    assert (good[-1]["since_hb"], bad[-1]["since_hb"]) == (1, 2)


def test_the_counts_vector_counts_a_rejection_and_starts_again_at_each_heartbeat() -> None:
    """Approve, reject, heartbeat 2, heartbeat 0, reject, heartbeat 1; any other count fails."""
    records = records_of("positive/heartbeat-counts")
    kinds = [r["decision"] if r["type"] == "decision" else r["type"] for r in records]
    assert kinds == ["boot", "approve", "reject", "heartbeat", "heartbeat", "reject", "heartbeat"]
    assert [r["since_hb"] for r in records if r["type"] == "heartbeat"] == [2, 0, 1]
    now = at(records[-1])
    assert check_7(records, now)[0] is None
    for index, wrong in [(3, 1), (3, 3), (4, 1), (4, 2), (6, 0), (6, 2), (6, 3)]:
        edited = [*records]
        edited[index] = {**records[index], "since_hb": wrong}
        assert check_7(edited, now)[0] == (index + 1, WRONG_COUNT), (index, wrong)


def test_the_rotation_vector_counts_the_decisions_either_side_of_the_rotation() -> None:
    """A rotation record between two decisions: the heartbeat carries 2, and only 2 passes."""
    records = records_of("positive/heartbeat-after-rotation")
    assert [r["type"] for r in records] == ["boot", "decision", "rotation", "decision", "heartbeat"]
    assert records[-1]["since_hb"] == 2
    now = at(records[-1])
    assert check_7(records, now)[0] is None
    for wrong in (0, 1, 3):
        assert check_7([*records[:-1], {**records[-1], "since_hb": wrong}], now)[0] == (
            5,
            WRONG_COUNT,
        )


def test_the_second_boot_record_of_a_real_restart_starts_the_count_again() -> None:
    """The restart vector's own records, whose second boot record is not at `seq` 0."""
    records = records_of("positive/heartbeat-after-restart")
    assert (records[2]["type"], records[2]["seq"]) == ("boot", 2)
    now = at(records[-1])
    assert check_7(records, now)[0] is None
    for wrong in (0, 2):
        assert check_7([*records[:-1], {**records[-1], "since_hb": wrong}], now)[0] == (
            5,
            WRONG_COUNT,
        )


@pytest.mark.parametrize("carried", [0, 2, 3, 100, 2**53 - 1])
def test_a_count_that_is_too_low_or_too_high_fails_at_the_heartbeat(carried: int) -> None:
    """One decision since the boot record: only 1 passes."""
    assert count_failure("boot", "decision", 1) is None
    assert count_failure("boot", "decision", carried) == (3, WRONG_COUNT)


def test_a_rejected_decision_is_counted_like_an_approved_one() -> None:
    """`since_hb` counts decision records, whatever was decided."""
    assert count_failure("boot", "reject", 1) is None
    assert count_failure("boot", "decision", "reject", "reject", 3) is None
    assert count_failure("boot", "reject", 0) == (3, WRONG_COUNT)
    assert count_failure("boot", "decision", "reject", 1) == (4, WRONG_COUNT)


@pytest.mark.parametrize("decisions", [3, 7, 40])
def test_the_count_has_no_ceiling(decisions: int) -> None:
    """Every decision since the last heartbeat or boot is counted, however many."""
    steps = ["boot", *["decision"] * decisions]
    assert count_failure(*steps, decisions) is None
    assert count_failure(*steps, decisions - 1) == (decisions + 2, WRONG_COUNT)
    assert count_failure(*steps, decisions + 1) == (decisions + 2, WRONG_COUNT)


def test_a_late_heartbeat_with_a_wrong_count_is_reported_for_its_count() -> None:
    """Both rules of check 7 broken on one line: the count is the one named."""
    boot, decision, heartbeat = records_of("positive/heartbeat")
    late = {**heartbeat, "ts": ts_of(at(decision, LIMIT + MS)), "since_hb": 2}
    assert check_7([boot, decision, late], at(late))[0] == (3, WRONG_COUNT)
    right = {**late, "since_hb": 1}
    assert check_7([boot, decision, right], at(right))[0] == (
        3,
        "more than 2 x heartbeat_s after the record before it",
    )


def test_a_heartbeat_starts_the_count_again_and_is_not_itself_counted() -> None:
    """After a heartbeat that carried 2, the next carries only what came after it."""
    assert count_failure("boot", "decision", "decision", 2, 0) is None
    assert count_failure("boot", "decision", "decision", 2, "decision", 1) is None
    assert count_failure("boot", "decision", "decision", 2, 1) == (5, WRONG_COUNT)
    assert count_failure("boot", "decision", "decision", 2, 2) == (5, WRONG_COUNT)
    assert count_failure("boot", "decision", "decision", 2, "decision", 3) == (6, WRONG_COUNT)


def test_a_boot_record_starts_the_count_again() -> None:
    """Decisions before a restart are not in the first heartbeat after it (issue #49)."""
    assert count_failure("boot", "decision", "boot", 0) is None
    assert count_failure("boot", "decision", "boot", "decision", 1) is None
    assert count_failure("boot", "decision", "boot", 1) == (4, WRONG_COUNT)
    assert count_failure("boot", "decision", "boot", "decision", 2) == (5, WRONG_COUNT)


@pytest.mark.parametrize("other", ["anchor", "rotation"])
def test_only_decision_records_are_counted_and_only_heartbeat_and_boot_start_again(
    other: str,
) -> None:
    """An anchor or rotation record adds nothing to the count and does not reset it."""
    assert count_failure("boot", "decision", other, 1) is None
    assert count_failure("boot", other, 0) is None
    assert count_failure("boot", "decision", other, 2) == (4, WRONG_COUNT)
    assert count_failure("boot", "decision", other, 0) == (4, WRONG_COUNT)


def test_a_heartbeat_with_nothing_to_count_from_is_not_held_to_a_count() -> None:
    """Files that start after `seq` 0: the first heartbeat may carry any count.

    The decisions before the files given cannot be counted, so neither a count above what
    is visible nor one below it fails. Such a set is exit 4 at best (SPEC §5, check 7).
    """
    assert count_failure("decision", 5) is None
    assert count_failure("decision", 0) is None
    assert count_failure("anchor", "decision", "decision", 1) is None
    assert count_failure(7) is None


def test_every_heartbeat_after_the_first_in_a_partial_set_is_held_to_its_count() -> None:
    """The first heartbeat is where counting can start, so the second is checked exactly."""
    assert count_failure("decision", 5, "decision", 1) is None
    assert count_failure("decision", 5, "decision", 0) == (4, WRONG_COUNT)
    assert count_failure("decision", 5, 1) == (3, WRONG_COUNT)
    assert count_failure("decision", "boot", "decision", 2) == (4, WRONG_COUNT)


def test_the_first_wrong_count_is_the_one_reported() -> None:
    """Two wrong heartbeats: the failure names the earlier line."""
    assert count_failure("boot", 1, "decision", 5) == (2, WRONG_COUNT)


def test_a_wrong_count_keeps_the_downtime_found_before_it() -> None:
    """The downtime vector with a wrong heartbeat appended: one finding, then the failure."""
    records = records_of("positive/downtime")
    heartbeat = {**records_of("positive/heartbeat")[-1], "ts": records[-1]["ts"], "since_hb": 2}
    failure, findings = check_7([*records, heartbeat], at(heartbeat))
    assert failure == (5, WRONG_COUNT)
    assert [f["kind"] for f in findings] == ["downtime"]
    right = {**heartbeat, "since_hb": 1}
    assert check_7([*records, right], at(right))[0] is None


def test_a_wrong_count_in_a_second_file_names_that_file() -> None:
    """The count runs across a file boundary; the failure is on the heartbeat's own line."""
    records = counted("boot", "decision", "decision", 1)
    lines = [Line("a.jsonl", 1, b""), Line("a.jsonl", 2, b"")]
    lines += [Line("b.jsonl", 1, b""), Line("b.jsonl", 2, b"")]
    failure, _ = _check_7_heartbeats(lines, records, CONFIG, at(records[-1]))
    assert failure is not None
    assert (failure.check, failure.file, failure.line) == (7, "b.jsonl", 2)
    assert failure.message == WRONG_COUNT


# --- staleness and the clock --------------------------------------------------


def test_staleness_is_measured_from_the_last_record_to_the_microsecond() -> None:
    """At the limit exactly the log is fresh; one microsecond past it, it is stale."""
    records = records_of("positive/decision-approve")
    last = records[-1]
    assert check_7(records, at(last, LIMIT)) == (None, [])
    assert check_7(records, at(last, LIMIT + US))[0] == (
        2,
        "stale: the last record is more than 2 x heartbeat_s before now",
    )
    assert check_7(records[:1], at(records[0], LIMIT + US))[0] is not None
    assert check_7(records[:1], at(last, LIMIT))[0] is not None


def test_a_clock_behind_the_last_record_is_not_stale() -> None:
    """`now` earlier than the last `ts` is no failure of this check: nothing is old."""
    records = records_of("positive/decision-approve")
    assert check_7(records, at(records[-1], -timedelta(days=1))) == (None, [])


def test_without_now_the_wall_clock_is_used_and_a_fixed_date_vector_is_stale(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """No `--now`: the report says `wall`, and a 2026-10-10 log is stale on any later day."""
    code, report = run("positive/decision-approve", capsys)
    assert code == 2
    assert report["clock"] == "wall"
    assert report["failures"][0]["message"].startswith("stale:")
    assert abs(instant_of(report["now"]) - datetime.now(UTC)) < timedelta(minutes=1)


def test_the_wall_clock_is_read_when_now_is_absent_and_only_then(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A wall clock at the vector's date passes it; `--now` wins over a wall clock years on."""
    last = records_of("positive/decision-approve")[-1]
    monkeypatch.setattr(cli, "_wall_clock", lambda: at(last, LIMIT))
    code, report = run("positive/decision-approve", capsys)
    assert (code, report["clock"], report["now"]) == (4, "wall", ts_of(at(last, LIMIT)))
    monkeypatch.setattr(cli, "_wall_clock", lambda: at(last, LIMIT + US))
    assert run("positive/decision-approve", capsys)[0] == 2
    monkeypatch.setattr(cli, "_wall_clock", lambda: at(last, timedelta(days=9000)))
    code, report = run("positive/decision-approve", capsys, "--now", last["ts"])
    assert (code, report["clock"], report["now"]) == (4, "now", last["ts"])


def test_the_wall_clock_is_utc_and_aware() -> None:
    """`_wall_clock` returns the present moment with UTC attached, so it subtracts from a `ts`."""
    now = cli._wall_clock()
    assert now.tzinfo is UTC
    assert abs(now - datetime.now(UTC)) < timedelta(minutes=1)


@pytest.mark.parametrize(
    "value",
    [
        "2026-10-10T00:01:00Z",
        "2026-10-10T00:01:00.000+00:00",
        "2026-10-10T00:01:00.000",
        "2026-10-10 00:01:00.000Z",
        "2026-10-10T00:01:00.000z",
        "2026-10-10",
        "1791590460",
        "now",
        "",
        " 2026-10-10T00:01:00.000Z",
        "2026-10-10T00:01:00.000Z\n",
        "2026-13-10T00:01:00.000Z",
        "2026-02-29T00:01:00.000Z",
        "2026-10-10T24:00:00.000Z",
        "2026-10-10T00:00:60.000Z",
        "0000-10-10T00:01:00.000Z",
    ],
)
def test_a_now_that_is_not_an_instant_in_the_ts_form_is_a_usage_error(
    value: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """Exit 3 before anything is read: the clock is never guessed from a near miss."""
    code, report = run("positive/decision-approve", capsys, "--now", value)
    assert code == 3
    assert "usage" in report["error"]


def test_the_report_writes_now_with_a_four_digit_year(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Year 999 is `0999` in the report, on every platform; `%Y` alone does not promise that."""
    early = "0999-12-31T23:59:59.999Z"
    code, report = run("positive/decision-approve", capsys, "--now", early)
    assert (code, report["now"]) == (4, early)
    assert cli._ts_of(datetime(1, 1, 1, tzinfo=UTC)) == "0001-01-01T00:00:00.000Z"
    assert cli._ts_of(datetime(2026, 3, 4, 5, 6, 7, 89_999, tzinfo=UTC)) == (
        "2026-03-04T05:06:07.089Z"
    )


def test_now_given_twice_is_a_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    """The later of two clocks does not quietly win."""
    now = "2026-10-10T00:01:00.000Z"
    code, report = run("positive/decision-approve", capsys, "--now", now, "--now", now)
    assert code == 3
    assert "usage" in report["error"]


def test_the_boot_configuration_given_twice_is_a_usage_error(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The later of two paths does not quietly win."""
    extra = ("--boot-config", str(BOOT_CONFIG), "--now", "2026-10-10T00:01:00.000Z")
    code, report = run("positive/decision-approve", capsys, *extra)
    assert code == 3
    assert "usage" in report["error"]


# --- a `ts` names a real instant (issue #55) ------------------------------------

NOT_INSTANTS = [
    "0000-10-10T00:00:00.000Z",
    "2026-00-10T00:00:00.000Z",
    "2026-13-10T00:00:00.000Z",
    "2026-10-00T00:00:00.000Z",
    "2026-10-32T00:00:00.000Z",
    "2026-04-31T00:00:00.000Z",
    "2026-02-29T00:00:00.000Z",
    "2100-02-29T00:00:00.000Z",
    "2026-10-10T24:00:00.000Z",
    "2026-10-10T00:60:00.000Z",
    "2026-10-10T23:59:60.000Z",
    "9999-99-99T99:99:99.999Z",
]
INSTANTS = [
    "0001-01-01T00:00:00.000Z",
    "2028-02-29T00:00:00.000Z",
    "2000-02-29T23:59:59.999Z",
    "2026-12-31T23:59:59.999Z",
    "9999-12-31T23:59:59.999Z",
]


@pytest.mark.parametrize("ts", NOT_INSTANTS)
def test_a_ts_that_matches_the_pattern_and_names_no_instant_is_check_2(ts: str) -> None:
    """Each passes the §3.1 pattern, so only the instant rule can be what refuses it."""
    genesis = records_of("positive/genesis-boot")[0]
    assert STRING_RULES["ts"].fullmatch(ts) is not None
    check_record(genesis)
    with pytest.raises(NotRecord, match="ts: matches the pattern and names no UTC instant"):
        check_record({**genesis, "ts": ts})


@pytest.mark.parametrize("ts", INSTANTS)
def test_a_ts_at_the_edge_of_what_is_an_instant_is_accepted(ts: str) -> None:
    """The first and last instants, a leap day, and the last millisecond of a year."""
    genesis = records_of("positive/genesis-boot")[0]
    check_record({**genesis, "ts": ts})
    assert ts_of(instant_of(ts)) == ts


def test_instant_of_reads_every_part_of_a_ts() -> None:
    """Seven different numbers in, the same seven out, in UTC."""
    when = instant_of("2027-03-04T05:06:07.089Z")
    assert when == datetime(2027, 3, 4, 5, 6, 7, 89_000, tzinfo=UTC)


def test_the_json_schema_holds_ts_to_an_instant_as_well() -> None:
    """`spec/record.schema.json`: the `date-time` format, and a pattern that refuses year 0000.

    Reads the schema as JSON and compares values; CI's schema job is what runs a validator
    over the vectors. The format keyword admits year 0000, so the pattern must not.
    """
    schema = json.loads((VECTORS.parent / "record.schema.json").read_text(encoding="ascii"))
    ts = schema["properties"]["ts"]
    assert ts["format"] == "date-time"
    assert ts["pattern"] == "^(?!0000)" + STRING_RULES["ts"].pattern.replace("[0-9]", "\\d") + "$"


@pytest.mark.parametrize(
    "vector",
    [
        "ts-year-0000",
        "ts-month-13",
        "ts-day-29-february",
        "ts-hour-24",
        "ts-minute-60",
        "ts-second-60",
    ],
)
def test_each_ts_vector_is_exit_2_at_check_2(
    vector: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """Signed and canonical, so check 1 passes and check 2 is the first to fail."""
    name = f"negative/{vector}"
    code, report = run(name, capsys, "--now", now_for(name))
    assert code == 2
    assert report["first_failing_check"] == 2
    assert report["checks_passed"] == [1]
    assert "names no UTC instant" in report["failures"][0]["message"]


# --- a boot record written after a discard (issue #82) ----------------------------


def line_hash(truncated_bytes: int, line: bytes = CONFIG_LINE) -> str:
    """SPEC §3.4, written out here: the hash of a configuration line with that count in it."""
    stem = line.removesuffix(b"0")
    assert stem.endswith(b"truncated_bytes=")
    return "sha256:" + hashlib.sha256(stem + str(truncated_bytes).encode("ascii")).hexdigest()


def restart_with_second_boot(reason: str, oracle_ref: str) -> list[dict[str, Any]]:
    """The `restart` vector's records with the second `boot` record's reason and hash replaced."""
    records = records_of("positive/restart")
    assert [r["type"] for r in records] == ["boot", "decision", "boot", "decision"]
    records[2] = {**records[2], "reason": reason, "oracle_ref": oracle_ref}
    check_record(records[2])
    return records


def test_the_configuration_carries_the_hash_of_every_count_a_boot_may_cut_off() -> None:
    """1398 hashes, one for each count from 1 to the longest record line: not the hash for
    0, which is `line_hash`, and not the one for 1399."""
    assert len(CONFIG.truncated_hashes) == 1398
    assert line_hash(0) == CONFIG.line_hash
    assert CONFIG.line_hash not in CONFIG.truncated_hashes
    assert {line_hash(1), line_hash(2), line_hash(700), line_hash(1398)} <= CONFIG.truncated_hashes
    assert line_hash(1399) not in CONFIG.truncated_hashes
    assert CONFIG.truncated_hashes == {line_hash(n) for n in range(1, 1399)}


def test_the_truncated_hashes_are_of_the_line_given_and_no_other() -> None:
    """Another configuration's truncated hashes share nothing with this one's."""
    other = CONFIG_LINE.replace(b"heartbeat_s=60", b"heartbeat_s=30")
    config = parse_boot_config(other + b"\n")
    assert config.truncated_hashes == {line_hash(n, other) for n in range(1, 1399)}
    assert not config.truncated_hashes & CONFIG.truncated_hashes


@pytest.mark.parametrize("count", [1, 2, 9, 10, 700, 1397, 1398])
def test_a_truncated_boot_that_hashes_the_line_with_a_count_it_may_carry_passes(
    count: int,
) -> None:
    """`R_BOOT_TRUNCATED` with the hash of the given line and any count from 1 to 1398."""
    records = restart_with_second_boot("R_BOOT_TRUNCATED", line_hash(count))
    assert check_7(records, at(records[-1])) == (None, [])


@pytest.mark.parametrize("count", [0, 1399, 1400, 13980, 2**53 - 1])
def test_a_truncated_boot_with_a_count_it_may_not_carry_fails(count: int) -> None:
    """A count of 0 is not a truncation, and nothing over the longest record line is ever
    cut off: check 7 fails at the boot record."""
    records = restart_with_second_boot("R_BOOT_TRUNCATED", line_hash(count))
    assert check_7(records, at(records[-1]))[0] == (3, WRONG_TRUNCATED_HASH)


def test_a_truncated_boot_under_another_configuration_fails() -> None:
    """The count is the only part of the line a truncated boot may differ in."""
    other = CONFIG_LINE.replace(b"heartbeat_s=60", b"heartbeat_s=30")
    records = restart_with_second_boot("R_BOOT_TRUNCATED", line_hash(5, other))
    assert check_7(records, at(records[-1]))[0] == (3, WRONG_TRUNCATED_HASH)


@pytest.mark.parametrize("count", [1, 5, 1398])
def test_a_boot_that_says_it_cut_nothing_off_may_not_hash_a_count(count: int) -> None:
    """`R_BOOT` carries the hash of the line as given, count 0, and no other."""
    records = restart_with_second_boot("R_BOOT", line_hash(count))
    assert check_7(records, at(records[-1]))[0] == (3, WRONG_HASH)


def test_a_truncated_genesis_is_held_to_the_same_rule() -> None:
    """Check 7 asks only what the record hashes. Whether a genesis can have cut anything
    off is not its question; the rule is the same at every `boot` record."""
    [genesis] = records_of("positive/genesis-boot")
    truncated = {**genesis, "reason": "R_BOOT_TRUNCATED"}
    assert check_7([truncated], at(genesis))[0] == (1, WRONG_TRUNCATED_HASH)
    truncated["oracle_ref"] = line_hash(1)
    assert check_7([truncated], at(genesis)) == (None, [])


@pytest.mark.parametrize("count", [1, 1398])
def test_a_plain_genesis_may_not_hash_a_count(count: int) -> None:
    """An `R_BOOT` record hashes the line with 0 at `seq` 0 as at any other boot."""
    [genesis] = records_of("positive/genesis-boot")
    assert genesis["reason"] == "R_BOOT"
    counted = {**genesis, "oracle_ref": line_hash(count)}
    assert check_7([counted], at(genesis))[0] == (1, WRONG_HASH)


@pytest.mark.parametrize(
    ("vector", "count"), [("boot-truncated", 1), ("boot-truncated-at-limit", 1398)]
)
def test_the_truncated_boot_vectors_carry_the_counts_at_each_end_of_the_range(
    vector: str, count: int, capsys: pytest.CaptureFixture[str]
) -> None:
    """Each passes check 7 end to end, and its second `boot` record is `R_BOOT_TRUNCATED`
    with the hash of the committed line carrying 1 or 1398."""
    name = f"positive/{vector}"
    code, report = run(name, capsys, "--now", now_for(name))
    assert code == 4
    assert report["failures"] == []
    assert 7 in report["checks_passed"]
    second = records_of(name)[2]
    assert (second["type"], second["reason"]) == ("boot", "R_BOOT_TRUNCATED")
    assert second["oracle_ref"] == line_hash(count, BOOT_CONFIG.read_bytes().removesuffix(b"\n"))
