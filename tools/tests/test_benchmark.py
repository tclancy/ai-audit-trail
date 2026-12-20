"""Pins the verifier benchmark (SPEC §12.8): it reports a speed, never fails on one, and
fails whenever the log it timed does not verify. Reads committed vectors only."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import benchmark
import pytest

ROOT = Path(__file__).resolve().parents[2]
VECTORS = ROOT / "spec" / "vectors"


def fails_without_anchors(name: str) -> bool:
    """Whether a negative vector's log fails on its own: every one but a check 8 vector.

    A check 8 vector's log is sound; what is wrong is in its `anchors` directory, which the
    benchmark is never given."""
    expect = (VECTORS / "negative" / name / "vector.expect").read_text(encoding="ascii")
    return not expect.startswith("check=8 ")


NEGATIVE = sorted(p.name for p in (VECTORS / "negative").iterdir() if fails_without_anchors(p.name))


def arguments(vector: str, records: int, runner: str = "test-runner") -> list[str]:
    """The command line for one committed vector, with its own keyring if it has one.

    Does not check that the vector exists."""
    directory = VECTORS / vector
    own = directory / "keyring.json"
    return [
        "--keyring",
        str(own if own.exists() else VECTORS / "keyring.json"),
        "--reasons",
        str(ROOT / "spec" / "reasons.txt"),
        "--boot-config",
        str(VECTORS / "boot-config.txt"),
        "--now",
        (directory / "vector.now").read_text(encoding="ascii").strip(),
        "--records",
        str(records),
        "--runner",
        runner,
        *(str(f) for f in sorted(directory.glob("*.jsonl"))),
    ]


def test_a_sound_log_is_timed_and_reported_in_one_line(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The heartbeat vector holds three records: exit 0 and one line that names the count,
    the seconds, the rate, the runner and the SPEC figure, and says the figure is not a gate."""
    assert benchmark.main(arguments("positive/heartbeat", 3)) == 0
    out = capsys.readouterr().out
    assert re.fullmatch(
        r"verify: 3 records in [0-9]+\.[0-9]{2} s, [0-9]+ records/s on test-runner; "
        r"(below|at or above) the 10000 records/s of SPEC §12\.8 \(reported, not gated\)\n",
        out,
    )


def test_a_log_over_two_files_is_timed_whole(capsys: pytest.CaptureFixture[str]) -> None:
    """Every file given goes to the verifier, in the order given: the same two files the
    other way round are a log that does not verify."""
    args = arguments("positive/rotation-two-files", 4)
    assert benchmark.main(args) == 0
    assert capsys.readouterr().out.startswith("verify: 4 records in ")
    assert benchmark.main(args[:-2] + [args[-1], args[-2]]) == 1
    assert capsys.readouterr().out == ""


def test_there_are_negative_vectors_to_try() -> None:
    """The test below runs over this list; an empty one would pass it."""
    assert len(NEGATIVE) >= 45


@pytest.mark.parametrize("name", NEGATIVE)
def test_a_log_that_does_not_verify_fails_the_benchmark(
    name: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """Every negative vector whose log fails: exit 1, no speed printed, the reason on stderr."""
    assert benchmark.main(arguments(f"negative/{name}", 1)) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    expect = (VECTORS / "negative" / name / "vector.expect").read_text(encoding="ascii")
    check = re.fullmatch(r"check=([0-9]+) exit=2\n", expect)
    assert check is not None
    assert captured.err == f"benchmark: the verifier exited 2; first failing check: {check[1]}\n"


def test_a_log_with_another_number_of_records_fails_the_benchmark(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A sound log that is not the length asked for is not the fixture: a rate over it
    would be reported against the wrong count."""
    assert benchmark.main(arguments("positive/heartbeat", 4)) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "benchmark: the verifier counted 3 records, not the 4 asked for\n"


def sound(records: int) -> bytes:
    """The report of a verifier that found nothing wrong in `records` records, as today's does.

    Holds the fields the benchmark reads and not the rest of a real report."""
    report = {
        "exit": 4,
        "failures": [],
        "first_failing_check": None,
        "prefix_unverified": False,
        "checks_run": [1, 2, 3, 4, 5, 6, 7, 9],
        "checks_passed": [1, 2, 3, 4, 5, 6, 7, 9],
        "not_implemented": [8, 10],
    }
    return json.dumps({**report, "records": records}).encode("ascii")


@pytest.mark.parametrize(
    ("seconds", "rate", "side"),
    [
        (1_000_000.0, 0, "below"),
        (10.01, 9990, "below"),
        (10.0, 10000, "at or above"),
        (0.5, 200000, "at or above"),
    ],
)
def test_no_speed_fails_the_benchmark(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    seconds: float,
    rate: int,
    side: str,
) -> None:
    """SPEC §12.8: reports, not gates. A verifier that takes a million seconds over 100,000
    sound records is exit 0, like one that takes half a second."""
    monkeypatch.setattr(benchmark, "run_timed", lambda command: (4, sound(100_000), seconds))
    assert benchmark.main(arguments("positive/heartbeat", 100_000)) == 0
    assert capsys.readouterr().out == (
        f"verify: 100000 records in {seconds:.2f} s, {rate} records/s on test-runner; "
        f"{side} the 10000 records/s of SPEC §12.8 (reported, not gated)\n"
    )


ALL = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
NOT_EVERY_CHECK = "the verifier did not run and pass every check it has"


def changed(**fields: object) -> bytes:
    """The sound report of three records with some fields replaced. Does not check them."""
    return json.dumps({**json.loads(sound(3)), **fields}).encode("ascii")


@pytest.mark.parametrize(
    ("returncode", "stdout", "problem"),
    [
        (4, sound(3), None),
        (0, changed(exit=0), None),
        (0, changed(exit=0, checks_run=ALL, checks_passed=ALL, not_implemented=[]), None),
        (0, sound(3), "the verifier exited 0 and its report says 4"),
        (
            2,
            changed(exit=2, first_failing_check=5),
            "the verifier exited 2; first failing check: 5",
        ),
        (
            3,
            b'{"error": "KeyringError: x", "exit": 3}',
            "the verifier exited 3; error: KeyringError: x",
        ),
        (2, b'{"exit": 2}', "the verifier exited 2; first failing check: not given"),
        (0, changed(exit=False), "the verifier's report has no integer exit"),
        (4, changed(exit=4.0), "the verifier's report has no integer exit"),
        (4, b'{"records": 3}', "the verifier's report has no integer exit"),
        (
            4,
            b'{"exit": 2, "failures": [1], ' + sound(3)[1:],
            "the verifier's report is not one JSON object",
        ),
        (4, sound(3) + b"\n" + sound(3), "the verifier's report is not one JSON object"),
        (4, changed(failures=None), "the verifier reports a failure"),
        (4, changed(prefix_unverified=None), "the verifier did not verify from seq 0"),
        (4, changed(records=3.0), "the verifier counted 3.0 records, not the 3 asked for"),
        (4, changed(checks_run=[], not_implemented=ALL), NOT_EVERY_CHECK),
        (4, changed(checks_passed=[1, 2, 3, 4, 6, 7, 9]), NOT_EVERY_CHECK),
        (
            4,
            changed(
                checks_run=[1, 2, 3, 4, 6, 7, 9],
                checks_passed=[1, 2, 3, 4, 6, 7, 9],
                not_implemented=[5, 8, 10],
            ),
            NOT_EVERY_CHECK,
        ),
        (
            4,
            changed(checks_run=[1, 2, 3, 4, 6, 7, 9], checks_passed=[1, 2, 3, 4, 6, 7, 9]),
            NOT_EVERY_CHECK,
        ),
        (4, changed(checks_run=None), NOT_EVERY_CHECK),
        (4, changed(not_implemented=["8", 10]), NOT_EVERY_CHECK),
        (4, changed(failures=[{"check": 5}]), "the verifier reports a failure"),
        (4, changed(first_failing_check=7), "the verifier reports a failure"),
        (4, changed(prefix_unverified=True), "the verifier did not verify from seq 0"),
        (4, changed(records=2), "the verifier counted 2 records, not the 3 asked for"),
        (4, b"", "the verifier's report is not one JSON object"),
        (4, b"[]", "the verifier's report is not one JSON object"),
        (4, b"not json", "the verifier's report is not one JSON object"),
        (4, b'{"exit": 4}', "the verifier's report lacks a field"),
    ],
)
def test_problem_with_names_what_is_wrong_with_a_run(
    returncode: int, stdout: bytes, problem: str | None
) -> None:
    """Each way a run can fail to be a sound verification of the fixture, one at a time."""
    assert benchmark.problem_with(returncode, stdout, 3) == problem


def test_a_count_that_is_true_is_not_the_count_one() -> None:
    """`True == 1` in Python; the count is held to being an integer first."""
    assert benchmark.problem_with(4, changed(records=True), 1) == (
        "the verifier counted True records, not the 1 asked for"
    )


def test_the_real_verifiers_exit_3_is_named_with_its_error(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A log file that is not there: the verifier exits 3 and its error reaches stderr."""
    arguments_ = arguments("positive/heartbeat", 3)[:-1] + [str(VECTORS / "no-such.jsonl")]
    assert benchmark.main(arguments_) == 1
    err = capsys.readouterr().err
    assert err.startswith("benchmark: the verifier exited 3; error: ")
    assert "no-such.jsonl" in err


@pytest.mark.parametrize(
    "change",
    [
        ["--now", "2026-10-10T00:01:00.000Z"],
        ["--records", "3"],
        ["--runner", "other"],
        ["--keyring", "x"],
    ],
    ids=["now-twice", "records-twice", "runner-twice", "keyring-twice"],
)
def test_an_option_given_twice_is_a_usage_error(change: list[str]) -> None:
    """The last of two values never quietly wins."""
    with pytest.raises(SystemExit) as stopped:
        benchmark.main(change + arguments("positive/heartbeat", 3))
    assert stopped.value.code == 2


@pytest.mark.parametrize(
    ("option", "value"),
    [
        ("--records", "0"),
        ("--records", "-1"),
        ("--records", "03"),
        ("--records", "3.0"),
        ("--runner", ""),
        ("--runner", "a b"),
        ("--runner", "x\n# 999999 records/s"),
        ("--runner", "r" * 65),
    ],
)
def test_a_count_below_one_and_a_runner_name_with_other_characters_are_usage_errors(
    option: str, value: str
) -> None:
    """The runner's name is printed into the job summary, so it carries no markup; a count
    of 0 would be a rate over nothing."""
    args = arguments("positive/heartbeat", 3)
    args[args.index(option) + 1] = value
    with pytest.raises(SystemExit) as stopped:
        benchmark.main(args)
    assert stopped.value.code == 2


def test_an_abbreviated_option_is_a_usage_error() -> None:
    """`--rec` is not `--records`."""
    args = arguments("positive/heartbeat", 3)
    args[args.index("--records")] = "--rec"
    with pytest.raises(SystemExit) as stopped:
        benchmark.main(args)
    assert stopped.value.code == 2


def test_run_timed_measures_the_time_the_process_took() -> None:
    """A process that sleeps 0.3 s took at least that, by the wall and not by CPU time."""
    code, out, seconds = benchmark.run_timed([sys.executable, "-c", "import time; time.sleep(0.3)"])
    assert (code, out) == (0, b"")
    assert 0.3 <= seconds < 30


def test_the_rate_is_rounded_down() -> None:
    """19 records in 2 s is 9, not 10."""
    assert benchmark.summary(19, 2.0, "r").startswith("verify: 19 records in 2.00 s, 9 records/s")


CI = ROOT / ".github" / "workflows" / "ci.yml"


def test_the_ci_step_does_not_pipe_make_bench() -> None:
    """A step's default shell is `bash -e` with no pipefail, so `make bench | tee` would be
    green whatever `make bench` returned. Every line of the workflow that runs it must
    have no pipe after it, and there must be such a line."""
    lines = [line for line in CI.read_text(encoding="utf-8").splitlines() if "make bench" in line]
    assert lines
    assert all("|" not in line.split("make bench", 1)[1] for line in lines)


def test_a_clock_that_did_not_advance_fails_the_benchmark(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """No rate is made up from zero seconds."""
    monkeypatch.setattr(benchmark, "run_timed", lambda command: (4, sound(3), 0.0))
    assert benchmark.main(arguments("positive/heartbeat", 3)) == 1
    assert capsys.readouterr().err == "benchmark: the clock did not advance over the run\n"


def test_run_timed_returns_the_exit_the_output_and_a_positive_time() -> None:
    """The real runner, on a command that is not the verifier."""
    code, out, seconds = benchmark.run_timed(
        [sys.executable, "-c", "import sys; print('x'); sys.exit(7)"]
    )
    assert (code, out) == (7, b"x\n")
    assert seconds > 0


def test_the_command_is_the_verifier_module_under_this_interpreter() -> None:
    """The verifier timed is the one installed beside this script, started as a new process."""
    args = benchmark.parser().parse_args(arguments("positive/heartbeat", 3))
    command = benchmark.verifier_command(args)
    assert command[:3] == [sys.executable, "-m", "audittrail_verify"]
    assert command[3:] == arguments("positive/heartbeat", 3)[:8] + [
        str(VECTORS / "positive/heartbeat/test.0000000000000000.jsonl")
    ]
