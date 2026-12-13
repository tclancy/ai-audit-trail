"""Time the verifier over one log and report records per second (SPEC §12.8).

The CI job runs this over a 100,000-record log that `tools/vectors-go --fixture` wrote.
It reports and does not gate: no speed makes it fail. It does fail when the run was not a
sound verification of the log asked for, since a rate over a log that does not verify, or
over another log, measures nothing. The time is of the whole verifier process, started
fresh, interpreter start-up included. Does not write the fixture and does not read it.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from typing import Any

SPEC_FIGURE = 10_000
"""Records per second SPEC §12.8 names. Printed beside the measurement; never compared to fail."""

SOUND_EXITS = (0, 4)
"""Verifier exits with no failing check: 0, and 4 while some checks are not built (SPEC §5)."""


def main(argv: list[str] | None = None) -> int:
    """Run the verifier once, print one line with its rate, return 0; or name a problem, return 1.

    The line goes to stdout and a problem to stderr. Does not retry, does not average over
    runs, and does not compare the rate with anything to decide the exit.
    """
    args = parser().parse_args(argv)
    returncode, stdout, seconds = run_timed(verifier_command(args))
    problem = problem_with(returncode, stdout, args.records)
    if problem is None and seconds <= 0:
        problem = "the clock did not advance over the run"
    if problem is not None:
        print(f"benchmark: {problem}", file=sys.stderr)
        return 1
    print(summary(args.records, seconds, args.runner))
    return 0


def parser() -> argparse.ArgumentParser:
    """Build the argument parser: the verifier's own inputs, the count expected, the runner's name.

    Every option is required. Does not check that the files exist; the verifier does.
    """
    p = argparse.ArgumentParser(prog="benchmark", description=__doc__)
    for name in ("--keyring", "--reasons", "--boot-config", "--now", "--runner"):
        p.add_argument(name, required=True)
    p.add_argument("--records", required=True, type=int, help="records the log must hold")
    p.add_argument("files", nargs="+", help="log files in seq order")
    return p


def verifier_command(args: argparse.Namespace) -> list[str]:
    """Return the command that runs the verifier on the log, under this interpreter.

    Does not pass `--records` or `--runner`; those are this script's.
    """
    return [
        sys.executable,
        "-m",
        "audittrail_verify",
        "--keyring",
        args.keyring,
        "--reasons",
        args.reasons,
        "--boot-config",
        args.boot_config,
        "--now",
        args.now,
        *args.files,
    ]


def run_timed(command: list[str]) -> tuple[int, bytes, float]:
    """Run the command to its end; return its exit, its stdout and the seconds it took.

    The seconds are from the monotonic clock around the whole process. Does not set a
    timeout (the CI job has one) and does not capture stderr, which goes to this
    process's.
    """
    start = time.monotonic()
    done = subprocess.run(command, stdout=subprocess.PIPE, check=False)  # noqa: S603
    return done.returncode, done.stdout, time.monotonic() - start


def problem_with(returncode: int, stdout: bytes, records: int) -> str | None:
    """Return why the run is not a sound verification of a log of `records` records, or None.

    Sound means: the report is one JSON object, the process exit is the report's and is 0
    or 4, there is no failure, the log was verified from `seq` 0, and the count is the one
    asked for. Does not look at how long the run took.
    """
    report = _report_of(stdout)
    if report is None:
        return "the verifier's report is not one JSON object"
    wanted = ("exit", "failures", "first_failing_check", "prefix_unverified", "records")
    if any(name not in report for name in wanted):
        return "the verifier's report lacks a field"
    if returncode != report["exit"]:
        return f"the verifier exited {returncode} and its report says {report['exit']}"
    if returncode not in SOUND_EXITS:
        return f"the verifier exited {returncode}; {_failure_named(report)}"
    if report["failures"] != [] or report["first_failing_check"] is not None:
        return "the verifier reports a failure"
    if report["prefix_unverified"] is not False:
        return "the verifier did not verify from seq 0"
    if type(report["records"]) is not int or report["records"] != records:
        return f"the verifier counted {report['records']} records, not the {records} asked for"
    return None


def _report_of(stdout: bytes) -> dict[str, Any] | None:
    """Return the JSON object the bytes hold, or None when they are not exactly one.

    Does not check any field.
    """
    try:
        report = json.loads(stdout)
    except ValueError:
        report = None
    return report if type(report) is dict else None


def _failure_named(report: dict[str, Any]) -> str:
    """Return the report's first failing check or its error as words, for the problem line.

    Does not copy the report: it holds one hash per record.
    """
    if "error" in report:
        return f"error: {report['error']}"
    return f"first failing check: {report['first_failing_check']}"


def summary(records: int, seconds: float, runner: str) -> str:
    """Return the one line reported: count, seconds, records per second, runner, SPEC figure.

    The rate is rounded down to a whole number. Says which side of the SPEC §12.8 figure
    it is on and that the figure is not a gate. `seconds` must be above 0.
    """
    rate = int(records / seconds)
    side = "below" if rate < SPEC_FIGURE else "at or above"
    return (
        f"verify: {records} records in {seconds:.2f} s, {rate} records/s on {runner}; "
        f"{side} the {SPEC_FIGURE} records/s of SPEC §12.8 (reported, not gated)"
    )


if __name__ == "__main__":
    sys.exit(main())
