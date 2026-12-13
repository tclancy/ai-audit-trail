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
import re
import subprocess
import sys
import time
from collections.abc import Sequence
from typing import Any

SPEC_FIGURE = 10_000
"""Records per second SPEC §12.8 names. Printed beside the measurement; never compared to fail."""

SOUND_EXITS = (0, 4)
"""Verifier exits with no failing check: 0, and 4 while some checks are not built (SPEC §5)."""

ALL_CHECKS = list(range(1, 11))
"""The ten checks of SPEC §5."""

MAY_BE_UNBUILT = {8, 10}
"""The checks the verifier may still report as not implemented. Any other one not run is a
verifier that did less work than the one this measures."""

_RUNNER = re.compile(r"[A-Za-z0-9._-]{1,64}")
_FIELDS = (
    "failures",
    "first_failing_check",
    "prefix_unverified",
    "records",
    "checks_run",
    "checks_passed",
    "not_implemented",
)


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

    Every option is required and may be given once; none may be abbreviated. Does not
    check that the files exist; the verifier does.
    """
    p = argparse.ArgumentParser(prog="benchmark", description=__doc__, allow_abbrev=False)
    for name in ("--keyring", "--reasons", "--boot-config", "--now"):
        p.add_argument(name, required=True, action=_Once)
    p.add_argument("--runner", required=True, action=_Once, type=_runner_name)
    p.add_argument(
        "--records", required=True, action=_Once, type=_count, help="records the log must hold"
    )
    p.add_argument("files", nargs="+", help="log files in seq order")
    return p


class _Once(argparse.Action):
    """Store an option's value; a second use of the option is a usage error, never last-wins."""

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: str | Sequence[Any] | None,
        option_string: str | None = None,
    ) -> None:
        """Set the value, or end with argparse's usage error if one is already set."""
        if getattr(namespace, self.dest) is not None:
            parser.error(f"{option_string} given more than once")
        setattr(namespace, self.dest, values)


def _runner_name(text: str) -> str:
    """Return the runner's name if it is 1 to 64 of letters, digits, `.`, `_` and `-`.

    Raises `argparse.ArgumentTypeError` otherwise: the name is printed into the job
    summary, so it holds no space, newline or markup. Does not check that such a runner
    exists.
    """
    if _RUNNER.fullmatch(text) is None:
        raise argparse.ArgumentTypeError("not a runner name")
    return text


def _count(text: str) -> int:
    """Return the record count if it is a decimal integer of at least 1.

    Raises `argparse.ArgumentTypeError` otherwise. Does not read the log.
    """
    if re.fullmatch(r"[1-9][0-9]{0,8}", text) is None:
        raise argparse.ArgumentTypeError("not a count of at least 1")
    return int(text)


def verifier_command(args: argparse.Namespace) -> list[str]:
    """Return the command that runs the verifier on the log, under this interpreter.

    Does not pass `--records` or `--runner`; those are this script's. Does not reorder
    the files.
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

    The seconds are wall time from the monotonic clock, taken before the process starts
    and after it ends. Does not set a timeout (the CI job has one) and does not capture
    stderr, which goes to this process's.
    """
    start = time.monotonic()
    done = subprocess.run(command, stdout=subprocess.PIPE, check=False)  # noqa: S603
    return done.returncode, done.stdout, time.monotonic() - start


def problem_with(returncode: int, stdout: bytes, records: int) -> str | None:
    """Return why the run is not a sound verification of a log of `records` records, or None.

    Sound means: the report is one JSON object with no key twice; its `exit` is an integer,
    is the process's exit, and is 0 or 4; there is no failure; the log was verified from
    `seq` 0; every check was run and passed except those in `MAY_BE_UNBUILT`; and the
    count is the one asked for. Does not look at how long the run took.
    """
    report = _report_of(stdout)
    if report is None:
        return "the verifier's report is not one JSON object"
    if type(report.get("exit")) is not int:
        return "the verifier's report has no integer exit"
    if returncode != report["exit"]:
        return f"the verifier exited {returncode} and its report says {report['exit']}"
    if returncode not in SOUND_EXITS:
        return f"the verifier exited {returncode}; {_failure_named(report)}"
    if any(name not in report for name in _FIELDS):
        return "the verifier's report lacks a field"
    if report["failures"] != [] or report["first_failing_check"] is not None:
        return "the verifier reports a failure"
    if report["prefix_unverified"] is not False:
        return "the verifier did not verify from seq 0"
    if not _every_check_accounted_for(report):
        return "the verifier did not run and pass every check it has"
    if type(report["records"]) is not int or report["records"] != records:
        return f"the verifier counted {report['records']} records, not the {records} asked for"
    return None


def _every_check_accounted_for(report: dict[str, Any]) -> bool:
    """Return whether the checks run all passed and the rest are ones that may be unbuilt.

    The checks run and the checks not implemented must together be the ten of SPEC §5,
    each once. Does not ask which checks a log of this kind needs.
    """
    run, passed, unbuilt = (
        report["checks_run"],
        report["checks_passed"],
        report["not_implemented"],
    )
    if not all(type(x) is list for x in (run, passed, unbuilt)):
        return False
    named = run + unbuilt
    return (
        run == passed
        and all(type(check) is int for check in named)
        and sorted(named) == ALL_CHECKS
        and all(check in MAY_BE_UNBUILT for check in unbuilt)
    )


def _no_key_twice(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Build a JSON object from its pairs; raise `ValueError` if a key is there twice.

    `json.loads` alone keeps the last of two values. Does not check the values.
    """
    made = dict(pairs)
    if len(made) != len(pairs):
        raise ValueError("a key is given twice")
    return made


def _report_of(stdout: bytes) -> dict[str, Any] | None:
    """Return the JSON object the bytes hold, or None when they are not exactly one.

    An object with a key twice is not one. Does not check any field.
    """
    try:
        report = json.loads(stdout, object_pairs_hook=_no_key_twice)
    except ValueError:
        report = None
    return report if type(report) is dict else None


def _failure_named(report: dict[str, Any]) -> str:
    """Return the report's error or its first failing check as words, for the problem line.

    A report with neither says so. Does not copy the report: it holds one hash per record.
    """
    if "error" in report:
        return f"error: {report['error']}"
    return f"first failing check: {report.get('first_failing_check', 'not given')}"


def summary(records: int, seconds: float, runner: str) -> str:
    """Return the one line reported: count, seconds, records per second, runner, SPEC figure.

    The rate is rounded down to a whole number. Says which side of the SPEC §12.8 figure
    it is on and that the figure is not a gate. `seconds` must be above 0. Does not print
    and does not decide any exit.
    """
    rate = int(records / seconds)
    side = "below" if rate < SPEC_FIGURE else "at or above"
    return (
        f"verify: {records} records in {seconds:.2f} s, {rate} records/s on {runner}; "
        f"{side} the {SPEC_FIGURE} records/s of SPEC §12.8 (reported, not gated)"
    )


if __name__ == "__main__":
    sys.exit(main())
