# SPDX-License-Identifier: Apache-2.0
"""The `audittrail-verify` command: checks 1–6 and 9, a JSON report on stdout, exit 0/2/3/4.

Exit 3 covers every exception, as SPEC §5 requires, including bad arguments, unreadable
files, and a stdout that cannot take the report; the report then carries `error` when it
could be written at all. A keyring or a reasons file that fails its format is exit 3 as
well: both are the verifier's configuration (issues #30, #59). Not here yet: `--now` (checks
7 and 8), the anchor directory (check 8) and consumer action logs (check 10).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from audittrail_verify.checks import verify
from audittrail_verify.keyring import load_keyring
from audittrail_verify.reasons import load_reasons


def main(argv: list[str] | None = None) -> int:
    """Parse `--keyring PATH --reasons PATH FILE...`, verify, write the report, return the exit.

    Never raises: any exception, including argparse's exit, becomes exit 3 with the error
    named in the report; a stdout that is closed or breaks mid-write is exit 3 too, with
    nothing more written. Does not write anything but stdout.
    """
    try:
        args = _parser().parse_args(argv)
        keyring = load_keyring(Path(args.keyring))
        reasons = load_reasons(Path(args.reasons))
        report = verify([Path(f) for f in args.files], keyring, reasons)
    except SystemExit as e:  # argparse: usage already on stderr
        report = {"exit": 3, "error": f"usage error ({e.code})"}
    except Exception as e:  # noqa: BLE001  SPEC §5: every exception is exit 3
        report = {"exit": 3, "error": f"{type(e).__name__}: {e}"}
    return _write(report)


def _write(report: dict[str, Any]) -> int:
    """Write the report as one JSON line and flush; a failed write is exit 3, written nowhere."""
    try:
        sys.stdout.write(json.dumps(report, sort_keys=True) + "\n")
        sys.stdout.flush()
    except (OSError, AttributeError, ValueError):
        return 3
    return int(report["exit"])


def _parser() -> argparse.ArgumentParser:
    """Build the argument set. Options for later checks are refused until they run.

    The keyring and the reasons file are both required: no run skips check 5 or check 9.
    Each is given exactly once: a repeated option is a usage error, so the last of two paths
    never quietly wins. Does not refuse argparse's unambiguous abbreviations (`--reas`),
    which still name the same option.
    """
    parser = argparse.ArgumentParser(
        prog="audittrail-verify",
        description="Verify an ai-audit-trail log against SPEC §5 checks 1-6 and 9.",
    )
    parser.add_argument("--keyring", required=True, action=_Once, help="SPEC §3.8 keyring file")
    parser.add_argument("--reasons", required=True, action=_Once, help="SPEC §3.5 reasons file")
    parser.add_argument("files", nargs="+", help="log files in seq order")
    return parser


class _Once(argparse.Action):
    """Store an option's value the first time it is given; a second time is a usage error."""

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: Any,
        option_string: str | None = None,
    ) -> None:
        """Set the value, or end the parse if it is already set. Does not read the file."""
        if getattr(namespace, self.dest) is not None:
            parser.error(f"{option_string} given more than once")
        setattr(namespace, self.dest, values)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
