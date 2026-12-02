# SPDX-License-Identifier: Apache-2.0
"""The reasons file, read strictly, for SPEC §5 check 9 (§3.5).

This is the verifier's own reader. It imports nothing from `audittrail`, whose `Reasons`
reads the same format with separate code; a test in that package holds the two to the same
answers. A file that is not exactly §3.5 is `BadReasons`, which the CLI reports as exit 3:
the reasons file is the verifier's configuration, and no log has been judged (issue #59).
"""

from __future__ import annotations

import re
from pathlib import Path

from audittrail_verify.schema import STRING_RULES

_HEADER = re.compile(r"\[v=(0|[1-9][0-9]{0,15})\]")
_INT_LIMIT = 2**53

Reasons = dict[int, frozenset[str]]
"""The codes of each `[v=N]` section, by N."""


class BadReasons(ValueError):
    """The reasons file is not exactly SPEC §3.5. No code from it is usable."""


def load_reasons(path: Path) -> Reasons:
    """Read a reasons file and parse it. Lets OS errors propagate; the CLI maps them to exit 3."""
    return parse_reasons(Path(path).read_bytes())


def parse_reasons(data: bytes) -> Reasons:
    """Parse the whole file's bytes, trailing newline included, into its sections.

    Every byte is printable ASCII or the newline that ends a line, and every line is a
    comment starting with `#`, a header `[v=N]` with N below 2^53 and no sign or leading
    zero, or a code matching the §3.1 `reason` rule. Raises `BadReasons` on anything else:
    a blank line, a space around a code, a tab or carriage return anywhere, a last line
    without its newline, a code before the first header, a repeated header, a code repeated
    within its section, a section with no codes, or a file with no section. Does not trim or
    skip anything.
    """
    if type(data) is not bytes:
        raise BadReasons("reasons file is not bytes")
    if not data.endswith(b"\n"):
        raise BadReasons("reasons file does not end with a newline")
    if any(byte != 0x0A and not 0x20 <= byte <= 0x7E for byte in data):
        raise BadReasons("reasons file has a byte that is not printable ASCII or newline")
    sections: dict[int, set[str]] = {}
    current: set[str] | None = None
    for number, line in enumerate(data[:-1].decode("ascii").split("\n"), start=1):
        if line.startswith("#"):
            continue
        header = _HEADER.fullmatch(line)
        if header is not None:
            current = _open_section(sections, int(header.group(1)), number)
        elif STRING_RULES["reason"].fullmatch(line) is None:
            raise BadReasons(f"line {number}: not a comment, a [v=N] header, or a code")
        elif current is None:
            raise BadReasons(f"line {number}: a code before the first [v=N] header")
        elif line in current:
            raise BadReasons(f"line {number}: code repeated within its section")
        else:
            current.add(line)
    if not sections:
        raise BadReasons("reasons file has no [v=N] section")
    if not all(sections.values()):
        raise BadReasons("reasons file has a section with no codes")
    return {version: frozenset(codes) for version, codes in sections.items()}


def _open_section(sections: dict[int, set[str]], version: int, number: int) -> set[str]:
    """Open section `version` and return its empty code set. Refuses a repeat or one >= 2^53."""
    if version >= _INT_LIMIT:
        raise BadReasons(f"line {number}: version is not below 2^53")
    if version in sections:
        raise BadReasons(f"line {number}: section repeated")
    sections[version] = set()
    return sections[version]
