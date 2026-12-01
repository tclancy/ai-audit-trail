# SPDX-License-Identifier: Apache-2.0
"""`Reasons`: the reason codes of a reasons file, by version (SPEC §3.5).

A record's `reason` must be listed in section `reason_v` of the reasons file (§3.1). `Log`
asks before it signs a record and `Approved.from_wire` asks under §6 rule 1 (issue #29).
Not here: the verifier's check 9, which reads the same file with its own code and imports
nothing from this package.
"""

from __future__ import annotations

import re
from pathlib import Path
from types import MappingProxyType
from typing import NoReturn, final

from audittrail.record import SchemaError, validate_string_field

_HEADER = re.compile(r"\[v=(0|[1-9][0-9]{0,15})\]")
_INT_LIMIT = 2**53


class ReasonsError(Exception):
    """The reasons file is not exactly SPEC §3.5. No code from it is usable."""


@final
class Reasons:
    """The codes of one reasons file, by section. Built by `from_bytes` or `load`; immutable."""

    __slots__ = ("_sections",)

    _sections: MappingProxyType[int, frozenset[str]]

    def __init__(self, *args: object, **kwargs: object) -> None:
        """Refuse direct construction; a `Reasons` comes from a file's bytes."""
        raise TypeError("Reasons is built only by Reasons.from_bytes or Reasons.load")

    def __init_subclass__(cls, **kwargs: object) -> NoReturn:
        """Refuse every subclass, so none can answer `contains` differently."""
        raise TypeError("Reasons is final")

    def __reduce__(self) -> NoReturn:
        """Refuse the copy and persistence protocols; reasons are reloaded from the file."""
        raise TypeError("Reasons cannot be copied or serialized; reload it from the file")

    def __setattr__(self, name: str, value: object) -> NoReturn:
        """Refuse assignment after construction."""
        raise TypeError("Reasons is immutable")

    def __delattr__(self, name: str) -> NoReturn:
        """Refuse deletion."""
        raise TypeError("Reasons is immutable")

    def __repr__(self) -> str:
        """Name the versions and how many codes each holds. Lists no code."""
        sizes = {v: len(codes) for v, codes in sorted(self._sections.items())}
        return f"Reasons(codes_by_version={sizes!r})"

    @classmethod
    def from_bytes(cls, data: bytes) -> Reasons:
        """Build from the whole file's bytes, trailing newline included.

        Every byte is printable ASCII or the newline that ends a line, and every line is one
        of three things: a comment starting with `#`, a section header `[v=N]`, or a code
        matching the §3.1 `reason` rule. Raises `ReasonsError` on anything else: any other byte
        anywhere, comments included (a tab, a carriage return, NUL), a blank line, a space
        around a code, a last line without its newline, a code before the first header, a
        repeated header, a code repeated within its section, a section with no codes, or a
        file with no section. Does not trim or skip
        anything, and does not compare sections with each other.
        """
        if type(data) is not bytes:
            raise ReasonsError("reasons file is not bytes")
        if not data.endswith(b"\n"):
            raise ReasonsError("reasons file does not end with a newline")
        if any(byte != 0x0A and not 0x20 <= byte <= 0x7E for byte in data):
            raise ReasonsError("reasons file has a byte that is not printable ASCII or newline")
        sections = _sections_of(data[:-1].decode("ascii").split("\n"))
        self = object.__new__(cls)
        object.__setattr__(self, "_sections", MappingProxyType(sections))
        return self

    @classmethod
    def load(cls, path: Path) -> Reasons:
        """Read a reasons file and build from its bytes.

        Follows symlinks and lets OS errors propagate as they are; does not check who owns
        the file or who may write it.
        """
        return cls.from_bytes(Path(path).read_bytes())

    def contains(self, reason: str, reason_v: int) -> bool:
        """Return whether `reason` is listed in section `reason_v`. An unknown version is False.

        Both arguments must already be of their §3.1 types (`TypeError` otherwise); a `bool`
        is not a version. Does not check `reason` against its regex: a string that is not a
        code is simply not listed.
        """
        if type(reason) is not str:
            raise TypeError("reason: not a str")
        if type(reason_v) is not int:
            raise TypeError("reason_v: not an int")
        return reason in self._sections.get(reason_v, frozenset())


def _sections_of(lines: list[str]) -> dict[int, frozenset[str]]:
    """Sort the file's lines into sections, refusing any line that is not one of the three kinds.

    Does not read the file and does not accept a code outside a section.
    """
    sections: dict[int, set[str]] = {}
    current: set[str] | None = None
    for number, line in enumerate(lines, start=1):
        if line.startswith("#"):
            continue
        header = _HEADER.fullmatch(line)
        if header is not None:
            current = _new_section(sections, int(header.group(1)), number)
        elif not _is_code(line):
            raise ReasonsError(f"line {number}: not a comment, a [v=N] header, or a code")
        elif current is None:
            raise ReasonsError(f"line {number}: a code before the first [v=N] header")
        elif line in current:
            raise ReasonsError(f"line {number}: code repeated within its section")
        else:
            current.add(line)
    if not sections:
        raise ReasonsError("reasons file has no [v=N] section")
    if not all(sections.values()):
        raise ReasonsError("reasons file has a section with no codes")
    return {version: frozenset(codes) for version, codes in sections.items()}


def _is_code(line: str) -> bool:
    """Return whether `line` matches the §3.1 `reason` rule exactly. Says nothing of sections."""
    try:
        validate_string_field("reason", line)
    except SchemaError:
        return False
    return True


def _new_section(sections: dict[int, set[str]], version: int, number: int) -> set[str]:
    """Open section `version` and return its empty code set. Refuses a repeat or one >= 2^53."""
    if version >= _INT_LIMIT:
        raise ReasonsError(f"line {number}: version is not below 2^53")
    if version in sections:
        raise ReasonsError(f"line {number}: section repeated")
    sections[version] = set()
    return sections[version]
