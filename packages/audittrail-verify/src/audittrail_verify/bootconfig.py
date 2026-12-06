# SPDX-License-Identifier: Apache-2.0
"""The boot configuration line, read strictly, for SPEC §5 check 7 (§3.4, issue #73).

A `boot` record carries only the sha256 of this line, so the verifier is given the line and
compares hashes; that is where it learns `heartbeat_s`. The file is the verifier's
configuration, as the keyring and the reasons file are: one that is not exactly the §3.4
line and a newline is `BadBootConfig`, which the CLI reports as exit 3. Imports nothing from
`audittrail`, which builds the same line with its own code.
"""

from __future__ import annotations

import dataclasses
import hashlib
import re
from pathlib import Path

_POSITIVE = r"([1-9][0-9]{0,15})"
_LINE = re.compile(
    rf"heartbeat_s={_POSITIVE};anchor_max_s={_POSITIVE};anchor_every={_POSITIVE};"
    r"truncated_bytes=(0|[1-9][0-9]{0,15})\n",
    re.ASCII,
)
_INT_LIMIT = 2**53


class BadBootConfig(ValueError):
    """The boot configuration file is not exactly one SPEC §3.4 line. Nothing in it is usable."""


@dataclasses.dataclass(frozen=True, slots=True)
class BootConfig:
    """What check 7 needs from the line: its hash and its `heartbeat_s`. Not the other numbers."""

    line_hash: str
    heartbeat_s: int


def load_boot_config(path: Path) -> BootConfig:
    """Read the file and parse it. Lets OS errors propagate; the CLI maps them to exit 3."""
    return parse_boot_config(Path(path).read_bytes())


def parse_boot_config(data: bytes) -> BootConfig:
    """Parse the whole file's bytes: the §3.4 line and its newline, and nothing else.

    Each number is decimal with no sign or leading zero and is below 2^53; the three
    cadences are at least 1. Raises `BadBootConfig` on anything else: a second line, a
    space, a missing or reordered name, a missing newline. The hash is of the line without
    its newline, which is what a `boot` record's `oracle_ref` holds. Does not trim anything
    and does not check that any log was written under this configuration; that is check 7.
    """
    if type(data) is not bytes:
        raise BadBootConfig("boot configuration is not bytes")
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as e:
        raise BadBootConfig("boot configuration is not ASCII") from e
    match = _LINE.fullmatch(text)
    if match is None:
        raise BadBootConfig("boot configuration is not the SPEC §3.4 line and a newline")
    if any(int(number) >= _INT_LIMIT for number in match.groups()):
        raise BadBootConfig("boot configuration has a number that is not below 2^53")
    line_hash = "sha256:" + hashlib.sha256(data[:-1]).hexdigest()
    return BootConfig(line_hash=line_hash, heartbeat_s=int(match.group(1)))
