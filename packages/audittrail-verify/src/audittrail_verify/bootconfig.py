# SPDX-License-Identifier: Apache-2.0
"""The boot configuration line, read strictly, for SPEC §5 check 7 (§3.4, issue #73).

A `boot` record carries only the sha256 of this line, so the verifier is given the line and
compares hashes; that is where it learns `heartbeat_s`. The file is the verifier's
configuration, as the keyring and the reasons file are: one that is not exactly the §3.4
line and a newline is `BadBootConfig`, which the CLI reports as exit 3. The line given ends
`truncated_bytes=0`: the count belongs to one boot and not to the configuration, and a boot
that discarded bytes hashes the same line with its own count from 1 to `MAX_LINE_BYTES`
there (issue #82). Imports nothing from `audittrail`, which builds the same line with its
own code.
"""

from __future__ import annotations

import dataclasses
import hashlib
import re
from pathlib import Path

from audittrail_verify.canonical import MAX_LINE_BYTES

_POSITIVE = r"([1-9][0-9]{0,15})"
_LINE = re.compile(
    rf"heartbeat_s={_POSITIVE};anchor_max_s={_POSITIVE};anchor_every={_POSITIVE};"
    r"truncated_bytes=0\n",
    re.ASCII,
)
_INT_LIMIT = 2**53


class BadBootConfig(ValueError):
    """The boot configuration file is not exactly one SPEC §3.4 line. Nothing in it is usable."""


@dataclasses.dataclass(frozen=True, slots=True)
class BootConfig:
    """What check 7 needs from the line: its hash, its `heartbeat_s`, the truncated hashes.

    `truncated_hashes` holds the hash of the line with each count from 1 to `MAX_LINE_BYTES`
    in place of its final 0: what a `boot` record written after a discard may carry. Not the
    other numbers, and not the count any one boot discarded.
    """

    line_hash: str
    heartbeat_s: int
    truncated_hashes: frozenset[str]


def load_boot_config(path: Path) -> BootConfig:
    """Read the file and parse it. Lets OS errors propagate; the CLI maps them to exit 3."""
    return parse_boot_config(Path(path).read_bytes())


def parse_boot_config(data: bytes) -> BootConfig:
    """Parse the whole file's bytes: the §3.4 line and its newline, and nothing else.

    Each cadence is decimal with no sign or leading zero, at least 1 and below 2^53, and
    `truncated_bytes` is 0. Raises `BadBootConfig` on anything else: a second line, a
    space, a missing or reordered name, a missing newline, a count other than 0 (issue
    #82). The hash is of the line without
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
    return BootConfig(
        line_hash=_hash_of(data[:-1]),
        heartbeat_s=int(match.group(1)),
        truncated_hashes=_truncated_hashes(data[:-2]),
    )


def _truncated_hashes(stem: bytes) -> frozenset[str]:
    """Hash `stem` followed by each count from 1 to `MAX_LINE_BYTES`, in decimal.

    `stem` is the configuration line up to and including `truncated_bytes=`. The longest
    fragment a `Log` discards is the longest record line (SPEC §4), so no boot carries a
    count outside this range. Does not include the count 0.
    """
    return frozenset(_hash_of(stem + str(n).encode("ascii")) for n in range(1, MAX_LINE_BYTES + 1))


def _hash_of(data: bytes) -> str:
    """`sha256:<hex>` of the bytes given. Does not strip a newline."""
    return "sha256:" + hashlib.sha256(data).hexdigest()
