"""The gate stub: every request becomes a signed decision line, or no answer at all (I10).

The log directory and keyring are the test's temp dir; the signer is a `SoftwareSigner`
under `AUDITTRAIL_DEV=1`. Nothing here reads the published test seed.
"""

from __future__ import annotations

import hashlib
import http.client
import os
import threading
import time
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import gate_stub
import pytest
from audittrail.keyring import Keyring
from audittrail.log import LogUnavailable
from audittrail.reasons import ReasonsError
from audittrail.record import ZERO_HASH, Record, canonical_bytes
from audittrail_verify.bootconfig import load_boot_config
from audittrail_verify.checks import verify
from audittrail_verify.keyring import load_keyring
from audittrail_verify.reasons import load_reasons
from gate_stub import (
    APP,
    HEARTBEAT_S,
    MAX_BODY_BYTES,
    MAX_ORACLE_BYTES,
    Gate,
    open_gate,
    serve,
)

ORACLE_FILE = b'{"acct-1":100}\n'
REASONS = Path(__file__).resolve().parents[3] / "spec" / "reasons.txt"
BOOT_CONFIG = Path(__file__).resolve().parents[3] / "deploy" / "boot-config.txt"
"""The configuration line the compose files hand the verifier (SPEC §5 check 7, issue #73)."""
"""The oracle file the tests start from: one canonical line, account to allowed amount."""


def cart(account: str, amount: int) -> bytes:
    """The canonical bytes of a cart, as the consumer computes them."""
    return canonical_bytes({"account": account, "amount": amount})


def sha256(data: bytes) -> str:
    """`sha256:<hex>` of `data`."""
    return "sha256:" + hashlib.sha256(data).hexdigest()


REAL_MONOTONIC_S = gate_stub._monotonic_s
"""The stub's own clock function, kept before any test replaces it."""

BOOT_S = 1000.0
"""What the stub's monotonic clock reads when a test's gate boots."""


class Clock:
    """The stub's monotonic clock under a test's control. `s` is what it reads, in seconds."""

    def __init__(self) -> None:
        """Start at `BOOT_S`."""
        self.s = BOOT_S


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    """Replace the stub's monotonic clock. Does not touch the wall clock or the log's clocks."""
    held = Clock()
    monkeypatch.setattr(gate_stub, "_monotonic_s", lambda: held.s)
    return held


@pytest.fixture
def gate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, clock: Clock) -> Gate:
    """A gate with its log under tmp_path/log and its keyring at tmp_path/keyring.json.

    It boots with the stub's clock reading `BOOT_S`.
    """
    monkeypatch.setenv("AUDITTRAIL_DEV", "1")
    (tmp_path / "log").mkdir()
    (tmp_path / "oracle.json").write_bytes(ORACLE_FILE)
    return open_gate(
        tmp_path / "log", tmp_path / "keyring.json", "skeleton", tmp_path / "oracle.json", REASONS
    )


def test_a_matching_cart_is_approved_and_bound_to_its_bytes(gate: Gate) -> None:
    """The line is a decision record: approve, oracle match, cart_hash of the request bytes."""
    body = cart("acct-1", 100)
    record = Record.from_line(gate.decide(body))
    assert (record.type, record.decision, record.oracle) == ("decision", "approve", "match")
    assert record.reason == "R_ORACLE_MATCH"
    assert record.cart_hash == sha256(body)
    assert record.app == APP
    assert record.oracle_ref == sha256(canonical_bytes({"account": "acct-1", "amount": 100}))


def test_a_cart_the_oracle_contradicts_is_rejected(gate: Gate) -> None:
    """Same account, different amount: logged as a reject with the oracle's answer hashed."""
    record = Record.from_line(gate.decide(cart("acct-1", 101)))
    assert (record.decision, record.oracle, record.reason) == (
        "reject",
        "mismatch",
        "R_ORACLE_MISMATCH",
    )
    assert record.cart_hash == sha256(cart("acct-1", 101))
    assert record.oracle_ref == sha256(canonical_bytes({"account": "acct-1", "amount": 100}))


def test_an_unknown_account_is_rejected_without_consulting(gate: Gate) -> None:
    """No oracle entry: reject, `not_consulted`, zero-hash oracle_ref."""
    record = Record.from_line(gate.decide(cart("nobody", 1)))
    assert (record.decision, record.oracle, record.reason) == (
        "reject",
        "not_consulted",
        "R_POLICY_DENY",
    )
    assert record.oracle_ref == ZERO_HASH


@pytest.mark.parametrize(
    "body",
    [
        b'{"account": "acct-1", "amount": 100}',
        b'{"amount":100,"account":"acct-1"}',
        b'{"account":"acct-1","amount":100.0}',
        b"[1]",
        b"",
        b"\xff",
        b'{"account":"acct-1","amount":100}\n',
    ],
    ids=["spaces", "unsorted", "float", "array", "empty", "non-ascii", "newline"],
)
def test_a_non_canonical_cart_is_rejected_as_a_parse_failure(gate: Gate, body: bytes) -> None:
    """The gate never normalizes a request; it logs a reject naming the bytes it refused."""
    record = Record.from_line(gate.decide(body))
    assert (record.decision, record.oracle, record.reason) == ("reject", "not_consulted", "R_PARSE")
    assert record.cart_hash == sha256(body)
    assert record.oracle_ref == ZERO_HASH


def verified(files: list[Path], tmp_path: Path) -> dict[str, Any]:
    """The verifier's report on `files`, under the gate's keyring, the committed deploy
    configuration and the wall clock. Runs every check the verifier has."""
    return verify(
        files,
        load_keyring(tmp_path / "keyring.json"),
        load_reasons(REASONS),
        load_boot_config(BOOT_CONFIG),
        datetime.now(UTC),
    )


def test_every_decision_is_on_disk_and_the_verifier_accepts_the_log(
    gate: Gate, tmp_path: Path
) -> None:
    """Boot plus three decisions in seq order, chain intact, signed under the written keyring."""
    for body in (cart("acct-1", 100), cart("acct-1", 5), b"junk"):
        gate.decide(body)
    [log] = sorted((tmp_path / "log").glob("*.jsonl"))
    report = verified([log], tmp_path)
    assert report["first_failing_check"] is None
    assert report["records"] == 4
    assert report["prefix_unverified"] is False


def test_the_gate_boots_under_the_configuration_the_deploy_directory_commits(
    gate: Gate, tmp_path: Path
) -> None:
    """`deploy/boot-config.txt` hashes to the stub's boot record and names its cadence.

    The file is the operator's copy of what the gate should be running; a stub whose
    cadence changes without it fails here and in `make skeleton`.
    """
    [log] = sorted((tmp_path / "log").glob("*.jsonl"))
    boot = Record.from_line(log.read_bytes().split(b"\n")[0])
    config = load_boot_config(BOOT_CONFIG)
    assert boot.type == "boot"
    assert boot.oracle_ref == config.line_hash
    assert config.heartbeat_s == HEARTBEAT_S


def test_the_keyring_file_is_one_canonical_line_for_the_gate_key(
    gate: Gate, tmp_path: Path
) -> None:
    """Loads strictly; names the log and one gate key; the first receipt verifies under it."""
    keyring = Keyring.load(tmp_path / "keyring.json")
    assert keyring.log_id == "skeleton"
    record = Record.from_line(gate.decide(cart("acct-1", 100)))
    keyring.check_record_signature(record)


def test_a_log_failure_is_no_decision(gate: Gate, monkeypatch: pytest.MonkeyPatch) -> None:
    """When the log refuses, the gate raises; it never answers with an unlogged line (I10)."""

    def refuse(fields: object) -> None:
        """Stand in for `Log.record` and refuse."""
        raise LogUnavailable("planted")

    monkeypatch.setattr(gate._log, "record", refuse)
    with pytest.raises(LogUnavailable):
        gate.decide(cart("acct-1", 100))


def test_the_gate_cannot_open_outside_dev(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Without `AUDITTRAIL_DEV=1` there is no signer and so no gate (I12)."""
    monkeypatch.delenv("AUDITTRAIL_DEV", raising=False)
    with pytest.raises(RuntimeError):
        open_gate(
            tmp_path, tmp_path / "keyring.json", "skeleton", tmp_path / "oracle.json", REASONS
        )


@pytest.fixture
def server(gate: Gate) -> Iterator[tuple[Gate, int]]:
    """The gate served on an ephemeral port in a thread; shut down after the test."""
    httpd = serve(gate, 0)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield gate, httpd.server_address[1]
    finally:
        httpd.shutdown()
        httpd.server_close()


def post(port: int, path: str, body: bytes) -> tuple[int, bytes]:
    """POST `body` and return (status, response body)."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("POST", path, body=body, headers={"Content-Length": str(len(body))})
    response = conn.getresponse()
    return response.status, response.read()


def test_over_http_the_body_is_the_line_and_health_answers(server: tuple[Gate, int]) -> None:
    """POST /decide returns the record line without a newline; GET /health is 200 once booted."""
    _, port = server
    status, line = post(port, "/decide", cart("acct-1", 100))
    assert status == 200
    assert Record.from_line(line).decision == "approve"
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("GET", "/health")
    assert conn.getresponse().status == 200


def test_over_http_a_log_failure_is_503_with_no_body(
    server: tuple[Gate, int], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The HTTP layer adds no answer of its own: a refused log is 503 and nothing else."""
    gate, port = server

    def refuse(fields: object) -> None:
        """Stand in for `Log.record` and refuse."""
        raise LogUnavailable("planted")

    monkeypatch.setattr(gate._log, "record", refuse)
    status, body = post(port, "/decide", cart("acct-1", 100))
    assert (status, body) == (503, b"")


def log_lines(tmp_path: Path) -> int:
    """How many lines the gate's one log file holds."""
    [log] = sorted((tmp_path / "log").glob("*.jsonl"))
    return log.read_bytes().count(b"\n")


def test_over_http_other_paths_and_methods_are_404_and_not_logged(
    server: tuple[Gate, int], tmp_path: Path
) -> None:
    """Only POST /decide decides; anything else is 404 and the log still holds the boot alone."""
    _, port = server
    assert post(port, "/other", cart("acct-1", 100))[0] == 404
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("GET", "/decide")
    assert conn.getresponse().status == 404
    assert log_lines(tmp_path) == 1


def test_over_http_an_oversized_body_is_413_and_not_logged(
    server: tuple[Gate, int], tmp_path: Path
) -> None:
    """A body over MAX_BODY_BYTES is never read: 413, empty body, nothing written."""
    _, port = server
    assert post(port, "/decide", b"x" * (MAX_BODY_BYTES + 1)) == (413, b"")
    assert log_lines(tmp_path) == 1


def test_the_gate_writes_the_keyring_and_nothing_else_beside_it(gate: Gate, tmp_path: Path) -> None:
    """Beside the oracle file the test put there, the keyring's directory holds the keyring and
    the log directory only: no seed, no sidecar."""
    assert sorted(p.name for p in tmp_path.iterdir()) == ["keyring.json", "log", "oracle.json"]
    assert sorted(p.name for p in (tmp_path / "log").iterdir()) == [
        "skeleton.0000000000000000.jsonl"
    ]


def test_a_second_gate_on_the_same_log_is_refused_and_leaves_the_keyring_alone(
    gate: Gate, tmp_path: Path
) -> None:
    """A per-boot key cannot adopt an existing log: the second boot is refused before it draws
    a key, the first keyring still verifies the first receipt, and the log did not grow."""
    receipt = Record.from_line(gate.decide(cart("acct-1", 100)))
    before = (tmp_path / "keyring.json").read_bytes()
    with pytest.raises(LogUnavailable, match="genesis only"):
        open_gate(
            tmp_path / "log",
            tmp_path / "keyring.json",
            "skeleton",
            tmp_path / "oracle.json",
            REASONS,
        )
    assert (tmp_path / "keyring.json").read_bytes() == before
    Keyring.load(tmp_path / "keyring.json").check_record_signature(receipt)
    assert log_lines(tmp_path) == 2


@pytest.mark.parametrize(
    ("content", "error"),
    [
        (None, FileNotFoundError),
        (b"[v=1]\nR_ORACLE_MATCH\n", LogUnavailable),
        (
            b"[v=1]\nR_BOOT\nR_BOOT_TRUNCATED\nR_ANCHOR\nR_KEY_ROTATION\nR_ORACLE_MATCH\n",
            LogUnavailable,
        ),
        (b"not a reasons file\n", ReasonsError),
    ],
    ids=["missing", "none-of-its-own-reasons", "no-heartbeat-reason", "malformed"],
)
def test_a_gate_without_a_usable_reasons_file_does_not_boot(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    content: bytes | None,
    error: type[Exception],
) -> None:
    """Missing, lacking the gate's own reasons, lacking only `R_HEARTBEAT` (issue #71), or
    malformed: each raises its own error and no log file is left behind. A file `Reasons`
    refuses leaves no keyring either; one the log refuses leaves the keyring written for
    it, which names a key nothing was signed with. Does not accept one case's error for
    another."""
    monkeypatch.setenv("AUDITTRAIL_DEV", "1")
    (tmp_path / "log").mkdir()
    reasons_path = tmp_path / "reasons.txt"
    if content is not None:
        reasons_path.write_bytes(content)
    with pytest.raises(error) as caught:
        open_gate(
            tmp_path / "log",
            tmp_path / "keyring.json",
            "skeleton",
            tmp_path / "oracle.json",
            reasons_path,
        )
    assert type(caught.value) is error
    assert not list((tmp_path / "log").iterdir())
    assert (tmp_path / "keyring.json").exists() == (error is LogUnavailable)


def test_a_log_directory_that_cannot_be_listed_leaves_no_keyring(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A missing directory is refused before the keyring is written."""
    monkeypatch.setenv("AUDITTRAIL_DEV", "1")
    with pytest.raises(LogUnavailable, match="cannot read the log directory"):
        open_gate(
            tmp_path / "missing",
            tmp_path / "keyring.json",
            "skeleton",
            tmp_path / "oracle.json",
            REASONS,
        )
    assert not (tmp_path / "keyring.json").exists()


@pytest.mark.skipif(os.geteuid() == 0, reason="root lists a directory whatever its mode")
def test_a_second_gate_that_cannot_list_the_log_directory_leaves_the_keyring_alone(
    gate: Gate, tmp_path: Path
) -> None:
    """The log is there and its directory cannot be listed. That is not a directory without
    a log: the second boot is refused, and the keyring that verifies the log is still the
    one on disk."""
    receipt = Record.from_line(gate.decide(cart("acct-1", 100)))
    before = (tmp_path / "keyring.json").read_bytes()
    (tmp_path / "log").chmod(0o000)
    try:
        with pytest.raises(LogUnavailable, match="cannot read the log directory"):
            open_gate(
                tmp_path / "log",
                tmp_path / "keyring.json",
                "skeleton",
                tmp_path / "oracle.json",
                REASONS,
            )
    finally:
        (tmp_path / "log").chmod(0o700)
    assert (tmp_path / "keyring.json").read_bytes() == before
    Keyring.load(tmp_path / "keyring.json").check_record_signature(receipt)


def test_a_gate_whose_keyring_cannot_be_written_opens_no_log(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The keyring path is in a directory that does not exist: no keyring, and no log file."""
    monkeypatch.setenv("AUDITTRAIL_DEV", "1")
    (tmp_path / "log").mkdir()
    with pytest.raises(FileNotFoundError):
        open_gate(
            tmp_path / "log",
            tmp_path / "missing" / "keyring.json",
            "skeleton",
            tmp_path / "oracle.json",
            REASONS,
        )
    assert not list((tmp_path / "log").iterdir())


def _decided(gate: Gate, body: bytes) -> tuple[str, str, str, str]:
    """Decide `body` and return the record's decision, oracle, reason and oracle_ref."""
    record = Record.from_line(gate.decide(body))
    return record.decision, record.oracle, record.reason, record.oracle_ref


UNAVAILABLE = ("reject", "unavailable", "R_ORACLE_UNAVAILABLE", ZERO_HASH)


def test_a_missing_oracle_file_is_a_logged_reject(gate: Gate, tmp_path: Path) -> None:
    """Oracle down: the cart that matched a moment ago is rejected, and the reject is on disk."""
    (tmp_path / "oracle.json").unlink()
    assert _decided(gate, cart("acct-1", 100)) == UNAVAILABLE
    report = verified(sorted((tmp_path / "log").glob("*.jsonl")), tmp_path)
    assert report["first_failing_check"] is None and report["records"] == 2


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"\n",
        b'{"acct-1": 100}\n',
        b'{"acct-1":"100"}\n',
        b'{"acct-1":true}\n',
        b'{"acct-1":null}\n',
        b'{"acct-1":100,"acct-2":"x"}\n',
        b'{"acct-1":100}\n\n',
        b'{"acct-1":100}',
        b'[["acct-1",100]]\n',
        b"\xff\n",
    ],
)
def test_an_oracle_file_that_is_not_a_canonical_table_is_unavailable(
    content: bytes, gate: Gate, tmp_path: Path
) -> None:
    """A table the gate cannot read strictly is no table: nothing in it is believed."""
    (tmp_path / "oracle.json").write_bytes(content)
    assert _decided(gate, cart("acct-1", 100)) == UNAVAILABLE


def test_a_directory_where_the_oracle_file_should_be_is_unavailable(
    gate: Gate, tmp_path: Path
) -> None:
    """An unreadable path of any kind is the oracle being down."""
    (tmp_path / "oracle.json").unlink()
    (tmp_path / "oracle.json").mkdir()
    assert _decided(gate, cart("acct-1", 100)) == UNAVAILABLE


def test_the_oracle_file_is_read_on_every_request(gate: Gate, tmp_path: Path) -> None:
    """Down, back, changed: each decision follows the file as it is at that request."""
    oracle = tmp_path / "oracle.json"
    oracle.unlink()
    assert _decided(gate, cart("acct-1", 100))[1] == "unavailable"
    oracle.write_bytes(ORACLE_FILE)
    assert _decided(gate, cart("acct-1", 100))[:2] == ("approve", "match")
    oracle.write_bytes(b'{"acct-1":250}\n')
    assert _decided(gate, cart("acct-1", 100))[:2] == ("reject", "mismatch")
    assert _decided(gate, cart("acct-1", 250))[:2] == ("approve", "match")


def test_a_cart_that_does_not_parse_is_rejected_without_reading_the_oracle(
    gate: Gate, tmp_path: Path
) -> None:
    """`R_PARSE` comes first: a body that is not a cart is not a question for the oracle."""
    (tmp_path / "oracle.json").unlink()
    assert _decided(gate, b"not a cart")[1:3] == ("not_consulted", "R_PARSE")


def test_a_fifo_where_the_oracle_file_should_be_is_unavailable_and_does_not_wait(
    gate: Gate, tmp_path: Path
) -> None:
    """A pipe has no writer and never will: the gate rejects now and does not block on it."""
    (tmp_path / "oracle.json").unlink()
    os.mkfifo(tmp_path / "oracle.json")
    decided: list[tuple[str, str, str, str]] = []
    thread = threading.Thread(
        target=lambda: decided.append(_decided(gate, cart("acct-1", 100))), daemon=True
    )
    thread.start()
    thread.join(5)
    assert not thread.is_alive()
    assert decided == [UNAVAILABLE]


def _padded_table(length: int) -> bytes:
    """A canonical oracle line of exactly `length` bytes that still allows acct-1 100."""
    frame = b'{"acct-1":100,"":0}\n'
    return b'{"acct-1":100,"' + b"p" * (length - len(frame)) + b'":0}\n'


def test_an_oracle_file_past_the_size_bound_is_unavailable(gate: Gate, tmp_path: Path) -> None:
    """A valid table at the bound is read; the same table one byte longer is not."""
    at_bound, over = _padded_table(MAX_ORACLE_BYTES), _padded_table(MAX_ORACLE_BYTES + 1)
    assert (len(at_bound), len(over)) == (MAX_ORACLE_BYTES, MAX_ORACLE_BYTES + 1)
    (tmp_path / "oracle.json").write_bytes(at_bound)
    assert _decided(gate, cart("acct-1", 100))[:2] == ("approve", "match")
    (tmp_path / "oracle.json").write_bytes(over)
    assert _decided(gate, cart("acct-1", 100)) == UNAVAILABLE


def test_an_oracle_file_the_gate_may_not_read_is_unavailable(gate: Gate, tmp_path: Path) -> None:
    """Permission denied is the oracle being down, like any other failed read."""
    (tmp_path / "oracle.json").chmod(0o000)
    if os.access(tmp_path / "oracle.json", os.R_OK):
        pytest.skip("this user reads files regardless of mode")
    assert _decided(gate, cart("acct-1", 100)) == UNAVAILABLE


def test_an_oracle_path_that_loops_is_unavailable(gate: Gate, tmp_path: Path) -> None:
    """A symlink to itself cannot be opened; that too is a logged reject."""
    (tmp_path / "oracle.json").unlink()
    (tmp_path / "oracle.json").symlink_to(tmp_path / "oracle.json")
    assert _decided(gate, cart("acct-1", 100)) == UNAVAILABLE


def test_an_oracle_path_with_a_nul_byte_is_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A path the operating system refuses outright raises `ValueError`, not `OSError`; the
    cart is still rejected and logged, and nothing but `LogUnavailable` leaves `decide`."""
    monkeypatch.setenv("AUDITTRAIL_DEV", "1")
    (tmp_path / "log").mkdir()
    gate = open_gate(
        tmp_path / "log", tmp_path / "keyring.json", "skeleton", Path("a\x00b"), REASONS
    )
    assert _decided(gate, cart("acct-1", 100)) == UNAVAILABLE


@pytest.mark.parametrize("account", ['["acct-1"]', '{"a":1}', "1", "null", "true", '""'])
def test_an_account_that_is_not_a_known_string_is_denied_not_an_error(
    account: str, gate: Gate
) -> None:
    """A cart whose `account` is a list, an object or anything else the table cannot hold is a
    logged `R_POLICY_DENY`; no lookup is attempted with it and no exception leaves `decide`."""
    body = b'{"account":' + account.encode("ascii") + b',"amount":100}'
    assert _decided(gate, body)[2] == "R_POLICY_DENY"


def test_a_fifo_with_a_valid_table_waiting_in_it_is_still_unavailable(
    gate: Gate, tmp_path: Path
) -> None:
    """The oracle is a regular file or it is down: a table offered through a pipe is not read."""
    (tmp_path / "oracle.json").unlink()
    os.mkfifo(tmp_path / "oracle.json")
    writer = os.open(tmp_path / "oracle.json", os.O_RDWR | os.O_NONBLOCK)
    try:
        os.write(writer, ORACLE_FILE)
        assert _decided(gate, cart("acct-1", 100)) == UNAVAILABLE
    finally:
        os.close(writer)


# --- heartbeats ------------------------------------------------------------------


def types_logged(tmp_path: Path) -> list[str]:
    """The `type` of every record in the gate's one log file, in order."""
    [log] = sorted((tmp_path / "log").glob("*.jsonl"))
    return [Record.from_line(line).type for line in log.read_bytes().splitlines()]


def test_the_stub_times_heartbeats_on_the_monotonic_clock() -> None:
    """The function the tests replace is `time.monotonic`, not the wall clock."""
    assert abs(REAL_MONOTONIC_S() - time.monotonic()) < 1.0
    assert abs(REAL_MONOTONIC_S() - time.time()) > 1.0


def test_the_serving_loop_writes_a_heartbeat_when_the_cadence_has_passed_and_not_before(
    gate: Gate, tmp_path: Path, clock: Clock
) -> None:
    """`service_actions` is what `serve_forever` calls on every pass. A millisecond short of
    `HEARTBEAT_S` after boot it writes nothing; at `HEARTBEAT_S` it writes one heartbeat; a
    second pass at the same instant writes nothing; the next is due `HEARTBEAT_S` after the
    first, not after boot."""
    httpd = serve(gate, 0)
    try:
        clock.s = BOOT_S + HEARTBEAT_S - 0.001
        httpd.service_actions()
        assert types_logged(tmp_path) == ["boot"]
        clock.s = BOOT_S + HEARTBEAT_S
        httpd.service_actions()
        assert types_logged(tmp_path) == ["boot", "heartbeat"]
        httpd.service_actions()
        clock.s = BOOT_S + 2 * HEARTBEAT_S - 0.001
        httpd.service_actions()
        assert types_logged(tmp_path) == ["boot", "heartbeat"]
        clock.s = BOOT_S + 2 * HEARTBEAT_S
        httpd.service_actions()
        assert types_logged(tmp_path) == ["boot", "heartbeat", "heartbeat"]
    finally:
        httpd.server_close()


def test_a_decision_does_not_put_the_next_heartbeat_off(
    gate: Gate, tmp_path: Path, clock: Clock
) -> None:
    """The cadence runs from the last heartbeat or boot, not from the last record: a gate
    that decides a cart every second still writes its heartbeat at `HEARTBEAT_S`."""
    httpd = serve(gate, 0)
    try:
        for second in range(1, HEARTBEAT_S):
            clock.s = BOOT_S + second
            gate.decide(cart("acct-1", 100))
            httpd.service_actions()
        assert set(types_logged(tmp_path)[1:]) == {"decision"}
        clock.s = BOOT_S + HEARTBEAT_S
        httpd.service_actions()
        assert types_logged(tmp_path)[-1] == "heartbeat"
    finally:
        httpd.server_close()


def test_the_cadence_the_stub_keeps_is_the_one_its_boot_record_names(
    gate: Gate, tmp_path: Path
) -> None:
    """The boot record's `oracle_ref` hashes the cadence the log was opened with (SPEC §3.4);
    a verifier reads `heartbeat_s` from there, so the stub's constant must be that value.

    Does not show the constant is passed to `Log`: while it equals `Log`'s own default, a
    stub that passed nothing would write the same boot record."""
    [log] = sorted((tmp_path / "log").glob("*.jsonl"))
    boot = Record.from_line(log.read_bytes().splitlines()[0])
    config = f"heartbeat_s={HEARTBEAT_S};anchor_max_s=900;anchor_every=1000;truncated_bytes=0"
    assert boot.oracle_ref == sha256(config.encode("ascii"))


def test_a_heartbeat_carries_the_decisions_since_the_last_and_the_verifier_accepts_the_log(
    gate: Gate, tmp_path: Path, clock: Clock
) -> None:
    """Two decisions, a heartbeat, one decision, a heartbeat: `since_hb` 2 then 1, and the
    verifier finds no failing check in the six records."""
    httpd = serve(gate, 0)
    try:
        gate.decide(cart("acct-1", 100))
        gate.decide(cart("acct-1", 5))
        clock.s = BOOT_S + HEARTBEAT_S
        httpd.service_actions()
        gate.decide(b"junk")
        clock.s = BOOT_S + 2 * HEARTBEAT_S
        httpd.service_actions()
    finally:
        httpd.server_close()
    [log] = sorted((tmp_path / "log").glob("*.jsonl"))
    records = [Record.from_line(line) for line in log.read_bytes().splitlines()]
    assert [(r.type, r.since_hb) for r in records] == [
        ("boot", 0),
        ("decision", 0),
        ("decision", 0),
        ("heartbeat", 2),
        ("decision", 0),
        ("heartbeat", 1),
    ]
    report = verified([log], tmp_path)
    assert report["first_failing_check"] is None
    assert report["records"] == 6


def test_serve_forever_itself_writes_the_heartbeat(
    gate: Gate, tmp_path: Path, clock: Clock
) -> None:
    """The real loop, not a direct call: with the cadence passed, one request is served and
    the loop is shut down. `serve_forever` runs `service_actions` on the pass that served the
    request and before it can see the shutdown, so the heartbeat is on disk by then."""
    clock.s = BOOT_S + HEARTBEAT_S
    httpd = serve(gate, 0)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    conn = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=5)
    try:
        conn.request("GET", "/health")
        assert conn.getresponse().status == 200
    finally:
        conn.close()
        httpd.shutdown()
        httpd.server_close()
    thread.join(timeout=5)
    assert not thread.is_alive()
    assert types_logged(tmp_path) == ["boot", "heartbeat"]


def refuse_heartbeat() -> None:
    """Stand in for `Log.heartbeat` and refuse."""
    raise LogUnavailable("planted")


def test_a_heartbeat_the_log_refuses_ends_the_serving_loop(
    gate: Gate, tmp_path: Path, clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A gate that cannot write its heartbeat stops serving: `serve_forever` raises the
    `LogUnavailable` and returns nothing. It does not go on answering requests."""
    monkeypatch.setattr(gate._log, "heartbeat", refuse_heartbeat)
    clock.s = BOOT_S + HEARTBEAT_S
    httpd = serve(gate, 0)
    raised: list[BaseException] = []

    def run() -> None:
        """Serve until the loop ends; keep what ended it."""
        try:
            httpd.serve_forever(poll_interval=0.01)
        except LogUnavailable as e:
            raised.append(e)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(timeout=5)
    try:
        assert not thread.is_alive()
        assert [str(e) for e in raised] == ["planted"]
        assert types_logged(tmp_path) == ["boot"]
    finally:
        httpd.server_close()


def test_a_refused_heartbeat_is_still_due(
    gate: Gate, tmp_path: Path, clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A refusal does not count as a heartbeat written: asked again at the same instant with
    a log that accepts, the gate writes it."""
    clock.s = BOOT_S + HEARTBEAT_S
    with monkeypatch.context() as planted:
        planted.setattr(gate._log, "heartbeat", refuse_heartbeat)
        with pytest.raises(LogUnavailable):
            gate.heartbeat_if_due()
    assert types_logged(tmp_path) == ["boot"]
    gate.heartbeat_if_due()
    assert types_logged(tmp_path) == ["boot", "heartbeat"]
