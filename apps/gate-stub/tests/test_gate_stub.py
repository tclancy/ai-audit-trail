"""The gate stub: every request becomes a signed decision line, or no answer at all (I10).

The log directory and keyring are the test's temp dir; the signer is a `SoftwareSigner`
under `AUDITTRAIL_DEV=1`. Nothing here reads the published test seed.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import os
import stat
import threading
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import audittrail.log as log_module
import gate_stub
import pytest
from audittrail.keyring import Keyring
from audittrail.log import LogUnavailable
from audittrail.reasons import ReasonsError
from audittrail.record import ZERO_HASH, Record, canonical_bytes, parse_object
from audittrail.signing import DOMAIN_ANCHOR_RECEIPT
from audittrail_verify.bootconfig import load_boot_config
from audittrail_verify.checks import verify
from audittrail_verify.keyring import load_keyring
from audittrail_verify.reasons import load_reasons
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from gate_stub import (
    ANCHOR_MAX_S,
    ANCHOR_S,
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
        tmp_path / "log",
        tmp_path / "keyring.json",
        "skeleton",
        tmp_path / "oracle.json",
        REASONS,
        seed_path=tmp_path / "gate.seed",
        anchor_dir=tmp_path / "anchors",
        sink_seed_path=tmp_path / "sink.seed",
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
            tmp_path,
            tmp_path / "keyring.json",
            "skeleton",
            tmp_path / "oracle.json",
            REASONS,
            seed_path=tmp_path / "gate.seed",
            anchor_dir=tmp_path / "anchors",
            sink_seed_path=tmp_path / "sink.seed",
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


def test_the_gate_writes_the_seed_the_keyring_and_nothing_else_beside_them(
    gate: Gate, tmp_path: Path
) -> None:
    """Beside the oracle file the test put there, the directory holds the two seed files,
    the keyring and the log directory only, and the log directory holds the log only. The
    anchor directory is not made before the first anchor."""
    assert sorted(p.name for p in tmp_path.iterdir()) == [
        "gate.seed",
        "keyring.json",
        "log",
        "oracle.json",
        "sink.seed",
    ]
    assert sorted(p.name for p in (tmp_path / "log").iterdir()) == [
        "skeleton.0000000000000000.jsonl"
    ]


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
    refuses leaves no seed and no keyring either; one the log refuses leaves the seed and
    the keyring written for it, a key nothing was signed with. Does not accept one case's
    error for another."""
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
            seed_path=tmp_path / "gate.seed",
            anchor_dir=tmp_path / "anchors",
            sink_seed_path=tmp_path / "sink.seed",
        )
    assert type(caught.value) is error
    assert not list((tmp_path / "log").iterdir())
    assert (tmp_path / "keyring.json").exists() == (error is LogUnavailable)
    assert (tmp_path / "gate.seed").exists() == (error is LogUnavailable)


def test_a_log_directory_that_cannot_be_listed_leaves_no_seed_and_no_keyring(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A missing directory is refused before the seed or the keyring is written."""
    monkeypatch.setenv("AUDITTRAIL_DEV", "1")
    with pytest.raises(LogUnavailable, match="cannot read the log directory"):
        open_gate(
            tmp_path / "missing",
            tmp_path / "keyring.json",
            "skeleton",
            tmp_path / "oracle.json",
            REASONS,
            seed_path=tmp_path / "gate.seed",
            anchor_dir=tmp_path / "anchors",
            sink_seed_path=tmp_path / "sink.seed",
        )
    assert not (tmp_path / "keyring.json").exists()
    assert not (tmp_path / "gate.seed").exists()


@pytest.mark.skipif(os.geteuid() == 0, reason="root lists a directory whatever its mode")
def test_a_second_gate_that_cannot_list_the_log_directory_leaves_the_keyring_alone(
    gate: Gate, tmp_path: Path
) -> None:
    """The log is there and its directory cannot be listed. That is not a directory without
    a log: the second boot is refused, and the seed and the keyring that verifies the log
    are still the ones on disk."""
    receipt = Record.from_line(gate.decide(cart("acct-1", 100)))
    before = (tmp_path / "keyring.json").read_bytes()
    seed_before = (tmp_path / "gate.seed").read_bytes()
    (tmp_path / "log").chmod(0o000)
    try:
        with pytest.raises(LogUnavailable, match="cannot read the log directory"):
            open_gate(
                tmp_path / "log",
                tmp_path / "keyring.json",
                "skeleton",
                tmp_path / "oracle.json",
                REASONS,
                seed_path=tmp_path / "gate.seed",
                anchor_dir=tmp_path / "anchors",
                sink_seed_path=tmp_path / "sink.seed",
            )
    finally:
        (tmp_path / "log").chmod(0o700)
    assert (tmp_path / "keyring.json").read_bytes() == before
    assert (tmp_path / "gate.seed").read_bytes() == seed_before
    Keyring.load(tmp_path / "keyring.json").check_record_signature(receipt)


def test_a_gate_whose_keyring_cannot_be_written_opens_no_log(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The keyring path is in a directory that does not exist: no keyring, and no log file.
    The seed was stored first and stays: the next start uses it."""
    monkeypatch.setenv("AUDITTRAIL_DEV", "1")
    (tmp_path / "log").mkdir()
    with pytest.raises(FileNotFoundError):
        open_gate(
            tmp_path / "log",
            tmp_path / "missing" / "keyring.json",
            "skeleton",
            tmp_path / "oracle.json",
            REASONS,
            seed_path=tmp_path / "gate.seed",
            anchor_dir=tmp_path / "anchors",
            sink_seed_path=tmp_path / "sink.seed",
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
        tmp_path / "log",
        tmp_path / "keyring.json",
        "skeleton",
        Path("a\x00b"),
        REASONS,
        seed_path=tmp_path / "gate.seed",
        anchor_dir=tmp_path / "anchors",
        sink_seed_path=tmp_path / "sink.seed",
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


# --- anchors: the serving loop, the file sink and its seed (SPEC §4, §12.1; issue #53) ---


def receipts(tmp_path: Path) -> dict[str, dict[str, Any]]:
    """Every receipt in the gate's anchor directory, parsed strictly, by path under it."""
    root = tmp_path / "anchors"
    return {
        str(p.relative_to(root)): parse_object(p.read_bytes().removesuffix(b"\n"))
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def public_key_of(seed_path: Path) -> Ed25519PublicKey:
    """The public key of the seed the stub stored at `seed_path`. Draws nothing."""
    return Ed25519PrivateKey.from_private_bytes(seed_path.read_bytes()).public_key()


@pytest.fixture
def log_clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    """The clock `Log` measures `anchor_max_s` on, under the test's control, in seconds.

    A test asks for it before `gate`, so that the log boots with this clock at `BOOT_S`."""
    held = Clock()
    monkeypatch.setattr(log_module, "_monotonic_ns", lambda: int(held.s * 1_000_000_000))
    return held


def test_the_anchor_cadence_is_a_third_of_the_limit_and_the_limit_is_the_boot_records() -> None:
    """After one failed attempt one more is due before the limit; the third is due at it.
    `test_the_cadence_the_stub_keeps` pins the 900 the boot record names."""
    assert (ANCHOR_S, ANCHOR_MAX_S) == (300, 900)


def test_the_gate_anchors_when_the_cadence_has_passed_and_not_before(
    gate: Gate, tmp_path: Path, clock: Clock
) -> None:
    """A millisecond short of `ANCHOR_S` after boot nothing is sent; at `ANCHOR_S` the head
    is anchored once; the next is due `ANCHOR_S` after that one."""
    clock.s = BOOT_S + ANCHOR_S - 0.001
    gate.anchor_if_due()
    assert types_logged(tmp_path) == ["boot"]
    assert not (tmp_path / "anchors").exists()
    clock.s = BOOT_S + ANCHOR_S
    gate.anchor_if_due()
    gate.anchor_if_due()
    assert types_logged(tmp_path) == ["boot", "anchor"]
    clock.s = BOOT_S + 2 * ANCHOR_S - 0.001
    gate.anchor_if_due()
    assert types_logged(tmp_path) == ["boot", "anchor"]
    clock.s = BOOT_S + 2 * ANCHOR_S
    gate.anchor_if_due()
    assert types_logged(tmp_path) == ["boot", "anchor", "anchor"]


def test_the_receipt_names_the_head_and_the_anchor_record_names_the_receipt(
    gate: Gate, tmp_path: Path, clock: Clock
) -> None:
    """One receipt at `<log_id>/<seq>.json`, signed as `sink-dev-1`, for the boot record's
    hash; the anchor record carries that hash and the hash of the receipt line."""
    clock.s = BOOT_S + ANCHOR_S
    gate.anchor_if_due()
    [log] = sorted((tmp_path / "log").glob("*.jsonl"))
    boot_line, anchor_line = log.read_bytes().splitlines()
    [(name, receipt)] = receipts(tmp_path).items()
    assert name == "skeleton/0000000000000000.json"
    assert (receipt["sink"], receipt["seq"], receipt["log_id"]) == ("sink-dev-1", 0, "skeleton")
    assert receipt["head"] == sha256(boot_line)
    anchor = Record.from_line(anchor_line)
    stored = (tmp_path / "anchors" / name).read_bytes().removesuffix(b"\n")
    assert (anchor.cart_hash, anchor.oracle_ref) == (sha256(boot_line), sha256(stored))
    signed = canonical_bytes({k: v for k, v in receipt.items() if k != "sig"})
    sig = base64.b64decode(receipt["sig"].removeprefix("ed25519:"))
    public_key_of(tmp_path / "sink.seed").verify(sig, DOMAIN_ANCHOR_RECEIPT + signed)
    with pytest.raises(InvalidSignature):
        public_key_of(tmp_path / "gate.seed").verify(sig, DOMAIN_ANCHOR_RECEIPT + signed)
    assert verified([log], tmp_path)["first_failing_check"] is None


def test_serve_forever_itself_anchors(gate: Gate, tmp_path: Path, clock: Clock) -> None:
    """The real loop: with both cadences passed it writes the heartbeat, then the anchor."""
    clock.s = BOOT_S + ANCHOR_S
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
    assert types_logged(tmp_path) == ["boot", "heartbeat", "anchor"]


def test_an_anchor_that_fails_is_reported_and_tried_again_only_a_cadence_later(
    gate: Gate, tmp_path: Path, clock: Clock, capfd: pytest.CaptureFixture[str]
) -> None:
    """With the sink's directory unusable the gate goes on, says so on stderr, and does not
    try on every pass; once the sink is back the next attempt due anchors."""
    (tmp_path / "anchors").write_bytes(b"in the way")
    clock.s = BOOT_S + ANCHOR_S
    gate.anchor_if_due()
    assert "gate-stub: anchor failed: the anchor sink raised AnchorError" in capfd.readouterr().err
    (tmp_path / "anchors").unlink()
    gate.anchor_if_due()
    clock.s = BOOT_S + 2 * ANCHOR_S - 0.001
    gate.anchor_if_due()
    assert types_logged(tmp_path) == ["boot"]
    assert capfd.readouterr().err == ""
    clock.s = BOOT_S + 2 * ANCHOR_S
    gate.anchor_if_due()
    assert types_logged(tmp_path) == ["boot", "heartbeat", "anchor"]
    assert sorted(receipts(tmp_path)) == ["skeleton/0000000000000001.json"]


def test_only_a_log_refusal_is_caught_when_an_anchor_fails(
    gate: Gate, clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Anything else out of `Log.anchor` leaves the loop, as a refused heartbeat does."""

    def broken() -> None:
        """Stand in for `Log.anchor` and fail with something that is not a refusal."""
        raise RuntimeError("planted")

    monkeypatch.setattr(gate._log, "anchor", broken)
    clock.s = BOOT_S + ANCHOR_S
    with pytest.raises(RuntimeError, match="planted"):
        gate.anchor_if_due()


def test_with_the_sink_down_past_the_limit_no_cart_is_decided_until_an_anchor_succeeds(
    log_clock: Clock, gate: Gate, tmp_path: Path, clock: Clock
) -> None:
    """The M3 "done when", in one process: at the limit a cart is still decided; past it
    the log refuses and writes no line (a 503 over HTTP, as any refusal is); after the sink
    is back and the next attempt, carts are decided again."""
    (tmp_path / "anchors").write_bytes(b"in the way")
    for attempt in (1, 2, 3):
        clock.s = log_clock.s = BOOT_S + attempt * ANCHOR_S
        gate.anchor_if_due()
    assert Record.from_line(gate.decide(cart("acct-1", 100))).decision == "approve"
    clock.s = log_clock.s = BOOT_S + ANCHOR_MAX_S
    assert Record.from_line(gate.decide(cart("acct-1", 100))).decision == "approve"
    clock.s = log_clock.s = BOOT_S + ANCHOR_MAX_S + 1
    before = log_lines(tmp_path)
    with pytest.raises(LogUnavailable, match="anchor_max_s"):
        gate.decide(cart("acct-1", 100))
    assert log_lines(tmp_path) == before
    (tmp_path / "anchors").unlink()
    clock.s = log_clock.s = BOOT_S + 4 * ANCHOR_S
    gate.anchor_if_due()
    assert types_logged(tmp_path)[-1] == "anchor"
    assert Record.from_line(gate.decide(cart("acct-1", 100))).decision == "approve"


def test_the_sink_seed_is_drawn_once_kept_private_and_used_again_after_a_restart(
    gate: Gate, tmp_path: Path, clock: Clock
) -> None:
    """32 bytes, mode 0600, not the gate's seed, and the same bytes after a second boot."""
    path = tmp_path / "sink.seed"
    seed = path.read_bytes()
    assert len(seed) == 32
    assert seed != (tmp_path / "gate.seed").read_bytes()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    reopened(tmp_path)
    assert path.read_bytes() == seed


def test_a_log_from_before_the_sink_gets_a_sink_seed_at_its_next_start(
    gate: Gate, tmp_path: Path
) -> None:
    """A gate whose log exists and whose sink seed does not draws one and boots: no keyring
    names the sink's key, so a new one breaks nothing."""
    (tmp_path / "sink.seed").unlink()
    reopened(tmp_path)
    assert len((tmp_path / "sink.seed").read_bytes()) == 32
    assert types_logged(tmp_path) == ["boot", "boot"]


def test_a_sink_seed_file_that_is_not_private_opens_no_gate(gate: Gate, tmp_path: Path) -> None:
    """The sink's seed is held to the gate seed's rules, and a refusal writes no boot record."""
    (tmp_path / "sink.seed").chmod(0o644)
    with pytest.raises(LogUnavailable, match="not a regular file private to its owner"):
        reopened(tmp_path)
    assert types_logged(tmp_path) == ["boot"]


@pytest.mark.parametrize("name", ["GATE_ANCHOR_DIR", "GATE_SINK_SEED"])
def test_main_without_a_place_for_the_sink_starts_no_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    """Neither has a default: a missing one is a `KeyError` and no log."""
    set_main_env(tmp_path, monkeypatch)
    monkeypatch.delenv(name)
    with pytest.raises(KeyError, match=name):
        gate_stub.main()
    assert not list((tmp_path / "log").iterdir())


def test_main_prints_neither_seed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    """`main` puts the sink's seed at `GATE_SINK_SEED` and prints it in no form."""
    set_main_env(tmp_path, monkeypatch)
    assert gate_stub.main() == 0
    printed = capfd.readouterr()
    for form in seed_forms((tmp_path / "sink.seed").read_bytes()):
        assert form not in printed.out + printed.err


# --- the dev seed, and a gate that boots onto its own log (TASKS.md "Fast restart") ----


def reopened(tmp_path: Path, reasons: Path = REASONS) -> Gate:
    """Open a gate on the directories the `gate` fixture used, as a restarted process does."""
    return open_gate(
        tmp_path / "log",
        tmp_path / "keyring.json",
        "skeleton",
        tmp_path / "oracle.json",
        reasons,
        seed_path=tmp_path / "gate.seed",
        anchor_dir=tmp_path / "anchors",
        sink_seed_path=tmp_path / "sink.seed",
    )


def state_of(tmp_path: Path) -> dict[str, bytes]:
    """The bytes of the seed, the keyring and every log file, by name."""
    files = [tmp_path / "gate.seed", tmp_path / "keyring.json", *(tmp_path / "log").iterdir()]
    return {f.name: f.read_bytes() for f in files if f.is_file()}


def test_a_gate_restarted_on_its_own_log_goes_on_under_the_same_key(
    gate: Gate, tmp_path: Path
) -> None:
    """A second gate on the same directories writes a boot record at the next `seq` and
    decides again. The seed and the keyring are byte for byte what the first gate left, both
    receipts verify under that keyring, and the verifier fails no check on the whole log."""
    first = Record.from_line(gate.decide(cart("acct-1", 100)))
    before = state_of(tmp_path)
    second = Record.from_line(reopened(tmp_path).decide(cart("acct-1", 100)))
    after = state_of(tmp_path)
    assert (after["gate.seed"], after["keyring.json"]) == (
        before["gate.seed"],
        before["keyring.json"],
    )
    assert (first.seq, second.seq) == (1, 3)
    keyring = Keyring.load(tmp_path / "keyring.json")
    keyring.check_record_signature(first)
    keyring.check_record_signature(second)
    report = verified([tmp_path / "log" / "skeleton.0000000000000000.jsonl"], tmp_path)
    assert (report["first_failing_check"], report["failures"], report["records"]) == (None, [], 4)
    assert report["prefix_unverified"] is False
    lines = (tmp_path / "log" / "skeleton.0000000000000000.jsonl").read_bytes().split(b"\n")
    assert [Record.from_line(line).type for line in lines[:-1]] == [
        "boot",
        "decision",
        "boot",
        "decision",
    ]


def test_the_seed_file_is_32_bytes_only_its_owner_can_read(gate: Gate, tmp_path: Path) -> None:
    """Mode 0600, a regular file, exactly the seed."""
    seed = tmp_path / "gate.seed"
    assert seed.is_file()
    assert not seed.is_symlink()
    assert len(seed.read_bytes()) == 32
    assert seed.stat().st_mode & 0o777 == 0o600


def test_the_seed_is_in_no_other_file_the_gate_writes(gate: Gate, tmp_path: Path) -> None:
    """Not raw, not as hex and not as base64, in the keyring or in the log."""
    import base64

    gate.decide(cart("acct-1", 100))
    seed = (tmp_path / "gate.seed").read_bytes()
    others = state_of(tmp_path)
    del others["gate.seed"]
    assert len(others) == 2
    for data in others.values():
        assert seed not in data
        assert seed.hex().encode("ascii") not in data.lower()
        assert base64.b64encode(seed) not in data
        assert base64.b64encode(seed).rstrip(b"=") not in data


def test_a_log_whose_seed_file_is_gone_is_not_opened_and_no_seed_is_drawn(
    gate: Gate, tmp_path: Path
) -> None:
    """A log with no seed is a log whose key this gate does not hold. Drawing a new one
    would sign lines the keyring refuses, so nothing is written and no seed file appears."""
    gate.decide(cart("acct-1", 100))
    (tmp_path / "gate.seed").unlink()
    before = state_of(tmp_path)
    with pytest.raises(
        LogUnavailable, match="a log for skeleton exists and its seed file does not"
    ):
        reopened(tmp_path)
    assert state_of(tmp_path) == before
    assert not (tmp_path / "gate.seed").exists()


def test_a_log_is_not_opened_with_another_seed(gate: Gate, tmp_path: Path) -> None:
    """32 other bytes in the seed file are another key: the boot record it would sign does
    not verify under the log's keyring, so nothing is written and the keyring stays."""
    gate.decide(cart("acct-1", 100))
    seed = tmp_path / "gate.seed"
    seed.write_bytes(bytes(32))
    before = state_of(tmp_path)
    with pytest.raises(LogUnavailable, match="boot record would not verify under the keyring"):
        reopened(tmp_path)
    assert state_of(tmp_path) == before


def as_31_bytes(seed: Path) -> None:
    """Leave a seed file one byte short."""
    seed.write_bytes(bytes(31))
    seed.chmod(0o600)


def as_33_bytes(seed: Path) -> None:
    """Leave a seed file one byte long."""
    seed.write_bytes(bytes(33))
    seed.chmod(0o600)


def as_empty(seed: Path) -> None:
    """Leave an empty seed file."""
    seed.write_bytes(b"")
    seed.chmod(0o600)


def as_a_directory(seed: Path) -> None:
    """Leave a directory where the seed file goes."""
    seed.mkdir()


def as_a_symlink(seed: Path) -> None:
    """Leave a link to a good 32-byte file where the seed file goes."""
    target = seed.with_name("elsewhere.seed")
    target.write_bytes(os.urandom(32))
    target.chmod(0o600)
    seed.symlink_to(target)


def as_a_fifo(seed: Path) -> None:
    """Leave a named pipe with no writer where the seed file goes."""
    os.mkfifo(seed, 0o600)


def as_group_readable(seed: Path) -> None:
    """Leave a 32-byte seed file its group can read."""
    seed.write_bytes(os.urandom(32))
    seed.chmod(0o640)


def as_group_writable(seed: Path) -> None:
    """Leave a 32-byte seed file its group can write and not read."""
    seed.write_bytes(os.urandom(32))
    seed.chmod(0o620)


def as_world_writable(seed: Path) -> None:
    """Leave a 32-byte seed file anyone can write and not read."""
    seed.write_bytes(os.urandom(32))
    seed.chmod(0o602)


def as_world_readable(seed: Path) -> None:
    """Leave a 32-byte seed file anyone can read."""
    seed.write_bytes(os.urandom(32))
    seed.chmod(0o604)


NOT_PRIVATE = "the dev seed file is not a regular file private to its owner"
WRONG_LENGTH = "the dev seed file does not hold 32 bytes"
UNUSABLE_SEEDS = [
    (as_31_bytes, WRONG_LENGTH),
    (as_33_bytes, WRONG_LENGTH),
    (as_empty, WRONG_LENGTH),
    (as_a_directory, NOT_PRIVATE),
    (as_a_symlink, "the dev seed file cannot be opened"),
    (as_a_fifo, NOT_PRIVATE),
    (as_group_readable, NOT_PRIVATE),
    (as_world_readable, NOT_PRIVATE),
    (as_group_writable, NOT_PRIVATE),
    (as_world_writable, NOT_PRIVATE),
]
"""Each way to leave a seed file the gate must not use, with the refusal it must get."""


@pytest.mark.parametrize(("leave", "refusal"), UNUSABLE_SEEDS)
def test_a_seed_file_that_is_not_a_private_32_byte_file_starts_no_log(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, leave: Callable[[Path], None], refusal: str
) -> None:
    """With no log yet: the gate neither uses such a file nor replaces it. No keyring is
    written and no log file is created. Does not accept one case's refusal for another."""
    monkeypatch.setenv("AUDITTRAIL_DEV", "1")
    (tmp_path / "log").mkdir()
    leave(tmp_path / "gate.seed")
    with pytest.raises(LogUnavailable, match=refusal):
        reopened(tmp_path)
    assert not list((tmp_path / "log").iterdir())
    assert not (tmp_path / "keyring.json").exists()


@pytest.mark.parametrize(("leave", "refusal"), UNUSABLE_SEEDS)
def test_a_seed_file_that_is_not_a_private_32_byte_file_opens_no_existing_log(
    gate: Gate, tmp_path: Path, leave: Callable[[Path], None], refusal: str
) -> None:
    """With a log: the same refusal, and the log and the keyring are untouched."""
    gate.decide(cart("acct-1", 100))
    (tmp_path / "gate.seed").unlink()
    leave(tmp_path / "gate.seed")
    log_before = (tmp_path / "log" / "skeleton.0000000000000000.jsonl").read_bytes()
    keyring_before = (tmp_path / "keyring.json").read_bytes()
    with pytest.raises(LogUnavailable, match=refusal):
        reopened(tmp_path)
    assert (tmp_path / "log" / "skeleton.0000000000000000.jsonl").read_bytes() == log_before
    assert (tmp_path / "keyring.json").read_bytes() == keyring_before


def test_the_unusable_seeds_are_all_tried() -> None:
    """The control for the two tests above: ten cases, three distinct refusals."""
    assert len(UNUSABLE_SEEDS) == 10
    assert len({refusal for _, refusal in UNUSABLE_SEEDS}) == 3


def test_a_seed_left_by_a_start_that_failed_is_used_and_not_replaced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A first start the log refuses leaves a seed and no log. The next start does not draw
    another: it uses that seed, writes the keyring for it, and the log verifies."""
    monkeypatch.setenv("AUDITTRAIL_DEV", "1")
    (tmp_path / "log").mkdir()
    (tmp_path / "oracle.json").write_bytes(ORACLE_FILE)
    lacking = tmp_path / "reasons.txt"
    lacking.write_bytes(b"[v=1]\nR_ORACLE_MATCH\n")
    with pytest.raises(LogUnavailable):
        reopened(tmp_path, lacking)
    seed = (tmp_path / "gate.seed").read_bytes()
    receipt = Record.from_line(reopened(tmp_path).decide(cart("acct-1", 100)))
    assert (tmp_path / "gate.seed").read_bytes() == seed
    Keyring.load(tmp_path / "keyring.json").check_record_signature(receipt)
    report = verified([tmp_path / "log" / "skeleton.0000000000000000.jsonl"], tmp_path)
    assert (report["first_failing_check"], report["records"]) == (None, 2)


def test_two_logs_started_apart_do_not_share_a_seed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each genesis with no seed file draws its own 32 bytes."""
    monkeypatch.setenv("AUDITTRAIL_DEV", "1")
    seeds = []
    for name in ("a", "b"):
        home = tmp_path / name
        (home / "log").mkdir(parents=True)
        reopened(home)
        seeds.append((home / "gate.seed").read_bytes())
    assert seeds[0] != seeds[1]
    assert all(len(seed) == 32 for seed in seeds)


def test_outside_dev_no_seed_and_no_keyring_are_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without `AUDITTRAIL_DEV=1` the signer refuses before anything is stored (I12)."""
    monkeypatch.delenv("AUDITTRAIL_DEV", raising=False)
    (tmp_path / "log").mkdir()
    with pytest.raises(RuntimeError):
        reopened(tmp_path)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["log"]
    assert not list((tmp_path / "log").iterdir())


def test_a_seed_that_cannot_be_stored_starts_no_log(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The seed path is in a directory that does not exist: `LogUnavailable`, no keyring and
    no log file. A key that would be lost at the next restart signs nothing."""
    monkeypatch.setenv("AUDITTRAIL_DEV", "1")
    (tmp_path / "log").mkdir()
    with pytest.raises(LogUnavailable, match="cannot store the dev seed file"):
        open_gate(
            tmp_path / "log",
            tmp_path / "keyring.json",
            "skeleton",
            tmp_path / "oracle.json",
            REASONS,
            seed_path=tmp_path / "missing" / "gate.seed",
            anchor_dir=tmp_path / "anchors",
            sink_seed_path=tmp_path / "sink.seed",
        )
    assert sorted(p.name for p in tmp_path.iterdir()) == ["log"]
    assert not list((tmp_path / "log").iterdir())


def test_the_seed_is_on_disk_before_the_log_holds_a_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The first two fsyncs of a first start are the seed file, holding its 32 bytes, and
    then its directory, both before the log has a file. A crash after that leaves a seed
    with no log, never a log with no seed. Does not show the bytes reached the device."""
    monkeypatch.setenv("AUDITTRAIL_DEV", "1")
    (tmp_path / "log").mkdir()
    seen: list[tuple[str, int, bool]] = []
    real_fsync = os.fsync

    def watch(fd: int) -> None:
        """Note what is synced and whether the log has a file yet, then sync."""
        status = os.fstat(fd)
        kind = "dir" if stat.S_ISDIR(status.st_mode) else "file"
        size = status.st_size if kind == "file" else 0
        seen.append((kind, size, bool(list((tmp_path / "log").iterdir()))))
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", watch)
    reopened(tmp_path)
    assert seen[:2] == [("file", 32, False), ("dir", 0, False)]
    assert any(log_there for _, _, log_there in seen[2:])


def test_storing_a_seed_never_writes_over_a_file(tmp_path: Path) -> None:
    """A file already at the path, of any content, is an error and keeps its bytes."""
    seed = tmp_path / "gate.seed"
    seed.write_bytes(b"kept")
    with pytest.raises(LogUnavailable, match="cannot store the dev seed file"):
        gate_stub._store_seed(seed, bytes(32))
    assert seed.read_bytes() == b"kept"


def test_storing_a_seed_never_writes_through_a_link(tmp_path: Path) -> None:
    """A link at the path is an error whether or not it points at a file; nothing is
    created where it points."""
    seed = tmp_path / "gate.seed"
    seed.symlink_to(tmp_path / "elsewhere.seed")
    with pytest.raises(LogUnavailable, match="cannot store the dev seed file"):
        gate_stub._store_seed(seed, bytes(32))
    assert not (tmp_path / "elsewhere.seed").exists()


def test_a_restart_reads_the_keyring_and_does_not_write_it(
    gate: Gate, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The keyring of a log that exists is the log's: a restart never calls the writer, and
    a keyring that names another key stops the boot instead of being replaced."""

    def refuse(*args: object) -> None:
        """Fail the test if the keyring writer is called."""
        raise AssertionError("the keyring was written on a restart")

    real_writer = gate_stub.write_dev_keyring
    monkeypatch.setattr(gate_stub, "write_dev_keyring", refuse)
    reopened(tmp_path)
    monkeypatch.setattr(gate_stub, "write_dev_keyring", real_writer)
    other = tmp_path / "other"
    (other / "log").mkdir(parents=True)
    reopened(other)
    foreign = (other / "keyring.json").read_bytes()
    (tmp_path / "keyring.json").write_bytes(foreign)
    log_before = (tmp_path / "log" / "skeleton.0000000000000000.jsonl").read_bytes()
    with pytest.raises(LogUnavailable):
        reopened(tmp_path)
    assert (tmp_path / "keyring.json").read_bytes() == foreign
    assert (tmp_path / "log" / "skeleton.0000000000000000.jsonl").read_bytes() == log_before


def test_a_seed_written_short_is_an_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A write that takes fewer than 32 bytes is `LogUnavailable`; the short file stays
    and no later start uses it."""
    real_write = os.write
    monkeypatch.setattr(os, "write", lambda fd, data: real_write(fd, data[:31]))
    with pytest.raises(LogUnavailable, match="cannot store the dev seed file: short write"):
        gate_stub._store_seed(tmp_path / "gate.seed", bytes(32))
    monkeypatch.setattr(os, "write", real_write)
    assert len((tmp_path / "gate.seed").read_bytes()) == 31
    with pytest.raises(LogUnavailable, match=WRONG_LENGTH):
        gate_stub._stored_seed(tmp_path / "gate.seed")


def test_a_seed_file_owned_by_another_user_is_not_used(
    gate: Gate, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Mode 0600 says only the owner reads it; the owner must also be the gate's user. The
    test cannot change a file's owner, so it changes who the process says it is."""
    before = state_of(tmp_path)
    monkeypatch.setattr(os, "geteuid", lambda: (tmp_path / "gate.seed").stat().st_uid + 1)
    with pytest.raises(LogUnavailable, match="not owned by the user the gate runs as"):
        reopened(tmp_path)
    assert state_of(tmp_path) == before


@pytest.mark.skipif(os.geteuid() == 0, reason="root searches a directory whatever its mode")
def test_a_seed_path_that_cannot_be_looked_at_is_not_a_missing_seed(tmp_path: Path) -> None:
    """A seed directory that cannot be searched is its own refusal, with or without a log:
    the gate does not say the file is absent, and so never goes on to draw one."""
    home = tmp_path / "seed"
    home.mkdir()
    home.chmod(0o000)
    try:
        with pytest.raises(LogUnavailable, match="the dev seed file cannot be looked for"):
            gate_stub._stored_seed(home / "gate.seed")
    finally:
        home.chmod(0o700)
    assert gate_stub._stored_seed(home / "gate.seed") is None


def test_a_seed_with_no_log_starts_a_new_log_under_the_same_key(gate: Gate, tmp_path: Path) -> None:
    """The stated limit of a stored seed: when the log is gone and the seed is not, the
    next start is a genesis under the old key, and the old keyring verifies both the new
    log and a receipt from the lost one. Pinned so that a change to it is a decision."""
    old = Record.from_line(gate.decide(cart("acct-1", 100)))
    keyring_before = (tmp_path / "keyring.json").read_bytes()
    (tmp_path / "log" / "skeleton.0000000000000000.jsonl").unlink()
    new = Record.from_line(reopened(tmp_path).decide(cart("acct-1", 100)))
    assert (tmp_path / "keyring.json").read_bytes() == keyring_before
    assert (old.seq, new.seq) == (1, 1)
    keyring = Keyring.load(tmp_path / "keyring.json")
    keyring.check_record_signature(old)
    keyring.check_record_signature(new)


MAIN_ENV = {
    "GATE_LOG_DIR": "log",
    "GATE_KEYRING": "keyring.json",
    "GATE_SEED": "gate.seed",
    "GATE_ANCHOR_DIR": "anchors",
    "GATE_SINK_SEED": "sink.seed",
    "GATE_LOG_ID": "skeleton",
    "GATE_ORACLE": "oracle.json",
    "GATE_PORT": "0",
}
"""What `main` reads, as names under the test's directory; `GATE_REASONS` is the committed file."""


class NeverServes:
    """Stands in for the HTTP server `main` starts: has an address and serves nothing."""

    server_address = ("127.0.0.1", 8080)

    def serve_forever(self) -> None:
        """Return at once, as if the server had been stopped."""


def set_main_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Point every variable `main` reads at the test's directory, in dev, with no server."""
    monkeypatch.setenv("AUDITTRAIL_DEV", "1")
    (tmp_path / "log").mkdir()
    for name, value in MAIN_ENV.items():
        monkeypatch.setenv(
            name, value if name in ("GATE_LOG_ID", "GATE_PORT") else str(tmp_path / value)
        )
    monkeypatch.setenv("GATE_REASONS", str(REASONS))
    monkeypatch.setattr(gate_stub, "serve", lambda gate, port: NeverServes())


def seed_forms(seed: bytes) -> list[str]:
    """The seed as text someone might print: hex in both cases, and base64."""
    import base64

    encoded = base64.b64encode(seed).decode("ascii")
    return [seed.hex(), seed.hex().upper(), encoded, encoded.rstrip("=")]


def test_main_stores_the_seed_where_it_is_told_and_prints_none_of_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    """`main` puts the seed at `GATE_SEED`, and what it writes to stdout and stderr holds
    the seed in no form. Does not start a server."""
    set_main_env(tmp_path, monkeypatch)
    assert gate_stub.main() == 0
    seed = (tmp_path / "gate.seed").read_bytes()
    assert len(seed) == 32
    printed = capfd.readouterr()
    assert "gate-stub: skeleton on :8080" in printed.err
    for form in seed_forms(seed):
        assert form not in printed.out
        assert form not in printed.err


def test_main_without_a_seed_path_starts_no_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A missing `GATE_SEED` is a `KeyError`: there is no default place for a seed, beside
    the keyring or anywhere else, and nothing is written."""
    set_main_env(tmp_path, monkeypatch)
    monkeypatch.delenv("GATE_SEED")
    with pytest.raises(KeyError, match="GATE_SEED"):
        gate_stub.main()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["log"]
    assert not list((tmp_path / "log").iterdir())


@pytest.mark.parametrize(("leave", "refusal"), UNUSABLE_SEEDS)
def test_no_refusal_of_a_seed_file_prints_what_the_file_holds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, leave: Callable[[Path], None], refusal: str
) -> None:
    """The error for a seed file the gate will not use never carries the file's bytes."""
    monkeypatch.setenv("AUDITTRAIL_DEV", "1")
    (tmp_path / "log").mkdir()
    seed = tmp_path / "gate.seed"
    leave(seed)
    held = seed.read_bytes() if seed.is_file() and not seed.is_symlink() else b""
    with pytest.raises(LogUnavailable, match=refusal) as caught:
        reopened(tmp_path)
    if len(held) >= 16:
        for form in seed_forms(held):
            assert form not in str(caught.value)
    assert str(caught.value).startswith("the dev seed file")
