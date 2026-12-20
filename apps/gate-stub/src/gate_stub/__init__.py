# SPDX-License-Identifier: Apache-2.0
"""gate-stub: the minimal reference gate of the M1 walking skeleton (SPEC §2 "Gate", §9.1).

Takes a cart over HTTP, consults the oracle, writes one decision record through
`audittrail.Log`, and answers with the line it wrote. There is no answer that is not a
logged line (I10): a log that refuses is a 503 with an empty body. The serving loop writes a
heartbeat record every `HEARTBEAT_S` seconds, and a heartbeat the log refuses ends the loop
and the process. The same loop anchors the log every `ANCHOR_S` seconds to a
`FileAnchorSink` in a directory of its own; an anchor that fails is tried again `ANCHOR_S`
later, and once `ANCHOR_MAX_S` has passed with none the log refuses every decision until
one succeeds (SPEC §12.1). The sink signs its receipts with a second dev seed, drawn once
and kept like the gate's; no keyring names it and nothing here verifies with it. The
oracle is a file read on every request until the oracle stub arrives in M5; a file the
gate cannot read strictly is the oracle being down, and every cart is then rejected.
Development only: the signer is
a `SoftwareSigner` from a seed the stub draws once, when it starts a log, and keeps in a
file only its owner can read, so that a restarted gate goes on signing its own log; the
matching keyring is written out for the consumer and the verifier. Anyone who can read
the seed file can sign as this gate. Vault and the `init` service replace all of it in M3.

Not for an open network. The server limits neither the number of connections nor how long
one may sit idle, so a peer that holds enough idle connections uses up the process's file
descriptors; the next heartbeat then cannot open the log, and the gate exits. Nothing is
forged or lost: the log on disk stays valid and the gate answers nothing more. A deployment
puts a proxy with a connection limit and an idle timeout in front of a gate.
"""

from __future__ import annotations

import base64
import hashlib
import os
import stat
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from audittrail.anchor import FileAnchorSink
from audittrail.keyring import Keyring
from audittrail.log import DecisionFields, Log, LogUnavailable
from audittrail.reasons import Reasons
from audittrail.record import ZERO_HASH, ParseError, canonical_bytes, parse_object
from audittrail.signing import SoftwareSigner
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

APP = "skeleton-app"
"""The one app this gate decides for (SPEC §6 rule 4)."""
ACTOR = "spiffe://skeleton.local/agent"
"""The caller identity the skeleton attributes requests to; a real gate reads it off the channel."""
MODEL_ID = "stub-model"
KID = "gate-dev-1"
HEARTBEAT_S = 60
"""Seconds after a heartbeat or boot at which the next heartbeat is due; the serving loop
writes it on its first pass after that. Given to `Log`, so the boot record names it (SPEC §3.4)."""
SINK_KID = "sink-dev-1"
ANCHOR_MAX_S = 900
"""Seconds without an anchor after which the log refuses decisions. Given to `Log`."""
ANCHOR_S = ANCHOR_MAX_S // 3
"""Seconds after an anchor attempt, or boot, at which the next is due. When one attempt
fails, one more is due before `ANCHOR_MAX_S`; the one after that is due at the limit or just
past it, so two failures in a row mean refused decisions until the third attempt lands."""
MAX_ORACLE_BYTES = 65536
"""An oracle file longer than this is not read; the gate reads it on every request."""
MAX_BODY_BYTES = 65536
"""Requests longer than this are not read; a cart line is bounded like a record line."""
SEED_BYTES = 32
"""The length of an Ed25519 seed, and so of the dev seed file."""


def _sha256(data: bytes) -> str:
    """`sha256:<hex>` of `data`."""
    return "sha256:" + hashlib.sha256(data).hexdigest()


TEMPLATE_HASH = _sha256(b"gate-stub-template")
POLICY_HASH = _sha256(b"gate-stub-policy")


class Gate:
    """One gate process over one `Log`. Decides nothing it does not log."""

    def __init__(self, log: Log, oracle_path: Path) -> None:
        """Hold the open log and where the oracle file is; `open_gate` is the normal way in."""
        self._log = log
        self._oracle_path = oracle_path
        self._beat_at = _monotonic_s()
        self._anchor_tried_at = self._beat_at

    def decide(self, body: bytes) -> bytes:
        """Log one decision for the request bytes and return the line written, without newline.

        Raises `LogUnavailable` instead of answering when the log refuses; never returns a
        line that is not on disk. Reads nothing from the body but its bytes.
        """
        return self._log.record(_decision(body, self._oracle_path)).line

    def heartbeat_if_due(self) -> None:
        """Write one heartbeat if `HEARTBEAT_S` has passed since the last one, or since boot.

        Raises `LogUnavailable` when the log refuses, and the heartbeat is then still due.
        Measures on the monotonic clock, so a wall clock that steps does not move the
        cadence. Does not start a thread or a timer: the serving loop calls it on every pass.
        """
        now = _monotonic_s()
        if now - self._beat_at < HEARTBEAT_S:
            return
        self._log.heartbeat()
        self._beat_at = now

    def anchor_if_due(self) -> None:
        """Anchor the log if `ANCHOR_S` has passed since the last attempt, or since boot.

        An attempt the log or the sink refuses is reported on stderr and is not made again
        for `ANCHOR_S`: a failed attempt can cost a heartbeat record, so this does not try
        on every pass. It does not end the gate, because the sink being down is survivable
        for `ANCHOR_MAX_S`; past that `Log.record` refuses every decision until an attempt
        succeeds. Does not relax that limit, does not start a thread or a timer, and does
        not catch anything but `LogUnavailable`.
        """
        now = _monotonic_s()
        if now - self._anchor_tried_at < ANCHOR_S:
            return
        self._anchor_tried_at = now
        try:
            self._log.anchor()
        except LogUnavailable as e:
            print(f"gate-stub: anchor failed: {e}", file=sys.stderr, flush=True)


def _monotonic_s() -> float:
    """Return the monotonic clock in seconds. Not the wall clock; means nothing across boots."""
    return time.monotonic()


def _regular_file_bytes(path: Path) -> bytes:
    """Return the bytes of the regular file at `path`, at most MAX_ORACLE_BYTES of them.

    Raises `OSError` for anything that is not a regular file or is longer than the bound, and
    `ValueError` for a path the operating system will not take. Opens without blocking, so a
    pipe or a device at the path is refused and never waited on.
    """
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("the oracle path is not a regular file")
        data = os.read(fd, MAX_ORACLE_BYTES + 1)
    finally:
        os.close(fd)
    if len(data) > MAX_ORACLE_BYTES:
        raise OSError("the oracle file is longer than the bound")
    return data


class OracleUnavailable(Exception):
    """The oracle gave no answer the gate can use. The caller rejects the cart."""


def _oracle_table(path: Path) -> dict[str, int]:
    """Read the oracle file: one canonical JSON line mapping each account to its amount.

    Raises `OracleUnavailable` when the file cannot be read, is not exactly one canonical
    line, or holds a value that is not an integer. Keeps nothing between calls and has no
    other table to fall back on.
    """
    try:
        data = _regular_file_bytes(path)
        table = parse_object(data.removesuffix(b"\n"))
    except (OSError, ValueError, ParseError) as e:
        raise OracleUnavailable(f"cannot read the oracle file: {e}") from e
    if not data.endswith(b"\n") or any(type(amount) is not int for amount in table.values()):
        raise OracleUnavailable("the oracle file is not one canonical line of integer amounts")
    return table


def _decision(body: bytes, oracle_path: Path) -> DecisionFields:
    """Parse the cart strictly, consult the oracle, and name the decision. Logs nothing.

    A body that is not its own canonical form is a reject (`R_PARSE`); an oracle that cannot
    be read is a reject (`R_ORACLE_UNAVAILABLE`); an account the oracle does not know is a
    reject (`R_POLICY_DENY`); otherwise the cart is approved only when its bytes equal the
    oracle's canonical answer. Does not normalize.
    """
    try:
        cart = parse_object(body)
    except ParseError:
        return _fields(body, "not_consulted", ZERO_HASH, "reject", "R_PARSE")
    try:
        table = _oracle_table(oracle_path)
    except OracleUnavailable:
        return _fields(body, "unavailable", ZERO_HASH, "reject", "R_ORACLE_UNAVAILABLE")
    account = cart.get("account")
    expected = table.get(account) if type(account) is str else None
    if expected is None:
        return _fields(body, "not_consulted", ZERO_HASH, "reject", "R_POLICY_DENY")
    answer = canonical_bytes({"account": account, "amount": expected})
    if body == answer:
        return _fields(body, "match", _sha256(answer), "approve", "R_ORACLE_MATCH")
    return _fields(body, "mismatch", _sha256(answer), "reject", "R_ORACLE_MISMATCH")


def _fields(
    body: bytes, oracle: str, oracle_ref: str, decision: str, reason: str
) -> DecisionFields:
    """Build the record fields for `body`: the gate's fixed identity plus the decision given.

    `cart_hash` and `input_ref` are both the hash of the request bytes, which are the raw
    input and the candidate at once in this stub. Does not look inside `body`.
    """
    return DecisionFields(
        actor=ACTOR,
        app=APP,
        template_hash=TEMPLATE_HASH,
        model_id=MODEL_ID,
        policy_hash=POLICY_HASH,
        input_ref=_sha256(body),
        cart_hash=_sha256(body),
        oracle=oracle,
        oracle_ref=oracle_ref,
        decision=decision,
        reason=reason,
        canary="not_run",
    )


def write_dev_keyring(path: Path, kid: str, seed: bytes, log_id: str) -> None:
    """Write the one-line SPEC §3.8 keyring naming `seed`'s public key as the gate key for `log_id`.

    Development only: derives the public key from the seed in this process. The line is
    checked with `Keyring.from_bytes` before it is written, so a keyring this writes always
    loads. Never writes the seed anywhere.
    """
    pub = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
    key = {
        "alg": "ed25519",
        "kid": kid,
        "pub": base64.b64encode(pub).decode("ascii"),
        "role": "gate",
        "valid_from_seq": 0,
        "valid_to_seq": None,
    }
    line = canonical_bytes({"keys": [key], "log_id": log_id, "v": 1})
    Keyring.from_bytes(line)
    Path(path).write_bytes(line + b"\n")


def _holds_a_log(directory: Path, log_id: str) -> bool:
    """Return whether any entry of the directory is named as a file of this log (SPEC §3.6).

    Raises `LogUnavailable` when the directory cannot be listed, a missing one included: a
    directory that cannot be read is not taken for one without a log (`Path.glob` returns
    nothing for one, which is why it is not used). Does not open a file or check the names
    further; `Log` does.
    """
    try:
        names = os.listdir(directory)
    except (OSError, ValueError) as e:
        raise LogUnavailable(f"cannot read the log directory: {e}") from e
    return any(name.startswith(f"{log_id}.") and name.endswith(".jsonl") for name in names)


def _seed_file_is_there(path: Path) -> bool:
    """Return whether anything, a dangling link included, is at the seed path.

    Raises `LogUnavailable` when that cannot be told, as in a directory that cannot be
    searched: a path that cannot be looked at is not taken for one with no file
    (`os.path.lexists` answers False for one, which is why it is not used). Does not open
    the file or follow a link.
    """
    try:
        os.lstat(path)
    except FileNotFoundError:
        there = False
    except (OSError, ValueError) as e:
        raise LogUnavailable(f"the dev seed file cannot be looked for: {e}") from e
    else:
        there = True
    return there


def _stored_seed(path: Path) -> bytes | None:
    """Return the 32 bytes of the dev seed file, or None when there is no file at `path`.

    Raises `LogUnavailable` for anything there that is not a regular file of exactly
    `SEED_BYTES` bytes, owned by this process's user, that only its owner can read or
    write: a link, a directory, a pipe, another length, another owner, or a mode with any
    group or other bit. Opens without following a link and without blocking; a file that
    goes away between the look and the open is an error, not an absence. Does not create,
    change or remove the file, does not count its hard links, and does not check that the
    seed is the key of any log; the log's boot self-check does (I9).
    """
    if not _seed_file_is_there(path):
        return None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except (OSError, ValueError) as e:
        raise LogUnavailable(f"the dev seed file cannot be opened: {e}") from e
    try:
        status = os.fstat(fd)
        data = os.read(fd, SEED_BYTES + 1) if stat.S_ISREG(status.st_mode) else b""
    except OSError as e:
        raise LogUnavailable(f"the dev seed file cannot be read: {e}") from e
    finally:
        os.close(fd)
    if not stat.S_ISREG(status.st_mode) or status.st_mode & 0o077:
        raise LogUnavailable("the dev seed file is not a regular file private to its owner")
    if status.st_uid != os.geteuid():
        raise LogUnavailable("the dev seed file is not owned by the user the gate runs as")
    if len(data) != SEED_BYTES:
        raise LogUnavailable(f"the dev seed file does not hold {SEED_BYTES} bytes")
    return data


def _store_seed(path: Path, seed: bytes) -> None:
    """Create the dev seed file with mode 0600, write the seed, and fsync it and its directory.

    Raises `LogUnavailable` when any step fails, a file or a link already at `path`
    included: the create is exclusive, so a seed is never written over and a link is
    never followed. Does not remove a file it created and could not finish;
    `_stored_seed` refuses a short one.
    """
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            written = os.write(fd, seed)
            os.fsync(fd)
        finally:
            os.close(fd)
        directory = os.open(Path(path).parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except (OSError, ValueError) as e:
        raise LogUnavailable(f"cannot store the dev seed file: {e}") from e
    if written != len(seed):
        raise LogUnavailable("cannot store the dev seed file: short write")


def _dev_seed(path: Path, log_id: str, has_log: bool) -> bytes:
    """Return the seed this gate signs with: the stored one, or a new one for a new log.

    A seed file that is there is always the seed, whether or not a log is. With no seed
    file and no log, 32 bytes are drawn and stored before they are returned; a signer is
    built from them first, so outside `AUDITTRAIL_DEV=1` that raises `RuntimeError` and
    nothing is stored. With a log and no seed file this raises `LogUnavailable`: a new
    seed would sign lines the log's keyring refuses. Keeps no other copy of the seed.
    """
    stored = _stored_seed(path)
    if stored is not None:
        return stored
    if has_log:
        raise LogUnavailable(
            f"a log for {log_id} exists and its seed file does not; "
            "a dev gate cannot sign a log whose key it does not hold"
        )
    seed = os.urandom(SEED_BYTES)
    SoftwareSigner(KID, seed)
    _store_seed(path, seed)
    return seed


def _sink_seed(path: Path) -> bytes:
    """Return the seed the file sink signs receipts with: the stored one, or a new one stored.

    Unlike the gate's seed this is not tied to a log: no keyring names its key and nothing
    verifies a receipt's signature yet (issue #42), so one drawn for a log that already
    exists breaks nothing today; its receipts are then signed by two keys under one `sink`
    name. Does not check `AUDITTRAIL_DEV`; `open_gate` has by then. Does not accept a seed file that
    `_stored_seed` refuses, and keeps no other copy.
    """
    stored = _stored_seed(path)
    if stored is not None:
        return stored
    seed = os.urandom(SEED_BYTES)
    _store_seed(path, seed)
    return seed


def open_gate(
    directory: Path,
    keyring_path: Path,
    log_id: str,
    oracle_path: Path,
    reasons_path: Path,
    *,
    seed_path: Path,
    anchor_dir: Path,
    sink_seed_path: Path,
) -> Gate:
    """Find or draw the dev seed, open the log (writing its boot record), return the gate.

    Refuses outside `AUDITTRAIL_DEV=1` because `SoftwareSigner` does. With no log for
    `log_id` in the directory this starts one: the seed is the one in the seed file, or a
    new one stored there first, and the keyring written at `keyring_path` names its public
    key, replacing whatever file is there. With a log, the gate goes on with it (the fast
    restart of TASKS.md): the seed file must be there, the keyring is read and not
    written, and `Log` refuses to boot unless the record this seed would sign verifies
    under that keyring (I9), so another seed opens nothing. A directory that cannot be
    listed is refused before anything is written, so the seed and the keyring of a log
    this cannot see are not touched. A log that fails to boot leaves the seed and the
    keyring behind, and the next start uses that seed. It cannot tell that state from a
    log that was lost: a seed file with no log beside it always starts a new log from
    genesis under the old key, which the old keyring and every receipt signed before
    still verify under, and a seed file put there before the first start is used as it
    is. Keeping the log, and keeping others from writing the seed path, is the
    operator's. Takes no lock: two dev gates
    started at once on one empty directory end with one seed, since the seed file is
    created exclusively and the loser is refused or reads the winner's. Does not read
    `oracle_path`:
    the oracle is consulted per request, so a gate can boot while its oracle is down.
    Reads `reasons_path` once, before anything is written: a gate with no readable reasons
    file does not boot. The log anchors to a `FileAnchorSink` on `anchor_dir`, which signs
    with the seed at `sink_seed_path`, drawn and stored there if no file is. Nothing is
    sent to the sink here, and `anchor_dir` is not made or looked at until the first anchor.
    """
    has_log = _holds_a_log(Path(directory), log_id)
    reasons = Reasons.load(reasons_path)
    seed = _dev_seed(Path(seed_path), log_id, has_log)
    signer = SoftwareSigner(KID, seed)
    sink = FileAnchorSink(
        Path(anchor_dir), SoftwareSigner(SINK_KID, _sink_seed(Path(sink_seed_path)))
    )
    if not has_log:
        write_dev_keyring(keyring_path, KID, seed, log_id)
    log = Log(
        directory,
        log_id,
        signer,
        reasons=reasons,
        keyring_path=keyring_path,
        anchor=sink,
        actor=ACTOR,
        template_hash=TEMPLATE_HASH,
        model_id=MODEL_ID,
        policy_hash=POLICY_HASH,
        heartbeat_s=HEARTBEAT_S,
        anchor_max_s=ANCHOR_MAX_S,
    )
    return Gate(log, Path(oracle_path))


class _Server(ThreadingHTTPServer):
    """The HTTP server holding the one gate its handlers decide through."""

    def __init__(self, address: tuple[str, int], gate: Gate) -> None:
        """Bind `address` for `_Handler` and keep `gate` for it."""
        super().__init__(address, _Handler)
        self.gate = gate

    def service_actions(self) -> None:
        """Write the heartbeat, then anchor, if either is due. `serve_forever` calls this.

        It runs in the thread that runs `serve_forever`, at least once per poll interval
        whether or not a request came in. Catches nothing: a `LogUnavailable` leaves
        `serve_forever`, and a gate that cannot write its heartbeat serves nothing more.
        Does not call the base class: its `service_actions` does nothing.
        """
        self.gate.heartbeat_if_due()
        self.gate.anchor_if_due()


class _Handler(BaseHTTPRequestHandler):
    """POST /decide answers with the logged line; GET /health with 200; anything else 404.

    Keeps no access log: the record is the log. Does not read a body longer than MAX_BODY_BYTES.
    """

    server: _Server

    def do_POST(self) -> None:
        """Decide one cart. 413 for an unreadable length, 503 when the log refuses."""
        if self.path != "/decide":
            self._answer(404)
            return
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self._answer(413)
            return
        if not 0 <= length <= MAX_BODY_BYTES:
            self._answer(413)
            return
        body = self.rfile.read(length)
        try:
            line = self.server.gate.decide(body)
        except LogUnavailable as e:
            print(f"gate-stub: log refused, answering 503: {e}", file=sys.stderr, flush=True)
            self._answer(503)
            return
        self._answer(200, line)

    def do_GET(self) -> None:
        """Answer /health once serving; nothing else exists."""
        self._answer(200 if self.path == "/health" else 404)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        """Write no access log line; the decision log is the only log this process keeps."""

    def _answer(self, status: int, body: bytes = b"") -> None:
        """Send `status` with exactly `body`."""
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def serve(gate: Gate, port: int) -> _Server:
    """Bind every interface on `port` (0 for an ephemeral one); the server is not yet serving."""
    return _Server(("0.0.0.0", port), gate)  # noqa: S104


def main() -> int:
    """Run the gate and serve until killed, or until a heartbeat cannot be written.

    Reads GATE_LOG_DIR, GATE_KEYRING, GATE_SEED, GATE_ANCHOR_DIR, GATE_SINK_SEED,
    GATE_LOG_ID, GATE_ORACLE, GATE_REASONS and GATE_PORT.

    A missing variable is a `KeyError` and no gate. A heartbeat the log refuses is a
    `LogUnavailable` out of `serve_forever`, which this does not catch: the process ends with
    a traceback and a non-zero status. Does not daemonize or write a pid file.
    """
    env = os.environ
    gate = open_gate(
        Path(env["GATE_LOG_DIR"]),
        Path(env["GATE_KEYRING"]),
        env["GATE_LOG_ID"],
        Path(env["GATE_ORACLE"]),
        Path(env["GATE_REASONS"]),
        seed_path=Path(env["GATE_SEED"]),
        anchor_dir=Path(env["GATE_ANCHOR_DIR"]),
        sink_seed_path=Path(env["GATE_SINK_SEED"]),
    )
    httpd = serve(gate, int(env["GATE_PORT"]))
    print(
        f"gate-stub: {env['GATE_LOG_ID']} on :{httpd.server_address[1]}",
        file=sys.stderr,
        flush=True,
    )
    httpd.serve_forever()
    return 0
