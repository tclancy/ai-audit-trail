# ai-audit-trail — Specification v0.1 (revision 10, post-review)

Repository: github.com/tclancy/ai-audit-trail. Python import roots: `audittrail`, `audittrail_verify`, `audittrail_testkit`.

**Status:** draft, revised after two independent reviews (see §14). **License:** Apache-2.0. **Reference language:** Python 3.12. **The wire format is the contract; the Python is one implementation of it.** Where this document and the Python disagree, this document wins and the Python is a bug.

---

## 0. One paragraph

ai-audit-trail is a small toolkit for systems that let an LLM-driven component *request* consequential actions but never *authorize* them. It provides (1) a signed, append-only, independently verifiable **decision log** in which a signed, *included* log entry is the only form an approval can take, together with the consumer-side rules that make a receipt mean something; and (2) a **test kit** for running such systems under load with scheduled fault injection and checking the log against safety invariants afterward. A third component, the **reference monitor** ("ref"), is specified here as an interface only and deferred to v0.2. ai-audit-trail contains no LLM code and never needs a model to run its tests.

## 1. Scope

### 1.1 In scope for v0.1

- `audittrail-log` — library: record schema, canonical serialization, hash chain, signing, anchoring, rotation, query index.
- `audittrail-verify` — standalone verifier CLI plus a **reconciler** that diffs consumer-held receipts against the log. Depends on the wire format and a keyring file; imports nothing from `audittrail-log`.
- `audittrail-testkit` — mock model server with chaos control, oracle stub, Locust harness with scheduled fault windows, post-run history check, app conformance test.
- `deploy/` — compose demo with explicit networks, a Vault-based signer, and a MinIO-based anchor sink.
- Threat model, invariants, acceptance tests, and conformance vectors.

### 1.2 Out of scope for v0.1

- The ref (policy evaluation, oracle adapters, cart typing). Interface only (§8).
- Content Disarm and Reconstruction / document pipelines.
- LLM client code, prompt handling, model-side defenses.
- Cloud KMS adapters as a *required* component. AWS KMS does offer Ed25519 (`ECC_NIST_EDWARDS25519`, see §12.2), so a `KmsSigner` is permitted in v0.1 as an optional adapter with moto-free integration tests gated on credentials; the reference non-exporting signer that the compose demo and CI use is Vault Transit, because it needs no cloud account.
- Rekor / public transparency logs as a sink (stretch; the anchor format reserves room for an inclusion proof).
- Production-grade isolation. Compose demonstrates topology, not a security boundary (§9.4).
- Multi-writer logs. One log, one `log_id`, one writer identity.

### 1.3 Non-goals

- ai-audit-trail does not make a compromised gate harmless. It makes the gate's actions attributable, bounds how far back history can be rewritten, and makes unlogged approvals detectable by reconciliation.
- ai-audit-trail does not decide whether a request is a good idea.
- ai-audit-trail does not store content. Hashes and pointers only.
- "Approve in the log" does not mean "action taken." The consumer's own log is authoritative for what was done.

## 2. Vocabulary

| Term | Meaning |
|---|---|
| **Gate** | The one component permitted to write a given log and issue receipts for it. v0.1: a stub used by the test kit. v0.2: the ref. |
| **Record** | One log line. Types: `boot`, `decision`, `heartbeat`, `anchor`, `rotation`. |
| **Receipt** | The bytes of one record a `Log` wrote, returned to the caller: a `decision` from `Log.record`, or one of the gate's own records from `Log.heartbeat`, `Log.anchor` or `Log.rotate_key` (issue #70). Proves *signing*. Inclusion is proved by reconciliation (§6). Only a `decision` can be acted on (§6 rule 1). |
| **Consumer** | Anything that acts on a receipt. Consumers verify, bind, deduplicate, and keep their own action log. They never mint. |
| **Verifier** | A process holding public keys only. Runs in CI, at gate boot (chain + signatures only), on a laptop. |
| **Reconciler** | Part of the verifier package. Diffs consumer action logs against the gate log. |
| **Anchor** | The chain head copied to an append-only store the gate's identity can append to and nothing else. |
| **Keyring** | Pinned public keys by `kid` with validity windows in `seq`. Owned by the verifier side. |
| **Candidate** | A strictly parsed, typed request. Hashes are computed from Candidates, never from raw input. |

## 3. Wire format

### 3.1 Record

One JSON object per line. **Strict**: no unknown fields, no duplicate keys, no floats, no non-ASCII bytes anywhere, every string matched against its regex. All integers in `[0, 2^53)`. All fields required for every record type; type-specific values are listed in §3.4.

| Field | Type / regex | Meaning |
|---|---|---|
| `v` | int, `== 1` | schema version; binds algorithm set (§3.3) |
| `log_id` | `[a-z0-9-]{1,32}` | identifies this log; a record is only meaningful in its own log |
| `type` | `boot \| decision \| heartbeat \| anchor \| rotation` | |
| `seq` | int | starts at 0 at genesis; +1 per record, across rotations, forever |
| `boot` | ULID `[0-9A-HJKMNP-TV-Z]{26}` | identifies the gate process incarnation; changes only at a `boot` record |
| `ts` | `\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z` | gate wall clock, UTC, ms. Names a real UTC instant in years 0001–9999: month 01–12, a day that month has in that year, hour 00–23, minute and second 00–59, and no leap second. A string that matches the pattern and names no instant fails check 2 (issue #55) |
| `mono` | int | gate monotonic clock, ns since this `boot`; non-decreasing within a `boot` |
| `request_id` | ULID | generated by the gate |
| `actor` | `spiffe://[a-z0-9.-]{1,64}/[a-z0-9/_.-]{1,128}` | attested caller identity; from the channel, never the body |
| `app` | `[a-z0-9-]{1,32}` | registered app id |
| `template_hash` | `sha256:[0-9a-f]{64}` | signed prompt template in force |
| `model_id` | `[A-Za-z0-9._:-]{1,64}` | exact provider model id |
| `policy_hash` | `sha256:[0-9a-f]{64}` | policy in force |
| `input_ref` | `sha256:[0-9a-f]{64}` | hash of raw quarantined input — **a name for forensics, not a claim about content** |
| `cart_hash` | `sha256:[0-9a-f]{64}` | hash of canonical Candidate bytes |
| `oracle` | `match \| mismatch \| unavailable \| timeout \| not_consulted` | |
| `oracle_ref` | `sha256:[0-9a-f]{64}` | hash of compared value; zero-hash if not consulted |
| `decision` | `approve \| reject` | |
| `reason` | `R_[A-Z0-9_]{1,40}` | must exist in the reasons file at `reason_v` |
| `reason_v` | int | reasons enum version |
| `since_hb` | int | on a `heartbeat`, the `decision` records written since the most recent `heartbeat` or `boot` record, whichever is later; 0 on every other type (issue #49) |
| `canary` | `pass \| fail \| not_run` | |
| `kid` | `[a-z0-9-]{1,32}` | key ID: the name of the keyring key that signed this record |
| `prev` | `sha256:[0-9a-f]{64}` | hash of previous line's bytes; zero-hash only at `seq == 0` |
| `sig` | `ed25519:[A-Za-z0-9+/]{86}==` | standard base64 with padding, 64-byte signature |

Zero-hash is `sha256:` followed by 64 `0` characters.

A record line nests at most **5** levels, counting the outer object as level 1. This is a resource bound, not a canonicality rule: a line nested deeper than 5 is rejected before it is parsed and reported under check 1 as not a record line; a line nested 5 or fewer levels is parsed, and any value that is an object or an array then fails check 2. Nothing in this specification or any conforming implementation raises the bound. Depth is structural: each `{` or `[` outside a string literal opens a level and its `}` or `]` closes it; a string literal runs from a `"` to the next `"` not preceded by an odd number of `\`. Bytes inside a string literal never change the depth, so a canonical line whose string value contains brackets parses and fails check 2 on the field's regex. A line whose running count goes negative is not JSON and fails check 1 either way.

### 3.2 Canonical line and hashing

The on-disk line **is** the canonical bytes. Construction:

1. Build the record without `sig`. Serialize with RFC 8785 (JCS). Call these bytes `body`.
2. `sig = Ed25519.sign(DOMAIN_RECORD || body)`.
3. Insert `sig` and serialize the complete record with JCS. Call these bytes `line`. Append `\n`.

The maximum length of a record line is derived from the field bounds in §3.1, not chosen by hand: the sum, over the 25 fields in key order, of the key's length plus 3 (quotes and colon) plus the value's maximum length (the longest string the field's regex or enum admits, plus 2 for its quotes; 16 digits for an integer field other than `v`, whose only value is `1`), plus 24 commas and 2 braces. No regex admits a character JCS escapes, so no conforming value is lengthened by escaping. For schema `v == 1` that is **1398 bytes**, without the trailing `\n`. A line longer than the maximum fails check 1 before it is parsed. Implementations compute the maximum from the same table they validate against and must obtain this number.

Verification requires `line == JCS(parse(line))` byte for byte. Any difference, including whitespace, key order, number formatting, or escaping, is a verification failure, not something to normalize. This reduces every implementation's parser to a round-trip check and removes parser semantics from the trust path.

`hash(record) = sha256(line)` — over the line bytes **without** the trailing `\n`, and **including** `sig`. Ed25519 is deterministic, so there is exactly one valid line per (record contents, key). The chain and the anchors therefore commit to *who signed*, not just what was said.

`prev` of record *n+1* is `hash(record n)`. NFC normalization is not used; non-ASCII is forbidden by the regexes, so there is nothing to normalize.

### 3.3 Signature and domains

Schema `v == 1` binds **Ed25519 only**. There is no algorithm field and no negotiation. A future algorithm is a schema version bump.

| Domain constant | Used for |
|---|---|
| `b"ai-audit-trail/v1/record\x00"` | records |
| `b"ai-audit-trail/v1/anchor\x00"` | anchor submissions |
| `b"ai-audit-trail/v1/anchor-receipt\x00"` | sink receipts |

A signature under one domain never verifies under another (invariant I11).

### 3.4 Record types

| `type` | `decision` | `oracle` | `reason` | `cart_hash` | `oracle_ref` | notes |
|---|---|---|---|---|---|---|
| `boot` | `reject` | `not_consulted` | `R_BOOT` or `R_BOOT_TRUNCATED` | hash of the last verified line at boot; the zero-hash at genesis (`seq == 0`), where no line precedes it | sha256 of ASCII `heartbeat_s=<n>;anchor_max_s=<n>;anchor_every=<n>;truncated_bytes=<n>`, the last `<n>` being the bytes this boot discarded: `0` with `R_BOOT`, `1` to `1398` with `R_BOOT_TRUNCATED` (§4, issue #82) | **only** record at which `boot` may change and `mono` may reset to 0 |
| `decision` | as decided | as consulted | as decided | Candidate hash | compared value hash | the only type `Approved` accepts |
| `heartbeat` | `reject` | `not_consulted` | `R_HEARTBEAT` | sha256(`audittrail-heartbeat`) | zero-hash | emitted from the request-serving loop, not a side thread; `since_hb` carries the count, which starts again at 0 at every `boot` record (§3.1). Heartbeats are chain records so the head moves on the clock, not on traffic: a quiet night still produces distinct heads for each anchor, each anchor becomes a sink-timestamped proof that nothing else was written in that interval, and the verifier can tell "quiet" from "dead" or "redirected" |
| `anchor` | `reject` | `not_consulted` | `R_ANCHOR` | the head hash submitted | sha256 of the sink's `AnchorReceipt` line | marks that a submission was made |
| `rotation` | `reject` | `not_consulted` | `R_KEY_ROTATION` | sha256 of ASCII `new_kid=<kid>` | zero-hash | signed by the **old** key; the next record is signed by the new key |

A `decision` record that approves has `oracle` `match` and `reason` `R_ORACLE_MATCH`: nothing is approved unless the oracle was consulted and agreed (issue #28). A `decision` record never carries a reason this table gives to another type: `R_BOOT`, `R_BOOT_TRUNCATED`, `R_HEARTBEAT`, `R_ANCHOR`, `R_KEY_ROTATION` (issue #29). Both are check 2, and `Log.record` refuses to write a record that breaks either. Nothing here says which other reason a rejection carries.

Every string field not listed above carries its normal value. On non-decision records (`boot`, `heartbeat`, `anchor`, `rotation`), `actor` is the gate's own identity and `app` is the literal `gate`.

### 3.5 Reasons file

`reasons.txt`, ASCII, sections headed `[v=N]`, one code per line. The verifier loads all sections; a record's `reason` must appear in its `reason_v` section; unknown version or code → failure.

The file is read strictly. Every byte is printable ASCII (`0x20` to `0x7E`) or the `\n` that ends a line, in comments too. It ends with `\n`, and every line is exactly one of: a comment, which starts with `#`; a section header `[v=N]`, with `N` an integer in `[0, 2^53)` written without a sign or leading zeros; or a code matching the §3.1 `reason` regex. A reader refuses the whole file on anything else, including a blank line, a space before or after a code, `\r` or a tab anywhere, a code before the first header, a repeated header, a code repeated within its section, a section with no codes, and a file with no section. Nothing is trimmed or skipped. A file that is refused lists no codes: the gate does not boot and the consumer approves nothing (issue #29).

### 3.6 Log files and rotation

JSON Lines, UTF-8 (ASCII in practice), `\n` terminated. Files are named `<log_id>.<first_seq:016d>.jsonl`. Rotation is performed **only** by `Log` (never by external logrotate): it writes a `rotation`-free boundary (no special record; `seq` simply continues), fsyncs the old file, creates the new file, fsyncs the directory. `Log` starts the next file by count: a file holds `records_per_file` records (§4), and the record after that is the first line of a new file named for its own `seq` (issue #79). The new file is created with that line in it. `Log` writes to the file with the greatest `first_seq` and to no other, and goes on there whether or not the earlier files are still in the directory. A file for `log_id` whose name is not of the form above stops the log. The verifier accepts an ordered list of files and requires `seq` continuity across them.

**Genesis** is `seq == 0` with zero-hash `prev`, exactly once per `log_id`. A zero-hash `prev` at any other `seq` is a failure. A verification set that does not begin at `seq == 0` is reported `prefix_unverified` and exits 4, never 0.

### 3.7 Anchor submission and receipt

Submission (JCS, signed under the anchor domain):

```
{"head":"sha256:…","kid":"…","log_id":"…","seq":4123,"sig":"ed25519:…","ts":"…","v":1}
```

Sink receipt (JCS; the sink signs it under the anchor-receipt domain with its own key, which the keyring lists with `role` `sink`; issue #42):

```
{"entry":"<sink-specific id, [A-Za-z0-9/._-]{1,128}>","head":"sha256:…","log_id":"…","proof":"","seq":4123,"sink":"[a-z0-9-]{1,32}","sink_ts":"…","sig":"ed25519:…","v":1}
```

`sink` is the `kid` of the keyring key that signed the receipt; a receipt has no other field that names its key. `sig` is required: a receipt that is unsigned, or signed by a key whose `role` is not `sink`, is not a receipt (§5 check 8; issue #42). `proof` is reserved for an inclusion proof (Rekor, v0.2); empty string in v0.1. `sink_ts` is the only clock in the system the gate does not control, and the verifier uses it (§5, check 8).

The §3.1 depth bound applies to every JCS object the verifier reads, including submissions, receipts and the keyring; the §3.2 length bound applies to record lines only.

Sink object key: `<log_id>/<seq:016d>.json`. The sink **must** be configured so the gate's identity can create an object at a new key and can neither overwrite, delete, nor shorten retention. The verifier lists **all versions**; a second version at any key is a fork.

The verifier does not read the sink. It reads a directory that a separate tool pulled from it (§5), laid out so that a second version has a place: `<log_id>/<seq:016d>.json` holds the one version at a key, and each further version at that key is `<log_id>/<seq:016d>.<n>.json`, with `n` counted from 1 and written without a leading zero. The order of `n` means nothing, since a sink's version ids are not ordered. The anchors are pulled first and the log copied second, so that no receipt is for a record the copy does not hold (issue #90).

A gate submits each `seq` at most once (issue #53). When the outcome of a submission is not known to it, because the sink raised, timed out, answered with something that is not the receipt for that submission, or the `anchor` record could not be written, the gate does not submit that `seq` again: it writes a record (a `heartbeat`) so that the head moves, and submits the new head. A second version at a key therefore never comes from a retry, and the fork rule above is not relaxed for one. A sink receipt that no `anchor` record names is not a failure: it is what a submission leaves when the sink stored it and the gate did not learn so, or stopped before writing the record. Its `head` must still equal the hash of the record at its `seq` (§5 check 8).

### 3.8 Keyring file

JCS object, owned by the verifier side, never writable by the gate's identity:

```
{"keys":[{"alg":"ed25519","kid":"gate-2026q4","pub":"<base64 32 bytes>","role":"gate","valid_from_seq":0,"valid_to_seq":null}, {"alg":"ed25519","kid":"sink-minio-1","pub":"…","role":"sink",…}],"log_id":"ingest-prod","v":1}
```

A `kid` verifies only records whose `seq` lies in its window. A `rotation` record at `seq = k` signed by the old key sets the old key's `valid_to_seq = k` and the new key's `valid_from_seq = k+1`; the keyring must agree or verification fails. Consumers refuse receipts whose `kid` is retired (see §6). Every `pub` appears at most once in a keyring: a key is identified by its public bytes and `kid` is its name in records, so a keyring that lists one `pub` under two kids is invalid, because retiring one of the names would not retire the key (issue #19).

## 4. Library API (`audittrail-log`)

```python
class Signer(Protocol):
    kid: str
    def sign(self, domain: bytes, data: bytes) -> bytes: ...
    # Nothing returns key material.

class SoftwareSigner(Signer):     # refuses to construct unless AUDITTRAIL_DEV=1
class VaultTransitSigner(Signer)  # HashiCorp Vault transit, ed25519, sign-only policy; key never exported (reference)
class KmsSigner(Signer)           # optional; AWS KMS ECC_NIST_EDWARDS25519, ED25519_SHA_512, MessageType RAW only

class AnchorSink(Protocol):
    def append(self, submission: bytes) -> AnchorReceipt: ...   # append only

class FileAnchorSink(AnchorSink)    # dev; separate directory, separate OS user recommended
class S3ObjectLockSink(AnchorSink)  # works against MinIO (compose) and AWS S3; PutObject-only credentials

class Log:
    def __init__(self, dir, log_id, signer, anchor, keyring_path, reasons,
                 heartbeat_s=60, anchor_every=1000, anchor_max_s=900,
                 records_per_file=1_000_000): ...
    def record(self, fields: DecisionFields) -> Receipt   # the only write path for decisions
    def heartbeat(self) -> Receipt
    def anchor(self) -> Receipt
    def rotate_key(self, new_signer: Signer) -> Receipt

class DecisionFields:   # dataclass; every str is enum- or regex-validated at construction (I8)

class Receipt:          # @final; __slots__; unpicklable; bytes of one line this Log wrote
    line: bytes
    entry: Record
    def verify(self, keyring: Keyring) -> bool

class Reasons:          # a reasons file, read strictly (§3.5); built only from the file's bytes
    @classmethod
    def load(cls, path) -> "Reasons"
    def contains(self, reason: str, reason_v: int) -> bool

class Approved:         # see §6 for the wire-level rules this enforces
    @classmethod
    def from_wire(cls, line: bytes, keyring: Keyring, *, reasons: Reasons,
                  candidate: Candidate, app: str, log_id: str, max_age_s: int,
                  seen: SeenStore, skew_s: int = 60) -> "Approved"

def build_index(files, sqlite_path) -> None
```

Behavioral rules (each pinned in §7):

- `Log.record` takes a file lock, reads the last complete line **from disk**, computes `prev`, writes the line, `fsync(fd)`, releases. If the in-memory head and disk head disagree → raise. On an empty current file while an earlier file for this `log_id` exists → raise (never re-genesis).
- `Log.record` raises `LogUnavailable` on any failure and never returns a partial result. It also raises if more than `anchor_max_s` has elapsed since the last successful anchor (§12.1). The limit is on `Log.record` alone: `boot`, `heartbeat`, `anchor` and `rotation` records are still written past it, since a gate needs each of them to get going again, and a `Log.anchor` that succeeds lets `Log.record` write. A successful anchor is one whose `anchor` record this `Log` wrote; the time counted is the time the sink was asked, not the time it answered, so an anchor whose sink took longer than `anchor_max_s` to answer lets nothing through. The limit is checked once the log's lock is held, so a `Log.record` that waited for the lock past the limit raises; the signing, write and fsync after the check are not counted. Elapsed time is read from the host's monotonic clock, never from `ts`. A `Log` measures from its own boot until it has anchored: it does not read the `anchor` records already on disk, so after a restart the limit runs from the `boot` record. A gate that restarts without anchoring has `anchor_max_s` again from each boot, so its own `Log` may never stop it, and one restart is enough to leave more than `anchor_max_s` between two `anchor` records; the verifier's cadence rule in check 8 reports that log as `anchor_gap` (issue #53, question 1).
- `Log` never writes a `ts` earlier than the head's. While the gate's wall clock is behind the head's `ts`, every write raises `LogUnavailable`; writes resume once the clock reaches it. `ts` is never clamped or otherwise adjusted: a record's `ts` is what the gate's clock said, and a refusal is the only response to a clock that stepped back (issue #48). Hosts should slew their clocks rather than step them.
- `Log` asks its `Reasons` before signing any record, the `boot` record included: a `reason` not listed in the section the record names in `reason_v` raises `LogUnavailable` and nothing is signed or written. `Log.__init__` asks first, before it reads or writes anything, for the five type-reserved reasons (`R_BOOT`, `R_BOOT_TRUNCATED`, `R_HEARTBEAT`, `R_ANCHOR`, `R_KEY_ROTATION`) at the version it writes, and raises `LogUnavailable` unless every one is listed. These are the reasons of the records a `Log` writes without being given one, so a gate whose reasons file lacks any of them opens no log, where it would otherwise open one and stop at its first heartbeat, anchor or rotation (issues #29, #71).
- Boot: `Log.__init__` discards a trailing line that lacks `\n` **and** fails strict parse, then verifies the last `N` lines (chain + signatures + schema, via the published `audittrail-verify` package at a pinned version, never a vendored copy), then writes a `boot` record (`R_BOOT_TRUNCATED` with the byte count if anything was discarded). It does not read the sink; fork detection is the external verifier's job. In full (issue #82):
  - The keyring file is read with the `audittrail-verify` package's own loader on every opening, genesis included. One that does not load raises `LogUnavailable` and nothing is created or written. The `boot` record about to be written must itself pass checks 1 to 5 of §5 under the keyring before anything is cut or written, alone at genesis and after the head's line otherwise: a signer whose key is not the one the keyring lists under its `kid`, a `seq` outside that key's window and a keyring for another log each raise `LogUnavailable`.
  - The trailing line is the bytes after the last `\n` of the newest file. They are discarded only if they fail the strict parse (§5 check 1) and are no longer than the §3.2 maximum line length, 1398 bytes. Bytes that parse are not discarded. A complete record that lacks only its `\n` is such bytes, and a write that lost only its last byte leaves exactly that: `Log` neither drops a whole signed line nor completes one on its own. Bytes longer than any record line were not left by one torn write. Both stop the log, and an operator decides.
  - `N` is 1000. The last 1000 complete lines of the newest file, or all of them if it holds fewer, must pass checks 1 to 5 of §5 under the keyring, the first of them held as the first record of a file set is. Any failure raises `LogUnavailable`. Lines before those, earlier files, and checks 6, 7 and 9 are the external verifier's.
  - The discarded bytes are cut from the file, and the cut fsynced, only after the lines have passed and the `boot` record is signed; the `boot` record is written next. A boot that is refused before the cut leaves the file as it found it. The `boot` record is `R_BOOT` and hashes the configuration line with `truncated_bytes=0`, or is `R_BOOT_TRUNCATED` and hashes it with the number of bytes cut (§3.4). Two failures come after the cut and leave it unrecorded: the fsync of the cut, and the write of the `boot` record. The bytes are then gone and no record says so. The next boot is `R_BOOT` if it finds nothing after the last line; if the failed write left part of the `boot` line, that part is the fragment the next boot cuts, and its count is the one recorded.
- `Log.heartbeat` writes one `heartbeat` record whenever it is called and raises `LogUnavailable` on any failure, as `Log.record` does. It does not decide when one is due and starts no thread: the gate's request-serving loop calls it once `heartbeat_s` has passed since the last `heartbeat` or `boot` record. The count it writes in `since_hb` is kept in memory, starts at 0 when the `Log` is opened, and moves only when a line is written; nothing is read back from disk to make it, so decisions written before a restart are never in it (issue #49).
- `anchor_every` counts `decision` records only.
- `Log.anchor` submits the head (its `seq` and hash, signed under the anchor domain) to the sink and, once the sink has answered with a receipt naming that `log_id`, `seq` and `head`, writes one `anchor` record: `cart_hash` is the head hash submitted and `oracle_ref` the sha256 of the receipt line (§3.4). It raises `LogUnavailable` on any failure and never returns a partial result. It never submits a `seq` twice (§3.7): a `Log` whose head is still the one it last submitted writes a `heartbeat` record first. The sink is asked outside the lock `Log.record` takes, so decisions may be written in between, and the `anchor` record then names a head that is no longer its `prev`. One `anchor` call runs at a time, and a call made from inside the sink on the thread that is already anchoring raises. Each failed call after the first therefore costs one `heartbeat` record. The submission is signed by the key the `Log` holds when it reads the head, which after a `rotation` record is the new key. `Log` puts no timeout on the sink: a sink that never answers holds every later `anchor` call and no `Log.record` call, and bounding the wait is the sink's job. The receipt is parsed from the bytes the sink's answer carries; the sink's own object is not trusted. Like `Log.heartbeat`, it does not decide when an anchor is due: the gate's request-serving loop calls it. It does not verify the receipt's signature (issue #42). A `Log` opened without a sink writes every other record and raises from `anchor`.
- Rotation per §3.6; `fsync(dir)` after creating a file. Holding the file lock, `Log` lists the directory and raises `LogUnavailable` unless the file it holds is the log's newest: a later file means another writer went on. `records_per_file` is not in the boot configuration line (§3.4) and may differ from one opening to the next. A newest file left empty or torn by a crash between its creation and its first line is refused, as above, until an operator removes it (issue #79).
- No function produces a `Receipt` from arbitrary bytes. Deserialization yields `Record`. Consumers use `Approved.from_wire`, which enforces §6.
- `Receipt`, `Approved`, `Record` raise in `__init_subclass__` and are unpicklable. These are process hygiene, not wire properties, and are listed as tests, not as invariants.

## 5. Verifier (`audittrail-verify`)

Input: ordered log files, keyring, reasons file, boot configuration (a file holding the one §3.4 configuration line the log was written under, with `truncated_bytes=0`, and its newline; issues #73, #82), optional anchor directory (pulled from the sink by a separate tool so the verifier has no cloud dependencies), optional consumer action logs, and an optional `--now <instant in the §3.1 ts form>` that replaces the wall clock for the staleness check (7); no other check reads a clock (issue #90). `--now` exists so a fixed-date conformance vector can be verified to exit 0; a production run never passes it, and a report records which clock was used. Output: JSON report; exit codes: `0` all checks ran and passed; `2` failure; `3` I/O or internal error (every exception is caught and mapped to 3; a keyring that fails §3.8, or the §3.1 depth bound that §3.7 applies to it, is `3` and never `2`, because the keyring is the verifier's configuration and no log has been judged, issue #30; a reasons file that fails §3.5 is `3` and never `2` for the same reason, issue #59; so is a boot configuration file that is not exactly that one line, a line with a `truncated_bytes` count other than 0 included, issues #73, #82); `4` passed but one or more checks were skipped or the prefix is unverified. **CI requires 0.**

Checks, all mandatory when their inputs are present:

1. Each line round-trips: `line == JCS(parse(line))`. Strict parse (no duplicate keys, no floats, ASCII only). Nesting depth greater than 5, or line length greater than the §3.2 maximum, fails this check before parsing; both are counted over the bytes, in front of the JSON parser, so that every implementation reports the same check regardless of its parser's own limits. The order among the byte-level pre-checks (ASCII, length, depth) is not specified; all three are check 1.
2. Schema and regexes (§3.1); type-specific values (§3.4).
3. `seq` starts at 0 in the first file and increases by exactly 1 across the file set.
4. `prev` equals `sha256` of the previous line; zero-hash only at `seq 0`.
5. `sig` verifies under the keyring key for `kid`, with that key's `seq` window and the record domain. `rotation` records update the expected window.
6. `boot` changes only at `boot` records; `mono` non-decreasing within a `boot`; `ts` non-decreasing across the file set.
7. Heartbeats: `heartbeat_s` is the first number in the boot configuration line the verifier is given. An `R_BOOT` record's `oracle_ref` must equal the sha256 of that line, which ends `truncated_bytes=0`. An `R_BOOT_TRUNCATED` record's must equal the sha256 of that line with a decimal count from 1 to 1398, the §3.2 maximum line length, in place of the final `0`: the most a `Log` discards at boot (§4, issue #82). A `boot` record that carries neither is a failure: a `boot` record holds only the hash (§3.4), so the line is where the verifier reads the number and the signed hash is what binds it (issue #73). No record may be more than `2 × heartbeat_s` after the record before it in `ts`; a `heartbeat` is a record like any other here, and is what keeps a quiet log inside the limit. The one exception is a `boot` record: a gap longer than `2 × heartbeat_s` that ends at one is not a failure, and the report lists it under `findings` as `downtime`, with the two `seq` values and the gap in milliseconds, so that an outage nobody knew of is something to ask about (issue #47). **Count:** a `heartbeat` record's `since_hb` must equal the number of `decision` records between it and the most recent `heartbeat` or `boot` record before it, whichever is later (§3.1), and one that does not is a failure (issue #49). No other record type is counted and no other starts the count again. A `heartbeat` with no `heartbeat` or `boot` record before it in the files given is not held to a count, because the decisions before those files cannot be counted; a set that starts at `seq` 0 starts with a `boot` record, so this happens only where the prefix is unverified and the run is exit 4 at best. **Staleness:** if `now − last.ts > 2 × heartbeat_s` the check fails as `stale`, where `now` is the wall clock unless `--now` was given. One line serves one run: a log whose `boot` records were written under more than one cadence fails this check in v0.1. A file set that holds no `boot` record has had no hash compared, and its `heartbeat_s` is the line's alone; such a set does not start at `seq` 0, so the run is exit 4 at best and the report says the prefix is unverified.
8. Anchors, when the anchor directory is given. When it is not, the check is not run, `checks_run` does not list it, and the run is exit 4 at best: a deployment cannot get exit 0 by leaving the directory out (issue #90). The directory is laid out as §3.7 says. Five rules, run in this order; the first that fails is the one reported, under the name given here (issues #42, #90):
   1. `receipt_invalid`. Every file is a receipt, and one that is not is never skipped. The file is one line and its `\n`. The line passes the strict parse and round trip of check 1 and the §3.1 depth bound, and holds exactly the members of §3.7: `v` is 1, `proof` is empty, `entry`, `head`, `sink` and `sig` have the forms §3.7 and §3.1 give, `sink_ts` has the §3.1 `ts` form and names an instant, `log_id` is the log's, and `seq` is the one in the file's name. `sink` is the `kid` of a keyring key whose `role` is `sink` and whose `seq` window includes the receipt's `seq`, as check 5 holds a record's key to its window, and `sig` verifies under that key and the anchor-receipt domain. A file whose name has neither form of §3.7, a `<seq:016d>.<n>.json` with no `<seq:016d>.json` beside it, and anything in the anchor directory other than the one `<log_id>` directory also fail this rule.
   2. `fork`. No `seq` has two files, whatever the two hold; and every receipt's `head` equals the hash of the record at its `seq`. A receipt for a `seq` past the last record fails: the sink saw a head this log does not hold. A receipt for a `seq` before the first file given cannot be compared; it is not a failure, the report lists it, and the run is exit 4.
   3. `anchor_unmatched`. Every `anchor` record's `oracle_ref` is the sha256 of a receipt line, its `cart_hash` is that receipt's `head`, and no two `anchor` records name one receipt. A receipt that no `anchor` record names is not a failure (§3.7).
   4. `clock_bound`. **`record.ts` at an anchored `seq` ≤ `sink_ts` + 60 s** (fabricated timestamps bounded by the sink's clock). A `sink_ts` later than the record's `ts`, by any amount, is not a failure.
   5. `anchor_gap`. **Anchor cadence.** An anchor is a receipt that passed rules 1 and 2, whether or not an `anchor` record names it, and its instant is the `ts` of the record at its `seq`; `sink_ts` and the `ts` of an `anchor` record are not used. The anchored records cut the log into stretches: the first record to the first anchored record, each anchored record to the next, and the last anchored record to the last record. `anchor_every` and `anchor_max_s` are the numbers in the boot configuration line the verifier is given. A stretch fails if more than `anchor_every` `decision` records follow its first record, or if it holds a `decision` record whose `ts` is more than `anchor_max_s` after that of its first record. A stretch longer than `anchor_max_s` that holds no such decision is not a failure; the report lists it under `findings` as `anchor_gap`, with the two `seq` values and the time in milliseconds. That is what a sink outage leaves, since the gate stops approving and goes on writing heartbeats (§4), and failing it would make every outage permanent, as with `downtime` in check 7. A `boot` record starts neither the count nor the time again (issue #53). The rule reads no clock: a log that has stopped is `stale` under check 7.
9. Reasons: `reason` present in section `reason_v`. A `reason_v` the reasons file has no section for is a failure. The verifier reads the file with its own code, to §3.5 exactly.
10. Reconciliation (when consumer action logs are present): every acted-upon receipt's `(log_id, seq, hash)` must equal the line at that `seq` in the log. A mismatch is `unlogged_approval` and is the most severe finding the verifier produces.

The verifier package has no imports from `audittrail-log`. Its import root is `audittrail_verify`. It is tested against committed fixtures in `spec/`, never against logs produced by `audittrail-log` in the same test run.

## 6. Consumer rules (wire-level; what a receipt means)

The receipt of a `decision` record proves that the gate's key signed that record. For a consumer to act on it, **all** of the following must hold, in any language:

1. `line == JCS(parse(line))`, schema valid, `type == "decision"`, `decision == "approve"`. Schema valid includes the §3.1 rule that `reason` is listed in section `reason_v` of the reasons file, checked against the consumer's own copy of that file: a record naming a version or a code the consumer's file does not list is refused (issue #29). Schema valid also includes the §3.4 rules for a `decision`, so a signed approval whose `oracle` is not `match`, or whose `reason` is not `R_ORACLE_MATCH`, is refused here (issue #28).
2. `sig` verifies under the keyring key for `kid`, that key's `role == "gate"`, its window includes `seq`, and the key is not retired: a key that has a `valid_to_seq` in the consumer's keyring is refused, whatever the record's `seq` or `ts`. There is no grace period (issue #77).
3. `log_id` equals the consumer's configured `log_id`. Staging receipts do not verify in production because the keyrings differ *and* the `log_id` differs.
4. `app` equals the app the consumer is acting for.
5. `cart_hash == sha256(candidate.canonical_bytes())` for the Candidate the consumer is about to act on. **A receipt not bound to a cart authorizes nothing.**
6. `−skew_s ≤ now − ts ≤ max_age_s`, with `skew_s` the consumer's allowance for the gate's clock running ahead, default 60 (the bound §5 check 8 applies between `record.ts` and `sink_ts`). A receipt dated further into the future than `skew_s` is refused; freshness is bounded on both sides (issue #17).
7. `request_id` has not been acted on before (`SeenStore`, durable).
8. The consumer appends `{log_id, seq, hash(line), request_id, acted_ts, action_ref}` to its **own append-only action log** before acting. That log is the input to check 10.

Rules 1–7 are enforced by `Approved.from_wire` in Python and are normative for any other implementation. Rule 8 is what makes "signed but never included" detectable; without it, the threat model's claim against a compromised gate does not hold.

## 7. Invariants and pinning tests

| ID | Invariant | Pinning test | Mutation (`mutations/I*.diff`, applied in a throwaway checkout; suite must go red) |
|---|---|---|---|
| I1 | No `Approved` without a verifying, bound, fresh, unseen receipt | Each of §6 rules 1–7 violated individually → `GateError`, including `ts` more than `skew_s` ahead of `now` | remove the `cart_hash` comparison |
| I2 | `record()` raises; never partial | unwritable path → `LogUnavailable`, no partial line; disk/memory head mismatch → raise; wall clock behind the head's `ts` → raise, for a `boot` record too, and no `ts` is ever adjusted | swap raise for return |
| I3 | Strict schema and round-trip | negative vectors (§11) each exit 2 with the check number | skip the round-trip check |
| I4 | Chain continuity and genesis | edit a byte → break at k+1; delete a line → seq gap; zero-hash prev at seq≠0 → fail; file set starting at seq 7 → exit 4 | accept zero-hash anywhere |
| I5 | Heartbeat cadence and staleness | gap > 2×heartbeat_s → fail, or a `downtime` finding when it ends at a `boot` record; `boot` record that does not hash the given configuration → fail; log older than 2×heartbeat_s → `stale`, fail | drop staleness |
| I6 | Anchor fork, cadence, and clock bound | two receipts at one seq → `fork`; a decision more than `anchor_max_s` after the last anchor, or more than `anchor_every` decisions since it → `anchor_gap`; `record.ts` > `sink_ts`+60 s → `clock_bound`; an unsigned or badly signed receipt → `receipt_invalid` | drop the cadence check |
| I7 | Log is the oracle for tests | harness run where the stub returns approve but logs reject → run fails on diff; consumer action not in log → `unlogged_approval` | read decisions from HTTP responses instead of the log |
| I8 | No text channel | static: every `str` in `Record` has a regex or enum; grep test | remove one regex |
| I9 | Boot self-check | corrupt last line → `__init__` raises; a line edited within the last `N` → raises; wrong keyring → raises; a `boot` record the keyring would not verify → raises, nothing written; trailing partial line → discarded with `R_BOOT_TRUNCATED`; trailing bytes that parse, or longer than a record line → raises, nothing discarded | disable the boot verify |
| I10 | Stub gate cannot approve without the log | delete the `record()` call in `gate-stub` → its suite fails (every request rejects) | — (this *is* the mutation) |
| I11 | Domain separation | anchor-submission signature presented as record signature → fails | use one domain |
| I12 | Software signer refuses outside dev | `SoftwareSigner()` without `AUDITTRAIL_DEV=1` → `RuntimeError` | remove the guard |
| I13 | No key material exposure | grep test over `audittrail-log` source and logs (exempting `spec/` test keys); `VaultTransitSigner` has no export path | — |
| I14 | Key rotation closes the old key | record signed by old `kid` after its `valid_to_seq` → fail; consumer refuses a retired `kid` | ignore windows |
| I15 | Mutations apply | each `mutations/*.diff` applies cleanly to HEAD; a refactor that disarms a mutation fails CI | — |

## 8. Ref interface (v0.2, shape only)

```python
class Oracle(Protocol):
    def lookup(self, key: OracleKey) -> OracleValue | Unavailable: ...

class Policy(Protocol):   # Cedar-shaped
    def evaluate(self, principal: Actor, action: Action, resource: Resource, context: Context) -> Allow | Deny: ...

def ref(cart: Candidate, actor: Actor, oracle: Oracle, policy: Policy, log: Log) -> Receipt:
    # Deny → record(reject). Unavailable/timeout → record(reject).
    # constant-time compare cart.value to oracle value; mismatch → record(reject).
    # match → record(approve). The caller builds Approved.from_wire with its own Candidate.
```

The ref never accepts `Untrusted`. `Candidate` is produced by a strict parser owned by the caller.

Typestate packages (v0.2) ship `Untrusted → Candidate → Validated` for Python, TypeScript, and Rust. The wire-level requirement on all of them is the same: `Candidate.canonical_bytes()` reproduces the `cart_hash` vectors, and `Validated` has no constructor other than the §6 consumer rules. Language-level enforcement is strongest in Rust and weakest in Python; each package's README states what its language cannot enforce.

## 9. Deployment topology (compose demo)

### 9.1 Services

`init` (one-shot: generates dev keypair into Vault, writes keyring to a volume, creates the MinIO bucket with object locking and a PutObject-only access key), `vault` (dev mode, transit engine), `minio` (the `anchor-sink`), `gate-stub`, `oracle-stub`, `mock-model`, `consumer-stub`, `locust-master`, `locust-worker`, `verifier` (one-shot, `depends_on: locust-master: condition: service_completed_successfully`).

`make demo` runs `docker compose up --abort-on-container-exit --exit-code-from verifier` with a 90-second schedule. Logs and run artifacts live on a named volume; `make demo` copies `runs/<id>.sqlite` and the verifier report out. Images are pinned by **manifest-list** digest (multi-arch).

### 9.2 Networks (the point of the compose file)

| Network | Members | Rule |
|---|---|---|
| `agent-net` | `mock-model`, `gate-stub` | the model side reaches only the gate |
| `oracle-net` | `gate-stub`, `oracle-stub` | only the gate reaches the oracle |
| `anchor-net` | `gate-stub`, `minio` | gate appends; nothing else |
| `signer-net` | `gate-stub`, `vault` | gate asks for signatures; nothing else |
| `consumer-net` | `gate-stub`, `consumer-stub` | receipts flow gate → consumer |
| `test-net` | `locust-*`, `gate-stub`, `consumer-stub`, `verifier`, `init` | harness drives; verifier reads volumes read-only |

`mock-model` has no route to `oracle-stub`, `minio`, `vault`, or `consumer-stub`. A CI test parses the compose file and asserts these absences.

### 9.3 Image hygiene

Base images pinned by manifest-list digest. No secrets in images; `init` creates them at run time. `AUDITTRAIL_DEV=1` is set explicitly in the compose file so the production posture is the default elsewhere. SBOM and cosign signing are v0.2.

### 9.4 Isolation statement (verbatim in README)

> The compose topology demonstrates reach constraints. It is not a security boundary. Containers share the host kernel. Deploying the agent or any document renderer in production requires a VM-class boundary (Firecracker, gVisor, Kata) and the hardening profile in `deploy/hardening.md`.

## 10. Threat model

| Attacker | Capability | What v0.1 delivers | Mechanism |
|---|---|---|---|
| A1 Document/prompt author | makes the agent request anything | nothing directly; request and decision are attributable | §3, §4 |
| A2 Compromised consumer | acts with its own authority | cannot forge approvals; cannot replay one approval for another cart or twice; its own actions are in its action log | §6 rules 2, 5, 7, 8 |
| A3 Compromised gate | signs anything going forward | cannot rewrite past the last anchor; cannot remove or overwrite anchors; fork detectable; **unlogged approvals detectable by reconciliation**; fabricated timestamps bounded by sink clock; exposure window bounded by `anchor_max_s` | §3.7, §5 checks 8 and 10, §12.1 |
| A4 Insider with write to log storage | edits/deletes lines | chain + genesis pin + anchors + reconciliation | §5 checks 3, 4, 8, 10 |
| A5 Friday-afternoon developer | relaxes a rule | boot self-check against the published verifier; verifier in a separate package; mutation diffs in CI; strict round-trip | §4, §7 |
| A6 Supply chain | tampered dependency/image | pinned digests; vectors from an independent implementation | §9.3, §11 |

Out of scope: collusion of gate owner + sink owner + verifier-package owner; physical access; availability attacks on the sink beyond `anchor_max_s` (past which the gate stops approving — a deliberate denial-of-service exposure in exchange for a bounded rewrite window).

## 11. Conformance vectors (`spec/`)

Produced by an implementation that is **not** the Python under test (a ~100-line Go tool using a JCS library and `crypto/ed25519`), committed with a SHA-256 manifest; CI fails if any vector changes without a spec version bump.

- Positive: genesis `boot`, decisions (approve/reject), heartbeat, anchor, rotation across two keys, a rotation across two files, a restart (a second `boot` record with a new `boot` id and `mono` back at 0, then a decision under the new id; issue #60), downtime (the same restart with the second `boot` record an hour after the record before it: no failure, one `downtime` finding; issue #47), a gap at the limit (a heartbeat exactly `2 × heartbeat_s` after the record before it), a log fresh at the limit (verified at a `now` exactly `2 × heartbeat_s` after its last record), a leap day (a genesis `boot` dated 29 February 2028; issue #55), a heartbeat after a restart (a decision, a second `boot` record, a decision, then a heartbeat whose `since_hb` is 1; issue #49), heartbeat counts (an approval, a rejection, a heartbeat with `since_hb` 2, a heartbeat with 0, a rejection, a heartbeat with 1; issue #49), a heartbeat after a rotation (a decision either side of a `rotation` record, then a heartbeat with `since_hb` 2), a truncated boot twice (the restart with its second `boot` record `R_BOOT_TRUNCATED` and hashing the configuration line with `truncated_bytes=1`, and the same with `truncated_bytes=1398`; issue #82), and eleven more logs with an anchor directory (below); each with `line`, `hash`, and the signature produced from the **published test seed** (Ed25519 is deterministic, so a second implementation proves it signs bit-identically).
- Negative: duplicate key, `1.0`, `1e3`, `-0`, `0.5` (a JCS-canonical, correctly signed line with `mono` as a float; check 1, because a number that is not an integer literal fails the strict parse whether or not RFC 8785 would print it unchanged; issue #21), int ≥ 2^53, extra field, missing field, unknown reason (on a rejection, since an approval's reason is fixed by §3.4 and any other fails check 2 first; check 9), unknown reason version (a rejection whose code is listed in section 1 and whose `reason_v` is 2, which the reasons file has no section for; check 9; issue #63), approval with `oracle` `mismatch` (check 2; issue #28), approval with a reason other than `R_ORACLE_MATCH` (check 2; issue #28), rejection with the type-reserved reason `R_HEARTBEAT` (check 2; issue #29), non-ASCII, unpaired surrogate escape, BOM, CRLF, trailing space, unsorted keys, zero-hash `prev` at seq 3, wrong domain (a decision signed under the anchor domain; check 5), wrong domain with the anchor-receipt domain (the same decision signed under the sink's domain; check 5; issue #21), retired `kid`, nested value (a JCS-canonical, correctly signed line with an object where an integer belongs, depth 2; check 2), brackets in string (a JCS-canonical, correctly signed line whose `model_id` is `{{{{{{`; check 2, by the regex), nested too deep (a JCS-canonical line of depth 6, that is a value five containers deep, within the length bound; check 1), line too long (a JCS-canonical line one byte over the §3.2 maximum, depth 1; check 1), `boot` id changed at a decision record (check 6; issue #60), `mono` lower than the previous record's within one `boot` (check 6), `ts` earlier than the previous record's (check 6), a `ts` that matches the §3.1 pattern and names no instant, six ways: year 0000, month 13, 29 February 2026, hour 24, minute 60, second 60 (check 2; issue #55), a `boot` record whose `oracle_ref` is the hash of another configuration line (check 7; issue #73), a record one millisecond more than `2 × heartbeat_s` after the one before it (check 7), a sound log verified at a `now` one millisecond more than `2 × heartbeat_s` after its last record (`stale`; check 7), a heartbeat whose `since_hb` is 2 after one decision and one whose `since_hb` is 0 after one decision (check 7; issue #49), a heartbeat after a restart whose `since_hb` is 2, counting the decision written before the second `boot` record (check 7; issue #49), an `R_BOOT_TRUNCATED` record that hashes the configuration line with `truncated_bytes=0`, one that hashes it with `truncated_bytes=1399`, and an `R_BOOT` record that hashes it with `truncated_bytes=1` (check 7; issue #82), and 33 logs that fail check 8 alone (below); each with expected check number and exit code, and each check 8 vector with the name of the one rule it breaks (`vector.expect` reads `check=8 name=<name> exit=2`; no other vector's carries a name).
- Anchor submission and sink receipt under their domains.
- Check 8, positive (issue #90). A receipt that no `anchor` record names; that receipt followed by a heartbeat, a second receipt and an `anchor` record naming the second (§3.7); a decision between the submitted head and its `anchor` record, so that `cart_hash` is not `prev`; an anchored record that is the first of a second log file; a `record.ts` exactly 60 s past `sink_ts`; a `sink_ts` an hour past `record.ts`; exactly `anchor_every` decisions between two anchored records; a decision exactly `anchor_max_s` after an anchored record, anchored itself, and the same as an unanchored last record; two anchored decisions 1200 s apart with an anchored heartbeat between them and no `anchor` record at all, sound only because a receipt nothing names is an anchor; and 1200 s of heartbeats and one `boot` record between two anchored records, with no decision in the stretch.
- Check 8, negative, one rule broken in each (issues #42, #90). Every receipt is signed by `sink-test-1` over its own contents unless its signature is the fault. `receipt_invalid`, nineteen: `sig` empty; signed by `gate-test-1` and naming it as `sink`; `sink` naming a `kid` the keyring does not hold; signed under the record domain; signed under the anchor domain; `sink_ts` moved by 1 ms after signing; a `seq` outside the sink key's window (its own keyring); two members out of JCS order; an extra member; `proof` missing; `v` 2; `proof` not empty; a `sink_ts` that names no instant; no `\n`; the first half of a receipt's bytes; the receipt for `seq` 1 stored under the name of `seq` 2; another log's `log_id`; a `.1.json` with no `.json` beside it; a file named `1.json`. `fork`, five: two versions at one key that are byte-identical, that differ in `sink_ts` only, and that name different heads; one receipt whose `head` is not the record's hash; a receipt for a `seq` past the log's last record. `anchor_unmatched`, three: an `oracle_ref` that is the hash of no receipt; a `cart_hash` that is not the named receipt's `head`; two `anchor` records naming one receipt. `clock_bound`, one: a `record.ts` 60.001 s past `sink_ts`. `anchor_gap`, five: `anchor_every` + 1 decisions between two anchored records, and the same with a `boot` record among them; a decision `anchor_max_s` + 1 ms after an anchored record, anchored itself, and the same as an unanchored last record; a decision `anchor_max_s` + 1 ms after the genesis record, before any anchor.
- A keyring file, a reasons file, and the boot configuration line every vector's `boot` records hash (but the vectors whose point is that one does not, the truncated boots, which hash it with their own count, and the three vectors that count decisions between anchors, each of which holds its own `boot-config.txt` with `anchor_every=3`, as a vector that needs its own keyring holds its own `keyring.json`).
- For each vector, the `now` to verify it at (`vector.now`): a fixed-date log is stale against the wall clock.
- `spec/` is exempt from the I13 private-key grep, explicitly.

## 12. Decisions (settled by review)

1. **Anchor sink unavailable:** `record()` continues until `anchor_max_s` (default 900 s) since the last successful anchor, or since the boot if there has been none, then raises until an anchor succeeds whose sink was asked less than `anchor_max_s` ago (§4, issue #53). The verifier independently reports `anchor_gap`: as a failure where a decision was written more than `anchor_max_s` after the last anchor, and as a finding where the log merely went that long without one (§5 check 8, issue #90). Bounded exposure in exchange for keeping the sink off the per-decision latency path.
2. **Algorithm:** Ed25519 only in `v == 1`. Both reviewers doubted that AWS KMS offers Ed25519; checked against the KMS key-spec reference on 2026-10-10: it does (`ECC_NIST_EDWARDS25519`, signing only). A `KmsSigner` **must** use signing algorithm `ED25519_SHA_512` with `MessageType: RAW` (pure Ed25519, deterministic, reproduces the vectors) and **must never** use `ED25519_PH_SHA_512` (HashEdDSA, a different scheme that will not verify under RFC 8032 pure Ed25519). Vault Transit (`ed25519` key type, sign-only policy) is the reference non-exporting signer because the demo needs no cloud account. ECDSA is not in `v == 1`; if ever needed it is a schema bump.
3. **Per-record signatures:** kept. Consumer-held receipts require them; anchors are the only checkpoint.
4. **`input_ref`:** kept, as a forensic name; README disclaimer.
5. **Rekor:** v0.2; `proof` field reserved now so it is not a schema break.
6. **Hash includes `sig`:** yes (deterministic signatures make this well-defined); the chain commits to the signer.
7. **NFC / non-ASCII:** removed; forbidden by regex.
8. **Performance:** "1M in 60 s" replaced by a CI benchmark (records/s on a named runner, ≥ 10k/s on 100k records) that reports, not gates.

## 13. Acceptance criteria for v0.1

- I1–I15 pass; every mutation diff applies and turns the suite red.
- `audittrail-verify` installed into a fresh virtualenv with only its declared dependencies verifies all positive vectors (exit 0) and rejects every negative vector with the expected check number.
- A fresh clone on a clean CI runner: `make demo` exits 0, produces `runs/<id>.sqlite` and a verifier report with exit 0, and the compose network-absence test passes.
- `gate-stub-go` passes the conformance test and reproduces every positive vector byte for byte.
- README carries §9.4, the threat-model table, and "what this does not do" above the fold.

## 14. Review log (2026-10-10)

Two independent reviews (security review of the spec; delivery review of the plan). Accepted and folded in: receipt binding to cart/app/log_id/freshness/single-use (critical); inclusion ≠ signing → consumer action logs + reconciler (critical); anchor-gap, staleness, exit code 4, cadence read from `boot` record; genesis pinned to seq 0, rotation by `Log` only, no re-genesis; harness holes (consumer action log ⊆ log, per-mode expected outcomes, liveness floor, classify by send time, drain before flip — see testkit section in PLAN); `boot` field and record type; keyring windows, rotation record, one algorithm per schema; line-is-canonical with round-trip check, hash includes sig, non-ASCII forbidden; regexes for every string; anchor/heartbeat type rules; boot self-check scope; torn-write and `fsync(dir)` rules; `AnchorReceipt` as JCS with sink timestamp used; `Approved.from_wire`; threat-model claims tied to mechanisms; reasons sections; exit-code semantics; heartbeat from the request loop with `since_hb`; perf target → benchmark. **Checked rather than accepted:** both reviewers asserted AWS KMS lacks Ed25519; the KMS documentation says otherwise (§12.2). The spec keeps Vault as the reference signer for the reason that survives (no cloud account needed) and allows KMS as an optional adapter with the RAW-vs-prehash constraint stated.

Rejected or modified: "drop per-record signatures" — not proposed by either reviewer, kept; "Rekor in v0.1" — stretch, field reserved; the suggestion that the consumer read the gate log directly for inclusion — rejected in favor of the action log + reconciler, because giving every consumer read access to the log widens the log's reader set and the reconciler keeps verification in one package.

## 14a. Post-vector clarifications (2026-10-11)

Three gaps surfaced by generating the §11 vectors, all resolved in favour of what the generator did: the record hash excludes the trailing `\n` (§3.2); a genesis `boot` record carries the zero-hash in `cart_hash` and non-decision records carry `app: gate` (§3.4); the verifier takes `--now` so fixed-date vectors can exit 0 (§5). None of these change any committed vector.

## 14b. Post-debate clarifications (2026-10-11)

Nesting depth and line length were silent in §3 and §5; the round-two adversarial review of the `Record` implementation showed two conforming parsers disagreeing on the check number in a window set by their own depth limits, which move between interpreter releases. Settled after a three-advocate debate and a judge (issue #11): depth bound 5 on record lines and on v0.2 Candidates, a derived line length, both counted over bytes before parsing. The number is a human-readability bound, not a parser default: this data moves to and from a model and must stay glanceable by a human. The four negative vectors named in §11 are added by the vector tool in the implementation change that follows, with the `SPEC.md` title-line revision bump that requires; the wire-format version `v` stays 1. Clarified the same day after review of the wording: depth is structural (brackets inside string literals do not count), the check-1 vectors are canonical lines so the bounds themselves are what they exercise, and the depth bound applies to every JCS object the verifier reads.

## 14c. Decision-record rules (2026-11-30)

§3.4 said a `decision` record's `oracle`, `decision` and `reason` were "as consulted" and "as decided" and tied none of them together, so a signed `approve` with `oracle` `mismatch` passed the verifier and `Approved.from_wire`. Settled by a human on issues #28 and #29: an approval is an oracle match with reason `R_ORACLE_MATCH`, and a decision never carries another type's reason. Three negative vectors are added (§11). The `unknown-reason` vector changes from an approval to a rejection, because an approval with an unknown reason now fails check 2 before check 9 is reached; its bytes change and its expected check does not. The wire-format version `v` stays 1. Whether a reason must be in the reasons file for a consumer to act (§6 rule 1, issue #29) is decided and follows in its own change.

## 14d. Reasons-file membership for the gate and the consumer (2026-11-30)

§3.1 said `reason` "must exist in the reasons file at `reason_v`" and §6 rule 1 said "schema valid", which left a consumer reading §6 alone unable to tell whether to check, and `Approved.from_wire` had no way to receive the file. Settled by a human on issue #29, decision 1: membership is part of rule 1. `Approved.from_wire` and `Log` each take a `Reasons` (§4), and §3.5 now states the file format exactly, because two readers that disagree about a blank line disagree about which codes exist. No vector changes: `unknown-reason` already covers the verifier's check 9, which is unchanged and still not implemented in Python.

## 14e. Vectors for check 6 (2026-12-01)

§11 had no vector that fails check 6 and no positive vector with a second `boot` record, so a second implementation had nothing to test the check against, and the Python verifier, whose tests never sign, could not show that it runs the check at all. Settled by a human on issue #60: three negative vectors, one per rule of check 6, and one positive `restart` vector. No existing vector changes. The wire-format version `v` stays 1.

## 14f. The reasons file is the verifier's configuration (2026-12-01)

§5 named the reasons file as an input and did not say what a verifier does when it cannot be read. Settled by a human on issue #59: a reasons file that fails §3.5 is exit `3`, as a keyring that fails §3.8 is (issue #30). A well-formed reasons file that does not list a record's reason judges the log, and that is check 9 and exit `2`. No vector changes.

## 14g. A vector for an unknown reason version (2026-12-05)

§5 check 9 says a `reason_v` the reasons file has no section for is a failure, and §11 had a vector only for a code missing from its section. A second implementation that looked a code up in every section, or in the one section it had, passed every vector. Settled by a human on issue #63: one negative vector, a rejection with a listed code and `reason_v` 2. No existing vector changes. The wire-format version `v` stays 1.

## 14h. What `since_hb` counts across a restart (2026-12-05)

§3.1 said `since_hb` was the decisions "since the previous heartbeat" and did not say what a restart does to the count. Settled by a human on issue #49, option A: the count starts again at 0 at every `boot` record, so each process signs a count of its own writes and start-up reads nothing beyond the head. The decisions written between the last heartbeat and a crash are still in the chain. No vector changes: the committed `heartbeat` vector has no restart in it and reads the same under either option. The verifier does not check the count yet; that rule and its negative vector arrive with check 7.

## 14i. Receipts for the gate's own records; the reasons a `Log` needs at open (2026-12-05)

Two gaps surfaced by writing heartbeats, both settled by a human. Issue #70: §2 and §4 called a `Receipt` the bytes of a decision line while §4 has `heartbeat`, `anchor` and `rotate_key` return one; a `Receipt` is now the bytes of any one record the `Log` wrote, and §6 rule 1 is what keeps a record that is not a decision from being acted on. Issue #71: a reasons file that listed `R_BOOT` and not `R_HEARTBEAT` opened a log that ended at its first heartbeat; `Log.__init__` now refuses to open unless all five type-reserved reasons are listed. No vector changes. The wire-format version `v` stays 1.

## 14j. Check 7: where `heartbeat_s` comes from; what a `ts` may name (2026-12-06)

Three decisions by a human, built together. Issue #73: check 7 said `heartbeat_s` is read from the most recent `boot` record, and a `boot` record holds only the sha256 of the configuration line, which no verifier can read a number out of. The verifier is now given the line as a required input and compares its hash with every `boot` record's `oracle_ref`; a record that does not match fails check 7 with exit 2, because it is a fact about the log, and a file that is not exactly one such line is exit 3, because it is the verifier's configuration. The number is still bound by a signed record, which is what "not from the command line" protected. One line serves one run; a log written under two configurations, or with a truncated boot, waits for a later version. Issue #47, option B: a gap longer than `2 × heartbeat_s` that ends at a `boot` record is reported as `downtime` and does not fail, since failing it would make every real outage permanent and passing it silently would let one `boot` record excuse a hidden hour. The words "without a `heartbeat` between them" are gone from check 7: two consecutive records have nothing between them, and the rule was always the gap from one record to the next. `stale` is a failure, exit 2: §5 already says `--now` exists so that a fixed-date vector can be verified to exit 0, which only makes sense if staleness changes the exit. `--now` takes the §3.1 `ts` form and no other spelling of a time. Issue #55, option A: a `ts` must name a real UTC instant, in the library, in the verifier (check 2), and in `spec/record.schema.json` by `format: date-time` with year 0000 excluded by the pattern (which holds only in a validator that asserts formats, as CI's does; one that does not checks the shape alone); before this, check 6 compared and §6 rule 6 parsed strings such as `2026-13-45T25:61:61.000Z`. Vectors: four positive, nine negative, a `vector.now` beside every vector and `boot-config.txt` at the top; revision 8.

## 14k. The verifier holds `since_hb` to its count (2026-12-06)

§3.1 has said what `since_hb` counts since §14h, and no check in §5 compared it with anything: a gate could sign any number. Issue #49 asked for the rule in check 7, and the issue records a human's agreement to it, given in chat on 2026-11-30; it was left out of §14j and is built here. Check 7 now fails a `heartbeat` whose `since_hb` is not the number of `decision` records since the most recent `heartbeat` or `boot` record. One case is not checked, decided by a human in chat on 2026-12-06 and recorded on the issue: a `heartbeat` with no `heartbeat` or `boot` record before it in the files given, where the count cannot be known. The alternative considered was to fail such a heartbeat when it claims fewer decisions than are visible; it was not taken, because it is a second rule for one heartbeat per run, in a run that is exit 4 already, and the same file set verified whole checks it exactly. Three positive and three negative vectors are added. No vector puts an `anchor` record before a heartbeat; that an anchor is not counted is held by the verifier's own tests. No wire-format change; `v` stays 1.

## 14l. Key rotation: no grace for a retired key (2026-12-07)

§6 rule 2 let a consumer accept a retired key for `grace_s` seconds after the `ts` of the record at its `valid_to_seq`. A consumer holds one receipt and a keyring, and the keyring (§3.8) gives a retired key a `seq` and no time, so the rule could not be applied. Issue #77 put three options and a human chose the first there on 2026-12-07: there is no grace. A consumer refuses every receipt signed by a key its keyring retires; a receipt in flight when the keyring changes is refused and has to be asked for again, and a key stops being accepted as soon as the consumer's keyring says it is retired. The alternatives were a `valid_to_ts` in the keyring, which changes the keyring format, and handing the consumer the rotation record, which nothing carries to it. §6 rule 2 and the I14 row of §7 say so now. The library gains `Log.rotate_key` (§4). With it, proposed to a human in chat the same day and built on the answer to go on, a `Log` refuses to write unless its signer's `kid` is the log's current one: the head record's, or the one a head `rotation` record names. `rotate_key` does not write the keyring; §3.8 keeps that file out of the gate's reach, and the windows are an operator's to set. No vector changes. The wire-format version `v` stays 1.

## 14m. When `Log` starts the next file (2026-12-08)

§3.6 said how `Log` starts a file and nothing said when; §4 gave it no parameter and no method for it. Issue #79 put three options and a human chose the first there on 2026-12-08: a record count given to the constructor, `records_per_file`, default 1,000,000. The count is the head's `seq` less the `first_seq` in the file's name, plus one, so nothing is kept in memory for it. The alternatives were a byte count, which leaves files of uneven record counts, and a method the gate calls, which has no record to write and so must leave an empty file or keep a flag a restart loses. Three more answers were given on the same issue. The value is not in the boot configuration line. `Log` opens on its newest file when earlier files have been moved away, and the verifier reports such a set as `prefix_unverified`. A newest file left empty or torn by a crash stays refused and is an operator's to remove. No vector changes. The wire-format version `v` stays 1.

## 14n. The boot self-check; what a truncated boot hashes (2026-12-12)

§4 has named the boot self-check since the first review, and three things in it could not be built as written. Each was decided by a human on 2026-12-12: the first on issue #82, the rest as answers to a list of requirements, which issue #82 now carries.

Issue #82: a boot that discarded bytes hashes a configuration line ending `truncated_bytes=<n>`, and §5 check 7 compared every `boot` record with the one line the verifier is given, so a log that had ever recovered from a torn write failed check 7 from then on. §5 said so in as many words ("fails this check in v0.1") and §14j left it for a later version; this is that version. Option A was chosen: `Log` discards at most 1398 bytes, the longest record line, and check 7 accepts an `R_BOOT_TRUNCATED` record that hashes the given line with a count from 1 to 1398 in place of its 0. The line the verifier is given must now end `truncated_bytes=0`. The alternatives were to take the count out of the hashed line, which changes every `boot` record in every vector and leaves the count unrecorded; one line per boot, which an operator cannot supply; and a new field, which is a wire-format break. The count is in the log only as the number that makes the hash match; a reader who wants it tries the 1398 values.

`N` is 1000 lines of the newest file and is a constant, not a parameter. The self-check is checks 1 to 5 and not the verifier's whole run: check 7 would fail every boot after an outage as stale. The verifier package gains one function for that, `verify_lines`, which takes lines as bytes. `Log.__init__` takes the keyring file's path, as §4 already showed, and reads it on every opening. A trailing fragment is discarded only if it fails the strict parse, as §4 said; a complete record that lacks only its newline stops the log. An empty newest file stays refused (issue #79).

Review of the first build found that a boot could write a record its own keyring refuses (a window that ends at the head, the right `kid` over another key, a keyring for another log at genesis), after which no boot succeeded. The `boot` record is therefore checked under the keyring before it is written, genesis included. A human said yes to that on issue #82 on 2026-12-12.

What this does not do. If the fsync of the cut fails, or the `boot` record cannot be written after it, the discard is unrecorded, and a `boot` line cut short by that failed write is what the next boot counts. A restart between `rotate_key` and the operator's edit of the keyring is refused: the keyring does not yet verify the rotation record. Check 7 does not refuse an `R_BOOT_TRUNCATED` record at `seq` 0, which no `Log` writes. `Log` discards any 1 to 1398 trailing bytes that fail the strict parse, whatever left them.

Vectors: two positive, three negative. No existing vector changes. The wire-format version `v` stays 1.

## 14o. A `seq` is submitted to the sink once (2026-12-19)

§3.7 calls a second version at a sink key a fork, and said nothing about a gate that retries: an upload whose answer is lost, sent again, wrote a second version at the same key, and the verifier reported a fork where nothing forked. Settled by a human on issue #53, question 2, option A: never retry the same `seq`; on an uncertain outcome write a record so the head moves, and submit the new head. The alternatives were to read the key back before writing, which gives the gate read access to the sink that §3.7 has no other need for, and to call it a fork only when the two versions name different heads, which weakens a check to forgive a client.

What follows from it. A receipt can sit in the sink with no `anchor` record naming it, and §3.7 now says that is allowed. After a restart nothing needs remembering: the `boot` record moves the head. `Log.anchor` and `Log.heartbeat` are called by the gate's loop, not timed by `Log` (decided with the requirements for this change, 2026-12-19). `FileAnchorSink` signs its receipts with a sink key, as the committed `anchor` vector's receipt is signed; whether a verifier requires that signature is issue #42 and is not decided here.

What this does not do. Question 1 of issue #53, how a gate gets going again after `anchor_max_s`, is decided separately and lands with the enforcement of that limit. Whether a sink can be made to refuse a second write at a key outright is left to the S3 sink; `FileAnchorSink` does refuse one. Two `Log` objects on one directory are not one gate: each keeps its own note of the `seq` it last submitted. A submission for a head that is a `rotation` record is signed by the new key, whose §3.8 window opens one `seq` later; no rule says whether a key's window applies to submissions, and `FileAnchorSink` does not keep submissions, so nothing checks one afterwards. A write to the file sink that fails part way leaves bytes at the key that are not a receipt, and the key stays taken; what check 8 makes of such a file is for check 8's own decision. A sink that stores nothing and answers with a well-formed receipt still gets an `anchor` record, which only a verifier reading the sink can notice. No vector changes. The wire-format version `v` stays 1.

## 14p. What `anchor_max_s` stops, and from when (2026-12-20)

§4 and §12.1 said `Log.record` raises once `anchor_max_s` has passed since the last successful anchor, and left open how a gate gets going again and where the count starts after a restart. Settled by a human on issue #53, question 1: the limit applies to `Log.record` only, so `boot`, `heartbeat`, `anchor` and `rotation` records stay writable, all of them being needed to recover; and after a restart the clock is measured from the boot, not from the last `anchor` record on disk. A restart loop is caught by the verifier's cadence rule in check 8, not by the writer.

What follows from it. A `Log` is not opened without a sink, as the signature in §4 has always shown. The count is kept on the monotonic clock, so a wall clock that steps neither stops a gate early nor keeps one going. It is set again only when an `anchor` record is on disk, and to the time read before the sink was asked, so a sink that answers slowly buys no time.

What this does not do. `Log` still does not decide when to anchor; the caller's loop does. `anchor_every` is not enforced by the writer. Between a kill and the restart no time is counted, since a monotonic clock means nothing across boots: a gate that is down for an hour and comes back has `anchor_max_s` again. Until check 8 exists nothing reports a log whose anchors lapsed. No vector changes. The wire-format version `v` stays 1.

## 14q. Check 8, rule by rule; a receipt is signed (2026-12-20)

§5 check 8 was one sentence and §11 had one vector for it. Building the vectors showed what the sentence left open. Settled by a human on issue #42, option A, and on issue #90, version 2 of the proposal there, all ten questions as suggested.

A sink receipt's signature is required (#42). `sink` is the signing key's `kid`, the key's `role` is `sink`, and its `seq` window applies. Check 8 is five rules with five names, run in a fixed order, and a check 8 vector's `vector.expect` carries the name, because a vector that said only "check 8" passed whatever check 8 refused it for. Two versions at a key have a layout in the directory the verifier reads. A receipt the log does not agree with is a `fork` whether its `seq` is in the log or past its end. An `anchor` record must agree with the receipt it names. Cadence is measured between anchored records by the `ts` of those records, and a receipt that no `anchor` record names counts. The rule reads no clock, and `--now` is check 7's alone. With no anchor directory the run is exit 4.

`anchor_gap` is a failure only where a decision was written more than `anchor_max_s` after the last anchor, or more than `anchor_every` decisions were. A long stretch with no decision in it is a finding. This is the writer's own rule (§14p) seen from outside, and it is the choice of issue #47 made again: an honest outage must not fail a log for ever.

What follows from it, none of it built here. A gate that restarts with its last anchor older than `anchor_max_s` must anchor before its first decision, or that decision fails check 8; §14p's writer measures from the boot and does not do this. Nothing anchors by count, so a gate that writes more than `anchor_every` decisions inside `anchor_max_s` fails check 8. `Log.anchor` does not verify a receipt's signature (§4), so it can write an `anchor` record for a receipt check 8 refuses. A dev keyring that does not list its sink key fails check 8. `FileAnchorSink` leaves the bytes of a write that failed part way at the key (§14o), and check 8 refuses that directory from then on. A sink that is an object store does not sign, so something beside it has to.

What this does not do. Check 8 is not built: the verifier takes no anchor directory yet, and the Python tests hold the 33 new negatives only to passing every check that runs. No vector covers a second sink key, since one sink seed is published, nor an anchor directory that is present and empty, which git cannot hold. The shape of the two report entries named here, the `anchor_gap` finding and the receipt before the first file, is left to the change that builds the check. The wire-format version `v` stays 1; `vector.expect` gains a token for check 8 vectors and every vector that existed keeps its bytes.

## 15. Sources

- RFC 8785 JCS — https://www.rfc-editor.org/rfc/rfc8785
- RFC 8032 Ed25519 — https://www.rfc-editor.org/rfc/rfc8032
- Certificate Transparency — https://certificate.transparency.dev/howctworks/
- Sigstore Rekor — https://docs.sigstore.dev/logging/overview/
- HashiCorp Vault Transit — https://developer.hashicorp.com/vault/docs/secrets/transit
- AWS KMS key spec reference (Ed25519 support) — https://docs.aws.amazon.com/kms/latest/developerguide/symm-asymm-choose-key-spec.html
- MinIO Object Locking — https://min.io/docs/minio/linux/administration/object-management/object-retention.html
- AWS S3 Object Lock — https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html
- Locust custom load shapes — https://docs.locust.io/en/stable/custom-load-shape.html
- "Parsing JSON is a Minefield" — https://seriot.ch/projects/parsing_json.html
