# TASKS — current milestone and the queue

Agents: take the first unchecked item in the **current** milestone. One PR per item. Do not start the next milestone until every item in the current one is checked and the milestone's "done when" in `PLAN.md` holds.

Humans: keep this file honest. Check items only when merged.

## Done: M0 — Contract and spine

- [x] Repository created, Apache-2.0, cloned. (human)
- [x] Scaffold: layout, `CLAUDE.md`, `TASKS.md`, `SPEC.md`, `PLAN.md`, package skeletons, CI skeleton, `spec/record.schema.json`, `spec/reasons.txt`, `spec/keyring.example.json`. (scaffold commit)
- [x] Contract reviewed 2026-10-10. The governing terms assign Work Product (output of the billed services) only; there is no conception or related-to-business clause, so a public repository is fine. Two standing constraints from that review: (1) nothing in this repository may be derived from any client's confidential information (the PR template's leak question is a contractual requirement, not a courtesy); (2) **no use of this project in any client engagement without the client/platform's written approval**, which is also the document that records the project as the author's own. (human)
- [x] `tools/vectors-go`: Go program that generates every positive and negative vector in SPEC §11 from the published test seed in `spec/test-seed.txt`, writes them under `spec/vectors/`, and writes `spec/vectors.sha256`. Uses a JCS library and `crypto/ed25519`; no other dependencies. Include a `README.md` stating that this tool is the reference for canonical bytes and is not the code under test.
- [x] CI: `vectors` job — regenerate with `tools/vectors-go` and fail if output differs from committed vectors; `manifest` job — `sha256sum -c spec/vectors.sha256`.
- [x] CI: `schema` job — a JSON-Schema-only checker (no project code) validates every positive vector and rejects every negative vector with the expected check number recorded in each negative vector's sidecar `.expect` file.
- [x] CI: lint (`ruff`), types (`mypy --strict`), docstrings (`interrogate --fail-under 100`), `import-linter` contract forbidding `audittrail` imports from `audittrail_verify`.
- [x] Pre-commit: `gitleaks` plus a hook that runs a **local, uncommitted** denylist file (`.denylist.local`, gitignored) over staged content, commit messages, and PR bodies.
- [x] `README.md`: isolation statement (SPEC §9.4) and "what this does not do" above the fold; one-paragraph description; no feature list. Already drafted; agent reviews against SPEC §1.3 and §9.4 and fixes drift.
- [x] `SECURITY.md`: disclosure address, response commitment, supported versions, and the wire-format versioning promise (schema `v` changes only on a major release; old records verify forever).
- [X] `SECURITY.md`: the contact email is `tclancy@gmail.com`, in the file, as the route for reporters who cannot use GitHub. (Tom, 2026-10-11)
- [X] M0 done check: CI green; every positive vector validates; every negative vector rejected with its check number; manifest check passes.

## Done: M1 — Walking skeleton (see PLAN.md)

- [X] `audittrail.Record` with regex validators for every string field (I8), strict parser (duplicate keys, floats, non-ASCII, unknown fields all rejected), JCS serialization, round-trip check, `sha256` hashing, zero-hash genesis. Tests against `spec/vectors/`.
- [X] Nesting depth 5 and derived line length per SPEC §3.1/§3.2/§5 (issue #11): string-aware byte-level depth counter in `parse_line` and the line maximum derived from `STRING_RULES`/`INT_FIELDS` and pinned to 1398 by a test; the matching counter and bound in the Go checker's `roundTrips`, a value-type check in its `fieldsValid`, and its negative-vector count; the four §11 vectors from `tools/vectors-go` (regenerating `spec/vectors` and bumping the revision in `SPEC.md`'s title line: human); mutation diffs for both bounds.
- [X] `Signer` protocol; `SoftwareSigner` gated on `AUDITTRAIL_DEV=1` (I12). Test: signs the published seed's vectors bit-identically.
- [X] `Log.record` with file lock, prev-from-disk, `fsync`, `boot` record at init; `LogUnavailable` on any failure (I2); refuse re-genesis.
- [X] `Receipt`; `Approved.from_wire` enforcing SPEC §6 rules 1–7 with an in-memory `SeenStore` (I1).
- [X] `audittrail_verify` CLI: checks 1–5, exit codes 0/2/3/4; tests read only `spec/`.
- [X] Domain separation test (I11); key-material grep test (I13).
- [X] 30-line `apps/gate-stub` and `apps/consumer-stub`; two-service `deploy/compose.yml`; `make skeleton`.
- [X] Mutation diffs for I1, I2, I3, I4 (chain), I8, I11, I12; CI mutation job; I15 apply-check.
- [X] Narrated demo, five scenes: `demo/demo.sh` (≈80 lines) against `make skeleton`, printing what happened after each scene. The agent is a shell loop posting carts; the README says so and why (requests are untrusted bytes whoever produced them). Scenes: (1) cart matches oracle → approve, receipt, consumer acts — show record line and action line side by side; (2) same account, different amount → `R_ORACLE_MISMATCH`, consumer receives nothing; (3) scene-1 receipt delivered twice → refused by `SeenStore`, then with a different cart → refused by `cart_hash`; (4) `sed` one byte in the log → `audittrail-verify` exit 2 naming the line, restore → exit 4, checks 6–10 listed as not run; (5) oracle down, three carts → three `R_ORACLE_UNAVAILABLE`, zero approvals. Scene 6 (signed-but-unwritten receipt caught only by the reconciler) is added in M4. No anchors in the demo until M3. `make scenes` runs it (`make demo` is the M5 load demo, SPEC §10; issue #31); it is the M1 acceptance artifact a stranger can run.
- [X] M1 done check per PLAN.md.

## Done: M2 — Verifier complete, heartbeats, rotation (see PLAN.md)

Decisions already made on issues are named on the item they bind. An item that adds or changes a vector ends with a human running `make vectors` and bumping the revision in `SPEC.md`'s title line.

- [X] Verifier check 6 (SPEC §5): `boot` changes only at a `boot` record; `mono` non-decreasing within a `boot`; `ts` non-decreasing across the file set. Report it under `checks_run`. Tests read only `spec/`; mutation diff.
- [X] Verifier check 9 (SPEC §5, §3.5): the verifier's own strict reader of the reasons file, importing nothing from `audittrail`; the reasons file as a CLI input. Needs a human decision first: is a reasons file that fails §3.5 exit 3, as a keyring that fails §3.8 is (issue #30)? The `unknown-reason` vector then fails at check 9 with exit 2. Mutation diff.
- [X] Heartbeats in the library: `Log.heartbeat()` called from the request-serving loop, writing `since_hb`; the gate stub calls it on its cadence. `since_hb` counts decisions since the previous heartbeat and resets at a `boot` record (issue #49, option A; the SPEC sentence lands with this item).
- [X] Verifier check 7 (I5): `heartbeat_s` read from the most recent `boot` record; a gap over `2 × heartbeat_s` with no heartbeat between is a failure; staleness against the wall clock or `--now`. A gap that ends at a `boot` record is reported as a named finding and is not a failure (issue #47, option B; the SPEC sentence lands with this item). Mutation diff: drop staleness.
- [X] Verifier holds `since_hb` to its count (SPEC §5 check 7; issue #49): a `heartbeat` whose `since_hb` is not the `decision` records since the most recent `heartbeat` or `boot` record fails check 7; a `heartbeat` with neither before it in the files given is not checked. Three positive and three negative vectors, which a human regenerates. Mutation diff: drop the comparison.
- [X] Key rotation (I14): `Log.rotate_key`, the `rotation` record signed by the old key, keyring windows; `Approved.from_wire` accepts a retired key only within `grace_s` of its `valid_to_seq` record's `ts`. Mutation diff: ignore windows.
- [X] Log rotation across files (SPEC §3.6): `Log` opens the next file, `fsync(dir)` after creating it, `seq` and `prev` continue; `Log.__init__` accepts a directory with more than the first file.
- [X] Boot self-check (I9): `Log.__init__` discards a trailing line that lacks `\n` and fails strict parse, writes `R_BOOT_TRUNCATED` with the byte count, and verifies the last `N` lines with the published `audittrail-verify` package. Tests: corrupt last line → raises; wrong keyring → raises; trailing partial line → discarded. Mutation diff: disable the boot verify.
- [X] Benchmark CI job: a `--no-fsync` fixture generator, cached as a CI artifact; reports records/s on 100k records and does not gate (SPEC §12.8).
- [X] Fast restart in compose: kill and restart the gate within 10 s and verify the resulting log. This needs a gate that can boot onto its own existing log, which the dev gate refuses today (a fresh key per boot).
- [ ] M2 done check per PLAN.md.

Already in place from M1, listed in PLAN.md under M2: exit codes 0/2/3/4, `prefix_unverified`, the isolated-venv verifier CI job, and the I15 apply-check.

## Current milestone: M3 — Anchors and signer service (see PLAN.md)

Decisions already made on issues are named on the item they bind. An item marked "needs a human decision first" does not start until the issue it names is decided. An item that adds or changes a vector ends with a human running `make vectors` and bumping the revision in `SPEC.md`'s title line.

- [ ] `AnchorSink` protocol, `FileAnchorSink`, and `Log.anchor()` (SPEC §3.7, §4): the submission signed under the anchor domain, the sink receipt stored, the `anchor` record written with `oracle_ref` the sha256 of the receipt line. Needs a human decision first: what a retried upload does when the gate stopped between the upload and the `anchor` record, which a verifier reads as a fork today (issue #53, question 2; issue #51 asks the same). Mutation diff.
- [ ] `anchor_max_s` enforcement in `Log.record()` (SPEC §4, §12.1): `LogUnavailable` once `anchor_max_s` has passed since the last successful anchor. Needs a human decision first: how a gate gets going again after that, and whether `boot` and `anchor` records may still be written (issue #53, question 1). Mutation diff: drop the enforcement.
- [ ] Vectors for check 8 (SPEC §11 has one positive `anchor` vector with its submission and a signed sink receipt, and no vector that fails check 8). Needs a human decision first, on a new issue: which negative vectors (a fork, an `anchor_gap`, a `record.ts` past `sink_ts` + 60 s) and which further positive ones, and whether a sink receipt's signature is required (issue #42). A human regenerates the vectors.
- [ ] Verifier check 8 (I6; SPEC §5): the anchor directory as a CLI input; `oracle_ref` against the receipt lines, `head` against the log, forks, the sink-clock bound, cadence by `anchor_every` and `anchor_max_s`, `anchor_gap`. Report it under `checks_run`. Tests read only `spec/`. Mutation diff: drop the cadence check.
- [ ] `S3ObjectLockSink` against MinIO in compose: the bucket created with object locking, a PutObject-only access key. The sink test attempts `DeleteObject` and an overwrite and asserts both are refused. The PR states what any new dependency does and why the standard library cannot (CLAUDE.md rule 8).
- [ ] `tools/anchors-pull`: copies every version of every sink receipt to a directory for the verifier, which stays without a network client.
- [ ] `VaultTransitSigner` against Vault dev mode in compose, under a sign-only policy; the I13 test that it has no export path. The same rule 8 statement for any new dependency.
- [ ] `init` one-shot container: the keypair into Vault, the keyring to a volume, the MinIO bucket and key. The compose gate signs through Vault. Needs a human decision first: whether the dev seed file and its volume (`deploy/README.md`) stay for `make skeleton` and `make restart` or go.
- [ ] Compose test for the "done when": a tail rewritten after the last anchor is reported as `anchor_gap` or `fork` by the verifier running from pulled receipts, and the gate refuses to approve once `anchor_max_s` has passed with the sink down. This is also what notices a log wiped and started again under a kept key (`deploy/README.md`).
- [ ] M3 done check per PLAN.md.

PLAN.md names no new CI job for M3 (§0.4). Checks 1–7 and 9 run today; with check 8 a sound log still exits 4 until check 10 (M4).

## Later milestones

M4 reconciler + consumer action log + demo scene 6 (`unlogged_approval`) · M5 test kit + compose demo · M6 Go stub + release · v0.2: typestate packages (`Untrusted → Candidate → Validated`) in Python, TypeScript, Rust, each proven against the `cart_hash` vectors. Details in `PLAN.md`.
