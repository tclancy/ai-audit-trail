# ai-audit-trail

A signed, append-only, independently verifiable decision log for systems where an LLM-driven component may **request** consequential actions but never **authorize** them — plus a test kit that runs such systems under load with scheduled faults and checks the log afterward.

> **This does not make a system safe.** It does not make a compromised gate harmless: it makes the gate's actions attributable, bounds how far back history can be rewritten, and makes unlogged approvals detectable by reconciliation. It does not decide whether a request is a good idea. It does not store content: hashes and pointers only, and `input_ref` is a name for forensics, not a claim about what the input contained. "Approve in the log" does not mean "action taken"; the consumer's own log is authoritative for what was done. Read `SPEC.md` §1.3 and §10 before relying on it for anything.

> The compose topology demonstrates reach constraints. It is not a security boundary. Containers share the host kernel. Deploying the agent or any document renderer in production requires a VM-class boundary (Firecracker, gVisor, Kata) and the hardening profile in `deploy/hardening.md`.

## Status

Pre-alpha. The wire format (`SPEC.md` §3) is the product; the Python is one implementation of it. Nothing here has been run against a real system. See `TASKS.md` for what exists.

## Getting started

```
uv sync       # creates .venv from uv.lock with the pinned tools and the packages, editable
make hooks    # with .venv/bin on PATH
make check
```

## The demo

```
make scenes   # needs Docker with compose; nothing else
```

Five scenes against the stub gate, printed as they happen: a cart the oracle agrees with is approved and acted on; the same account with another amount is rejected; the first receipt is refused when it comes back, and refused again with a different cart; one changed byte in the log fails the verifier; with the oracle gone, every cart is rejected. `demo/demo.sh` checks each outcome it prints and stops at the first that is not the expected one.

The agent in the demo is a shell loop posting carts. That is deliberate: a request is untrusted bytes whoever produced them, so nothing about the gate, the log or the consumer depends on what wrote the request, and no test or demo here needs a model. Each step runs in a container that mounts only what its role may reach (the agent's container mounts neither the log nor the gate's oracle file); those are mounts for clarity, not a security boundary.

The demo's oracle is a standing table, so the same matching cart is approved every time it is posted. Single use is per receipt, not per cart: telling a second legitimate request from a repeat is the job of the system that owns the oracle, not of the log.

## Documents

- `docs/how-it-works.html` — start here if the project is new to you: an illustrated guide to what each part does and what it adds. It is one file with nothing to fetch. GitHub shows HTML as source, so clone or download it and open it in a browser.
- `SPEC.md` — the contract: wire format, invariants, verifier checks, consumer rules, threat model.
- `PLAN.md` — milestones and the engineering rules.
- `CLAUDE.md` — instructions for agents working in this repository. Humans should read it too; it is the short version of the rules.
- `TASKS.md` — the queue.
- `SECURITY.md` — how to report a problem.

## License

Apache-2.0. See `LICENSE` and `NOTICE`.
