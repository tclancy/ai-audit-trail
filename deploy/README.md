# deploy

- `compose.yml` — M1: gate-stub, consumer-stub, verifier (one-shot). Grows per milestone. `make skeleton` runs it: gate up and healthy, the consumer's scenario once, then `skeleton-verify.sh`, whose verdict is the exit code.
- `Dockerfile` — the one image the M1 services share: the workspace installed without dev tools, bases pinned by manifest-list digest.
- `skeleton-verify.sh` — reads the verifier's report and passes only when no check failed, the prefix is verified, and the log holds the number of boot records and of decisions it is called with (`1 1` for `make skeleton`, `2 2` for `make restart`), with any heartbeats the gate wrote meanwhile (the verifier exits 4 on a sound log because checks 8 and 10 do not exist yet).
- `restart-gate.sh` — the middle step of `make restart`: kills the gate with SIGKILL, starts it again on the same volumes, and passes only when it is healthy within 10 s of the kill. `make restart` runs the consumer's scenario before and after it and then the verifier, which must find two boot records and two decisions and no failing check.
- The `seed` volume holds the gate stub's dev seed, 32 bytes in a file only its owner can read, written once when the gate starts a log and read at every later start. Only the gate mounts it. Whoever can read it can sign as the gate; whoever can write it can stop the gate from starting, and nothing more, since a gate whose seed is not the log's key boots nothing. Development only: Vault holds the key from M3.
- `compose.scenes.yml` — M1 demo, layered on `compose.yml`. `make scenes` runs `demo/demo.sh` four times, once per role (agent, disk, the oracle's owner, the agent again), each in a container that mounts only what that role may reach. The gate reads the oracle from a volume here so that its owner can take it away.
- `boot-config.txt` — the one configuration line the gate stub boots under, which both scripts hand the verifier as `--boot-config` (SPEC §5, check 7). It is the operator's statement of what the gate should be running, kept apart from the gate: a stub started with another cadence writes a `boot` record whose hash does not match, and `make skeleton` fails. A unit test holds it to the stub's own constants.
- `oracle.json` — the oracle table the image carries: one canonical JSON line, account to amount. `make skeleton` reads it in place; `make scenes` copies it onto the oracle volume.
- `compose.demo.yml` — M5: full topology with explicit networks (SPEC §9.2), Vault, MinIO, mock model, oracle stub, Locust, 90-second schedule.
- `hardening.md` — the profile required for any agent or renderer container in production. The compose files are not a security boundary.
- `schedules/` — fault schedules (SPEC §6.3 format).

## Known limit: the gate stub must not face an open network

The gate stub's HTTP server limits neither the number of connections nor how long one may sit idle. A peer that holds enough idle connections uses up the process's file descriptors; the next heartbeat then cannot open the log, and the gate exits. Nothing is forged or lost, and the log on disk stays valid, but the gate is down until it is restarted. The compose files publish no port, so the gate is reachable only from the other containers of the project. A deployment puts a proxy with a connection limit and an idle timeout in front of a gate; that is the integrator's to provide.
