# Targets expect .venv/bin first on PATH, created by `uv sync` (see README).
.PHONY: check hooks hooks-installed pr lint types docs test mutations grep skeleton scenes restart demo vectors vectors-test bench

check: hooks-installed lint types docs test grep mutations

hooks:   # installs every hook type named in .pre-commit-config.yaml (default_install_hook_types)
	pre-commit install

# The hooks are the only thing that runs the local denylist, so a checkout without
# them is unchecked. Fails until `make hooks` has been run and .denylist.local
# exists with at least one pattern (the --staged scan proves both).
hooks-installed:
	@for h in pre-commit commit-msg pre-push; do \
	  grep -qs 'pre-commit' "$$(git rev-parse --git-path hooks)/$$h" \
	    || { echo "hooks: $$h hook not installed; run: make hooks"; exit 1; }; \
	done
	@tools/denylist-check.sh --staged

# The PR title, the branch name and the body go through the local denylist before
# gh sees any of them.
pr:   # make pr TITLE='...' BODY=path/to/body.md
	@[ -n "$(TITLE)" ] && [ -n "$(BODY)" ] || { echo "usage: make pr TITLE='...' BODY=path/to/body.md"; exit 1; }
	@t=$$(mktemp -t pr-title-and-branch); printf '%s\n%s\n' "$(TITLE)" "$$(git branch --show-current)" > "$$t"; \
	  tools/denylist-check.sh "$$t" "$(BODY)"; rc=$$?; rm -f "$$t"; exit $$rc
	gh pr create --title "$(TITLE)" --body-file "$(BODY)"

lint:
	ruff check . && ruff format --check .

# Python roots that mypy checks: each package, app, and tool directory that holds
# at least one .py file. Derived, so a new app is checked as soon as it has code.
PY_ROOTS = $(shell for d in packages/* apps/* tools; do \
  [ -n "$$(find $$d -name '*.py' -print -quit)" ] && echo $$d; done)
SRC_PATH = $(shell ls -d packages/*/src apps/*/src | paste -sd: -)

# One mypy run per root, so test modules with the same basename in two packages
# do not collide.
types:
	@for d in $(PY_ROOTS); do MYPYPATH=$(SRC_PATH) mypy --strict $$d || exit 1; done

docs:
	interrogate --fail-under 100 packages apps tools

test:
	pytest -q

grep:
	python tools/grep_tests.py

# Applies each diff to the working tree and resets it afterwards, so it refuses
# to run on a dirty tree rather than discard uncommitted work. With no diffs yet
# (M0) it says so and passes. A kill is a suite that still collects and then fails;
# a mutation that breaks import or collection is a broken diff, not evidence that a
# test guards the mechanism (issue #27). The collect-only pass is what tells them
# apart: under -x a collection error and a failed test both exit 1.
mutations:
	@[ -z "$$(git status --porcelain)" ] || { echo "mutations: working tree not clean; commit or stash first"; exit 1; }
	@set -- mutations/*.diff; [ -e "$$1" ] || { echo "mutations: no diffs yet"; exit 0; }; \
	for d in "$$@"; do \
	  git apply --check "$$d" || { echo "stale mutation: $$d"; exit 1; }; \
	  git apply "$$d"; \
	  PYTHONDONTWRITEBYTECODE=1 pytest -q --co -p no:cacheprovider >/dev/null 2>&1; collected=$$?; \
	  PYTHONDONTWRITEBYTECODE=1 pytest -q -x -p no:cacheprovider >/dev/null 2>&1; rc=$$?; \
	  git checkout -- . && git clean -fdq; \
	  [ $$collected -eq 0 ] || { echo "mutation broke the suite instead of failing it (collection exit $$collected): $$d"; exit 1; }; \
	  [ $$rc -ne 0 ] || { echo "mutation did not fail the suite: $$d"; exit 1; }; \
	  echo "ok: $$d"; \
	done

vectors:   # regenerates everything under spec/vectors plus spec/vectors.sha256; a vector change needs a spec version bump
	rm -rf spec/vectors spec/vectors.sha256
	cd tools/vectors-go && go run . --out ../../spec/vectors

# The generator's own tests are the only check that every negative vector fails
# at the check number in its vector.expect (checks 1, 4, 5, 6 and 9 are invisible to
# the JSON-Schema job). Not part of `make check`, which needs no Go toolchain.
vectors-test:
	cd tools/vectors-go && go test -count=1 ./...

# SPEC §12.8: times the verifier over a 100,000-record log and prints records per second.
# Reports and does not gate: no speed fails it; a log that does not verify does. The log is
# written once by the Go generator, which never calls fsync, into .bench/ (ignored by git)
# and is reused while it is there: the generator renames the directory into place only
# once it is whole. A generator changed since is not noticed; delete the .bench
# directory to have the fixture written again. Needs Go only when it has to be written.
# Not part of `make check`.
BENCH_RECORDS = 100000
BENCH_DIR = .bench/fixture-$(BENCH_RECORDS)
BENCH_RUNNER ?= local
$(BENCH_DIR)/vector.now:
	@cd tools/vectors-go && go run . --fixture "$(CURDIR)/$(BENCH_DIR)" --records $(BENCH_RECORDS) --seed ../../spec/test-seed.txt

bench: $(BENCH_DIR)/vector.now
	@python tools/benchmark.py --keyring $(BENCH_DIR)/keyring.json --reasons spec/reasons.txt \
	  --boot-config $(BENCH_DIR)/boot-config.txt --now "$$(cat $(BENCH_DIR)/vector.now)" \
	  --records $(BENCH_RECORDS) --runner "$(BENCH_RUNNER)" $(BENCH_DIR)/*.jsonl

# M1 walking skeleton: build the image, bring the gate up and wait for its health check,
# run the consumer's scenario once, then the verifier over the log; the verifier's verdict
# is the exit code. Volumes are removed afterwards so every run starts from genesis with a
# freshly drawn dev key. `run --no-deps`: the gate is already up and healthy, and a
# run that started it again for the dependency would add a boot record the verifier step
# does not expect.
COMPOSE = docker compose -f deploy/compose.yml
skeleton:
	$(COMPOSE) down --volumes --remove-orphans
	$(COMPOSE) up --build --detach --wait gate-stub \
	  && $(COMPOSE) run --rm --no-deps consumer-stub \
	  && $(COMPOSE) run --rm --no-deps verifier; rc=$$?; \
	  $(COMPOSE) down --volumes; exit $$rc

# M2 done check (PLAN.md), the fast restart: the skeleton's gate and scenario, then the
# gate is killed with SIGKILL and started again on the same volumes and must be healthy
# within 10 s of the kill (deploy/restart-gate.sh), the scenario runs once more against
# the restarted gate under the unchanged keyring, and the verifier must find no failing
# check in a log of two boot records and two decisions. The first step that fails is the
# exit code.
restart:
	$(COMPOSE) down --volumes --remove-orphans
	$(COMPOSE) up --build --detach --wait gate-stub \
	  && $(COMPOSE) run --rm --no-deps consumer-stub \
	  && sh deploy/restart-gate.sh \
	  && $(COMPOSE) run --rm --no-deps consumer-stub \
	  && $(COMPOSE) run --rm --no-deps verifier sh /app/deploy/skeleton-verify.sh 2 2; rc=$$?; \
	  $(COMPOSE) down --volumes; exit $$rc

# M1 demo, five scenes (demo/demo.sh). The gate boots with no oracle file; then each step
# runs in a container holding only its own role's mounts (deploy/compose.scenes.yml). The
# first step that sees an outcome other than the expected one is the exit code.
SCENES = $(COMPOSE) -f deploy/compose.scenes.yml
SCENE = $(SCENES) run --rm --no-deps
scenes:
	$(SCENES) down --volumes --remove-orphans
	$(SCENES) up --build --detach --wait gate-stub \
	  && $(SCENE) oracle-owner oracle-up \
	  && $(SCENE) agent agent \
	  && $(SCENE) disk disk \
	  && $(SCENE) oracle-owner oracle-down \
	  && $(SCENE) agent agent-oracle-down; rc=$$?; \
	  $(SCENES) down --volumes; exit $$rc

demo:       # M5
	docker compose -f deploy/compose.yml -f deploy/compose.demo.yml up --abort-on-container-exit --exit-code-from verifier
