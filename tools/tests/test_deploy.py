"""Pins the compose files and the restart step to what `make restart` relies on.

The dev seed is on a volume the gate alone mounts, the kill is SIGKILL, and the limit is
10 seconds (PLAN.md, M2). These tests read the files as text. They do not start a
container and do not run a script: the `restart` job in CI does.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
DEPLOY = ROOT / "deploy"
COMPOSE_FILES = sorted(DEPLOY.glob("compose*.yml"))
BASE = (DEPLOY / "compose.yml").read_text(encoding="utf-8")
SCENES = (DEPLOY / "compose.scenes.yml").read_text(encoding="utf-8")
RESTART_STEP = (DEPLOY / "restart-gate.sh").read_text(encoding="utf-8")
MAKEFILE = (ROOT / "Makefile").read_text(encoding="utf-8")
CI = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")


def services(text: str) -> dict[str, list[str]]:
    """Return the lines of each service in a compose file, by service name.

    A service starts at a name indented two spaces under the top-level `services:` line
    and ends at the next such name or the next top-level key. Comment lines are left out.
    It does not parse YAML: a file indented another way yields no services, and the tests
    below assert the names they expect so that this cannot pass unseen.
    """
    found: dict[str, list[str]] = {}
    inside, name = False, None
    for line in text.splitlines():
        if line.lstrip().startswith("#") or not line.strip():
            continue
        if not line.startswith(" "):
            inside, name = line == "services:", None
            continue
        started = re.fullmatch(r"  ([a-z0-9-]+):", line)
        if inside and started is not None:
            name = started.group(1)
            found[name] = []
        elif inside and name is not None:
            found[name].append(line.strip())
    return found


def mounts(lines: list[str]) -> list[str]:
    """Return a service's `- source:target` volume lines, without the dash.

    It does not read the long form of a mount (`type:`, `source:`, `target:`); a test
    below asserts that no compose file uses it.
    """
    return [line[2:] for line in lines if re.fullmatch(r"- [a-z./-]+:/[^ ]*", line) is not None]


def recipe(target: str) -> str:
    """Return the Makefile recipe of `target`: the tab-indented lines after `target:`.

    It does not expand variables or follow includes, and raises if the target is absent.
    """
    found = re.search(rf"^{target}:[^\n]*\n((?:\t[^\n]*\n)+)", MAKEFILE, re.MULTILINE)
    assert found is not None, f"the Makefile has no target {target}"
    return found.group(1)


def test_the_compose_files_are_the_two_this_file_knows() -> None:
    """A new compose file is a new place the seed could be mounted; it must be added here."""
    assert [p.name for p in COMPOSE_FILES] == ["compose.scenes.yml", "compose.yml"]


def test_the_services_are_read() -> None:
    """The control for the tests below: the reader finds every service by name."""
    assert sorted(services(BASE)) == ["consumer-stub", "gate-stub", "verifier"]
    assert sorted(services(SCENES)) == ["agent", "disk", "gate-stub", "oracle-owner"]
    assert mounts(services(BASE)["verifier"]) == ["log:/log:ro", "keyring:/keyring:ro"]


def test_only_the_gate_mounts_the_seed_volume() -> None:
    """In `compose.yml` the gate mounts `seed` at `/seed`, read-write, and no other service
    names the volume. Whoever can read it can sign as the gate."""
    by_service = {name: mounts(lines) for name, lines in services(BASE).items()}
    assert by_service["gate-stub"] == ["log:/log", "keyring:/keyring", "seed:/seed"]
    holders = [name for name, held in by_service.items() if any("seed" in m for m in held)]
    assert holders == ["gate-stub"]


def test_no_scene_mounts_the_seed_volume() -> None:
    """`compose.scenes.yml` adds roles that mount the log, the keyring and the oracle. None
    of them, and not its gate override, names the seed volume or the `/seed` directory."""
    assert "seed" not in SCENES.lower()


@pytest.mark.parametrize("path", COMPOSE_FILES, ids=lambda p: p.name)
def test_no_compose_file_shares_mounts_another_way(path: Path) -> None:
    """No `volumes_from`, no long-form mount, no bind of a host path: each would reach a
    volume without the `- name:/target` line the tests above read."""
    text = path.read_text(encoding="utf-8")
    assert "volumes_from" not in text
    assert re.search(r"^\s*(?:- )?(?:type|source|target):", text, re.MULTILINE) is None
    assert re.search(r"^\s*- [./~]", text, re.MULTILINE) is None


def test_the_seed_is_kept_apart_from_the_log_and_the_keyring() -> None:
    """The gate's seed path is on the seed volume, which is declared once and is not the
    volume of the log or of the keyring: those two are mounted by other services."""
    gate = services(BASE)["gate-stub"]
    assert "GATE_SEED: /seed/gate.seed" in gate
    assert "GATE_LOG_DIR: /log" in gate
    assert "GATE_KEYRING: /keyring/keyring.json" in gate
    assert len(re.findall(r"^  seed: \{\}$", BASE, re.MULTILINE)) == 1
    assert BASE.count("GATE_SEED") == 1


def test_the_restart_step_kills_with_sigkill_and_allows_ten_seconds() -> None:
    """The gate gets SIGKILL, not a stop it could tidy up after. The limit is 10 s, it is
    the wait for health, and the whole seconds from the kill to healthy must be under it."""
    assert len(re.findall(r"^LIMIT_S=10$", RESTART_STEP, re.MULTILINE)) == 1
    assert RESTART_STEP.count("LIMIT_S=") == 1
    assert "$COMPOSE kill --signal SIGKILL gate-stub || exit 1" in RESTART_STEP
    assert '$COMPOSE up --detach --wait --wait-timeout "$LIMIT_S" gate-stub' in RESTART_STEP
    assert 'if [ "$took" -ge "$LIMIT_S" ]; then' in RESTART_STEP
    assert RESTART_STEP.index("killed=$(date +%s)") < RESTART_STEP.index("$COMPOSE kill")
    assert " stop " not in RESTART_STEP
    assert " restart " not in RESTART_STEP
    assert " down" not in RESTART_STEP


def test_make_restart_runs_the_scenario_on_both_sides_and_wants_two_boots() -> None:
    """In order: gate up, scenario, kill and restart, scenario, verifier told to find two
    boot records and two decisions. Every step is joined with `&&`, so the first failure
    is the exit code, and the volumes are not removed between the steps."""
    steps = recipe("restart")
    wanted = [
        "$(COMPOSE) down --volumes --remove-orphans\n",
        "$(COMPOSE) up --build --detach --wait gate-stub \\\n",
        "&& $(COMPOSE) run --rm --no-deps consumer-stub \\\n",
        "&& sh deploy/restart-gate.sh \\\n",
        "&& $(COMPOSE) run --rm --no-deps consumer-stub \\\n",
        "&& $(COMPOSE) run --rm --no-deps verifier sh /app/deploy/skeleton-verify.sh 2 2; "
        "rc=$$?; \\\n",
        "$(COMPOSE) down --volumes; exit $$rc\n",
    ]
    assert [line.strip(" \t") for line in steps.splitlines(keepends=True)] == wanted


def test_the_skeleton_still_wants_one_boot_and_one_decision() -> None:
    """The verifier service's own command, which `make skeleton` runs unchanged."""
    assert (
        'command: ["sh", "/app/deploy/skeleton-verify.sh", "1", "1"]' in services(BASE)["verifier"]
    )


def test_ci_runs_make_restart_unpiped() -> None:
    """The `restart` job's one step is `make restart`: no pipe to hide its exit status, and
    nothing that lets the job pass when it fails."""
    found = re.search(r"^  restart:\n((?:    [^\n]*\n|\n)+)", CI, re.MULTILINE)
    assert found is not None
    job = found.group(1)
    assert "      - run: make restart\n" in job
    assert "continue-on-error" not in job
    assert "|" not in job
    assert "if:" not in job
