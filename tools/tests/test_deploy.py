"""Pins the compose files and the restart step to what `make restart` relies on.

The dev seed is on a volume the gate alone mounts, the kill is SIGKILL, and the limit is
10 seconds (PLAN.md, M2). The compose files, the Makefile and the CI file are read as
text; the two shell scripts are run, with a stand-in `docker` and `date` first on PATH.
No container is started: the `restart` job in CI does that. A test over text does not
see everything a compose file can say (a command that copies the seed elsewhere, say);
these pin every line that names the seed and every volume, and review covers the rest.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
DEPLOY = ROOT / "deploy"
COMPOSE_FILES = sorted(DEPLOY.glob("compose*.yml"))
BASE = (DEPLOY / "compose.yml").read_text(encoding="utf-8")
SCENES = (DEPLOY / "compose.scenes.yml").read_text(encoding="utf-8")
RESTART_STEP = DEPLOY / "restart-gate.sh"
VERIFY_STEP = DEPLOY / "skeleton-verify.sh"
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
    assert by_service["gate-stub"] == [
        "log:/log",
        "keyring:/keyring",
        "seed:/seed",
        "anchors:/anchors",
    ]
    holders = [name for name, held in by_service.items() if any("seed" in m for m in held)]
    assert holders == ["gate-stub"]


def test_the_gate_anchors_to_a_volume_of_its_own_and_keeps_the_sink_seed_with_its_seed() -> None:
    """The receipts are on the `anchors` volume, which is not the log's, and only the gate
    mounts it so far (the verifier reads it from check 8 on). The sink's seed is on the
    seed volume. No scene names either."""
    gate = services(BASE)["gate-stub"]
    assert "GATE_ANCHOR_DIR: /anchors" in gate
    assert "GATE_SINK_SEED: /seed/sink.seed" in gate
    by_service = {name: mounts(lines) for name, lines in services(BASE).items()}
    holders = [name for name, held in by_service.items() if any("anchors" in m for m in held)]
    assert holders == ["gate-stub"]
    assert "anchors" not in SCENES.lower()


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


def seed_lines(text: str) -> list[str]:
    """Return the lines of a compose file, outside comments, that hold `seed` in any case."""
    lines = [line.strip() for line in text.splitlines() if not line.lstrip().startswith("#")]
    return [line for line in lines if "seed" in line.lower()]


def test_the_seed_is_named_on_four_lines_and_no_others() -> None:
    """The gate's two variables, the gate's mount and the volume's declaration. A mount
    spelled any other way (quoted, inline, long form, a volume renamed onto it) is a fifth."""
    assert seed_lines(BASE) == [
        "GATE_SEED: /seed/gate.seed",
        "GATE_SINK_SEED: /seed/sink.seed",
        "- seed:/seed",
        "seed: {}",
    ]
    assert seed_lines(SCENES) == []


def test_the_volumes_are_the_ones_declared_plainly() -> None:
    """Each top-level volume is `name: {}`: none is given another volume's name, and no
    file pulls in another with `include` or `extends`."""
    assert re.findall(r"^volumes:\n((?:  [^\n]*\n)+)", BASE, re.MULTILINE) == [
        "  log: {}\n  keyring: {}\n  seed: {}\n  anchors: {}\n"
    ]
    assert re.findall(r"^volumes:\n((?:  [^\n]*\n)+)", SCENES, re.MULTILINE) == ["  oracle: {}\n"]
    for text in (BASE, SCENES):
        assert re.search(r"^\s*(?:include|extends):", text, re.MULTILINE) is None


def test_make_reads_the_one_compose_file() -> None:
    """`COMPOSE` names `deploy/compose.yml` and nothing else, as the restart step does."""
    assert re.findall(r"^COMPOSE = (.*)$", MAKEFILE, re.MULTILINE) == [
        "docker compose -f deploy/compose.yml"
    ]


FAKE_DOCKER = """#!/bin/sh
echo "docker $*" >> "$FAKE_CALLS"
case " $* " in
  *" kill "*) exit "$FAKE_KILL_RC" ;;
  *" up "*) exit "$FAKE_UP_RC" ;;
esac
exit 0
"""
"""A `docker` that notes its arguments and exits as the test says for `kill` and `up`."""

FAKE_DATE = """#!/bin/sh
echo "date $*" >> "$FAKE_CALLS"
if [ -e "$FAKE_CALLS.asked" ]; then
  echo $((1000 + FAKE_TOOK))
else
  : > "$FAKE_CALLS.asked"
  echo 1000
fi
"""
"""A `date` that says 1000 the first time and 1000 plus the test's seconds after that."""


def restart_step(tmp_path: Path, took: int, kill_rc: int, up_rc: int) -> tuple[int, list[str]]:
    """Run `restart-gate.sh` with the stand-ins and return its exit status and their calls.

    `took` is the whole seconds the stand-in clock moves between its two readings. It does
    not run Docker and does not wait: the stand-ins return at once.
    """
    fakes = tmp_path / "bin"
    fakes.mkdir()
    for name, body in (("docker", FAKE_DOCKER), ("date", FAKE_DATE)):
        (fakes / name).write_text(body)
        (fakes / name).chmod(0o755)
    calls = tmp_path / "calls"
    calls.write_text("")
    env = {
        "PATH": f"{fakes}:/usr/bin:/bin",
        "FAKE_CALLS": str(calls),
        "FAKE_TOOK": str(took),
        "FAKE_KILL_RC": str(kill_rc),
        "FAKE_UP_RC": str(up_rc),
    }
    ran = subprocess.run(  # noqa: S603
        ["/bin/sh", str(RESTART_STEP)], cwd=ROOT, env=env, capture_output=True
    )
    return ran.returncode, calls.read_text().splitlines()


KILL = "docker compose -f deploy/compose.yml kill --signal SIGKILL gate-stub"
UP = "docker compose -f deploy/compose.yml up --detach --wait --wait-timeout 10 gate-stub"
LOGS = "docker compose -f deploy/compose.yml logs --tail 20 gate-stub"


def test_the_restart_step_reads_the_clock_kills_with_sigkill_and_waits_ten_seconds(
    tmp_path: Path,
) -> None:
    """In order: the clock, SIGKILL to the gate, a wait for health of at most 10 s, the
    clock again. On the one compose file, with no other project, and nothing else is run."""
    status, calls = restart_step(tmp_path, took=2, kill_rc=0, up_rc=0)
    assert status == 0
    assert calls == ["date +%s", KILL, UP, "date +%s"]


@pytest.mark.parametrize(("took", "status"), [(0, 0), (9, 0), (10, 1), (11, 1), (600, 1)])
def test_the_restart_step_fails_at_ten_whole_seconds_and_over(
    tmp_path: Path, took: int, status: int
) -> None:
    """Under 10 whole seconds from the kill to healthy passes; 10 and over fails, even
    though the wait for health returned success."""
    assert restart_step(tmp_path, took=took, kill_rc=0, up_rc=0)[0] == status


def test_the_restart_step_fails_when_the_kill_fails(tmp_path: Path) -> None:
    """A gate that was not killed is not started again: the step stops there."""
    status, calls = restart_step(tmp_path, took=1, kill_rc=1, up_rc=0)
    assert status == 1
    assert calls == ["date +%s", KILL]


def test_the_restart_step_fails_when_the_gate_does_not_come_back(tmp_path: Path) -> None:
    """The wait for health failed or timed out: the step shows the gate's last lines and
    fails, however little time the clock says passed."""
    status, calls = restart_step(tmp_path, took=1, kill_rc=0, up_rc=1)
    assert status == 1
    assert calls == ["date +%s", KILL, UP, LOGS]


def verdict_program() -> str:
    """Return the Python program `skeleton-verify.sh` hands to `python3 -c`.

    It is the text between the first `python3 -c '` and the next line that starts with a
    single quote. It does not run the rest of the script, which reads `/log` and `/keyring`.
    """
    found = re.search(
        r"python3 -c '\n(.*?)\n' ", VERIFY_STEP.read_text(encoding="utf-8"), re.DOTALL
    )
    assert found is not None, "skeleton-verify.sh has no python3 -c block"
    return found.group(1)


SOUND_REPORT: dict[str, object] = {
    "first_failing_check": None,
    "failures": [],
    "prefix_unverified": False,
}
"""The fields of a verifier report the verdict reads, as a sound log gives them."""


def verdict(
    report: dict[str, object], counted: tuple[int, int, int], wanted: tuple[int, int]
) -> int:
    """Return the exit status of the script's verdict for a report, the boot, decision and
    heartbeat lines counted in the log, and the boots and decisions wanted."""
    ran = subprocess.run(  # noqa: S603
        [sys.executable, "-c", verdict_program(), *(str(n) for n in (*counted, *wanted))],
        input=json.dumps(report).encode("ascii"),
        capture_output=True,
    )
    return ran.returncode


def test_the_verdict_passes_a_sound_log_with_the_counts_wanted() -> None:
    """Two boots, two decisions and any heartbeats, when two and two are wanted and the
    report's record count is their sum."""
    assert verdict({**SOUND_REPORT, "records": 4}, (2, 2, 0), (2, 2)) == 0
    assert verdict({**SOUND_REPORT, "records": 7}, (2, 2, 3), (2, 2)) == 0
    assert verdict({**SOUND_REPORT, "records": 2}, (1, 1, 0), (1, 1)) == 0


@pytest.mark.parametrize(
    ("change", "counted", "wanted"),
    [
        ({}, (1, 2, 0), (2, 2)),
        ({}, (3, 2, 0), (2, 2)),
        ({}, (2, 1, 0), (2, 2)),
        ({}, (2, 3, 0), (2, 2)),
        ({}, (2, 2, 0), (1, 1)),
        ({"records": 5}, (2, 2, 0), (2, 2)),
        ({"records": 3}, (2, 2, 0), (2, 2)),
        ({"first_failing_check": 3}, (2, 2, 0), (2, 2)),
        ({"failures": [{"check": 3}]}, (2, 2, 0), (2, 2)),
        ({"prefix_unverified": True}, (2, 2, 0), (2, 2)),
        ({"prefix_unverified": None}, (2, 2, 0), (2, 2)),
    ],
)
def test_the_verdict_fails_anything_else(
    change: dict[str, object], counted: tuple[int, int, int], wanted: tuple[int, int]
) -> None:
    """A boot or a decision too few or too many, a record the counts do not explain, a
    failing check, a failure listed, or a prefix not verified: each alone is exit 1."""
    report = {**SOUND_REPORT, "records": sum(counted), **change}
    assert verdict(report, counted, wanted) == 1


@pytest.mark.parametrize("arguments", [[], ["2"], ["2", "2", "2"]])
def test_the_verify_step_without_exactly_two_counts_stops_at_once(arguments: list[str]) -> None:
    """No count is assumed: the script prints its usage and exits 1 before it makes a
    directory or runs the verifier."""
    ran = subprocess.run(  # noqa: S603
        ["/bin/sh", str(VERIFY_STEP), *arguments],
        env={"PATH": os.defpath},
        capture_output=True,
        text=True,
    )
    assert (ran.returncode, ran.stdout) == (1, "")
    assert ran.stderr == "usage: skeleton-verify.sh BOOTS DECISIONS\n"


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
