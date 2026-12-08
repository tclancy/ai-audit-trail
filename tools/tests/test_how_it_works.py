"""Pins docs/how-it-works.html to the identifiers SPEC.md lists, and to loading nothing.

It does not check the page's wording: a row that says the wrong thing passes.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PAGE = (ROOT / "docs" / "how-it-works.html").read_text(encoding="ascii")
SPEC = (ROOT / "SPEC.md").read_text(encoding="utf-8")


def section(number: int) -> str:
    """Return the text of one numbered `## N.` section of SPEC.md.

    It does not return lettered sections such as 14a, and raises if the section is absent.
    """
    found = re.search(rf"^## {number}\. .*?(?=^## )", SPEC, re.MULTILINE | re.DOTALL)
    assert found is not None, f"SPEC.md has no section {number}"
    return found.group(0)


def numbered_items(number: int) -> list[str]:
    """Return the numbers of the numbered list items in one SPEC.md section.

    It does not read nested or bulleted lists.
    """
    return re.findall(r"^(\d+)\. ", section(number), re.MULTILINE)


def table_ids(number: int, letter: str) -> list[str]:
    """Return the ids, such as I4 or A2, that start the table rows of one SPEC.md section.

    It does not read ids that appear anywhere but the start of a row.
    """
    return re.findall(rf"^\| ({letter}\d+)[ |]", section(number), re.MULTILINE)


def reference_panel() -> str:
    """Return the page's reference panel, from its opening tag to the first `</section>` after it.

    It does not parse HTML, and raises if the panel is absent.
    """
    found = re.search(r'<section class="panel" id="p-reference">.*?</section>', PAGE, re.DOTALL)
    assert found is not None, "the page has no reference panel"
    return found.group(0)


EXPECTED = {
    "check": (numbered_items(5), 10),
    "rule": (numbered_items(6), 8),
    "inv": (table_ids(7, "I"), 15),
    "atk": (table_ids(10, "A"), 6),
}


@pytest.mark.parametrize("kind", sorted(EXPECTED))
def test_the_spec_is_read(kind: str) -> None:
    """Each list read from SPEC.md has the length it had when this test was written.

    Without this, a SPEC.md layout change that made a list read as empty would pass.
    """
    ids, count = EXPECTED[kind]
    assert len(ids) == count
    assert len(set(ids)) == count


@pytest.mark.parametrize(
    "anchor", [f"{kind}-{i}" for kind, (ids, _) in sorted(EXPECTED.items()) for i in ids]
)
def test_the_page_has_a_row_for_each_spec_id(anchor: str) -> None:
    """The page holds exactly one element whose id names this id, and it is in the reference panel.

    It does not check that the row says anything true about the id.
    """
    assert PAGE.count(f'id="{anchor}"') == 1
    assert reference_panel().count(f'id="{anchor}"') == 1


@pytest.mark.parametrize("token", ["http", "src=", "@import", "//"])
def test_the_page_names_nothing_to_fetch(token: str) -> None:
    """The page holds no URL scheme, no `src` attribute, no CSS import and no `//`.

    It does not prove a browser makes no request; it rules out the ways this page could ask.
    """
    assert token not in PAGE


def test_every_link_stays_on_the_page() -> None:
    """Every `href` and every CSS or SVG `url()` points at a fragment of this page."""
    targets = re.findall(r'href="([^"]*)"', PAGE) + re.findall(r"url\(([^)]*)\)", PAGE)
    assert targets
    assert [t for t in targets if not t.startswith("#")] == []


def test_every_fragment_link_has_its_target() -> None:
    """Every fragment a link or `url()` names is the id of an element on the page."""
    targets = re.findall(r'href="#([^"]*)"', PAGE) + re.findall(r"url\(#([^)]*)\)", PAGE)
    assert [t for t in targets if PAGE.count(f'id="{t}"') != 1] == []


def test_the_readme_points_at_the_page() -> None:
    """README.md names the page's path, so a reader of the repository can find it."""
    assert "docs/how-it-works.html" in (ROOT / "README.md").read_text(encoding="utf-8")
