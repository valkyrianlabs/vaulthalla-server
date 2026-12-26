"""Contract: docs/ has nothing that the site refuses but `pmdocs validate` lets through.

The site renders every page when a release publishes the docs and rejects all of them for one such page. That is how the
docs of 1.41.1 stayed behind.
"""

from __future__ import annotations

from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs"
LINK = re.compile(r"https://vaulthalla\.io/docs/server/([\w/-]+)")
FENCE = re.compile(r"^ *(```|~~~).*?^ *\1 *$", re.M | re.S)
WRAPPED_LINK = re.compile(r"\[[^\[\]\n]*\n[^\[\]]*\]\(/[^)]*\)")   # its path is not mapped to the docs set
TABLE = re.compile(r"^:::+docs-table.*", re.M)   # three colons open a block that nothing closes; two mark the table below


def problems(text: str) -> list[str]:
    text = FENCE.sub("", text)
    return ([f"link text over two lines: {m.group()!r}" for m in WRAPPED_LINK.finditer(text)]
            + [f"docs-table takes two colons: {m.group()}" for m in TABLE.finditer(text)])


class DocsContractTests(unittest.TestCase):
    def test_the_site_accepts_every_page(self) -> None:
        pages = sorted(DOCS.rglob("*.md"))
        self.assertGreater(len(pages), 50)
        self.assertEqual({}, {str(p.relative_to(DOCS)): found for p in pages if (found := problems(p.read_text(encoding="utf-8")))})

    def test_the_product_links_only_to_pages_that_exist(self) -> None:
        links = {(str(p.relative_to(ROOT)), link) for folder in ("core/src", "core/usage/src", "web/src") for p in (ROOT / folder).rglob("*")
                 if p.suffix in (".cpp", ".ts", ".tsx") for link in LINK.findall(p.read_text(encoding="utf-8"))}
        self.assertTrue(links)
        self.assertEqual([], sorted(x for x in links if not (DOCS / f"{x[1]}.md").exists() and not (DOCS / x[1] / "index.md").exists()))

    def test_what_it_finds(self) -> None:
        self.assertEqual(1, len(problems("See [the\npage](/vaults/sync#a).\n")))
        self.assertEqual([], problems("See\n[the page](/vaults/sync#a).\n"))
        self.assertEqual(1, len(problems(":::docs-table[x]{}\n| a |\n| - |\n\n## Next\n")))
        self.assertEqual([], problems("::docs-table[x]{}\n| a |\n| - |\n\n## Next\n"))


if __name__ == "__main__":
    unittest.main()
