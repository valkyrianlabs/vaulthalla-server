"""Contract: console icons are Vaulthalla's own, committed files, and take their color from CSS, cyan by default (#188).

The icons set fill and stroke on inner groups. SVGR has no `fill` option: a root fill only works through svgProps, and
one passed any other way is silently ignored.
"""

from __future__ import annotations

from pathlib import Path
import re
import subprocess
import unittest
import xml.etree.ElementTree as ET

REPO_ROOT = Path(__file__).resolve().parents[2]
WEB_SRC = REPO_ROOT / "web/src"
ICON_DIR = WEB_SRC / "icons/vh"
ICON_SET = WEB_SRC / "components/ui/icons.ts"
SVG = "{http://www.w3.org/2000/svg}"

# Names of the former licensed icon set and of its private store. Split, so this file does not match itself.
FORMER_SET = "|".join((
    "font.?" "awesome", "@/" "fa-", "fa-(regular|light|" "duotone|brands)", "web-" "icons:", "vaulthalla-web-" "icons",
    "VAULTHALLA_WEB_" "ICON_SRC", "sync_private_" "icons", "sync_web_" "icons",
))


class WebIconsContractTests(unittest.TestCase):
    config = (REPO_ROOT / "web/next.config.ts").read_text(encoding="utf-8")
    css = (REPO_ROOT / "web/src/app/globals.css").read_text(encoding="utf-8")

    def test_every_svg_import_is_a_committed_file(self) -> None:
        tracked = set(subprocess.run(["git", "ls-files", "--", "web/src"], cwd=REPO_ROOT, capture_output=True,
                                     text=True, check=True).stdout.splitlines())
        found = 0
        for source in (*WEB_SRC.rglob("*.ts"), *WEB_SRC.rglob("*.tsx")):
            for path in re.findall(r"""['"]([^'"\n]+\.svg)['"]""", source.read_text(encoding="utf-8")):
                found += 1
                with self.subTest(source=str(source.relative_to(REPO_ROOT)), path=path):
                    self.assertEqual(source, ICON_SET, "icons are imported through components/ui/icons.ts")
                    self.assertRegex(path, r"^@/icons/vh/[a-z0-9-]+\.svg$")
                    self.assertIn(path.replace("@/", "web/src/", 1), tracked)
        self.assertGreater(found, 0)

    def test_every_icon_is_exported_once_per_name(self) -> None:
        exports = re.findall(r"export \{ default as (\w+) \} from '@/icons/vh/([a-z0-9-]+)\.svg'",
                             ICON_SET.read_text(encoding="utf-8"))
        names = [name for name, _ in exports]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual({icon for _, icon in exports}, {file.stem for file in ICON_DIR.glob("*.svg")})

    def test_icons_paint_themselves_with_the_current_color(self) -> None:
        for file in ICON_DIR.glob("*.svg"):
            with self.subTest(icon=file.stem):
                root = ET.parse(file).getroot()
                self.assertEqual(root.get("viewBox"), "0 0 24 24")
                for child in root:
                    self.assertEqual(child.tag, f"{SVG}g")
                    self.assertIn(child.get("fill"), ("none", "currentColor"))
                for element in root.iter():
                    for paint in ("fill", "stroke"):
                        self.assertIn(element.get(paint), (None, "none", "currentColor"))

    def test_nothing_references_the_former_set_or_a_private_store(self) -> None:
        # Release history keeps its words; the payload-markdown skill is vendored and documents another product's icons.
        result = subprocess.run(
            ["git", "grep", "-n", "-i", "-E", FORMER_SET, "--", ".", ":!RELEASE_NOTES.md", ":!debian/changelog",
             ":!.claude/skills/payload-markdown"],
            cwd=REPO_ROOT, capture_output=True, text=True,
        )
        self.assertEqual((result.returncode, result.stdout), (1, ""), result.stderr)

    def test_svgr_sets_fill_through_svg_props_for_both_bundlers(self) -> None:
        options = re.search(r"const svgrOptions = (\{.*\})\n", self.config)
        self.assertIsNotNone(options, "one svgrOptions object shared by turbopack and webpack")
        self.assertRegex(options.group(1), r"svgProps: \{[^}]*fill: 'currentColor'")
        self.assertIn("'data-vh-icon'", options.group(1))
        self.assertEqual(self.config.count("options: svgrOptions"), 2)
        self.assertNotRegex(self.config, r"loader: '@svgr/webpack', options: \{")

    def test_icons_default_to_the_accent_in_the_base_layer(self) -> None:
        base = self.css.split("@layer base {", 1)[1]
        self.assertRegex(base, r"svg\[data-vh-icon\] \{\s*color: var\(--accent-text\);")


if __name__ == "__main__":
    unittest.main()
