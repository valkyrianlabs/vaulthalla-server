"""JSON text becomes a document in one place, which limits how deeply it nests: core/include/json/Bounded.hpp.

The daemon and the client parse text through vh::bounded_json, so the code behind it deals with documents of a known
shape. core/src/db is left out: it reads columns the daemon wrote, in types PostgreSQL has parsed itself.

Run by module: python3 -m unittest tools.contracts.test_bounded_json_contract
"""

import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SCANNED = [REPO / "core" / "src", REPO / "core" / "include", REPO / "core" / "main"]
OWN_COLUMNS = "core/src/db/"
# json::parse, json::sax_parse and the binary readers, under any of the aliases in use (json, Json, nlohmann::json).
RAW_PARSE = re.compile(r"\b[jJ]son::(parse|sax_parse|from_(cbor|msgpack|ubjson|bjdata|bson))\s*\(")
STREAM_PARSE = re.compile(r">>\s*nlohmann::|\bnlohmann::(ordered_)?json\s+\w+\s*;\s*\w+\s*>>")

ALLOWED = {
    "core/include/json/Bounded.hpp": "the bounded parser itself",
    "core/src/lockbox/Template.cpp": "stricter: three levels, and no repeated key",
    "core/main/recovery.cpp": "vh-recovery, the offline tool that reads its owner's own files",
}


def raw_parses() -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for root in SCANNED:
        for path in sorted(root.rglob("*")):
            rel = path.relative_to(REPO).as_posix()
            if path.suffix not in {".cpp", ".hpp", ".h"} or rel.startswith(OWN_COLUMNS):
                continue
            for lineno, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                code = line.split("//", 1)[0].replace("bounded_json::", "bounded::")
                if RAW_PARSE.search(code) or STREAM_PARSE.search(code):
                    found.setdefault(rel, []).append(f"{rel}:{lineno}: {line.strip()}")
    return found


class BoundedJsonContract(unittest.TestCase):
    def test_json_text_is_parsed_with_the_nesting_limit(self) -> None:
        offenders = [line for rel, lines in raw_parses().items() if rel not in ALLOWED for line in lines]
        self.assertEqual(offenders, [], "use vh::bounded_json::parse / tryParse (json/Bounded.hpp) instead:\n"
                         + "\n".join(offenders))

    def test_the_exceptions_are_still_needed(self) -> None:
        self.assertEqual(sorted(set(ALLOWED) - set(raw_parses())), [], "remove these from ALLOWED")

    def test_the_websocket_reads_frames_through_it(self) -> None:
        session = (REPO / "core/src/protocols/ws/Session.cpp").read_text(encoding="utf-8")
        self.assertIn("bounded_json::parse(beast::buffers_to_string(buffer_.data()))", session)

    def test_the_limit_stays_small(self) -> None:
        header = (REPO / "core/include/json/Bounded.hpp").read_text(encoding="utf-8")
        limit = re.search(r"kMaxDepth = (\d+);", header)
        self.assertIsNotNone(limit)
        self.assertLessEqual(int(limit.group(1)), 128)


if __name__ == "__main__":
    unittest.main()
