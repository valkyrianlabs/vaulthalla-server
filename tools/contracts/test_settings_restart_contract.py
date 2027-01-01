"""The console and the audit trail say the same about which settings wait for a restart.

core/src/ops/Config.cpp (waitsForRestart, for the trail) and web/src/features/settings/schema.ts (`restart: true`, for the
console's settings page) each have their own list. Every field the console shows has to be told the same way by both.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CONFIG_CPP = ROOT / "core" / "src" / "ops" / "Config.cpp"
SCHEMA_TS = ROOT / "web" / "src" / "features" / "settings" / "schema.ts"

# In Config.cpp's list, and in config.yaml only: the console has no field for them. One it gets has to leave this list.
NOT_SHOWN = {
    "lockbox.", "auditing.trail.syslog", "auditing.trail.syslog_facility", "sync.worker_threads", "sync.max_concurrent_passes",
    "transfer.commit_workers", "preview.media.integrity", "preview.media.remote", "preview.derive.failure_ttl_hours",
    "preview.derive.max_concurrency",
}


def core_rules(source: str) -> tuple[set[str], set[str]]:
    """Config.cpp's list, and the settings of a gateway that stays on, which listens where it did until it is started again."""
    listed = re.search(r"bool waitsForRestart\(.*?kAtStart\{(.*?)\};", source, re.S)
    gateway = re.search(r"\.atStart = waitsForRestart\(name\)(.*?)\}\);", source, re.S)
    if not listed or not gateway:
        raise AssertionError("waitsForRestart or the gateway's exception isn't where this check looks for it in Config.cpp")
    return set(re.findall(r'"([^"]+)"', listed[1])), set(re.findall(r'"([^"]+)"', gateway[1]))


def waits(name: str, rules: set[str]) -> bool:
    return any(name.startswith(rule) if rule.endswith(".") else name == rule for rule in rules)


class _Literal:
    """Reads the part of TypeScript a literal is made of. Anything else (`type: int('days', 1)`) is kept as raw text."""

    SPACE = re.compile(r"(?:\s|//[^\n]*|/\*.*?\*/)*", re.S)
    STRING = re.compile(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|`(?:\\.|[^`\\])*`", re.S)

    def __init__(self, text: str, at: int):
        self.text, self.at = text, at

    def peek(self) -> str:
        self.at = self.SPACE.match(self.text, self.at).end()
        return self.text[self.at]

    def take(self, char: str) -> bool:
        if self.peek() != char:
            return False
        self.at += 1
        return True

    def value(self):
        start = self.peek()
        if start == "[":
            return self.array()
        if start == "{":
            return self.object()
        raw = self.raw()
        string = self.STRING.fullmatch(raw)
        return raw[1:-1] if string else {"true": True, "false": False}.get(raw, ("raw", raw))

    def array(self) -> list:
        self.take("[")
        out = []
        while not self.take("]"):
            out.append(self.value())
            self.take(",")
        return out

    def object(self) -> dict:
        self.take("{")
        out = {}
        while not self.take("}"):
            self.peek()
            key = re.compile(r"\w+").match(self.text, self.at)
            if not key:
                raise AssertionError(f"schema.ts: no plain member at {self.text[self.at:self.at + 60]!r}: teach this check to read it")
            self.at = key.end()
            # `{ key, label }`: the member is named like the variable it has.
            out[key[0]] = self.value() if self.take(":") else ("raw", key[0])
            self.take(",")
        return out

    def raw(self) -> str:
        self.peek()
        begin, depth = self.at, 0
        while True:
            string = self.STRING.match(self.text, self.at)
            if string:
                self.at = string.end()
                continue
            char = self.text[self.at]
            if depth == 0 and char in ",]}":
                return self.text[begin:self.at].strip()
            depth += (char in "([{") - (char in ")]}")
            self.at += 1


def constant(source: str, name: str):
    start = re.search(rf"const {name}\b[^=]*=\s*", source)
    if not start:
        raise AssertionError(f"schema.ts has no {name}")
    return _Literal(source, start.end()).value()


def shown(source: str) -> dict[str, bool]:
    """Every field of the settings page by its name in the settings document, and whether it is said to wait for a restart."""
    out: dict[str, bool] = {}

    def add(prefix: str, holder: dict, whole: bool) -> None:
        fields = holder.get("fields", [])
        if isinstance(fields, tuple):   # SUBSYSTEMS.map((key) => ({ key, ... }))
            mapped = re.match(r"(\w+)\.map\(", fields[1])
            if not mapped:
                raise AssertionError(f"schema.ts: fields of {prefix} are made in a way this check can't read: {fields[1][:80]}")
            fields = [{"key": key, "restart": "restart: true" in fields[1]} for key in constant(source, mapped[1])]
        for field in fields:
            out[f"{prefix}.{field['key']}"] = whole or field.get("restart", False) is True

    for section in constant(source, "SECTIONS"):
        root, whole = section.get("at", section["key"]), section.get("restart", False) is True
        add(root, section, whole)
        for group in section.get("groups", []):
            add(f"{root}.{group['key']}", group, whole)
    return out


def differences(config_cpp: str, schema_ts: str) -> list[str]:
    rules, gateway = core_rules(config_cpp)
    fields = shown(schema_ts)
    out = []
    for name, restart in sorted(fields.items()):
        if restart != waits(name, rules | gateway):
            out.append(f"{name}: " + ("the console says it waits for a restart, Config.cpp doesn't" if restart
                                      else "Config.cpp says it waits for a restart, the console doesn't"))
    for rule in sorted(rules | gateway):
        on_page = any(waits(name, {rule}) for name in fields)
        if on_page and rule in NOT_SHOWN:
            out.append(f"{rule}: the console shows it now: take it out of NOT_SHOWN")
        if not on_page and rule not in NOT_SHOWN:
            out.append(f"{rule}: in Config.cpp's list, and no field of the console has that name")
    out += [f"{rule}: in NOT_SHOWN, and not in Config.cpp's list" for rule in sorted(NOT_SHOWN - rules)]
    return out


class SettingsRestartContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cpp = CONFIG_CPP.read_text(encoding="utf-8")
        cls.ts = SCHEMA_TS.read_text(encoding="utf-8")

    def test_both_say_the_same(self):
        self.assertEqual(differences(self.cpp, self.ts), [])

    def test_it_reads_the_whole_schema(self):
        fields = shown(self.ts)
        sections = self.ts[self.ts.index("export const SECTIONS"):]
        written = len(re.findall(r"\bkey: '", sections[:sections.index("\n]\n")]))
        headings = sum(1 + len(s.get("groups", [])) for s in constant(self.ts, "SECTIONS"))
        mapped = len(constant(self.ts, "SUBSYSTEMS"))
        self.assertEqual(len(fields), written - headings + mapped)
        self.assertGreater(sum(fields.values()), 20)

    def changed(self, text: str, old: str, new: str) -> str:
        self.assertIn(old, text)
        return text.replace(old, new, 1)

    def test_it_notices_a_difference_on_either_side(self):
        cases = {
            "the console forgets one": (self.cpp, self.changed(self.ts, "{ key: 'host', label: 'Listen address', type: host, restart: true }",
                                                               "{ key: 'host', label: 'Listen address', type: host }"),
                                        "websocket_server.host: Config.cpp says"),
            "the console says too much": (self.cpp, self.changed(self.ts, "{ key: 'max_size_bytes',", "{ restart: true, key: 'max_size_bytes',"),
                                          "caching.max_size_bytes: the console says"),
            "Config.cpp forgets a section": (self.changed(self.cpp, '"database.", ', ""), self.ts, "database."),
            "Config.cpp forgets the gateway": (self.changed(self.cpp, ' || name == "s3_gateway.port"', ""), self.ts, "s3_gateway.port"),
            "Config.cpp names one there isn't": (self.changed(self.cpp, '"websocket_server.port"', '"websocket_server.prot"'), self.ts,
                                                 "websocket_server.prot: in Config.cpp's list"),
        }
        for what, (cpp, ts, expected) in cases.items():
            with self.subTest(what):
                self.assertTrue(any(line.startswith(expected) for line in differences(cpp, ts)), differences(cpp, ts))


if __name__ == "__main__":
    unittest.main()
