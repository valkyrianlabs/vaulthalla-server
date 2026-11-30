#!/usr/bin/env python3
"""Facts about the vh command line, for `pmdocs facts` (docs/facts.toml, source "cli").

Reads the usage registry the build writes (`vh_usage --json`, build/core/usage.json) and prints one JSON
fact per line: one per command (`cli:vault recovery set`) and one per option or flag of a command
(`cli:vault recovery set --mode`). Only what the docs may state as fact is kept: names, aliases,
positionals, value types, defaults, whether an option is required, its option group and the effect
of a command. Summaries are the first sentence of the registry's description and only seed blank cells;
`pmdocs facts check` never compares prose. The registry's `generators` are left out on purpose: they produce
test inputs (FieldGen), not the range a value is validated against.

A field the registry does not have is left out (the docs may add it); an explicit `null` default means the
registry says there is none. A flag states a default only when it is on by default (`default: true`).

An option a command has in two option groups with different meanings (`vh vault create --on-sync-conflict`
for local and for S3 vaults) becomes two facts, named with the group: `cli:vault create --on-sync-conflict
(S3 Vault Options)`. Rows that document them bind with an explicit `fact`.

    python3 docs/_tools/cli-facts.py [usage.json]

The path defaults to $VH_USAGE_JSON, then build/core/usage.json. A missing or unreadable registry is an
error, and so is one older than a file of core/usage/ (the registry's source): `pmdocs facts` then fails
instead of checking the docs against nothing or against a stale build. Rebuild it with
`ninja -C build core/usage.json`.
"""
import json
import os
import re
import sys
from pathlib import Path

# The registry's source: vh_usage is built from these (core/meson.build, lib_usage_native).
USAGE_SOURCES = Path(__file__).resolve().parents[2] / "core" / "usage"


def first_sentence(text):
    text = " ".join((text or "").split())
    match = re.match(r"(.+?[.!?])(?:\s|$)", text)
    return match.group(1) if match else text


def option_name(tokens):
    """The documented spelling: the first long token, else the short one."""
    long_tokens = [token for token in tokens if len(token) > 1]
    primary = (long_tokens or tokens)[0]
    spell = lambda token: ("--" if len(token) > 1 else "-") + token
    return spell(primary), [spell(token) for token in tokens if token != primary]


def option_fact(command, option, *, group, required, flag):
    tokens = (option.get("aliases") if flag else option.get("option_tokens")) or [option["label"]]
    name, aliases = option_name(tokens)
    fact = {"id": f"cli:{command} {name}", "kind": "option"}

    if flag:
        fact["type"] = "flag"
        # Off is what a flag means when it is not given; only a flag that is on by default states it.
        if option.get("default_state") is True:
            fact["default"] = True
    else:
        values = option.get("value_tokens") or []
        if values:
            fact["type"] = "|".join(values)
        if "default" in option:
            fact["default"] = option["default"]

    if aliases:
        fact["aliases"] = ", ".join(aliases)
    fact["required"] = required
    if group:
        fact["group"] = group
    fact["summary"] = first_sentence(option.get("description"))
    return fact


def command_facts(node):
    command = " ".join(node["path"])
    fact = {"id": f"cli:{command}", "kind": "command", "summary": first_sentence(node.get("description"))}

    if node.get("effect"):
        fact["effect"] = node["effect"]
    aliases = [alias for alias in node.get("aliases", []) if alias != node["path"][-1]]
    if aliases:
        fact["aliases"] = ", ".join(aliases)
    positionals = " ".join(f"<{positional['label']}>" for positional in node.get("positionals", []))
    if positionals:
        fact["args"] = positionals
    yield fact

    for key, required, flag in (
        ("required", True, False),
        ("optional", False, False),
        ("required_flags", True, True),
        ("optional_flags", False, True),
    ):
        for option in node.get(key, []):
            yield option_fact(command, option, group=None, required=required, flag=flag)

    for group in node.get("groups", []):
        for option in group.get("optional", []):
            yield option_fact(command, option, group=group.get("title"), required=False, flag=False)
        for option in group.get("flags", []):
            yield option_fact(command, option, group=group.get("title"), required=False, flag=True)


def newer_sources(registry_path):
    """The first file of the registry's source that changed after the registry was written, if any."""
    built = os.stat(registry_path).st_mtime
    for source in sorted(USAGE_SOURCES.rglob("*")):
        if source.is_file() and source.stat().st_mtime > built:
            return source
    return None


def main(argv):
    path = argv[1] if len(argv) > 1 else os.environ.get("VH_USAGE_JSON", "build/core/usage.json")

    try:
        with open(path, encoding="utf-8") as handle:
            registry = json.load(handle)
    except (OSError, ValueError) as error:
        print(f"cli-facts: cannot read the usage registry {path}: {error}", file=sys.stderr)
        print("cli-facts: build first (the build writes build/core/usage.json), or pass the path.", file=sys.stderr)
        return 1

    stale = newer_sources(path)
    if stale:
        print(f"cli-facts: {path} is older than {stale} (and maybe more of {USAGE_SOURCES}/): rebuild it with "
              "`ninja -C build core/usage.json` before checking the docs against it.", file=sys.stderr)
        return 1

    found = {}
    for node in registry.get("cli", []):
        for fact in command_facts(node):
            versions = found.setdefault(fact["id"], [])
            if fact not in versions:
                versions.append(fact)

    facts = {}
    for fact_id, versions in found.items():
        for fact in versions:
            # The same option in two groups with different meanings: one fact per group.
            unique_id = fact_id if len(versions) == 1 else f"{fact_id} ({fact.get('group', '')})"
            if unique_id in facts or unique_id.endswith("()"):
                print(f"cli-facts: the registry describes {fact_id} more than once and the option group does "
                      "not tell the descriptions apart", file=sys.stderr)
                return 1
            facts[unique_id] = {**fact, "id": unique_id}

    if not facts:
        print(f"cli-facts: {path} has no cli commands", file=sys.stderr)
        return 1

    for fact_id in sorted(facts):
        print(json.dumps(facts[fact_id], ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
