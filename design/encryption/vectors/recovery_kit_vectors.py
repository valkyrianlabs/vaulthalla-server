#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Valkyrian Labs LLC
"""Golden vectors for the recovery kit document (spec 03 §5.3; implemented by vl-keykit kit.hpp): the exact text a writer
makes, what a reader refuses, and which of a kit's checkpoints is about which bucket.

  python3 recovery_kit_vectors.py            # write recovery_kit.json
  python3 recovery_kit_vectors.py --check    # regenerate in memory, compare byte for byte, run the reference

Its own file beside vectors.json, copied verbatim to vl-keykit's vectors/. The reference below is independent of the C++
and needs the standard library only. The seed is vectors.json's first `recovery_seed` one, public like all of them.

  text      the document as every writer makes it: members in alphabetical order, no whitespace
  source    a document that reads as `text` (default: `text` itself)
  choice    per bucket (name, endpoint of the key it is read with), what bounds rollback there:
            listed    `bucket_checkpoints` has this bucket: that position, this bucket's own
            unlisted  `bucket_checkpoints` has other buckets only: nothing. Another bucket's position says nothing here
            unnamed   the kit has only `checkpoint`: a position of a bucket the kit doesn't name, maybe another one
            none      the kit has no position
"""

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "recovery_kit.json"

SEED = "148hr6b6azfczjm7b2hs4x7hn0j"
UID = "as4f38nkrkaydxr834n3pk2xdr"
AWS = {"bucket": "photos", "endpoint": "s3.us-east-1.amazonaws.com", "epoch": 812, "root_sha256": "ab" * 32,
       "at": "2026-12-23T09:00:00Z"}
B2 = {"bucket": "photos", "endpoint": "s3.us-west-004.backblazeb2.com", "epoch": 97, "root_sha256": "cd" * 32}
MINIO = {"bucket": "photos", "endpoint": "minio.lan:9000", "epoch": 3, "root_sha256": "ef" * 32}
SINGLE = {"epoch": 812, "root_sha256": "ab" * 32}


def vault(**more) -> dict:
    return {"vault_uid": UID, "origin": {"node_id": "00000000-0000-4000-8000-000000000001", "vault_id": 42},
            "attestation_public_keys": [{"key_id": 3, "public_key": "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHd2GZBJVMbg="}],
            **more}


def kit(*vaults: dict) -> dict:
    return {"type": "vh.recovery-kit", "v": 1, "recovery_seed": SEED, "vaults": list(vaults)}


def text(document: dict) -> str:
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


# ---- the reference -----------------------------------------------------------------------------------------------------

def host_of(endpoint: str) -> str:
    scheme, _, rest = endpoint.rpartition("://")
    for stop in "/?#":
        rest = rest.split(stop, 1)[0]
    return rest.lower().removesuffix(":80" if scheme == "http" else ":443")


def partition_of(host: str) -> str | None:
    if host.endswith(".amazonaws.com.cn"):
        return "cn"
    if host.endswith(".amazonaws.com"):
        return "us-gov" if ".us-gov-" in host else "aws"
    return None


def same_bucket(a: dict, b: dict) -> bool:
    x, y = host_of(a["endpoint"]), host_of(b["endpoint"])
    return a["bucket"] == b["bucket"] and (x == y or (partition_of(x) is not None and partition_of(x) == partition_of(y)))


def bad_position(c: object) -> bool:
    return (not isinstance(c, dict) or type(c.get("epoch")) is not int or c["epoch"] < 0
            or not isinstance(c.get("root_sha256"), str) or len(c["root_sha256"]) != 64
            or set(c["root_sha256"]) - set("0123456789abcdef") != set())


def refuses(document: dict) -> bool:
    for v in document["vaults"]:
        if v.get("checkpoint") is not None and bad_position(v["checkpoint"]):
            return True
        listed = v.get("bucket_checkpoints")
        if listed is None:
            continue
        if not isinstance(listed, list):
            return True
        for i, c in enumerate(listed):
            if bad_position(c) or not all(isinstance(c.get(k), str) and c[k] for k in ("bucket", "endpoint")):
                return True
            if any(same_bucket(c, other) for other in listed[:i]):
                return True
    return False


def choose(v: dict, bucket: str, endpoint: str) -> tuple[str, int | None]:
    if v.get("bucket_checkpoints"):
        for c in v["bucket_checkpoints"]:
            if same_bucket(c, {"bucket": bucket, "endpoint": endpoint}):
                return "listed", c["epoch"]
        return "unlisted", None
    if v.get("checkpoint"):
        return "unnamed", v["checkpoint"]["epoch"]
    return "none", None


# ---- the vectors -------------------------------------------------------------------------------------------------------

def positive(name: str, v: dict, at: list[tuple[str, str]], source: dict | None = None) -> dict:
    choices = []
    for bucket, endpoint in at:
        kind, epoch = choose(v, bucket, endpoint)
        choices.append({"bucket": bucket, "endpoint": endpoint, "checkpoint": kind, "epoch": epoch})
    out = {"name": name, "text": text(kit(v)), "choice": choices}
    if source is not None:
        out["source"] = kit(source)
    return out


def generate() -> dict:
    aws, b2 = ("photos", "https://s3.us-east-1.amazonaws.com"), ("photos", "https://s3.us-west-004.backblazeb2.com")
    several = [aws, b2, ("photos", "https://S3.dualstack.US-EAST-1.amazonaws.com:443/"), ("photos", "https://s3.amazonaws.com"),
               ("photos", "https://s3.us-gov-west-1.amazonaws.com"), ("photos", "https://s3.cn-north-1.amazonaws.com.cn"),
               ("photos", "https://s3.eu-central-003.backblazeb2.com"), ("photos-copy", "https://s3.us-east-1.amazonaws.com"),
               ("photos", "http://minio.lan:9000"), ("photos", "http://minio.lan")]
    return {
        "positive": [
            positive("one_bucket", vault(checkpoint=SINGLE), [aws, b2]),
            positive("one_bucket_listed", vault(checkpoint=SINGLE, bucket_checkpoints=[AWS]), [aws, b2]),
            positive("several_buckets", vault(bucket_checkpoints=[AWS, B2, MINIO]), several),
            positive("no_checkpoint", vault(), [aws]),
            positive("an_empty_list_is_none", vault(), [aws], source=vault(bucket_checkpoints=[], checkpoint=None)),
            positive("unknown_members_are_ignored", vault(bucket_checkpoints=[AWS]), [aws, b2],
                     source=vault(bucket_checkpoints=[{**AWS, "remote": "aws"}], future_member=True)),
        ],
        "negative": [{"name": name, "document": kit(vault(**more)), "error": "bad_kit"} for name, more in (
            ("list_not_an_array", {"bucket_checkpoints": AWS}),
            ("entry_without_bucket", {"bucket_checkpoints": [{k: v for k, v in AWS.items() if k != "bucket"}]}),
            ("entry_without_endpoint", {"bucket_checkpoints": [{k: v for k, v in AWS.items() if k != "endpoint"}]}),
            ("entry_with_an_empty_bucket", {"bucket_checkpoints": [{**AWS, "bucket": ""}]}),
            ("entry_with_an_upper_case_hash", {"bucket_checkpoints": [{**AWS, "root_sha256": "AB" * 32}]}),
            ("entry_with_a_negative_epoch", {"bucket_checkpoints": [{**AWS, "epoch": -1}]}),
            ("a_bucket_twice", {"bucket_checkpoints": [AWS, {**AWS, "epoch": 813}]}),
            ("a_bucket_twice_through_two_aws_hosts", {"bucket_checkpoints": [AWS, {**AWS, "endpoint": "s3.amazonaws.com"}]}),
            ("checkpoint_without_epoch", {"checkpoint": {"root_sha256": "ab" * 32}}),
        )],
    }


def verify(vectors: dict) -> int:
    for p in vectors["positive"]:
        document = json.loads(p["text"])
        assert text(document) == p["text"] and not refuses(document) and not refuses(p.get("source", document)), p["name"]
        for c in p["choice"]:
            assert choose(document["vaults"][0], c["bucket"], c["endpoint"]) == (c["checkpoint"], c["epoch"]), (p["name"], c)
    for n in vectors["negative"]:
        assert refuses(n["document"]), n["name"]
    return len(vectors["positive"]) + len(vectors["negative"])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    vectors = generate()
    count = verify(vectors)
    out = json.dumps(vectors, indent=2, ensure_ascii=False) + "\n"
    if not args.check:
        OUT.write_text(out, encoding="utf-8")
        print(f"wrote {OUT} ({count} vectors)")
        return 0
    if OUT.read_text(encoding="utf-8") != out:
        print("recovery_kit.json is not what this generator makes", file=sys.stderr)
        return 1
    print(f"OK: {count} vectors")
    return 0


if __name__ == "__main__":
    sys.exit(main())
