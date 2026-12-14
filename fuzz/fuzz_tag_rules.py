# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Fuzz harness: the tag rules in ``scripts.tag_rules.compute``.

Contract under test, from the ``compute`` docstring: "Compute the tags
for every image, or report every problem found". From the README
"Rules":

- "An image's ``tags`` hold the method's tag first, then the LF set";
- "A tag appears once per image, at its first position";
- "The run fails with a message naming the input and the value when"
  any input is invalid, and "any tag the action would publish is not a
  valid Docker tag: ``[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}``, matched in
  full";
- "With no ``tag_method`` and no ``version`` the run fails".

The oracle derives the expected outcome from the raw input with its own
code (no regular expression or helper from the module under test), then
requires ``compute`` to return exactly that: a ``Result`` with the same
images, tags, common tags and timestamp, or a ``Failure`` with at least
one error. ``compute`` must never raise, and every message it returns
must encode to UTF-8.

Where the oracle's own JSON decoding hits the recursion limit, the
input's validity is undecided: the limit can depend on how deep the
call stack is (Python 3.11 counts every frame against it), and the
oracle decodes from a different depth than ``compute``. Such an input
must still give a clean outcome, a ``Failure`` with UTF-8 errors or a
``Result`` whose tags, common tags and timestamp are well formed, but
is not compared with an expected one.

An input is five fields separated by NUL bytes: ``tag_method``,
``stream``, ``version``, ``timestamp``, then ``images``. The last field
may itself hold NUL bytes. Run from the repository root::

    python fuzz/fuzz_tag_rules.py [libFuzzer options] [corpus dir ...]
    python fuzz/fuzz_tag_rules.py <input file> [...]
"""

from __future__ import annotations

import json
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol, cast

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts.tag_rules import Failure, Result, compute  # noqa: E402

FIXED_NOW = datetime(2026, 1, 1, tzinfo=UTC)
FIXED_NOW_TEXT = "20260101T000000Z"

DIGITS = frozenset("0123456789")
TAG_FIRST = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_")
TAG_REST = TAG_FIRST | frozenset(".-")
TAG_MAX = 128
METHODS = ("", "latest", "stream", "yaml-file")


class ContractViolation(Exception):
    """The code under test broke the contract the harness checks."""


class DecodingLimit(Exception):
    """The oracle's JSON decoder hit a resource limit, not a defect."""


def decode_field(raw: bytes) -> str:
    """Decode bytes to text, keeping lone surrogates and invalid bytes.

    ``surrogatepass`` turns an encoded surrogate into a lone one; any
    other invalid byte becomes a lone surrogate through
    ``surrogateescape``, so every input reaches the code as text.
    """
    try:
        return raw.decode("utf-8", "surrogatepass")
    except UnicodeDecodeError:
        return raw.decode("utf-8", "surrogateescape")


def split_fields(data: bytes) -> tuple[str, str, str, str, str]:
    """Split an input into the five string inputs of ``compute``."""
    parts = [decode_field(part) for part in data.split(b"\x00", 4)]
    parts += [""] * (5 - len(parts))
    return parts[0], parts[1], parts[2], parts[3], parts[4]


def docker_tag_ok(tag: str) -> bool:
    """Whether ``tag`` is ``[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}`` in full."""
    if not 1 <= len(tag) <= TAG_MAX or tag[0] not in TAG_FIRST:
        return False
    return all(char in TAG_REST for char in tag[1:])


def all_digits(text: str) -> bool:
    """Whether ``text`` is one or more ASCII digits."""
    return bool(text) and all(char in DIGITS for char in text)


def version_ok(version: str) -> bool:
    """Whether ``version`` is ``X.Y.Z`` with ASCII digits."""
    parts = version.split(".")
    return len(parts) == 3 and all(all_digits(part) for part in parts)


def timestamp_ok(timestamp: str) -> bool:
    """Whether ``timestamp`` is ``YYYYMMDDTHHMMSSZ`` with ASCII digits."""
    return (
        len(timestamp) == 16
        and timestamp[8] == "T"
        and timestamp[15] == "Z"
        and all_digits(timestamp[:8])
        and all_digits(timestamp[9:15])
    )


def first_of_each(tags: list[str]) -> tuple[str, ...]:
    """Keep each tag once, at its first position."""
    seen: set[str] = set()
    kept: list[str] = []
    for tag in tags:
        if tag not in seen:
            seen.add(tag)
            kept.append(tag)
    return tuple(kept)


@dataclass(frozen=True)
class Expected:
    """The ``Result`` the README rules give for a valid input."""

    images: tuple[tuple[str, tuple[str, ...]], ...]
    common_tags: tuple[str, ...]
    timestamp: str
    notice_count: int


@dataclass(frozen=True)
class JsonInteger:
    """A JSON integer kept as its text, so no digit limit applies."""

    text: str


def read_images(images_json: str) -> list[tuple[str, str]] | None:
    """Return each image's name and tag, or None if ``images`` is invalid.

    Invalid per README rule 5: "not a JSON array of objects, an entry
    lacks a non-empty string ``name``, a ``tag`` is not a string, or two
    entries share a ``name``". Raise ``DecodingLimit`` when decoding hits
    the recursion limit, which says nothing about the input's validity.
    """
    try:
        data: object = json.loads(images_json, parse_int=JsonInteger)
    except ValueError:
        return None
    except RecursionError as exc:
        raise DecodingLimit(str(exc)) from exc
    if not isinstance(data, list):
        return None
    images: list[tuple[str, str]] = []
    names: set[str] = set()
    for entry in cast(list[object], data):
        if not isinstance(entry, dict):
            return None
        fields = cast(dict[str, object], entry)
        name = fields.get("name")
        tag = fields.get("tag", "")
        if not isinstance(name, str) or not name or name in names:
            return None
        if not isinstance(tag, str):
            return None
        names.add(name)
        images.append((name, tag))
    return images


def expected_outcome(fields: tuple[str, str, str, str, str]) -> Expected | None:
    """Apply the README rules to the raw fields; None means must fail.

    Raise ``DecodingLimit`` when the rules cannot be applied because
    decoding ``images`` hit the recursion limit.
    """
    method, stream, version, timestamp = (field.strip() for field in fields[:4])
    images = read_images(fields[4])
    if images is None or method not in METHODS:
        return None
    if method == "stream" and not docker_tag_ok(stream):
        return None
    if version and not version_ok(version):
        return None
    if timestamp and not timestamp_ok(timestamp):
        return None
    if not method and not version:
        return None
    stamp = timestamp or FIXED_NOW_TEXT
    lf_set: list[str] = []
    if version:
        major, minor, _patch = version.split(".")
        lf_set = [
            f"{version}-SNAPSHOT-latest",
            f"{major}.{minor}-STAGING-latest",
            f"{version}-{stamp}",
        ]
    method_tags = {"latest": ["latest"], "stream": [stream]}.get(method, [])
    common = first_of_each(method_tags + lf_set)
    if not all(docker_tag_ok(tag) for tag in common):
        return None
    rows: list[tuple[str, tuple[str, ...]]] = []
    notices = 0
    for name, tag in images:
        own = method_tags
        if method == "yaml-file":
            if not tag and not version:
                return None
            if not tag:
                notices += 1
            own = [tag] if tag else []
        tags = first_of_each(own + lf_set)
        if not all(docker_tag_ok(item) for item in tags):
            return None
        rows.append((name, tags))
    return Expected(tuple(rows), common, stamp, notices)


def encodes(messages: tuple[str, ...]) -> bool:
    """Whether every message encodes to strict UTF-8."""
    try:
        for message in messages:
            message.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def check_clean(outcome: Result | Failure) -> None:
    """Raise ``ContractViolation`` unless ``outcome`` is well formed.

    A ``Failure`` carries UTF-8 errors; a ``Result`` carries UTF-8
    notices, valid tags that each image holds once, and a valid
    timestamp. Whether the outcome is the right one is not checked.
    """
    if isinstance(outcome, Failure):
        if not outcome.errors:
            raise ContractViolation("Failure carries no error")
        if not encodes(outcome.errors):
            raise ContractViolation(f"error is not UTF-8: {outcome.errors!r}")
        return
    if not encodes(outcome.notices):
        raise ContractViolation(f"notice is not UTF-8: {outcome.notices!r}")
    images = tuple((item.name, item.tags) for item in outcome.images)
    for name, tags in images:
        if len(set(tags)) != len(tags):
            raise ContractViolation(f"image {name!r} repeats a tag: {tags!r}")
        if not all(docker_tag_ok(tag) for tag in tags):
            raise ContractViolation(f"image {name!r} has an invalid tag: {tags!r}")
    if not all(docker_tag_ok(tag) for tag in outcome.common_tags):
        raise ContractViolation(f"invalid common tag: {outcome.common_tags!r}")
    if not timestamp_ok(outcome.timestamp):
        raise ContractViolation(f"invalid timestamp: {outcome.timestamp!r}")


def check_outcome(
    fields: tuple[str, str, str, str, str], outcome: Result | Failure
) -> None:
    """Raise ``ContractViolation`` unless ``outcome`` obeys the rules."""
    check_clean(outcome)
    try:
        expected = expected_outcome(fields)
    except DecodingLimit:
        return
    if isinstance(outcome, Failure):
        if expected is not None:
            raise ContractViolation(f"valid input refused: {outcome.errors!r}")
        return
    if expected is None:
        raise ContractViolation(f"invalid input accepted: {outcome!r}")
    images = tuple((item.name, item.tags) for item in outcome.images)
    if images != expected.images:
        raise ContractViolation(f"images {images!r}, expected {expected.images!r}")
    if outcome.common_tags != expected.common_tags:
        raise ContractViolation(
            f"common tags {outcome.common_tags!r}, expected {expected.common_tags!r}"
        )
    if outcome.timestamp != expected.timestamp:
        raise ContractViolation(
            f"timestamp {outcome.timestamp!r}, expected {expected.timestamp!r}"
        )
    if len(outcome.notices) != expected.notice_count:
        raise ContractViolation(
            f"{len(outcome.notices)} notices, expected {expected.notice_count}"
        )


def check_input(data: bytes) -> None:
    """Run ``compute`` on one fuzz input and check the outcome."""
    fields = split_fields(data)
    outcome = compute(
        images_json=fields[4],
        tag_method=fields[0],
        stream=fields[1],
        version=fields[2],
        timestamp=fields[3],
        now=FIXED_NOW,
    )
    check_outcome(fields, outcome)


def seed(*fields: str) -> bytes:
    """Join fields into one input; lone surrogates kept as encoded."""
    return b"\x00".join(field.encode("utf-8", "surrogatepass") for field in fields)


STAMP = "20261128T120000Z"
API = '[{"name": "api"}]'
SEEDS: tuple[bytes, ...] = (
    seed("latest", "", "1.4.0", STAMP, API),
    seed("", "", "1.4.0", "", '[{"name": "api"}, {"name": "web"}]'),
    seed("stream", "london", "", "", '[{"name": "a"}, {"name": "b"}]'),
    seed("stream", " ", "", "", API),
    seed("stream", "-bad", "1.0.0", STAMP, API),
    seed("yaml-file", "", "", "", '[{"name": "cr", "tag": "0.1.0"}]'),
    seed(
        "yaml-file",
        "",
        "1.4.0",
        STAMP,
        '[{"name": "a", "tag": "1.4.0-SNAPSHOT-latest"}]',
    ),
    seed("yaml-file", "", "1.4.0", STAMP, '[{"name": "a"}, {"name": "b", "tag": ""}]'),
    seed("yaml-file", "", "", "", '[{"name": "a"}, {"name": "b", "tag": "x y"}]'),
    seed("git-describe", "", "1.4.0", STAMP, API),
    seed(" \u2003latest\t", "", "", "", "[]"),
    seed("", "", "", "", API),
    seed("latest", "", "1.4", STAMP, API),
    seed("latest", "", "\uff11.\uff12.\uff13", STAMP, API),
    seed("latest", "", "1.4.0", "\u0662" * 8 + "T000000Z", API),
    seed("latest", "", "1.4.0", "2026-11-28", API),
    seed("stream", "s" * 128, "", "", API),
    seed("stream", "s" * 129, "", "", API),
    seed("latest", "", "1.2." + "3" * 107, STAMP, API),
    seed("latest", "", "1.2." + "3" * 108, STAMP, API),
    seed("latest", "", "1" * 112 + ".2.3", STAMP, API),
    seed("latest", "", "1" * 113 + ".2.3", STAMP, API),
    seed("latest", "", "", "", '[{"name": "a"}, {"name": "a"}]'),
    seed("latest", "", "", "", '[{"name": ""}, {"name": 1}, {"tag": "x"}]'),
    seed("latest", "", "", "", '[{"name": "a", "tag": 1}, "b", null]'),
    seed("latest", "", "", "", '{"name": "a"}'),
    seed("latest", "", "", "", "[{"),
    seed("latest", "", "", "", '[{"name": "a", "name": "b"}, {"name": "a"}]'),
    seed("latest", "", "", "", '[{"name": "\\ud800"}, {"name": "x|`y`\\n"}]'),
    seed("latest", "\ud800", "\udcff", "\udc80", '[{"name": "\ud800"}]'),
    seed("latest", "", "", "", "[" * 3000 + "]" * 3000),
    seed("latest", "", "", "", '[{"name": "a", "x": ' + "[" * 900 + "]" * 900 + "}]"),
    seed("latest", "", "", "", '[{"name": 1' + "0" * 5000 + "}]"),
    seed("yaml-file", "", "1.0.0", "", '[{"name": "a", "tag": -' + "9" * 5000 + "}]"),
    b'latest\x00\xff\x00\xed\xa0\x80\x00\x00[{"name": "\xc3"}]',
    b"",
)


def fuzz_one(data: bytes) -> None:
    """Atheris entry point."""
    check_input(data)


class AtherisAPI(Protocol):
    """The small Atheris API used by this harness."""

    def instrument_all(self) -> None: ...

    def Setup(self, args: list[str], callback: Callable[[bytes], None]) -> None: ...

    def Fuzz(self) -> None: ...


def main() -> None:
    """Fuzz, or replay the named files, per the harness contract."""
    # The mypy hook ignores missing imports and basedpyright bundles a
    # partial stub, so each suppression may go unused in some setups.
    import atheris  # type: ignore[import-not-found, unused-ignore]  # pyright: ignore[reportMissingImports, reportMissingModuleSource]

    args = list(sys.argv)
    if not any(Path(arg).is_file() for arg in args[1:]):
        seed_dir = Path(tempfile.mkdtemp(prefix="fuzz_tag_rules_seeds_"))
        for index, data in enumerate(SEEDS):
            (seed_dir / f"seed-{index:03d}").write_bytes(data)
        args.append(str(seed_dir))
    atheris_api = cast(AtherisAPI, atheris)
    atheris_api.instrument_all()
    atheris_api.Setup(args, fuzz_one)
    atheris_api.Fuzz()


if __name__ == "__main__":
    main()
