# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Tag rules: which tags each container image is published under.

This module takes plain values and returns plain values. It reads no
environment, writes no files and performs no I/O, so the tests can
exercise every rule directly.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime

METHOD_NONE = ""
METHOD_LATEST = "latest"
METHOD_STREAM = "stream"
METHOD_YAML_FILE = "yaml-file"
METHOD_GIT_DESCRIBE = "git-describe"

ACCEPTED_METHODS = (METHOD_NONE, METHOD_LATEST, METHOD_STREAM, METHOD_YAML_FILE)
ACCEPTED_METHODS_TEXT = "'' (no method), 'latest', 'stream', 'yaml-file'"

VERSION_PATTERN = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+", re.ASCII)
TIMESTAMP_PATTERN = re.compile(r"[0-9]{8}T[0-9]{6}Z", re.ASCII)
DOCKER_TAG_PATTERN = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", re.ASCII)

TIMESTAMP_FORMAT = "%Y%m%dT%H%M%SZ"


@dataclass(frozen=True)
class LargeInteger:
    """A JSON integer with more digits than ``int`` accepts from text.

    Python caps the digits ``int`` converts (``sys.get_int_max_str_digits``),
    so such an integer is kept as its literal text. It is not a string,
    so the ``name`` and ``tag`` checks still reject it.
    """

    text: str

    def describe(self) -> str:
        """Name the integer by its size, not its digits."""
        return f"<integer of {len(self.text.lstrip('-'))} digits>"


@dataclass(frozen=True)
class Image:
    """One image from the ``images`` input."""

    name: str
    tag: str = ""


@dataclass(frozen=True)
class Entry:
    """One ``images`` entry that is a JSON object, valid or not.

    ``image`` is None when the entry is invalid; ``tag`` is None when
    its ``tag`` is not a string. ``label`` names the entry in messages:
    its name when the name is valid, otherwise its position.
    """

    label: str
    tag: str | None
    image: Image | None


@dataclass(frozen=True)
class ImageTags:
    """The tags one image is published under."""

    name: str
    tags: tuple[str, ...]


@dataclass(frozen=True)
class Result:
    """A successful computation."""

    images: tuple[ImageTags, ...]
    common_tags: tuple[str, ...]
    timestamp: str
    notices: tuple[str, ...] = ()


@dataclass(frozen=True)
class Failure:
    """Every problem found in the inputs."""

    errors: tuple[str, ...]


def printable(text: str) -> str:
    """Escape unpaired surrogates, which no UTF-8 writer accepts."""
    return text.encode("utf-8", "backslashreplace").decode("utf-8")


def describe_large_integer(value: object) -> str:
    """Render a ``LargeInteger`` nested in a value passed to ``show``."""
    if isinstance(value, LargeInteger):
        return value.describe()
    raise TypeError(f"not JSON serialisable: {type(value).__name__}")


def show(value: object) -> str:
    """Render a value for a message, quoted so blanks stay visible."""
    if isinstance(value, LargeInteger):
        return value.describe()
    return printable(
        json.dumps(value, ensure_ascii=False, default=describe_large_integer)
    )


def decode_int(text: str) -> int | LargeInteger:
    """Decode a JSON integer, keeping one too long for ``int`` as text."""
    try:
        return int(text)
    except ValueError:
        return LargeInteger(text)


def is_docker_tag(tag: str) -> bool:
    """Return whether ``tag`` is a valid Docker tag, matched in full."""
    return DOCKER_TAG_PATTERN.fullmatch(tag) is not None


def format_timestamp(moment: datetime) -> str:
    """Format a moment as ``YYYYMMDDTHHMMSSZ`` in UTC."""
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC).strftime(TIMESTAMP_FORMAT)


def lf_tags(version: str, timestamp: str) -> list[str]:
    """Return the LF tag set for ``version``, in publication order."""
    major, minor, _patch = version.split(".")
    return [
        f"{version}-SNAPSHOT-latest",
        f"{major}.{minor}-STAGING-latest",
        f"{version}-{timestamp}",
    ]


def unique(tags: list[str]) -> tuple[str, ...]:
    """Drop repeated tags, keeping each at its first position."""
    return tuple(dict.fromkeys(tags))


def parse_entry(
    index: int, entry: object, seen: set[str], errors: list[str]
) -> Entry | None:
    """Validate one ``images`` entry, appending each problem to ``errors``."""
    where = f"images[{index}]"
    if not isinstance(entry, dict):
        errors.append(f"{where}: not a JSON object: {show(entry)}")
        return None
    fields: dict[str, object] = {str(key): value for key, value in entry.items()}
    name = fields.get("name")
    tag = fields.get("tag", "")
    valid_name: str | None = None
    if not isinstance(name, str) or not name:
        errors.append(f"{where}: 'name' is not a non-empty string: {show(name)}")
    elif name in seen:
        errors.append(f"{where}: duplicate image name: {show(name)}")
    else:
        seen.add(name)
        valid_name = name
    label = where if valid_name is None else show(valid_name)
    if not isinstance(tag, str):
        errors.append(f"{where}: 'tag' is not a string: {show(tag)}")
        return Entry(label=label, tag=None, image=None)
    image = None if valid_name is None else Image(name=valid_name, tag=tag)
    return Entry(label=label, tag=tag, image=image)


def parse_images(images_json: str, errors: list[str]) -> list[Entry]:
    """Parse the ``images`` input, appending each problem to ``errors``.

    Returns every entry that is a JSON object, invalid ones included, so
    each string tag can still be checked when its entry or another one
    is invalid.
    """
    try:
        data: object = json.loads(images_json, parse_int=decode_int)
    except json.JSONDecodeError as exc:
        errors.append(f"images: not valid JSON ({exc.msg}): {show(images_json)}")
        return []
    except (ValueError, RecursionError) as exc:
        errors.append(f"images: cannot be decoded ({exc}): {show(images_json)}")
        return []
    if not isinstance(data, list):
        errors.append(f"images: not a JSON array: {show(images_json)}")
        return []

    seen: set[str] = set()
    entries: list[object] = list(data)
    parsed = [
        parse_entry(index, entry, seen, errors) for index, entry in enumerate(entries)
    ]
    return [entry for entry in parsed if entry is not None]


def validate_scalars(
    tag_method: str, stream: str, version: str, timestamp: str
) -> list[str]:
    """Check every input other than ``images``."""
    errors: list[str] = []
    if tag_method == METHOD_GIT_DESCRIBE:
        errors.append(
            f"tag_method: {show(tag_method)} is not supported; "
            f"accepted values: {ACCEPTED_METHODS_TEXT}"
        )
    elif tag_method not in ACCEPTED_METHODS:
        errors.append(
            f"tag_method: {show(tag_method)} is not an accepted value; "
            f"accepted values: {ACCEPTED_METHODS_TEXT}"
        )
    if tag_method == METHOD_STREAM:
        if not stream:
            errors.append(
                f"stream: must be set when tag_method is 'stream': {show(stream)}"
            )
        elif not is_docker_tag(stream):
            errors.append(f"stream: not a valid Docker tag: {show(stream)}")
    if version and VERSION_PATTERN.fullmatch(version) is None:
        errors.append(f"version: does not match X.Y.Z: {show(version)}")
    if timestamp and TIMESTAMP_PATTERN.fullmatch(timestamp) is None:
        errors.append(f"timestamp: does not match YYYYMMDDTHHMMSSZ: {show(timestamp)}")
    if tag_method == METHOD_NONE and not version:
        errors.append(
            "tag_method and version: both are empty, so there are no tags "
            "to compute; set tag_method, version or both"
        )
    return errors


def compute(
    *,
    images_json: str,
    tag_method: str = "",
    stream: str = "",
    version: str = "",
    timestamp: str = "",
    now: datetime | None = None,
) -> Result | Failure:
    """Compute the tags for every image, or report every problem found.

    ``now`` supplies the time used when ``timestamp`` is empty; it
    defaults to the current time.
    """
    tag_method = tag_method.strip()
    stream = stream.strip()
    version = version.strip()
    timestamp = timestamp.strip()

    errors: list[str] = []
    entries = parse_images(images_json, errors)
    errors.extend(validate_scalars(tag_method, stream, version, timestamp))
    if not timestamp:
        timestamp = format_timestamp(now or datetime.now(UTC))

    method_tag = {METHOD_LATEST: "latest", METHOD_STREAM: stream}.get(tag_method, "")
    method_tags = [method_tag] if method_tag else []
    version_ok = VERSION_PATTERN.fullmatch(version) is not None
    timestamp_ok = TIMESTAMP_PATTERN.fullmatch(timestamp) is not None
    lf_set = lf_tags(version, timestamp) if version_ok else []
    if not timestamp_ok:
        # The timestamp error is already reported; the snapshot and
        # staging tags do not depend on it, so check those alone.
        lf_set = lf_set[:2]
    errors.extend(
        f"version: gives {show(tag)}, which is not a valid Docker tag"
        for tag in lf_set
        if not is_docker_tag(tag)
    )

    notices: list[str] = []
    results: list[ImageTags] = []
    untagged: list[str] = []
    for entry in entries:
        if tag_method == METHOD_YAML_FILE and entry.tag is not None:
            if entry.tag and not is_docker_tag(entry.tag):
                errors.append(
                    f"images: tag of image {entry.label} "
                    f"is not a valid Docker tag: {show(entry.tag)}"
                )
            elif not entry.tag and version:
                notices.append(
                    f"Image {entry.label} has no tag for tag_method "
                    "'yaml-file'; it gets the LF tag set alone"
                )
            elif not entry.tag:
                untagged.append(entry.label)
        image = entry.image
        if image is None:
            continue
        own = method_tags
        if tag_method == METHOD_YAML_FILE:
            own = [image.tag] if image.tag else []
        results.append(ImageTags(name=image.name, tags=unique(own + lf_set)))

    if untagged:
        names = ", ".join(untagged)
        errors.append(
            "images: no tag for tag_method 'yaml-file' and no version set, "
            f"so these images have no tags: {names}"
        )
    if errors:
        return Failure(errors=tuple(errors))
    return Result(
        images=tuple(results),
        common_tags=unique(method_tags + lf_set),
        timestamp=timestamp,
        notices=tuple(notices),
    )
