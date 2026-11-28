# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Tests for the tag rules."""

from __future__ import annotations

import json
import unittest
from datetime import UTC, datetime
from typing import NotRequired, TypedDict, Unpack

from scripts.tag_rules import Failure, Result, compute

STAMP = "20261128T120000Z"
LF_140 = ["1.4.0-SNAPSHOT-latest", "1.4-STAGING-latest", f"1.4.0-{STAMP}"]
API = json.dumps([{"name": "api"}])


class Inputs(TypedDict):
    """The string inputs of ``compute``."""

    images_json: str
    tag_method: NotRequired[str]
    stream: NotRequired[str]
    version: NotRequired[str]
    timestamp: NotRequired[str]


def ok(**kwargs: Unpack[Inputs]) -> Result:
    """Compute and require success."""
    outcome = compute(**kwargs)
    if not isinstance(outcome, Result):
        raise AssertionError(f"expected success, got {outcome}")
    return outcome


def fail(**kwargs: Unpack[Inputs]) -> tuple[str, ...]:
    """Compute and require failure; return the errors."""
    outcome = compute(**kwargs)
    if not isinstance(outcome, Failure):
        raise AssertionError(f"expected failure, got {outcome}")
    return outcome.errors


def tags_of(result: Result) -> list[tuple[str, list[str]]]:
    """Return each image's name and tags as plain lists."""
    return [(item.name, list(item.tags)) for item in result.images]


class DecisionTableTest(unittest.TestCase):
    """Each method with and without a version."""

    def test_version_without_method_gives_lf_set(self) -> None:
        result = ok(images_json=API, version="1.4.0", timestamp=STAMP)
        self.assertEqual(tags_of(result), [("api", LF_140)])
        self.assertEqual(list(result.common_tags), LF_140)

    def test_latest_with_version(self) -> None:
        result = ok(
            images_json=API, tag_method="latest", version="1.4.0", timestamp=STAMP
        )
        self.assertEqual(tags_of(result), [("api", ["latest", *LF_140])])
        self.assertEqual(list(result.common_tags), ["latest", *LF_140])

    def test_latest_without_version(self) -> None:
        result = ok(images_json=API, tag_method="latest")
        self.assertEqual(tags_of(result), [("api", ["latest"])])
        self.assertEqual(list(result.common_tags), ["latest"])

    def test_stream_with_version(self) -> None:
        result = ok(
            images_json=API,
            tag_method="stream",
            stream="london",
            version="1.4.0",
            timestamp=STAMP,
        )
        self.assertEqual(tags_of(result), [("api", ["london", *LF_140])])
        self.assertEqual(list(result.common_tags), ["london", *LF_140])

    def test_stream_without_version(self) -> None:
        images = json.dumps([{"name": "a"}, {"name": "b"}])
        result = ok(images_json=images, tag_method="stream", stream="london")
        self.assertEqual(tags_of(result), [("a", ["london"]), ("b", ["london"])])
        self.assertEqual(list(result.common_tags), ["london"])

    def test_stream_is_ignored_for_other_methods(self) -> None:
        result = ok(images_json=API, tag_method="latest", stream="not a tag!")
        self.assertEqual(tags_of(result), [("api", ["latest"])])

    def test_yaml_file_without_version(self) -> None:
        images = json.dumps(
            [{"name": "cr", "tag": "0.1.0"}, {"name": "sim", "tag": "2.3.1"}]
        )
        result = ok(images_json=images, tag_method="yaml-file")
        self.assertEqual(tags_of(result), [("cr", ["0.1.0"]), ("sim", ["2.3.1"])])
        self.assertEqual(list(result.common_tags), [])

    def test_yaml_file_with_version(self) -> None:
        images = json.dumps([{"name": "api", "tag": "0.1.0"}])
        result = ok(
            images_json=images, tag_method="yaml-file", version="1.4.0", timestamp=STAMP
        )
        self.assertEqual(tags_of(result), [("api", ["0.1.0", *LF_140])])
        self.assertEqual(list(result.common_tags), LF_140)

    def test_tag_is_ignored_for_other_methods(self) -> None:
        images = json.dumps([{"name": "api", "tag": "not a tag!", "extra": 1}])
        result = ok(images_json=images, tag_method="latest")
        self.assertEqual(tags_of(result), [("api", ["latest"])])

    def test_nothing_to_compute_fails(self) -> None:
        errors = fail(images_json=API)
        self.assertEqual(len(errors), 1)
        self.assertIn("tag_method and version", errors[0])


class OrderAndDuplicatesTest(unittest.TestCase):
    """Order, de-duplication and the timestamp."""

    def test_images_keep_input_order(self) -> None:
        images = json.dumps([{"name": n} for n in ("z", "a", "m")])
        result = ok(images_json=images, tag_method="latest")
        self.assertEqual([item.name for item in result.images], ["z", "a", "m"])

    def test_repeated_tag_keeps_first_position(self) -> None:
        images = json.dumps([{"name": "api", "tag": "1.4.0-SNAPSHOT-latest"}])
        result = ok(
            images_json=images, tag_method="yaml-file", version="1.4.0", timestamp=STAMP
        )
        self.assertEqual(tags_of(result), [("api", LF_140)])

    def test_stream_equal_to_lf_tag_appears_once(self) -> None:
        result = ok(
            images_json=API,
            tag_method="stream",
            stream="1.4-STAGING-latest",
            version="1.4.0",
            timestamp=STAMP,
        )
        expected = ["1.4-STAGING-latest", LF_140[0], LF_140[2]]
        self.assertEqual(tags_of(result), [("api", expected)])
        self.assertEqual(list(result.common_tags), expected)

    def test_empty_timestamp_uses_now_in_utc(self) -> None:
        now = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
        outcome = compute(images_json=API, version="1.4.0", now=now)
        assert isinstance(outcome, Result)
        self.assertEqual(outcome.timestamp, "20260102T030405Z")
        self.assertEqual(outcome.images[0].tags[2], "1.4.0-20260102T030405Z")

    def test_given_timestamp_is_returned(self) -> None:
        self.assertEqual(
            ok(images_json=API, version="1.4.0", timestamp=STAMP).timestamp, STAMP
        )

    def test_inputs_are_trimmed(self) -> None:
        result = ok(
            images_json=API, tag_method=" latest\n", version=" 1.4.0 ", timestamp=STAMP
        )
        self.assertEqual(tags_of(result), [("api", ["latest", *LF_140])])


class YamlFileWithoutTagTest(unittest.TestCase):
    """Rule 3: an image with no tag under ``yaml-file``."""

    def test_missing_tag_with_version_gets_lf_set_and_notice(self) -> None:
        images = json.dumps(
            [{"name": "api", "tag": ""}, {"name": "web", "tag": "2.0.0"}]
        )
        result = ok(
            images_json=images, tag_method="yaml-file", version="1.4.0", timestamp=STAMP
        )
        self.assertEqual(
            tags_of(result), [("api", LF_140), ("web", ["2.0.0", *LF_140])]
        )
        self.assertEqual(len(result.notices), 1)
        self.assertIn('"api"', result.notices[0])

    def test_missing_tag_without_version_fails_naming_every_image(self) -> None:
        images = json.dumps(
            [
                {"name": "api"},
                {"name": "web", "tag": "1.0.0"},
                {"name": "db", "tag": ""},
            ]
        )
        errors = fail(images_json=images, tag_method="yaml-file")
        self.assertEqual(len(errors), 1)
        self.assertIn('"api"', errors[0])
        self.assertIn('"db"', errors[0])
        self.assertNotIn('"web"', errors[0])


class EmptyListTest(unittest.TestCase):
    """Rule 6: an empty ``images`` array."""

    def test_empty_list_still_gives_common_tags(self) -> None:
        result = ok(
            images_json="[]", tag_method="latest", version="1.4.0", timestamp=STAMP
        )
        self.assertEqual(result.images, ())
        self.assertEqual(list(result.common_tags), ["latest", *LF_140])

    def test_empty_list_under_yaml_file(self) -> None:
        result = ok(images_json="[]", tag_method="yaml-file")
        self.assertEqual((result.images, result.common_tags), ((), ()))


class ValidationTest(unittest.TestCase):
    """Rule 5: each failure names the input and the value."""

    def assert_single_error(
        self, needles: tuple[str, ...], **kwargs: Unpack[Inputs]
    ) -> None:
        errors = fail(**kwargs)
        self.assertEqual(len(errors), 1, errors)
        for needle in needles:
            self.assertIn(needle, errors[0])

    def test_images_not_json(self) -> None:
        self.assert_single_error(
            ("images", "not valid JSON", "{oops"),
            images_json="{oops",
            tag_method="latest",
        )

    def test_images_empty_string(self) -> None:
        self.assert_single_error(
            ("images", "not valid JSON"), images_json="", tag_method="latest"
        )

    def test_images_not_array(self) -> None:
        self.assert_single_error(
            ("images", "not a JSON array"),
            images_json='{"name": "a"}',
            tag_method="latest",
        )

    def test_entry_not_object(self) -> None:
        self.assert_single_error(
            ("images[0]", "not a JSON object", '"api"'),
            images_json='["api"]',
            tag_method="latest",
        )

    def test_entry_without_name(self) -> None:
        self.assert_single_error(
            ("images[0]", "'name'", "null"),
            images_json='[{"tag": "x"}]',
            tag_method="latest",
        )

    def test_entry_with_empty_name(self) -> None:
        self.assert_single_error(
            ("images[0]", "'name'", '""'),
            images_json='[{"name": ""}]',
            tag_method="latest",
        )

    def test_entry_with_non_string_name(self) -> None:
        self.assert_single_error(
            ("images[0]", "'name'", "7"),
            images_json='[{"name": 7}]',
            tag_method="latest",
        )

    def test_tag_not_string(self) -> None:
        self.assert_single_error(
            ("images[0]", "'tag'", "1.5"),
            images_json='[{"name": "a", "tag": 1.5}]',
            tag_method="latest",
        )

    def test_null_tag_is_not_string(self) -> None:
        self.assert_single_error(
            ("images[0]", "'tag'", "null"),
            images_json='[{"name": "a", "tag": null}]',
            tag_method="latest",
        )

    def test_duplicate_names(self) -> None:
        self.assert_single_error(
            ("images[1]", "duplicate", '"a"'),
            images_json='[{"name": "a"}, {"name": "a"}]',
            tag_method="latest",
        )

    def test_unknown_method_names_accepted_values(self) -> None:
        self.assert_single_error(
            ("tag_method", '"newest"', "'latest', 'stream', 'yaml-file'"),
            images_json=API,
            tag_method="newest",
        )

    def test_git_describe_is_not_supported(self) -> None:
        self.assert_single_error(
            ("tag_method", '"git-describe"', "not supported", "'yaml-file'"),
            images_json=API,
            tag_method="git-describe",
        )

    def test_stream_method_without_stream(self) -> None:
        self.assert_single_error(
            ("stream", "must be set", '""'), images_json=API, tag_method="stream"
        )

    def test_bad_version(self) -> None:
        for version in ("1.4", "v1.4.0", "1.4.0-rc1", "1.4.0\n1", "\u0661.4.0"):
            with self.subTest(version=version):
                errors = fail(images_json=API, version=version, timestamp=STAMP)
                self.assertTrue(any(e.startswith("version:") for e in errors), errors)

    def test_bad_timestamp(self) -> None:
        for stamp in ("2026-11-28", "20261128T120000", "20261128t120000z"):
            with self.subTest(timestamp=stamp):
                self.assert_single_error(
                    ("timestamp", stamp),
                    images_json=API,
                    version="1.4.0",
                    timestamp=stamp,
                )

    def test_invalid_stream_tag(self) -> None:
        for stream in ("feature/x", "-lead", "a" * 129, "has space"):
            with self.subTest(stream=stream):
                self.assert_single_error(
                    ("stream", "not a valid Docker tag", stream),
                    images_json=API,
                    tag_method="stream",
                    stream=stream,
                )

    def test_longest_valid_tag_passes(self) -> None:
        result = ok(images_json=API, tag_method="stream", stream="_" + "a" * 127)
        self.assertEqual(len(result.images[0].tags[0]), 128)

    def test_invalid_yaml_file_tag(self) -> None:
        self.assert_single_error(
            ("images", '"api"', '"v1/2"', "not a valid Docker tag"),
            images_json='[{"name": "api", "tag": "v1/2"}]',
            tag_method="yaml-file",
        )

    def test_version_giving_too_long_tag(self) -> None:
        version = "1" * 120 + ".0.0"
        errors = fail(images_json=API, version=version, timestamp=STAMP)
        self.assertTrue(errors)
        self.assertTrue(all(e.startswith("version: gives") for e in errors), errors)

    def test_too_long_version_tags_reported_with_bad_timestamp(self) -> None:
        version = "1" * 120 + ".0.0"
        errors = fail(images_json=API, version=version, timestamp="now")
        joined = "\n".join(errors)
        self.assertIn("timestamp:", joined)
        self.assertIn(f"{version}-SNAPSHOT-latest", joined)
        self.assertIn(f"{'1' * 120}.0-STAGING-latest", joined)
        self.assertEqual(len(errors), 3, errors)


class AllProblemsTest(unittest.TestCase):
    """Rule 7: every problem is reported together."""

    def test_every_problem_is_reported(self) -> None:
        images = json.dumps([{"name": "a"}, {"name": "a"}, {"tag": 3}])
        errors = fail(
            images_json=images,
            tag_method="stream",
            version="1.4",
            timestamp="now",
        )
        joined = "\n".join(errors)
        for needle in (
            "images[1]: duplicate",
            "images[2]: 'name'",
            "images[2]: 'tag'",
            "stream:",
            "version:",
            "timestamp:",
        ):
            self.assertIn(needle, joined)
        self.assertEqual(len(errors), 6, errors)

    def test_tag_problems_are_reported_with_input_problems(self) -> None:
        images = json.dumps([{"name": "api", "tag": "bad tag"}])
        errors = fail(
            images_json=images, tag_method="yaml-file", version="1.4", timestamp=STAMP
        )
        joined = "\n".join(errors)
        self.assertIn("version:", joined)
        self.assertIn("not a valid Docker tag", joined)

    def test_tag_of_duplicate_entry_is_checked(self) -> None:
        images = json.dumps(
            [{"name": "api", "tag": "ok"}, {"name": "api", "tag": "bad tag"}]
        )
        errors = fail(images_json=images, tag_method="yaml-file")
        self.assertEqual(len(errors), 2, errors)
        self.assertIn('images[1]: duplicate image name: "api"', errors[0])
        self.assertIn("images[1]", errors[1])
        self.assertIn('"bad tag"', errors[1])

    def test_tag_of_unnamed_entry_is_checked(self) -> None:
        images = json.dumps([{"tag": "bad tag"}, {"name": 7}])
        errors = fail(images_json=images, tag_method="yaml-file")
        joined = "\n".join(errors)
        self.assertIn("images[0]: 'name'", joined)
        self.assertIn(
            'tag of image images[0] is not a valid Docker tag: "bad tag"', joined
        )
        self.assertIn("these images have no tags: images[1]", joined)
        self.assertEqual(len(errors), 4, errors)

    def test_unpaired_surrogate_is_escaped_in_messages(self) -> None:
        images = '[{"name": "\\ud800"}, {"name": "\\ud800", "tag": 1}]'
        errors = fail(images_json=images, tag_method="latest")
        self.assertEqual(len(errors), 2, errors)
        for error in errors:
            error.encode("utf-8")
        self.assertIn('duplicate image name: "\\ud800"', errors[0])

    def test_large_integer_in_ignored_field_is_accepted(self) -> None:
        images = '[{"name": "api", "size": ' + "9" * 5000 + "}]"
        result = ok(images_json=images, tag_method="latest")
        self.assertEqual(tags_of(result), [("api", ["latest"])])

    def test_large_integer_does_not_hide_other_problems(self) -> None:
        images = '[{"name": "api", "size": -' + "9" * 5000 + "}]"
        errors = fail(images_json=images, tag_method="newest")
        self.assertEqual(len(errors), 1, errors)
        self.assertIn('tag_method: "newest"', errors[0])

    def test_large_integer_name_and_tag_are_not_strings(self) -> None:
        large = "9" * 5000
        images = f'[{{"name": {large}, "tag": {large}}}, ["x", {large}]]'
        errors = fail(images_json=images, tag_method="yaml-file")
        joined = "\n".join(errors)
        self.assertIn("images[0]: 'name' is not a non-empty string: <integer", joined)
        self.assertIn("images[0]: 'tag' is not a string: <integer of 5000", joined)
        self.assertIn('images[1]: not a JSON object: ["x", "<integer of 5000', joined)
        self.assertNotIn(large, joined)

    def test_numeric_tag_under_yaml_file_is_not_a_string(self) -> None:
        errors = fail(images_json='[{"name": "api", "tag": 7}]', tag_method="yaml-file")
        self.assertIn("images[0]: 'tag' is not a string: 7", "\n".join(errors))

    def test_deeply_nested_images_fail_cleanly(self) -> None:
        depth = 100_000
        errors = fail(images_json="[" * depth + "]" * depth, tag_method="latest")
        self.assertEqual(len(errors), 1, errors)
        self.assertTrue(errors[0].startswith("images"), errors[0])

    def test_tags_of_valid_entries_are_checked_beside_bad_entries(self) -> None:
        images = json.dumps([{"name": "api", "tag": "bad tag"}, {"tag": "1.0.0"}])
        errors = fail(images_json=images, tag_method="yaml-file")
        joined = "\n".join(errors)
        self.assertIn("images[1]: 'name'", joined)
        self.assertIn('"bad tag"', joined)


if __name__ == "__main__":
    unittest.main()
