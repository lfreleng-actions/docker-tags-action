# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Replay the fuzz seeds, and show each fuzz oracle rejecting a wrong answer.

Runs without Atheris: the harnesses import it only when they fuzz.
"""

from __future__ import annotations

import inspect
import json
import sys
import unittest
from collections.abc import Callable
from dataclasses import replace
from typing import Any
from unittest import mock

from fuzz import fuzz_output_encoding as output_harness
from fuzz import fuzz_tag_rules as tag_harness
from fuzz.fuzz_tag_rules import ContractViolation
from scripts.run_action import markdown_cell, summary_markdown
from scripts.tag_rules import Failure, ImageTags, Result

STAMP = "20261128T120000Z"
LATEST = ("latest", "", "1.4.0", STAMP, '[{"name": "api"}, {"name": "web"}]')
YAML = ("yaml-file", "", "1.4.0", STAMP, '[{"name": "a"}, {"name": "b", "tag": "x"}]')
INVALID = ("latest", "", "1.4", STAMP, '[{"name": "api"}]')
LF = ("1.4.0-SNAPSHOT-latest", "1.4-STAGING-latest", f"1.4.0-{STAMP}")
GOOD = Result(
    images=(
        ImageTags(name="api", tags=("latest", *LF)),
        ImageTags(name="web", tags=("latest", *LF)),
    ),
    common_tags=("latest", *LF),
    timestamp=STAMP,
)


class SeedReplayTest(unittest.TestCase):
    """Every seed holds under each harness's checks."""

    def test_tag_rule_seeds(self) -> None:
        for data in tag_harness.SEEDS:
            with self.subTest(seed=data[:80]):
                tag_harness.check_input(data)

    def test_output_encoding_seeds(self) -> None:
        for data in output_harness.SEEDS:
            with self.subTest(seed=data[:80]):
                output_harness.check_input(data)

    def test_seeds_reach_both_verdicts(self) -> None:
        verdicts: set[bool] = set()
        for data in tag_harness.SEEDS:
            try:
                expected = tag_harness.expected_outcome(tag_harness.split_fields(data))
            except tag_harness.DecodingLimit:
                continue
            verdicts.add(expected is None)
        self.assertEqual(verdicts, {True, False})

    def test_split_fields_keeps_nul_in_images(self) -> None:
        self.assertEqual(
            tag_harness.split_fields(b"a\x00b\x00c\x00d\x00[\x00]"),
            ("a", "b", "c", "d", "[\x00]"),
        )
        self.assertEqual(tag_harness.split_fields(b"\xff"), ("\udcff", "", "", "", ""))


class TagRulesOracleTest(unittest.TestCase):
    """``check_outcome`` rejects every deliberately wrong outcome."""

    def assert_rejects(
        self, fields: tuple[str, str, str, str, str], outcome: Result | Failure
    ) -> None:
        with self.assertRaises(ContractViolation):
            tag_harness.check_outcome(fields, outcome)

    def test_accepts_the_right_answer(self) -> None:
        tag_harness.check_outcome(LATEST, GOOD)

    def test_rejects_failure_for_valid_input(self) -> None:
        self.assert_rejects(LATEST, Failure(errors=("wrong",)))

    def test_rejects_result_for_invalid_input(self) -> None:
        self.assert_rejects(INVALID, GOOD)

    def test_rejects_failure_without_errors(self) -> None:
        self.assert_rejects(INVALID, Failure(errors=()))

    def test_rejects_error_that_is_not_utf8(self) -> None:
        self.assert_rejects(INVALID, Failure(errors=("version: \ud800",)))

    def test_rejects_dropped_image(self) -> None:
        self.assert_rejects(LATEST, replace(GOOD, images=GOOD.images[:1]))

    def test_rejects_reordered_images(self) -> None:
        self.assert_rejects(LATEST, replace(GOOD, images=GOOD.images[::-1]))

    def test_rejects_repeated_image(self) -> None:
        self.assert_rejects(LATEST, replace(GOOD, images=GOOD.images[:1] * 2))

    def test_rejects_repeated_tag(self) -> None:
        api = ImageTags(name="api", tags=("latest", "latest", *LF))
        self.assert_rejects(LATEST, replace(GOOD, images=(api, GOOD.images[1])))

    def test_rejects_reordered_tags(self) -> None:
        api = ImageTags(name="api", tags=(*LF, "latest"))
        self.assert_rejects(LATEST, replace(GOOD, images=(api, GOOD.images[1])))

    def test_rejects_invalid_tag(self) -> None:
        api = ImageTags(name="api", tags=("-latest", *LF))
        self.assert_rejects(LATEST, replace(GOOD, images=(api, GOOD.images[1])))

    def test_rejects_wrong_common_tags(self) -> None:
        self.assert_rejects(LATEST, replace(GOOD, common_tags=LF))

    def test_rejects_wrong_timestamp(self) -> None:
        self.assert_rejects(LATEST, replace(GOOD, timestamp="20261128T120001Z"))

    def test_rejects_malformed_timestamp(self) -> None:
        self.assert_rejects(LATEST, replace(GOOD, timestamp="2026-11-28"))

    def test_rejects_wrong_notice_count(self) -> None:
        good = Result(
            images=(ImageTags("a", LF), ImageTags("b", ("x", *LF))),
            common_tags=LF,
            timestamp=STAMP,
            notices=("Image a has no tag",),
        )
        tag_harness.check_outcome(YAML, good)
        self.assert_rejects(YAML, replace(good, notices=()))
        self.assert_rejects(YAML, replace(good, notices=("Image \ud800",)))


class OutputOracleTest(unittest.TestCase):
    """Each output oracle rejects a deliberately wrong rendering."""

    def test_escape_rejections(self) -> None:
        output_harness.check_escaped("a%\r\nb", "a%25%0D%0Ab")
        for text, wrong in [
            ("a\nb", "a\nb"),
            ("a\rb", "a\rb"),
            ("%0A", "%0A"),
            ("a\nb", "a%0Db"),
            ("ab", "a"),
        ]:
            with self.subTest(text=text, wrong=wrong):
                with self.assertRaises(ContractViolation):
                    output_harness.check_escaped(text, wrong)

    def test_cell_rejections(self) -> None:
        output_harness.check_cell(" a ", "`  a  `")
        for text, wrong in [
            ("x|y", "`x|y`"),
            ("a\nb", "`a\nb`"),
            ("a`b", "`a`b`"),
            ("a``b", "`` a``b ``"),
            (" a ", "` a `"),
            ("ab", "`a`"),
            ("ab", "ab"),
            ("a\ud800", "`a\ud800`"),
            ("a\\|b", "`a\\|b`"),
            ("`a", "```a``"),
            ("a\x00b", "`ab`"),
            ("a\x00b", "`a b`"),
            ("a\x00b", "`a\\u0000b`"),
            (" \x00 ", "` \x00 `"),
        ]:
            with self.subTest(text=text, wrong=wrong):
                with self.assertRaises(ContractViolation):
                    output_harness.check_cell(text, wrong)

    def test_cell_reads_nul_as_replacement_character(self) -> None:
        self.assertEqual(
            output_harness.read_code_span("`a\x00b`", in_table=True), "a\ufffdb"
        )
        output_harness.check_cell("a\x00b", "`a\x00b`")
        output_harness.check_cell(" \x00 ", "`  \x00  `")

    def test_summary_rejections(self) -> None:
        right = summary_markdown(GOOD)
        output_harness.check_summary(GOOD, right)
        api = f"| {markdown_cell('api')} |"
        wrong = [
            right.replace(f"{api} ", "| `web` ", 1),
            right.replace("| `web` |", "| `web` |\n| `web` |", 1),
            right.replace("| `web` |", "| `w|eb` |", 1),
            right.replace("`latest`<br>", "", 1),
            right.replace("Common tags: `latest`, ", "Common tags: ", 1),
            right.replace(f"Timestamp: `{STAMP}`", "Timestamp: `x`"),
            right.replace("\n", "\r\n"),
            right + "\ud800",
            right.replace("| `web` |", "| `w\x00eb` |", 1),
        ]
        for markdown in wrong:
            with self.subTest(markdown=markdown):
                with self.assertRaises(ContractViolation):
                    output_harness.check_summary(GOOD, markdown)
        empty = replace(GOOD, images=())
        output_harness.check_summary(empty, summary_markdown(empty))
        with self.assertRaises(ContractViolation):
            output_harness.check_summary(
                empty, summary_markdown(empty).replace("(no images)", "`api`")
            )

    def test_error_log_rejections(self) -> None:
        missing = b"::error::" + output_harness.MISSING_OUTPUT.encode()
        expected = (output_harness.MISSING_OUTPUT, "x\ny", "%0A")
        right = missing + b"\n::error::x%0Ay\n::error::%250A\n"
        output_harness.check_error_log(1, right, expected)
        for status, wrong in [
            (0, right),
            (1, right[:-1]),
            (1, missing + b"\n"),
            (1, missing + b"\n::error::x%0Ay\n"),
            (1, right + b"::error::%250A\n"),
            (1, missing + b"\n" + right),
            (1, missing + b"\n::error::%250A\n::error::x%0Ay\n"),
            (1, missing + b"\n::error::x y\n::error::%250A\n"),
            (1, missing + b"\n::error::x%0Ay\n::error::%0A\n"),
            (1, missing + b"\n::error::x\ny\n::error::%250A\n"),
            (1, right + b"x\n"),
            (1, right.replace(b"\n", b"\r\n")),
            (1, right + b"::error::\xed\xa0\x80\n"),
        ]:
            with self.subTest(status=status, wrong=wrong):
                with self.assertRaises(ContractViolation):
                    output_harness.check_error_log(status, wrong, expected)

    def test_error_log_from_run(self) -> None:
        images = json.dumps([{"name": "\ud800\n"}, {"name": "\ud800\n"}])
        fields = ("latest", "", "", "", images)
        status, log, computed = output_harness.run_without_output(fields)
        self.assertEqual(len(computed), 1)
        self.assertIn("duplicate image name", computed[0])
        errors = (output_harness.MISSING_OUTPUT, "images[1]: duplicate image name")
        with self.assertRaises(ContractViolation):
            output_harness.check_error_log(status, log, errors)
        self.assertIn(b"duplicate image name", log)
        output_harness.check_input(tag_harness.seed(*fields))

    def test_error_log_holds_the_clock_fixed(self) -> None:
        version = "1.2." + "3" * 120
        _status, log, _errors = output_harness.run_without_output(
            ("latest", "", version, "", "[]")
        )
        self.assertIn(f"{version}-{tag_harness.FIXED_NOW_TEXT}".encode(), log)


def frame_depth() -> int:
    """Count the Python frames on the caller's stack."""
    depth = 0
    frame = inspect.currentframe()
    while frame is not None:
        depth += 1
        frame = frame.f_back
    return depth


def depth_limited_loads(limit: int) -> Callable[..., Any]:
    """Return ``json.loads``, failing as Python 3.11 does past ``limit``.

    Python 3.11 counts every frame against the recursion limit, so the
    same document decodes or not depending on how deep the call is.
    """
    real_loads = json.loads

    def loads(*args: Any, **kwargs: Any) -> Any:
        if frame_depth() > limit:
            raise RecursionError("maximum recursion depth exceeded")
        return real_loads(*args, **kwargs)

    return loads


NESTED = tag_harness.seed(
    "latest", "", "", "", '[{"name": "a", "x": ' + "[" * 50 + "]" * 50 + "}]"
)


class DecodingBoundaryTest(unittest.TestCase):
    """Call depth alone never turns into a reported violation."""

    def sweep(self, check: Callable[[bytes], None]) -> None:
        start = frame_depth()
        for limit in range(start, start + 40):
            with (
                self.subTest(limit=limit - start),
                mock.patch.object(json, "loads", depth_limited_loads(limit)),
            ):
                check(NESTED)

    def test_tag_rules_across_the_boundary(self) -> None:
        self.sweep(tag_harness.check_input)

    def test_output_encoding_across_the_boundary(self) -> None:
        self.sweep(output_harness.check_input)

    def test_real_decoder_near_its_limit(self) -> None:
        top = sys.getrecursionlimit()
        for depth in range(top - 120, top + 10):
            images = '[{"name": "a", "x": ' + "[" * depth + "]" * depth + "}]"
            data = tag_harness.seed("latest", "", "", "", images)
            with self.subTest(depth=depth):
                tag_harness.check_input(data)
                output_harness.check_input(data)

    def test_undecided_input_still_needs_a_clean_outcome(self) -> None:
        def limited(*_args: object, **_kwargs: object) -> object:
            raise RecursionError("maximum recursion depth exceeded")

        oracle_json = mock.Mock(loads=limited)
        with mock.patch.object(tag_harness, "json", oracle_json):
            with self.assertRaises(tag_harness.DecodingLimit):
                tag_harness.expected_outcome(LATEST)
            tag_harness.check_outcome(LATEST, GOOD)
            tag_harness.check_outcome(LATEST, Failure(errors=("images: deep",)))
            api = ImageTags(name="api", tags=("latest", "latest"))
            wrong_outcomes: list[Result | Failure] = [
                Failure(errors=()),
                Failure(errors=("images: \ud800",)),
                replace(GOOD, images=(api,)),
                replace(GOOD, images=(ImageTags(name="api", tags=("-x",)),)),
                replace(GOOD, common_tags=("-x",)),
                replace(GOOD, timestamp="2026-11-28"),
                replace(GOOD, notices=("\ud800",)),
            ]
            for wrong in wrong_outcomes:
                with self.subTest(wrong=wrong), self.assertRaises(ContractViolation):
                    tag_harness.check_outcome(LATEST, wrong)


if __name__ == "__main__":
    unittest.main()
