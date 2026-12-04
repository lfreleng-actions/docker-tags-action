# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Tests for the action's input and output handling."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from pathlib import Path

from scripts.run_action import output_block, run

STAMP = "20261128T120000Z"


def parse_outputs(text: str) -> dict[str, str]:
    """Parse ``$GITHUB_OUTPUT`` written in the multi-line form."""
    values: dict[str, str] = {}
    lines = iter(text.splitlines())
    for line in lines:
        name, delimiter = line.split("<<", 1)
        body: list[str] = []
        for inner in lines:
            if inner == delimiter:
                break
            body.append(inner)
        values[name] = "\n".join(body)
    return values


class RunTest(unittest.TestCase):
    """Run the action against a fake environment."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.output = Path(self.tmp.name, "output")
        self.summary = Path(self.tmp.name, "summary")
        self.output.touch()
        self.summary.touch()

    def run_action(self, **inputs: str) -> tuple[int, str]:
        env = {f"INPUT_{key.upper()}": value for key, value in inputs.items()}
        env["GITHUB_OUTPUT"] = str(self.output)
        env["GITHUB_STEP_SUMMARY"] = str(self.summary)
        # A strict UTF-8 stream, as on a runner: StringIO accepts text
        # that no real stdout could write.
        raw = io.BytesIO()
        stdout = io.TextIOWrapper(raw, encoding="utf-8", newline="\n")
        status = run(env, stdout)
        stdout.flush()
        return status, raw.getvalue().decode("utf-8")

    def test_writes_every_output(self) -> None:
        status, _ = self.run_action(
            images='[{"name": "api"}]',
            tag_method="latest",
            version="1.4.0",
            timestamp=STAMP,
        )
        self.assertEqual(status, 0)
        values = parse_outputs(self.output.read_text(encoding="utf-8"))
        lf = ["1.4.0-SNAPSHOT-latest", "1.4-STAGING-latest", f"1.4.0-{STAMP}"]
        self.assertEqual(
            json.loads(values["tags_json"]), [{"name": "api", "tags": ["latest", *lf]}]
        )
        self.assertEqual(json.loads(values["common_tags"]), ["latest", *lf])
        self.assertEqual(values["timestamp"], STAMP)
        self.assertEqual(values["image_count"], "1")
        self.assertIn("| `api` |", self.summary.read_text(encoding="utf-8"))

    def test_summary_can_be_turned_off(self) -> None:
        status, _ = self.run_action(images="[]", tag_method="latest", summary="false")
        self.assertEqual(status, 0)
        self.assertEqual(self.summary.read_text(encoding="utf-8"), "")

    def test_failure_writes_no_output_and_reports_every_error(self) -> None:
        status, stdout = self.run_action(
            images="[", tag_method="git-describe", summary="maybe"
        )
        self.assertEqual(status, 1)
        self.assertEqual(self.output.read_text(encoding="utf-8"), "")
        self.assertEqual(stdout.count("::error::"), 3, stdout)

    def test_notice_for_image_without_tag(self) -> None:
        status, stdout = self.run_action(
            images='[{"name": "api"}]',
            tag_method="yaml-file",
            version="1.4.0",
            timestamp=STAMP,
        )
        self.assertEqual(status, 0)
        self.assertIn('::notice::Image "api"', stdout)

    def test_error_message_cannot_inject_a_command(self) -> None:
        status, stdout = self.run_action(
            images="[]", tag_method="x\n::notice::injected"
        )
        self.assertEqual(status, 1)
        self.assertNotIn("\n::notice::", stdout)

    def test_logged_outputs_cannot_inject_a_command(self) -> None:
        status, stdout = self.run_action(
            images='[{"name": "::error::injected"}, {"name": "##[error]injected"}]',
            tag_method="latest",
        )
        self.assertEqual(status, 0)
        lines = stdout.splitlines()
        stop = next(i for i, line in enumerate(lines) if "injected" in line) - 1
        self.assertTrue(lines[stop].startswith("::stop-commands::"), stdout)
        token = lines[stop].removeprefix("::stop-commands::")
        self.assertEqual(len(token), len("tags_") + 32)
        resume = lines.index(f"::{token}::")
        self.assertTrue(
            all(
                stop < i < resume for i, line in enumerate(lines) if "injected" in line
            ),
            stdout,
        )
        self.assertNotIn(token, "\n".join(lines[stop + 1 : resume]))

    def test_summary_quotes_backtick_runs(self) -> None:
        status, _ = self.run_action(images='[{"name": "a``b`"}]', tag_method="latest")
        self.assertEqual(status, 0)
        self.assertIn("| ``` a``b` ``` |", self.summary.read_text(encoding="utf-8"))

    @unittest.expectedFailure
    def test_summary_keeps_spaces_around_name(self) -> None:
        # CommonMark strips one space from each end of a code span's
        # content when both ends have one, so `` ` a ` `` shows "a".
        status, _ = self.run_action(images='[{"name": " a "}]', tag_method="latest")
        self.assertEqual(status, 0)
        self.assertIn("| `  a  ` |", self.summary.read_text(encoding="utf-8"))

    def test_unpaired_surrogate_in_name(self) -> None:
        status, _ = self.run_action(
            images='[{"name": "\\ud800"}]', tag_method="latest", timestamp=STAMP
        )
        self.assertEqual(status, 0)
        values = parse_outputs(self.output.read_text(encoding="utf-8"))
        self.assertEqual(
            json.loads(values["tags_json"]), [{"name": "\ud800", "tags": ["latest"]}]
        )
        self.assertIn("| `\\ud800` |", self.summary.read_text(encoding="utf-8"))

    def test_unpaired_surrogate_in_diagnostics(self) -> None:
        status, stdout = self.run_action(
            images='[{"name": "\\udc80"}, {"name": "\\udc80"}]', tag_method="latest"
        )
        self.assertEqual(status, 1)
        self.assertIn('duplicate image name: "\\udc80"', stdout)

    def test_undecodable_input_in_diagnostics(self) -> None:
        # The OS decodes invalid UTF-8 in the environment as surrogates.
        status, stdout = self.run_action(images="\udcff", tag_method="latest")
        self.assertEqual(status, 1)
        self.assertIn('"\\udcff"', stdout)

    def test_unpaired_surrogate_in_notice(self) -> None:
        status, stdout = self.run_action(
            images='[{"name": "\\ud800"}]',
            tag_method="yaml-file",
            version="1.4.0",
            timestamp=STAMP,
        )
        self.assertEqual(status, 0)
        self.assertIn('::notice::Image "\\ud800"', stdout)

    def test_delimiter_is_absent_from_value(self) -> None:
        name, rest = output_block("out", "ghadelim_").split("<<", 1)
        delimiter = rest.split("\n", 1)[0]
        self.assertEqual(name, "out")
        self.assertNotEqual(delimiter, "ghadelim_")
        self.assertTrue(rest.endswith(f"\n{delimiter}\n"))


if __name__ == "__main__":
    unittest.main()
