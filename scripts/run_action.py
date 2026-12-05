# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Run the action: read inputs, apply the tag rules, write outputs.

Every input arrives as an ``INPUT_*`` environment variable. Nothing is
written to ``$GITHUB_OUTPUT`` until every input has been validated.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import sys
from collections.abc import Mapping
from typing import TextIO

from scripts.tag_rules import Failure, Result, compute, printable, show


def escape_data(text: str) -> str:
    """Escape a workflow command message so it stays on one line."""
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def parse_summary(value: str, errors: list[str]) -> bool:
    """Read the ``summary`` input as a boolean."""
    lowered = value.strip().lower()
    if lowered in ("", "true"):
        return True
    if lowered == "false":
        return False
    errors.append(f"summary: not 'true' or 'false': {show(value)}")
    return False


def tags_json(result: Result) -> str:
    """Render the ``tags_json`` output."""
    return json.dumps(
        [{"name": item.name, "tags": list(item.tags)} for item in result.images]
    )


def fresh_token(prefix: str, text: str) -> str:
    """Return a random token, starting with ``prefix``, absent from ``text``."""
    token = f"{prefix}{secrets.token_hex(16)}"
    while token in text:
        token = f"{prefix}{secrets.token_hex(16)}"
    return token


def output_block(name: str, value: str) -> str:
    """Render one output in the multi-line form with a fresh delimiter."""
    delimiter = fresh_token("ghadelim_", value)
    return f"{name}<<{delimiter}\n{value}\n{delimiter}\n"


def log_outputs(values: Mapping[str, str], stdout: TextIO) -> None:
    """Print the outputs with workflow command processing suspended.

    The values carry image names from the caller, and the runner finds
    some commands anywhere in a line, so they are printed between
    ``stop-commands`` and a fresh, unpredictable resume token.
    """
    lines = [f"{name}: {value}" for name, value in values.items()]
    token = fresh_token("tags_", "\n".join(lines))
    print(f"::stop-commands::{token}", file=stdout)
    for line in lines:
        print(line, file=stdout)
    print(f"::{token}::", file=stdout)


def outputs(result: Result) -> dict[str, str]:
    """Return every output of the action, by name."""
    return {
        "tags_json": tags_json(result),
        "common_tags": json.dumps(list(result.common_tags)),
        "timestamp": result.timestamp,
        "image_count": str(len(result.images)),
    }


def markdown_cell(text: str) -> str:
    """Render text inside a Markdown table cell as a code span."""
    text = printable(text).replace("|", "\\|").replace("\r", " ").replace("\n", " ")
    longest = max((len(run) for run in re.findall("`+", text)), default=0)
    # CommonMark strips one space from each end of a code span's content
    # when both ends have one, unless it is all spaces; pad to keep them.
    padded = text.startswith(" ") and text.endswith(" ") and text.strip(" ") != ""
    if longest or padded:
        fence = "`" * (longest + 1)
        return f"{fence} {text} {fence}"
    return f"`{text}`"


def summary_markdown(result: Result) -> str:
    """Render the step summary: one row per image, then the common tags."""
    lines = ["## Docker tags", "", "| Image | Tags |", "| --- | --- |"]
    for item in result.images:
        tags = "<br>".join(markdown_cell(tag) for tag in item.tags) or "(none)"
        lines.append(f"| {markdown_cell(item.name)} | {tags} |")
    if not result.images:
        lines.append("| (no images) | |")
    common = ", ".join(markdown_cell(tag) for tag in result.common_tags) or "(none)"
    lines += ["", f"Common tags: {common}", "", f"Timestamp: `{result.timestamp}`", ""]
    return "\n".join(lines)


def run(env: Mapping[str, str], stdout: TextIO) -> int:
    """Run the action against ``env``; return the process exit status."""
    errors: list[str] = []
    want_summary = parse_summary(env.get("INPUT_SUMMARY", "true"), errors)
    output_path = env.get("GITHUB_OUTPUT", "")
    if not output_path:
        errors.append("GITHUB_OUTPUT: not set, so there is nowhere to write outputs")

    outcome = compute(
        images_json=env.get("INPUT_IMAGES", ""),
        tag_method=env.get("INPUT_TAG_METHOD", ""),
        stream=env.get("INPUT_STREAM", ""),
        version=env.get("INPUT_VERSION", ""),
        timestamp=env.get("INPUT_TIMESTAMP", ""),
    )
    if isinstance(outcome, Failure):
        errors.extend(outcome.errors)
    if errors or isinstance(outcome, Failure):
        for error in errors:
            print(f"::error::{escape_data(error)}", file=stdout)
        return 1

    for notice in outcome.notices:
        print(f"::notice::{escape_data(notice)}", file=stdout)
    values = outputs(outcome)
    with open(output_path, "a", encoding="utf-8") as handle:
        handle.writelines(output_block(name, value) for name, value in values.items())
    log_outputs(values, stdout)

    summary_path = env.get("GITHUB_STEP_SUMMARY", "")
    if want_summary and summary_path:
        with open(summary_path, "a", encoding="utf-8") as handle:
            handle.write(summary_markdown(outcome))
    return 0


def main() -> int:
    """Entry point used by the action's ``entrypoint.py``."""
    return run(os.environ, sys.stdout)
