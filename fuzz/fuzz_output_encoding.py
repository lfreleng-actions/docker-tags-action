# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Fuzz harness: workflow command and step summary encoding.

Contracts under test, from ``scripts.run_action``:

- ``escape_data``: "Escape a workflow command message so it stays on
  one line". The output holds no CR or LF, and the runner's decoding
  (``%0D``, then ``%0A``, then ``%25``) restores the input.
- ``markdown_cell``: "Render text inside a Markdown table cell as a
  code span". The output is one line, every ``|`` in it is escaped, its
  fence is longer than any backtick run inside, and the code span's
  content, read back the way CommonMark and GFM tables read it, is the
  text, with CR and LF shown as spaces, NUL as U+FFFD (CommonMark
  replaces it before parsing) and lone surrogates escaped.
  The text is never empty in production (names and tags are
  non-empty), so the harness feeds it non-empty text alone.
- ``summary_markdown``: "Render the step summary: one row per image,
  then the common tags". Checked on a ``Result`` from ``compute``.
- ``run``, on failure: every error is written as one ``::error::``
  workflow command line on a strict UTF-8 stream. ``GITHUB_OUTPUT`` is
  left unset, so no file is written and the run always fails. The
  decoded messages must be exactly ``run``'s own ``GITHUB_OUTPUT``
  error, then every error ``compute`` returns, in order and each once.
  ``compute``'s errors are the tag rules harness's subject; here they
  fix which lines the log must carry. The harness takes them from the
  one ``compute`` call ``run`` makes, not from a call of its own: near
  the JSON decoder's recursion limit the outcome can depend on how deep
  the call stack is. ``run`` reads the clock through ``compute``, so
  the harness holds that call at ``FIXED_NOW``.

``fresh_token``, ``output_block`` and ``log_outputs`` draw from
``secrets``, so they are left out.

The whole input, as text, feeds ``escape_data`` and ``markdown_cell``;
split as in ``fuzz_tag_rules`` it feeds ``compute`` and ``run``. Run
from the repository root::

    python fuzz/fuzz_output_encoding.py [libFuzzer options] [corpus dir ...]
    python fuzz/fuzz_output_encoding.py <input file> [...]
"""

from __future__ import annotations

import io
import re
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Protocol, cast
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fuzz.fuzz_tag_rules import (  # noqa: E402
    FIXED_NOW,
    ContractViolation,
    decode_field,
    seed,
    split_fields,
)
from scripts import run_action  # noqa: E402
from scripts.run_action import (  # noqa: E402
    escape_data,
    markdown_cell,
    run,
    summary_markdown,
)
from scripts.tag_rules import Failure, Result, compute  # noqa: E402

BACKTICK_RUN = re.compile("`+")
MISSING_OUTPUT = "GITHUB_OUTPUT: not set, so there is nowhere to write outputs"
HEADER = ["## Docker tags", "", "| Image | Tags |", "| --- | --- |"]


def check_escaped(text: str, escaped: str) -> None:
    """Require ``escaped`` to be one line that decodes back to ``text``."""
    if "\r" in escaped or "\n" in escaped:
        raise ContractViolation(f"escaped message spans lines: {escaped!r}")
    restored = escaped.replace("%0D", "\r").replace("%0A", "\n").replace("%25", "%")
    if restored != text:
        raise ContractViolation(f"{escaped!r} decodes to {restored!r}, not {text!r}")


def displayed(text: str) -> str:
    """The text a cell for ``text`` must show.

    CR and LF become spaces; NUL shows as U+FFFD, since CommonMark
    replaces it (spec section 2.3, "Insecure characters"); and a lone
    surrogate shows as its ``\\uXXXX`` escape, since no UTF-8 writer
    accepts it.
    """
    shown: list[str] = []
    for char in text:
        code = ord(char)
        if 0xD800 <= code <= 0xDFFF:
            shown.append(f"\\u{code:04x}")
        elif char in "\r\n":
            shown.append(" ")
        elif char == "\x00":
            shown.append("\ufffd")
        else:
            shown.append(char)
    return "".join(shown)


def read_code_span(cell: str, *, in_table: bool) -> str:
    """Return the content CommonMark reads from ``cell``, one code span.

    CommonMark replaces every NUL with U+FFFD before parsing. In a GFM
    table a ``\\|`` is a literal ``|``, even in a code span.
    """
    if "\r" in cell or "\n" in cell:
        raise ContractViolation(f"cell spans lines: {cell!r}")
    for index, char in enumerate(cell):
        if char == "|" and (index == 0 or cell[index - 1] != "\\"):
            raise ContractViolation(f"unescaped '|' in cell: {cell!r}")
    try:
        cell.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ContractViolation(f"cell is not UTF-8: {cell!r}") from exc
    cell = cell.replace("\x00", "\ufffd")
    opening = len(cell) - len(cell.lstrip("`"))
    closing = len(cell) - len(cell.rstrip("`"))
    if opening == 0 or opening != closing or 2 * opening >= len(cell):
        raise ContractViolation(f"cell is not one code span: {cell!r}")
    content = cell[opening:-closing]
    longest = max((len(run) for run in BACKTICK_RUN.findall(content)), default=0)
    if longest >= opening:
        raise ContractViolation(f"fence no longer than a run inside: {cell!r}")
    if content.startswith(" ") and content.endswith(" ") and content.strip(" "):
        content = content[1:-1]
    return content.replace("\\|", "|") if in_table else content


def check_cell(text: str, cell: str) -> None:
    """Require ``cell`` to be a code span that shows ``text``."""
    shown = read_code_span(cell, in_table=True)
    if shown != displayed(text):
        raise ContractViolation(f"cell {cell!r} shows {shown!r} for {text!r}")


def split_row(row: str) -> list[str]:
    """Split a GFM table row on its unescaped pipes; trim each cell."""
    if not row.startswith("| ") or not row.endswith(" |"):
        raise ContractViolation(f"not a table row: {row!r}")
    cells: list[str] = []
    start = 0
    for index, char in enumerate(row):
        if char == "|" and (index == 0 or row[index - 1] != "\\"):
            cells.append(row[start:index])
            start = index + 1
    cells.append(row[start:])
    if cells[0] or cells[-1]:
        raise ContractViolation(f"text outside the row's cells: {row!r}")
    return [cell.strip(" ") for cell in cells[1:-1]]


def read_cells(text: str, separator: str, *, in_table: bool) -> list[str]:
    """Read a ``separator``-joined list of code spans, or ``(none)``."""
    if text == "(none)":
        return []
    return [read_code_span(cell, in_table=in_table) for cell in text.split(separator)]


def check_summary(result: Result, markdown: str) -> None:
    """Require one table row per image, then the common tags."""
    try:
        markdown.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ContractViolation(f"summary is not UTF-8: {markdown!r}") from exc
    if "\r" in markdown:
        raise ContractViolation(f"summary holds a CR: {markdown!r}")
    lines = markdown.split("\n")
    rows = max(len(result.images), 1)
    if len(lines) != len(HEADER) + rows + 5 or lines[: len(HEADER)] != HEADER:
        raise ContractViolation(f"summary is not one row per image: {markdown!r}")
    body = lines[len(HEADER) : len(HEADER) + rows]
    if not result.images and body != ["| (no images) | |"]:
        raise ContractViolation(f"empty summary row: {body!r}")
    for item, row in zip(result.images, body, strict=False):
        cells = split_row(row)
        if len(cells) != 2:
            raise ContractViolation(f"row is not two cells: {row!r}")
        name = read_code_span(cells[0], in_table=True)
        if name != displayed(item.name):
            raise ContractViolation(f"row {row!r} names {name!r}, not {item.name!r}")
        tags = read_cells(cells[1], "<br>", in_table=True)
        if tags != [displayed(tag) for tag in item.tags]:
            raise ContractViolation(f"row {row!r} shows {tags!r}, not {item.tags!r}")
    tail = lines[len(HEADER) + rows :]
    prefix = "Common tags: "
    if (
        tail[0] != ""
        or not tail[1].startswith(prefix)
        or tail[2:]
        != [
            "",
            f"Timestamp: `{result.timestamp}`",
            "",
        ]
    ):
        raise ContractViolation(f"summary footer is malformed: {tail!r}")
    common = read_cells(tail[1][len(prefix) :], ", ", in_table=False)
    if common != list(result.common_tags):
        raise ContractViolation(f"common tags {common!r}, not {result.common_tags!r}")


def check_error_log(status: int, output: bytes, expected: tuple[str, ...]) -> None:
    """Require a failed run's log to be one ``::error::`` line per error.

    Each line, decoded as the runner decodes it, must give the next
    message of ``expected``: no message dropped, repeated, reordered or
    changed, and no other line.
    """
    if status != 1:
        raise ContractViolation(f"run without GITHUB_OUTPUT exited {status}")
    try:
        text = output.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ContractViolation(f"log is not UTF-8: {output!r}") from exc
    if "\r" in text or not text.endswith("\n"):
        raise ContractViolation(f"log is not whole LF-ended lines: {text!r}")
    messages: list[str] = []
    for line in text[:-1].split("\n"):
        if not line.startswith("::error::"):
            raise ContractViolation(f"log line is not an error command: {line!r}")
        escaped = line[len("::error::") :]
        messages.append(
            escaped.replace("%0D", "\r").replace("%0A", "\n").replace("%25", "%")
        )
    if messages != list(expected):
        raise ContractViolation(f"log gives {messages!r}, not {list(expected)!r}")


def run_without_output(
    fields: tuple[str, str, str, str, str],
) -> tuple[int, bytes, tuple[str, ...]]:
    """Run the action with no ``GITHUB_OUTPUT``; capture strict UTF-8.

    Return the exit status, the log, and the errors of the ``compute``
    call ``run`` made. That call is held at ``FIXED_NOW`` so the log
    depends on the input alone.
    """
    outcomes: list[Result | Failure] = []

    def compute_at_fixed_now(
        *,
        images_json: str,
        tag_method: str = "",
        stream: str = "",
        version: str = "",
        timestamp: str = "",
        now: object = None,
    ) -> Result | Failure:
        outcome = compute(
            images_json=images_json,
            tag_method=tag_method,
            stream=stream,
            version=version,
            timestamp=timestamp,
            now=FIXED_NOW,
        )
        outcomes.append(outcome)
        return outcome

    env = {
        "INPUT_TAG_METHOD": fields[0],
        "INPUT_STREAM": fields[1],
        "INPUT_VERSION": fields[2],
        "INPUT_TIMESTAMP": fields[3],
        "INPUT_IMAGES": fields[4],
    }
    raw = io.BytesIO()
    stdout = io.TextIOWrapper(raw, encoding="utf-8", errors="strict", newline="\n")
    with mock.patch.object(run_action, "compute", compute_at_fixed_now):
        status = run(env, stdout)
    stdout.flush()
    if len(outcomes) != 1:
        raise ContractViolation(f"run called compute {len(outcomes)} times")
    errors = outcomes[0].errors if isinstance(outcomes[0], Failure) else ()
    return status, raw.getvalue(), errors


def check_input(data: bytes) -> None:
    """Run every encoder on one fuzz input and check each output."""
    text = decode_field(data)
    check_escaped(text, escape_data(text))
    if text:
        check_cell(text, markdown_cell(text))
    fields = split_fields(data)
    outcome = compute(
        images_json=fields[4],
        tag_method=fields[0],
        stream=fields[1],
        version=fields[2],
        timestamp=fields[3],
        now=FIXED_NOW,
    )
    if isinstance(outcome, Result):
        check_summary(outcome, summary_markdown(outcome))
    status, log, errors = run_without_output(fields)
    check_error_log(status, log, (MISSING_OUTPUT, *errors))


SEEDS: tuple[bytes, ...] = (
    b" a ",
    b"a",
    b" ",
    b"\r\n",
    b"%0A%25%0D%",
    b"x|y\\|z\\",
    b"`a``b```c`",
    b"`" * 300,
    b"\xed\xa0\x80\xff",
    b"a\x00b",
    b" \x00 ",
    seed("latest", "", "1.4.0", "20261128T120000Z", '[{"name": "api"}]'),
    seed("latest", "", "", "", '[{"name": " a "}, {"name": " b"}, {"name": "c "}]'),
    seed("latest", "", "", "", '[{"name": "x|y"}, {"name": "`b`"}, {"name": "<br>"}]'),
    seed("latest", "", "", "", '[{"name": "\\r\\n%"}, {"name": "\\ud800\\udfff"}]'),
    seed("latest", "", "", "", '[{"name": "' + "`" * 200 + '"}]'),
    seed("latest", "", "", "", '[{"name": "a\\u0000b"}, {"name": " \\u0000 "}]'),
    seed("latest", "", "", "", "[]"),
    seed(
        "yaml-file",
        "",
        "",
        "",
        '[{"name": "a", "tag": "0.1.0"}, {"name": "b", "tag": "x"}]',
    ),
    seed("latest", "", "1.2." + "3" * 120, "", '[{"name": "a"}]'),
    seed("yaml-file", "", "1.0.0", "", '[{"name": "\\ud800"}]'),
    seed("yaml-file", "", "", "", '[{"name": "\\ud800"}, {"name": "b"}]'),
    seed("stream", "\ud800", "\n1", "%", '[{"name": "a\\nb"}]'),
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
        seed_dir = Path(tempfile.mkdtemp(prefix="fuzz_output_encoding_seeds_"))
        for index, data in enumerate(SEEDS):
            (seed_dir / f"seed-{index:03d}").write_bytes(data)
        args.append(str(seed_dir))
    atheris_api = cast(AtherisAPI, atheris)
    atheris_api.instrument_all()
    atheris_api.Setup(args, fuzz_one)
    atheris_api.Fuzz()


if __name__ == "__main__":
    main()
