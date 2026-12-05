<!--
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2025 The Linux Foundation
-->

# 🏷️ Docker Tags

<!-- prettier-ignore-start -->
<!-- markdownlint-disable-next-line MD013 -->
[![Linux Foundation](https://img.shields.io/badge/Linux-Foundation-blue)](https://linuxfoundation.org/) [![Source Code](https://img.shields.io/badge/GitHub-100000?logo=github&logoColor=white&color=blue)](https://github.com/lfreleng-actions/docker-tags-action) [![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0) [![pre-commit.ci status badge]][pre-commit.ci results page] [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/lfreleng-actions/docker-tags-action/badge)](https://scorecard.dev/viewer/?uri=github.com/lfreleng-actions/docker-tags-action)
<!-- prettier-ignore-end -->

Computes the tags to publish for each container image in a build.

The action answers one question: which tags does each container image in
this build get published under? It takes the images a build produced, a
tag method and a version, and returns the tag list per image. The tag
rules live here, in one tested place, so every workflow that publishes
images applies the same ones.

## docker-tags-action

The action computes and validates, and nothing else. It does not:

- build, tag or push an image;
- read the repository's files, including `container-tag.yaml`;
- run `git` (so it does not support `git-describe`) or `docker`;
- use the network.

To take tags from `container-tag.yaml` files, run
`docker-build-matrix-action` with `tag_files: true` and pass its
`images_json` output as `images`: it reads and validates those files and
emits each value as the image's `tag`.

## Usage Example

<!-- markdownlint-disable MD013 MD046 -->

```yaml
steps:
  - name: "Compute Docker tags"
    id: docker-tags
    # yamllint disable-line rule:line-length
    uses: lfreleng-actions/docker-tags-action@<commit SHA>  # <release tag>
    with:
      images: ${{ steps.matrix.outputs.images_json }}
      tag_method: "yaml-file"
      version: "1.4.0"
```

<!-- markdownlint-enable MD013 MD046 -->

The action logs its outputs itself, with workflow-command processing
suspended, so the caller needs no step to show them. Image names come
from the caller's input and may hold text such as `::error::`. A step
that prints a name or a tag must suspend command processing around it
too (`::stop-commands::` with a fresh, unpredictable token), or the
runner will act on that text as a workflow command.

Pin to the commit SHA of a published release, with its tag in a
comment; never to a branch, or to an annotated tag object's SHA. A new
action has no release until its first tag, which Release Drafter
numbers `v0.0.1`; pin to that release once it exists.

## Inputs

<!-- markdownlint-disable MD013 -->

| Name       | Required | Default | Description                                                                                                                    |
| ---------- | -------- | ------- | ------------------------------------------------------------------------------------------------------------------------------ |
| images     | True     |         | JSON array of objects. Each has a `name` (non-empty string) and may have a `tag` (string); the action ignores every other key. |
| tag_method | False    | `''`    | `''` (no method), `latest`, `stream` or `yaml-file`.                                                                           |
| stream     | False    | `''`    | The stream name. Required when `tag_method` is `stream`; not read otherwise.                                                   |
| version    | False    | `''`    | A version of the form `X.Y.Z`. When set, each image gets the LF tag set.                                                       |
| timestamp  | False    | `''`    | The timestamp for the third LF tag, `YYYYMMDDTHHMMSSZ`. Empty means the current time in UTC.                                   |
| summary    | False    | `true`  | Write a table of images and tags to the step summary.                                                                          |

<!-- markdownlint-enable MD013 -->

The `images` input takes the shape of the `images_json` output of
`docker-build-matrix-action` run with `tag_files: true`, where `tag`
holds the value from the image's `container-tag.yaml` and is empty for
an image with no such file.

## Outputs

<!-- markdownlint-disable MD013 -->

| Name        | Description                                                                                                    |
| ----------- | -------------------------------------------------------------------------------------------------------------- |
| tags_json   | JSON array with one object per image, in input order: `{"name": "<name>", "tags": ["<tag>", ...]}`.            |
| common_tags | JSON array of the tags every image receives, whatever its name: the `latest` or `stream` tag, then the LF set. |
| timestamp   | The timestamp used, so a caller can report or reuse it.                                                        |
| image_count | The number of images in `tags_json`.                                                                           |

<!-- markdownlint-enable MD013 -->

`common_tags` is empty under `yaml-file` with no version. Use it for
images that are not in `images`, such as those a project's own build
command produced.

## Tag sources

### The LF tag set

From a version `X.Y.Z`, each image gets three tags, in this order:

1. `X.Y.Z-SNAPSHOT-latest`
2. `X.Y-STAGING-latest`
3. `X.Y.Z-<timestamp>`, where the timestamp is UTC in the form
   `YYYYMMDDTHHMMSSZ`. Every image in a run shares one timestamp.

### Tag methods

The methods follow `container-tag-method` in `lfit/releng-global-jjb`:

| Method      | Tag                                              |
| ----------- | ------------------------------------------------ |
| `latest`    | `latest`                                         |
| `stream`    | the `stream` input (`master`, `london`, ...)     |
| `yaml-file` | the image's `tag`, from its `container-tag.yaml` |

The action rejects `git-describe` by name: it would need the repository
and its history.

A method adds to the LF tag set. With a method and a version, an image
gets the method's tag and the LF set. With a method and no version, it
gets the method's tag alone. With a version and no method, it gets the
LF set alone.

## Rules

1. **Order.** An image's `tags` hold the method's tag first, then the
   LF set in the order above.
2. **No duplicates.** A tag appears once per image, at its first
   position; for example, a `container-tag.yaml` holding
   `1.4.0-SNAPSHOT-latest` under version `1.4.0`.
3. **`yaml-file`.** The method's tag is the image's `tag` value. An
   image whose `tag` is absent or empty gets the LF set alone when
   `version` has a value, with a notice naming the image. With no
   `version` it has no tag at all, so the run fails naming every such
   image.
4. **Nothing to compute.** With no `tag_method` and no `version` the
   run fails: the caller asked for no tags.
5. **Validation.** The run fails with a message naming the input and
   the value when:
   - `images` is not a JSON array of objects, an entry lacks a
     non-empty string `name`, a `tag` is not a string, or two entries
     share a `name`;
   - `tag_method` is not one of the accepted values;
   - `tag_method` is `stream` and `stream` is empty;
   - `version` is not empty and does not match `^[0-9]+\.[0-9]+\.[0-9]+$`;
   - `timestamp` is not empty and does not match `^[0-9]{8}T[0-9]{6}Z$`;
   - any tag the action would publish is not a valid Docker tag:
     `[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}`, matched in full.
6. **Empty list.** An empty `images` array is valid and gives
   `tags_json` of `[]`; the action still computes `common_tags`.
7. **All or nothing.** The action validates everything before writing
   any output, and reports every problem found, not the first alone.

The action trims leading and trailing whitespace from `tag_method`,
`stream`, `version` and `timestamp`. It validates an image's `tag`
under `yaml-file` alone, the one method that publishes it.

## Examples

`version: 1.4.0`, `timestamp: 20261128T120000Z`, no method,
`images: [{"name": "api"}]`:

<!-- markdownlint-disable MD013 -->

```json
[{"name": "api", "tags": ["1.4.0-SNAPSHOT-latest", "1.4-STAGING-latest", "1.4.0-20261128T120000Z"]}]
```

The same with `tag_method: latest`:

```json
[{"name": "api", "tags": ["latest", "1.4.0-SNAPSHOT-latest", "1.4-STAGING-latest", "1.4.0-20261128T120000Z"]}]
```

<!-- markdownlint-enable MD013 -->

`tag_method: yaml-file`, no version,
`images: [{"name": "cr", "tag": "0.1.0"}, {"name": "sim", "tag": "2.3.1"}]`:

```json
[{"name": "cr", "tags": ["0.1.0"]}, {"name": "sim", "tags": ["2.3.1"]}]
```

`tag_method: stream`, `stream: london`, no version: every image gets
`["london"]`.

## Implementation Details

A composite action using the Python standard library alone. Its first
step installs a private Python 3.12 with `actions/setup-python` and
`update-environment: false`, leaving the caller's `PATH` alone. The
second runs `entrypoint.py` in isolated mode (`python -I`), so a
checked-out repository cannot shadow the action's modules.

- `scripts/tag_rules.py` holds the rules: plain values in, the result
  or the list of errors out.
- `scripts/run_action.py` reads the `INPUT_*` environment variables
  and writes the outputs, annotations and step summary. It writes each
  output with a random delimiter absent from the value, so no value can
  inject a second output.

Run the unit tests with:

```bash
python3 -m unittest discover -s tests -t . -v
```

Two [Atheris](https://github.com/google/atheris) fuzz harnesses check
the documented contracts against generated inputs:

- `fuzz/fuzz_tag_rules.py` drives `compute` and requires the outcome
  the [Rules](#rules) give: the same images, tags, common tags and
  timestamp, or a failure with at least one UTF-8 error. Where the
  harness's own JSON decoding hits the recursion limit, which depends
  on call depth, it requires a well-formed outcome but no particular
  one.
- `fuzz/fuzz_output_encoding.py` checks that `escape_data` keeps a
  workflow command on one line and decodes back, that `markdown_cell`
  and `summary_markdown` give one code span per cell showing the text
  and one table row per image, and that a failed run logs every error
  once, in order, as an `::error::` command.

The unit tests replay every seed without Atheris. To fuzz by hand,
install Atheris outside the project and run a harness from the
repository root; with no corpus directory it fuzzes from its seeds, and
given input files in place of directories it runs each once:

```bash
pip install atheris
python3 fuzz/fuzz_tag_rules.py -max_total_time=60
python3 fuzz/fuzz_output_encoding.py -max_total_time=60
```

## Notes

The rules replace the inline shell in `lfreleng-actions/docker-workflows`
(`merge.yaml`, step "Publish snapshot/staging tags"), which cannot
produce the tags Jenkins produces.

[pre-commit.ci results page]: https://results.pre-commit.ci/latest/github/lfreleng-actions/docker-tags-action/main
[pre-commit.ci status badge]: https://results.pre-commit.ci/badge/github/lfreleng-actions/docker-tags-action/main.svg
