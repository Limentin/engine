#!/usr/bin/env python3
"""Writes the folder `options`, one page for each setting, from what the program says about itself.

  LIMENTIN=target/release/limentin guide/options.py [--check]

With `--check`, it only says whether the pages are as they should be.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

GUIDE = Path(__file__).resolve().parent
PROGRAM = os.environ.get("LIMENTIN", str(GUIDE.parent / "target/release/limentin"))
FOLDER = GUIDE / "options"
# The contents of the book. The pages about options stand below its last line.
CONTENTS = GUIDE / "SUMMARY.md"
LAST_LINE = "- [Every option](options/README.md)\n"
# They are used in several settings, so each has a page of its own.
OWN_PAGES = {"Rule": "rule"}
KINDS = {"string": "text", "integer": "whole number", "number": "number", "boolean": "yes or no"}
NOTE = "<!-- Made by guide/options.py. Change the descriptions in the code instead. -->\n\n"


class Schema:
  def __init__(self, text: str) -> None:
    whole = json.loads(text)
    self.settings: dict[str, dict] = whole["properties"]
    self.definitions: dict[str, dict] = whole["definitions"]

  def name_of(self, value: dict) -> str | None:
    """Of the definition that a value has, directly or as one of several ways to write it."""
    if "$ref" in value:
      return value["$ref"].rsplit("/", 1)[1]
    inner = value.get("allOf", []) + value.get("anyOf", [])
    inner += [value[name] for name in ("items", "additionalProperties") if isinstance(value.get(name), dict)]
    return next(filter(None, map(self.name_of, inner)), None)

  def kind(self, value: dict) -> str:
    """How it is written, in words."""
    if "$ref" in value:
      return self.kind(self.definitions[value["$ref"].rsplit("/", 1)[1]])
    if "allOf" in value:
      return self.kind(value["allOf"][0])
    if "anyOf" in value:
      kinds = dict.fromkeys(self.kind(one) for one in value["anyOf"] if one.get("type") != "null")
      return " or ".join(kinds)
    if "enum" in value:
      return "one of " + ", ".join(f"`{one}`" for one in value["enum"])
    if value.get("type") == "array":
      return f"list of {self.kind(value['items'])}"
    if value.get("type") == "object" or "properties" in value:
      return "table"
    kind = value.get("type")
    kind = next((one for one in kind if one != "null"), None) if isinstance(kind, list) else kind
    return KINDS.get(kind, "any value")

  def options(self, name: str, deep: int = 0) -> list[str]:
    """The options of a definition, each followed by the ones inside of it."""
    definition = self.definitions[name]
    required = definition.get("required", [])
    lines = []
    for option, value in definition.get("properties", {}).items():
      facts = ["required"] if option in required else []
      facts.append(self.kind(value))
      text = " ".join(value.get("description", "").split())
      usual = value.get("default")
      if usual not in (None, [], {}, ""):
        text += f" Without it: `{json.dumps(usual, ensure_ascii=False)}`."
      inner = self.name_of(value)
      if inner in OWN_PAGES:
        text += f" [Its options]({OWN_PAGES[inner]}.md)."
      lines.append(f"{'  ' * deep}- **`{option}`** ({', '.join(facts)}): {text}")
      if inner and inner not in OWN_PAGES:
        lines += self.options(inner, deep + 1)
    return lines


def pages(schema: Schema) -> dict[str, str]:
  made = {}
  index = ["# Every option", "", "What can stand in the config, one page for each setting.", ""]
  index += ["| Setting | Is for |", "|---|---|"]
  for setting, value in schema.settings.items():
    about = " ".join(value.get("description", "").split())
    index.append(f"| [`{setting}`]({setting}.md) | {about} |")
    name = schema.name_of(value)
    is_list = value.get("type") == "array" and name is not None
    title = f"[[{setting}]]" if is_list else f"[{setting}]" if name else setting
    lines = [f"# `{title}`", "", about, ""]
    lines += schema.options(name) if name else [f"It is a {schema.kind(value)}."]
    made[f"{setting}.md"] = "\n".join(lines)
  for name, page in OWN_PAGES.items():
    about = " ".join(schema.definitions[name].get("description", "").split())
    lines = [f"# A {name.lower()}", "", about, "", *schema.options(name)]
    made[f"{page}.md"] = "\n".join(lines)
    index.append(f"| [A {name.lower()}]({page}.md) | {about} |")
  made["README.md"] = "\n".join(index)
  return {name: NOTE + text.rstrip() + "\n" for name, text in made.items()}


def contents(names: list[str]) -> str:
  before, last, _ = CONTENTS.read_text().partition(LAST_LINE)
  if not last:
    raise SystemExit(f"{CONTENTS} has no line {LAST_LINE.strip()}")
  lines = [f"  - [{name.removesuffix('.md')}](options/{name})\n" for name in names if name != "README.md"]
  return before + last + "".join(lines)


def main() -> None:
  done = subprocess.run([PROGRAM, "schema"], check=True, capture_output=True, text=True)
  wanted = pages(Schema(done.stdout))
  whole_contents = contents(list(wanted))
  FOLDER.mkdir(exist_ok=True)
  there = {file.name: file.read_text() for file in FOLDER.glob("*.md")}
  if "--check" in sys.argv[1:]:
    if there != wanted or CONTENTS.read_text() != whole_contents:
      raise SystemExit("the pages in guide/options are old: run guide/options.py")
    print(f"{len(there)} pages about options are as they should be")
    return
  for name in there.keys() - wanted.keys():
    (FOLDER / name).unlink()
  for name, text in wanted.items():
    (FOLDER / name).write_text(text)
  CONTENTS.write_text(whole_contents)
  print(f"{len(wanted)} pages in {FOLDER}")


if __name__ == "__main__":
  main()
