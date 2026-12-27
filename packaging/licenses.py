#!/usr/bin/env python3
"""Writes the licences of everything that is inside of the program.

Most of them ask that their text goes along with each copy.

  packaging/licenses.py > third-party-licenses.txt
"""

import json
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILES = re.compile(r"^(licen[cs]e|copying|notice|unlicense|copyright)", re.IGNORECASE)
RULES = ROOT / "crates/waf/crs"


def cargo(*words: str) -> str:
  command = ["cargo", *words, "--locked"]
  return subprocess.run(command, cwd=ROOT, check=True, capture_output=True, text=True).stdout


def texts(folder: Path) -> list[str]:
  files = sorted(file for file in folder.iterdir() if file.is_file() and FILES.match(file.name))
  return [file.read_text(errors="replace").strip() for file in files]


def main() -> None:
  # Only what gets into the program, not what the tests use.
  tree = cargo("tree", "-p", "limentin", "-e", "normal", "--prefix", "none", "--format", "{p}")
  used = {tuple(line.split()[:2]) for line in tree.splitlines() if line}
  packages = json.loads(cargo("metadata", "--format-version", "1"))["packages"]
  same_text: dict[str, list[str]] = defaultdict(list)
  without = []
  for package in packages:
    if package["source"] is None or (package["name"], f"v{package['version']}") not in used:
      continue
    title = f"{package['name']} {package['version']} ({package['license'] or 'see the text'})"
    found = texts(Path(package["manifest_path"]).parent)
    for text in found:
      same_text[text].append(title)
    if not found:
      by = ", ".join(package["authors"]) or package["repository"] or package["homepage"]
      without.append(f"{title}, by {by}" if by else title)
  for text in texts(RULES):
    same_text[text].append("OWASP CRS, the rules against attacks (Apache-2.0)")

  out = sys.stdout
  out.write("Limentin contains these works of others.\n")
  for text, titles in sorted(same_text.items(), key=lambda one: sorted(one[1])):
    out.write(f"\n{'=' * 80}\n" + "\n".join(sorted(titles)) + f"\n{'-' * 80}\n{text}\n")
  if without:
    out.write(f"\n{'=' * 80}\nThese name their licence, but come without its text:\n")
    out.write("\n".join(sorted(without)) + "\n")


if __name__ == "__main__":
  main()
