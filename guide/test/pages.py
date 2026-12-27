#!/usr/bin/env python3
"""Checks every config in the guide with the real program, and every link between its pages.

  LIMENTIN=target/release/limentin guide/test/pages.py [page.md]...

A block with `toml` is a config or a part of one. What it names but doesn't have, such as a pool,
comes from `names.toml`. A comment in front of the block can say more:

  <!-- in: pools -->       it belongs into an entry of this list
  <!-- wrong: reason -->   the gateway refuses it, and says this
  <!-- skip: reason -->    it is no config of the gateway
"""

import copy
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

GUIDE = Path(__file__).resolve().parent.parent
PROGRAM = os.environ.get("LIMENTIN", str(GUIDE.parent / "target/release/limentin"))
BLOCK = re.compile(r"(?:<!-- (in|wrong|skip): (.*?) -->\n+)?^```toml\n(.*?)^```$", re.S | re.M)
HEADING = re.compile(r"^#+ (.*)$", re.M)
# What an entry needs besides what the guide shows.
ENTRIES = {
  "virtual_servers": {"name": "example", "listen": "127.0.0.1:18473"},
  "pools": {"name": "example", "servers": ["127.0.0.1:3000"]},
}
FOLDERS = ("/etc/limentin", "/var/lib/limentin", "/var/cache/limentin", "/var/log/limentin", "/srv")


def as_toml(value: object) -> str:
  """Everything on one line, which is enough for a program to read."""
  if isinstance(value, dict):
    return "{" + ", ".join(f"{json.dumps(k)} = {as_toml(v)}" for k, v in value.items()) + "}"
  if isinstance(value, list):
    return "[" + ", ".join(map(as_toml, value)) + "]"
  return json.dumps(value, ensure_ascii=False)


def with_names(part: dict, names: dict) -> dict:
  """Adds what `names.toml` has, unless the part has something of that name itself."""
  whole = copy.deepcopy(part)
  for setting, value in names.items():
    if isinstance(value, list):
      there = {one.get("name", one.get("address")) for one in whole.get(setting, [])}
      others = [one for one in value if one.get("name", one.get("address")) not in there]
      whole[setting] = whole.get(setting, []) + others
    else:
      whole.setdefault(setting, value)
  # Options of an address are only good when something listens there.
  if "listeners" in part and not {"virtual_servers", "streams", "mqtt"} & part.keys():
    listen = [one["address"] for one in part["listeners"]]
    whole["virtual_servers"] = [
      {"name": "example", "listen": listen, "routes": [{"path": "/", "pool": "app"}]}
    ]
  return whole


def check(config: dict, folder: Path) -> str:
  """What the gateway doesn't like, or nothing."""
  text = "\n".join(f"{setting} = {as_toml(value)}" for setting, value in config.items())
  for place in FOLDERS:
    text = text.replace(f'"{place}', f'"{folder}{place}')
  file = folder / "config.toml"
  file.write_text(text)
  # In a cluster, each gateway has to be one of the members.
  who = config.get("cluster", {}).get("members", [{"name": "example"}])[0]["name"]
  command = [PROGRAM, "check", file, "--name", who]
  done = subprocess.run(command, capture_output=True, text=True, cwd=folder)
  return "" if done.returncode == 0 else done.stderr.strip()


def prepare(folder: Path) -> None:
  """The files that the configs of the guide name."""
  for place in FOLDERS:
    (folder / place[1:]).mkdir(parents=True)
  etc = folder / "etc/limentin"
  subprocess.run([PROGRAM, "authority", "create", etc / "authority", "--classic"], check=True)
  sign = [PROGRAM, "authority", "sign", etc / "authority", "example", "example.com"]
  subprocess.run(sign, check=True)
  for file in (GUIDE / "test/files").iterdir():
    (etc / file.name).write_bytes(file.read_bytes())


def broken_links(page: Path) -> list[str]:
  """Those to a page or a heading that isn't there. Nobody looks at other websites here."""
  wrong = []
  for target in re.findall(r"\]\(([^)\s]+)\)", page.read_text()):
    if "://" in target:
      continue
    name, _, heading = target.partition("#")
    other = (page.parent / name).resolve() if name else page
    if not other.exists():
      wrong.append(f"{page.relative_to(GUIDE)}: there is no {target}")
    elif heading and heading not in map(anchor, HEADING.findall(other.read_text())):
      wrong.append(f"{page.relative_to(GUIDE)}: there is no heading {target}")
  return wrong


def anchor(heading: str) -> str:
  """How GitHub and mdBook call a heading in a link."""
  return re.sub(r"[^\w\- ]", "", heading.lower()).strip().replace(" ", "-")


def main() -> None:
  pages = [Path(name).resolve() for name in sys.argv[1:]] or sorted(GUIDE.rglob("*.md"))
  names = tomllib.loads((GUIDE / "test/names.toml").read_text())
  checked = 0
  wrong = [link for page in pages for link in broken_links(page)]
  with tempfile.TemporaryDirectory() as place:
    folder = Path(place)
    prepare(folder)
    for page in pages:
      text = page.read_text()
      for block in BLOCK.finditer(text):
        kind, words, toml = block.groups()
        if kind == "skip":
          continue
        line = f"{page.relative_to(GUIDE)}:{text[: block.start(3)].count(chr(10)) + 1}"
        try:
          part = tomllib.loads(toml)
        except tomllib.TOMLDecodeError as error:
          wrong.append(f"{line}: {error}")
          continue
        if kind == "in":
          part = {words: [ENTRIES.get(words, {"name": "example"}) | part]}
        said = check(with_names(part, names), folder)
        checked += 1
        if kind == "wrong" and words not in said:
          wrong.append(f"{line}: it should say {words!r}, but it says {said or 'that it is good'!r}")
        elif kind != "wrong" and said:
          wrong.append(f"{line}: {said}")
  print("\n".join([*wrong, f"{checked} configs in {len(pages)} pages, {len(wrong)} mistakes"]))
  sys.exit(bool(wrong) or not checked)


if __name__ == "__main__":
  main()
