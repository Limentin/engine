#!/usr/bin/env python3
"""Does what the first chapters of the guide say, one command after the other, and compares what it
says there with what comes out. `walk.sh` runs it on a clean computer.

  walk.py <page.md>...

Only blocks with `console` count. A line with `$` is a command, and what follows is its output, in
which `…` stands for anything. `<!-- do: … -->` is what a reader does in an editor.
"""

import re
import subprocess
import sys
import time
from pathlib import Path

STEP = re.compile(r"^```console\n(.*?)^```$|^<!-- do: [^\n]*\n(.*?)^-->$", re.S | re.M)
END = "that was all"


class Shell:
  """One shell for all commands, so that they can start programs in the background."""

  def __init__(self) -> None:
    self.process = subprocess.Popen(
      ["bash", "--norc"],
      stdin=subprocess.PIPE,
      stdout=subprocess.PIPE,
      stderr=subprocess.STDOUT,
      text=True,
    )

  def run(self, command: str) -> tuple[int, str]:
    # An empty input, or a command could eat the ones after it.
    self.process.stdin.write(f"{{ {command}\n}} < /dev/null\necho \"$? {END}\"\n")
    self.process.stdin.flush()
    said = ""
    for line in self.process.stdout:
      if line.rstrip().endswith(END):
        # The output before it may end without a new line.
        before, status = re.fullmatch(rf"(.*?)(\d+) {END}", line.rstrip()).groups()
        return int(status), said + before
      said += line
    raise SystemExit(f"the shell is gone after {command!r}: {said}")


def is_like(said: str, wanted: str) -> bool:
  def simple(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()

  parts = [re.escape(simple(part)) for part in wanted.split("…")]
  return re.fullmatch(r"\s*.*?\s*".join(parts), simple(said), re.S) is not None


def commands(block: str) -> list[tuple[str, str]]:
  found: list[tuple[str, str]] = []
  for line in block.splitlines(keepends=True):
    if line.startswith("$ "):
      found.append((line[2:].rstrip("\n"), ""))
    else:
      command, output = found[-1]
      found[-1] = (command, output + line)
  return found


def main() -> None:
  shell = Shell()
  count = 0
  for name in sys.argv[1:]:
    text = Path(name).read_text()
    for step in STEP.finditer(text):
      block, edit = step.groups()
      todo = [(edit, "")] if edit else commands(block)
      for command, wanted in todo:
        status, said = shell.run(command)
        if command.endswith("&"):
          # Nobody types so fast that a program couldn't start.
          time.sleep(1)
        count += 1
        # A command that ends badly is only fine when the guide shows what it says.
        if wanted and is_like(said, wanted) or not wanted and status == 0:
          continue
        line = text[: step.start()].count("\n") + 1
        print(f"{name}:{line}: $ {command}\n--- the guide says\n{wanted}--- status {status}\n{said}")
        sys.exit(1)
    print(f"{name} works")
  print(f"{count} commands")


if __name__ == "__main__":
  main()
